// Language packs for the cryptogram solver (lazy). Each pack is a
// gzip-compressed binary built by scripts/build-language-packs.mjs and
// fetched only when that language is used (the English pack by the Substitution
// view's worker, the Polish pack only when Polish is selected or detected).
// Letter 4-/5-gram packs (*-ngram.bin) are fetched only for texts without word
// spaces.
//
// Language data credits:
//   Word frequencies: hermitdave/FrequencyWords (OpenSubtitles 2018), content
//   CC BY-SA 4.0 - the frequency buckets in the packs are shared under the same
//   licence. Polish word forms: SJP.PL word list (sjp.pl), CC BY 4.0. Letter
//   statistics, letter 4-/5-grams, word pairs and literary frequencies:
//   public-domain books from Project Gutenberg (English) and Wolne Lektury
//   (Polish). Word pairs: OpenSubtitles 2018 via OPUS (opus.nlpl.eu, the corpus
//   FrequencyWords is derived from), with Tatoeba sentences (CC BY 2.0 FR) and
//   the books as a smaller component.
//
// In memory every model is kept compact (flat typed arrays, no per-word
// objects): words in one Uint8Array with offsets, an open-addressing hash for
// lookups, word pairs in CSR form, and a lazily built pattern index of word ids.
export const LANG_CREDIT = 'Word frequencies: FrequencyWords by Hermit Dave (OpenSubtitles 2018, CC BY-SA 4.0). Polish word forms: SJP.PL (CC BY 4.0). Letter, letter-sequence and word-pair statistics: public-domain books from Project Gutenberg and Wolne Lektury. Word pairs: OpenSubtitles 2018 via OPUS, with Tatoeba (CC BY 2.0 FR) and the books.';
export const PL_CREDIT = LANG_CREDIT;
export const LANG_SOURCES = [
  ['FrequencyWords (OpenSubtitles 2018), CC BY-SA 4.0', 'https://github.com/hermitdave/FrequencyWords'],
  ['SJP.PL word list, CC BY 4.0', 'https://sjp.pl/sl/growy/'],
  ['Project Gutenberg (public domain)', 'https://www.gutenberg.org/'],
  ['Wolne Lektury (public domain)', 'https://wolnelektury.pl/'],
  ['Word pairs: OpenSubtitles 2018 via OPUS', 'https://opus.nlpl.eu/OpenSubtitles/corpus/version/OpenSubtitles'],
  ['Tatoeba sentences, CC BY 2.0 FR', 'https://tatoeba.org/'],
  ['CC BY-SA 4.0 licence', 'https://creativecommons.org/licenses/by-sa/4.0/'],
];

const FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
const RECOG_LP = -8.5;   // valid word form with no frequency evidence (below every listed word)

const cache = new Map();

async function gunzip(bytes) {
  // Already decompressed (a server added Content-Encoding)? Check the magic.
  if (bytes[0] === 0x42 && bytes[1] === 0x53 && bytes[2] === 0x4c) return bytes;
  if (typeof DecompressionStream !== 'undefined') {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import(/* @vite-ignore */ 'node:zlib');
  return new Uint8Array(zlib.gunzipSync(bytes));
}

async function fetchBytes(file) {
  const isNode = typeof process !== 'undefined' && !!(process.versions && process.versions.node) &&
    typeof document === 'undefined' && typeof importScripts === 'undefined';
  if (isNode) {
    const fs = await import(/* @vite-ignore */ 'node:fs');
    return new Uint8Array(fs.readFileSync(new URL(`./${file}`, import.meta.url)));
  }
  const urls = await import('./packUrls.js');
  const url = urls.default[file];
  const res = await fetch(new URL(url, (typeof self !== 'undefined' && self.location) ? self.location.href : undefined));
  if (!res.ok) throw new Error(`Language pack ${file} could not be loaded (${res.status}).`);
  return new Uint8Array(await res.arrayBuffer());
}

export function patternOf(arr) {
  const first = new Map();
  let p = '';
  for (let i = 0; i < arr.length; i++) {
    if (!first.has(arr[i])) first.set(arr[i], first.size);
    p += String.fromCharCode(65 + first.get(arr[i]));
  }
  return p;
}

// Front-coded list reader with a block index, queryable without expanding the
// whole list into strings. Keeps only its own slice of the pack.
function frontCodedIndex(rawIn, start, count, BLOCK = 128) {
  // first pass: find the end, copy the slice so the rest of the pack can be freed
  let o = start;
  for (let i = 0; i < count; i++) o += 2 + rawIn[o + 1];
  const raw = rawIn.slice(start, o);
  const offsets = new Int32Array(Math.ceil(count / BLOCK));
  const firsts = [];
  const firstWords = [];
  o = 0;
  const prev = new Uint8Array(64);
  for (let i = 0; i < count; i++) {
    const p = raw[o], sl = raw[o + 1];
    for (let j = 0; j < sl; j++) prev[p + j] = raw[o + 2 + j];
    if (i % BLOCK === 0) { offsets[i / BLOCK] = o; const fw = prev.slice(0, p + sl); firstWords.push(fw); firsts.push(String.fromCharCode(...Array.from(fw, x => x + 1))); }
    o += 2 + sl;
  }
  const buf = new Uint8Array(64);
  const has = (key) => { // key: string of (letter index + 1) char codes
    let lo = 0, hi = firsts.length - 1;
    if (hi < 0 || key < firsts[0]) return false;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (firsts[mid] <= key) lo = mid; else hi = mid - 1; }
    let q = offsets[lo];
    buf.set(firstWords[lo]); // the block's first entry is coded against the previous block
    const n = Math.min(BLOCK, count - lo * BLOCK);
    for (let i = 0; i < n; i++) {
      const p = raw[q], sl = raw[q + 1];
      for (let j = 0; j < sl; j++) buf[p + j] = raw[q + 2 + j];
      q += 2 + sl;
      const L = p + sl;
      if (L !== key.length) continue;
      let eq = true;
      for (let j = 0; j < L; j++) if (buf[j] + 1 !== key.charCodeAt(j)) { eq = false; break; }
      if (eq) return true;
    }
    return false;
  };
  return { has, count };
}

function decodePack(raw, id, name) {
  if (String.fromCharCode(raw[0], raw[1], raw[2], raw[3]) !== 'BSLP' || raw[4] !== 2) throw new Error('Unsupported language pack.');
  let o = 5;
  const K = raw[o++];
  let e = o; while (raw[e] !== 0) e++;
  const letters = new TextDecoder().decode(raw.subarray(o, e)).split('|');
  o = e + 1;
  const take = (n) => { const a = raw.slice(o, o + n); o += n; return a; };
  const uniQ = take(K), biQ = take(K * K), triQ = take(K ** 3), quadQ = take(K ** 4);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const V = dv.getUint32(o, true); o += 4;
  // vocabulary: flat letters + offsets
  const off = new Int32Array(V + 1);
  const vlp = new Float32Array(V);
  let total = 0;
  {
    let q = o, len = 0;
    for (let i = 0; i < V; i++) { const p = raw[q], sl = raw[q + 1]; len = p + sl; total += len; q += 3 + sl; }
  }
  const flat = new Uint8Array(total);
  let pos = 0, prevStart = 0, prevLen = 0;
  for (let i = 0; i < V; i++) {
    const p = raw[o], sl = raw[o + 1];
    off[i] = pos;
    flat.copyWithin(pos, prevStart, prevStart + p);
    flat.set(raw.subarray(o + 2, o + 2 + sl), pos + p);
    o += 2 + sl;
    vlp[i] = -raw[o++] / 16;
    prevStart = pos; prevLen = p + sl; pos += prevLen;
  }
  off[V] = pos;
  const B = dv.getUint32(o, true); o += 4;
  // word pairs, already sorted by (w1, w2): CSR
  const bgStart = new Int32Array(V + 1);
  const bgW2 = new Int32Array(B);
  const bgLp = new Float32Array(B);
  {
    let p1 = 0, p2 = 0;
    const rv = () => { let n = 0, s = 0, b; do { b = raw[o++]; n |= (b & 127) << s; s += 7; } while (b & 128); return n >>> 0; };
    for (let i = 0; i < B; i++) {
      const d1 = rv(); const a = p1 + d1; const v2 = rv(); const b = d1 === 0 && i > 0 ? p2 + v2 : v2;
      bgW2[i] = b; bgLp[i] = -raw[o++] / 32;
      bgStart[a + 1]++;
      p1 = a; p2 = b;
    }
    for (let i = 0; i < V; i++) bgStart[i + 1] += bgStart[i];
  }
  const R = dv.getUint32(o, true); o += 4;
  const recog = R ? frontCodedIndex(raw, o, R) : null;
  return buildModel({ id, name, K, letters, uniQ, biQ, triQ, quadQ, flat, off, vlp, bgStart, bgW2, bgLp, recog });
}

const deq = (q) => q / 31 - 8;

// Open-addressing hash over the flat word list.
function buildHash(flat, off, V) {
  let size = 1; while (size < V * 2) size <<= 1;
  const table = new Int32Array(size).fill(-1);
  const mask = size - 1;
  for (let j = 0; j < V; j++) {
    let h = 2166136261;
    for (let k = off[j]; k < off[j + 1]; k++) h = Math.imul(h ^ (flat[k] + 1), 16777619);
    h = (h ^ (off[j + 1] - off[j])) >>> 0;
    let s = h & mask;
    while (table[s] >= 0) {
      // keep the first (most frequent is not guaranteed; duplicates do not occur in packs)
      s = (s + 1) & mask;
    }
    table[s] = j;
  }
  return { table, mask };
}

// Model: dense quadgram table (back-off for unseen cells), compact vocabulary
// with hash lookup, word-pair CSR, recognised-form lookup, lazy pattern index.
function buildModel({ id, name, K, letters, uniQ, biQ, triQ, quadQ, flat, off, vlp, bgStart, bgW2, bgLp, recog, recogKeyMap, logs }) {
  const V = vlp.length;
  let uni, bi, tri, quad;
  if (logs) ({ uni, bi, tri, quad } = logs);
  else {
    uni = new Float64Array(K);
    for (let i = 0; i < K; i++) uni[i] = uniQ[i] ? deq(uniQ[i]) : -7;
    bi = (i) => (biQ[i] ? deq(biQ[i]) : NaN);
    tri = (i) => (triQ[i] ? deq(triQ[i]) : NaN);
    quad = (i) => (quadQ[i] ? deq(quadQ[i]) : NaN);
  }
  const BO = -0.4;
  const biF = (a, b) => { const v = bi(a * K + b); return Number.isNaN(v) ? uni[a] + uni[b] - 1 : v; };
  const triF = (a, b, c) => { const v = tri((a * K + b) * K + c); return Number.isNaN(v) ? biF(a, b) + (biF(b, c) - uni[b]) + BO : v; };
  const Q = new Float32Array(K ** 4);
  let i = 0;
  for (let a = 0; a < K; a++) for (let b = 0; b < K; b++) for (let c = 0; c < K; c++) {
    const t = triF(a, b, c);
    for (let d = 0; d < K; d++, i++) { const v = quad(i); Q[i] = Number.isNaN(v) ? Math.max(-12, t + (biF(c, d) - uni[c]) + BO) : v; }
  }
  const { table, mask } = buildHash(flat, off, V);
  const find = (w, L) => {
    let h = 2166136261;
    for (let k = 0; k < L; k++) h = Math.imul(h ^ (w[k] + 1), 16777619);
    h = (h ^ L) >>> 0;
    let s = h & mask;
    for (;;) {
      const j = table[s];
      if (j < 0) return -1;
      if (off[j + 1] - off[j] === L) {
        let eq = true;
        const b = off[j];
        for (let k = 0; k < L; k++) if (flat[b + k] !== w[k]) { eq = false; break; }
        if (eq) return j;
      }
      s = (s + 1) & mask;
    }
  };
  const recogCache = new Map();
  // Look a decoded word (array of letter indices) up: vocabulary index (>= 0),
  // -1 for a recognised-only form, -2 when unknown.
  const lookup = (w, L = w.length) => {
    const j = find(w, L);
    if (j >= 0) return j;
    if (!recog) return -2;
    let key = '';
    for (let k = 0; k < L; k++) key += String.fromCharCode((recogKeyMap ? recogKeyMap[w[k]] : w[k]) + 1);
    let r = recogCache.get(key);
    if (r === undefined) { r = recog.has(key) ? -1 : -2; if (recogCache.size < 200000) recogCache.set(key, r); }
    return r;
  };
  // log10 P(w2 | w1) when the pair is listed, NaN otherwise
  const bigramLp = (a, b) => {
    let lo = bgStart[a], hi = bgStart[a + 1] - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1, v = bgW2[mid];
      if (v === b) return bgLp[mid];
      if (v < b) lo = mid + 1; else hi = mid - 1;
    }
    return NaN;
  };
  // back-off weight of w1: log10 of the probability mass left for unseen pairs
  const alpha = new Float32Array(V);
  const maxInto = new Float32Array(V).fill(-99);
  for (let a = 0; a < V; a++) {
    let mass = 0;
    for (let k = bgStart[a]; k < bgStart[a + 1]; k++) {
      mass += Math.pow(10, bgLp[k]);
      const b = bgW2[k];
      if (bgLp[k] > maxInto[b]) maxInto[b] = bgLp[k];
    }
    // the listed pairs carry discounted probabilities (absolute discounting
    // in the pack builder), so the left-over mass is the back-off weight
    alpha[a] = Math.log10(Math.max(0.05, 1 - Math.min(0.95, mass)));
  }
  const wordAt = (j) => flat.subarray(off[j], off[j + 1]);
  let patternIndex = null;
  const patternIds = (pat) => {
    if (!patternIndex) {
      const order = new Int32Array(V);
      for (let j = 0; j < V; j++) order[j] = j;
      order.sort((x, y) => vlp[y] - vlp[x] || x - y);
      const groups = new Map();
      const first = new Int16Array(64);
      for (let t = 0; t < V; t++) {
        const j = order[t];
        const b = off[j], L = off[j + 1] - b;
        first.fill(-1, 0, K);
        let p = '', nx = 0;
        for (let k = 0; k < L; k++) { const c = flat[b + k]; if (first[c] < 0) first[c] = nx++; p += String.fromCharCode(65 + first[c]); }
        let g = groups.get(p);
        if (!g) { g = []; groups.set(p, g); }
        g.push(j);
      }
      patternIndex = new Map();
      for (const [p, g] of groups) patternIndex.set(p, Int32Array.from(g));
    }
    return patternIndex.get(pat) || EMPTY;
  };
  const objCache = new Map();
  // compatibility: [{ w, lp, i }] sorted by frequency
  const byPattern = (pat) => {
    let l = objCache.get(pat);
    if (!l) { l = Array.from(patternIds(pat), j => ({ w: wordAt(j), lp: vlp[j], i: j })); if (objCache.size < 64) objCache.set(pat, l); }
    return l;
  };
  const uniLog = Float64Array.from(uni);
  const freq = Array.from(uni, v => Math.pow(10, v));
  const fs = freq.reduce((x, y) => x + y, 0);
  let vwordsCache = null;
  return {
    id, name, K, letters, upper: letters.map(ch => ch.toUpperCase()), quad: Q, uniLog, freq: freq.map(f => f / fs),
    V, flat, off, vlp, wordAt, find, lookup, htable: table, hmask: mask, bigramLp, alpha, maxInto, bgStart, bgW2, bgLp,
    patternIds, byPattern, recogLp: RECOG_LP, hasRecog: !!recog, recog, recogKeyMap,
    raw: { uni, bi, tri, quad, K },
    indexOf: new Map(letters.flatMap((ch, k) => [[ch, k], [ch.toUpperCase(), k]])),
    // compatibility with the earlier model shape
    get vwords() { return vwordsCache || (vwordsCache = Array.from({ length: V }, (_, j) => wordAt(j))); },
    get words() { return Array.from({ length: V }, (_, j) => ({ w: wordAt(j), lp: vlp[j] })); },
  };
}
const EMPTY = new Int32Array(0);

// Fold a diacritic model to 26 ASCII letters (Polish written without
// diacritics): n-grams and word probabilities summed over the variants, word
// pairs mapped onto folded words, recognition through the folded form list.
function foldModel(m, foldRecog) {
  const ascii = 'abcdefghijklmnopqrstuvwxyz'.split('');
  const K2 = 26, K = m.K;
  const map = m.letters.map(ch => ascii.indexOf(FOLD[ch] || ch));
  const p = (lp) => (Number.isNaN(lp) ? 0 : Math.pow(10, lp));
  const uni = new Float64Array(K2), bi = new Float64Array(K2 * K2), tri = new Float64Array(K2 ** 3), quad = new Float64Array(K2 ** 4);
  for (let a = 0; a < K; a++) uni[map[a]] += Math.pow(10, m.uniLog[a]);
  for (let a = 0; a < K; a++) for (let b = 0; b < K; b++) bi[map[a] * K2 + map[b]] += p(m.raw.bi(a * K + b));
  for (let a = 0; a < K; a++) for (let b = 0; b < K; b++) for (let c = 0; c < K; c++) tri[(map[a] * K2 + map[b]) * K2 + map[c]] += p(m.raw.tri((a * K + b) * K + c));
  const KK = K ** 4;
  for (let i = 0; i < KK; i++) {
    const v = m.raw.quad(i);
    if (Number.isNaN(v)) continue;
    const d = i % K, c = ((i / K) | 0) % K, b = ((i / (K * K)) | 0) % K, a = (i / (K * K * K)) | 0;
    quad[((map[a] * K2 + map[b]) * K2 + map[c]) * K2 + map[d]] += Math.pow(10, v);
  }
  const lg = (arr) => { const out = new Float64Array(arr.length); for (let i = 0; i < arr.length; i++) out[i] = arr[i] > 0 ? Math.log10(arr[i]) : NaN; return out; };
  const uniL = lg(uni);
  for (let i = 0; i < K2; i++) if (Number.isNaN(uniL[i])) uniL[i] = -7;
  const biL = lg(bi), triL = lg(tri), quadL = lg(quad);
  // folded vocabulary
  const V = m.V;
  const oldToNew = new Int32Array(V);
  const fflat = new Uint8Array(m.flat.length);
  const foff = [0];
  const fpr = [];
  const best = [];
  const bestLp = [];
  const tmpHash = new Map();
  for (let j = 0; j < V; j++) {
    const b = m.off[j], L = m.off[j + 1] - b;
    let h = 0;
    for (let k = 0; k < L; k++) h = (Math.imul(h, 31) + map[m.flat[b + k]] + 1) | 0;
    h = (h ^ L) | 0;
    let n = -1;
    const bucket = tmpHash.get(h);
    if (bucket) for (const cand of bucket) {
      const cb = foff[cand], cl = foff[cand + 1] - cb;
      if (cl !== L) continue;
      let eq = true;
      for (let k = 0; k < L; k++) if (fflat[cb + k] !== map[m.flat[b + k]]) { eq = false; break; }
      if (eq) { n = cand; break; }
    }
    if (n < 0) {
      n = fpr.length;
      const start = foff[n];
      for (let k = 0; k < L; k++) fflat[start + k] = map[m.flat[b + k]];
      foff.push(start + L);
      fpr.push(0); best.push(j); bestLp.push(-99);
      if (bucket) bucket.push(n); else tmpHash.set(h, [n]);
    }
    fpr[n] += Math.pow(10, m.vlp[j]);
    if (m.vlp[j] > bestLp[n]) { bestLp[n] = m.vlp[j]; best[n] = j; }
    oldToNew[j] = n;
  }
  const FV = fpr.length;
  const flat = fflat.slice(0, foff[FV]);
  const off = Int32Array.from(foff);
  const vlp = Float32Array.from(fpr, x => Math.log10(x));
  // folded word pairs: max over the variants, CSR
  const pairs = [];
  for (let a = 0; a < V; a++) for (let k = m.bgStart[a]; k < m.bgStart[a + 1]; k++) pairs.push(oldToNew[a] * 524288 + oldToNew[m.bgW2[k]], m.bgLp[k]);
  const P = pairs.length / 2;
  const idx = new Int32Array(P);
  for (let i = 0; i < P; i++) idx[i] = i;
  idx.sort((x, y) => pairs[2 * x] - pairs[2 * y] || pairs[2 * y + 1] - pairs[2 * x + 1]);
  const bgStart = new Int32Array(FV + 1);
  const w2 = [], lpv = [];
  let lastKey = -1;
  for (let t = 0; t < P; t++) {
    const i = idx[t], key = pairs[2 * i];
    if (key === lastKey) continue; // the first is the largest
    lastKey = key;
    const a = Math.floor(key / 524288);
    w2.push(key - a * 524288); lpv.push(pairs[2 * i + 1]);
    bgStart[a + 1]++;
  }
  for (let i = 0; i < FV; i++) bgStart[i + 1] += bgStart[i];
  // folded recognition keys are written with indices of the full alphabet
  const asciiToFull = ascii.map(ch => m.letters.indexOf(ch));
  const fm = buildModel({
    id: 'pl-ascii', name: 'Polish (no diacritics)', K: K2, letters: ascii, flat, off, vlp,
    bgStart, bgW2: Int32Array.from(w2), bgLp: Float32Array.from(lpv), recog: foldRecog, recogKeyMap: asciiToFull,
    logs: { uni: uniL, bi: (i) => biL[i], tri: (i) => triL[i], quad: (i) => quadL[i] },
  });
  // diacritic restoration: folded word id -> most frequent original form
  const bestId = Int32Array.from(best);
  fm.restoreWord = (lowerAscii) => {
    const arr = Array.from(lowerAscii, ch => ascii.indexOf(ch));
    if (arr.some(x => x < 0)) return null;
    const j = fm.find(arr, arr.length);
    if (j < 0) return null;
    return Array.from(m.wordAt(bestId[j]), x => m.letters[x]).join('');
  };
  return fm;
}

// Letter n-gram pack (*-ngram.bin, gzip): "BSLN" u8 version=1, then sections
//   u8 K, u8 n, u8 kind (0 = dense, 1 = sparse), f32 floor (log10 for unseen),
//   kind 0 dense: K^n bytes q (0 = unseen); kind 1 sparse: u32 count, varint index
//   deltas, then count bytes q; kind 2: K^(n-1) bytes, back-off weight of each
//   context in q units (0 = context never seen)
//   q -> log10 P(last letter | previous n-1 letters) = -q / 20
// Sections: 4-gram, 5-gram back-off weights and 5-gram for the file's alphabet.
function decodeNgramPack(raw) {
  if (String.fromCharCode(raw[0], raw[1], raw[2], raw[3]) !== 'BSLN' || raw[4] !== 1) throw new Error('Unsupported n-gram pack.');
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let o = 5;
  const sections = [];
  while (o < raw.length) {
    const K = raw[o], n = raw[o + 1], kind = raw[o + 2];
    const floor = dv.getFloat32(o + 3, true);
    o += 7;
    const size = K ** n;
    if (kind === 0) {
      const q = raw.slice(o, o + size); o += size;
      sections.push({ K, n, floor, dense: q });
    } else if (kind === 2) {
      const q = raw.slice(o, o + size / K); o += size / K;
      sections.push({ K, n, floor, alpha: q });
    } else {
      const count = dv.getUint32(o, true); o += 4;
      const keys = new Int32Array(count);
      let prev = 0;
      for (let i = 0; i < count; i++) { let v = 0, s = 0, b; do { b = raw[o++]; v += (b & 127) * Math.pow(2, s); s += 7; } while (b & 128); prev += v; keys[i] = prev; }
      const q = raw.slice(o, o + count); o += count;
      sections.push({ K, n, floor, keys, q });
    }
  }
  return sections;
}

// Letter n-gram scorer for one alphabet: conditional log10 probabilities of
// order 5 with back-off to order 4, as integer costs q = -20 log10 P (lower is
// better). Returns { K, c4q (dense K^4), t5q (dense K^5, K <= 26) | get5q (hash
// lookup for larger alphabets) }.
function ngramScorer(sections, K) {
  const s4 = sections.find(s => s.K === K && s.n === 4);
  const s5 = sections.find(s => s.K === K && s.n === 5 && !s.alpha);
  const a5 = sections.find(s => s.K === K && s.n === 5 && s.alpha);
  if (!s4 || !s5) return null;
  const BOQ = 10; // back-off penalty from order 5 to order 4 (0.5 in log10)
  const K4 = K ** 4;
  const c4q = new Uint8Array(K4);
  const floorQ = Math.min(255, Math.round(-s4.floor * 20));
  if (s4.dense) for (let i = 0; i < K4; i++) c4q[i] = s4.dense[i] || floorQ;
  else { c4q.fill(floorQ); for (let i = 0; i < s4.keys.length; i++) c4q[s4.keys[i]] = s4.q[i]; }
  if (K <= 26) {
    const N = K ** 5;
    const t5q = new Uint8Array(N);
    if (a5) for (let i = 0; i < N; i++) { const a = a5.alpha[(i / K) | 0]; t5q[i] = Math.min(255, c4q[i % K4] + (a || 0)); }
    else for (let i = 0; i < N; i++) t5q[i] = Math.min(255, c4q[i % K4] + BOQ);
    if (s5.dense) { for (let i = 0; i < N; i++) if (s5.dense[i]) t5q[i] = s5.dense[i]; }
    else for (let i = 0; i < s5.keys.length; i++) t5q[s5.keys[i]] = s5.q[i];
    return { K, c4q, t5q };
  }
  const cnt = s5.keys ? s5.keys.length : 0;
  let size = 1; while (size < cnt * 2) size <<= 1;
  const hk = new Int32Array(size).fill(-1), hv = new Uint8Array(size);
  const mask = size - 1;
  for (let i = 0; i < cnt; i++) {
    const k = s5.keys[i];
    let s = (Math.imul(k, 2654435761) >>> 0) & mask;
    while (hk[s] >= 0) s = (s + 1) & mask;
    hk[s] = k; hv[s] = s5.q[i];
  }
  const get5q = (idx) => {
    let s = (Math.imul(idx, 2654435761) >>> 0) & mask;
    for (;;) { const k = hk[s]; if (k < 0) return Math.min(255, c4q[idx % K4] + (a5 ? a5.alpha[(idx / K) | 0] : BOQ)); if (k === idx) return hv[s]; s = (s + 1) & mask; }
  };
  return { K, c4q, get5q };
}

const ngramCache = new Map();
// Load (once) the letter n-gram scorer for a language id ('en' | 'pl' | 'pl-ascii').
export function loadNgrams(id) {
  if (ngramCache.has(id)) return ngramCache.get(id);
  // one file per alphabet: Polish folded to a-z is the usual case, the
  // 35-letter tables load only for texts with Polish letters
  const file = id === 'en' ? 'en-ngram.bin' : id === 'pl' ? 'pl-ngram.bin' : 'pl-fold-ngram.bin';
  const pr = (async () => {
    const key = 'file:' + file;
    if (!ngramCache.has(key)) ngramCache.set(key, (async () => decodeNgramPack(await gunzip(await fetchBytes(file))))());
    const sections = await ngramCache.get(key);
    return ngramScorer(sections, id === 'pl' ? 35 : 26);
  })();
  pr.catch(() => ngramCache.delete(id));
  ngramCache.set(id, pr);
  return pr;
}

// Load (once) a language: 'en' | 'pl' | 'pl-ascii'. Returns the model.
export function loadLanguage(id) {
  if (cache.has(id)) return cache.get(id);
  let pr;
  if (id === 'en') pr = (async () => decodePack(await gunzip(await fetchBytes('en-pack.bin')), 'en', 'English'))();
  else if (id === 'pl') pr = (async () => decodePack(await gunzip(await fetchBytes('pl-pack.bin')), 'pl', 'Polish'))();
  else if (id === 'pl-ascii') pr = (async () => {
    const pl = await loadLanguage('pl');
    const raw = await gunzip(await fetchBytes('pl-fold.bin'));
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const F = dv.getUint32(4, true);
    return foldModel(pl, frontCodedIndex(raw, 8, F));
  })();
  else throw new Error(`Unknown language ${id}`);
  pr.catch(() => cache.delete(id));
  cache.set(id, pr);
  return pr;
}

// Compatibility: { pl, plAscii } like the earlier Polish loader.
export async function loadPolish() {
  const pl = await loadLanguage('pl');
  let plA = null;
  return { pl, get plAscii() { return plA; }, async ascii() { plA = await loadLanguage('pl-ascii'); return plA; } };
}
