#!/usr/bin/env node
// Builds the lazily loaded language packs of the cryptogram solver:
//   src/lib/analysis/lang/en-pack.bin   English
//   src/lib/analysis/lang/pl-pack.bin   Polish (35 letters incl. q, v, x)
// Both are gzip-compressed binaries (named .bin so dev/static servers do not
// add Content-Encoding), decoded in the browser with DecompressionStream.
//
// Sources (downloaded by hand into a scratch folder, never stored in the repo):
//  * Word frequencies, modern and informal (film/TV subtitles):
//      hermitdave/FrequencyWords, OpenSubtitles 2018, files content/2018/{en,pl}/{en,pl}_full.txt
//      https://github.com/hermitdave/FrequencyWords  (code MIT, content CC BY-SA 4.0)
//      Share-alike: the frequency buckets derived from it inside the packs are
//      therefore distributed under CC BY-SA 4.0 with attribution.
//  * Polish word forms (every valid inflected form is recognised):
//      SJP.PL "Slownik do gier" sjp-20261204.zip (slowa.txt), https://sjp.pl/sl/growy/
//      licence chosen from the offered pair: CC BY 4.0 (alternative GPL 2)
//  * Everyday word pairs: Tatoeba sentences (CC BY 2.0 FR), merged by the
//    "addpairs" step below.
//  * Literary text for letter n-grams, word bigrams and a share of the word
//    frequencies (public domain):
//      English: Project Gutenberg books (plain text, PG header/footer stripped)
//      Polish:  Wolne Lektury books marked "Ten utwor jest w domenie publicznej"
//
// Usage:
//   node scripts/build-language-packs.mjs en <en_full.txt> <gutenberg dir> [/usr/share/dict/words]
//   node scripts/build-language-packs.mjs pl <pl_full.txt> <wolne lektury dir> <slowa.txt> [--exclude slug,...]
//
// Binary layout v2 (little-endian, before gzip):
//   "BSLP" u8 version=2 u8 K, letters joined by "|" + 0 byte
//   uni K, bi K^2, tri K^3, quad K^4 bytes: quantised log10 P, q = round((lp+8)*31), 0 = unseen
//   u32 V, vocabulary front-coded in alphabet order: u8 shared, u8 suffixLen, suffix letter indices, u8 bucket
//     bucket b -> log10 P(word) = -b/16 (blend: 75% subtitles + 25% literature)
//   u32 B, word bigrams sorted by (w1,w2) vocabulary index: varint dw1, varint w2 (delta if same w1), u8 q
//     q -> log10 P(w2|w1) = -q/32 (literary counts)
//   u32 R, recognised-only word forms (valid, no frequency), front-coded: u8 shared, u8 suffixLen, suffix
//   pl-fold.bin (separate, gzip): "BSLF" u32 F + the recognised list folded to ASCII letters
import { readFileSync, readdirSync, writeFileSync, existsSync } from 'fs';
import { gzipSync, gunzipSync } from 'zlib';
import { createHash } from 'crypto';
import path from 'path';

// Everyday word pairs (second step, after the build above):
//   node scripts/build-language-packs.mjs addpairs en <eng_sentences.tsv>
//   node scripts/build-language-packs.mjs addpairs pl <pol_sentences.tsv>
// Source: Tatoeba sentence exports (https://tatoeba.org, downloads.tatoeba.org/exports/per_language/),
// licence CC BY 2.0 FR. Pairs seen at least twice whose words are both in the
// pack vocabulary are merged into the word-pair table: log10 P(w2|w1) from the
// Tatoeba counts, the larger of the two when the pair is already listed.
if (process.argv[2] === 'addpairs') { addPairs(process.argv[3], process.argv[4]); process.exit(0); }

// Conversational word pairs (the same register as the unigram frequencies):
//   curl -s https://object.pouta.csc.fi/OPUS-OpenSubtitles/v2018/mono/pl.txt.gz | gunzip |
//     node scripts/build-language-packs.mjs subpairs pl [--lines N] [--keep N]
// Source: OpenSubtitles 2018 monolingual text via OPUS (opus.nlpl.eu; the
// corpus FrequencyWords is derived from), streamed, never stored. Adjacent
// word pairs within a line, lower-cased, both words in the pack vocabulary.
// P(w2|w1) by absolute discounting (D = 0.75) from the subtitle counts; the
// pairs already in the pack (books + Tatoeba) stay as a 0.2 interpolation
// component: P = 0.8 P_sub + 0.2 P_book. The top --keep pairs by count are kept.
if (process.argv[2] === 'subpairs') { await subPairs(process.argv[3]); process.exit(0); }

async function subPairs(lang) {
  const argN = (name, def) => { const i = process.argv.indexOf(name); return i >= 0 ? Number(process.argv[i + 1]) : def; };
  const MAXLINES = argN('--lines', 60e6), KEEP = argN('--keep', 800000), D = 0.75;
  const HERE = path.dirname(new URL(import.meta.url).pathname);
  const file = path.resolve(HERE, `../src/lib/analysis/lang/${lang}-pack.bin`);
  const raw = gunzipSync(readFileSync(process.env.PACK_IN || file));
  let o = 5;
  const K = raw[o++];
  let e = o; while (raw[e] !== 0) e++;
  const letters = raw.subarray(o, e).toString('utf8').split('|');
  o = e + 1 + K + K * K + K ** 3 + K ** 4;
  const V = raw.readUInt32LE(o); o += 4;
  const words = []; const vlpQ = [];
  let prev = [];
  for (let i = 0; i < V; i++) { const p = raw[o], sl = raw[o + 1]; const w = prev.slice(0, p).concat(Array.from(raw.subarray(o + 2, o + 2 + sl))); o += 2 + sl; vlpQ.push(raw[o++]); words.push(w); prev = w; }
  const vocabEnd = o;
  const B = raw.readUInt32LE(o); o += 4;
  const book = new Map();
  { let p1 = 0, p2 = 0;
    const rv = () => { let n = 0, sh = 0, b; do { b = raw[o++]; n |= (b & 127) << sh; sh += 7; } while (b & 128); return n >>> 0; };
    for (let i = 0; i < B; i++) { const d1 = rv(); const a = p1 + d1; const v2 = rv(); const b2 = d1 === 0 && i > 0 ? p2 + v2 : v2; book.set(a * 1048576 + b2, raw[o++]); p1 = a; p2 = b2; } }
  const tail = raw.subarray(o);
  const idx = new Map(words.map((w, i) => [w.map(x => letters[x]).join(''), i]));
  const uni = new Float64Array(V);
  let pairs = new Map();
  let lines = 0, tokens = 0, floor = 1;
  const rl = (await import('readline')).createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (++lines > MAXLINES) break;
    const toks = line.toLowerCase().split(/[^a-ząćęłńóśźż]+/);
    let pv = -1;
    for (const w of toks) {
      if (!w) continue;
      const j = idx.get(w);
      if (j === undefined) { pv = -1; continue; }
      uni[j]++; tokens++;
      if (pv >= 0) { const k = pv * 1048576 + j; pairs.set(k, (pairs.get(k) || 0) + 1); }
      pv = j;
    }
    if (pairs.size > 14e6) { floor++; for (const [k, c] of pairs) if (c < floor) pairs.delete(k); }
  }
  // distinct continuations per word and probabilities
  const sorted = [...pairs.entries()].filter(([, c]) => c >= Math.max(3, floor)).sort((x, y) => y[1] - x[1]).slice(0, KEEP);
  const nCont = new Float64Array(V);
  for (const [k] of pairs) nCont[Math.floor(k / 1048576)]++;
  const totalUni = uni.reduce((a, b) => a + b, 0);
  const out = new Map();
  const q = (lp) => Math.min(255, Math.max(0, Math.round(-lp * 32)));
  for (const [k, c] of sorted) {
    const a = Math.floor(k / 1048576), b = k % 1048576;
    const ps = (c - D) / uni[a] + D * nCont[a] / uni[a] * (uni[b] / totalUni);
    const bq = book.get(k);
    const pb = bq === undefined ? 0 : Math.pow(10, -bq / 32);
    out.set(k, q(Math.log10(0.8 * ps + 0.2 * pb)));
  }
  // book/Tatoeba-only pairs are kept only when they add information over the
  // back-off estimate (interpolated probability at least 10 times the back-off)
  let bookOnly = 0;
  for (const [k, bq] of book) {
    if (out.has(k)) continue;
    const a = Math.floor(k / 1048576), b = k % 1048576;
    const pb = 0.2 * Math.pow(10, -bq / 32);
    const backoff = uni[a] > 0 ? D * nCont[a] / uni[a] * ((uni[b] + 0.5) / totalUni) : (uni[b] + 0.5) / totalUni;
    if (pb >= 10 * backoff) { out.set(k, q(Math.log10(pb))); bookOnly++; }
  }
  const all = [...out.entries()].sort((x, y) => x[0] - y[0]);
  const bytes = [];
  const varint = (n) => { while (n >= 128) { bytes.push((n & 127) | 128); n >>>= 7; } bytes.push(n); };
  let p1 = 0, p2 = 0;
  for (const [k, qq] of all) { const a = Math.floor(k / 1048576), b = k % 1048576; varint(a - p1); varint(a === p1 ? b - p2 : b); bytes.push(qq); p1 = a; p2 = b; }
  const cnt = Buffer.alloc(4); cnt.writeUInt32LE(all.length);
  const rebuilt = Buffer.concat([raw.subarray(0, vocabEnd), cnt, Buffer.from(bytes), tail]);
  const gz = gzipSync(rebuilt, { level: 9 });
  writeFileSync(process.env.PACK_OUT || file, gz);
  let covered = 0, pairTokens = 0;
  for (const [k, c] of pairs) { pairTokens += c; }
  for (const [, c] of sorted) covered += c;
  const show = (w) => { const j = idx.get(w); return j === undefined ? null : uni[j]; };
  console.log(JSON.stringify({ lang, lines: Math.min(lines, MAXLINES), tokens, subPairsKept: sorted.length, bookPairs: book.size, bookOnlyKept: bookOnly, pairsAfter: all.length, pairTokenCoverage: pairTokens ? +(covered / pairTokens).toFixed(3) : 0, pruneFloor: floor, gzipBytes: gz.length,
    counts: lang === 'pl' ? { zapierdala: show('zapierdala'), napierdala: show('napierdala'), namierzała: show('namierzała') } : { idiot: show('idiot') } }));
}

function addPairs(lang, tsv) {
  const HERE = path.dirname(new URL(import.meta.url).pathname);
  const file = path.resolve(HERE, `../src/lib/analysis/lang/${lang}-pack.bin`);
  const raw = gunzipSync(readFileSync(file));
  let o = 5;
  const K = raw[o++];
  let e = o; while (raw[e] !== 0) e++;
  const letters = raw.subarray(o, e).toString('utf8').split('|');
  o = e + 1 + K + K * K + K ** 3 + K ** 4;
  const headEnd = o;
  const V = raw.readUInt32LE(o); o += 4;
  const words = [];
  let prev = [];
  for (let i = 0; i < V; i++) {
    const p = raw[o], sl = raw[o + 1];
    const w = prev.slice(0, p).concat(Array.from(raw.subarray(o + 2, o + 2 + sl)));
    o += 2 + sl + 1;
    words.push(w); prev = w;
  }
  const vocabEnd = o;
  const B = raw.readUInt32LE(o); o += 4;
  const pairs = new Map();
  { let p1 = 0, p2 = 0;
    const rv = () => { let n = 0, s = 0, b; do { b = raw[o++]; n |= (b & 127) << s; s += 7; } while (b & 128); return n >>> 0; };
    for (let i = 0; i < B; i++) { const d1 = rv(); const a = p1 + d1; const v2 = rv(); const b = d1 === 0 && i > 0 ? p2 + v2 : v2; pairs.set(a * 1048576 + b, raw[o++]); p1 = a; p2 = b; } }
  const tail = raw.subarray(o);
  const idx = new Map(words.map((w, i) => [w.map(x => letters[x]).join(''), i]));
  const IDXL = new Map(letters.map((c, i) => [c, i]));
  const uni = new Map(), bi = new Map();
  const STOCK = new Set(['tom', 'mary', 'toma', 'tomowi', 'tomem', 'tomie', 'tomek', 'tomka', 'tomkowi', 'tomkiem']);
  let sentences = 0;
  for (const line of readFileSync(tsv, 'utf8').split('\n')) {
    const t = line.split('\t')[2];
    if (!t) continue;
    sentences++;
    const toks = t.toLowerCase().split(/[^a-ząćęłńóśźż]+/).filter(Boolean);
    let pv = -1;
    for (const w of toks) {
      const j = idx.get(w);
      // Tatoeba's stock characters (Tom, Mary) would skew the pairs around them
      if (j === undefined || STOCK.has(w) || [...w].some(c => !IDXL.has(c))) { pv = -1; continue; }
      uni.set(j, (uni.get(j) || 0) + 1);
      if (pv >= 0) { const k = pv * 1048576 + j; bi.set(k, (bi.get(k) || 0) + 1); }
      pv = j;
    }
  }
  let added = 0, raised = 0;
  for (const [k, c] of bi) {
    if (c < 2) continue;
    const a = Math.floor(k / 1048576);
    const q = Math.min(255, Math.max(0, Math.round(-Math.log10(c / uni.get(a)) * 32)));
    const cur = pairs.get(k);
    if (cur === undefined) { pairs.set(k, q); added++; }
    else if (q < cur) { pairs.set(k, q); raised++; }
  }
  const sorted = [...pairs.entries()].sort((x, y) => x[0] - y[0]);
  const out = [];
  const varint = (n) => { while (n >= 128) { out.push((n & 127) | 128); n >>>= 7; } out.push(n); };
  let p1 = 0, p2 = 0;
  for (const [k, q] of sorted) { const a = Math.floor(k / 1048576), b = k % 1048576; varint(a - p1); varint(a === p1 ? b - p2 : b); out.push(q); p1 = a; p2 = b; }
  const cnt = Buffer.alloc(4); cnt.writeUInt32LE(sorted.length);
  const rebuilt = Buffer.concat([raw.subarray(0, vocabEnd), cnt, Buffer.from(out), tail]);
  const gz = gzipSync(rebuilt, { level: 9 });
  writeFileSync(file, gz);
  const sha = createHash('sha256').update(readFileSync(tsv)).digest('hex');
  console.log(JSON.stringify({ lang, file, sentences, pairsBefore: B, added, raised, pairsAfter: sorted.length, gzipBytes: gz.length, source: `${path.basename(tsv)} sha256:${sha}` }));
}

const [lang, FREQ, LIT, EXTRA] = process.argv.slice(2);
const exIdx = process.argv.indexOf('--exclude');
const EXCLUDE = new Set(exIdx >= 0 ? process.argv[exIdx + 1].split(',') : []);
const HERE = path.dirname(new URL(import.meta.url).pathname);
const OUT = path.resolve(HERE, `../src/lib/analysis/lang/${lang}-pack.bin`);
const ALPHA = lang === 'pl' ? 'aąbcćdeęfghijklłmnńoópqrsśtuvwxyzźż' : 'abcdefghijklmnopqrstuvwxyz';
const K = ALPHA.length;
const IDX = new Map([...ALPHA].map((c, i) => [c, i]));
const FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
const isWord = (w) => w.length > 0 && w.length <= 24 && [...w].every(c => IDX.has(c));
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const sources = [];

// ---- literary corpus: unigrams, bigrams, letter n-grams ----
const litCount = new Map();
let litTotal = 0;
const bigramCount = new Map();
const uni = new Float64Array(K), bi = new Float64Array(K * K), tri = new Float64Array(K ** 3), quad = new Float64Array(K ** 4);
let nU = 0, nB = 0, nT = 0, nQ = 0;
for (const f of readdirSync(LIT).filter(f => f.endsWith('.txt') && !EXCLUDE.has(f.replace(/\.txt$/, ''))).sort()) {
  const raw = readFileSync(path.join(LIT, f));
  sources.push(`${f} sha256:${sha(raw).slice(0, 16)}`);
  let t = raw.toString(lang === 'pl' ? 'utf8' : 'latin1');
  if (lang === 'pl') { const c = t.indexOf('\n-----'); if (c > 0) t = t.slice(0, c); }
  else { const s0 = t.indexOf('*** START'); const e0 = t.indexOf('*** END'); if (s0 >= 0) t = t.slice(t.indexOf('\n', s0), e0 > s0 ? e0 : undefined); }
  t = t.toLowerCase();
  // sentences: bigrams do not cross . ! ? ; : or paragraph breaks
  for (const sent of t.split(/[.!?;:\n]\s*\n?|\n\s*\n/)) {
    const toks = sent.split(/[^a-ząćęłńóśźż0-9]+/).filter(x => x && !/[0-9]/.test(x));
    let prev = null;
    for (const w of toks) {
      if (!isWord(w)) { prev = null; continue; }
      litCount.set(w, (litCount.get(w) || 0) + 1); litTotal++;
      if (prev) { const k = prev + ' ' + w; bigramCount.set(k, (bigramCount.get(k) || 0) + 1); }
      prev = w;
    }
    const s = [];
    for (const w of toks) for (const ch of w) { const i = IDX.get(ch); if (i !== undefined) s.push(i); }
    for (let i = 0; i < s.length; i++) {
      uni[s[i]]++; nU++;
      if (i >= 1) { bi[s[i - 1] * K + s[i]]++; nB++; }
      if (i >= 2) { tri[(s[i - 2] * K + s[i - 1]) * K + s[i]]++; nT++; }
      if (i >= 3) { quad[((s[i - 3] * K + s[i - 2]) * K + s[i - 1]) * K + s[i]]++; nQ++; }
    }
  }
}

// ---- subtitles frequency list ----
const subRaw = readFileSync(FREQ);
sources.unshift(`${path.basename(FREQ)} sha256:${sha(subRaw)}`);
const subCount = new Map();
let subTotal = 0;
for (const line of subRaw.toString('utf8').split('\n')) {
  const sp = line.lastIndexOf(' ');
  if (sp < 0) continue;
  const tok = line.slice(0, sp).toLowerCase();
  const c = Number(line.slice(sp + 1));
  if (!c) continue;
  // contractions are split like the solver splits ciphertext ("don't" -> don, t)
  for (const w of tok.split(/['’]/)) {
    if (!isWord(w)) continue;
    subCount.set(w, (subCount.get(w) || 0) + c);
    subTotal += c;
  }
}

// ---- valid-form filter ----
let valid = null;
if (lang === 'pl') {
  const raw = readFileSync(EXTRA);
  sources.push(`${path.basename(EXTRA)} sha256:${sha(raw)}`);
  valid = new Set(raw.toString('utf8').split(/\r?\n/).filter(isWord));
} else if (EXTRA && existsSync(EXTRA)) {
  valid = new Set(readFileSync(EXTRA, 'utf8').split('\n').filter(w => w && w === w.toLowerCase()));
}
const SINGLE = lang === 'pl' ? new Set('aiouwz'.split('')) : new Set(['a', 'i']);
const FRAGMENTS = lang === 'en' ? new Set(['s', 't', 'd', 'm', 'll', 've', 're']) : new Set();
function keep(w) {
  if (w.length === 1 && !SINGLE.has(w) && !FRAGMENTS.has(w)) return false;
  const sc = subCount.get(w) || 0, lc = litCount.get(w) || 0;
  // the SJP word-game list leaves out one-letter words (a, i, o, u, w, z)
  if (lang === 'pl') return (valid.has(w) || SINGLE.has(w)) && (sc >= 3 || lc >= 2);
  // English: no inflected dictionary on hand, so require some evidence
  if (!/[aeiouy]/.test(w) && !FRAGMENTS.has(w)) return false;
  return (valid && valid.has(w) && (sc >= 2 || lc >= 1)) || lc >= 3 || sc >= 40;
}
const vocab = [];
for (const w of new Set([...subCount.keys(), ...litCount.keys()])) {
  if (!keep(w)) continue;
  const p = 0.75 * (subCount.get(w) || 0) / subTotal + 0.25 * (litCount.get(w) || 0) / litTotal;
  let lp = Math.log10(p);
  if (FRAGMENTS.has(w)) lp = Math.min(lp, -6); // contraction pieces: allowed, never preferred
  vocab.push([w, lp]);
}
vocab.sort((a, b) => b[1] - a[1]);
const MAXV = lang === 'pl' ? 260000 : 140000;
vocab.length = Math.min(vocab.length, MAXV);
const vocabSorted = vocab.slice().sort((a, b) => cmpWords(a[0], b[0]));
const vIndex = new Map(vocabSorted.map(([w], i) => [w, i]));

function cmpWords(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) { const d = IDX.get(a[i]) - IDX.get(b[i]); if (d) return d; }
  return a.length - b.length;
}

// ---- bigrams (literary) ----
const bigrams = [];
for (const [k, c] of bigramCount) {
  if (c < 2) continue;
  const [a, b] = k.split(' ');
  const ia = vIndex.get(a), ib = vIndex.get(b);
  if (ia === undefined || ib === undefined) continue;
  const lp = Math.log10(c / litCount.get(a));
  bigrams.push([ia, ib, Math.min(255, Math.max(0, Math.round(-lp * 32)))]);
}
bigrams.sort((x, y) => x[0] - y[0] || x[1] - y[1]);

// ---- recognised-only forms (Polish: every SJP form) ----
let recog = [], recogFold = [];
if (lang === 'pl') {
  for (const w of valid) if (!vIndex.has(w)) recog.push(w);
  recog.sort(cmpWords);
  const vf = new Set(vocab.map(([w]) => [...w].map(c => FOLD[c] || c).join('')));
  const fs = new Set();
  for (const w of valid) { const f = [...w].map(c => FOLD[c] || c).join(''); if (!vf.has(f)) fs.add(f); }
  recogFold = [...fs].sort(cmpWords);
}

// ---- serialise ----
const parts = [];
const u8 = (...a) => parts.push(Buffer.from(a));
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); parts.push(b); };
parts.push(Buffer.from('BSLP')); u8(2, K); parts.push(Buffer.from([...ALPHA].join('|') + '\0', 'utf8'));
const q8 = (c, n) => (c > 0 ? Math.max(1, Math.min(255, Math.round((Math.log10(c / n) + 8) * 31))) : 0);
for (const [arr, n] of [[uni, nU], [bi, nB], [tri, nT], [quad, nQ]]) { const o = Buffer.alloc(arr.length); for (let i = 0; i < arr.length; i++) o[i] = q8(arr[i], n); parts.push(o); }
function frontCode(list, withBucket) {
  const bytes = [];
  let prev = [];
  for (const item of list) {
    const w = withBucket ? item[0] : item;
    const cur = [...w].map(c => IDX.get(c));
    let p = 0;
    while (p < prev.length && p < cur.length && prev[p] === cur[p] && p < 255) p++;
    bytes.push(p, cur.length - p, ...cur.slice(p));
    if (withBucket) bytes.push(Math.min(255, Math.max(0, Math.round(-item[1] * 16))));
    prev = cur;
  }
  return Buffer.from(bytes);
}
const varint = (n, out) => { while (n >= 128) { out.push((n & 127) | 128); n >>>= 7; } out.push(n); };
u32(vocabSorted.length); parts.push(frontCode(vocabSorted, true));
u32(bigrams.length);
{ const out = []; let p1 = 0, p2 = 0; for (const [a, b, q] of bigrams) { varint(a - p1, out); varint(a === p1 ? b - p2 : b, out); out.push(q); p1 = a; p2 = b; } parts.push(Buffer.from(out)); }
u32(recog.length); parts.push(frontCode(recog, false));
const raw = Buffer.concat(parts);
const gz = gzipSync(raw, { level: 9 });
writeFileSync(OUT, gz);
// The folded list (Polish written without diacritics) is a separate file,
// fetched only when that mode is used: "BSLF" u32 F, front-coded words whose
// letter indices refer to the full alphabet.
let foldBytes = 0;
if (recogFold.length) {
  const fparts = [Buffer.from('BSLF')];
  const b = Buffer.alloc(4); b.writeUInt32LE(recogFold.length); fparts.push(b, frontCode(recogFold, false));
  const fgz = gzipSync(Buffer.concat(fparts), { level: 9 });
  writeFileSync(OUT.replace(/-pack\.bin$/, '-fold.bin'), fgz);
  foldBytes = fgz.length;
}
console.log(JSON.stringify({ lang, out: OUT, vocab: vocabSorted.length, bigrams: bigrams.length, recognisedOnly: recog.length, recognisedFolded: recogFold.length, litTokens: litTotal, subTokens: subTotal, rawBytes: raw.length, gzipBytes: gz.length, foldGzipBytes: foldBytes, sources }, null, 1));
