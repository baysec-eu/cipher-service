// XOR cryptanalysis: single/multi-byte repeating-key recovery by English
// fitness, Hamming-distance key-length detection, and two-time-pad crib
// dragging. Cryptopals set 1, chapters 3-6.

import { hexToBytes, bytesToHex, utf8ToBytes } from './hashCore.js';

function parseInput(value, fmt) {
  const s = String(value == null ? '' : value);
  const f = fmt || 'hex';
  if (f === 'hex') return hexToBytes(s);
  if (f === 'base64') {
    const bin = (typeof atob === 'function') ? atob(s.trim()) : Buffer.from(s.trim(), 'base64').toString('binary');
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return utf8ToBytes(s);
}

// English-text fitness: higher is more English-like. Letter-frequency based
// with penalties for non-printable bytes.
const ENGLISH_FREQ = {
  ' ': 13.0, e: 12.7, t: 9.1, a: 8.2, o: 7.5, i: 7.0, n: 6.7, s: 6.3, h: 6.1,
  r: 6.0, d: 4.3, l: 4.0, c: 2.8, u: 2.8, m: 2.4, w: 2.4, f: 2.2, g: 2.0,
  y: 2.0, p: 1.9, b: 1.5, v: 1.0, k: 0.8, j: 0.15, x: 0.15, q: 0.10, z: 0.07,
};
function englishScore(bytes) {
  let score = 0;
  for (const b of bytes) {
    if (b === 0) { score -= 50; continue; }
    const c = String.fromCharCode(b).toLowerCase();
    if (ENGLISH_FREQ[c]) score += ENGLISH_FREQ[c];
    else if (b >= 32 && b < 127) score += 0.1; // other printable
    else if (b === 10 || b === 13 || b === 9) score += 0.1;
    else score -= 25; // non-printable control / high byte
  }
  return score / Math.max(1, bytes.length);
}

function xorSingle(bytes, key) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ key;
  return out;
}
function xorRepeating(bytes, key) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ key[i % key.length];
  return out;
}

function popcount(x) { let c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
function hamming(a, b) {
  const len = Math.min(a.length, b.length);
  let d = 0;
  for (let i = 0; i < len; i++) d += popcount(a[i] ^ b[i]);
  return d;
}

function printableOrDot(bytes) {
  let s = '';
  for (const b of bytes) s += (b >= 32 && b < 127) ? String.fromCharCode(b) : (b === 10 ? '\n' : '.');
  return s;
}

// ---------------------------------------------------------------------------
// XOR key search. Without a crib: the best single-byte key, then every key
// length 1-8 (and the 3 lowest normalized-Hamming lengths up to the maximum)
// solved column by column, ranked by the fitness of the whole plaintext.
// With a crib (known plaintext): key stream = crib XOR ciphertext at each
// offset (or the given one); a key length is accepted when the key stream
// repeats with that period inside the crib, then the whole text is decrypted.
// ---------------------------------------------------------------------------
const KS_FREQ = new Float64Array(256);
for (let b = 0; b < 256; b++) {
  const c = String.fromCharCode(b);
  const lc = c.toLowerCase();
  KS_FREQ[b] = b === 0 ? -50
    : /[a-z ]/.test(c) ? ENGLISH_FREQ[c]
    : /[A-Z]/.test(c) ? ENGLISH_FREQ[lc] * 0.6
    : /[0-9"'{}[\]:,./_=\-()]/.test(c) ? 1.0
    : (b >= 32 && b < 127) || b === 10 || b === 13 || b === 9 ? 0.3
    : -25;
}
function ksScore(bytes) {
  let s = 0;
  for (let i = 0; i < bytes.length; i++) s += KS_FREQ[bytes[i]];
  return s / Math.max(1, bytes.length);
}
// Whole-plaintext fitness for ranking / refining keys: letter frequency plus
// exact tokens (URLs, JSON punctuation, common words) and a penalty for
// case-flipped words ("tHIS"), per byte.
const KS_TOKENS = [
  ['http://', 40], ['https://', 40], ['www.', 20], ['":"', 15], ['","', 15], ['":', 8], ['{"', 15], ['"}', 15],
  ['This program', 80], [' the ', 15], [' and ', 15], [' of ', 10], [' to ', 10], [' is ', 10], ['.com', 15], ['MZ', 10],
].map(([t, w]) => [utf8ToBytes(t), w]);
function ksFull(bytes) {
  let s = 0;
  for (let i = 0; i < bytes.length; i++) s += KS_FREQ[bytes[i]];
  for (const [t, w] of KS_TOKENS) {
    for (let i = 0; i + t.length <= bytes.length; i++) {
      let j = 0;
      while (j < t.length && bytes[i + j] === t[j]) j++;
      if (j === t.length) s += w;
    }
  }
  for (let i = 0; i + 1 < bytes.length; i++) {
    const a = bytes[i], b = bytes[i + 1];
    const startsWord = i === 0 || !((bytes[i - 1] | 0x20) >= 97 && (bytes[i - 1] | 0x20) <= 122);
    if (startsWord && a >= 97 && a <= 122 && b >= 65 && b <= 90) s -= 12;
  }
  return s / Math.max(1, bytes.length);
}
// Coordinate refinement: per key position try the 4 best column bytes and
// keep a change when the whole plaintext scores higher.
function refineKey(bytes, key) {
  const L = key.length;
  const alts = [];
  for (let col = 0; col < L; col++) {
    const cnt = new Uint32Array(256);
    for (let i = col; i < bytes.length; i += L) cnt[bytes[i]]++;
    const sc = [];
    for (let k = 0; k < 256; k++) {
      let s = 0;
      for (let b = 0; b < 256; b++) if (cnt[b]) s += cnt[b] * KS_FREQ[b ^ k];
      sc.push([k, s]);
    }
    sc.sort((x, y) => y[1] - x[1]);
    alts.push(sc.slice(0, 4).map((x) => x[0]));
  }
  const k = Uint8Array.from(key);
  let best = ksFull(xorRepeating(bytes, k));
  for (let pass = 0; pass < 3; pass++) {
    let changed = false;
    for (let col = 0; col < L; col++) {
      for (const a of alts[col]) {
        if (a === k[col]) continue;
        const old = k[col];
        k[col] = a;
        const s = ksFull(xorRepeating(bytes, k));
        if (s > best) { best = s; changed = true; } else k[col] = old;
      }
    }
    if (!changed) break;
  }
  return k;
}
function printableRatio(bytes) {
  let p = 0;
  for (const b of bytes) if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) p++;
  return p / Math.max(1, bytes.length);
}
function minimalPeriod(key) {
  for (let p = 1; p < key.length; p++) {
    if (key.length % p) continue;
    let same = true;
    for (let i = p; i < key.length && same; i++) same = key[i] === key[i - p];
    if (same) return key.slice(0, p);
  }
  return key;
}
function solveColumns(bytes, klen) {
  const key = new Uint8Array(klen);
  for (let col = 0; col < klen; col++) {
    const cnt = new Uint32Array(256);
    for (let i = col; i < bytes.length; i += klen) cnt[bytes[i]]++;
    let bk = 0, bs = -Infinity;
    for (let k = 0; k < 256; k++) {
      let s = 0;
      for (let b = 0; b < 256; b++) if (cnt[b]) s += cnt[b] * KS_FREQ[b ^ k];
      if (s > bs) { bs = s; bk = k; }
    }
    key[col] = bk;
  }
  return key;
}
function keyAscii(key) { return printableOrDot(key); }
const preview = (pt) => `${printableOrDot(pt).slice(0, 300)}${pt.length > 300 ? ' ...' : ''}`;

function cribSearch(bytes, cribText, cribFormat, cribOffset, maxLen) {
  const crib = cribFormat === 'hex' ? hexToBytes(String(cribText)) : utf8ToBytes(String(cribText));
  if (!crib.length) throw new Error('Crib is empty');
  if (crib.length > bytes.length) throw new Error(`Crib (${crib.length} bytes) is longer than the ciphertext (${bytes.length} bytes)`);
  const offs = String(cribOffset ?? '').trim();
  let offsets;
  if (offs === '') offsets = Array.from({ length: bytes.length - crib.length + 1 }, (_, i) => i);
  else {
    const o = Number(offs);
    if (!Number.isInteger(o) || o < 0) throw new Error('Crib offset must be a whole number >= 0 (empty = try every offset)');
    if (o + crib.length > bytes.length) throw new Error(`Crib offset ${o} + crib length ${crib.length} is past the end (${bytes.length} bytes)`);
    offsets = [o];
  }
  // A period is only confirmed by crib bytes beyond one key length.
  const lim = Math.max(1, Math.min(maxLen, crib.length - 1));
  const found = new Map();
  for (const off of offsets) {
    const ks = new Uint8Array(crib.length);
    for (let i = 0; i < crib.length; i++) ks[i] = crib[i] ^ bytes[off + i];
    for (let L = 1; L <= lim; L++) {
      let ok = true;
      for (let i = 0; i + L < ks.length && ok; i++) ok = ks[i] === ks[i + L];
      if (!ok) continue;
      // key[(off + i) % L] = ks[i]
      const key = new Uint8Array(L);
      for (let i = 0; i < L; i++) key[(off + i) % L] = ks[i];
      const min = minimalPeriod(key);
      const hex = bytesToHex(min);
      const checks = crib.length - L; // byte comparisons that confirmed the period
      if (!found.has(hex)) {
        const pt = xorRepeating(bytes, min);
        found.set(hex, { key: min, off, checks, pt, printable: printableRatio(pt), score: ksScore(pt) });
      } else if (checks > found.get(hex).checks) Object.assign(found.get(hex), { off, checks });
      break; // shortest consistent period at this offset
    }
  }
  const list = [...found.values()].filter((c) => c.checks > 0);
  list.sort((a, b) => b.printable - a.printable || b.score - a.score || a.key.length - b.key.length || a.off - b.off);
  const lines = ['=== XOR Key Search (known plaintext) ===', '', `Ciphertext: ${bytes.length} bytes; crib: ${crib.length} bytes${offsets.length === 1 ? ` at offset ${offsets[0]}` : ', every offset'}; key lengths 1-${lim}`];
  if (!list.length) {
    lines.push('', `No key of length 1-${lim} is consistent with the crib${offsets.length === 1 ? ' at that offset' : ' at any offset'}.`);
    if (offsets.length === 1) {
      const ks = crib.map((c, i) => c ^ bytes[offsets[0] + i]);
      lines.push(`Key stream at offset ${offsets[0]} (${ks.length} bytes, unverified): ${bytesToHex(ks)} (${printableOrDot(ks)})`);
    }
    if (lim < maxLen) lines.push(`Keys of ${crib.length} bytes or more need a longer crib to be checked.`);
    return lines.join('\n');
  }
  lines.push('', '--- Consistent keys (best plaintext first) ---');
  for (const c of list.slice(0, 10)) {
    lines.push('');
    lines.push(`keylen=${c.key.length} at offset ${c.off} (${c.checks} crib byte${c.checks === 1 ? '' : 's'} confirm${c.checks === 1 ? 's' : ''} the period), printable ${c.printable.toFixed(2)}`);
    lines.push(`  key (hex)  : ${bytesToHex(c.key)}`);
    lines.push(`  key (ascii): ${keyAscii(c.key)}`);
    lines.push(`  plaintext  : ${preview(c.pt)}`);
  }
  if (list.length > 10) lines.push('', `... and ${list.length - 10} more`);
  return lines.join('\n');
}

export function xorKeySearch(input, inputFormat, maxKeyLength, cribText = '', cribFormat = 'text', cribOffset = '') {
  const bytes = input instanceof Uint8Array ? input : parseInput(input, inputFormat);
  if (bytes.length === 0) throw new Error('provide ciphertext (hex by default)');
  const maxLen = Math.max(1, Math.min(parseInt(maxKeyLength, 10) || 40, Math.max(1, Math.floor(bytes.length / 2))));

  if (String(cribText ?? '') !== '') return cribSearch(bytes, cribText, cribFormat, cribOffset, Math.max(maxLen, Math.min(8, bytes.length)));

  // --- single-byte ---
  let best = { key: 0, score: -Infinity, plain: null };
  for (let k = 0; k < 256; k++) {
    const pt = xorSingle(bytes, k);
    const sc = englishScore(pt);
    if (sc > best.score) best = { key: k, score: sc, plain: pt };
  }

  const lines = [];
  lines.push('=== XOR Key Search ===');
  lines.push('');
  lines.push(`Ciphertext: ${bytes.length} bytes`);
  lines.push('');
  lines.push('--- Best single-byte key ---');
  lines.push(`key = 0x${best.key.toString(16).padStart(2, '0')} ('${best.key >= 32 && best.key < 127 ? String.fromCharCode(best.key) : '.'}')  score=${best.score.toFixed(3)}`);
  lines.push(`plaintext: ${printableOrDot(best.plain)}`);

  // --- repeating key: every length 2-8, plus Hamming candidates above 8 ---
  const lengths = new Set();
  const dense = Math.min(8, maxLen);
  for (let L = 2; L <= dense; L++) lengths.add(L);
  const hamm = new Map();
  if (maxLen >= 2 && bytes.length >= 8) {
    const scores = [];
    for (let klen = 2; klen <= maxLen; klen++) {
      const nBlocks = Math.min(6, Math.floor(bytes.length / klen));
      if (nBlocks < 2) continue;
      let total = 0, pairs = 0;
      for (let i = 0; i < nBlocks - 1; i++) {
        for (let j = i + 1; j < nBlocks; j++) {
          total += hamming(bytes.subarray(i * klen, (i + 1) * klen), bytes.subarray(j * klen, (j + 1) * klen)) / klen;
          pairs++;
        }
      }
      scores.push({ klen, norm: total / pairs });
      hamm.set(klen, total / pairs);
    }
    scores.sort((x, y) => x.norm - y.norm);
    for (const c of scores.slice(0, 3)) lengths.add(c.klen);
  }
  if (lengths.size) {
    // Longer keys fit each column on fewer bytes: every key byte costs a
    // complexity penalty that grows with the key length, so a longer key must
    // beat a shorter one by a clear margin. The shown score is this adjusted
    // score (the ranking order), the raw plaintext fit is printed next to it.
    const penalty = (L) => 0.12 * (L - 1) * Math.sqrt(L / Math.max(1, bytes.length / L));
    const make = (key, from) => {
      const pt = xorRepeating(bytes, key);
      const fit = ksFull(pt);
      const printable = printableRatio(pt);
      // non-printable plaintext bytes rank a key down on top of the fit
      return { key, from, pt, fit, printable, score: fit - penalty(key.length) - 5 * (1 - printable) };
    };
    // A long key that is (nearly) a repetition of a shorter one, e.g. 27 =
    // 9 x "k3y" with a few columns misfit, collapses into that shorter key
    // when the short key scores at least as well.
    const collapse = (c) => {
      const L = c.key.length;
      let best = c;
      for (let p = 1; p < L; p++) {
        if (L % p) continue;
        const short = new Uint8Array(p);
        for (let j = 0; j < p; j++) {
          const cnt = new Map();
          let bk = c.key[j], bn = 0;
          for (let i = j; i < L; i += p) {
            const n = (cnt.get(c.key[i]) || 0) + 1;
            cnt.set(c.key[i], n);
            if (n > bn) { bn = n; bk = c.key[i]; }
          }
          short[j] = bk;
        }
        const s = make(minimalPeriod(refineKey(bytes, short)), c.from);
        if (s.score >= best.score) best = s;
      }
      return best;
    };
    const cands = new Map();
    for (const L of [...lengths].sort((a, b) => a - b)) {
      const c = collapse(make(minimalPeriod(refineKey(bytes, solveColumns(bytes, L))), L));
      const hex = bytesToHex(c.key);
      const prev = cands.get(hex);
      if (!prev) cands.set(hex, { ...c, lens: new Set([L]) });
      else prev.lens.add(L);
    }
    const ranked = [...cands.values()].sort((a, b) => b.score - a.score || a.key.length - b.key.length);
    lines.push('');
    lines.push(`--- Repeating keys (lengths 2-${dense} solved${maxLen > 8 ? `, plus the lowest-Hamming lengths up to ${maxLen}` : ''}; best first, score = plaintext fit minus a per-key-byte length penalty) ---`);
    for (const c of ranked.slice(0, 5)) {
      lines.push('');
      const h = hamm.get(c.key.length);
      const also = [...c.lens].filter((l) => l !== c.key.length).sort((a, b) => a - b);
      lines.push(`keylen=${c.key.length}${h !== undefined ? ` (norm Hamming ${h.toFixed(3)})` : ''}, score=${c.score.toFixed(3)} (fit ${c.fit.toFixed(3)}), printable ${c.printable.toFixed(2)}${also.length ? `; also found as keylen ${also.join(', ')} (repeats of this key)` : ''}`);
      lines.push(`  key (hex)  : ${bytesToHex(c.key)}`);
      lines.push(`  key (ascii): ${keyAscii(c.key)}`);
      lines.push(`  plaintext  : ${preview(c.pt)}`);
    }
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// XOR crib drag / two-time pad.
// Two ciphertexts under the SAME keystream: c1 XOR c2 = p1 XOR p2. Dragging a
// known crib across p1 XOR p2 reveals the other plaintext where the crib lines
// up (XOR with the crib yields printable text in the other stream).
// ---------------------------------------------------------------------------
export function xorCribDrag(input, cribText, secondCiphertext, inputFormat) {
  const c1 = parseInput(input, inputFormat);
  const c2 = parseInput(secondCiphertext, inputFormat);
  if (c1.length === 0 || c2.length === 0) throw new Error('provide two ciphertexts (same length / same keystream)');
  const crib = utf8ToBytes(String(cribText || ''));
  if (crib.length === 0) throw new Error('provide a crib (known plaintext guess)');

  const len = Math.min(c1.length, c2.length);
  const xored = new Uint8Array(len);
  for (let i = 0; i < len; i++) xored[i] = c1[i] ^ c2[i];

  const lines = [];
  lines.push('=== XOR Crib-Drag / Two-Time Pad ===');
  lines.push('');
  lines.push(`c1 XOR c2 = p1 XOR p2 (${len} bytes). Dragging crib "${String(cribText)}" (${crib.length} bytes).`);
  lines.push('');
  lines.push('Positions where the crib yields printable text in the other stream:');

  const hits = [];
  for (let pos = 0; pos + crib.length <= len; pos++) {
    const out = new Uint8Array(crib.length);
    let printable = 0;
    for (let i = 0; i < crib.length; i++) {
      out[i] = xored[pos + i] ^ crib[i];
      if ((out[i] >= 32 && out[i] < 127) || out[i] === 32) printable++;
    }
    const frac = printable / crib.length;
    if (frac >= 0.9) hits.push({ pos, text: printableOrDot(out), frac });
  }
  if (hits.length === 0) {
    lines.push('  (no fully-printable alignment found; try a different or shorter crib)');
  } else {
    hits.sort((a, b) => b.frac - a.frac || a.pos - b.pos);
    for (const h of hits.slice(0, 40)) {
      lines.push(`  @${String(h.pos).padStart(3)} -> "${h.text}"  (the other plaintext at that offset)`);
    }
    if (hits.length > 40) lines.push(`  ... and ${hits.length - 40} more`);
    lines.push('');
    lines.push('If a hit reads as real text, the crib IS p1 (or p2) there and the hit is the other stream.');
  }
  return lines.join('\n');
}
