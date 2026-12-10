// Bitwise and Arithmetic Operations
import { fieldHexBytes } from '../crypto/paramBytes.js';

// Repeating key per "Key format": hex (strict: non-hex characters or an odd
// number of digits is an error naming the key) or UTF-8 text.
function repeatingKey(key, keyType) {
  if (key instanceof Uint8Array) return key;
  const keyText = String(key);
  return keyType === 'hex' ? fieldHexBytes(keyText, 'Key') : new TextEncoder().encode(keyText);
}

export function xorBitwise(input, key = '00', keyType = 'hex', outputFormat = 'hex') {
  
  const keyText = key == null ? '' : String(key);
  if (!keyText.trim()) throw new Error('Key is empty - enter a key');
  try {
    const inputBytes = new TextEncoder().encode(input);
    const keyBytes = repeatingKey(keyText, keyType);
    
    if (keyBytes.length === 0) {
      throw new Error('Key cannot be empty');
    }
    
    const result = new Uint8Array(inputBytes.length);
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
    }
    
    switch (outputFormat) {
      case 'hex':
        return Array.from(result)
          .map(b => b.toString(16).padStart(2, '0'))
          .join('');
      case 'base64':
        return btoa(String.fromCharCode(...result));
      case 'text':
        return new TextDecoder().decode(result);
      case 'binary':
        return Array.from(result)
          .map(b => b.toString(2).padStart(8, '0'))
          .join(' ');
      default:
        return Array.from(result)
          .map(b => b.toString(16).padStart(2, '0'))
          .join('');
    }
  } catch (error) {
    throw new Error(`XOR error: ${error.message}`);
  }
}

export function andBitwise(input, key = 'FF', keyType = 'hex', outputFormat = 'hex') {
  if (key == null || !String(key).trim()) throw new Error('Key is empty - enter a key');
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const keyBytes = repeatingKey(key, keyType);
    
    const result = new Uint8Array(inputBytes.length);
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = inputBytes[i] & keyBytes[i % keyBytes.length];
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`AND error: ${error.message}`);
  }
}

export function orBitwise(input, key = '00', keyType = 'hex', outputFormat = 'hex') {
  if (key == null || !String(key).trim()) throw new Error('Key is empty - enter a key');
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const keyBytes = repeatingKey(key, keyType);
    
    const result = new Uint8Array(inputBytes.length);
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = inputBytes[i] | keyBytes[i % keyBytes.length];
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`OR error: ${error.message}`);
  }
}

export function notBitwise(input, outputFormat = 'hex') {
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = ~inputBytes[i] & 0xFF;
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`NOT error: ${error.message}`);
  }
}

export function shiftLeft(input, shifts = 1, outputFormat = 'hex') {
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = (inputBytes[i] << shifts) & 0xFF;
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`Shift left error: ${error.message}`);
  }
}

export function shiftRight(input, shifts = 1, outputFormat = 'hex') {
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = inputBytes[i] >> shifts;
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`Shift right error: ${error.message}`);
  }
}

export function rotateLeft(input, shifts = 1, outputFormat = 'hex') {
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      const byte = inputBytes[i];
      result[i] = ((byte << shifts) | (byte >> (8 - shifts))) & 0xFF;
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`Rotate left error: ${error.message}`);
  }
}

export function rotateRight(input, shifts = 1, outputFormat = 'hex') {
  
  try {
    const inputBytes = new TextEncoder().encode(input);
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      const byte = inputBytes[i];
      result[i] = ((byte >> shifts) | (byte << (8 - shifts))) & 0xFF;
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`Rotate right error: ${error.message}`);
  }
}

// XOR Brute Force: all 256 single-byte keys, plus for each key length 2..max
// a key built from the best byte per position (column histograms), refined
// position by position on the decoded sample. Every candidate is then scored
// on the first XBF_SAMPLE bytes:
//   - letter frequency (English / Polish), padding runs neutral (a run of 4+
//     equal bytes adds nothing, so NUL / space padding does not decide),
//   - exact tokens: MZ + DOS stub text + "PE\0\0" at e_lfanew, file magics
//     (PK, %PDF, ELF, PNG, GIF, gzip, RTF, XML), http:// / https://,
//     common words in normal case,
//   - case penalties: words like "tHIS" / "hElLo" and mostly-uppercase words
//     (the key off by 0x20 flips the case of every letter).
// Top 10 shown with previews. Candidates with a file signature are shown
// even below the printable threshold (binary headers are not printable).
const XBF_MAX_BYTES = 1 << 20;
const XBF_SAMPLE = 1 << 14;
const XBF_PREVIEW = 200;
const xbfPrintable = b => b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126);
const XBF_PRINT = new Uint8Array(256);
// Per-byte fitness: letter frequency (max of English and Polish, percent),
// space highest, uppercase at half weight, digits / punctuation small,
// other printable tiny, non-printable negative.
const XBF_FREQ = {
  e: 12.7, t: 9.1, a: 8.9, o: 7.8, i: 8.2, n: 6.7, s: 6.3, h: 6.1, r: 6.0, d: 4.3, l: 4.0, c: 4.0, u: 2.8, m: 2.8,
  w: 4.7, f: 2.2, g: 2.0, y: 3.8, p: 3.1, b: 1.5, v: 1.0, k: 3.5, j: 2.3, x: 0.15, q: 0.1, z: 5.6,
};
const XBF_SCORE = new Float64Array(256);
for (let b = 0; b < 256; b++) {
  XBF_PRINT[b] = xbfPrintable(b) ? 1 : 0;
  const c = String.fromCharCode(b);
  const lc = c.toLowerCase();
  XBF_SCORE[b] = b === 32 ? 13
    : /[a-z]/.test(c) ? XBF_FREQ[c]
    : /[A-Z]/.test(c) ? XBF_FREQ[lc] * 0.5
    : /[.,\n]/.test(c) ? 1.5
    : /[0-9'"!?;:\-\r\t(){}[\]/=_]/.test(c) ? 0.8
    : xbfPrintable(b) ? 0.2 : -6;
}
const xbfLatin = s => Uint8Array.from(s, c => c.charCodeAt(0));
// File signatures at offset 0.
const XBF_MAGIC = [
  ['PK\x03\x04', 150], ['%PDF-', 150], ['\x7fELF', 150], ['\x89PNG\r\n\x1a\n', 200], ['GIF87a', 150], ['GIF89a', 150],
  ['\x1f\x8b\x08', 80], ['{\\rtf', 120], ['<?xml', 120], ['Rar!\x1a\x07', 150], ['7z\xbc\xaf\x27\x1c', 150],
].map(([t, w]) => ({ b: xbfLatin(t), w }));
// Exact tokens anywhere (case-sensitive), weight per hit, hits capped.
const XBF_TOKENS = [
  ['This program cannot be run in DOS mode', 400, true], ['This program must be run under Win32', 400, true],
  ['http://', 40, false], ['https://', 40, false], ['PK\x03\x04', 30, false],
].map(([t, w, sig]) => ({ b: xbfLatin(t), w, sig }));
const XBF_WORDS = new Set(('the and of to in is that for with this you it are on be was not from as by at or an have '
  + 'has will can all your our we they he she his her its but if do no yes one two new more file data user key '
  + 'password error program run mode windows system http www com org net ' // English
  + 'jest nie sie na do to ze w z i a o po od dla jak tak ale lub oraz czy co ten ta te sa byc tylko')  // Polish (ASCII)
  .split(/\s+/).filter(Boolean));
const XBF_UP = new Uint8Array(256), XBF_LO = new Uint8Array(256);
for (let b = 65; b <= 90; b++) { XBF_UP[b] = 1; XBF_LO[b + 32] = 1; }
const xbfUpper = b => XBF_UP[b] === 1;
const xbfLower = b => XBF_LO[b] === 1;

// Tokens by first byte, so one pass finds every token.
const XBF_FIRST = Array.from({ length: 256 }, () => []);
XBF_TOKENS.forEach((t) => XBF_FIRST[t.b[0]].push(t));

function xbfStartsWith(dec, pat, off = 0) {
  if (off + pat.length > dec.length) return false;
  for (let j = 0; j < pat.length; j++) if (dec[off + j] !== pat[j]) return false;
  return true;
}

// Structural bonus: file signatures and exact tokens. Returns { bonus, sig }.
function xbfStructure(dec) {
  let bonus = 0, sig = false;
  if (dec.length >= 2 && dec[0] === 0x4d && dec[1] === 0x5a) {
    bonus += 60;
    if (dec.length >= 0x40) {
      const lfa = (dec[0x3c] | (dec[0x3d] << 8) | (dec[0x3e] << 16)) + dec[0x3f] * 0x1000000;
      if (lfa >= 0x40 && lfa + 4 <= dec.length && dec[lfa] === 0x50 && dec[lfa + 1] === 0x45 && dec[lfa + 2] === 0 && dec[lfa + 3] === 0) { bonus += 300; sig = true; }
    }
  }
  for (const { b, w } of XBF_MAGIC) if (xbfStartsWith(dec, b)) { bonus += w; sig = true; }
  const hits = new Map();
  for (let i = 0; i < dec.length; i++) {
    const list = XBF_FIRST[dec[i]];
    if (!list.length) continue;
    for (const t of list) {
      if (!xbfStartsWith(dec, t.b, i)) continue;
      const c = hits.get(t) || 0;
      if (c >= 50) continue;
      hits.set(t, c + 1);
      bonus += t.w;
      if (t.sig) sig = true;
    }
  }
  return { bonus, sig };
}

// Full score of a decoded sample: run-aware letter frequency, words, case.
function xbfTextScore(dec) {
  let s = 0, p = 0, prev = -1, run = 0;
  let words = 0, upperWords = 0, upperLetters = 0, wordBonus = 0, casePenalty = 0;
  let wStart = -1;
  const n = dec.length;
  const endWord = (end) => {
    const len = end - wStart;
    if (len < 2) return;
    words++;
    const f = dec[wStart];
    let up = 0, trans = 0;
    for (let i = wStart; i < end; i++) {
      if (xbfUpper(dec[i])) up++;
      if (i > wStart && xbfUpper(dec[i]) !== xbfUpper(dec[i - 1])) trans++;
    }
    if (xbfLower(f) && xbfUpper(dec[wStart + 1])) casePenalty += 4 * len; // "tHIS"
    else if (trans > 2) casePenalty += 3 * len;                            // "hElLo"
    if (up === len) { upperWords++; upperLetters += len; }
    if (len <= 8 && (up === 0 || (up === 1 && xbfUpper(f)))) {
      let w = '';
      for (let i = wStart; i < end; i++) w += String.fromCharCode(dec[i] | 0x20);
      if (XBF_WORDS.has(w)) wordBonus += 8;
    }
  };
  for (let i = 0; i < n; i++) {
    const b = dec[i];
    if (b === prev) run++; else { prev = b; run = 1; }
    if (run <= 3) s += XBF_SCORE[b];
    p += XBF_PRINT[b];
    if (XBF_UP[b] | XBF_LO[b]) { if (wStart < 0) wStart = i; } else if (wStart >= 0) { endWord(i); wStart = -1; }
  }
  if (wStart >= 0) endWord(n);
  if (words >= 4 && upperWords > 0.6 * words) casePenalty += 1.5 * upperLetters;
  return { s: s + wordBonus - casePenalty, p };
}

function xbfDecode(bytes, key, n) {
  const out = new Uint8Array(n);
  const L = key.length;
  for (let i = 0; i < n; i++) out[i] = bytes[i] ^ key[i % L];
  return out;
}

function xbfEvaluate(bytes, key, n) {
  const dec = xbfDecode(bytes, key, n);
  const t = xbfTextScore(dec);
  const st = xbfStructure(dec);
  return { score: (t.s + st.bonus) / n, printableRatio: t.p / n, sig: st.sig };
}

function xbfHistogram(bytes, start, step) {
  const h = new Uint32Array(256);
  for (let i = start; i < bytes.length; i += step) h[bytes[i]]++;
  return h;
}

function xbfRate(hist, k) {
  let s = 0;
  for (let b = 0; b < 256; b++) { const n = hist[b]; if (n) s += n * XBF_SCORE[b ^ k]; }
  return s;
}

// Shortest period of a key ("4141" -> "41").
function xbfMinimalKey(key) {
  for (let p = 1; p < key.length; p++) {
    if (key.length % p) continue;
    let ok = true;
    for (let i = p; i < key.length && ok; i++) ok = key[i] === key[i - p];
    if (ok) return key.slice(0, p);
  }
  return key;
}

function xbfPreview(bytes, key, limit) {
  let out = '';
  const n = Math.min(bytes.length, limit);
  for (let i = 0; i < n; i++) {
    const b = bytes[i] ^ key[i % key.length];
    out += b === 10 ? '\\n' : b === 13 ? '\\r' : b === 9 ? '\t' : b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
  }
  return n < bytes.length ? `${out}...` : out;
}

export function xorBruteForce(input, maxKeyLength = 4, outputFormat = 'text', minPrintable = 0.8) {
  const all = input instanceof Uint8Array ? input : new TextEncoder().encode(String(input ?? ''));
  if (!all.length) throw new Error('Input is empty');
  let maxLen = parseInt(maxKeyLength, 10);
  if (!Number.isFinite(maxLen)) maxLen = 4;
  if (maxLen < 1) throw new Error('Max key length must be at least 1');
  maxLen = Math.min(maxLen, 8);
  let minP = Number(minPrintable);
  if (minPrintable === '' || minPrintable == null || !Number.isFinite(minP)) minP = 0.8;
  minP = Math.max(0, Math.min(1, minP));
  const bytes = all.length > XBF_MAX_BYTES ? all.subarray(0, XBF_MAX_BYTES) : all;
  const total = bytes.length;
  const n = Math.min(total, XBF_SAMPLE);

  const cands = new Map();
  const add = (keyArr) => {
    const key = xbfMinimalKey(keyArr);
    const hex = key.map(b => b.toString(16).padStart(2, '0')).join('');
    if (cands.has(hex)) return cands.get(hex);
    const c = { key, keyHex: hex, keyLength: key.length, ...xbfEvaluate(bytes, key, n) };
    cands.set(hex, c);
    return c;
  };

  // Single-byte keys: histogram pre-rank, full scoring for the best 48, their
  // 0x20 partners (case flip) and the keys that put a file signature at 0.
  const h1 = xbfHistogram(bytes.subarray(0, n), 0, 1);
  const pre = [];
  for (let k = 0; k < 256; k++) pre.push({ k, s: xbfRate(h1, k) });
  pre.sort((a, b) => b.s - a.s);
  const singles = new Set();
  for (const { k } of pre.slice(0, 48)) { singles.add(k); singles.add(k ^ 0x20); }
  for (const m of [0x4d, ...XBF_MAGIC.map(x => x.b[0])]) singles.add(bytes[0] ^ m);
  for (const k of singles) add([k]);

  const lengths = [];
  for (let L = 2; L <= maxLen; L++) {
    if (total < L * 4) break;
    lengths.push(L);
    // Best two bytes per position by column histogram (plus their 0x20 partners).
    const alts = [];
    for (let pos = 0; pos < L; pos++) {
      const h = xbfHistogram(bytes, pos, L);
      let b1 = { k: 0, s: -Infinity }, b2 = { k: 0, s: -Infinity };
      for (let k = 0; k < 256; k++) {
        const s = xbfRate(h, k);
        if (s > b1.s) { b2 = b1; b1 = { k, s }; } else if (s > b2.s) b2 = { k, s };
      }
      alts.push([...new Set([b1.k, b1.k ^ 0x20, b2.k, b2.k ^ 0x20])]);
    }
    // Coordinate refinement on the decoded sample (two passes).
    const key = alts.map(a => a[0]);
    const nr = Math.min(n, 4096);
    let best = xbfEvaluate(bytes, key, nr).score;
    for (let pass = 0; pass < 2; pass++) {
      let changed = false;
      for (let pos = 0; pos < L; pos++) {
        for (const k of alts[pos]) {
          if (k === key[pos]) continue;
          const old = key[pos];
          key[pos] = k;
          const s = xbfEvaluate(bytes, key, nr).score;
          if (s > best) { best = s; changed = true; } else key[pos] = old;
        }
      }
      if (!changed) break;
    }
    add(key.slice());
  }

  const ranked = [...cands.values()].sort((a, b) => b.score - a.score || b.printableRatio - a.printableRatio || a.keyLength - b.keyLength);
  const hits = ranked.filter(c => c.printableRatio >= minP || c.sig);
  const scored = total < all.length ? `the first ${total} of ${all.length} bytes` : `${total} bytes`;
  const tried = `Tried 256 single-byte keys${lengths.length > 1 ? ` + best key per position for lengths ${lengths[0]}-${lengths[lengths.length - 1]}` : lengths.length ? ` + best key per position for length ${lengths[0]}` : ''} on ${scored}`;
  const show = (hits.length ? hits : ranked).slice(0, 10);

  if (outputFormat === 'detailed') {
    return JSON.stringify({
      tried: { singleByteKeys: 256, keyLengths: [1, ...lengths], bytesScored: total, minPrintable: minP },
      plausible: hits.length > 0,
      results: show.map(c => ({ key: c.keyHex, keyLength: c.keyLength, printableRatio: Number(c.printableRatio.toFixed(3)), ...(c.sig ? { signature: true } : {}), preview: xbfPreview(all, c.key, XBF_PREVIEW) })),
    }, null, 2);
  }
  const line = c => `Key: ${c.keyHex} (printable ${c.printableRatio.toFixed(2)}${c.sig ? ', file signature' : ''}) -> ${xbfPreview(all, c.key, XBF_PREVIEW)}`;
  if (!hits.length) {
    const b = ranked[0];
    return [tried, `No plausible key: best printable ratio ${b.printableRatio.toFixed(2)} (key ${b.keyHex}) is below ${minP}`, 'Closest:', ...show.map(line)].join('\n');
  }
  return [tried, ...show.map(line)].join('\n');
}

function formatOutput(bytes, format) {
  switch (format) {
    case 'base64':
      return btoa(String.fromCharCode(...bytes));
    case 'text':
      return new TextDecoder().decode(bytes);
    case 'binary':
      return Array.from(bytes)
        .map(b => b.toString(2).padStart(8, '0'))
        .join(' ');
    default:
      return Array.from(bytes)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
  }
}