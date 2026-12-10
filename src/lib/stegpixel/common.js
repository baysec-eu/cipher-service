// Shared helpers for the pixel-domain and text steganography pack.
// Pure JS, browser and Node. Nothing here performs network access.

import { toBytes as binToBytes, bytesToHex, bytesToBase64, base64ToBytes } from '../binary/binUtils.js';
import pako from 'pako';
import { WORD_BANDS_EN } from '../analysis/wordlist_en.js';

export { bytesToHex, bytesToBase64, base64ToBytes, pako };

const SIMG_PREFIX = 'SIMG1:';

/** Decode an operation input string into bytes (hex, base64, data URL, SIMG1 carrier or raw text). */
export function inputBytes(input) {
  if (input instanceof Uint8Array) return input;
  const s = input == null ? '' : String(input).trim();
  if (s.startsWith(SIMG_PREFIX)) return base64ToBytes(s.slice(SIMG_PREFIX.length));
  return binToBytes(s);
}

export const latin1Dec = new TextDecoder('latin1');
export const utf8Dec = new TextDecoder('utf-8', { fatal: false });
export const utf8Enc = new TextEncoder();

export function latin1(bytes, s = 0, e = bytes.length) {
  let out = '';
  for (let i = s; i < e; i += 0x8000) out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(e, i + 0x8000)));
  return out;
}

export function utf8Strict(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; }
}

/** Binary output in the formats used across the catalogue. */
export function bytesOut(bytes, fmt = 'auto', mime = 'application/octet-stream') {
  switch (fmt) {
    case 'hex': return bytesToHex(bytes);
    case 'base64': return bytesToBase64(bytes);
    case 'dataurl': return `data:${mime};base64,${bytesToBase64(bytes)}`;
    case 'text': return utf8Dec.decode(bytes);
    case 'latin1': return latin1(bytes);
    default: {
      const t = utf8Strict(bytes);
      if (t != null && printableRatio(bytes) > 0.95) return t;
      return bytesToHex(bytes);
    }
  }
}

export const OUTPUT_OPTIONS = [
  { value: 'auto', label: 'Auto (text when printable, else hex)' },
  { value: 'hex', label: 'Hex' },
  { value: 'base64', label: 'Base64' },
  { value: 'dataurl', label: 'Data URL' },
  { value: 'text', label: 'Text (UTF-8)' },
  { value: 'latin1', label: 'Text (Latin-1)' },
];

export function hexdump(bytes, max = bytes.length) {
  const lines = [];
  const n = Math.min(max, bytes.length);
  for (let o = 0; o < n; o += 16) {
    const row = bytes.subarray(o, Math.min(n, o + 16));
    let h = '', a = '';
    for (let i = 0; i < 16; i++) {
      if (i < row.length) { h += row[i].toString(16).padStart(2, '0') + ' '; a += row[i] >= 0x20 && row[i] < 0x7f ? String.fromCharCode(row[i]) : '.'; }
      else h += '   ';
      if (i === 7) h += ' ';
    }
    lines.push(o.toString(16).padStart(8, '0') + '  ' + h + ' |' + a + '|');
  }
  return lines.join('\n');
}

export function printableRatio(bytes, s = 0, e = bytes.length) {
  if (e <= s) return 0;
  let p = 0;
  for (let i = s; i < e; i++) { const c = bytes[i]; if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) p++; }
  return p / (e - s);
}

export function u16be(b, o) { return (b[o] << 8) | b[o + 1]; }
export function u16le(b, o) { return b[o] | (b[o + 1] << 8); }
export function u32be(b, o) { return ((b[o] << 24) >>> 0) + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]); }
export function u32le(b, o) { return ((b[o + 3] << 24) >>> 0) + ((b[o + 2] << 16) | (b[o + 1] << 8) | b[o]); }
export function i32le(b, o) { return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24); }

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
export function crc32(bytes, s = 0, e = bytes.length) {
  let c = 0xffffffff;
  for (let i = s; i < e; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
export function crc32Update(c, bytes, s = 0, e = bytes.length) {
  for (let i = s; i < e; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return c;
}

export function concatBytes(arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

export function bool(v, dflt = false) {
  if (v === undefined || v === null || v === '') return dflt;
  if (typeof v === 'boolean') return v;
  const s = String(v).toLowerCase();
  return s === 'true' || s === '1' || s === 'yes' || s === 'on';
}
export function int(v, dflt) {
  if (v === undefined || v === null || v === '') return dflt;
  const n = parseInt(String(v), 10);
  return Number.isFinite(n) ? n : dflt;
}
export function num(v, dflt) {
  if (v === undefined || v === null || v === '') return dflt;
  const n = Number(v);
  return Number.isFinite(n) ? n : dflt;
}

export function errMsg(e) { return e && e.message ? e.message : String(e); }

export function title(t) { return t + '\n' + '='.repeat(t.length); }

/** Inflate a zlib stream; returns { data, consumed, ok, error } and reports bytes left after the stream end. */
export function inflateZlib(bytes, maxOut = 0) {
  const inf = new pako.Inflate();
  let out = [];
  let total = 0;
  inf.onData = (chunk) => { out.push(chunk); total += chunk.length; };
  try {
    inf.push(bytes, true);
  } catch (e) {
    return { data: concatBytes(out), consumed: 0, ok: false, error: errMsg(e) };
  }
  const data = concatBytes(out);
  const strm = inf.strm;
  const consumed = strm ? strm.next_in : bytes.length;
  const ok = inf.err === 0 && inf.ended;
  return { data, consumed, ok, ended: !!inf.ended, error: inf.err ? (inf.msg || 'inflate error ' + inf.err) : (inf.ended ? null : 'stream truncated'), maxHit: maxOut > 0 && total > maxOut };
}

/** Parse a password list text: one per line, empty line kept only once as "" candidate when includeEmpty. */
export function parseWordlist(text, includeEmpty = true) {
  const words = String(text == null ? '' : text).split(/\r?\n/);
  const out = [];
  const seen = new Set();
  if (includeEmpty) { out.push(''); seen.add(''); }
  for (const w of words) { if (!seen.has(w) && w !== '') { seen.add(w); out.push(w); } }
  return out;
}

/** Yield to the event loop between chunks (works in browser workers and Node). */
export function yieldTick() { return new Promise((r) => setTimeout(r, 0)); }

/**
 * Run tryFn(word) over a wordlist in chunks. Options: chunkSize, onProgress({done,total,found}), signal (AbortSignal-like {aborted}).
 * Stops at the first non-null result unless options.all is set.
 */
export async function chunkedAttempts(words, tryFn, options = {}) {
  const chunk = Math.max(1, options.chunkSize || 64);
  const found = [];
  const implausible = [];
  let done = 0;
  for (let i = 0; i < words.length; i += chunk) {
    if (options.signal && options.signal.aborted) return { found, implausible, done, total: words.length, cancelled: true };
    const end = Math.min(words.length, i + chunk);
    for (let j = i; j < end; j++) {
      let r = null;
      try { r = await tryFn(words[j]); } catch { r = null; }
      done++;
      if (r && r.implausible) { implausible.push({ password: words[j], why: r.why, data: r.data }); r = null; }
      if (r != null) { found.push({ password: words[j], result: r }); if (!options.all) { options.onProgress && options.onProgress({ done, total: words.length, found: found.length }); return { found, implausible, done, total: words.length, cancelled: false }; } }
    }
    options.onProgress && options.onProgress({ done, total: words.length, found: found.length });
    if (end < words.length) await yieldTick();
  }
  return { found, implausible, done, total: words.length, cancelled: false };
}

// ---------------------------------------------------------------------------
// Result scoring shared by sweeps
// ---------------------------------------------------------------------------

const MAGICS = [
  ['PNG image', [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
  ['JPEG image', [0xff, 0xd8, 0xff]],
  ['GIF image', [0x47, 0x49, 0x46, 0x38]],
  ['ZIP archive', [0x50, 0x4b, 0x03, 0x04]],
  ['PDF document', [0x25, 0x50, 0x44, 0x46, 0x2d]],
  ['gzip data', [0x1f, 0x8b, 0x08]],
  ['bzip2 data', [0x42, 0x5a, 0x68]],
  ['7-zip archive', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
  ['RAR archive', [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]],
  ['ELF executable', [0x7f, 0x45, 0x4c, 0x46]],
  ['BMP image', [0x42, 0x4d]],
  ['xz data', [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ['zstd data', [0x28, 0xb5, 0x2f, 0xfd]],
  ['OGG container', [0x4f, 0x67, 0x67, 0x53]],
  ['RIFF container', [0x52, 0x49, 0x46, 0x46]],
  ['MP3 with ID3', [0x49, 0x44, 0x33]],
  ['PE executable (MZ)', [0x4d, 0x5a]],
  ['OpenStego header', [0x4f, 0x50, 0x45, 0x4e, 0x53, 0x54, 0x45, 0x47, 0x4f]],
  ['stegv3 header', [0x73, 0x74, 0x65, 0x67, 0x76, 0x33]],
  ['PGP armored', [0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x42, 0x45, 0x47, 0x49, 0x4e]],
];

export function detectMagic(b, off = 0) {
  for (const [name, sig] of MAGICS) {
    if (off + sig.length > b.length) continue;
    let ok = true;
    for (let i = 0; i < sig.length; i++) if (b[off + i] !== sig[i]) { ok = false; break; }
    if (ok) return name;
  }
  return null;
}

// Letter frequencies (percent) for English and Polish (Polish letters folded to base for scoring).
const EN_FREQ = { a: 8.17, b: 1.49, c: 2.78, d: 4.25, e: 12.7, f: 2.23, g: 2.02, h: 6.09, i: 6.97, j: 0.15, k: 0.77, l: 4.03, m: 2.41, n: 6.75, o: 7.51, p: 1.93, q: 0.1, r: 5.99, s: 6.33, t: 9.06, u: 2.76, v: 0.98, w: 2.36, x: 0.15, y: 1.97, z: 0.07 };
const PL_FREQ = { a: 9.9, b: 1.47, c: 4.36, d: 3.25, e: 8.77, f: 0.3, g: 1.42, h: 1.08, i: 8.21, j: 2.28, k: 3.51, l: 3.92, m: 2.8, n: 5.72, o: 8.6, p: 3.13, q: 0.01, r: 4.69, s: 4.98, t: 3.98, u: 2.5, v: 0.04, w: 4.65, x: 0.02, y: 3.76, z: 6.53 };
const PL_FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };

/** Text likelihood 0..1 (best of English / Polish), from letter frequency fit, space ratio and vowel share. */
export function textLikelihood(str) {
  const s = String(str).toLowerCase();
  const counts = Object.create(null);
  let letters = 0, spaces = 0, total = 0, plDiacritics = 0;
  for (const ch0 of s) {
    total++;
    let ch = ch0;
    if (PL_FOLD[ch]) { ch = PL_FOLD[ch]; plDiacritics++; }
    if (ch >= 'a' && ch <= 'z') { counts[ch] = (counts[ch] || 0) + 1; letters++; }
    else if (ch === ' ') spaces++;
  }
  if (total < 4 || letters < 3) return { score: 0, lang: null };
  const fit = (freq) => {
    let d = 0;
    for (const k in freq) { const o = (counts[k] || 0) / letters * 100; d += Math.abs(o - freq[k]); }
    return Math.max(0, 1 - d / 120);
  };
  const en = fit(EN_FREQ), pl = fit(PL_FREQ) + Math.min(0.1, plDiacritics / letters);
  const letterShare = letters / total;
  const spaceShare = spaces / total;
  const spaceFit = spaces === 0 ? (total < 12 ? 0.6 : 0.3) : Math.max(0, 1 - Math.abs(spaceShare - 0.16) * 5);
  const base = Math.max(en, pl);
  const score = Math.max(0, Math.min(1, base * 0.6 + letterShare * 0.25 + spaceFit * 0.15));
  return { score, lang: en >= pl ? 'en' : 'pl' };
}

/** Try to validate the data as zlib/PNG/ZIP/gzip by parsing; returns description or null. */
export function verifyContainer(b, off = 0) {
  const n = b.length - off;
  if (n < 4) return null;
  const v = b.subarray(off);
  // zlib header check: CMF/FLG
  if ((v[0] & 0x0f) === 8 && (v[0] >> 4) <= 7 && ((v[0] << 8) | v[1]) % 31 === 0) {
    const r = inflateZlib(v);
    if (r.data.length >= 4) return { kind: 'zlib', detail: `zlib stream inflates to ${r.data.length} bytes${r.ok ? '' : ' (truncated stream)'}`, data: r.data, valid: r.ok };
  }
  if (v[0] === 0x89 && v[1] === 0x50 && v[2] === 0x4e && v[3] === 0x47 && n >= 33) {
    const okIhdr = u32be(v, 8) === 13 && latin1(v, 12, 16) === 'IHDR' && crc32(v, 12, 29) === u32be(v, 29);
    return { kind: 'png', detail: okIhdr ? `PNG with valid IHDR CRC, ${u32be(v, 16)}x${u32be(v, 20)}` : 'PNG signature but IHDR CRC invalid', valid: okIhdr };
  }
  if (v[0] === 0x50 && v[1] === 0x4b && v[2] === 3 && v[3] === 4 && n >= 30) {
    const nameLen = u16le(v, 26), extraLen = u16le(v, 28), method = u16le(v, 8);
    const nameOk = 30 + nameLen <= n && nameLen > 0 && nameLen < 512;
    const name = nameOk ? latin1(v, 30, 30 + nameLen) : '';
    const valid = nameOk && (method === 0 || method === 8 || method === 12 || method === 14 || method === 99) && /^[\x20-\x7e]+$/.test(name);
    return { kind: 'zip', detail: valid ? `ZIP local header, first entry "${name}", method ${method}` : 'ZIP signature with implausible local header', valid, extraLen };
  }
  if (v[0] === 0x1f && v[1] === 0x8b && v[2] === 8) {
    try { const d = pako.ungzip(v); return { kind: 'gzip', detail: `gzip inflates to ${d.length} bytes`, data: d, valid: true }; } catch { return { kind: 'gzip', detail: 'gzip header, stream does not inflate (may be truncated)', valid: false }; }
  }
  return null;
}

// Common Polish words (the full Polish pack loads asynchronously in the app; this short list keeps scoring synchronous).
const PL_WORDS = new Set(('i w z na nie sie się to jest do że ze o a jak co ale po tak od za czy jego jej ich dla był była było być może już tylko przez przy pod nad bez też jeszcze kiedy gdy który która które tego tym ten ta te są mam ma mi mnie ja ty my wy on ona ono oni one go jako oraz bardzo teraz tutaj tam gdzie dlaczego więc lub albo bo coś nic wszystko każdy dzień rok czas człowiek ludzie dom praca życie świat słowo flaga hasło tajne wiadomość ukryty ukryta ukryte witaj cześć dobry dobrze proszę dziękuję').split(/\s+/));
let EN_WORDS = null;
/** Optional: supply the English word list (array or Set of lowercase words) used for language evidence. */
export function setEnglishWords(words) { EN_WORDS = words instanceof Set ? words : new Set(words); }
const EN_CORE = new Set('the of and to in a is that it was for on are as with his they at be this from have or by one had not but what all were when we there can an your which their said if do will each about how up out them then she many some so these would other into has more her two like him see time could no make than first been its who now people my made over did down only way find use may water long little very after words called just where most know get through back much go good new write our me man too any day same right look think also around another came come work three word must because does part even place well such here take why help put different away again off went old number great tell men say small every found still between name should home big give air line set own under read last never us left end along while might next sound below saw something thought both few those always show large often together asked house world going want school important until form food keep children feet land side without boy once animal life enough took four head above kind began almost live page got earth need far hand high year mother light country father let night picture being study second soon story since white ever paper hard near sentence better best across during today however sure knew try told young sun thing whole hear example heard several change answer room against top turned learn point city play toward five himself usually money seen car morning body upon family later turn move face door cut done group true leave color red friends easy hidden secret flag message password key text data file hello world quick brown fox jumps lazy dog test payload find hide here this congratulations'.split(' '));

function isPrintableByte(c) { return (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13; }

/** Degeneracy of a buffer: single repeated byte, short period, constant-step ramp, or few distinct 4-grams. */
export function degeneracy(b) {
  const n = b.length;
  if (n < 8) return { degenerate: false };
  const distinct = new Set(b).size;
  if (distinct <= 2) return { degenerate: true, why: `only ${distinct} distinct byte value(s)` };
  for (let p = 1; p <= Math.min(8, n >> 2); p++) {
    let m = 0; for (let i = p; i < n; i++) if (b[i] === b[i - p]) m++;
    if (m / (n - p) >= 0.85) return { degenerate: true, why: `repeats with period ${p}` };
  }
  const d = new Map(); for (let i = 1; i < n; i++) { const k = (b[i] - b[i - 1]) & 255; d.set(k, (d.get(k) || 0) + 1); }
  const topStep = Math.max(...d.values()) / (n - 1);
  if (topStep >= 0.6) return { degenerate: true, why: 'monotone ramp (constant byte step)' };
  if (n >= 32) {
    const g = new Set(); for (let i = 0; i + 4 <= n; i++) g.add(b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24));
    if (g.size / (n - 3) < 0.2) return { degenerate: true, why: `repetitive (${g.size} distinct 4-grams in ${n - 3})` };
  }
  return { degenerate: false, distinct };
}

/**
 * Language evidence for a printable string: dictionary hit rate over word tokens (English list, common Polish words)
 * and a vowel-structure fallback. Returns { isText, score 0..1, lang, hits, tokens }.
 */
export function languageEvidence(str) {
  const s = String(str);
  const tokens = s.toLowerCase().split(/[^\p{L}']+/u).filter((t) => t.length >= 2);
  const words = s.split(/\s+/).filter(Boolean);
  if (tokens.length < 2) return { isText: false, score: 0, tokens: tokens.length };
  let en = 0, pl = 0;
  if (!EN_WORDS) { EN_WORDS = new Set(); for (const [, w] of WORD_BANDS_EN) for (const x of w.split(' ')) EN_WORDS.add(x.toLowerCase()); }
  for (const t of tokens) { if (EN_CORE.has(t) || (t.length >= 3 && EN_WORDS.has(t))) en++; if (PL_WORDS.has(t)) pl++; }
  const best = Math.max(en, pl);
  const rate = best / tokens.length;
  // vowel structure: most tokens contain a vowel, sane length, spaces present between letter groups
  let vowelTok = 0, lenSum = 0;
  for (const t of tokens) { if (/[aeiouyąęó]/.test(t)) vowelTok++; lenSum += t.length; }
  const avgLen = lenSum / tokens.length;
  const spaces = (s.match(/ /g) || []).length / s.length;
  const letters = (s.match(/\p{L}/gu) || []).length / s.length;
  const structural = tokens.length >= 4 && vowelTok / tokens.length >= 0.85 && avgLen >= 2.5 && avgLen <= 9 && spaces >= 0.08 && spaces <= 0.3 && letters >= 0.6;
  const dict = best >= 3 && rate >= 0.5;
  const score = Math.min(1, rate);
  return { isText: dict || (structural && best >= 3 && rate >= 0.3), score, rate, lang: en >= pl ? 'en' : 'pl', hits: best, tokens: tokens.length, structural, words: words.length };
}

function ensureEnWords() { if (!EN_WORDS) { EN_WORDS = new Set(); for (const [, w] of WORD_BANDS_EN) for (const x of w.split(' ')) EN_WORDS.add(x.toLowerCase()); } return EN_WORDS; }

/**
 * Dictionary coverage of a string WITHOUT spaces (acrostics, Bacon output): best segmentation into words of
 * 3..14 letters (English list, common Polish words, CTF words); returns { coverage 0..1, words[], letters }.
 */
export function segmentCoverage(str) {
  const s = String(str).toLowerCase().replace(/[^a-ząćęłńóśźż]/g, '');
  const n = s.length;
  if (n < 3) return { coverage: 0, words: [], letters: n };
  const en = ensureEnWords();
  const isWord = (w) => (w.length >= 3 && (en.has(w) || EN_CORE.has(w) || PL_WORDS.has(w) || CTF_WORDS.has(w)));
  const best = new Float64Array(n + 1), from = new Int32Array(n + 1).fill(-1);
  for (let i = 1; i <= n; i++) {
    best[i] = best[i - 1]; from[i] = -1;
    for (let j = Math.max(0, i - 14); j <= i - 3; j++) {
      const w = s.slice(j, i);
      if (isWord(w)) { const v = best[j] + (w.length >= 4 ? w.length : w.length * 0.6); if (v > best[i]) { best[i] = v; from[i] = j; } }
    }
  }
  const words = [];
  for (let i = n; i > 0;) { if (from[i] >= 0) { words.unshift(s.slice(from[i], i)); i = from[i]; } else i--; }
  return { coverage: best[n] / n, words, letters: n };
}
const CTF_WORDS = new Set('flag ctf key secret hidden password pass admin root hack hacker stego cipher crypto code baysec answer solve solution winner'.split(' '));

function lengthFieldMatch(b) {
  const runFrom = (k) => { let e = k; while (e < b.length && isPrintableByte(b[e])) e++; return e - k; };
  const wordy = (k, L) => {
    const t = latin1(b, k, k + L);
    const letters = (t.match(/[A-Za-z]/g) || []).length;
    const vowels = (t.match(/[aeiouyAEIOUY]/g) || []).length;
    const spaces = (t.match(/ /g) || []).length / L;
    return letters / L >= 0.65 && vowels / Math.max(1, letters) >= 0.28 && vowels / Math.max(1, letters) <= 0.6 && spaces >= 0.04 && spaces <= 0.3 && !degeneracy(b.subarray(k, k + L)).degenerate;
  };
  const utfWordy = (k, L) => {
    if (k + L > b.length) return false;
    const t = utf8Strict(b.subarray(k, k + L));
    if (t == null || !/[\u0080-\uffff]/.test(t)) return false;
    let bad = 0, letters = 0, n = 0, sp = 0;
    for (const ch of t) { n++; const cp = ch.codePointAt(0); if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) bad++; if (/\p{L}/u.test(ch)) letters++; if (ch === ' ') sp++; }
    return bad === 0 && letters / n >= 0.5 && sp >= 1;
  };
  const m = /^([1-9]\d{0,8}):/.exec(latin1(b, 0, Math.min(b.length, 12)));
  if (m) {
    const L = parseInt(m[1], 10), k = m[0].length, run = runFrom(k);
    if (L >= 8 && run >= L && run - L <= 8 && wordy(k, L)) return `decimal length prefix "${m[1]}:" matches the ${L}-byte text after it`;
    if (L >= 8 && utfWordy(k, L)) return `decimal length prefix "${m[1]}:" matches the ${L}-byte UTF-8 text after it`;
  }
  for (let n = 2; n <= 8 && n < b.length; n++) {
    let be = 0, le = 0;
    for (let i = 0; i < n; i++) { be = be * 256 + b[i]; le += b[i] * 2 ** (8 * i); }
    for (const [v, kind] of [[be, 'big'], [le, 'little']]) if (v >= 10 && v <= 4096 && utfWordy(n, v)) return `${n}-byte ${kind}-endian length ${v} matches the UTF-8 text after it`;
    const run = runFrom(n);
    if (run < 8) continue;
    for (const [v, kind] of [[be, 'big'], [le, 'little']]) if (v >= 10 && run >= v && run - v <= 8 && wordy(n, v)) return `${n}-byte ${kind}-endian length ${v} matches the printable payload after it`;
  }
  return null;
}

const FLAG_RE = /(?<![A-Za-z0-9_])(?:flag|ctf|key|secret|htb|thm|pico[a-z]*|[a-z]{2,10}ctf|[A-Z][A-Z0-9]{1,9})\{[A-Za-z0-9_\-!?.@#$%&*+=:;, ]{3,120}\}/i;

/**
 * Score an extracted byte buffer. Positive evidence only from: file magic confirmed by parsing, valid zlib/gzip,
 * known tool headers, flag-like patterns, and text with real-word evidence. Printable-but-meaningless and
 * degenerate (repeated, periodic, ramp) output scores near zero.
 */
export function scoreBytes(b) {
  const labels = [];
  let score = 0;
  if (!b || b.length === 0) return { score: 0, labels: ['empty'] };
  // printable run near the start (allow a short binary length prefix); language evidence is judged first so that
  // repeated real text is never discarded as "degenerate"
  let best = { off: 0, len: 0 };
  for (let off = 0; off <= Math.min(8, b.length - 1); off++) {
    let e = off; while (e < b.length && isPrintableByte(b[e])) e++;
    if (e - off > best.len) best = { off, len: e - off };
  }
  const runText = best.len >= 6 ? latin1(b, best.off, best.off + best.len) : '';
  let ev = runText ? languageEvidence(runText) : { isText: false };
  let utf = null;
  if (!ev.isText) { const u = utf8Strict(b); if (u && /[\u0080-￿]/.test(u)) { const e2 = languageEvidence(u); if (e2.isText) { ev = e2; utf = u; } } }
  const asText = latin1(b, 0, Math.min(b.length, 4096));
  const flag = FLAG_RE.exec(asText);
  const flagBody = flag ? flag[0].slice(flag[0].indexOf('{') + 1, -1) : '';
  const flagPrefix = flag ? flag[0].slice(0, flag[0].indexOf('{')) : '';
  const knownPrefix = /^(flag|ctf|key|secret|htb|thm|pico\w*|[a-z]{2,10}ctf)$/i.test(flagPrefix);
  const upperPrefix = /^[A-Z][A-Z0-9]{1,9}$/.test(flagPrefix);
  const bodyOk = /^[A-Za-z0-9_\-!@#$%&*+.,]{5,}$/.test(flagBody) && (flagBody.match(/[A-Za-z]/g) || []).length / flagBody.length >= 0.5;
  const flagOk = flag && bodyOk && (knownPrefix ? /[_\d]/.test(flagBody) || flagBody.length >= 8 : upperPrefix && /_/.test(flagBody)) && !degeneracy(utf8Enc.encode(flag[0])).degenerate;
  if (!ev.isText && !flagOk) {
    const deg = degeneracy(b);
    if (deg.degenerate) return { score: 0, labels: ['degenerate: ' + deg.why], degenerate: true };
  }
  const magic = detectMagic(b, 0);
  const cont = verifyContainer(b, 0);
  if (magic) {
    if (magic === 'OpenStego header' || magic === 'stegv3 header') { labels.push('tool header: ' + magic); score += 90; }
    else if (cont && cont.valid) { labels.push('magic: ' + magic + ', ' + cont.detail); score += 85; }
    else if (cont) { labels.push('magic: ' + magic + ' (' + cont.detail + ')'); score += 5; }
    else if (!['BMP image', 'PE executable (MZ)', 'MP3 with ID3', 'bzip2 data', 'JPEG image'].includes(magic)) { labels.push('magic only: ' + magic); score += 10; }
    else if (magic === 'JPEG image' && b.length > 4 && b[3] >= 0xe0 && b[3] <= 0xef) { labels.push('JPEG with APPn marker'); score += 40; }
  } else if (cont && cont.valid) { labels.push(cont.detail); score += 70; }
  const os = asText.indexOf('OPENSTEGO');
  if (os > 0) { labels.push('OPENSTEGO marker at ' + os); score += 70; }
  if (flagOk) { labels.push('flag-like pattern ' + JSON.stringify(flag[0].slice(0, 60))); score += 60; }
  const lf = lengthFieldMatch(b);
  if (lf) { labels.push(lf); score += 55; }
  let text = null;
  if (ev.isText) {
    const t = utf || runText;
    labels.push(`${utf ? 'UTF-8 text' : 'text'}${!utf && best.off ? ' at offset ' + best.off : ''} (${ev.hits}/${ev.tokens} dictionary words, ${ev.lang})`);
    score += 35 + Math.round(40 * ev.rate) + Math.min(25, ev.hits);
    text = t;
    const m = /^(\d{1,9}):/.exec(t);
    if (m && best.off === 0 && !lf) { labels.push(`length prefix "${m[1]}:" followed by text`); score += 15; }
  } else if (best.len >= 6) {
    const runDeg = degeneracy(b.subarray(best.off, best.off + best.len));
    const t = runText;
    if (!runDeg.degenerate && best.len >= 24 && /^[A-Za-z0-9+/]+={0,2}$/.test(t) && entropyOf(utf8Enc.encode(t)) > 4.2 && /[a-z]/.test(t) && /[A-Z]/.test(t) && /\d/.test(t)) { labels.push(`base64-looking run of ${best.len}`); score += 25; text = t; }
    else if (!runDeg.degenerate && best.len >= 32 && /^[0-9a-f]+$/i.test(t) && new Set(t.toLowerCase()).size >= 12) { labels.push(`hex-looking run of ${best.len}`); score += 25; text = t; }
    else labels.push(`printable run of ${best.len} without language evidence`);
  }
  return { score, labels, text };
}

/** Plaintext plausibility for password-based decoders: recognised file magic/valid container, or clean text. */
export function plausiblePlaintext(d) {
  if (!d || !d.length) return { ok: false, why: 'empty' };
  const c = verifyContainer(d, 0);
  if (c && c.valid) return { ok: true, why: c.detail };
  const mg = detectMagic(d, 0);
  if (mg && !['BMP image', 'PE executable (MZ)', 'MP3 with ID3'].includes(mg) && d.length >= 16) return { ok: true, why: 'magic: ' + mg };
  const u = utf8Strict(d);
  if (u != null) {
    let bad = 0, n = 0;
    for (const ch of u) { n++; const cp = ch.codePointAt(0); if ((cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) || cp === 0x7f || (cp >= 0x80 && cp < 0xa0) || cp === 0xfffd) bad++; }
    if (n >= 1 && bad / n <= 0.05 && (n >= 4 || /^[\x20-\x7e]+$/.test(u))) return { ok: true, why: 'clean text' };
  }
  return { ok: false, why: 'binary data without a recognised structure' };
}

/** Shannon entropy in bits per byte. */
export function entropyOf(b) {
  if (!b.length) return 0;
  const f = new Uint32Array(256);
  for (let i = 0; i < b.length; i++) f[b[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (f[i]) { const p = f[i] / b.length; h -= p * Math.log2(p); }
  return h;
}

/** Display helper: quoted preview of bytes as text with escapes. */
export function preview(b, max = 96) {
  let s = '';
  const n = Math.min(b.length, max);
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c >= 0x20 && c < 0x7f && c !== 0x22 && c !== 0x5c) s += String.fromCharCode(c);
    else if (c === 10) s += '\\n'; else if (c === 13) s += '\\r'; else if (c === 9) s += '\\t';
    else s += '\\x' + c.toString(16).padStart(2, '0');
  }
  return '"' + s + '"' + (b.length > max ? ` (+${b.length - max} more bytes, full data via extract)` : '');
}
