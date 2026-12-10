/**
 * Text code pages: decode / encode with any legacy encoding, brute-force the
 * encoding of unknown bytes and repair mojibake (text decoded with the wrong
 * code page one or more times).
 *
 * Decoding uses the platform TextDecoder where it supports the label and the
 * embedded tables in codepageTables.js otherwise (EBCDIC, DOS code pages, true
 * ISO-8859-1/-9, ISO-8859-16 where the runtime lacks it). Encoding tables are
 * built lazily at first use by decoding every byte value / byte sequence.
 */

import { toBytes, bytesToBase64 } from '../binary/binUtils.js';
import { SBCS_TABLES as RAW_TABLES } from './codepageTables.js';

// Code page 1047: the generated table follows the z/OS Unix services convention (0x15 = LF,
// 0x25 = NEL). The canonical IBM table maps 0x15 = NEL (U+0085) and 0x25 = LF; it is the default.
const SBCS_TABLES = { ...RAW_TABLES };
{
  const u = RAW_TABLES.ibm1047;
  SBCS_TABLES['ibm1047-unix'] = u;
  SBCS_TABLES.ibm1047 = u.slice(0, 0x15) + u[0x25] + u.slice(0x16, 0x25) + u[0x15] + u.slice(0x26);
}
import { languageScore, scriptOf as langScriptOf } from './langModel.js';

// ---------------------------------------------------------------------------
// encoding registry
// ---------------------------------------------------------------------------
// kind: sbcs (single byte), dbcs (multi byte via TextDecoder), utf8, utf16le, utf16be, utf7, iso2022jp
export const ENCODINGS = [
  { id: 'utf-8', label: 'UTF-8', kind: 'utf8', group: 'Unicode' },
  { id: 'utf-16le', label: 'UTF-16LE', kind: 'utf16le', group: 'Unicode' },
  { id: 'utf-16be', label: 'UTF-16BE', kind: 'utf16be', group: 'Unicode' },
  { id: 'utf-7', label: 'UTF-7', kind: 'utf7', group: 'Unicode' },
  { id: 'windows-1250', label: 'Windows-1250 (Central European)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1251', label: 'Windows-1251 (Cyrillic)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1252', label: 'Windows-1252 (Western)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1253', label: 'Windows-1253 (Greek)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1254', label: 'Windows-1254 (Turkish)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1255', label: 'Windows-1255 (Hebrew)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1256', label: 'Windows-1256 (Arabic)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1257', label: 'Windows-1257 (Baltic)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-1258', label: 'Windows-1258 (Vietnamese)', kind: 'sbcs', group: 'Windows' },
  { id: 'windows-874', label: 'Windows-874 (Thai)', kind: 'sbcs', group: 'Windows' },
  { id: 'iso-8859-1', label: 'ISO-8859-1 (Latin-1, strict)', kind: 'sbcs', group: 'ISO', table: 'iso-8859-1' },
  { id: 'iso-8859-2', label: 'ISO-8859-2 (Latin-2)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-3', label: 'ISO-8859-3 (Latin-3)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-4', label: 'ISO-8859-4 (Latin-4)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-5', label: 'ISO-8859-5 (Cyrillic)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-6', label: 'ISO-8859-6 (Arabic)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-7', label: 'ISO-8859-7 (Greek)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-8', label: 'ISO-8859-8 (Hebrew, visual)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-8-i', label: 'ISO-8859-8-I (Hebrew, logical)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-9', label: 'ISO-8859-9 (Latin-5, strict)', kind: 'sbcs', group: 'ISO', table: 'iso-8859-9' },
  { id: 'iso-8859-10', label: 'ISO-8859-10 (Latin-6)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-13', label: 'ISO-8859-13 (Latin-7)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-14', label: 'ISO-8859-14 (Latin-8)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-15', label: 'ISO-8859-15 (Latin-9)', kind: 'sbcs', group: 'ISO' },
  { id: 'iso-8859-16', label: 'ISO-8859-16 (Latin-10)', kind: 'sbcs', group: 'ISO', fallback: 'iso-8859-16' },
  { id: 'koi8-r', label: 'KOI8-R', kind: 'sbcs', group: 'Cyrillic' },
  { id: 'koi8-u', label: 'KOI8-U (WHATWG: 0xAE/0xBE = \u045e/\u040e as in KOI8-RU)', kind: 'sbcs', group: 'Cyrillic' },
  { id: 'ibm866', label: 'IBM866 (DOS Cyrillic)', kind: 'sbcs', group: 'Cyrillic' },
  { id: 'x-mac-cyrillic', label: 'Mac Cyrillic', kind: 'sbcs', group: 'Cyrillic' },
  { id: 'macintosh', label: 'Mac Roman', kind: 'sbcs', group: 'Mac' },
  { id: 'cp437', label: 'CP437 (DOS US)', kind: 'sbcs', group: 'DOS', table: 'cp437' },
  { id: 'cp850', label: 'CP850 (DOS Latin-1)', kind: 'sbcs', group: 'DOS', table: 'cp850' },
  { id: 'cp852', label: 'CP852 (DOS Latin-2)', kind: 'sbcs', group: 'DOS', table: 'cp852' },
  { id: 'ibm037', label: 'EBCDIC 037 (US/Canada)', kind: 'sbcs', group: 'EBCDIC', table: 'ibm037' },
  { id: 'ibm500', label: 'EBCDIC 500 (International)', kind: 'sbcs', group: 'EBCDIC', table: 'ibm500' },
  { id: 'ibm1047', label: 'EBCDIC 1047 (canonical: 0x15 = NEL, 0x25 = LF)', kind: 'sbcs', group: 'EBCDIC', table: 'ibm1047' },
  { id: 'ibm1047-unix', label: 'EBCDIC 1047 (z/OS Unix services: 0x15 = LF, 0x25 = NEL)', kind: 'sbcs', group: 'EBCDIC', table: 'ibm1047-unix' },
  { id: 'ibm1140', label: 'EBCDIC 1140 (037 + euro)', kind: 'sbcs', group: 'EBCDIC', table: 'ibm1140' },
  { id: 'shift_jis', label: 'Shift_JIS', kind: 'dbcs', group: 'CJK' },
  { id: 'euc-jp', label: 'EUC-JP', kind: 'dbcs', group: 'CJK' },
  { id: 'iso-2022-jp', label: 'ISO-2022-JP', kind: 'iso2022jp', group: 'CJK' },
  { id: 'gbk', label: 'GBK', kind: 'dbcs', group: 'CJK' },
  { id: 'gb18030', label: 'GB18030', kind: 'dbcs', group: 'CJK' },
  { id: 'big5', label: 'Big5', kind: 'dbcs', group: 'CJK' },
  { id: 'euc-kr', label: 'EUC-KR (UHC)', kind: 'dbcs', group: 'CJK' },
];
const BY_ID = new Map(ENCODINGS.map((e) => [e.id, e]));
const ALIASES = {
  utf8: 'utf-8', latin1: 'iso-8859-1', 'latin-1': 'iso-8859-1', latin2: 'iso-8859-2', cp1250: 'windows-1250', cp1251: 'windows-1251',
  cp1252: 'windows-1252', cp1253: 'windows-1253', cp1254: 'windows-1254', cp1255: 'windows-1255', cp1256: 'windows-1256', cp1257: 'windows-1257',
  cp1258: 'windows-1258', cp874: 'windows-874', cp866: 'ibm866', sjis: 'shift_jis', 'shift-jis': 'shift_jis', cp932: 'shift_jis',
  cp936: 'gbk', cp949: 'euc-kr', cp950: 'big5', cp037: 'ibm037', cp500: 'ibm500', cp1047: 'ibm1047', cp1140: 'ibm1140', ebcdic: 'ibm037',
  utf16le: 'utf-16le', utf16be: 'utf-16be', utf7: 'utf-7', mac: 'macintosh', 'mac-roman': 'macintosh', ibm437: 'cp437', ibm850: 'cp850', ibm852: 'cp852',
};
export function resolveEncoding(name) {
  const k = String(name || '').trim().toLowerCase();
  return BY_ID.get(k) || BY_ID.get(ALIASES[k]) || null;
}

// ---------------------------------------------------------------------------
// decoding
// ---------------------------------------------------------------------------
const decoderCache = new Map();
function platformDecoder(label) {
  if (decoderCache.has(label)) return decoderCache.get(label);
  let d = null;
  try { if (typeof TextDecoder !== 'undefined') d = new TextDecoder(label); } catch { d = null; }
  decoderCache.set(label, d);
  return d;
}
// Some runtimes decode windows-1252 as ISO-8859-1 (0x80 -> U+0080 instead of the euro sign).
let w1252Broken = null;
function windows1252Broken() {
  if (w1252Broken === null) {
    const d = platformDecoder('windows-1252');
    w1252Broken = !d || new TextDecoder('windows-1252').decode(Uint8Array.from([0x80, 0x9f])) !== '\u20ac\u0178';
  }
  return w1252Broken;
}
function tableFor(enc) {
  if (enc.table) return SBCS_TABLES[enc.table];
  if (enc.fallback && !platformDecoder(enc.id)) return SBCS_TABLES[enc.fallback];
  if (enc.id === 'windows-1252' && windows1252Broken()) return SBCS_TABLES['windows-1252'];
  return null;
}
/**
 * Known gaps of some runtimes' decoders (Node's ICU in particular). Returns a note or ''.
 */
export function runtimeLimitation(encId) {
  const probe = (label, bytes, want) => { try { return new TextDecoder(label).decode(Uint8Array.from(bytes)) === want; } catch { return false; } };
  if (encId === 'euc-kr' && !probe('euc-kr', [0x8c, 0x63], '\ub620')) return 'this runtime\'s EUC-KR decoder lacks the UHC (CP949) extension: 8822 Hangul syllables outside KS X 1001 decode as U+FFFD; browsers support them';
  if (encId === 'big5' && !probe('big5', [0x87, 0x40], '\u43f0')) return 'this runtime\'s Big5 decoder lacks the HKSCS extension rows (lead bytes 0x87-0xA0); browsers support them';
  if (encId === 'iso-8859-16' && !platformDecoder('iso-8859-16')) return 'ISO-8859-16 decoded with the built-in table (runtime decoder unavailable)';
  return '';
}

/** True when this runtime can decode the encoding. */
export function encodingAvailable(enc) {
  if (!enc) return false;
  if (['utf8', 'utf16le', 'utf16be', 'utf7'].includes(enc.kind)) return true;
  if (tableFor(enc)) return true;
  return !!platformDecoder(enc.id);
}

function decodeUtf16(bytes, le) {
  let s = '';
  const n = bytes.length - (bytes.length % 2);
  const chunk = [];
  for (let i = 0; i < n; i += 2) {
    chunk.push(le ? bytes[i] | (bytes[i + 1] << 8) : (bytes[i] << 8) | bytes[i + 1]);
    if (chunk.length >= 8192) { s += String.fromCharCode.apply(null, chunk); chunk.length = 0; }
  }
  s += String.fromCharCode.apply(null, chunk);
  // lone surrogates -> U+FFFD so the result is well formed
  s = s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
  if (bytes.length % 2) s += '\uFFFD';
  return s;
}

const B64CH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64V = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i++) B64V[B64CH.charCodeAt(i)] = i;

function decodeUtf7(bytes) {
  let out = '';
  let i = 0;
  const n = bytes.length;
  while (i < n) {
    const c = bytes[i];
    if (c === 0x2b) { // '+'
      i++;
      if (i < n && bytes[i] === 0x2d) { out += '+'; i++; continue; }
      let bits = 0, acc = 0;
      const units = [];
      while (i < n && bytes[i] < 128 && B64V[bytes[i]] >= 0) {
        acc = (acc << 6) | B64V[bytes[i]]; bits += 6; i++;
        if (bits >= 16) { bits -= 16; units.push((acc >> bits) & 0xffff); acc &= (1 << bits) - 1; }
      }
      out += String.fromCharCode(...units).replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
      if (i < n && bytes[i] === 0x2d) i++; // absorbed terminator
    } else {
      out += c < 128 ? String.fromCharCode(c) : '\uFFFD';
      i++;
    }
  }
  return out;
}

/** Decode bytes with the given encoding id. Returns a string (U+FFFD for undecodable bytes). */
export function decodeBytes(bytes, encId) {
  const enc = typeof encId === 'string' ? resolveEncoding(encId) : encId;
  if (!enc) throw new Error('unknown encoding ' + encId);
  switch (enc.kind) {
    case 'utf8': return new TextDecoder('utf-8').decode(bytes);
    case 'utf16le': return decodeUtf16(bytes, true);
    case 'utf16be': return decodeUtf16(bytes, false);
    case 'utf7': return decodeUtf7(bytes);
    default: break;
  }
  const t = tableFor(enc);
  if (t) {
    const codes = new Uint16Array(256);
    for (let b = 0; b < 256; b++) codes[b] = t.charCodeAt(b);
    let s = '';
    const CH = 16384;
    const tmp = new Uint16Array(CH);
    for (let i = 0; i < bytes.length; i += CH) {
      const m = Math.min(CH, bytes.length - i);
      for (let k = 0; k < m; k++) tmp[k] = codes[bytes[i + k]];
      s += String.fromCharCode.apply(null, m === CH ? tmp : tmp.subarray(0, m));
    }
    return s;
  }
  if (!platformDecoder(enc.id)) throw new Error(`encoding ${enc.id} is not supported by this runtime`);
  // a fresh decoder per call: stateful decoders (ISO-2022-JP) must never carry state between inputs
  return new TextDecoder(enc.id).decode(bytes);
}

// ---------------------------------------------------------------------------
// encoding (reverse tables built on demand)
// ---------------------------------------------------------------------------
const reverseCache = new Map();

function addRev(map, key, seq) { if (!map.has(key)) map.set(key, seq); }

function buildReverse(enc) {
  if (reverseCache.has(enc.id)) return reverseCache.get(enc.id);
  const map = new Map();
  const dec = (arr) => decodeBytes(Uint8Array.from(arr), enc);
  const ok = (s) => s.length > 0 && !s.includes('\uFFFD');
  if (enc.kind === 'sbcs') {
    const t = tableFor(enc);
    for (let b = 0; b < 256; b++) { const s = t ? t[b] : dec([b]); if (s !== '\uFFFD') addRev(map, s, [b]); }
  } else if (enc.id === 'shift_jis') {
    for (let b = 0; b < 0x80; b++) addRev(map, String.fromCharCode(b), [b]);
    for (let b = 0xa1; b <= 0xdf; b++) addRev(map, dec([b]), [b]);
    for (let l = 0x81; l <= 0xfc; l++) {
      if (l > 0x9f && l < 0xe0) continue;
      for (let t = 0x40; t <= 0xfc; t++) { if (t === 0x7f) continue; const s = dec([l, t]); if (ok(s) && s.length <= 2 && s.codePointAt(0) > 0x7f) addRev(map, s, [l, t]); }
    }
  } else if (enc.id === 'euc-jp') {
    for (let b = 0; b < 0x80; b++) addRev(map, String.fromCharCode(b), [b]);
    for (let l = 0xa1; l <= 0xfe; l++) for (let t = 0xa1; t <= 0xfe; t++) { const s = dec([l, t]); if (ok(s) && [...s].length === 1) addRev(map, s, [l, t]); }
    for (let t = 0xa1; t <= 0xdf; t++) addRev(map, dec([0x8e, t]), [0x8e, t]);
    for (let l = 0xa1; l <= 0xfe; l++) for (let t = 0xa1; t <= 0xfe; t++) { const s = dec([0x8f, l, t]); if (ok(s) && [...s].length === 1) addRev(map, s, [0x8f, l, t]); }
  } else if (enc.id === 'big5') {
    for (let b = 0; b < 0x80; b++) addRev(map, String.fromCharCode(b), [b]);
    // standard Big5 (lead >= 0xA1) first, then HKSCS extension rows
    const leads = [];
    for (let l = 0xa1; l <= 0xfe; l++) leads.push(l);
    for (let l = 0x81; l < 0xa1; l++) leads.push(l);
    for (const l of leads) {
      for (let t = 0x40; t <= 0xfe; t++) {
        if (t > 0x7e && t < 0xa1) continue;
        const s = dec([l, t]);
        if (ok(s) && [...s].every((ch) => ch.codePointAt(0) > 0x7f)) addRev(map, s, [l, t]);
      }
    }
  } else if (enc.id === 'gbk' || enc.id === 'gb18030' || enc.id === 'euc-kr') {
    for (let b = 0; b < 0x80; b++) addRev(map, String.fromCharCode(b), [b]);
    if (enc.id === 'gbk') { const e = dec([0x80]); if (ok(e)) addRev(map, e, [0x80]); }
    const tLo = enc.id === 'euc-kr' ? 0x41 : 0x40;
    for (let l = 0x81; l <= 0xfe; l++) {
      for (let t = tLo; t <= 0xfe; t++) {
        if (t === 0x7f) continue;
        const s = dec([l, t]);
        if (ok(s) && [...s].length === 1 && s.codePointAt(0) > 0x7f) addRev(map, s, [l, t]);
      }
    }
  }
  reverseCache.set(enc.id, map);
  return map;
}

// GB18030 four-byte sequences: linear index <-> code point (monotonic), found by binary search.
function gb18030Four(index) {
  const b4 = index % 10; index = (index - b4) / 10;
  const b3 = index % 126; index = (index - b3) / 126;
  const b2 = index % 10; const b1 = (index - b2) / 10;
  return [0x81 + b1, 0x30 + b2, 0x81 + b3, 0x30 + b4];
}
function gb18030FourEncode(cp) {
  if (cp >= 0x10000) {
    return gb18030Four(cp - 0x10000 + 189000); // 0x90308130 = linear 189000
  }
  let lo = 0, hi = 39419;
  const dec = { decode: (b) => new TextDecoder('gb18030').decode(b) };
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = dec.decode(Uint8Array.from(gb18030Four(mid)));
    const v = s.codePointAt(0);
    if (s === '\uFFFD' && cp !== 0xfffd) {
      // unmapped hole: probe neighbours
      let k = mid + 1, v2 = null;
      while (k <= hi) { const s2 = dec.decode(Uint8Array.from(gb18030Four(k))); if (s2 !== '\uFFFD') { v2 = s2.codePointAt(0); break; } k++; }
      if (v2 === null || v2 > cp) hi = mid - 1; else lo = k;
      continue;
    }
    if (v === cp) return gb18030Four(mid);
    if (v < cp) lo = mid + 1; else hi = mid - 1;
  }
  return null;
}

function encodeUtf7(text) {
  // Mirrors the common encoder behaviour: set D, set O and whitespace direct; '+' as '+-'.
  const direct = (c) => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) ||
    "'(),-./:? \t\r\n!\"#$%&*;<=>@[]^_`{|}".includes(String.fromCharCode(c));
  const out = [];
  let i = 0;
  const units = [];
  for (let k = 0; k < text.length; k++) units.push(text.charCodeAt(k));
  while (i < units.length) {
    const c = units[i];
    if (c === 0x2b) { out.push(0x2b, 0x2d); i++; continue; }
    if (c < 128 && direct(c)) { out.push(c); i++; continue; }
    out.push(0x2b);
    let acc = 0, bits = 0;
    while (i < units.length && !(units[i] < 128 && direct(units[i]))) {
      acc = (acc << 16) | units[i]; bits += 16; i++;
      while (bits >= 6) { bits -= 6; out.push(B64CH.charCodeAt((acc >> bits) & 63)); }
      acc &= (1 << bits) - 1;
    }
    if (bits > 0) out.push(B64CH.charCodeAt((acc << (6 - bits)) & 63));
    const next = i < units.length ? units[i] : -1;
    if (next === -1 || (next < 128 && (B64V[next] >= 0 || next === 0x2d))) out.push(0x2d);
  }
  return Uint8Array.from(out);
}

/**
 * Encode text into bytes.
 * @param {'error'|'replace'|'entity'|'skip'} onUnmappable
 * @returns {{ bytes: Uint8Array, unmappable: Array<{ char: string, index: number }> }}
 */
export function encodeText(text, encId, onUnmappable = 'error') {
  const enc = typeof encId === 'string' ? resolveEncoding(encId) : encId;
  if (!enc) throw new Error('unknown encoding ' + encId);
  const unmappable = [];
  if (enc.kind === 'utf8') return { bytes: new TextEncoder().encode(text), unmappable };
  if (enc.kind === 'utf7') return { bytes: encodeUtf7(text), unmappable };
  if (enc.kind === 'utf16le' || enc.kind === 'utf16be') {
    const b = new Uint8Array(text.length * 2);
    for (let i = 0; i < text.length; i++) {
      const u = text.charCodeAt(i);
      if (enc.kind === 'utf16le') { b[2 * i] = u & 0xff; b[2 * i + 1] = u >> 8; } else { b[2 * i] = u >> 8; b[2 * i + 1] = u & 0xff; }
    }
    return { bytes: b, unmappable };
  }
  if (!encodingAvailable(enc)) throw new Error(`encoding ${enc.id} is not supported by this runtime`);
  const out = [];
  const fallback = (ch, idx, rev) => {
    unmappable.push({ char: ch, index: idx });
    if (onUnmappable === 'replace') { const q = rev.get('?'); if (q) out.push(...q); }
    else if (onUnmappable === 'entity') { for (const c of `&#${ch.codePointAt(0)};`) out.push(...rev.get(c)); }
  };
  if (enc.kind === 'iso2022jp') {
    const rev = buildReverse(resolveEncoding('euc-jp'));
    let state = 'ascii';
    const sw = (st) => {
      if (st === state) return;
      if (st === 'ascii') out.push(0x1b, 0x28, 0x42);
      else if (st === 'roman') out.push(0x1b, 0x28, 0x4a);
      else out.push(0x1b, 0x24, 0x42);
      state = st;
    };
    const asciiRev = new Map([...Array(128).keys()].map((b) => [String.fromCharCode(b), [b]]));
    let idx = 0;
    for (const chRaw of text) {
      const cands = /[\uFF61-\uFF9F]/.test(chRaw) ? [chRaw, chRaw.normalize('NFKC')] : [chRaw];
      let done = false;
      for (const ch of cands) {
        const cp = ch.codePointAt(0);
        if (cp < 0x80 && cp !== 0x1b && cp !== 0x0e && cp !== 0x0f) { sw('ascii'); out.push(cp); done = true; break; }
        if (cp === 0xa5 || cp === 0x203e) { sw('roman'); out.push(cp === 0xa5 ? 0x5c : 0x7e); done = true; break; }
        const seq = rev.get(ch);
        if (seq && seq.length === 2 && seq[0] >= 0xa1) { sw('jis'); out.push(seq[0] - 0x80, seq[1] - 0x80); done = true; break; }
      }
      if (!done) { sw('ascii'); fallback(chRaw, idx, asciiRev); }
      idx += chRaw.length;
    }
    sw('ascii');
    return { bytes: Uint8Array.from(out), unmappable };
  }
  const rev = buildReverse(enc);
  // growable byte buffer
  let buf = new Uint8Array(Math.max(16, text.length * (enc.kind === 'sbcs' ? 1 : 2)));
  let n = 0;
  const put = (seq) => {
    if (n + seq.length > buf.length) { const nb = new Uint8Array(buf.length * 2 + seq.length); nb.set(buf.subarray(0, n)); buf = nb; }
    for (let k = 0; k < seq.length; k++) buf[n++] = seq[k];
  };
  const fb = (ch, idx) => { const before = out.length; fallback(ch, idx, rev); if (out.length > before) { put(out.slice(before)); out.length = before; } };
  if (enc.kind === 'sbcs') {
    // single-byte fast path: BMP lookup table
    const lut = new Int16Array(65536).fill(-1);
    for (const [k, v] of rev) if (k.length === 1) lut[k.charCodeAt(0)] = v[0];
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      const b = lut[c];
      if (b >= 0) { if (n >= buf.length) put([b]); else buf[n++] = b; continue; }
      const cp = text.codePointAt(i);
      const ch = String.fromCodePoint(cp);
      fb(ch, i);
      if (cp > 0xffff) i++;
    }
    return { bytes: buf.slice(0, n), unmappable };
  }
  let idx = 0;
  let prev = null;
  for (const ch of text) {
    if (prev !== null) {
      // Big5 has a few pairs that map to one sequence (base letter + combining mark)
      const two = rev.get(prev + ch);
      if (two) { put(two); idx += prev.length + ch.length; prev = null; continue; }
      let seq = rev.get(prev);
      if (seq) put(seq); else fb(prev, idx);
      idx += prev.length;
      prev = null;
    }
    if (enc.id === 'big5') { prev = ch; continue; }
    let seq = rev.get(ch);
    if (!seq && enc.id === 'gb18030') { seq = gb18030FourEncode(ch.codePointAt(0)); if (seq) rev.set(ch, seq); }
    if (seq) put(seq); else fb(ch, idx);
    idx += ch.length;
  }
  if (prev !== null) { const seq = rev.get(prev); if (seq) put(seq); else fb(prev, idx); }
  return { bytes: buf.slice(0, n), unmappable };
}

// ---------------------------------------------------------------------------
// plausibility scoring
// ---------------------------------------------------------------------------
function scriptOf(cp) {
  if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0xc0 && cp <= 0x24f && cp !== 0xd7 && cp !== 0xf7) || (cp >= 0x1e00 && cp <= 0x1eff)) return 'Latin';
  if (cp >= 0x400 && cp <= 0x52f) return 'Cyrillic';
  if (cp >= 0x370 && cp <= 0x3ff) return 'Greek';
  if (cp >= 0x590 && cp <= 0x5ff) return 'Hebrew';
  if (cp >= 0x600 && cp <= 0x6ff) return 'Arabic';
  if (cp >= 0xe00 && cp <= 0xe7f) return 'Thai';
  if (cp >= 0x3040 && cp <= 0x30ff) return 'Kana';
  if (cp >= 0xff66 && cp <= 0xff9f) return 'HalfKana';
  if (cp >= 0xac00 && cp <= 0xd7a3) return 'Hangul';
  if (cp >= 0x4e00 && cp <= 0x9fff) return 'Han';
  if (cp >= 0x3400 && cp <= 0x4dbf) return 'HanExtA';
  return null;
}
const COMMON_WORDS = new Set(('the and of to in is that for it with as was on be are this by not or have from at which but you all they an were ' +
  'i w z na nie się to jest że do jak co po za od ale tak ten jego czy już przez dla są być może tym oraz który która które jako ' +
  'der die und das ist nicht ein eine zu den von mit sich auf für le la les et des un une est du en que pour dans pas qui ' +
  'el los las por con una del se lo como más pero sus il di che è per non ' +
  'и в не на что я с он как это по но из к у за от то все она так его да же вы').split(' '));
// Accented Latin letters in everyday use across major European languages (others count as rare).
const COMMON_LATIN = new Set([...'ąćęłńóśźżäöüßéèêëàâîïôûùçñáíúýčďěňřšťůžőűåæøğışţșțãõìòœÿ'].flatMap((c) => [c, c.toUpperCase()]).concat(['İ']));
const VOWELS =/[aeiouyąęóàáâãäåèéêëìíîïòôõöùúûüýÿaeiouаеёиоуыэюяіїєαεηιουω]/i;

/**
 * Score a decoded string: higher is more plausible.
 * @returns {{ score: number, notes: string[] }}
 */
export function plausibility(s) {
  const notes = [];
  if (!s.length) return { score: 0, notes: ['empty'] };
  let repl = 0, ctrl = 0, letters = 0, odd = 0, pua = 0, rare = 0;
  const scripts = new Map();
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp === 0xfffd) { repl++; continue; }
    if ((cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp < 0xa0)) { ctrl++; continue; }
    if (cp >= 0xe000 && cp <= 0xf8ff) { pua++; continue; }
    const sc = scriptOf(cp);
    if (sc) {
      letters++; scripts.set(sc, (scripts.get(sc) || 0) + 1);
      if (sc === 'Latin' && cp >= 0xc0 && !COMMON_LATIN.has(ch)) rare++;
      continue;
    }
    if ((cp >= 0xa1 && cp <= 0xbf) || (cp >= 0x2500 && cp <= 0x25ff) || (cp >= 0x2190 && cp <= 0x22ff) || cp === 0xd7 || cp === 0xf7 || (cp >= 0x2020 && cp <= 0x2030 && cp !== 0x2026)) odd++;
  }
  const n = [...s].length;
  let score = 100;
  score -= 60 * (repl / n) * 3;
  score -= 50 * (ctrl / n) * 3;
  score -= 30 * (pua / n) * 3;
  score -= 40 * (odd / n) * 2;
  score -= 25 * (rare / n) * 2;
  if (rare) notes.push(`${rare} rare letters`);
  if (repl) notes.push(`${repl} replacement`);
  if (ctrl) notes.push(`${ctrl} control`);
  if (odd) notes.push(`${odd} unusual symbols`);
  // script consistency
  const sorted = [...scripts.entries()].sort((a, b) => b[1] - a[1]);
  if (sorted.length) {
    const main = sorted[0];
    const minority = letters - main[1];
    const cjkSet = new Set(['Han', 'Kana', 'Hangul', 'HanExtA', 'HalfKana']);
    let mixPenalty = minority / Math.max(1, letters);
    // Japanese mixes Han and Kana; Latin ASCII mixes with anything
    if (cjkSet.has(main[0])) mixPenalty = sorted.filter(([k]) => !cjkSet.has(k) && k !== 'Latin').reduce((a, [, v]) => a + v, 0) / letters
      + (scripts.get('HanExtA') || 0) / letters + (scripts.get('HalfKana') || 0) / letters;
    else if (main[0] !== 'Latin') mixPenalty = sorted.filter(([k]) => k !== main[0] && k !== 'Latin').reduce((a, [, v]) => a + v, 0) / letters;
    score -= 40 * mixPenalty;
    notes.push('script ' + main[0] + (sorted.length > 1 ? ' + ' + sorted.slice(1).map(([k]) => k).join('/') : ''));
    if (main[0] === 'Hangul' || main[0] === 'Kana') score += 4;
  }
  // word likeness for alphabetic scripts
  const words = s.toLowerCase().match(/[\p{L}]+/gu) || [];
  if (words.length) {
    let good = 0, common = 0, mixedCase = 0;
    const orig = s.match(/[\p{L}]+/gu) || [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      const o = orig[i] || w;
      if (COMMON_WORDS.has(w)) common++;
      const caseOk = o === o.toLowerCase() || o === o.toUpperCase() || o === o[0] + o.slice(1).toLowerCase();
      if (!caseOk) mixedCase++;
      const needsVowel = /^[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}]+$/u.test(w);
      if (!needsVowel || (caseOk && w.length <= 24 && (w.length <= 3 || VOWELS.test(w)))) good++;
    }
    score += 10 * (good / words.length) + 12 * (common / words.length) - 15 * (mixedCase / words.length);
    if (common) notes.push(`${common} common words`);
  }
  return { score: Math.round(score * 10) / 10, notes };
}

/**
 * Decode bytes with every available encoding and rank by plausibility.
 * @returns {Array<{ encodings: string[], text: string, score: number, notes: string[] }>}
 */
export function bruteForceEncodings(bytes) {
  const results = [];
  let zEven = 0, zOdd = 0, hi = 0;
  for (let i = 0; i < bytes.length; i++) { if (bytes[i] === 0) (i % 2 ? zOdd++ : zEven++); if (bytes[i] >= 0x80) hi++; }
  const half = Math.max(1, bytes.length / 2);
  const allAscii = bytes.every((b) => (b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13);
  for (const enc of ENCODINGS) {
    if (!encodingAvailable(enc)) continue;
    let text;
    try { text = decodeBytes(bytes, enc); } catch { continue; }
    const p = plausibility(text);
    const ls = languageScore(text);
    const nonAscii = Math.max(1, [...text].filter((ch) => ch.codePointAt(0) >= 0x80).length);
    let score = p.score + 25 * ls.score / nonAscii;
    const notes = p.notes.slice();
    if (ls.lang) notes.push('language evidence ' + ls.lang);
    const isU16 = enc.kind === 'utf16le' || enc.kind === 'utf16be';
    if (isU16) {
      const zr = enc.kind === 'utf16le' ? zOdd / half : zEven / half;
      if (zr > 0.3) { score += 15; notes.push('zero high bytes fit UTF-16'); } else score -= 15;
      if (bytes.length % 2) score -= 20;
    } else if ((zEven + zOdd) / bytes.length > 0.2) score -= 20;
    if (enc.kind === 'utf8' && hi > 0 && !text.includes('\uFFFD')) { score += 12; notes.push('valid multi-byte UTF-8'); }
    if (allAscii && enc.kind !== 'utf16le' && enc.kind !== 'utf16be' && enc.group !== 'EBCDIC' && enc.id !== 'iso-2022-jp') { score += 20; notes.push('pure 7-bit text'); }
    if (enc.kind === 'dbcs' && hi > 0 && !text.includes('\uFFFD')) score += 3;
    if (enc.kind === 'utf7' && !bytes.includes(0x2b)) score -= 1;
    if (enc.group === 'EBCDIC') score -= 1;
    const lim = runtimeLimitation(enc.id);
    if (lim && /[\u0080-\u009f\ufffd\ue000-\uf8ff]/.test(text)) notes.push(lim);
    results.push({ id: enc.id, text, score: Math.round(score * 10) / 10, notes });
  }
  // group identical decodings
  const groups = new Map();
  for (const r of results) {
    const g = groups.get(r.text);
    if (g) { g.encodings.push(r.id); g.score = Math.max(g.score, r.score); } else groups.set(r.text, { encodings: [r.id], text: r.text, score: r.score, notes: r.notes });
  }
  const sorted = [...groups.values()].sort((a, b) => b.score - a.score);
  // flag ties explicitly
  for (let i = 0; i < sorted.length; i++) {
    const tied = sorted.filter((g, k) => k !== i && Math.abs(g.score - sorted[i].score) < 0.05);
    if (tied.length) sorted[i].tie = true;
  }
  return sorted;
}

// ---------------------------------------------------------------------------
// mojibake repair
// ---------------------------------------------------------------------------
const MOJI_CODEPAGES = ['windows-1252', 'windows-1250', 'iso-8859-2', 'iso-8859-1', 'iso-8859-15', 'cp437', 'cp850', 'cp852', 'windows-1251', 'koi8-r', 'macintosh', 'windows-1257', 'windows-1254', 'iso-8859-9'];

const MARKER_RES = [
  // UTF-8 lead byte rendered as Latin-1/1252 char followed by a continuation-range char
  /[Â-Å] |[Â-ô][\u0080-\u009f¡-¿ŒœŠšŸŽžƒˆ˜–—‘-„†-•…‰‹›€™]/g,
  // 1250 / 8859-2 renderings of lead bytes followed by continuation renderings
  /[ĂÂÄĹĄÃÅĐŃÐĆ][\u0080-¿‘-„†-•…‰‹›ŠŚŤŹšśťźˇ˘ŁłĽľąę]/g,
  // DOS box drawing glyphs next to letters (UTF-8 read as CP437/850/852)
  /[─-◿ΓΣ][─-◿ÇüéâäàåçΓΘαßƒñÅÉ¦¬]/g,
  // Mac Roman renderings of UTF-8 lead bytes
  /[ƒŒˆ√≈ÅÃÄ][¶π®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏∫ªºΩæø¿¡¬‘’“”«»åçéèêëíìîïñóòôöõúùûü†°¢£§•ß]/g,
  // windows-1250 renderings of 0x8A-0x9F continuation bytes after a lead byte rendering
  /[\u00c2-\u00c5\u00e2\u0102\u0139\u0104\u00f0\u0111][\u015a\u015b\u0160\u0161\u0164\u0165\u017d\u017e\u0179\u017a]/g,
  // windows-1251 renderings (UTF-8 bytes read as Cyrillic)
  /[\u0420\u0421\u0432\u0414\u0415][\u0402-\u040f\u0452-\u045f\u2018-\u201e\u2020-\u2022\u2026\u2030\u2039\u203a\u20ac\u2116\u2122\u00a0-\u00bf\u0490\u0491]/g,
  // Mac Roman rendering of a 4-byte UTF-8 lead (Apple logo) and box-drawing glyphs from 2 layers
  /\uf8ff[\u0080-\u024f]/g,
  // CP852 / CP437 renderings of UTF-8 lead bytes (C2-C5, E2) followed by another high character
  /[\u251c\u252c\u253c\u2500\u00d4\u2554\u255a][\u0080-\u024f\u2500-\u25ff\u0393-\u03c9]/g,
  /[\u0080-\u009f�]/g,
];
/** Mojibake marker positions: [{ index, text }] */
export function mojibakeMarkers(s) {
  const out = [];
  for (const re of MARKER_RES) for (const m of s.matchAll(re)) out.push({ index: m.index, text: m[0] });
  out.sort((x, y) => x.index - y.index);
  return out.filter((m, i) => i === 0 || m.index !== out[i - 1].index);
}
/** Mojibake badness: higher means more likely to be wrongly decoded text. */
export function mojibakeBadness(s) { return mojibakeMarkers(s).length; }

function strictUtf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; }
}
const CTRL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u0080-\u009f]/;

/** Undo one layer over the whole string with one code page; null if not valid UTF-8. */
function undoWhole(s, cp) {
  let r;
  try { r = encodeText(s, cp, 'error'); } catch { return null; }
  if (r.unmappable.length) return null;
  if (!r.bytes.some((x) => x >= 0x80)) return null;
  const u = strictUtf8(r.bytes);
  if (u === null || u === s) return null;
  return u;
}
/** Undo one layer only on sequences that form valid multi-byte UTF-8 (mixed text). */
function undoPartial(s, cp) {
  const enc = resolveEncoding(cp);
  if (!encodingAvailable(enc)) return null;
  const rev = buildReverse(enc);
  const chars = [...s];
  let out = '', changed = 0, i = 0;
  while (i < chars.length) {
    const seq0 = rev.get(chars[i]);
    if (!seq0 || seq0.length !== 1 || seq0[0] < 0xc2 || seq0[0] > 0xf4) { out += chars[i]; i++; continue; }
    const lead = seq0[0];
    const need = lead >= 0xf0 ? 3 : lead >= 0xe0 ? 2 : 1;
    const bytes = [lead];
    for (let k = 1; k <= need && i + k < chars.length; k++) {
      const sq = rev.get(chars[i + k]);
      if (!sq || sq.length !== 1 || sq[0] < 0x80 || sq[0] > 0xbf) break;
      bytes.push(sq[0]);
    }
    const u = bytes.length === need + 1 ? strictUtf8(Uint8Array.from(bytes)) : null;
    if (u !== null) { out += u; changed++; i += need + 1; } else { out += chars[i]; i++; }
  }
  return changed ? { text: out, sequences: changed } : null;
}

// language evidence minus a penalty per remaining mojibake marker
const scoreText = (t) => Math.round((languageScore(t).score - 4 * mojibakeMarkers(t).length) * 100) / 100;

function searchChains(s, maxDepth, beam) {
  const root = { text: s, chain: [], score: scoreText(s) };
  const all = [root];
  const seen = new Set([s]);
  let frontier = [root];
  for (let depth = 0; depth < maxDepth && frontier.length; depth++) {
    const next = [];
    for (const st of frontier) {
      for (const cp of MOJI_CODEPAGES) {
        if (!encodingAvailable(resolveEncoding(cp))) continue;
        const w = undoWhole(st.text, cp);
        if (w !== null && !seen.has(w)) { seen.add(w); next.push({ text: w, chain: [...st.chain, { codepage: cp, partial: false }], score: scoreText(w) }); }
        const p = undoPartial(st.text, cp);
        if (p && !seen.has(p.text)) { seen.add(p.text); next.push({ text: p.text, chain: [...st.chain, { codepage: cp, partial: true, sequences: p.sequences }], score: scoreText(p.text) }); }
      }
    }
    next.sort((x, y) => y.score - x.score || x.chain.length - y.chain.length);
    // whole-string undos are rare (the full text must be valid UTF-8) and are always explored;
    // partial undos are limited to the best few
    const wholes = next.filter((st) => !st.chain[st.chain.length - 1].partial);
    const parts = next.filter((st) => st.chain[st.chain.length - 1].partial).slice(0, beam);
    frontier = [...wholes.slice(0, 24), ...parts];
    all.push(...frontier);
  }
  const partials = (st) => st.chain.filter((c) => c.partial).length;
  all.sort((x, y) => y.score - x.score || x.chain.length - y.chain.length || partials(x) - partials(y));
  return { root, ranked: all };
}

function applyChain(text, chain) {
  let t = text;
  const steps = [];
  for (const st of chain) {
    const w = st.partial ? null : undoWhole(t, st.codepage);
    if (w !== null) { t = w; steps.push({ codepage: st.codepage, partial: false }); continue; }
    const p = undoPartial(t, st.codepage);
    if (!p) break;
    t = p.text; steps.push({ codepage: st.codepage, partial: true, sequences: p.sequences });
  }
  return { text: t, steps };
}

/** True when every non-ASCII run of the input is a standalone token (no letters around it). */
function onlyStandaloneRuns(s) {
  const runs = [...s.matchAll(/[^\x00-\x7f]+/g)];
  if (runs.length !== 1 || [...runs[0][0]].length > 3) return false;
  return runs.every((m) => {
    const before = s[m.index - 1] || ' ', after = s[m.index + m[0].length] || ' ';
    return !/\p{L}/u.test(before) && !/\p{L}/u.test(after);
  });
}

const MIN_GAIN = 1.5;
/**
 * Detect and repair mojibake by searching chains of wrongly applied code pages.
 * @returns {{ text, steps, changed, status: 'clean'|'repaired'|'partial'|'suggested', confidence, gain,
 *   alternatives: Array<{ text, steps, score }>, residual: Array<{ index, text }>, candidates: Array<{ chain, score, text }> }}
 */
export function fixMojibake(input, maxDepth = 4, beam = 6) {
  const s = String(input);
  const SAMPLE = 8192;
  const big = s.length > SAMPLE;
  const work = big ? s.slice(0, SAMPLE - (/[\uD800-\uDBFF]/.test(s[SAMPLE - 1]) ? 1 : 0)) : s;
  const { root, ranked } = searchChains(work, maxDepth, beam);
  const best = ranked[0];
  const describe = (st) => st.chain.map((c) => c.codepage + (c.partial ? ' (partial)' : '')).join(' > ') || '(none)';
  const candidates = ranked.slice(0, 6).map((st) => ({ chain: describe(st), score: st.score, text: st.text }));
  const base = { text: s, steps: [], changed: false, gain: 0, alternatives: [], candidates, residual: mojibakeMarkers(s) };
  if (best === root || best.score - root.score < MIN_GAIN) {
    return { ...base, status: base.residual.length ? 'unrepaired' : 'clean', confidence: base.residual.length ? 'low' : 'high' };
  }
  const gain = Math.round((best.score - root.score) * 100) / 100;
  // alternatives: different texts that score nearly as well
  const altStates = [];
  for (const st of ranked.slice(1)) {
    if (st === root || st.text === best.text) continue;
    if (st.score >= best.score - 1 && st.score - root.score >= MIN_GAIN && !altStates.some((a) => a.text === st.text)) altStates.push(st);
  }
  const finalRun = big ? applyChain(s, best.chain) : { text: best.text, steps: best.chain };
  const alternatives = altStates.map((st) => { const r = big ? applyChain(s, st.chain) : { text: st.text, steps: st.chain }; return { text: r.text, steps: r.steps, score: st.score }; });
  const residual = mojibakeMarkers(finalRun.text);
  if (onlyStandaloneRuns(s)) {
    // isolated token such as "Ã©" quoted in ordinary text: never rewrite silently
    return { ...base, status: 'suggested', confidence: 'low', gain, alternatives: [{ text: finalRun.text, steps: finalRun.steps, score: best.score }, ...alternatives] };
  }
  let confidence = gain >= 6 ? 'high' : gain >= 3 ? 'medium' : 'low';
  if (alternatives.length) confidence = 'low';
  if (residual.length) confidence = 'low';
  return { text: finalRun.text, steps: finalRun.steps, changed: true, status: residual.length ? 'partial' : 'repaired', confidence, gain, alternatives, residual, candidates };
}

// ---------------------------------------------------------------------------
// output helpers
// ---------------------------------------------------------------------------
function formatBytes(bytes, fmt) {
  switch (fmt) {
    case 'base64': return bytesToBase64(bytes);
    case 'dataurl': return 'data:application/octet-stream;base64,' + bytesToBase64(bytes);
    case 'latin1': return decodeBytes(bytes, 'iso-8859-1');
    case 'hex_spaced': return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join(' ');
    default: {
      const D = '0123456789abcdef';
      const out = new Uint8Array(bytes.length * 2);
      for (let i = 0; i < bytes.length; i++) { out[2 * i] = D.charCodeAt(bytes[i] >> 4); out[2 * i + 1] = D.charCodeAt(bytes[i] & 15); }
      return new TextDecoder('utf-8').decode(out);
    }
  }
}
function inputBytes(input, mode) {
  const s = input == null ? '' : String(input);
  if (mode === 'text') return new TextEncoder().encode(s);
  if (mode === 'latin1') { const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff; return b; }
  if (mode === 'hex') {
    const clean = s.replace(/0x/gi, '').replace(/[\s:,\\x-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2) return new Uint8Array(0);
    const b = new Uint8Array(clean.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(clean.substr(i * 2, 2), 16);
    return b;
  }
  return toBytes(s);
}
const listIds = () => ENCODINGS.map((e) => e.id).join(', ');

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------
export function decodeTextOp(input, encoding = 'windows-1252', inputMode = 'auto') {
  const enc = resolveEncoding(encoding);
  if (!enc) return `Error: unknown encoding "${encoding}". Expected one of: ${listIds()}`;
  if (!encodingAvailable(enc)) return `Error: encoding ${enc.id} is not supported by this browser's TextDecoder.`;
  const bytes = inputBytes(input, inputMode);
  if (!bytes.length) return 'Error: no input bytes. Expected hex, base64, a data URL or raw text.';
  let out;
  try { out = decodeBytes(bytes, enc); } catch (e) { return 'Error: ' + e.message; }
  const lim = runtimeLimitation(enc.id);
  if (lim && /[\u0080-\u009f\ufffd\ue000-\uf8ff]/.test(out)) out += `\n\nNote: ${lim}.`;
  return out;
}

export function encodeTextOp(input, encoding = 'windows-1252', unmappable = 'error', outputFormat = 'hex') {
  const enc = resolveEncoding(encoding);
  if (!enc) return `Error: unknown encoding "${encoding}". Expected one of: ${listIds()}`;
  if (!encodingAvailable(enc)) return `Error: encoding ${enc.id} is not supported by this browser's TextDecoder.`;
  const text = input == null ? '' : String(input);
  let r;
  try { r = encodeText(text, enc, unmappable); } catch (e) { return 'Error: ' + e.message; }
  const lim = runtimeLimitation(enc.id);
  if (r.unmappable.length && lim) r.limit = lim;
  if (r.unmappable.length && unmappable === 'error') {
    const list = r.unmappable.map((u) => `'${u.char}' (U+${u.char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}) at ${u.index}`).join(', ');
    return `Error: ${r.unmappable.length} character(s) cannot be represented in ${enc.label}: ${list}. Choose replace, entity or skip for unmappable characters.${r.limit ? ` Note: ${r.limit}.` : ''}`;
  }
  return formatBytes(r.bytes, outputFormat);
}

export function encodingBruteForceOp(input, top = 10, inputMode = 'auto', sampleBytes = 65536) {
  const bytes = inputBytes(input, inputMode);
  if (!bytes.length) return 'Error: no input bytes. Expected hex, base64, a data URL or raw text.';
  const lim = Number(sampleBytes) > 0 ? Number(sampleBytes) : bytes.length;
  const sampled = bytes.length > lim;
  const res = bruteForceEncodings(sampled ? bytes.subarray(0, lim) : bytes);
  if (sampled) {
    // scores come from the sample; the shown text is the full decode
    const n0 = Number(top) > 0 ? Math.min(Number(top), res.length) : res.length;
    for (const r of res.slice(0, n0)) { try { r.text = decodeBytes(bytes, r.encodings[0]); } catch { /* keep sample text */ } }
  }
  const n = Number(top) > 0 ? Math.min(Number(top), res.length) : res.length;
  const L = ['Encoding Brute Force', '='.repeat(60), `Input: ${bytes.length} bytes, ${res.length} distinct decodings from ${ENCODINGS.filter(encodingAvailable).length} encodings`];
  if (sampled) L.push(`Scored on the first ${lim} bytes (sample size parameter; set it to 0 to score all bytes). Shown texts are full decodes.`);
  L.push(n < res.length ? `Showing top ${n} of ${res.length} (set the count to 0 to list all)` : `Showing all ${res.length}`);
  res.slice(0, n).forEach((r, i) => {
    L.push('');
    L.push(`${i + 1}. score ${r.score}${r.tie ? ' (tie: equally plausible as another candidate)' : ''}  ${r.encodings.join(', ')}`);
    L.push(`   notes: ${r.notes.join('; ') || '-'}`);
    L.push('   ' + r.text.replace(/\r?\n/g, '\\n').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`));
  });
  return L.join('\n');
}

export function fixMojibakeOp(input, report = true) {
  const s = input == null ? '' : String(input);
  if (!s) return 'Error: no input text.';
  const r = fixMojibake(s);
  const showReport = report === true || report === 'true';
  if (!showReport) return r.text;
  const chainText = (steps) => steps.map((st) => st.codepage + (st.partial ? ` (partial, ${st.sequences} sequence(s))` : '')).join(' > ');
  const where = (res) => res.map((m) => `${m.index} "${m.text}"`).join(', ');
  const L = ['Mojibake Repair', '='.repeat(60)];
  const status = {
    clean: 'no mojibake detected; text unchanged',
    unrepaired: `possible mojibake at ${where(r.residual)}; no repair improved the text, left unchanged`,
    suggested: 'possible mojibake in an isolated token; not applied (see suggestion below)',
    repaired: 'repaired',
    partial: `partially repaired; residual damage at ${where(r.residual)}`,
  }[r.status];
  L.push(`Status:      ${status}`);
  L.push(`Confidence:  ${r.confidence}${r.gain ? ` (evidence gain ${r.gain})` : ''}`);
  if (r.changed) {
    L.push(`Chain undone (${r.steps.length} layer${r.steps.length === 1 ? '' : 's'}):`);
    r.steps.forEach((st, i) => L.push(`  ${i + 1}. UTF-8 bytes had been decoded as ${st.codepage}${st.partial ? ` (partial: ${st.sequences} sequence(s) in mixed text)` : ''}`));
  }
  if (r.alternatives.length) {
    L.push(r.status === 'suggested' ? 'Suggested repair:' : 'Alternatives (different code pages give other valid results):');
    for (const a of r.alternatives) L.push(`  [${chainText(a.steps)}] ${a.text}`);
  }
  L.push('Candidate chains (language evidence score):');
  for (const c of r.candidates) L.push(`  ${String(c.score).padStart(7)}  ${c.chain}`);
  L.push('');
  L.push(r.text);
  return L.join('\n');
}

// ---------------------------------------------------------------------------
// catalogue
// ---------------------------------------------------------------------------
const ENC_OPTIONS = ENCODINGS.map((e) => ({ value: e.id, label: e.label }));
export const PARAMS = {
  utilEncoding: { type: 'select', label: 'Encoding', description: 'Code page / character encoding', default: 'windows-1252', options: ENC_OPTIONS },
  utilEncInput: { type: 'select', label: 'Input bytes', description: 'How the input bytes are given', default: 'auto', options: [
    { value: 'auto', label: 'Auto (hex, base64, data URL, else UTF-8 text)' }, { value: 'hex', label: 'Hex' }, { value: 'latin1', label: 'Text, one char per byte' }, { value: 'text', label: 'UTF-8 bytes of the text' }] },
  utilEncUnmappable: { type: 'select', label: 'Unmappable characters', description: 'What to do with characters the encoding cannot represent', default: 'error', options: [
    { value: 'error', label: 'Report error' }, { value: 'replace', label: 'Replace with ?' }, { value: 'entity', label: 'HTML numeric entity' }, { value: 'skip', label: 'Skip' }] },
  utilEncOutput: { type: 'select', label: 'Output format', description: 'Format of the encoded bytes', default: 'hex', options: [
    { value: 'hex', label: 'Hex' }, { value: 'hex_spaced', label: 'Hex (spaced)' }, { value: 'base64', label: 'Base64' }, { value: 'latin1', label: 'Text (one char per byte)' }, { value: 'dataurl', label: 'Data URL' }] },
  utilEncSample: { type: 'number', label: 'Bytes scored', description: 'Score only the first N bytes for speed (0 = all bytes)', default: 65536, min: 0 },
  utilEncTop: { type: 'number', label: 'Candidates shown', description: 'Number of ranked decodings to show (0 = all)', default: 10, min: 0 },
  utilMojiReport: { type: 'boolean', label: 'Show report', description: 'Show the undone chain above the repaired text', default: true },
};

export const OPS = [
  { id: 'util_decode_codepage', name: 'Decode Text (Code Page)', category: 'unicode', type: 'decode', func: decodeTextOp, params: ['utilEncoding', 'utilEncInput'] },
  { id: 'util_encode_codepage', name: 'Encode Text (Code Page)', category: 'unicode', type: 'encode', func: encodeTextOp, params: ['utilEncoding', 'utilEncUnmappable', 'utilEncOutput'] },
  { id: 'util_encoding_bruteforce', name: 'Encoding Brute Force', category: 'unicode', type: 'analysis', func: encodingBruteForceOp, params: ['utilEncTop', 'utilEncInput', 'utilEncSample'] },
  { id: 'util_fix_mojibake', name: 'Fix Mojibake', category: 'unicode', type: 'transform', func: fixMojibakeOp, params: ['utilMojiReport'] },
];
