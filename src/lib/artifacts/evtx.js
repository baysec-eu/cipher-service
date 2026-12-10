/**
 * Windows Event Log (EVTX) parser and Binary XML renderer (category 'forensic_artifacts').
 *
 * Parses the ElfFile header and every 64 KiB chunk slot by position, verifies the
 * file header, chunk header and event-records CRC32s, walks event records (and
 * carves records by signature inside damaged chunks and chunk slack), and renders
 * the Binary XML of each record - templates, substitution arrays, nested BinXml
 * substitutions and the variant type table - to XML.
 *
 * Template expansion runs under a per-record budget (node count, output size,
 * time) with template self-reference detection, so a malicious or corrupt log
 * cannot exhaust memory. Every offset and count read from the file is checked
 * against the chunk before use. Pure JS, never throws to the caller.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { readInput, headMatches, Report, REPORT_LIMITS, isEmptyInput, warningLines } from './input.js';
import { crc32 } from '../compress/common.js';
import { trimEndNul, trimEndSet } from '../util/trimEnd.js';

const FILE_MAGIC = 'ElfFile\x00';
const CHUNK_MAGIC = 'ElfChnk\x00';
const CHUNK_SIZE = 0x10000;
const HEADER_BLOCK = 4096;

/** Limits for one record's rendering. Real records stay far below these. */
export const EVTX_LIMITS = {
  nodes: 100000,          // BinXml tokens + values processed per record
  outputChars: 2000000,   // rendered XML characters per record
  timeMs: 1000,           // wall time per record
  depth: 64,              // element / template nesting
  poisonAfter: 3,         // a template that blew the budget this many times is no longer expanded in that chunk
  fileTimeMs: 120000,     // after this, remaining records are listed without rendering
};

const T = {
  END: 0x00, OPEN_START: 0x01, CLOSE_START: 0x02, CLOSE_EMPTY: 0x03, CLOSE_ELEM: 0x04,
  VALUE: 0x05, ATTRIBUTE: 0x06, CDATA: 0x07, CHARREF: 0x08, ENTITYREF: 0x09,
  PI_TARGET: 0x0a, PI_DATA: 0x0b, TEMPLATE: 0x0c, NORMAL_SUB: 0x0d, COND_SUB: 0x0e, FRAGMENT: 0x0f,
};

const TYPE_NAMES = {
  0x00: 'Null', 0x01: 'String', 0x02: 'AnsiString', 0x03: 'Int8', 0x04: 'UInt8', 0x05: 'Int16', 0x06: 'UInt16',
  0x07: 'Int32', 0x08: 'UInt32', 0x09: 'Int64', 0x0a: 'UInt64', 0x0b: 'Real32', 0x0c: 'Real64', 0x0d: 'Bool',
  0x0e: 'Binary', 0x0f: 'Guid', 0x10: 'SizeT', 0x11: 'FileTime', 0x12: 'SysTime', 0x13: 'Sid', 0x14: 'HexInt32',
  0x15: 'HexInt64', 0x20: 'EvtHandle', 0x21: 'BinXml', 0x23: 'EvtXml',
};

class BudgetError extends Error {
  constructor(reason, templateOffset = null) { super(reason); this.name = 'BudgetError'; this.templateOffset = templateOffset; }
}

function u8(b, o) { return (o >= 0 && o < b.length) ? b[o] : 0; }
function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function i32(b, o) { const v = u32(b, o); return v >= 0x80000000 ? v - 0x100000000 : v; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
function u32be(b, o) { return (o >= 0 && o + 3 < b.length) ? (b[o] * 0x1000000 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) : 0; }
function u16be(b, o) { return (o >= 0 && o + 1 < b.length) ? ((b[o] << 8) | b[o + 1]) : 0; }
function latin(b, o, n) { let s = ''; for (let i = 0; i < n && o + i < b.length; i++) s += String.fromCharCode(b[o + i]); return s; }
const hex2 = (x) => x.toString(16).padStart(2, '0');
const h32 = (v) => '0x' + (v >>> 0).toString(16).padStart(8, '0');

const pad = (x, n) => String(x).padStart(n, '0');
/**
 * FILETIME (100 ns ticks since 1601) as Windows renders it: ISO 8601 with 7 fractional
 * digits and the year printed with four digits (year modulo 10000); values of 2^63
 * and above (which FileTimeToSystemTime rejects) render as all zeros.
 */
export function filetimeToIso(v) {
  if (typeof v !== 'bigint') v = BigInt(v);
  if (v >= 1n << 63n) return '0000-00-00T00:00:00.0000000Z';
  const secs = v / 10000000n, frac = v % 10000000n;
  const d = new Date(Number(secs - 11644473600n) * 1000);
  if (isNaN(d.getTime())) return '0000-00-00T00:00:00.0000000Z';
  return `${pad(d.getUTCFullYear() % 10000, 4)}-${pad(d.getUTCMonth() + 1, 2)}-${pad(d.getUTCDate(), 2)}T${pad(d.getUTCHours(), 2)}:${pad(d.getUTCMinutes(), 2)}:${pad(d.getUTCSeconds(), 2)}.${pad(frac, 7)}Z`;
}

/** SYSTEMTIME as Windows renders it: validated like SystemTimeToFileTime (invalid -> 1601-01-01), 7 fractional digits. */
function systemtimeIso(b, o) {
  const y = u16(b, o), mo = u16(b, o + 2), d = u16(b, o + 6), h = u16(b, o + 8), mi = u16(b, o + 10), s = u16(b, o + 12), ms = u16(b, o + 14);
  const dim = [31, (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const valid = y >= 1601 && y <= 30827 && mo >= 1 && mo <= 12 && d >= 1 && d <= dim[mo - 1] && h < 24 && mi < 60 && s < 60 && ms < 1000;
  if (!valid) return '1601-01-01T00:00:00.0000000Z';
  return `${pad(y % 10000, 4)}-${pad(mo, 2)}-${pad(d, 2)}T${pad(h, 2)}:${pad(mi, 2)}:${pad(s, 2)}.${pad(ms * 10000, 7)}Z`;
}

const F64 = new Float64Array(1), U64 = new BigUint64Array(F64.buffer);
/**
 * printf("%.<prec>g") as the Microsoft C runtime prints it: exactly rounded from the
 * binary value, three-digit exponent, "-0", "1.#INF", "-1.#IND" / "1.#QNAN".
 */
export function msvcG(x, prec, negNaN = true) {
  if (Number.isNaN(x)) return negNaN ? '-1.#IND' : '1.#QNAN';
  if (x === Infinity) return '1.#INF';
  if (x === -Infinity) return '-1.#INF';
  if (x === 0) return Object.is(x, -0) ? '-0' : '0';
  F64[0] = x;
  const bits = U64[0];
  const neg = (bits >> 63n) === 1n;
  const ex = Number((bits >> 52n) & 0x7ffn);
  let m = bits & ((1n << 52n) - 1n), e;
  if (ex === 0) e = -1074; else { m |= 1n << 52n; e = ex - 1075; }
  // value = m * 2^e; find digits q (prec digits) and decimal exponent d with value ~= q * 10^(d - prec + 1)
  let d = Math.floor(Math.log10(Math.abs(x)));
  let q;
  for (let guard = 0; guard < 4; guard++) {
    const sc = prec - 1 - d;
    let num = m, den = 1n;
    if (e >= 0) num <<= BigInt(e); else den <<= BigInt(-e);
    if (sc >= 0) num *= 10n ** BigInt(sc); else den *= 10n ** BigInt(-sc);
    q = num / den;
    const r = num - q * den;
    if (r * 2n > den || (r * 2n === den && (q & 1n) === 1n)) q += 1n;
    const lim = 10n ** BigInt(prec);
    if (q >= lim) { d++; continue; }
    if (q < lim / 10n) { d--; continue; }
    break;
  }
  const digits = q.toString();
  let out;
  if (d < -4 || d >= prec) {
    const frac = trimEndSet(digits.slice(1), '0');
    out = digits[0] + (frac ? '.' + frac : '') + 'e' + (d < 0 ? '-' : '+') + pad(Math.abs(d), 3);
  } else if (d >= 0) {
    const intPart = digits.slice(0, d + 1), frac = trimEndSet(digits.slice(d + 1), '0');
    out = intPart + (frac ? '.' + frac : '');
  } else {
    out = trimEndSet(('0.' + '0'.repeat(-d - 1) + digits), '0');
  }
  return (neg ? '-' : '') + out;
}
const nanSign64 = (b, o) => (u8(b, o + 7) & 0x80) !== 0;
const nanSign32 = (b, o) => (u8(b, o + 3) & 0x80) !== 0;

function guidStr(b, o) {
  const d1 = u32(b, o).toString(16).padStart(8, '0');
  const d2 = u16(b, o + 4).toString(16).padStart(4, '0');
  const d3 = u16(b, o + 6).toString(16).padStart(4, '0');
  let d4 = ''; for (let i = 8; i < 10; i++) d4 += hex2(u8(b, o + i));
  let d5 = ''; for (let i = 10; i < 16; i++) d5 += hex2(u8(b, o + i));
  return `{${d1}-${d2}-${d3}-${d4}-${d5}}`;
}

/** SID at o; returns [string, byteLength]. */
function sidStr(b, o, maxLen) {
  const rev = u8(b, o), num = u8(b, o + 1);
  const len = 8 + 4 * num;
  if (len > maxLen) return [`(truncated SID: ${maxLen} of ${len} bytes)`, maxLen];
  const authority = u32be(b, o + 2) * 0x10000 + u16be(b, o + 6);
  let s = `S-${rev}-${authority}`;
  for (let i = 0; i < num; i++) s += '-' + u32(b, o + 8 + i * 4);
  return [s, len];
}

function hexUpper(b, o, n) { let s = ''; for (let i = 0; i < n; i++) s += hex2(u8(b, o + i)); return s.toUpperCase(); }
function wstrN(b, o, chars) { let s = ''; for (let i = 0; i < chars; i++) s += String.fromCharCode(u16(b, o + i * 2)); return s; }
function f32(b, o) { if (o < 0 || o + 4 > b.length) return 0; return new DataView(b.buffer, b.byteOffset + o, 4).getFloat32(0, true); }
function f64(b, o) { if (o < 0 || o + 8 > b.length) return 0; return new DataView(b.buffer, b.byteOffset + o, 8).getFloat64(0, true); }
const signed = (v, bits) => (v >= 2 ** (bits - 1) ? v - 2 ** bits : v);

// characters not allowed in XML 1.0 are replaced with '_' (as reference EVTX renderers do) so the XML stays well-formed
// characters not allowed in XML 1.0 and unpaired UTF-16 surrogates (which cannot be encoded as UTF-8) become '_'
const BAD_XML = /[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
function xmlSafe(s) { return String(s).replace(BAD_XML, '_'); }
function xmlText(s) { return xmlSafe(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
/** A string value ends at its first NUL (as Windows renders it); the rest, when not empty, is kept for a note. */
function cutNul(str) {
  const i = str.indexOf('\x00');
  if (i < 0) return { text: str };
  const rest = trimEndNul(str.slice(i + 1));
  return rest ? { text: str.slice(0, i), afterNul: rest } : { text: str.slice(0, i) };
}
function nulNote(rest) { return rest ? `<!-- ${rest.length} characters after NUL: "${xmlSafe(rest).replace(/-(?=-)/g, '- ').replace(/-$/, '- ')}" -->` : ''; }
function xmlAttr(s) { return xmlText(s).replace(/"/g, '&quot;'); }

// ---------------------------------------------------------------------------
// Variant values
// ---------------------------------------------------------------------------
const FIXED = { 0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4, 0x09: 8, 0x0a: 8, 0x0b: 4, 0x0c: 8, 0x0d: 4, 0x0f: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8 };

/** Render one scalar of a fixed-width base type at o. */
/** One scalar of a fixed-width base type at o (arrayItem: floats and doubles inside arrays print with 32 digits, as Windows does). */
function scalar(b, o, base, size, arrayItem = false) {
  switch (base) {
    case 0x03: return String(signed(u8(b, o), 8));
    case 0x04: return String(u8(b, o));
    case 0x05: return String(signed(u16(b, o), 16));
    case 0x06: return String(u16(b, o));
    case 0x07: return String(i32(b, o));
    case 0x08: return String(u32(b, o));
    case 0x09: { const v = u64(b, o); return (v >= (1n << 63n) ? v - (1n << 64n) : v).toString(); }
    case 0x0a: return u64(b, o).toString();
    case 0x0b: return msvcG(f32(b, o), arrayItem ? 32 : 7, nanSign32(b, o));
    case 0x0c: return msvcG(f64(b, o), arrayItem ? 32 : 15, nanSign64(b, o));
    case 0x0d: return (size === 1 ? u8(b, o) : size === 2 ? u16(b, o) : u32(b, o)) !== 0 ? 'true' : 'false';
    case 0x0f: return guidStr(b, o);
    case 0x10: return size === 8 ? '0x' + u64(b, o).toString(16) : '0x' + u32(b, o).toString(16);
    case 0x14: return '0x' + u32(b, o).toString(16);
    case 0x15: return '0x' + u64(b, o).toString(16);
    case 0x11: return filetimeToIso(u64(b, o));
    case 0x12: return systemtimeIso(b, o);
    default: return hexUpper(b, o, size);
  }
}

/**
 * Parse a sized substitution value. Returns {text} (escaped later), {nested: offset, size}
 * for BinXml substitutions (rendered lazily), or null for NULL.
 */
function subValue(b, off, size, type) {
  const base = type & 0x7f;
  const isArray = (type & 0x80) !== 0;
  if (base === 0x00) return null;
  if (isArray) { const items = arrayValue(b, off, size, base); return { items, text: items.join(', ') }; }
  switch (base) {
    case 0x01: return cutNul(wstrN(b, off, size >> 1));
    case 0x02: return cutNul(latin(b, off, size));
    case 0x0e: return { text: hexUpper(b, off, size) };
    case 0x10: return { text: scalar(b, off, base, size) };
    case 0x13: return { text: sidStr(b, off, size)[0] };
    case 0x21: return { nested: off, size };
    case 0x0d: return { text: scalar(b, off, base, size) };
    default: {
      const w = FIXED[base];
      if (w && size < w) return { text: `(${TYPE_NAMES[base] || 'type 0x' + base.toString(16)} value too short: ${size} of ${w} bytes: ${hexUpper(b, off, size)})` };
      if (w) return { text: scalar(b, off, base, w) };
      return { text: hexUpper(b, off, size) };
    }
  }
}

/** Array substitution: list of item strings (Windows renders one element per item). */
function arrayValue(b, off, size, base) {
  const items = [];
  if (base === 0x01 || base === 0x02) {
    const str = base === 0x01 ? wstrN(b, off, size >> 1) : latin(b, off, size);
    return str.replace(/\x00$/, '').split('\x00');
  }
  if (base === 0x13) {
    let p = off; const end = off + size;
    while (p + 8 <= end) { const [s, len] = sidStr(b, p, end - p); items.push(s); p += len; }
    return items;
  }
  let w = FIXED[base];
  if (base === 0x10) w = size % 8 === 0 ? 8 : 4;
  if (!w) return [hexUpper(b, off, size)];
  for (let p = 0; p + w <= size; p += w) items.push(scalar(b, off + p, base, w, true));
  if (size % w) items.push(`(+${size % w} trailing bytes)`);
  return items;
}

/** Inline value (VALUE token): returns [text, consumed]. */
function inlineValue(b, off, type, end) {
  const base = type & 0x7f;
  switch (base) {
    case 0x00: return ['', 0];
    case 0x01: { const n = Math.min(u16(b, off), Math.max(0, (end - off - 2) >> 1)); const c = cutNul(wstrN(b, off + 2, n)); return [c.text, 2 + n * 2, c.afterNul]; }
    case 0x02: { const n = Math.min(u16(b, off), Math.max(0, end - off - 2)); const c = cutNul(latin(b, off + 2, n)); return [c.text, 2 + n, c.afterNul]; }
    case 0x0e: { const n = Math.min(u32(b, off), Math.max(0, end - off - 4)); return [hexUpper(b, off + 4, n), 4 + n]; }
    case 0x13: { const [s, len] = sidStr(b, off, end - off); return [s, len]; }
    default: {
      const w = FIXED[base] || (base === 0x10 ? 8 : 0);
      if (!w) return ['', end - off];
      return [scalar(b, off, base, w), w];
    }
  }
}

// ---------------------------------------------------------------------------
// BinXml renderer
// ---------------------------------------------------------------------------
/** Per-record rendering state (budget). */
function newRecordState(chunkState) {
  return { chunk: chunkState, nodes: 0, out: 0, start: Date.now(), stack: [], depth: 0 };
}
function tick(rs, n = 1) {
  rs.nodes += n;
  if (rs.nodes > EVTX_LIMITS.nodes) throw new BudgetError(`node budget of ${EVTX_LIMITS.nodes} exceeded`);
  if ((rs.nodes & 1023) < n && Date.now() - rs.start > EVTX_LIMITS.timeMs) throw new BudgetError(`time budget of ${EVTX_LIMITS.timeMs} ms exceeded`);
}
function emit(rs, s) {
  rs.out += s.length;
  const lim = rs.outLimit || EVTX_LIMITS.outputChars;
  if (rs.out > lim) throw new BudgetError(`output budget of ${lim} characters exceeded`);
  return s;
}

function readName(rs, off) {
  const b = rs.chunk.b;
  if (off + 8 > b.length) { rs.chunk.warn(`name structure at chunk offset 0x${off.toString(16)} lies outside the chunk`); return '?'; }
  const n = Math.min(u16(b, off + 6), (b.length - off - 8) >> 1);
  tick(rs, 1 + (n >> 6));
  return wstrN(b, off + 8, n);
}
function nameLen(b, off) { return 8 + u16(b, off + 6) * 2 + 2; }

/**
 * OpenStartElement header: token, [dependency id u16], data size u32, name offset u32.
 * The dependency id is absent in BinXml carried as a substitution value and in some
 * forwarded-event templates; it is detected the way reference parsers do: assume it
 * is present outside substitutions, and fall back when the size or the name offset
 * read with it cannot be valid (an inline name must start right after the header).
 */
function elementHeader(rs, pos) {
  const b = rs.chunk.b;
  const order = rs.inSub ? [9, 11] : [11, 9];
  for (const h of order) {
    const size = u32(b, pos + h - 8), nameOff = u32(b, pos + h - 4);
    if (size >= b.length || nameOff >= b.length || nameOff < 8) continue;
    if (nameOff > pos && nameOff !== pos + h + ((u8(b, pos) >> 4) & 0x04 ? 0 : 0)) continue;
    return { h, nameOff };
  }
  return { h: order[0], nameOff: u32(b, pos + order[0] - 4) };
}

/** Element at pos (OpenStartElement). Returns [xml, newPos]. */
function renderElement(rs, pos, subs) {
  const b = rs.chunk.b;
  if (++rs.depth > EVTX_LIMITS.depth) throw new BudgetError(`element nesting deeper than ${EVTX_LIMITS.depth}`);
  tick(rs);
  const flags = u8(b, pos) >> 4;
  const { h, nameOff } = elementHeader(rs, pos);
  let p = pos + h;
  if (nameOff > pos && nameOff < b.length) p = nameOff + nameLen(b, nameOff);
  const name = readName(rs, nameOff);
  if (flags & 0x04) p += 4; // attribute list size
  let attrs = '';
  let empty = false;
  for (;;) {
    if (p >= b.length) { rs.chunk.warn(`element <${name}> runs past the end of the chunk`); empty = true; break; }
    const tk = u8(b, p) & 0x0f;
    if (tk === T.ATTRIBUTE) { const r = renderAttribute(rs, p, subs); attrs += r.xml; p = r.pos; continue; }
    if (tk === T.CLOSE_START) { p++; break; }
    if (tk === T.CLOSE_EMPTY) { p++; empty = true; break; }
    rs.chunk.warn(`unexpected token 0x${hex2(u8(b, p))} in the attribute list of <${name}> at chunk offset 0x${p.toString(16)}`);
    break;
  }
  const parts = [];
  if (!empty) {
    for (;;) {
      if (p >= b.length) { rs.chunk.warn(`element <${name}> is not closed before the end of the chunk`); break; }
      const tk = u8(b, p) & 0x0f;
      if (tk === T.CLOSE_ELEM) { p++; break; }
      if (tk === T.END) break;
      const r = renderContent(rs, p, subs, false);
      parts.push(r);
      if (r.pos <= p) { rs.chunk.warn(`no progress at chunk offset 0x${p.toString(16)} inside <${name}>`); p = b.length; break; }
      p = r.pos;
    }
  }
  rs.depth--;
  // an element whose only content is a NULL optional substitution is not rendered (as Windows does)
  if (parts.length && parts.every((x) => x.nullSub) && parts.some((x) => x.cond)) return [emit(rs, ''), p];
  // an array substitution as the only content: one element per item
  if (parts.length === 1 && parts[0].items) {
    if (!parts[0].items.length) return [emit(rs, `<${name}${attrs}></${name}>`), p];
    return [emit(rs, parts[0].items.map((it) => (it === '' ? `<${name}${attrs}/>` : `<${name}${attrs}>${xmlText(it)}</${name}>`)).join('')), p];
  }
  const content = parts.map((x) => x.xml).join('');
  const xml = content === '' ? `<${name}${attrs}/>` : `<${name}${attrs}>${content}</${name}>`;
  return [emit(rs, xml), p];
}

function renderAttribute(rs, pos, subs) {
  const b = rs.chunk.b;
  tick(rs);
  let p = pos + 1;
  const nameOff = u32(b, p); p += 4;
  if (nameOff > pos && nameOff < b.length) p = nameOff + nameLen(b, nameOff);
  const name = readName(rs, nameOff);
  // the value is one or more value tokens (text, substitutions, character and entity references)
  let val = '', anyValue = false, allNull = true, allCond = true;
  for (let k = 0; p < b.length && k < 4096; k++) {
    const tk = u8(b, p) & 0x0f;
    if (![T.VALUE, T.NORMAL_SUB, T.COND_SUB, T.CHARREF, T.ENTITYREF].includes(tk)) break;
    const r = renderContent(rs, p, subs, true);
    if (r.pos <= p) break;
    p = r.pos; anyValue = true;
    if (!r.omit && !r.nullSub) allNull = false;
    if (!r.cond) allCond = false;
    val += r.xml;
  }
  // an attribute whose value is only NULL optional substitutions is not rendered; empty values are kept (as Windows does)
  if (anyValue && allNull && allCond) return { xml: '', pos: p };
  return { xml: ` ${name}="${val}"`, pos: p };
}

/**
 * One content token. asAttr: value of an attribute (escaped for attributes;
 * a NULL conditional substitution omits the attribute).
 */
function renderContent(rs, pos, subs, asAttr) {
  const b = rs.chunk.b;
  const tk = u8(b, pos) & 0x0f;
  tick(rs);
  switch (tk) {
    case T.VALUE: {
      const [s, n, after] = inlineValue(b, pos + 2, u8(b, pos + 1), b.length);
      return { xml: asAttr ? xmlAttr(s) : xmlText(s) + nulNote(after), pos: pos + 2 + n };
    }
    case T.NORMAL_SUB: case T.COND_SUB: {
      const idx = u16(b, pos + 1);
      const p = pos + 4;
      const sub = subs[idx];
      if (idx >= subs.length) rs.missingSubs = (rs.missingSubs || 0) + 1;
      if (idx >= subs.length) rs.chunk.warn(`substitution index ${idx} is beyond the ${subs.length} substitutions supplied (chunk offset 0x${pos.toString(16)})`);
      const cond = tk === T.COND_SUB;
      if (!sub || sub.value === null) return { xml: '', pos: p, nullSub: true, cond };
      if (sub.value.nested !== undefined) {
        const x = renderNested(rs, sub.value.nested, sub.value.size);
        return { xml: asAttr ? xmlAttr(x) : x, pos: p };
      }
      if (sub.value.items && !asAttr) return { xml: xmlText(sub.value.text), items: sub.value.items, pos: p };
      return { xml: asAttr ? xmlAttr(sub.value.text) : xmlText(sub.value.text) + nulNote(sub.value.afterNul), pos: p };
    }
    case T.OPEN_START: { const [x, np] = renderElement(rs, pos, subs); return { xml: x, pos: np }; }
    case T.CDATA: {
      const n = u16(b, pos + 1);
      const chars = Math.min(n, (b.length - pos - 3) >> 1);
      // Windows renders a space after every CDATA section; reproduced so the text matches its output
      return { xml: `<![CDATA[${xmlSafe(trimEndNul(wstrN(b, pos + 3, chars))).replace(/\]\]>/g, ']]]]><![CDATA[>')}]]> `, pos: pos + 3 + chars * 2 };
    }
    case T.CHARREF: return { xml: `&#x${u16(b, pos + 1).toString(16).padStart(4, '0')};`, pos: pos + 3 };
    case T.ENTITYREF: {
      const nameOff = u32(b, pos + 1); let p = pos + 5;
      if (nameOff > pos && nameOff < b.length) p = nameOff + nameLen(b, nameOff);
      return { xml: `&${readName(rs, nameOff)};`, pos: p };
    }
    case T.PI_TARGET: {
      const nameOff = u32(b, pos + 1); let p = pos + 5;
      if (nameOff > pos && nameOff < b.length) p = nameOff + nameLen(b, nameOff);
      return { xml: `<?${readName(rs, nameOff)}`, pos: p };
    }
    case T.PI_DATA: {
      const n = Math.min(u16(b, pos + 1), (b.length - pos - 3) >> 1);
      return { xml: ` ${wstrN(b, pos + 3, n)}?>`, pos: pos + 3 + n * 2 };
    }
    case T.TEMPLATE: { const r = renderTemplateInstance(rs, pos, false); return { xml: r.xml, pos: r.pos }; }
    case T.FRAGMENT: return { xml: '', pos: pos + 4 };
    default:
      rs.chunk.warn(`unknown BinXml token 0x${hex2(u8(b, pos))} at chunk offset 0x${pos.toString(16)}`);
      return { xml: '', pos: b.length };
  }
}

/** A nested BinXml fragment passed as a substitution (UserData / EventData blocks). */
function renderNested(rs, off, size) {
  const b = rs.chunk.b;
  if (off + size > b.length) { rs.chunk.warn(`nested BinXml at chunk offset 0x${off.toString(16)} runs past the chunk`); }
  const saved = rs.inSub;
  rs.inSub = true;
  try { return renderFragment(rs, off, true).xml; } finally { rs.inSub = saved; }
}

/** Fragment: optional fragment header, then one template instance or an element tree, until EndOfStream. */
function renderFragment(rs, pos, fromSub = false) {
  const b = rs.chunk.b;
  let p = pos, xml = '';
  for (let guard = 0; p < b.length; guard++) {
    tick(rs);
    const tk = u8(b, p) & 0x0f;
    if (tk === T.END) { p++; break; }
    if (tk === T.FRAGMENT) { p += 4; continue; }
    if (tk === T.TEMPLATE) {
      const r = renderTemplateInstance(rs, p, fromSub); xml += r.xml;
      if (r.pos <= p) break;
      p = r.pos;
      // after a template instance only a further element, instance or the end may follow
      const nt = u8(b, p) & 0x0f;
      if (nt === T.OPEN_START || nt === T.TEMPLATE || nt === T.END) continue;
      break;
    }
    if (tk === T.OPEN_START) { const [x, np] = renderElement(rs, p, []); xml += x; if (np <= p) break; p = np; continue; }
    if (guard === 0) rs.chunk.warn(`fragment at chunk offset 0x${pos.toString(16)} starts with token 0x${hex2(u8(b, p))}`);
    break;
  }
  return { xml, pos: p };
}

/** Template instance at pos. */
function renderTemplateInstance(rs, pos, fromSub) {
  const cs = rs.chunk, b = cs.b;
  tick(rs);
  const tplOff = u32(b, pos + 6);
  if (tplOff + 24 > b.length || tplOff < 512) {
    cs.warn(`template instance at chunk offset 0x${pos.toString(16)} points to template offset 0x${tplOff.toString(16)} outside the chunk records area`);
    return { xml: '', pos: b.length };
  }
  const dataLen = u32(b, tplOff + 20);
  const resident = tplOff > pos;
  if (tplOff + 24 + dataLen > b.length) {
    cs.warn(`template at chunk offset 0x${tplOff.toString(16)} declares ${dataLen} bytes, past the end of the chunk`);
    return { xml: '', pos: b.length };
  }
  if (!cs.templates.has(tplOff)) cs.templates.set(tplOff, { guid: guidStr(b, tplOff + 4), dataLen, uses: 0, failures: 0 });
  const tinfo = cs.templates.get(tplOff);
  tinfo.uses++;
  let p = pos + 10 + (resident ? 24 + dataLen : 0);
  // substitution array: every count and size checked against the chunk
  const subCount = u32(b, p); p += 4;
  if (subCount * 4 > b.length - p) {
    cs.warn(`template instance at chunk offset 0x${pos.toString(16)} declares ${subCount} substitutions, more than fit in the chunk`);
    return { xml: '', pos: b.length };
  }
  const decls = [];
  for (let i = 0; i < subCount; i++) { decls.push({ size: u16(b, p), type: u8(b, p + 2) }); p += 4; }
  tick(rs, subCount);
  const subs = [];
  for (const d of decls) {
    if (p + d.size > b.length) { cs.warn(`substitution values of the template instance at chunk offset 0x${pos.toString(16)} run past the chunk`); break; }
    subs.push({ type: d.type, size: d.size, value: subValue(b, p, d.size, d.type) });
    p += d.size;
  }
  if (tinfo.failures >= EVTX_LIMITS.poisonAfter) {
    return { xml: emit(rs, `<!-- template at chunk offset 0x${tplOff.toString(16)} not expanded: it exceeded the rendering budget ${tinfo.failures} times in this chunk -->`), pos: p };
  }
  if (rs.stack.includes(tplOff)) {
    tinfo.failures = EVTX_LIMITS.poisonAfter;
    throw new BudgetError(`template at chunk offset 0x${tplOff.toString(16)} instantiates itself (template self-reference)`, tplOff);
  }
  rs.stack.push(tplOff);
  let body = '';
  try {
    body = renderTemplateBody(rs, tplOff + 24, subs);
  } catch (e) {
    // only live records count towards giving up on a template, so the result never depends on which records were rendered
    if (e instanceof BudgetError && !rs.recovered) tinfo.failures++;
    throw e;
  } finally { rs.stack.pop(); }
  return { xml: body, pos: p };
}

function renderTemplateBody(rs, pos, subs) {
  const b = rs.chunk.b;
  let p = pos, xml = '';
  while (p < b.length) {
    tick(rs);
    const tk = u8(b, p) & 0x0f;
    if (tk === T.END) break;
    if (tk === T.FRAGMENT) { p += 4; continue; }
    if (tk === T.OPEN_START) { const [x, np] = renderElement(rs, p, subs); xml += x; if (np <= p) break; p = np; continue; }
    if (tk === T.TEMPLATE) { const r = renderTemplateInstance(rs, p, false); xml += r.xml; if (r.pos <= p) break; p = r.pos; continue; }
    const r = renderContent(rs, p, subs, false);
    xml += r.xml; if (r.pos <= p) break; p = r.pos;
  }
  return xml;
}

// ---------------------------------------------------------------------------
// Container
// ---------------------------------------------------------------------------
function parseFileHeader(b) {
  return {
    magic: latin(b, 0, 8),
    firstChunk: u64(b, 8), lastChunk: u64(b, 16), nextRecordId: u64(b, 24),
    headerSize: u32(b, 32), minorVersion: u16(b, 36), majorVersion: u16(b, 38),
    headerBlockSize: u16(b, 40), chunkCount: u16(b, 42),
    flags: u32(b, 120), checksum: u32(b, 124), checksumCalc: crc32(b, 0, 0, Math.min(120, b.length)),
  };
}

/**
 * Validate a record at chunk offset o. Returns {size, incomplete} or null. A record
 * whose trailing size copy is still zero (the newest record of a log that was not
 * closed) is accepted when its BinXml starts with a fragment header.
 */
function recordAt(c, o, end, allowIncomplete = true) {
  if (o + 28 > end || u32(c, o) !== 0x00002a2a) return null;
  const size = u32(c, o + 4);
  if (size < 28 || o + size > end || size > CHUNK_SIZE) return null;
  const trailer = u32(c, o + size - 4);
  if (trailer === size) return { size, incomplete: false };
  if (allowIncomplete && trailer === 0 && c[o + 24] === 0x0f && c[o + 25] === 0x01 && c[o + 26] === 0x01) return { size, incomplete: true };
  return null;
}

/** Cheap well-formedness check: balanced, matching tags and no stray markup characters. */
function wellFormed(xml) {
  if (!xml) return false;
  const stack = [];
  const re = /<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+="[^"<]*")*)\s*(\/?)>|<!\[CDATA\[[\s\S]*?\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|([^<]+)|(<)/g;
  let m, roots = 0;
  while ((m = re.exec(xml))) {
    if (m[6]) return false;
    if (m[5] !== undefined) { if (!stack.length && m[5].trim()) return false; if (/[<>]|&(?!(amp|lt|gt|quot|apos|#x?[0-9a-fA-F]+);)/.test(m[5])) return false; continue; }
    if (!m[2]) continue;
    if (m[1]) { if (stack.pop() !== m[2]) return false; continue; }
    if (!stack.length) roots++;
    if (!m[4]) stack.push(m[2]);
  }
  return stack.length === 0 && roots === 1;
}

function extractFields(xml) {
  const get = (re) => { const m = xml.match(re); return m ? m[1] : ''; };
  return {
    eventId: get(/<EventID[^>]*>(\d+)<\/EventID>/),
    provider: get(/<Provider[^>]*\sName="([^"]*)"/),
    level: get(/<Level>(\d+)<\/Level>/),
    computer: get(/<Computer>([^<]*)<\/Computer>/),
    channel: get(/<Channel>([^<]*)<\/Channel>/),
    timeCreated: get(/<TimeCreated[^>]*SystemTime="([^"]*)"/),
  };
}

/**
 * Parse an EVTX file. opts.render(i) decides whether record number i (0-based,
 * file order) is rendered; others keep xml = null.
 */
export function parseEvtx(bytes, opts = {}) {
  const warnings = [];
  const res = { ok: false, warnings, records: [], chunks: [], findings: [] };
  if (!bytes || bytes.length < 8) { res.error = 'File too small to be an EVTX log.'; return res; }
  const magic = latin(bytes, 0, 8);
  if (magic !== FILE_MAGIC) {
    if (magic === CHUNK_MAGIC) res.error = 'This is a bare EVTX chunk ("ElfChnk"), not a whole log: the 4096-byte "ElfFile" header is missing. Prepend a file header or carve the full log.';
    else res.error = 'Not an EVTX file: signature "ElfFile\\0" not found at offset 0.';
    return res;
  }
  if (bytes.length < HEADER_BLOCK) { res.error = `EVTX file truncated: ${bytes.length} bytes, smaller than the 4096-byte file header block.`; return res; }
  const header = parseFileHeader(bytes);
  res.header = header;
  const dirty = (header.flags & 1) !== 0;
  // flag 0x0004 (format 3.2): checksums are not written; a stored value of 0 is then expected
  const noCrc = (header.flags & 4) !== 0;
  res.noCrc = noCrc;
  if (header.checksum !== header.checksumCalc && !(noCrc && header.checksum === 0)) res.findings.push(`File header CRC32 mismatch: stored ${h32(header.checksum)}, computed ${h32(header.checksumCalc)} (header modified or corrupt).`);
  const slots = Math.ceil((bytes.length - HEADER_BLOCK) / CHUNK_SIZE);
  if (slots !== header.chunkCount) warnings.push(`File holds ${slots} chunk slot(s); the header declares ${header.chunkCount} chunk(s).`);
  const render = typeof opts.render === 'function' ? opts.render : () => true;
  const keep = typeof opts.keep === 'function' ? opts.keep : () => true;
  const onRecord = typeof opts.onRecord === 'function' ? opts.onRecord : null;
  const fileStart = Date.now();
  let fileTimeHit = false;
  let index = 0;
  for (let ci = 0; ci < slots; ci++) {
    const base = HEADER_BLOCK + ci * CHUNK_SIZE;
    const c = bytes.subarray(base, Math.min(base + CHUNK_SIZE, bytes.length));
    const info = { index: ci, offset: base, valid: false, recordCount: 0, carved: 0, slack: 0 };
    const chunkWarn = (m) => { warnings.push(`chunk ${ci}: ${m}`); };
    const cs = { b: c, templates: new Map(), warnCount: 0, warn: (m) => { if (cs.warnCount++ < 50) chunkWarn(m); else if (cs.warnCount === 51) chunkWarn('further warnings for this chunk suppressed'); } };
    if (c.length < CHUNK_SIZE) chunkWarn(`partial chunk: ${c.length} of ${CHUNK_SIZE} bytes present (file truncated)`);
    const sigOk = latin(c, 0, 8) === CHUNK_MAGIC && c.length >= 512;
    let spans = [];
    const live = new Map(); // "recordId:size" -> chunk offset of the live record, to spot identical slack copies
    if (sigOk) {
      info.valid = true;
      info.firstRecordNum = u64(c, 8); info.lastRecordNum = u64(c, 16);
      info.firstRecordId = u64(c, 24); info.lastRecordId = u64(c, 32);
      info.lastRecordOffset = u32(c, 44);
      info.freeOffset = u32(c, 48);
      const hcalc = crc32(c, crc32(c, 0, 0, 120), 128, 512);
      info.headerCrcOk = hcalc === u32(c, 124);
      const free = info.freeOffset;
      if (free < 512 || free > c.length) {
        chunkWarn(`free-space offset 0x${free.toString(16)} is invalid; records are carved by signature instead`);
        spans.push({ start: 512, end: c.length, carve: true });
        info.dataCrcOk = null;
      } else {
        const dcalc = crc32(c, 0, 512, free);
        info.dataCrcOk = dcalc === u32(c, 52);
        if (noCrc && u32(c, 52) === 0) info.dataCrcOk = null;
        if (info.dataCrcOk === false) res.findings.push(`chunk ${ci} @0x${base.toString(16)}: event-records CRC32 mismatch (stored ${h32(u32(c, 52))}, computed ${h32(dcalc)}) - records were modified after the chunk was closed or the chunk is corrupt${dirty ? '; the log is flagged dirty, so the chunk being written may legitimately carry a stale value' : ''}.`);
        spans.push({ start: 512, end: free, carve: false });
        spans.push({ start: free, end: c.length, carve: true, slack: true });
      }
      if (noCrc && u32(c, 124) === 0) info.headerCrcOk = null;
      if (info.headerCrcOk === false) res.findings.push(`chunk ${ci} @0x${base.toString(16)}: chunk header CRC32 mismatch (stored ${h32(u32(c, 124))}, computed ${h32(hcalc)}) - header fields (record numbers, offsets, string/template tables) were changed or are corrupt.`);
    } else {
      const allZero = c.every((x) => x === 0);
      if (allZero) { if (ci < header.chunkCount) chunkWarn(`no ElfChnk signature at 0x${base.toString(16)}: the chunk is zero-filled (skipped)`); }
      else { chunkWarn(`no ElfChnk signature at 0x${base.toString(16)}: damaged chunk; records carved by signature`); spans.push({ start: 0, end: c.length, carve: true }); }
    }
    for (const sp of spans) {
      let o = sp.start;
      while (o + 28 <= sp.end) {
        const ra = recordAt(c, o, sp.carve ? c.length : sp.end, !sp.slack);
        const size = ra ? ra.size : 0;
        if (!size) {
          if (!sp.carve) {
            chunkWarn(`invalid record at chunk offset 0x${o.toString(16)}; carving the rest of the chunk by signature`);
            sp.carve = true;
          }
          o++;
          continue;
        }
        const recordId = u64(c, o + 8);
        const rec = { recordId, written: filetimeToIso(u64(c, o + 16)), chunk: ci, offset: base + o, xml: null, fields: null };
        if (sp.slack) rec.recovered = 'chunk slack (after the free-space offset)';
        else if (sp.carve) rec.recovered = 'carved by signature';
        if (ra.incomplete) { rec.incompleteTrailer = true; rec.recovered = (rec.recovered ? rec.recovered + '; ' : '') + 'incomplete trailer (trailing size not yet written)'; }
        let same = -1;
        if (sp.carve || sp.slack) {
          const lo = live.get(recordId + ':' + size);
          if (lo !== undefined && lo !== o) { same = lo; for (let k = 0; k < size; k++) if (c[lo + k] !== c[o + k]) { same = -1; break; } }
        } else { live.set(recordId + ':' + size, o); if (size > (cs.maxLiveSize || 0)) cs.maxLiveSize = size; }
        if (same >= 0) {
          // a byte-identical copy of a live record: not rendered again (it would read the same templates)
          rec.identicalTo = recordId;
          rec.recovered += `; identical to live record ${recordId} at file offset 0x${(base + same).toString(16)}`;
          if (render(index)) rec.xml = `<!-- identical to live record ${recordId}: the bytes match the live copy at file offset 0x${(base + same).toString(16)} -->`;
        } else if (render(index) && !fileTimeHit) {
          if (Date.now() - fileStart > EVTX_LIMITS.fileTimeMs) { fileTimeHit = true; warnings.push(`file time limit of ${EVTX_LIMITS.fileTimeMs / 1000} s reached; remaining records are listed without rendering`); }
          else {
            const rs = newRecordState(cs);
            // a recovered record may only grow to what the live records of this chunk needed (x4, at least 64 KB):
            // past that it is being read against templates that were overwritten
            if (rec.recovered) { rs.recovered = true; rs.outLimit = Math.min(EVTX_LIMITS.outputChars, Math.max(65536, 16 * (cs.maxLiveSize || 0))); }
            try { rec.xml = renderFragment(rs, o + 24).xml; }
            catch (e) {
              if (e instanceof BudgetError && rec.recovered) {
                rec.unrenderable = true;
                rec.xml = `<RecoveredRecord offset="0x${(base + o).toString(16)}" size="${size}" status="not renderable: output exceeded the budget (the templates or names it refers to were probably overwritten)"/>`;
              } else if (e instanceof BudgetError) { rec.xml = `<!-- record not rendered: ${e.message} -->`; rec.budget = e.message; warnings.push(`chunk ${ci} record ${recordId}: rendering stopped (${e.message})`); }
              else if (e instanceof RangeError) { rec.xml = `<!-- record not rendered: ${e.message} -->`; rec.budget = e.message; warnings.push(`chunk ${ci} record ${recordId}: rendering failed (${e.message})`); }
              else throw e;
            }
            if (rec.recovered && !rec.budget && !wellFormed(rec.xml)) {
              rec.unrenderable = true;
              rec.xml = `<RecoveredRecord offset="0x${(base + o).toString(16)}" size="${size}" status="not renderable: the rendered XML is malformed (the templates or names it refers to were probably overwritten)"/>`;
            }
            if (rs.missingSubs && !rec.unrenderable) rec.missingSubs = rs.missingSubs;
            rec.fields = extractFields(rec.xml);
          }
        }
        if (keep(index)) res.records.push(rec);
        if (onRecord) onRecord(rec, index);
        index++;
        if (sp.slack) info.slack++; else if (sp.carve) info.carved++; else info.recordCount++;
        o += size;
      }
    }
    info.templates = cs.templates.size;
    res.chunks.push(info);
  }
  res.recordTotal = index;
  res.dirty = dirty;
  res.ok = true;
  return res;
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
const SUMMARY_RECORDS = 100000;
const DEFAULT_RECORDS = 10000;
const isEvtxHead = (h) => h.length >= 8 && (latin(h, 0, 8) === FILE_MAGIC || latin(h, 0, 8) === CHUNK_MAGIC);

function decode(input) {
  if (isEmptyInput(input)) return { err: 'Error: no input bytes supplied.' };
  if (!headMatches(input, isEvtxHead, 16)) return { err: 'Error: Not an EVTX file: signature "ElfFile\\0" not found at offset 0.' };
  let bytes; try { bytes = readInput(input, isEvtxHead); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { err: 'Error: no input bytes supplied.' };
  return { bytes };
}

function finish(R, warnings) {
  if (warnings && warnings.length && !R.full) {
    R.pushAll(warningLines(warnings, printable));
  }
  return R.toString() + (R.full ? `\n\nOutput stopped: the report reached the ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB limit.` : '');
}

export function evtxInfo(input) {
  const d = decode(input); if (d.err) return d.err;
  const bytes = d.bytes;
  const byId = new Map(), byProv = new Map();
  let carved = 0, summarized = 0;
  const budget = [];
  const res = parseEvtx(bytes, {
    render: (i) => i < SUMMARY_RECORDS,
    keep: () => false,
    onRecord: (r) => {
      if (r.recovered) carved++;
      if (r.budget && budget.length < 10000) budget.push(r);
      if (!r.fields) return;
      summarized++;
      const f = r.fields;
      byId.set(f.eventId || '(none)', (byId.get(f.eventId || '(none)') || 0) + 1);
      byProv.set(f.provider || '(none)', (byProv.get(f.provider || '(none)') || 0) + 1);
    },
  });
  if (res.error) return 'Error: ' + res.error;
  const h = res.header;
  const R = new Report();
  const L = [];
  title(L, 'Windows Event Log (EVTX)');
  kv(L, 'File size', fmtSize(bytes.length));
  section(L, 'File header');
  kv(L, '  Version', h.majorVersion + '.' + h.minorVersion);
  kv(L, '  Chunks (header)', String(h.chunkCount));
  kv(L, '  Chunk slots in file', String(res.chunks.length));
  kv(L, '  First/last chunk', h.firstChunk + ' / ' + h.lastChunk);
  kv(L, '  Next record id', h.nextRecordId.toString());
  kv(L, '  Flags', h32(h.flags) + (h.flags & 1 ? ' DIRTY (not cleanly closed)' : '') + (h.flags & 2 ? ' FULL' : '') + (h.flags & 4 ? ' NO_CRC32 (checksums not written)' : ''));
  kv(L, '  Header CRC32', res.noCrc && h.checksum === 0 ? 'not written (flag 0x0004)' : h.checksum === h.checksumCalc ? 'valid' : `MISMATCH (stored ${h32(h.checksum)}, computed ${h32(h.checksumCalc)})`);
  kv(L, '  Records', String(res.recordTotal) + (carved ? ` (${carved} recovered: carved, chunk slack or incomplete trailer)` : ''));
  section(L, 'Integrity findings');
  if (res.findings.length) for (const f of res.findings) L.push('  - ' + f);
  else L.push(res.noCrc ? '  none (checksums are not written in this log: flag 0x0004)' : '  none: file header, chunk header and event-record CRC32s all match');
  R.pushAll(L); L.length = 0;
  section(L, 'Chunks');
  R.pushAll(L); L.length = 0;
  const crc = (v) => (v === null ? 'n/a' : v ? 'ok' : 'BAD');
  for (const c of res.chunks) {
    if (!c.valid) { if (!R.push(`  chunk ${c.index} @0x${c.offset.toString(16)}  INVALID (no chunk signature)` + (c.carved ? `, ${c.carved} records carved` : ''))) break; continue; }
    if (!R.push(`  chunk ${c.index} @0x${c.offset.toString(16)}  records ${c.firstRecordNum}-${c.lastRecordNum} (ids ${c.firstRecordId}-${c.lastRecordId}), ${c.recordCount} parsed`
      + (c.carved ? `, ${c.carved} carved` : '') + (c.slack ? `, ${c.slack} in slack` : '')
      + `; header CRC ${crc(c.headerCrcOk)}, records CRC ${crc(c.dataCrcOk)}; ${c.templates} templates`)) break;
  }
  section(L, 'Event IDs' + (summarized < res.recordTotal ? ` (first ${summarized} of ${res.recordTotal} records; use EVTX Records with Offset for the rest)` : ''));
  for (const [id, n] of [...byId.entries()].sort((a, b) => b[1] - a[1])) L.push(`  EventID ${id}: ${n}`);
  section(L, 'Providers');
  for (const [pv, n] of [...byProv.entries()].sort((a, b) => b[1] - a[1])) L.push(`  ${pv}: ${n}`);
  if (budget.length) { section(L, 'Records not rendered'); for (const r of budget) L.push(`  record ${r.recordId} (chunk ${r.chunk}): ${r.budget}`); }
  R.pushAll(L);
  return finish(R, res.warnings);
}

export function evtxRecords(input, evtxMaxRecords, evtxOffset) {
  const d = decode(input); if (d.err) return d.err;
  const bytes = d.bytes;
  const unset = evtxMaxRecords === undefined || evtxMaxRecords === null || evtxMaxRecords === '';
  const max = unset ? DEFAULT_RECORDS : Number(evtxMaxRecords) > 0 ? Math.floor(Number(evtxMaxRecords)) : 0;
  const skip = Number(evtxOffset) > 0 ? Math.floor(Number(evtxOffset)) : 0;
  // records are streamed into the report as they are rendered (nothing is kept), so "0 = all" on a
  // big log costs the report size, not the log size; rendering stops once the report cap is reached
  const body = new Report();
  let shown = 0, stoppedAt = -1;
  const inWin = (i) => stoppedAt < 0 && i >= skip && (!max || i < skip + max);
  const res = parseEvtx(bytes, {
    render: inWin, keep: () => false,
    onRecord: (r, i) => {
      if (!inWin(i)) return;
      const block = `\n-- record ${r.recordId} (chunk ${r.chunk}, file offset 0x${r.offset.toString(16)}, written ${r.written || '(unknown)'})${r.recovered ? ' [' + r.recovered + ']' : ''}${r.missingSubs ? ` [rendered with ${r.missingSubs} missing substitution(s) - incomplete]` : ''}\n` + prettyXml(r.xml);
      if (!body.push(block)) { stoppedAt = i; return; }
      shown++;
    },
  });
  if (res.error) return 'Error: ' + res.error;
  const R = new Report();
  const L = [];
  title(L, 'EVTX Records');
  kv(L, 'Total records', String(res.recordTotal));
  if (res.findings.length) kv(L, 'Integrity', res.findings.length + ' CRC32 finding(s); run EVTX Info for details');
  R.pushAll(L);
  R.page(skip, shown, res.recordTotal);
  for (const l of body.lines) R.lines.push(l); // the body was measured against the same cap
  R.len += body.len;
  R.push('');
  if (stoppedAt >= 0) R.push(`Output stopped at the ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB report limit (see the paging line at the top).`);
  return finish(R, res.warnings);
}

/** Indent the rendered XML; text content is never altered. */
function prettyXml(xml) {
  if (xml === null || xml === undefined) return '  (not rendered)';
  if (!xml) return '  (empty)';
  const toks = xml.match(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<[^>]*>|[^<]+/g) || [];
  const isOpen = (t) => t.startsWith('<') && !t.startsWith('</') && !t.startsWith('<!') && !t.startsWith('<?') && !t.endsWith('/>');
  const out = [];
  let depth = 0;
  const pad = () => '  ' + '  '.repeat(Math.max(0, depth));
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    // <a>text</a> stays on one line
    if (isOpen(t) && i + 2 < toks.length && !toks[i + 1].startsWith('<') && toks[i + 2].startsWith('</')) { out.push(pad() + t + toks[i + 1] + toks[i + 2]); i += 2; continue; }
    if (t.startsWith('</')) { depth--; out.push(pad() + t); continue; }
    out.push(pad() + t);
    if (isOpen(t)) depth++;
  }
  return out.join('\n');
}

function pushWarn(L, warnings) {
  L.push(...warningLines(warnings, printable));
}

export const OPS = guardOps([
  { id: 'evtx_info', name: 'EVTX Info', category: 'forensic_artifacts', func: evtxInfo, params: [] },
  { id: 'evtx_records', name: 'EVTX Records', category: 'forensic_artifacts', func: evtxRecords, params: ['evtxMaxRecords', 'evtxOffset'] },
]);

export const PARAMS = {
  evtxMaxRecords: { type: 'number', label: 'Max records', description: 'Event records to render per page (0 = all, still capped by the report size limit)', default: 10000 },
  evtxOffset: { type: 'number', label: 'Offset', description: 'Number of records to skip before rendering (file order)', default: 0 },
};
