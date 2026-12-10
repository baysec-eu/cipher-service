// Binary-capable parameter values (salt, info, AAD, nonce, IV, key ...).
//
// A parameter value plus its sibling format select (paramDefsBinary.js):
//   'text'    UTF-8 bytes of the value
//   'hex'     hex digits (separators: whitespace, ':', '-', ','; 0x / \x prefixes)
//   'base64'  standard or URL-safe base64, padding optional
//   'file'    data: URL of an attached file (data:<mime>;name=..;base64,..)
// Errors name the field: "Salt is not valid hex".
// Worker-safe: no window / document access.

export const BINARY_FORMATS = ['text', 'hex', 'base64', 'file'];

const utf8 = (s) => new TextEncoder().encode(String(s));

export function hexToBytesStrict(value, label = 'Value') {
  return fieldHexBytes(value, label);
}

export function base64ToBytesStrict(value, label = 'Value') {
  const s = String(value);
  const r = scanBase64(s);
  if (r.bad !== undefined) throw new Error(`${label} is not valid base64: "${showChar(s, r.bad)}" at position ${r.bad + 1} is not a Base64 character`);
  if (r.badLength !== undefined) throw new Error(`${label} is not valid base64: ${r.badLength} characters cannot form whole bytes`);
  try { return base64BodyToBytes(r.body); } catch { throw new Error(`${label} is not valid base64`); }
}

export function dataUrlToBytes(value, label = 'Value') {
  const s = String(value);
  const m = /^data:([^,]*),([\s\S]*)$/.exec(s.trim());
  if (!m) throw new Error(`${label} is not an attached file (data: URL); attach a file or pick another format`);
  if (/;base64$/i.test(m[1])) return base64ToBytesStrict(m[2], label);
  // percent-encoded payload: %XX -> byte, other characters as UTF-8
  const out = [];
  const p = m[2];
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '%' && /^[0-9a-fA-F]{2}$/.test(p.substr(i + 1, 2))) { out.push(parseInt(p.substr(i + 1, 2), 16)); i += 2; } else out.push(...utf8(p[i]));
  }
  return Uint8Array.from(out);
}

/**
 * Bytes of a parameter value in the given format. `label` names the field in
 * errors. Empty / absent values give an empty array (callers decide what empty
 * means). A Uint8Array is returned unchanged.
 */
export function toBytes(value, format = 'text', label = 'Value') {
  if (value instanceof Uint8Array) return value;
  if (value === undefined || value === null) return new Uint8Array(0);
  const s = String(value);
  switch (String(format || 'text').toLowerCase()) {
    case 'text': case 'utf8': case 'utf-8': case 'ascii': return utf8(s);
    case 'hex': return hexToBytesStrict(s, label);
    case 'base64': return base64ToBytesStrict(s, label);
    case 'file': return s === '' ? new Uint8Array(0) : dataUrlToBytes(s, label);
    default: throw new Error(`${label}: unknown format "${format}" (use text, hex, base64 or file)`);
  }
}

/** true when the value is empty (absent, '' or a zero-length array). */
export function isEmptyValue(value) {
  return value === undefined || value === null || (value instanceof Uint8Array ? value.length === 0 : String(value) === '');
}

/**
 * Value for an op whose own parsing is the legacy behaviour: the default
 * format (or 'auto', or no format) passes the value through unchanged; any
 * other format hands the op the value's bytes. Empty values pass through.
 */
export function bytesUnlessDefault(value, format, dflt, label = 'Value') {
  const f = format === undefined || format === null || format === '' ? dflt : String(format).toLowerCase();
  if (f === dflt || f === 'auto' || isEmptyValue(value)) return value;
  return toBytes(value, f, label);
}

/**
 * A hex value (format 'hex', or absent with a hex default) read by the shared
 * strict hex reader; anything else (other formats, bytes, empty) unchanged.
 */
export function hexStrictUnlessOther(value, format, dflt, label = 'Value') {
  const f = format === undefined || format === null || format === '' ? dflt : String(format).toLowerCase();
  if (f !== 'hex' || value instanceof Uint8Array || isEmptyValue(value)) return value;
  return fieldHexBytes(String(value), label);
}

/**
 * Output bytes in a chosen form: 'text' UTF-8 (invalid sequences replaced,
 * the long-standing decrypt output), 'hex', 'base64', or 'bytes' (the array).
 */
export function fromBytes(bytes, format = 'text') {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  switch (String(format || 'text').toLowerCase()) {
    case 'hex': return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    case 'base64': { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
    case 'bytes': case 'raw': case 'binary': return b;
    default: return new TextDecoder().decode(b);
  }
}

// ---------------------------------------------------------------------------
// Fixed-size key / nonce bytes with errors that name the field, the format it
// was read as and the sizes the algorithm takes:
//   "Key is 20 bytes (read as Base64); Salsa20 needs 16 or 32"
// Hex errors avoid the words the pipeline maps to "the input is not valid hex"
// (the field is not the input).
const READ_AS = { text: 'Text', utf8: 'Text', 'utf-8': 'Text', ascii: 'Text', hex: 'hex', base64: 'Base64', file: 'a file' };
const OF_READING = { hex: 'hex', base64: 'Base64', text: 'text', file: 'file' };

const HEX_DIGIT = /[0-9a-fA-F]/;
const HEX_SEP = /[\s:,\-]/;
const showChar = (s, i) => {
  const c = s.codePointAt(i);
  return c < 0x20 || c === 0x7f ? `\\x${c.toString(16).padStart(2, '0')}` : String.fromCodePoint(c);
};

// Scan hex text: digits plus common separators (whitespace / newlines, ':',
// '-', ','), 0x prefixes (at the start of a group) and \x prefixes. Returns
// { digits, groups } or { bad: index } for the first other character.
function scanHex(s) {
  let digits = '';
  const groups = [];
  let cur = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '0' && cur === 0 && (s[i + 1] === 'x' || s[i + 1] === 'X')) { i++; continue; }
    if (c === '\\' && (s[i + 1] === 'x' || s[i + 1] === 'X')) { if (cur) groups.push(cur); cur = 0; i++; continue; }
    if (HEX_DIGIT.test(c)) { digits += c; cur++; continue; }
    if (HEX_SEP.test(c)) { if (cur) groups.push(cur); cur = 0; continue; }
    return { bad: i };
  }
  if (cur) groups.push(cur);
  return { digits, groups };
}

function hexDigitsToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

/**
 * Hex digits of a field value (the shared strict hex parser). Separators
 * (spaces, newlines, ':', '-', ','), 0x and \x prefixes are allowed; any other
 * character is an error naming it and its position.
 */
export function fieldHexBytes(value, label = 'Value') {
  const s = String(value);
  const r = scanHex(s);
  if (r.bad !== undefined) throw new Error(`${label} (read as hex): "${showChar(s, r.bad)}" at position ${r.bad + 1} is not a hex digit`);
  if (r.digits.length % 2) throw new Error(`${label} (read as hex) has ${r.digits.length} hex digits - not whole bytes`);
  return hexDigitsToBytes(r.digits);
}

// Strict Base64 (standard or URL-safe; whitespace allowed, padding optional).
function scanBase64(s) {
  let body = '';
  let pad = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (/\s/.test(c)) continue;
    if (c === '=') { pad++; continue; }
    if (pad || !/[A-Za-z0-9+/_-]/.test(c)) return { bad: i };
    body += c;
  }
  if (pad > 2 || body.length % 4 === 1 || (pad && (body.length + pad) % 4)) return { badLength: body.length };
  return { body, pad };
}
function base64BodyToBytes(body) {
  let b = body.replace(/-/g, '+').replace(/_/g, '/');
  b += '='.repeat((4 - (b.length % 4)) % 4);
  const bin = atob(b);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** Bytes of a field value read as the given format, errors naming the field. */
function fieldBytesAs(v, f, label) {
  if (f === 'hex') return fieldHexBytes(v, label);
  return toBytes(v, f, label);
}

// The readings an Auto field allows, in order of preference: hex (only hex
// digits once separators are stripped, an even digit count), Base64 (whole
// groups of 4) and text (UTF-8, always).
export function autoReadings(value) {
  const s = String(value);
  const t = s.trim();
  const out = [];
  if (t) {
    const h = scanHex(t);
    if (h.bad === undefined && h.digits.length && h.digits.length % 2 === 0) out.push({ format: 'hex', bytes: hexDigitsToBytes(h.digits) });
    const b = scanBase64(t);
    if (b.body !== undefined && b.body.length && (b.body.length + b.pad) % 4 === 0 && !/[-_]/.test(b.body)) {
      try { out.push({ format: 'base64', bytes: base64BodyToBytes(b.body) }); } catch { /* not Base64 */ }
    }
  }
  out.push({ format: 'text', bytes: utf8(s) });
  return out;
}

// Size rule: an array of byte lengths, { min, max }, or null (any length).
function sizeOk(n, sizes) {
  if (!sizes) return true;
  if (Array.isArray(sizes)) return !sizes.length || sizes.includes(n);
  return n >= (sizes.min ?? 0) && n <= (sizes.max ?? Infinity);
}
export function sizesText(sizes) {
  if (!sizes) return 'any length';
  if (Array.isArray(sizes)) return sizes.length > 1 ? `${sizes.slice(0, -1).join(', ')} or ${sizes[sizes.length - 1]}` : String(sizes[0]);
  return sizes.max === undefined ? `at least ${sizes.min}` : `${sizes.min} to ${sizes.max}`;
}
const nBytes = (n) => `${n} byte${n === 1 ? '' : 's'}`;
const orList = (a) => (a.length > 1 ? `${a.slice(0, -1).join(', ')} or ${a[a.length - 1]}` : a[0]);

/**
 * The most plausible Auto reading of a value (the UI field and the ops agree
 * on it). sizes: allowed byte lengths (array), { min, max }, or null (any).
 * Order: a reading whose length fits wins; among those hex (only hex digits
 * after separators, even count), then Base64, then text.
 * Returns { chosen: { format, bytes } | null, alternatives: [{ format, bytes }] }:
 * chosen is null when no reading fits (alternatives then lists every reading);
 * otherwise alternatives are the other fitting readings, in the same order.
 */
export function autoChoice(value, sizes = null) {
  if (value instanceof Uint8Array) return { chosen: sizeOk(value.length, sizes) ? { format: 'bytes', bytes: value } : null, alternatives: [] };
  if (value === undefined || value === null || String(value) === '') return { chosen: null, alternatives: [] };
  const all = autoReadings(value);
  const fit = all.filter((r) => sizeOk(r.bytes.length, sizes));
  if (!fit.length) return { chosen: null, alternatives: all };
  return { chosen: fit[0], alternatives: fit.slice(1) };
}

/** "16 bytes of hex, 24 bytes of Base64 or 32 bytes of text" */
export function describeReadings(readings) {
  return orList(readings.map((r) => `${nBytes(r.bytes.length)} of ${OF_READING[r.format] || r.format}`));
}

/**
 * Key / IV / nonce bytes for a symmetric op (the one shared reader).
 *   format  'hex' | 'base64' | 'text' | 'file' | 'auto'
 *   opts    { label, alg, sizes, onReading(format) }
 * Auto: the most plausible reading (autoChoice: a fitting length first, then
 * hex, Base64, text) is used and onReading tells which; no fitting reading is
 * an error naming the readings tried and the sizes needed.
 * Empty values give an empty array (the caller decides what empty means).
 */
export function readField(value, format, opts = {}) {
  const { label = 'Key', alg = 'the cipher', sizes = null, onReading } = opts;
  const f = String(format || 'hex').toLowerCase();
  if (value instanceof Uint8Array) {
    if (value.length && !sizeOk(value.length, sizes)) throw new Error(`${label} is ${nBytes(value.length)}; ${alg} needs ${sizesText(sizes)}`);
    return value;
  }
  if (value === undefined || value === null || String(value) === '') return new Uint8Array(0);
  if (f === 'auto') {
    const { chosen, alternatives } = autoChoice(value, sizes);
    if (!chosen) throw new Error(`${label} reads as ${describeReadings(alternatives)}; ${alg} needs ${sizesText(sizes)}`);
    if (onReading) onReading(chosen.format);
    return chosen.bytes;
  }
  const b = fieldBytesAs(value, f, label);
  if (!sizeOk(b.length, sizes)) throw new Error(`${label} is ${nBytes(b.length)} (read as ${READ_AS[f] || f}); ${alg} needs ${sizesText(sizes)}`);
  return b;
}

/**
 * Bytes of a key / nonce value that must be one of `sizes` bytes long.
 * `format` is the field's format select ('hex' default); a Uint8Array is
 * taken as is (already read by a wrapper, reported as `format`).
 */
export function sizedFieldBytes(value, format, label, alg, sizes) {
  const f = String(format || 'hex').toLowerCase();
  const v = value == null ? '' : value;
  if (f === 'auto' && !(v instanceof Uint8Array)) return readField(v, 'auto', { label, alg, sizes });
  const b = v instanceof Uint8Array ? v : fieldBytesAs(v, f, label);
  if (sizes && sizes.length && !sizes.includes(b.length)) {
    throw new Error(`${label} is ${nBytes(b.length)} (read as ${READ_AS[f] || f}); ${alg} needs ${sizesText(sizes)}`);
  }
  return b;
}
