// Shared helpers for the compression pack: errors with input offsets, a growable
// output buffer with a visible size limit (decompression-bomb guard), checksums
// and input/output encoding helpers. Pure JS, browser and Node.

import { toBytes, bytesToHex, bytesToBase64, base64ToBytes, hexToBytes } from '../binary/binUtils.js';

export const MB = 1024 * 1024;
export const DEFAULT_LIMIT = 512 * MB;

/** Format error: `offset` is the input byte offset where the problem was found (or null). */
export class CompressError extends Error {
  constructor(message, offset = null, code = 'format') {
    super(message);
    this.name = 'CompressError';
    this.offset = offset;
    this.code = code;
  }
}

/** Raised when the decompressed size would exceed the configured limit. */
export class OutputLimitError extends CompressError {
  constructor(limit, produced, offset = null) {
    super(`output limit of ${fmtBytes(limit)} reached after ${produced} output bytes`, offset, 'limit');
    this.name = 'OutputLimitError';
    this.limit = limit;
    this.produced = produced;
  }
}

export function fail(message, offset = null) {
  throw new CompressError(message, offset);
}

export function fmtBytes(n) {
  if (n >= MB && n % MB === 0) return `${n / MB} MB`;
  if (n >= MB) return `${(n / MB).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} bytes`;
}

export function hexOff(n) {
  return `${n} (0x${n.toString(16)})`;
}

/**
 * Growable output buffer. Hot loops may write `buf` directly after ensure(n),
 * then advance `pos`. `limit` is the decompression-bomb guard.
 */
export class OutBuf {
  constructor(limit = DEFAULT_LIMIT, hint = 0) {
    this.limit = limit > 0 ? limit : DEFAULT_LIMIT;
    // Start small (at most 64 KB) and grow by doubling: hints can be wildly off for
    // corrupt or speculative input, and a scanner makes many attempts.
    let cap = Math.max(256, Math.min(hint > 0 ? hint : 65536, this.limit, 65536));
    this.buf = new Uint8Array(cap);
    this.pos = 0;
    this.inOffset = null; // decoders may keep this updated for limit errors
  }

  ensure(n) {
    const need = this.pos + n;
    if (need > this.buf.length) {
      if (need > this.limit) throw new OutputLimitError(this.limit, this.pos, this.inOffset);
      let cap = this.buf.length * 2;
      while (cap < need) cap *= 2;
      if (cap > this.limit) cap = this.limit;
      const nb = new Uint8Array(cap);
      nb.set(this.buf.subarray(0, this.pos));
      this.buf = nb;
    }
  }

  push(b) {
    if (this.pos >= this.buf.length) this.ensure(1);
    this.buf[this.pos++] = b;
  }

  pushBytes(src, start = 0, end = src.length) {
    const n = end - start;
    if (n <= 0) return;
    this.ensure(n);
    this.buf.set(src.subarray(start, end), this.pos);
    this.pos += n;
  }

  /** LZ77 back-reference copy (overlapping allowed). Caller validates dist. */
  copy(dist, len) {
    this.ensure(len);
    const b = this.buf;
    let p = this.pos;
    let s = p - dist;
    if (dist >= len) {
      b.copyWithin(p, s, s + len);
      p += len;
    } else {
      for (let i = 0; i < len; i++) b[p++] = b[s++];
    }
    this.pos = p;
  }

  result() {
    return this.buf.slice(0, this.pos);
  }
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------
function makeCrcTable(poly) {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? (poly ^ (c >>> 1)) : (c >>> 1);
    t[n] = c;
  }
  return t;
}
const CRC32_T = makeCrcTable(0xEDB88320);
const CRC32C_T = makeCrcTable(0x82F63B78);

export function crc32(data, crc = 0, start = 0, end = data.length) {
  let c = ~crc;
  for (let i = start; i < end; i++) c = CRC32_T[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

export function crc32c(data, crc = 0, start = 0, end = data.length) {
  let c = ~crc;
  for (let i = start; i < end; i++) c = CRC32C_T[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

// CRC-64/XZ (ECMA-182 polynomial, reflected) using two 32-bit halves.
const CRC64_LO = new Uint32Array(256);
const CRC64_HI = new Uint32Array(256);
(() => {
  const PLO = 0xD7870F42, PHI = 0xC96C5795;
  for (let n = 0; n < 256; n++) {
    let lo = n, hi = 0;
    for (let k = 0; k < 8; k++) {
      const bit = lo & 1;
      lo = ((lo >>> 1) | ((hi & 1) << 31)) >>> 0;
      hi = hi >>> 1;
      if (bit) { lo = (lo ^ PLO) >>> 0; hi = (hi ^ PHI) >>> 0; }
    }
    CRC64_LO[n] = lo; CRC64_HI[n] = hi;
  }
})();

/** Returns the CRC-64/XZ as a 16-digit lowercase hex string (big-endian value). */
export function crc64Hex(data, start = 0, end = data.length) {
  let lo = 0xFFFFFFFF, hi = 0xFFFFFFFF;
  for (let i = start; i < end; i++) {
    const idx = (lo ^ data[i]) & 0xff;
    const nlo = ((lo >>> 8) | ((hi & 0xff) << 24)) >>> 0;
    const nhi = hi >>> 8;
    lo = (nlo ^ CRC64_LO[idx]) >>> 0;
    hi = (nhi ^ CRC64_HI[idx]) >>> 0;
  }
  lo = (~lo) >>> 0; hi = (~hi) >>> 0;
  return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0');
}

export function adler32(data, start = 0, end = data.length) {
  let a = 1, b = 0;
  let i = start;
  while (i < end) {
    const n = Math.min(end - i, 3800);
    for (let k = 0; k < n; k++) { a += data[i++]; b += a; }
    a %= 65521; b %= 65521;
  }
  return ((b << 16) | a) >>> 0;
}

// xxHash32 (used by the LZ4 frame format).
const P32_1 = 2654435761, P32_2 = 2246822519, P32_3 = 3266489917, P32_4 = 668265263, P32_5 = 374761393;
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
const rd32 = (d, i) => (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24)) >>> 0;
export function xxh32(data, seed = 0, start = 0, end = data.length) {
  let i = start;
  const len = end - start;
  let h;
  if (len >= 16) {
    let v1 = (seed + P32_1 + P32_2) >>> 0, v2 = (seed + P32_2) >>> 0, v3 = seed >>> 0, v4 = (seed - P32_1) >>> 0;
    const limit = end - 16;
    while (i <= limit) {
      v1 = Math.imul(rotl32((v1 + Math.imul(rd32(data, i), P32_2)) >>> 0, 13), P32_1) >>> 0; i += 4;
      v2 = Math.imul(rotl32((v2 + Math.imul(rd32(data, i), P32_2)) >>> 0, 13), P32_1) >>> 0; i += 4;
      v3 = Math.imul(rotl32((v3 + Math.imul(rd32(data, i), P32_2)) >>> 0, 13), P32_1) >>> 0; i += 4;
      v4 = Math.imul(rotl32((v4 + Math.imul(rd32(data, i), P32_2)) >>> 0, 13), P32_1) >>> 0; i += 4;
    }
    h = (rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18)) >>> 0;
  } else {
    h = (seed + P32_5) >>> 0;
  }
  h = (h + len) >>> 0;
  while (i + 4 <= end) {
    h = Math.imul(rotl32((h + Math.imul(rd32(data, i), P32_3)) >>> 0, 17), P32_4) >>> 0;
    i += 4;
  }
  while (i < end) {
    h = Math.imul(rotl32((h + Math.imul(data[i], P32_5)) >>> 0, 11), P32_1) >>> 0;
    i++;
  }
  h ^= h >>> 15; h = Math.imul(h, P32_2) >>> 0;
  h ^= h >>> 13; h = Math.imul(h, P32_3) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

// xxHash64 (Zstandard content checksum = its low 32 bits). 64-bit lanes as two
// uint32 halves; module-level registers avoid allocations in the hot loop.
let RH = 0, RL = 0;
function mul64(ah, al, bh, bl) {
  const a0 = al & 0xffff, a1 = al >>> 16, b0 = bl & 0xffff, b1 = bl >>> 16;
  const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  RL = (((mid & 0xffff) << 16) | (p00 & 0xffff)) >>> 0;
  RH = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16) + Math.imul(ah, bl) + Math.imul(al, bh)) >>> 0;
}
function add64(ah, al, bh, bl) {
  const lo = al + bl;
  RL = lo >>> 0;
  RH = (ah + bh + (lo > 0xffffffff ? 1 : 0)) >>> 0;
}
function rotl64(h, l, r) {
  if (r >= 32) { const t = h; h = l; l = t; r -= 32; }
  if (r === 0) { RH = h; RL = l; return; }
  RH = ((h << r) | (l >>> (32 - r))) >>> 0;
  RL = ((l << r) | (h >>> (32 - r))) >>> 0;
}
const X1H = 0x9E3779B1, X1L = 0x85EBCA87, X2H = 0xC2B2AE3D, X2L = 0x27D4EB4F;
const X3H = 0x165667B1, X3L = 0x9E3779F9, X4H = 0x85EBCA77, X4L = 0xC2B2AE63, X5H = 0x27D4EB2F, X5L = 0x165667C5;
function xround(ah, al, ih, il) { // acc += input * P2; rotl 31; *= P1
  mul64(ih, il, X2H, X2L); add64(ah, al, RH, RL); rotl64(RH, RL, 31); mul64(RH, RL, X1H, X1L);
}
function xmerge(hh, hl, vh, vl) {
  xround(0, 0, vh, vl);
  const kh = (hh ^ RH) >>> 0, kl = (hl ^ RL) >>> 0;
  mul64(kh, kl, X1H, X1L); add64(RH, RL, X4H, X4L);
}
/** xxHash64 with seed 0; returns [high32, low32]. */
export function xxh64(d, start = 0, end = d.length) {
  const len = end - start;
  let i = start, hh, hl;
  if (len >= 32) {
    add64(X1H, X1L, X2H, X2L); let v1h = RH, v1l = RL;
    let v2h = X2H, v2l = X2L, v3h = 0, v3l = 0;
    add64(0, 0, (~X1H) >>> 0, (~X1L) >>> 0); add64(RH, RL, 0, 1); let v4h = RH, v4l = RL; // -P1
    const lim = end - 32;
    while (i <= lim) {
      xround(v1h, v1l, rd32(d, i + 4), rd32(d, i)); v1h = RH; v1l = RL;
      xround(v2h, v2l, rd32(d, i + 12), rd32(d, i + 8)); v2h = RH; v2l = RL;
      xround(v3h, v3l, rd32(d, i + 20), rd32(d, i + 16)); v3h = RH; v3l = RL;
      xround(v4h, v4l, rd32(d, i + 28), rd32(d, i + 24)); v4h = RH; v4l = RL;
      i += 32;
    }
    rotl64(v1h, v1l, 1); hh = RH; hl = RL;
    rotl64(v2h, v2l, 7); add64(hh, hl, RH, RL); hh = RH; hl = RL;
    rotl64(v3h, v3l, 12); add64(hh, hl, RH, RL); hh = RH; hl = RL;
    rotl64(v4h, v4l, 18); add64(hh, hl, RH, RL); hh = RH; hl = RL;
    xmerge(hh, hl, v1h, v1l); hh = RH; hl = RL;
    xmerge(hh, hl, v2h, v2l); hh = RH; hl = RL;
    xmerge(hh, hl, v3h, v3l); hh = RH; hl = RL;
    xmerge(hh, hl, v4h, v4l); hh = RH; hl = RL;
  } else {
    hh = X5H; hl = X5L;
  }
  add64(hh, hl, Math.floor(len / 4294967296) >>> 0, len >>> 0); hh = RH; hl = RL;
  while (i + 8 <= end) {
    xround(0, 0, rd32(d, i + 4), rd32(d, i));
    hh = (hh ^ RH) >>> 0; hl = (hl ^ RL) >>> 0;
    rotl64(hh, hl, 27); mul64(RH, RL, X1H, X1L); add64(RH, RL, X4H, X4L); hh = RH; hl = RL;
    i += 8;
  }
  if (i + 4 <= end) {
    mul64(0, rd32(d, i), X1H, X1L);
    hh = (hh ^ RH) >>> 0; hl = (hl ^ RL) >>> 0;
    rotl64(hh, hl, 23); mul64(RH, RL, X2H, X2L); add64(RH, RL, X3H, X3L); hh = RH; hl = RL;
    i += 4;
  }
  while (i < end) {
    mul64(0, d[i], X5H, X5L);
    hh = (hh ^ RH) >>> 0; hl = (hl ^ RL) >>> 0;
    rotl64(hh, hl, 11); mul64(RH, RL, X1H, X1L); hh = RH; hl = RL;
    i++;
  }
  // avalanche: h ^= h >> 33; h *= P2; h ^= h >> 29; h *= P3; h ^= h >> 32
  hl = (hl ^ (hh >>> 1)) >>> 0;
  mul64(hh, hl, X2H, X2L); hh = RH; hl = RL;
  const sl = ((hl >>> 29) | (hh << 3)) >>> 0, sh = hh >>> 29;
  hl = (hl ^ sl) >>> 0; hh = (hh ^ sh) >>> 0;
  mul64(hh, hl, X3H, X3L); hh = RH; hl = RL;
  hl = (hl ^ hh) >>> 0;
  return [hh, hl];
}

// ---------------------------------------------------------------------------
// Little helpers
// ---------------------------------------------------------------------------
export const u16le = (d, i) => d[i] | (d[i + 1] << 8);
export const u32le = (d, i) => (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24)) >>> 0;
export const u32be = (d, i) => ((d[i] << 24) | (d[i + 1] << 16) | (d[i + 2] << 8) | d[i + 3]) >>> 0;

export function concatBytes(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function needBytes(data, pos, n, what) {
  if (pos + n > data.length) {
    fail(`truncated input: ${what} needs ${n} bytes at offset ${hexOff(pos)} but only ${Math.max(0, data.length - pos)} remain`, pos);
  }
}

// ---------------------------------------------------------------------------
// Parameter coercion
// ---------------------------------------------------------------------------
export function num(v, def) {
  if (v === undefined || v === null || v === '') return def;
  const s = String(v).trim();
  const n = /^0x[0-9a-f]+$/i.test(s) ? parseInt(s, 16) : Number(s);
  return Number.isFinite(n) ? n : def;
}

export function bool(v, def) {
  if (v === undefined || v === null || v === '') return def;
  if (typeof v === 'boolean') return v;
  const s = String(v).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'off'].includes(s)) return false;
  return def;
}

/** "Max output (MB)" parameter -> bytes. Empty means the 512 MB default; anything else must give at least 1 byte. */
export function limitFromMB(v) {
  if (v === undefined || v === null || String(v).trim() === '') return DEFAULT_LIMIT;
  const mb = num(v, NaN);
  const bytes = Math.floor(mb * MB);
  if (!Number.isFinite(mb) || bytes < 1) {
    throw new CompressError(`"Max output (MB)" must be a positive number (got "${v}"; the smallest useful value is ${(1 / MB).toFixed(7)})`, null, 'param');
  }
  return bytes;
}

/** "Max text output (MB)" parameter -> characters. */
export function textLimitFromMB(v) {
  if (v === undefined || v === null || String(v).trim() === '') return 64 * MB;
  const mb = num(v, NaN);
  if (!Number.isFinite(mb) || mb <= 0) throw new CompressError(`"Max text output (MB)" must be a positive number (got "${v}")`, null, 'param');
  return Math.floor(mb * MB);
}

// ---------------------------------------------------------------------------
// Input / output encodings
// ---------------------------------------------------------------------------
function utf8(str) {
  return new TextEncoder().encode(str);
}

/**
 * Decode the op's string input into bytes.
 * fmt: auto (data URL, hex, base64, else UTF-8 text), hex, base64, text.
 */
export function inputToBytes(input, fmt = 'auto') {
  if (input instanceof Uint8Array) return input;
  const s = input == null ? '' : String(input);
  switch (fmt) {
    case 'text': {
      // Text is the default for compressors; a data URL is the pipeline's binary form.
      const m = /^data:[^,]*;base64,/i.exec(s);
      if (m) return base64ToBytes(s.slice(m[0].length).replace(/\s+/g, ''));
      return utf8(s);
    }
    case 'hex': {
      const clean = s.replace(/[\s:,]/g, '').replace(/^0x/i, '').replace(/\\x/gi, '');
      if (clean.length % 2 || /[^0-9a-f]/i.test(clean)) throw new CompressError('input is not valid hex (odd length or non-hex characters)', null, 'input');
      return hexToBytes(clean);
    }
    case 'base64': {
      const b = s.replace(/^data:[^,]*,/, '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b)) throw new CompressError('input is not valid Base64', null, 'input');
      const padded = b + '='.repeat((4 - (b.length % 4)) % 4);
      return base64ToBytes(padded);
    }
    default: return toBytes(s);
  }
}

function looksLikeText(bytes) {
  if (bytes.length === 0) return true;
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) return false;
    if (c === 0x7f) return false;
  }
  return true;
}

// Longest string worth building (V8's limit is about 2^29 characters).
const HARD_TEXT_LIMIT = 500 * MB;

/** Size in characters of bytesToOutput(bytes, fmt). */
export function outputChars(bytes, fmt) {
  const n = bytes.length;
  if (fmt === 'auto') fmt = looksLikeText(bytes) ? 'text' : 'hex';
  if (fmt === 'hex') return 2 * n;
  if (fmt === 'base64') return 4 * Math.ceil(n / 3);
  if (fmt === 'dataurl') return 37 + 4 * Math.ceil(n / 3);
  return n;
}

/**
 * fmt: auto (UTF-8 text when the bytes are clean text, else hex), text, hex, base64, dataurl, latin1.
 * maxChars: text-size guard. Above it (data URL exempt up to the engine's string limit)
 * a short summary is returned instead of a giant string.
 */
export function bytesToOutput(bytes, fmt = 'auto', mime = 'application/octet-stream', maxChars = 64 * MB) {
  const isText = fmt === 'auto' && bytes.length <= maxChars && looksLikeText(bytes);
  const eff = fmt === 'auto' ? (isText ? 'text' : 'hex') : fmt;
  const chars = outputChars(bytes, eff);
  const limit = eff === 'dataurl' ? HARD_TEXT_LIMIT : Math.min(maxChars, HARD_TEXT_LIMIT);
  if (chars > limit) {
    const what = { text: 'UTF-8 text', latin1: 'Latin-1 text', hex: 'hex', base64: 'Base64', dataurl: 'a data URL' }[eff];
    return `Output not shown: ${bytes.length} bytes (${fmtBytes(bytes.length)}) would be ${fmtBytes(chars)} of ${what}, above the ${fmtBytes(limit)} text limit. ` +
      (eff === 'dataurl' ? 'This is more than a browser string can hold; lower the data size or save it in parts.'
        : 'Choose Output format "Data URL" (handed over as a file) or raise "Max text output (MB)".');
  }
  switch (eff) {
    case 'text': return new TextDecoder('utf-8').decode(bytes);
    case 'latin1': {
      let s = '';
      for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      return s;
    }
    case 'hex': return bytesToHex(bytes);
    case 'base64': return bytesToBase64(bytes);
    case 'dataurl': return `data:${mime};base64,${bytesToBase64(bytes)}`;
    default: return looksLikeText(bytes) ? new TextDecoder('utf-8').decode(bytes) : bytesToHex(bytes);
  }
}

/** Uniform error text for ops: never throws. */
export function errorText(fmtName, e) {
  if (e instanceof OutputLimitError) {
    const at = e.offset != null ? ` (input offset ${hexOff(e.offset)})` : '';
    return `Error: ${fmtName}: decompression stopped - output limit of ${fmtBytes(e.limit)} reached after ${e.produced} bytes${at}. Raise the "Max output (MB)" parameter if this is expected.`;
  }
  if (e instanceof CompressError) {
    const at = e.offset != null && !/offset/.test(e.message) ? ` at input offset ${hexOff(e.offset)}` : '';
    return `Error: ${fmtName}: ${e.message}${at}`;
  }
  return `Error: ${fmtName}: ${e && e.message ? e.message : String(e)}`;
}

export { toBytes, bytesToHex, bytesToBase64 };
