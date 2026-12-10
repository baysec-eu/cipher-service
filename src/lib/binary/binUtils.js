/**
 * Shared byte / parsing helpers for the executable binary analysis area.
 *
 * Single-text-input contract: ops receive a string `input` (binary as hex,
 * base64 or data-URL, auto-detected) and return a STRING report. Nothing here
 * throws on malformed input; callers return a clear "Error: ..." message.
 *
 * Browser-safe: pure JS (DataView/Uint8Array) plus @noble/hashes for MD5/SHA256
 * (the same dependency the rest of the lib uses). No Node-only APIs.
 */

import { md5 } from '@noble/hashes/legacy.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';

// ---------------------------------------------------------------------------
// byte <-> string helpers
// ---------------------------------------------------------------------------
export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

const HEX_PAIRS = (() => { const t = new Array(256); for (let i = 0; i < 256; i++) t[i] = i.toString(16).padStart(2, '0'); return t; })();
const HEX_CODES = new Uint8Array(512);
for (let i = 0; i < 256; i++) { HEX_CODES[i * 2] = HEX_PAIRS[i].charCodeAt(0); HEX_CODES[i * 2 + 1] = HEX_PAIRS[i].charCodeAt(1); }
const HEX_DECODER = typeof TextDecoder !== 'undefined' ? new TextDecoder('latin1') : null;

// Linear-time hex encoding: build ASCII bytes in chunks and decode them, which
// stays fast and memory-bounded for outputs of hundreds of megabytes.
export function bytesToHex(bytes) {
  const n = bytes.length;
  if (n < 1024 || !HEX_DECODER) {
    let s = '';
    for (let i = 0; i < n; i++) s += HEX_PAIRS[bytes[i]];
    return s;
  }
  const CHUNK = 1 << 20;
  const buf = new Uint8Array(Math.min(n, CHUNK) * 2);
  const parts = [];
  for (let off = 0; off < n; off += CHUNK) {
    const end = Math.min(n, off + CHUNK);
    let j = 0;
    for (let i = off; i < end; i++) { const b = bytes[i] * 2; buf[j++] = HEX_CODES[b]; buf[j++] = HEX_CODES[b + 1]; }
    parts.push(HEX_DECODER.decode(j === buf.length ? buf : buf.subarray(0, j)));
  }
  return parts.join('');
}

export function hexToBytes(hex) {
  const clean = hex.replace(/[\s:]/g, '').replace(/^0x/i, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

function utf8ToBytes(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

/**
 * Best-effort decode of a text `input` into raw file bytes. Accepts a data-URL,
 * clean hex, clean base64, or falls back to the UTF-8 bytes of the text itself.
 * Mirrors forensicsOps.toBytes so both areas accept identical carrier text.
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  const raw = input == null ? '' : String(input);
  // A recipe or the File Analyzer runs many ops on the same input string: decode once.
  if (raw.length >= DECODE_CACHE_MIN) {
    for (let i = 0; i < DECODE_CACHE.length; i++) {
      const e = DECODE_CACHE[i];
      if (e.s.length === raw.length && e.s === raw && e.fp === bytesFingerprint(e.bytes)) {
        if (i) { DECODE_CACHE.splice(i, 1); DECODE_CACHE.unshift(e); }
        return e.bytes;
      }
    }
  }
  const out = decodeInput(raw);
  if (raw.length >= DECODE_CACHE_MIN) {
    DECODE_CACHE.unshift({ s: raw, bytes: out, fp: bytesFingerprint(out) });
    let total = 0;
    for (let i = 0; i < DECODE_CACHE.length; i++) {
      total += DECODE_CACHE[i].bytes.length;
      if (i >= DECODE_CACHE_MAX || (i > 0 && total > DECODE_CACHE_BYTES)) { DECODE_CACHE.length = i; break; }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// decode / parse caches
// ---------------------------------------------------------------------------
const DECODE_CACHE = [];
const DECODE_CACHE_MIN = 4096;              // small inputs decode in microseconds
const DECODE_CACHE_MAX = 3;                 // last few distinct inputs
const DECODE_CACHE_BYTES = 384 * 1024 * 1024;

/**
 * Cheap content fingerprint: length, the first and last 4 KB and a sparse
 * sample of the rest. Guards the caches against a caller that mutated a cached
 * Uint8Array in place (the entry is then decoded / parsed again).
 */
export function bytesFingerprint(b) {
  let h = 0x811c9dc5 ^ b.length;
  const n = b.length;
  const mix = (v) => { h ^= v; h = Math.imul(h, 0x01000193); };
  const head = Math.min(n, 4096);
  for (let i = 0; i < head; i++) mix(b[i]);
  for (let i = Math.max(head, n - 4096); i < n; i++) mix(b[i]);
  const step = Math.max(1, Math.floor(n / 8192));
  for (let i = head; i < n - 4096; i += step) mix(b[i]);
  return (h >>> 0) + ':' + n;
}

/**
 * Memoise a pure (bytes) -> result function per Uint8Array object (WeakMap, so
 * entries go away with the bytes). The cached result is shared: callers must
 * treat it as read-only.
 */
export function memoByBytes(fn) {
  const cache = new WeakMap();
  const wrapped = function (bytes) {
    if (!(bytes instanceof Uint8Array) || arguments.length > 1) return fn.apply(this, arguments);
    const fp = bytesFingerprint(bytes);
    const hit = cache.get(bytes);
    if (hit && hit.fp === fp) return hit.v;
    const v = fn(bytes);
    cache.set(bytes, { fp, v });
    return v;
  };
  wrapped.uncached = fn;
  return wrapped;
}

function decodeInput(raw) {
  const s = raw.trim();
  if (s === '') return new Uint8Array(0);
  // data-URL
  const dm = s.match(/^data:[^,]*?(;base64)?,(.*)$/s);
  if (dm) {
    const body = dm[2];
    if (dm[1]) { try { return base64ToBytes(body); } catch { /* fall through */ } }
    try { return utf8ToBytes(decodeURIComponent(body)); } catch { return utf8ToBytes(body); }
  }
  // hex (even length, only hex chars once separators removed)
  const hexCandidate = s.replace(/[\s:]/g, '').replace(/^0x/i, '');
  if (hexCandidate.length >= 2 && hexCandidate.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hexCandidate)) {
    return hexToBytes(hexCandidate);
  }
  // base64
  const b64Candidate = s.replace(/\s+/g, '');
  if (b64Candidate.length >= 4 && b64Candidate.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(b64Candidate)) {
    try { return base64ToBytes(b64Candidate); } catch { /* fall through */ }
  }
  // plain text
  return utf8ToBytes(s);
}

export function md5Hex(bytes) {
  return bytesToHex(md5(bytes));
}

export function sha256Hex(bytes) {
  return bytesToHex(nobleSha256(bytes));
}

// ---------------------------------------------------------------------------
// entropy (Shannon, bits/byte 0..8)
// ---------------------------------------------------------------------------
export function entropy(bytes, from = 0, to = bytes.length) {
  const freq = new Array(256).fill(0);
  const total = to - from;
  if (total <= 0) return 0;
  for (let i = from; i < to; i++) freq[bytes[i]]++;
  let h = 0;
  for (let v = 0; v < 256; v++) {
    if (!freq[v]) continue;
    const p = freq[v] / total;
    h -= p * Math.log2(p);
  }
  return h;
}

// ---------------------------------------------------------------------------
// Reader - bounds-checked little/big-endian view over a Uint8Array.
// Every accessor returns a number (or '' for strings) and never throws out of
// range; it clamps / returns 0 so a truncated/malformed file yields a partial
// parse rather than an exception.
// ---------------------------------------------------------------------------
export class Reader {
  constructor(bytes, littleEndian = true) {
    this.bytes = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.le = littleEndian;
  }
  get length() { return this.bytes.length; }
  inRange(off, size) { return off >= 0 && off + size <= this.bytes.length; }
  u8(off) { return this.inRange(off, 1) ? this.dv.getUint8(off) : 0; }
  u16(off) { return this.inRange(off, 2) ? this.dv.getUint16(off, this.le) : 0; }
  u32(off) { return this.inRange(off, 4) ? this.dv.getUint32(off, this.le) : 0; }
  // 64-bit unsigned as a BigInt (safe for addresses/sizes we display)
  u64(off) {
    if (!this.inRange(off, 8)) return 0n;
    const a = BigInt(this.dv.getUint32(off, true) >>> 0);
    const b = BigInt(this.dv.getUint32(off + 4, true) >>> 0);
    // a = bytes[off..off+3], b = bytes[off+4..off+7]
    return this.le ? (b << 32n) | a : (BigInt(this.dv.getUint32(off, false) >>> 0) << 32n) | BigInt(this.dv.getUint32(off + 4, false) >>> 0);
  }
  // NUL-terminated ASCII string from an offset
  cstr(off, max = 256) {
    let s = '';
    for (let i = 0; i < max && this.inRange(off + i, 1); i++) {
      const c = this.bytes[off + i];
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }
  // fixed-length name field (NUL padded), trims trailing NULs
  fixedStr(off, len) {
    let s = '';
    for (let i = 0; i < len && this.inRange(off + i, 1); i++) {
      const c = this.bytes[off + i];
      if (c === 0) continue;
      s += String.fromCharCode(c);
    }
    return s;
  }
}

/**
 * Convert a possibly-BigInt value to a 0x-prefixed hex string of a given width
 * in hex digits (default minimal). Used for addresses so PE32+ 64-bit image
 * bases render correctly.
 */
export function hex(value, pad = 0) {
  let v = typeof value === 'bigint' ? value : BigInt(Math.trunc(Number(value)) || 0);
  if (v < 0n) v = 0n;
  let s = v.toString(16);
  if (pad > 0) s = s.padStart(pad, '0');
  return '0x' + s;
}

/**
 * Decode flags bitfield into a list of set flag names given a {bit: name} map.
 */
export function decodeFlags(value, map) {
  const out = [];
  const v = Number(value) >>> 0;
  for (const bitStr of Object.keys(map)) {
    const bit = Number(bitStr);
    if ((v & bit) !== 0) out.push(map[bit]);
  }
  return out;
}

/**
 * Extract printable strings (ASCII and optional UTF-16LE "wide") from bytes.
 * Returns { ascii: [...], wide: [...] }. Used by the YARA generator and
 * capability tagging when no import table is available.
 */
export function extractStrings(bytes, minLen = 4, max = 4000) {
  const ascii = [];
  const wide = [];
  // ASCII runs
  {
    let run = '';
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      if (c >= 0x20 && c <= 0x7e) {
        run += String.fromCharCode(c);
      } else {
        if (run.length >= minLen) ascii.push(run);
        run = '';
        if (ascii.length >= max) break;
      }
    }
    if (run.length >= minLen && ascii.length < max) ascii.push(run);
  }
  // UTF-16LE runs: printable byte followed by 0x00
  {
    let run = '';
    let i = 0;
    while (i + 1 < bytes.length) {
      const c = bytes[i];
      const z = bytes[i + 1];
      if (c >= 0x20 && c <= 0x7e && z === 0x00) {
        run += String.fromCharCode(c);
        i += 2;
      } else {
        if (run.length >= minLen) wide.push(run);
        run = '';
        i += 1;
        if (wide.length >= max) break;
      }
    }
    if (run.length >= minLen && wide.length < max) wide.push(run);
  }
  return { ascii, wide };
}
