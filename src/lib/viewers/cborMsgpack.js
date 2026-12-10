/**
 * CBOR (RFC 8949) and MessagePack viewers.
 *
 * CBOR: every major type, indefinite lengths, half/single/double floats, simple
 * values, tags with names and decoded meaning (dates, bignums, decimal fractions,
 * bigfloats, UUID, IP, URI, embedded CBOR, sets, COSE, CWT), diagnostic notation
 * (RFC 8949 section 8) as the canonical text rendering, COSE_Sign1 / COSE_Mac0 /
 * COSE_Encrypt0 header and CWT claim naming.
 * MessagePack: every format incl. ext types and the timestamp extension (-1).
 *
 * Exports
 *   decodeCbor(bytes)    -> { items: [{ value, diag, node, start, end }], error, warnings, findings, embedded, stats }
 *   decodeMsgpack(bytes) -> { items: [{ value, node, start, end }], error, warnings, findings, stats }
 *   cborDiag(bytes)      -> diagnostic notation string of all items (sequence joined with ", ")
 *   VIEWERS, OPS
 * Plain values: integers are Number (or BigInt beyond 2^53), floats are { $f: number },
 * byte strings Uint8Array, maps { $map: [[k, v], ...] }, tags { $tag: n, v },
 * simple values { $simple: n }, undefined -> { $undefined: true }, msgpack ext { $ext: type, data }.
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { isoFromUnix } from './common.js';
import { treePlausibility } from './serialUtil.js';

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------
const MAX_DEPTH = 1000;

class Stop extends Error {}

function u(bytes, pos, n, ctx, what) {
  if (pos + n > bytes.length) {
    ctx.error = 'Truncated input: ' + what + ' needs ' + n + ' byte(s) at offset ' + pos + ' but only ' + Math.max(0, bytes.length - pos) + ' remain';
    throw new Stop();
  }
  if (n <= 6) {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + bytes[pos + i];
    return v;
  }
  let v = 0n;
  for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(bytes[pos + i]);
  return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
}

function halfToFloat(h) {
  const e = (h >> 10) & 0x1f;
  const m = h & 0x3ff;
  const s = h & 0x8000 ? -1 : 1;
  if (e === 0) return s * m * Math.pow(2, -24);
  if (e === 31) return m ? NaN : s * Infinity;
  return s * (1 + m / 1024) * Math.pow(2, e - 15);
}

function readFloat(bytes, pos, n) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + pos, n);
  if (n === 2) return halfToFloat(dv.getUint16(0));
  if (n === 4) return dv.getFloat32(0);
  return dv.getFloat64(0);
}

/** Diagnostic-notation float (RFC 8949 appendix A style: 1.0, 1.0e+300, NaN). */
export function diagFloat(f) {
  if (Number.isNaN(f)) return 'NaN';
  if (f === Infinity) return 'Infinity';
  if (f === -Infinity) return '-Infinity';
  if (f === 0) return Object.is(f, -0) ? '-0.0' : '0.0';
  let s = String(f);
  if (/e/.test(s)) { if (!/\./.test(s.split('e')[0])) s = s.replace('e', '.0e'); }
  else if (!/\./.test(s)) s += '.0';
  return s;
}

/** Diagnostic-notation string literal: JSON escapes, non-ASCII as \uXXXX. */
export function diagString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0d) out += '\\r';
    else if (c === 0x09) out += '\\t';
    else if (c < 0x20 || c > 0x7e) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += s[i];
  }
  return out + '"';
}

function textNote(s) {
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(s)) { const d = new Date(s); if (!isNaN(d)) return d.toISOString(); }
  return '';
}

const TD = new TextDecoder('utf-8');

/** Fast UTF-8 validity check (no exceptions). */
export function utf8Valid(b) {
  const n = b.length;
  let i = 0;
  while (i < n) {
    const c = b[i];
    if (c < 0x80) { i++; continue; }
    let k, min;
    if (c >= 0xc2 && c <= 0xdf) { k = 1; min = 0x80; } else if (c >= 0xe0 && c <= 0xef) { k = 2; min = 0x800; } else if (c >= 0xf0 && c <= 0xf4) { k = 3; min = 0x10000; } else return false;
    if (i + k >= n) return false;
    let cp = c & (0x3f >> k);
    for (let j = 1; j <= k; j++) { const d = b[i + j]; if (d === undefined || (d & 0xc0) !== 0x80) return false; cp = (cp << 6) | (d & 0x3f); }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    i += k + 1;
  }
  return true;
}

/** Decode UTF-8 quickly; short ASCII runs avoid TextDecoder call overhead. */
export function utf8Decode(b) {
  if (b.length <= 64) {
    let ascii = true;
    for (let i = 0; i < b.length; i++) if (b[i] >= 0x80) { ascii = false; break; }
    if (ascii) return String.fromCharCode.apply(null, b);
  }
  return TD.decode(b);
}

function utf8Fatal(bytes) {
  return { s: utf8Decode(bytes), ok: utf8Valid(bytes) };
}

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
/** Fast hex encoding (lookup table, chunked joins). */
export function toHex(b) {
  if (b.length <= 64) { let s = ''; for (let i = 0; i < b.length; i++) s += HEX[b[i]]; return s; }
  const parts = [];
  for (let i = 0; i < b.length; i += 8192) {
    const end = Math.min(b.length, i + 8192);
    const a = new Array(end - i);
    for (let j = i; j < end; j++) a[j - i] = HEX[b[j]];
    parts.push(a.join(''));
  }
  return parts.join('');
}

/** Push all items without spreading (spread overflows the stack on huge arrays). */
export function pushAll(dst, src) { for (let i = 0; i < src.length; i++) dst.push(src[i]); return dst; }

/** Hint for byte strings worth opening as a nested payload (by magic), else null. */
export function embeddableHint(b) {
  if (!b || b.length < 4) return null;
  const m = (sig, off = 0) => sig.every((x, i) => b[off + i] === x);
  if (m([0x1f, 0x8b])) return 'auto';
  if ((b[0] & 0x0f) === 8 && ((b[0] << 8) | b[1]) % 31 === 0 && b.length > 8) return 'auto';
  if (m([0x89, 0x50, 0x4e, 0x47]) || m([0xff, 0xd8, 0xff]) || m([0x47, 0x49, 0x46, 0x38]) || m([0x25, 0x50, 0x44, 0x46]) || m([0x4d, 0x5a]) || m([0x7f, 0x45, 0x4c, 0x46]) || m([0x50, 0x4b, 0x03, 0x04])) return 'auto';
  if (m([0x62, 0x70, 0x6c, 0x69, 0x73, 0x74])) return 'bplist';
  if (m([0x4f, 0x62, 0x6a, 0x01])) return 'avro';
  if (m([0xd9, 0xd9, 0xf7])) return 'cbor';
  if (b[0] === 0x30 && (b[1] === 0x82 || b[1] === 0x81) && b.length > 64) {
    const len = b[1] === 0x82 ? (b[2] << 8) | b[3] : b[2];
    if (len + (b[1] === 0x82 ? 4 : 3) === b.length) return 'asn1';
  }
  const t0 = b[0];
  if ((t0 === 0x7b || t0 === 0x5b || t0 === 0x3c) && utf8Valid(b)) return 'auto';
  if (b.length >= 5 && (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) === b.length && b[b.length - 1] === 0) return 'bson';
  return null;
}

function concat(chunks) {
  let n = 0;
  for (const c of chunks) n += c.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

function intStr(v) { return typeof v === 'bigint' ? v.toString() : String(v); }

function bytesToBig(b) { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; }

// ---------------------------------------------------------------------------
// CBOR
// ---------------------------------------------------------------------------
export const CBOR_TAGS = {
  0: 'standard date/time string', 1: 'epoch-based date/time', 2: 'unsigned bignum', 3: 'negative bignum', 4: 'decimal fraction', 5: 'bigfloat',
  16: 'COSE_Encrypt0', 17: 'COSE_Mac0', 18: 'COSE_Sign1', 19: 'COSE_Countersignature', 21: 'expected conversion to base64url', 22: 'expected conversion to base64',
  23: 'expected conversion to base16', 24: 'embedded CBOR data item', 25: 'string reference', 26: 'Perl serialised object', 27: 'language-independent serialised object',
  28: 'shareable value', 29: 'shared value reference', 30: 'rational number', 32: 'URI', 33: 'base64url text', 34: 'base64 text', 35: 'regular expression',
  36: 'MIME message', 37: 'binary UUID', 38: 'language-tagged string', 39: 'identifier', 40: 'multi-dimensional array (row-major)', 41: 'homogeneous array',
  42: 'IPLD content identifier', 52: 'IPv4 address or prefix', 54: 'IPv6 address or prefix', 61: 'CBOR Web Token (CWT)', 63: 'encoded CBOR sequence',
  64: 'uint8 typed array', 65: 'uint16 big-endian typed array', 66: 'uint32 big-endian typed array', 67: 'uint64 big-endian typed array', 68: 'uint8 clamped typed array',
  69: 'uint16 little-endian typed array', 70: 'uint32 little-endian typed array', 71: 'uint64 little-endian typed array', 72: 'sint8 typed array',
  73: 'sint16 big-endian typed array', 74: 'sint32 big-endian typed array', 75: 'sint64 big-endian typed array', 77: 'sint16 little-endian typed array',
  78: 'sint32 little-endian typed array', 79: 'sint64 little-endian typed array', 80: 'float16 big-endian typed array', 81: 'float32 big-endian typed array',
  82: 'float64 big-endian typed array', 83: 'float128 big-endian typed array', 84: 'float16 little-endian typed array', 85: 'float32 little-endian typed array',
  86: 'float64 little-endian typed array', 87: 'float128 little-endian typed array', 96: 'COSE_Encrypt', 97: 'COSE_Mac', 98: 'COSE_Sign', 100: 'days since 1970-01-01',
  101: 'alternatives', 103: 'geographic coordinates', 104: 'geographic coordinate reference system', 110: 'relative OID', 111: 'object identifier', 112: 'relative OID (absolute)',
  120: 'Internet of Things data point', 256: 'stringref namespace', 257: 'binary MIME message', 258: 'mathematical finite set', 259: 'map with object keys',
  260: 'network address', 261: 'network address prefix', 262: 'embedded JSON', 263: 'hexadecimal string', 264: 'decimal fraction (arbitrary exponent)',
  265: 'bigfloat (arbitrary exponent)', 266: 'IRI', 267: 'IRI reference', 268: 'decimal fraction extended', 1001: 'extended time', 1002: 'duration', 1003: 'period',
  1004: 'RFC 3339 full-date string', 1040: 'multi-dimensional array (column-major)', 55799: 'self-described CBOR', 55800: 'CBOR sequence file marker',
  55801: 'CBOR sequence (self-described)', 49999: 'unassigned', 1668546817: 'COSE key set marker', 1668547090: 'X.509 certificate marker',
};

export const COSE_HEADERS = { 1: 'alg', 2: 'crit', 3: 'content type', 4: 'kid', 5: 'IV', 6: 'Partial IV', 7: 'counter signature', 9: 'CounterSignature0', 10: 'kid context', 11: 'countersignature v2', 15: 'CWT claims', 16: 'typ', 32: 'x5bag', 33: 'x5chain', 34: 'x5t', 35: 'x5u', '-1': 'ephemeral key / algorithm-specific' };
export const COSE_ALGS = {
  '-7': 'ES256', '-35': 'ES384', '-36': 'ES512', '-8': 'EdDSA', '-19': 'Ed25519', '-53': 'Ed448', '-37': 'PS256', '-38': 'PS384', '-39': 'PS512', '-47': 'ES256K',
  '-257': 'RS256', '-258': 'RS384', '-259': 'RS512', '-65535': 'RS1 (SHA-1)', '-48': 'ML-DSA-44', '-49': 'ML-DSA-65', '-50': 'ML-DSA-87', 1: 'A128GCM', 2: 'A192GCM', 3: 'A256GCM', 4: 'HMAC 256/64',
  5: 'HMAC 256/256', 6: 'HMAC 384/384', 7: 'HMAC 512/512', 10: 'AES-CCM-16-64-128', 11: 'AES-CCM-16-64-256', 24: 'ChaCha20/Poly1305', '-6': 'direct', '-3': 'A128KW', '-4': 'A192KW',
  '-5': 'A256KW', '-16': 'SHA-256', '-43': 'SHA-384', '-44': 'SHA-512', '-25': 'ECDH-ES + HKDF-256', '-29': 'ECDH-ES + A128KW',
};
export const CWT_CLAIMS = { 1: 'iss', 2: 'sub', 3: 'aud', 4: 'exp', 5: 'nbf', 6: 'iat', 7: 'cti', 8: 'cnf', 9: 'scope', 10: 'Nonce', 38: 'ace_profile', 39: 'cnonce', 40: 'exi', 61: 'psk_id', 256: 'UEID', 257: 'SUEIDs', 258: 'OEM ID', 259: 'hardware model', 260: 'hardware version', 265: 'EAT profile', 266: 'location', 267: 'uptime', 273: 'debug status', '-260': 'EU DCC (health certificate)' };


function decodeCborBody(bytes, start, end, ctx) {
  // returns array of items; partial on error (ctx.error set)
  const items = [];
  const b = bytes;
  function item(pos, key, depth) {
    if (depth > MAX_DEPTH) { ctx.error = 'Nesting deeper than ' + MAX_DEPTH + ' at offset ' + pos; throw new Stop(); }
    if (pos >= end) { ctx.error = 'Truncated input: expected a data item at offset ' + pos; throw new Stop(); }
    const ib = b[pos];
    const mt = ib >> 5;
    const ai = ib & 31;
    let p = pos + 1;
    let arg;
    let argLen = 0;
    if (ai < 24) arg = ai;
    else if (ai <= 27) {
      argLen = 1 << (ai - 24);
      arg = u(b, p, argLen, ctx, 'argument of initial byte 0x' + ib.toString(16));
      p += argLen;
      // preferred serialisation check
      if (mt !== 7) {
        const minLen = (typeof arg === 'bigint' || arg > 0xffffffff) ? 8 : arg > 0xffff ? 4 : arg > 0xff ? 2 : arg >= 24 ? 1 : 0;
        if (argLen > minLen) ctx.nonPreferred++;
      }
    } else if (ai === 31) arg = -1;
    else { ctx.error = 'Reserved additional information ' + ai + ' in initial byte 0x' + ib.toString(16) + ' at offset ' + pos; throw new Stop(); }
    ctx.count++;
    const R = () => rng(pos, p - pos);
    switch (mt) {
      case 0: {
        if (arg === -1) { ctx.error = 'Indefinite length is not allowed for unsigned integers (offset ' + pos + ')'; throw new Stop(); }
        return { value: arg, diag: intStr(arg), node: node(key, 'uint', intStr(arg), { raw: R() }), end: p };
      }
      case 1: {
        if (arg === -1) { ctx.error = 'Indefinite length is not allowed for negative integers (offset ' + pos + ')'; throw new Stop(); }
        const v = typeof arg === 'bigint' ? -1n - arg : (arg + 1 > Number.MAX_SAFE_INTEGER ? -1n - BigInt(arg) : -1 - arg);
        return { value: v, diag: intStr(v), node: node(key, 'nint', intStr(v), { raw: R() }), end: p };
      }
      case 2:
      case 3: {
        const isText = mt === 3;
        let data;
        let diag;
        const chunks = [];
        if (arg === -1) {
          const kids = [];
          const parts = [];
          for (;;) {
            if (p >= end) { ctx.error = 'Truncated indefinite-length ' + (isText ? 'text' : 'byte') + ' string starting at offset ' + pos + ': no break (0xff)'; throw new Stop(); }
            if (b[p] === 0xff) { p++; break; }
            if ((b[p] >> 5) !== mt || (b[p] & 31) === 31) { ctx.error = 'Invalid chunk 0x' + b[p].toString(16) + ' inside indefinite-length ' + (isText ? 'text' : 'byte') + ' string at offset ' + p; throw new Stop(); }
            const c = item(p, 'chunk ' + kids.length, depth + 1);
            kids.push(c.node);
            chunks.push(isText ? new TextEncoder().encode(c.value) : c.value);
            parts.push(c.diag);
            p = c.end;
          }
          data = concat(chunks);
          diag = parts.length ? '(_ ' + parts.join(', ') + ')' : (isText ? '""_' : "''_");
          if (isText) {
            const t = utf8Fatal(data);
            return { value: t.s, diag, node: node(key, 'text (indefinite)', t.s, { raw: rng(pos, p - pos), children: kids, note: kids.length + ' chunks' }), end: p };
          }
          return { value: data, diag, node: node(key, 'bytes (indefinite)', toHex(data), { raw: rng(pos, p - pos), children: kids, note: kids.length + ' chunks, ' + data.length + ' bytes' }), end: p };
        }
        if (typeof arg === 'bigint' || p + arg > end) { ctx.error = 'Truncated ' + (isText ? 'text' : 'byte') + ' string at offset ' + pos + ': declares ' + intStr(arg) + ' bytes, ' + (end - p) + ' remain'; throw new Stop(); }
        data = b.subarray(p, p + arg);
        p += arg;
        if (isText) {
          const t = utf8Fatal(data);
          const nd = node(key, 'text', t.s, { raw: R() });
          if (!t.ok) { nd.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'Invalid UTF-8 in text string', detail: 'At offset ' + pos + '.' }); }
          const tn = textNote(t.s);
          if (tn) nd.note = tn;
          return { value: t.s, diag: diagString(t.s), node: nd, end: p };
        }
        return { value: data, diag: "h'" + toHex(data) + "'", node: node(key, 'bytes', toHex(data), { raw: R(), note: data.length + ' bytes' }), end: p };
      }
      case 4: {
        const kids = [];
        const vals = [];
        const diags = [];
        const indef = arg === -1;
        if (!indef && (typeof arg === 'bigint' || arg > end - p)) { ctx.error = 'Array at offset ' + pos + ' declares ' + intStr(arg) + ' items but only ' + (end - p) + ' bytes remain'; throw new Stop(); }
        const nd = node(key, indef ? 'array (indefinite)' : 'array', undefined, { children: kids });
        try {
          for (let i = 0; indef || i < arg; i++) {
            if (indef) {
              if (p >= end) { ctx.error = 'Truncated indefinite-length array starting at offset ' + pos + ': no break (0xff)'; throw new Stop(); }
              if (b[p] === 0xff) { p++; break; }
            }
            const c = item(p, String(i), depth + 1);
            kids.push(c.node); vals.push(c.value); diags.push(c.diag);
            p = c.end;
          }
        } catch (e) { nd.raw = rng(pos, end - pos); nd.note = kids.length + ' items before the error'; if (e instanceof Stop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        finally { if (!nd.raw) nd.raw = rng(pos, p - pos); }
        nd.note = kids.length + ' items';
        const diag = indef ? '[_ ' + diags.join(', ') + ']' : '[' + diags.join(', ') + ']';
        return { value: vals, diag, node: nd, end: p };
      }
      case 5: {
        const kids = [];
        const pairs = [];
        const diags = [];
        const indef = arg === -1;
        if (!indef && (typeof arg === 'bigint' || arg * 2 > end - p)) { ctx.error = 'Map at offset ' + pos + ' declares ' + intStr(arg) + ' pairs but only ' + (end - p) + ' bytes remain'; throw new Stop(); }
        const nd = node(key, indef ? 'map (indefinite)' : 'map', undefined, { children: kids });
        const seen = new Set();
        try {
          for (let i = 0; indef || i < arg; i++) {
            if (indef) {
              if (p >= end) { ctx.error = 'Truncated indefinite-length map starting at offset ' + pos + ': no break (0xff)'; throw new Stop(); }
              if (b[p] === 0xff) { p++; break; }
            }
            const k = item(p, 'key', depth + 1);
            p = k.end;
            if (p >= end && !(indef)) { ctx.error = 'Truncated map at offset ' + pos + ': key without a value at offset ' + k.node.raw.offset; throw new Stop(); }
            const v = item(p, k.diag, depth + 1);
            p = v.end;
            if (seen.has(k.diag)) { v.node.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'Duplicate map key', detail: k.diag + ' at offset ' + k.node.raw.offset + ' (decoders disagree which value wins).' }); }
            seen.add(k.diag);
            if (!/^(uint|nint|text)$/.test(k.node.type)) { k.node.key = 'key'; v.node.children = [k.node, ...(v.node.children || [])]; }
            v.node.keyRaw = k.node.raw;
            kids.push(v.node);
            pairs.push([k.value, v.value]);
            diags.push(k.diag + ': ' + v.diag);
          }
        } catch (e) { nd.raw = rng(pos, end - pos); nd.note = kids.length + ' pairs before the error'; if (e instanceof Stop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        finally { if (!nd.raw) nd.raw = rng(pos, p - pos); }
        nd.note = kids.length + ' pairs';
        const diag = indef ? '{_ ' + diags.join(', ') + '}' : '{' + diags.join(', ') + '}';
        return { value: { $map: pairs }, diag, node: nd, end: p };
      }
      case 6: {
        if (arg === -1) { ctx.error = 'Indefinite length is not allowed for tags (offset ' + pos + ')'; throw new Stop(); }
        const tagNum = arg;
        const name = CBOR_TAGS[intStr(tagNum)] || '';
        ctx.tags.add(intStr(tagNum));
        let inner;
        try { inner = item(p, 'content', depth + 1); } catch (e) {
          if (e instanceof Stop) { const tn = node(key, 'tag ' + intStr(tagNum), undefined, { raw: rng(pos, end - pos), note: (name || 'tag') + '; content incomplete', children: e.partial ? [e.partial] : [] }); e.partial = tn; }
          throw e;
        }
        p = inner.end;
        const nd = node(key, 'tag ' + intStr(tagNum), undefined, { raw: rng(pos, p - pos), note: name || 'unassigned / private tag', children: [inner.node] });
        let diag = intStr(tagNum) + '(' + inner.diag + ')';
        const value = { $tag: tagNum, v: inner.value };
        interpretTag(tagNum, inner, nd, ctx);
        if ((tagNum === 2 || tagNum === 3) && inner.value instanceof Uint8Array) {
          const big = bytesToBig(inner.value);
          const val = tagNum === 2 ? big : -1n - big;
          diag = val.toString();
          nd.value = val.toString();
          value.big = val;
        }
        return { value, diag, node: nd, end: p };
      }
      default: {
        // major type 7
        if (ai === 31) { ctx.error = 'Unexpected break (0xff) at offset ' + pos + ' outside an indefinite-length item'; throw new Stop(); }
        if (ai === 25 || ai === 26 || ai === 27) {
          const n = ai === 25 ? 2 : ai === 26 ? 4 : 8;
          const f = readFloat(b, pos + 1, n);
          const nd = node(key, 'float' + (n * 8), diagFloat(f), { raw: R() });
          if (n > 2 && Number.isFinite(f)) {
            const back = n === 8 ? Math.fround(f) === f : true;
            if (n === 8 && back) ctx.nonPreferred++;
          }
          return { value: { $f: f }, diag: diagFloat(f), node: nd, end: p };
        }
        if (ai === 24 && arg < 32) { ctx.findings.push({ severity: 'low', title: 'Invalid two-byte simple value', detail: 'simple(' + arg + ') at offset ' + pos + ' must use the one-byte form.' }); }
        const sv = ai === 24 ? arg : ai;
        let name;
        let value;
        if (sv === 20) { name = 'false'; value = false; }
        else if (sv === 21) { name = 'true'; value = true; }
        else if (sv === 22) { name = 'null'; value = null; }
        else if (sv === 23) { name = 'undefined'; value = { $undefined: true }; }
        else { name = 'simple(' + sv + ')'; value = { $simple: sv }; }
        return { value, diag: name, node: node(key, typeof value === 'boolean' ? 'boolean' : name === 'null' ? 'null' : name === 'undefined' ? 'undefined' : 'simple', name, { raw: R() }), end: p };
      }
    }
  }
  let p = start;
  try {
    while (p < end) {
      const it = item(p, items.length ? 'item ' + (items.length + 1) : 'item 1', 0);
      it.start = p;
      items.push(it);
      p = it.end;
    }
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
    if (e.partial) ctx.partial = e.partial;
  }
  ctx.consumed = p;
  return items;
}

function epochNote(v) {
  const n = typeof v === 'object' && v && '$f' in v ? v.$f : Number(v);
  return isoFromUnix(n);
}

function interpretTag(tag, inner, nd, ctx) {
  const v = inner.value;
  const t = Number(tag);
  const add = (s) => { nd.note = (nd.note ? nd.note + '; ' : '') + s; };
  try {
    if (t === 0 && typeof v === 'string') { const d = new Date(v); add(isNaN(d) ? 'invalid date string' : d.toISOString()); }
    else if (t === 1) { const iso = epochNote(v); if (iso) add(iso); }
    else if (t === 4 || t === 5) {
      if (Array.isArray(v) && v.length === 2) {
        const e = BigInt(typeof v[0] === 'bigint' ? v[0] : Math.trunc(Number(v[0])));
        const mRaw = v[1] && v[1].$tag !== undefined && v[1].big !== undefined ? v[1].big : BigInt(typeof v[1] === 'bigint' ? v[1] : Math.trunc(Number(v[1])));
        if (t === 4) {
          const neg = mRaw < 0n;
          let digits = (neg ? -mRaw : mRaw).toString();
          let s;
          if (e >= 0n) s = digits + '0'.repeat(Number(e));
          else {
            const k = Number(-e);
            if (digits.length <= k) digits = '0'.repeat(k - digits.length + 1) + digits;
            s = digits.slice(0, digits.length - k) + '.' + digits.slice(digits.length - k);
          }
          add('= ' + (neg ? '-' : '') + s);
        } else add('= ' + mRaw.toString() + ' * 2^' + e.toString() + (Math.abs(Number(e)) < 1000 ? ' = ' + (Number(mRaw) * Math.pow(2, Number(e))) : ''));
      }
    } else if (t === 24 && v instanceof Uint8Array) {
      const sub = { error: null, count: 0, tags: new Set(), findings: [], nonPreferred: 0, embedded: [] };
      const its = decodeCborBody(v, 0, v.length, sub);
      if (!sub.error && its.length === 1) {
        const base = inner.node.raw.offset + inner.node.raw.length - v.length;
        shiftRaw(its[0].node, base);
        its[0].node.key = 'decoded';
        nd.children.push(its[0].node);
        add('embedded item: ' + (its[0].diag.length > 0 ? its[0].diag : ''));
      } else add('content is not a single valid CBOR item' + (sub.error ? ' (' + sub.error + ')' : ''));
      ctx.embedded.push({ label: 'tag 24 embedded CBOR at offset ' + nd.raw.offset, bytes: v, hint: 'cbor' });
    } else if (t === 37 && v instanceof Uint8Array && v.length === 16) {
      const h = toHex(v);
      add(h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20) + ' (version ' + (v[6] >> 4) + ')');
    } else if ((t === 52 || t === 54) && v instanceof Uint8Array) {
      if (t === 52) add(Array.from(v).join('.') + (v.length < 4 ? ' (prefix bytes)' : ''));
      else { const h = toHex(v).padEnd(32, '0'); add(h.match(/.{4}/g).map((x) => x.replace(/^0+(?=.)/, '')).join(':')); }
    } else if (t === 100 && typeof v === 'number') add(new Date(v * 86400000).toISOString().slice(0, 10));
    else if (t === 1004 && typeof v === 'string') add('date ' + v);
    else if ((t === 21 || t === 22 || t === 23) && v instanceof Uint8Array) add('suggests ' + ['base64url', 'base64', 'hex'][t - 21] + ' when converting to JSON');
    else if (t === 32 && typeof v === 'string') add('URI ' + v);
    else if (t === 55799) add('self-describe marker (no semantic change)');
    else if (t === 258 && Array.isArray(v)) add('set of ' + v.length + ' elements');
    else if (t === 262 && v instanceof Uint8Array) ctx.embedded.push({ label: 'tag 262 embedded JSON', bytes: v, hint: 'json' });
    else if (t === 263 && v instanceof Uint8Array) add('hex string');
  } catch { /* interpretation is best-effort */ }
  if (t === 16 || t === 17 || t === 18 || t === 96 || t === 97 || t === 98 || t === 61 || t === 19) annotateCose(t, inner, ctx);
}

function shiftRaw(n, by) {
  if (n.raw) n.raw = rng(n.raw.offset + by, n.raw.length);
  for (const c of n.children || []) shiftRaw(c, by);
}

function mapGet(m, k) {
  if (!m || !m.$map) return undefined;
  for (const [a, b] of m.$map) if (a === k) return b;
  return undefined;
}

function labelMapNode(mapNode, names, valueNames) {
  for (const c of mapNode.children || []) {
    const nm = names[c.key];
    if (nm) {
      let note = nm;
      if (valueNames && valueNames[nm] && valueNames[nm][c.value]) note += ' = ' + valueNames[nm][c.value];
      c.note = c.note ? note + '; ' + c.note : note;
    }
  }
}

function decodeHeaderBstr(bnode, bytes, ctx, label) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) return null;
  const sub = { error: null, count: 0, tags: new Set(), findings: [], nonPreferred: 0, embedded: [] };
  const its = decodeCborBody(bytes, 0, bytes.length, sub);
  if (sub.error || its.length !== 1) return null;
  const base = bnode.raw.offset + bnode.raw.length - bytes.length;
  shiftRaw(its[0].node, base);
  its[0].node.key = label;
  bnode.children = (bnode.children || []).concat(its[0].node);
  return its[0];
}

function annotateCose(tag, inner, ctx) {
  const v = inner.value;
  const nd = inner.node;
  if (tag === 61) {
    // CWT wraps a COSE structure (normally itself tagged)
    nd.note = (nd.note ? nd.note + '; ' : '') + 'CWT body';
    return;
  }
  if (!Array.isArray(v) || v.length < 3) return;
  const names = { 16: ['protected', 'unprotected', 'ciphertext'], 17: ['protected', 'unprotected', 'payload', 'tag'], 18: ['protected', 'unprotected', 'payload', 'signature'], 19: ['protected', 'unprotected', 'signature'], 96: ['protected', 'unprotected', 'ciphertext', 'recipients'], 97: ['protected', 'unprotected', 'payload', 'tag', 'recipients'], 98: ['protected', 'unprotected', 'payload', 'signatures'] }[tag] || [];
  const kids = nd.children || [];
  kids.forEach((c, i) => { if (names[i]) c.note = (names[i] + (c.note ? '; ' + c.note : '')); });
  const algNames = { alg: COSE_ALGS };
  let alg;
  if (kids[0] && v[0] instanceof Uint8Array) {
    const ph = decodeHeaderBstr(kids[0], v[0], ctx, 'decoded protected header');
    if (ph) { labelMapNode(ph.node, COSE_HEADERS, algNames); alg = mapGet(ph.value, 1); }
  }
  if (kids[1]) { labelMapNode(kids[1], COSE_HEADERS, algNames); if (alg === undefined) alg = mapGet(v[1], 1); }
  if (alg !== undefined) {
    ctx.cose = ctx.cose || [];
    ctx.cose.push({ tag, alg: COSE_ALGS[String(alg)] || String(alg) });
    if (mapGet(v[1], 1) !== undefined) ctx.findings.push({ severity: 'medium', title: 'COSE alg in the unprotected header', detail: 'The algorithm is not covered by the signature / MAC.' });
  }
  const x5 = mapGet(v[1], 33);
  if (x5 instanceof Uint8Array) ctx.embedded.push({ label: 'COSE x5chain certificate', bytes: x5, hint: 'x509' });
  else if (Array.isArray(x5)) x5.forEach((c, i) => { if (c instanceof Uint8Array) ctx.embedded.push({ label: 'COSE x5chain[' + i + ']', bytes: c, hint: 'x509' }); });
  const payloadIdx = tag === 16 || tag === 96 || tag === 19 ? -1 : 2;
  if (payloadIdx >= 0 && v[payloadIdx] instanceof Uint8Array && kids[payloadIdx]) {
    const pl = decodeHeaderBstr(kids[payloadIdx], v[payloadIdx], ctx, 'decoded payload');
    if (pl && pl.value && pl.value.$map) {
      const looksCwt = pl.value.$map.some(([k]) => typeof k === 'number' && CWT_CLAIMS[k]);
      if (looksCwt) {
        labelMapNode(pl.node, CWT_CLAIMS);
        ctx.cwt = true;
        const now = Math.floor(Date.now() / 1000);
        for (const c of pl.node.children || []) {
          if ((c.key === '4' || c.key === '5' || c.key === '6') && /^(uint|float)/.test(c.type)) {
            const t = Number(c.value);
            c.note += '; ' + isoFromUnix(t);
            if (c.key === '4' && t < now) { c.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'CWT expired', detail: 'exp ' + isoFromUnix(t) }); }
          }
        }
        if (mapGet(pl.value, 4) === undefined) ctx.findings.push({ severity: 'low', title: 'CWT without exp claim', detail: 'Token does not expire.' });
      }
    } else if (v[payloadIdx].length) ctx.embedded.push({ label: 'COSE payload', bytes: v[payloadIdx], hint: embeddableHint(v[payloadIdx]) || 'auto' });
  }
  if (tag === 18 && kids[3] && v[3] instanceof Uint8Array) kids[3].note = (kids[3].note || '') + ' (' + v[3].length + ' bytes)';
}

export function decodeCbor(bytes) {
  const ctx = { error: null, count: 0, tags: new Set(), findings: [], nonPreferred: 0, embedded: [], consumed: 0 };
  const items = decodeCborBody(bytes, 0, bytes.length, ctx);
  return { items, error: ctx.error, findings: ctx.findings, embedded: ctx.embedded, stats: ctx, warnings: [] };
}

export function cborDiag(bytes) {
  const d = decodeCbor(bytes);
  return d.items.map((i) => i.diag).join(', ');
}

/** Cheap structural skip used by detect(); returns end offset or -1. */
function cborSkip(b, pos, end, depth, budget) {
  if (budget.n-- <= 0) return -2;
  if (depth > 64 || pos >= end) return -1;
  const ib = b[pos];
  const mt = ib >> 5;
  const ai = ib & 31;
  let p = pos + 1;
  let arg = ai;
  if (ai >= 24 && ai <= 27) {
    const n = 1 << (ai - 24);
    if (p + n > end) return -1;
    arg = 0;
    for (let i = 0; i < n; i++) arg = arg * 256 + b[p + i];
    p += n;
  } else if (ai >= 28 && ai <= 30) return -1;
  if (ai === 31) {
    if (mt === 0 || mt === 1 || mt === 6 || mt === 7) return -1;
    while (p < end && b[p] !== 0xff) { p = cborSkip(b, p, end, depth + 1, budget); if (p < 0) return p; }
    return p < end ? p + 1 : -1;
  }
  if (mt === 2 || mt === 3) return p + arg <= end ? p + arg : -1;
  if (mt === 4 || mt === 5) {
    const n = mt === 5 ? arg * 2 : arg;
    if (n > end - p) return -1;
    for (let i = 0; i < n; i++) { p = cborSkip(b, p, end, depth + 1, budget); if (p < 0) return p; }
    return p;
  }
  if (mt === 6) return cborSkip(b, p, end, depth + 1, budget);
  return p;
}

// tag content types per RFC 8949 / RFC 9052: a mismatch is what random bytes produce
const TAG_CONTENT = { 0: /^text/, 1: /^(uint|nint|float)/, 2: /^bytes/, 3: /^bytes/, 4: /array/, 5: /array/, 16: /array/, 17: /array/, 18: /array/, 21: /./, 22: /./, 23: /./, 24: /^bytes/, 32: /^text/, 33: /^text/, 34: /^text/, 35: /^text/, 36: /^text/, 37: /^bytes/, 61: /map/, 96: /array/, 97: /array/, 98: /array/, 258: /array/ };
function cborTagMismatch(nodes) {
  for (const n of nodes) {
    const m = /^tag (\d+)/.exec(n.type || '');
    if (m) {
      const re = TAG_CONTENT[m[1]];
      const c = n.children && n.children.find((x) => x.key === 'content');
      if (re && c && !re.test(c.type || '')) return true;
      if (m[1] === '0' && c && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(c.value || '')) return true;
    }
    if (n.children && cborTagMismatch(n.children)) return true;
  }
  return false;
}

function cborHasOddSimple(nodes) {
  for (const n of nodes) {
    if (n.type === 'simple') return true;
    if (n.children && cborHasOddSimple(n.children)) return true;
  }
  return false;
}

const cborViewer = {
  id: 'cbor',
  label: 'CBOR',
  group: 'Binary formats',
  detect(bytes, text) {
    if (!bytes || !bytes.length || text != null) return 0;
    if (bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7) return 0.99;
    const e = cborSkip(bytes, 0, bytes.length, 0, { n: 200000 });
    const mt = bytes[0] >> 5;
    if (e === -2) return mt === 5 || mt === 4 || mt === 6 ? 0.45 : 0;
    if (e < 0) return 0;
    if (e === bytes.length) return mt === 5 ? 0.7 : mt === 6 ? 0.65 : mt === 4 ? 0.55 : bytes.length > 2 ? 0.2 : 0.05;
    // CBOR sequence (RFC 8742): every item must parse and the last must end exactly at the end
    if (mt !== 4 && mt !== 5) return 0;
    let p = e, items = 1;
    const bud = { n: 200000 };
    while (p < bytes.length && items < 100000) {
      p = cborSkip(bytes, p, bytes.length, 0, bud);
      if (p < 0) return p === -2 ? 0.4 : 0;
      items++;
    }
    return p === bytes.length ? (mt === 5 ? 0.65 : 0.5) : 0;
  },
  parse: safeParse('CBOR', (bytes) => {
    const res = result('CBOR');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeCbor(bytes);
    res.ok = d.items.length > 0 && !d.error;
    // a lone scalar or text that is not text is weak evidence of CBOR (shown as "possible")
    if (bytes[0] === 0xd9 && bytes[1] === 0xd9 && bytes[2] === 0xf7) res.plausibility = 1;
    else {
      let pl = treePlausibility(d.items.map((i) => i.node), { scalarScore: d.items.length === 1 && /^tag/.test(d.items[0].node.type) && [...d.stats.tags].every((t) => CBOR_TAGS[t]) ? 0.6 : 0.25 });
      // random bytes: scalar items in a sequence, unknown tags, odd simple values, non-preferred lengths
      if (d.items.length > 1 && d.items.some((i) => !/map|array|tag|indefinite/.test(i.node.type))) pl = Math.min(pl, 0.3);
      if ([...d.stats.tags].some((t) => !CBOR_TAGS[t])) pl -= 0.3;
      if (d.stats.nonPreferred) pl -= 0.25;
      if (cborHasOddSimple(d.items.map((i) => i.node))) pl -= 0.3;
      if (cborTagMismatch(d.items.map((i) => i.node))) pl = Math.min(pl, 0.3);
      res.plausibility = Math.max(0, Math.round(pl * 100) / 100);
    }
    if (d.error) res.trailing = Math.max(0, bytes.length - (d.stats.consumed || 0));
    res.format = d.items.length > 1 ? 'CBOR sequence (' + d.items.length + ' items)' : 'CBOR';
    if (d.items.length === 1 && !d.error) res.tree = d.items[0].node;
    else res.tree.children = d.items.map((i) => i.node);
    if (d.error) {
      res.warnings.push(d.error);
      if (d.stats.partial) { d.stats.partial.flag = 'high'; d.stats.partial.note = (d.stats.partial.note || '') + ' (partial)'; res.tree.children.push(d.stats.partial); }
      res.tree.children.push(node('error', 'error', d.error, { flag: 'high', raw: rng(d.stats.consumed, bytes.length - d.stats.consumed) }));
    }
    sum(res, 'Items', d.items.length);
    sum(res, 'Top-level type', d.items[0] ? d.items[0].node.type : '');
    sum(res, 'Data items', d.stats.count);
    sum(res, 'Tags', [...d.stats.tags].map((t) => t + (CBOR_TAGS[t] ? ' (' + CBOR_TAGS[t] + ')' : '')).join(', '));
    sum(res, 'Size', bytes.length + ' bytes');
    if (d.stats.cose) sum(res, 'COSE', d.stats.cose.map((c) => CBOR_TAGS[c.tag] + ' alg ' + c.alg).join(', '));
    if (d.stats.cwt) sum(res, 'CWT', 'claims recognised');
    if (d.stats.nonPreferred) finding(res, 'info', 'Non-preferred serialisation', d.stats.nonPreferred + ' item(s) use a longer encoding than necessary (not deterministic CBOR).');
    pushAll(res.findings, d.findings);
    pushAll(res.embedded, d.embedded);
    res.text = d.items.map((i) => i.diag).join(',\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// MessagePack
// ---------------------------------------------------------------------------
function decodeMsgpackBody(bytes, ctx) {
  const b = bytes;
  const end = b.length;
  const items = [];
  function str(p, n, key, pos) {
    if (p + n > end) { ctx.error = 'Truncated str at offset ' + pos + ': declares ' + n + ' bytes, ' + (end - p) + ' remain'; throw new Stop(); }
    const t = utf8Fatal(b.subarray(p, p + n));
    const nd = node(key, 'str', t.s, { raw: rng(pos, p + n - pos) });
    if (!t.ok) { nd.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'Invalid UTF-8 in str', detail: 'At offset ' + pos + '.' }); }
    const tn = textNote(t.s);
    if (tn) nd.note = tn;
    return { value: t.s, node: nd, end: p + n, json: JSON.stringify(t.s) };
  }
  function bin(p, n, key, pos) {
    if (p + n > end) { ctx.error = 'Truncated bin at offset ' + pos + ': declares ' + n + ' bytes, ' + (end - p) + ' remain'; throw new Stop(); }
    const data = b.subarray(p, p + n);
    return { value: data, node: node(key, 'bin', toHex(data), { raw: rng(pos, p + n - pos), note: n + ' bytes' }), end: p + n, json: "h'" + toHex(data) + "'" };
  }
  function ext(p, n, key, pos) {
    if (p + 1 + n > end) { ctx.error = 'Truncated ext at offset ' + pos + ': declares ' + n + ' bytes, ' + Math.max(0, end - p - 1) + ' remain'; throw new Stop(); }
    let type = b[p];
    if (type > 127) type -= 256;
    const data = b.subarray(p + 1, p + 1 + n);
    const nd = node(key, 'ext ' + type, toHex(data), { raw: rng(pos, p + 1 + n - pos), note: n + ' bytes' });
    let json = 'ext(' + type + ", h'" + toHex(data) + "')";
    if (type === -1) {
      const dv = new DataView(data.buffer, data.byteOffset, data.length);
      let sec = null, ns = 0;
      if (n === 4) sec = dv.getUint32(0);
      else if (n === 8) { const hi = dv.getUint32(0), lo = dv.getUint32(4); ns = hi >>> 2; sec = (hi & 3) * 4294967296 + lo; }
      else if (n === 12) { ns = dv.getUint32(0); sec = Number(dv.getBigInt64(4)); }
      if (sec !== null) {
        const iso = isoFromUnix(sec);
        nd.type = 'timestamp';
        nd.value = String(sec) + (ns ? '.' + String(ns).padStart(9, '0') : '');
        nd.note = (iso ? iso.replace('Z', '') + (ns ? '.' + String(ns).padStart(9, '0') : '') + 'Z' : 'out of range') + ' (timestamp ' + n * 8 + ')';
        if (ns > 999999999) { nd.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'Invalid timestamp nanoseconds', detail: ns + ' at offset ' + pos }); }
        json = 'timestamp(' + nd.value + ')';
      } else nd.note = 'timestamp with invalid length ' + n;
    }
    return { value: { $ext: type, data }, node: nd, end: p + 1 + n, json };
  }
  function item(pos, key, depth) {
    if (depth > MAX_DEPTH) { ctx.error = 'Nesting deeper than ' + MAX_DEPTH + ' at offset ' + pos; throw new Stop(); }
    if (pos >= end) { ctx.error = 'Truncated input: expected a value at offset ' + pos; throw new Stop(); }
    const t = b[pos];
    ctx.count++;
    const R = (n) => rng(pos, n);
    const num = (v, type, n) => ({ value: v, node: node(key, type, intStr(v), { raw: R(n) }), end: pos + n, json: intStr(v) });
    if (t <= 0x7f) return num(t, 'positive fixint', 1);
    if (t >= 0xe0) return num(t - 256, 'negative fixint', 1);
    if (t >= 0x80 && t <= 0x8f) return container(pos, pos + 1, t & 15, true, key, depth, 'fixmap');
    if (t >= 0x90 && t <= 0x9f) return container(pos, pos + 1, t & 15, false, key, depth, 'fixarray');
    if (t >= 0xa0 && t <= 0xbf) { const r = str(pos + 1, t & 31, key, pos); r.node.type = 'fixstr'; return r; }
    switch (t) {
      case 0xc0: return { value: null, node: node(key, 'nil', 'nil', { raw: R(1) }), end: pos + 1, json: 'null' };
      case 0xc1: ctx.error = 'Byte 0xc1 at offset ' + pos + ' is never used in MessagePack'; throw new Stop();
      case 0xc2: return { value: false, node: node(key, 'false', 'false', { raw: R(1) }), end: pos + 1, json: 'false' };
      case 0xc3: return { value: true, node: node(key, 'true', 'true', { raw: R(1) }), end: pos + 1, json: 'true' };
      case 0xc4: case 0xc5: case 0xc6: { const n = 1 << (t - 0xc4); const l = u(b, pos + 1, n, ctx, 'bin length'); const r = bin(pos + 1 + n, l, key, pos); r.node.type = 'bin' + n * 8; return r; }
      case 0xc7: case 0xc8: case 0xc9: { const n = 1 << (t - 0xc7); const l = u(b, pos + 1, n, ctx, 'ext length'); return ext(pos + 1 + n, l, key, pos); }
      case 0xca: case 0xcb: {
        const n = t === 0xca ? 4 : 8;
        if (pos + 1 + n > end) { ctx.error = 'Truncated float' + n * 8 + ' at offset ' + pos; throw new Stop(); }
        const f = readFloat(b, pos + 1, n);
        return { value: { $f: f }, node: node(key, 'float' + n * 8, diagFloat(f), { raw: R(1 + n) }), end: pos + 1 + n, json: diagFloat(f) };
      }
      case 0xcc: case 0xcd: case 0xce: case 0xcf: { const n = 1 << (t - 0xcc); const v = u(b, pos + 1, n, ctx, 'uint' + n * 8); return num(v, 'uint' + n * 8, 1 + n); }
      case 0xd0: case 0xd1: case 0xd2: case 0xd3: {
        const n = 1 << (t - 0xd0);
        if (pos + 1 + n > end) { ctx.error = 'Truncated int' + n * 8 + ' at offset ' + pos; throw new Stop(); }
        const dv = new DataView(b.buffer, b.byteOffset + pos + 1, n);
        let v = n === 1 ? dv.getInt8(0) : n === 2 ? dv.getInt16(0) : n === 4 ? dv.getInt32(0) : dv.getBigInt64(0);
        if (typeof v === 'bigint' && v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) v = Number(v);
        return num(v, 'int' + n * 8, 1 + n);
      }
      case 0xd4: case 0xd5: case 0xd6: case 0xd7: case 0xd8: return ext(pos + 1, 1 << (t - 0xd4), key, pos);
      case 0xd9: case 0xda: case 0xdb: { const n = 1 << (t - 0xd9); const l = u(b, pos + 1, n, ctx, 'str length'); const r = str(pos + 1 + n, l, key, pos); r.node.type = 'str' + n * 8; return r; }
      case 0xdc: case 0xdd: { const n = t === 0xdc ? 2 : 4; const l = u(b, pos + 1, n, ctx, 'array length'); return container(pos, pos + 1 + n, l, false, key, depth, 'array' + n * 8); }
      default: { const n = t === 0xde ? 2 : 4; const l = u(b, pos + 1, n, ctx, 'map length'); return container(pos, pos + 1 + n, l, true, key, depth, 'map' + n * 8); }
    }
  }
  function container(pos, p, count, isMap, key, depth, type) {
    if (count > end - p) { ctx.error = type + ' at offset ' + pos + ' declares ' + count + (isMap ? ' pairs' : ' items') + ' but only ' + (end - p) + ' bytes remain'; throw new Stop(); }
    const kids = [];
    const vals = [];
    const js = [];
    const nd = node(key, type, undefined, { children: kids });
    const seen = new Set();
    try {
      for (let i = 0; i < count; i++) {
        if (isMap) {
          const k = item(p, 'key', depth + 1);
          p = k.end;
          const v = item(p, k.json, depth + 1);
          p = v.end;
          if (seen.has(k.json)) { v.node.flag = 'medium'; ctx.findings.push({ severity: 'medium', title: 'Duplicate map key', detail: k.json + ' at offset ' + k.node.raw.offset }); }
          seen.add(k.json);
          if (!/str|int|fixint|uint/.test(k.node.type)) { k.node.key = 'key'; v.node.children = [k.node, ...(v.node.children || [])]; }
          kids.push(v.node);
          vals.push([k.value, v.value]);
          js.push(k.json + ': ' + v.json);
        } else {
          const v = item(p, String(i), depth + 1);
          p = v.end;
          kids.push(v.node); vals.push(v.value); js.push(v.json);
        }
      }
    } catch (e) { nd.raw = rng(pos, end - pos); nd.note = kids.length + (isMap ? ' pairs' : ' items') + ' before the error'; if (e instanceof Stop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
    nd.raw = rng(pos, p - pos);
    nd.note = count + (isMap ? ' pairs' : ' items');
    return { value: isMap ? { $map: vals } : vals, node: nd, end: p, json: isMap ? '{' + js.join(', ') + '}' : '[' + js.join(', ') + ']' };
  }
  let p = 0;
  try {
    while (p < end) {
      const it = item(p, 'item ' + (items.length + 1), 0);
      it.start = p;
      items.push(it);
      p = it.end;
    }
  } catch (e) { if (!(e instanceof Stop)) throw e; if (e.partial) ctx.partial = e.partial; }
  ctx.consumed = p;
  return items;
}

export function decodeMsgpack(bytes) {
  const ctx = { error: null, count: 0, findings: [], consumed: 0 };
  const items = decodeMsgpackBody(bytes, ctx);
  return { items, error: ctx.error, findings: ctx.findings, stats: ctx, warnings: [] };
}

function msgpackSkip(b, pos, end, depth, budget) {
  if (budget.n-- <= 0) return -2;
  if (depth > 64 || pos >= end) return -1;
  const t = b[pos];
  const rd = (o, n) => { if (o + n > end) return -1; let v = 0; for (let i = 0; i < n; i++) v = v * 256 + b[o + i]; return v; };
  const cont = (p, n) => { if (n < 0 || n > end - p) return -1; for (let i = 0; i < n; i++) { p = msgpackSkip(b, p, end, depth + 1, budget); if (p < 0) return p; } return p; };
  if (t <= 0x7f || t >= 0xe0 || (t >= 0xc0 && t <= 0xc3 && t !== 0xc1)) return pos + 1;
  if (t >= 0x80 && t <= 0x8f) return cont(pos + 1, (t & 15) * 2);
  if (t >= 0x90 && t <= 0x9f) return cont(pos + 1, t & 15);
  if (t >= 0xa0 && t <= 0xbf) return pos + 1 + (t & 31) <= end ? pos + 1 + (t & 31) : -1;
  if (t === 0xc1) return -1;
  const fixed = { 0xca: 5, 0xcb: 9, 0xcc: 2, 0xcd: 3, 0xce: 5, 0xcf: 9, 0xd0: 2, 0xd1: 3, 0xd2: 5, 0xd3: 9, 0xd4: 3, 0xd5: 4, 0xd6: 6, 0xd7: 10, 0xd8: 18 }[t];
  if (fixed) return pos + fixed <= end ? pos + fixed : -1;
  if (t >= 0xc4 && t <= 0xc6) { const n = 1 << (t - 0xc4); const l = rd(pos + 1, n); return l < 0 || pos + 1 + n + l > end ? -1 : pos + 1 + n + l; }
  if (t >= 0xc7 && t <= 0xc9) { const n = 1 << (t - 0xc7); const l = rd(pos + 1, n); return l < 0 || pos + 2 + n + l > end ? -1 : pos + 2 + n + l; }
  if (t >= 0xd9 && t <= 0xdb) { const n = 1 << (t - 0xd9); const l = rd(pos + 1, n); return l < 0 || pos + 1 + n + l > end ? -1 : pos + 1 + n + l; }
  if (t === 0xdc || t === 0xdd) { const n = t === 0xdc ? 2 : 4; return cont(pos + 1 + n, rd(pos + 1, n)); }
  const n = t === 0xde ? 2 : 4;
  const l = rd(pos + 1, n);
  return cont(pos + 1 + n, l < 0 ? -1 : l * 2);
}

const msgpackViewer = {
  id: 'msgpack',
  label: 'MessagePack',
  group: 'Binary formats',
  detect(bytes, text) {
    if (!bytes || bytes.length < 2 || text != null) return 0;
    const t = bytes[0];
    const isCont = (t >= 0x80 && t <= 0x9f) || t === 0xdc || t === 0xdd || t === 0xde || t === 0xdf;
    if (!isCont) return 0;
    const e = msgpackSkip(bytes, 0, bytes.length, 0, { n: 200000 });
    if (e === -2) return 0.35;
    if (e !== bytes.length) return 0;
    return (t >= 0x80 && t <= 0x8f) || t === 0xde || t === 0xdf ? 0.5 : 0.4;
  },
  parse: safeParse('MessagePack', (bytes) => {
    const res = result('MessagePack');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeMsgpack(bytes);
    res.ok = d.items.length > 0 && !d.error;
    res.plausibility = treePlausibility(d.items.map((i) => i.node));
    if (d.error) res.trailing = Math.max(0, bytes.length - (d.stats.consumed || 0));
    res.format = d.items.length > 1 ? 'MessagePack stream (' + d.items.length + ' values)' : 'MessagePack';
    if (d.items.length === 1 && !d.error) res.tree = d.items[0].node;
    else res.tree.children = d.items.map((i) => i.node);
    if (d.error) {
      res.warnings.push(d.error);
      if (d.stats.partial) { d.stats.partial.flag = 'high'; d.stats.partial.note = (d.stats.partial.note || '') + ' (partial)'; res.tree.children.push(d.stats.partial); }
      res.tree.children.push(node('error', 'error', d.error, { flag: 'high', raw: rng(d.stats.consumed, bytes.length - d.stats.consumed) }));
    }
    sum(res, 'Values', d.items.length);
    sum(res, 'Top-level type', d.items[0] ? d.items[0].node.type : '');
    sum(res, 'Objects', d.stats.count);
    sum(res, 'Size', bytes.length + ' bytes');
    pushAll(res.findings, d.findings);
    res.text = d.items.map((i) => i.json).join('\n');
    return res;
  }),
};

export const VIEWERS = [cborViewer, msgpackViewer];

export const OPS = [
  { id: 'view_cbor', name: 'CBOR Viewer', category: 'serialization', func: viewerOp(cborViewer, 'CBOR Viewer'), params: [] },
  { id: 'view_msgpack', name: 'MessagePack Viewer', category: 'serialization', func: viewerOp(msgpackViewer, 'MessagePack Viewer'), params: [] },
];
