/**
 * PDF core: tolerant lexer / object parser, stream filters, standard security
 * handler decryption. Used by pdf.js (reports). Pure JS, never executes content.
 */

import { md5 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { cbc } from '@noble/ciphers/aes.js';
import { inflate, latin1, utf16be, utf8 } from './triageUtils.js';

// ---------------------------------------------------------------------------
// value model
//   number -> JS number, boolean -> JS boolean, null -> null
//   name   -> { t:'name', v, obf }   (v = decoded, obf = had #xx escapes)
//   string -> { t:'str', b:Uint8Array, hex }
//   array  -> JS array
//   dict   -> { t:'dict', d: { key: value } }   keys are decoded names
//   ref    -> { t:'ref', n, g }
//   op     -> { t:'kw', v }  (bare keyword encountered)
// ---------------------------------------------------------------------------
const WS = new Set([0, 9, 10, 12, 13, 32]);
const DELIM = new Set([0x28, 0x29, 0x3c, 0x3e, 0x5b, 0x5d, 0x7b, 0x7d, 0x2f, 0x25]);

export const isDict = (v) => v && typeof v === 'object' && v.t === 'dict';
export const isRef = (v) => v && typeof v === 'object' && v.t === 'ref';
export const isName = (v, n) => v && typeof v === 'object' && v.t === 'name' && (n === undefined || v.v === n);
export const isStr = (v) => v && typeof v === 'object' && v.t === 'str';

function skipWs(b, p) {
  while (p < b.length) {
    const c = b[p];
    if (WS.has(c)) { p++; continue; }
    if (c === 0x25) { while (p < b.length && b[p] !== 10 && b[p] !== 13) p++; continue; }
    break;
  }
  return p;
}

function isHexDigit(c) { return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102); }
function hexVal(c) { return c <= 57 ? c - 48 : (c | 0x20) - 87; }

function readName(b, p) {
  // p at '/'
  p++;
  let v = '', raw = '/', obf = false;
  while (p < b.length && !WS.has(b[p]) && !DELIM.has(b[p])) {
    const c = b[p];
    if (c === 0x23 && p + 2 < b.length + 0 && isHexDigit(b[p + 1]) && isHexDigit(b[p + 2])) {
      v += String.fromCharCode(hexVal(b[p + 1]) * 16 + hexVal(b[p + 2]));
      raw += String.fromCharCode(c, b[p + 1], b[p + 2]);
      obf = true; p += 3; continue;
    }
    v += String.fromCharCode(c); raw += String.fromCharCode(c); p++;
  }
  return [{ t: 'name', v, obf, raw }, p];
}

function readLiteralString(b, p) {
  // p at '('
  p++;
  let depth = 1;
  const out = [];
  while (p < b.length) {
    const c = b[p];
    if (c === 0x5c) {
      p++;
      if (p >= b.length) break;
      const e = b[p];
      if (e === 0x6e) { out.push(10); p++; } else if (e === 0x72) { out.push(13); p++; } else if (e === 0x74) { out.push(9); p++; } else if (e === 0x62) { out.push(8); p++; } else if (e === 0x66) { out.push(12); p++; } else if (e === 0x0d) { p++; if (b[p] === 0x0a) p++; } else if (e === 0x0a) { p++; } else if (e >= 0x30 && e <= 0x37) {
        let v = 0, k = 0;
        while (k < 3 && p < b.length && b[p] >= 0x30 && b[p] <= 0x37) { v = v * 8 + (b[p] - 0x30); p++; k++; }
        out.push(v & 0xff);
      } else { out.push(e); p++; }
      continue;
    }
    if (c === 0x28) depth++;
    if (c === 0x29) { depth--; if (depth === 0) { p++; break; } }
    out.push(c); p++;
  }
  return [{ t: 'str', b: Uint8Array.from(out), hex: false }, p];
}

function readHexString(b, p) {
  p++;
  const out = [];
  let hi = -1;
  while (p < b.length && b[p] !== 0x3e) {
    const c = b[p++];
    if (!isHexDigit(c)) continue;
    if (hi < 0) hi = hexVal(c); else { out.push(hi * 16 + hexVal(c)); hi = -1; }
  }
  if (hi >= 0) out.push(hi * 16);
  return [{ t: 'str', b: Uint8Array.from(out), hex: true }, p + 1];
}

function readNumberOrKeyword(b, p) {
  const s = p;
  while (p < b.length && !WS.has(b[p]) && !DELIM.has(b[p])) p++;
  if (p === s) return [{ t: 'kw', v: String.fromCharCode(b[p]) }, p + 1];
  const tok = latin1(b, s, p);
  if (/^[+-]?(\d+\.?\d*|\.\d+)$/.test(tok)) return [parseFloat(tok), p];
  if (/^[+-]?\d*\.?\d*[+-]\d*$/.test(tok) || /^--?\d/.test(tok)) { const n = parseFloat(tok.replace(/^-+/, '-')); if (!isNaN(n)) return [n, p]; }
  if (tok === 'true') return [true, p];
  if (tok === 'false') return [false, p];
  if (tok === 'null') return [null, p];
  return [{ t: 'kw', v: tok }, p];
}

/**
 * Parse one value at p. Returns [value, newPos]. Handles "n g R" refs inside
 * arrays/dicts. Depth-limited.
 */
export function parseValue(b, p, depth = 0) {
  p = skipWs(b, p);
  if (p >= b.length) return [undefined, p];
  if (depth > 200) return [null, b.length];
  const c = b[p];
  if (c === 0x2f) return readName(b, p);
  if (c === 0x28) return readLiteralString(b, p);
  if (c === 0x3c) {
    if (b[p + 1] === 0x3c) {
      p += 2;
      const d = {};
      let guard = 0;
      while (p < b.length && guard++ < 1e6) {
        p = skipWs(b, p);
        if (b[p] === 0x3e && b[p + 1] === 0x3e) { p += 2; break; }
        if (b[p] !== 0x2f) {
          // junk inside dictionary: skip one token
          const [tok, np] = parseValue(b, p, depth + 1);
          if (tok && tok.t === 'kw' && (tok.v === 'endobj' || tok.v === 'stream' || tok.v === 'obj')) { p = np - tok.v.length; break; }
          if (np <= p) { p++; } else p = np;
          continue;
        }
        const [k, p2] = readName(b, p);
        let [v, p3] = parseValue(b, p2, depth + 1);
        [v, p3] = maybeRef(b, v, p3);
        if (v && v.t === 'kw' && (v.v === '>>' || v.v === '>')) { d[k.v] = null; p = p3; break; }
        d[k.v] = v === undefined ? null : v;
        if (k.obf) { d.__obf = d.__obf || []; d.__obf.push(k.raw); }
        p = p3;
      }
      return [{ t: 'dict', d }, p];
    }
    return readHexString(b, p);
  }
  if (c === 0x5b) {
    p++;
    const arr = [];
    let guard = 0;
    while (p < b.length && guard++ < 1e7) {
      p = skipWs(b, p);
      if (b[p] === 0x5d) { p++; break; }
      let [v, p2] = parseValue(b, p, depth + 1);
      if (v === undefined) { p = p2; break; }
      if (v && v.t === 'kw' && (v.v === 'endobj' || v.v === 'obj')) break;
      [v, p2] = maybeRef(b, v, p2);
      arr.push(v);
      p = p2 > p ? p2 : p + 1;
    }
    return [arr, p];
  }
  if (c === 0x3e || c === 0x5d || c === 0x29 || c === 0x7b || c === 0x7d) return [{ t: 'kw', v: String.fromCharCode(c) }, p + 1];
  return readNumberOrKeyword(b, p);
}

function maybeRef(b, v, p) {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) return [v, p];
  const q = skipWs(b, p);
  const [g, q2] = readNumberOrKeyword(b, q);
  if (typeof g !== 'number' || !Number.isInteger(g)) return [v, p];
  const q3 = skipWs(b, q2);
  if (b[q3] === 0x52 && (q3 + 1 >= b.length || WS.has(b[q3 + 1]) || DELIM.has(b[q3 + 1]))) return [{ t: 'ref', n: v, g }, q3 + 1];
  return [v, p];
}

// ---------------------------------------------------------------------------
// serialization for display (full, never truncated)
// ---------------------------------------------------------------------------
export function pdfTextString(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) return utf16be(bytes, 2, bytes.length);
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) { let s = ''; for (let i = 2; i + 1 < bytes.length; i += 2) s += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8)); return s; }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return utf8(bytes, 3);
  return latin1(bytes);
}

function escStr(s) {
  return s.replace(/[\\()]/g, (m) => '\\' + m).replace(/[\x00-\x1f\x7f]/g, (c) => {
    const m = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }[c];
    return m || '\\' + c.charCodeAt(0).toString(8).padStart(3, '0');
  });
}

export function serialize(v, depth = 0) {
  if (depth > 60) return '...nested too deep...';
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') return String(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (Array.isArray(v)) return '[' + v.map((x) => serialize(x, depth + 1)).join(' ') + ']';
  switch (v.t) {
    case 'name': return '/' + v.v.replace(/[^\x21-\x7e]|[#()<>[\]{}/%]/g, (c) => '#' + c.charCodeAt(0).toString(16).padStart(2, '0'));
    case 'str': return '(' + escStr(pdfTextString(v.b)) + ')';
    case 'ref': return v.n + ' ' + v.g + ' R';
    case 'kw': return v.v;
    case 'dict': return '<<' + Object.keys(v.d).filter((k) => k !== '__obf').map((k) => serialize({ t: 'name', v: k }) + ' ' + serialize(v.d[k], depth + 1)).join(' ') + '>>';
    default: return String(v);
  }
}

// ---------------------------------------------------------------------------
// stream filters
// ---------------------------------------------------------------------------
function applyPredictor(data, parms) {
  const pred = numOf(parms && parms.Predictor, 1);
  if (pred < 2) return data;
  const colors = numOf(parms.Colors, 1), bpc = numOf(parms.BitsPerComponent, 8), cols = numOf(parms.Columns, 1);
  const bpp = Math.max(1, Math.ceil((colors * bpc) / 8));
  const rowLen = Math.ceil((colors * bpc * cols) / 8);
  if (rowLen <= 0 || rowLen > 1e8) return data;
  if (pred === 2) {
    const out = data.slice();
    if (bpc !== 8) return out;
    for (let r = 0; r * rowLen < out.length; r++) {
      const base = r * rowLen;
      for (let i = bpp; i < rowLen && base + i < out.length; i++) out[base + i] = (out[base + i] + out[base + i - bpp]) & 0xff;
    }
    return out;
  }
  // PNG predictors: each row prefixed by a filter-type byte
  const rows = Math.floor(data.length / (rowLen + 1));
  const out = new Uint8Array(rows * rowLen);
  const prev = new Uint8Array(rowLen);
  for (let r = 0; r < rows; r++) {
    const src = r * (rowLen + 1);
    const type = data[src];
    const row = out.subarray(r * rowLen, (r + 1) * rowLen);
    for (let i = 0; i < rowLen; i++) {
      const x = data[src + 1 + i];
      const a = i >= bpp ? row[i - bpp] : 0, up = prev[i], cc = i >= bpp ? prev[i - bpp] : 0;
      let v;
      switch (type) {
        case 0: v = x; break;
        case 1: v = x + a; break;
        case 2: v = x + up; break;
        case 3: v = x + ((a + up) >> 1); break;
        case 4: { const pp = a + up - cc, pa = Math.abs(pp - a), pb = Math.abs(pp - up), pc = Math.abs(pp - cc); v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? up : cc); break; }
        default: v = x;
      }
      row[i] = v & 0xff;
    }
    prev.set(row);
  }
  return out;
}

function numOf(v, d) { return typeof v === 'number' ? v : d; }

function asciiHexDecode(data) {
  const out = [];
  let hi = -1;
  for (let i = 0; i < data.length; i++) {
    const c = data[i];
    if (c === 0x3e) break;
    if (!isHexDigit(c)) continue;
    if (hi < 0) hi = hexVal(c); else { out.push(hi * 16 + hexVal(c)); hi = -1; }
  }
  if (hi >= 0) out.push(hi * 16);
  return Uint8Array.from(out);
}

function ascii85Decode(data) {
  const out = [];
  let i = 0;
  if (data[0] === 0x3c && data[1] === 0x7e) i = 2;
  const grp = [];
  for (; i < data.length; i++) {
    const c = data[i];
    if (c === 0x7e) break;
    if (WS.has(c)) continue;
    if (c === 0x7a && grp.length === 0) { out.push(0, 0, 0, 0); continue; }
    if (c < 0x21 || c > 0x75) continue;
    grp.push(c - 33);
    if (grp.length === 5) {
      let v = 0;
      for (const d of grp) v = v * 85 + d;
      out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
      grp.length = 0;
    }
  }
  if (grp.length > 1) {
    const n = grp.length;
    while (grp.length < 5) grp.push(84);
    let v = 0;
    for (const d of grp) v = v * 85 + d;
    const bytes = [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
    for (let k = 0; k < n - 1; k++) out.push(bytes[k]);
  }
  return Uint8Array.from(out);
}

function lzwDecode(data, earlyChange = 1) {
  const out = [];
  let dict = [];
  const reset = () => { dict = []; for (let i = 0; i < 256; i++) dict.push([i]); dict.push(null, null); };
  reset();
  let bits = 9, buf = 0, nbits = 0, prev = null;
  for (let i = 0; i < data.length; i++) {
    buf = (buf << 8) | data[i]; nbits += 8;
    while (nbits >= bits) {
      const code = (buf >>> (nbits - bits)) & ((1 << bits) - 1);
      nbits -= bits;
      buf &= (1 << nbits) - 1;
      if (code === 256) { reset(); bits = 9; prev = null; continue; }
      if (code === 257) return Uint8Array.from(out);
      let entry;
      if (code < dict.length && dict[code]) entry = dict[code];
      else if (code === dict.length && prev) entry = prev.concat([prev[0]]);
      else return Uint8Array.from(out);
      for (const x of entry) out.push(x);
      if (prev) dict.push(prev.concat([entry[0]]));
      prev = entry;
      const lim = dict.length + earlyChange;
      if (lim >= 4096) bits = 12; else if (lim >= 2048) bits = Math.max(bits, 12); else if (lim >= 1024) bits = Math.max(bits, 11); else if (lim >= 512) bits = Math.max(bits, 10);
      if (dict.length >= 4096) { /* table full; wait for clear code */ }
    }
  }
  return Uint8Array.from(out);
}

function runLengthDecode(data) {
  const out = [];
  let i = 0;
  while (i < data.length) {
    const n = data[i++];
    if (n === 128) break;
    if (n < 128) { for (let k = 0; k <= n && i < data.length; k++) out.push(data[i++]); } else { const v = data[i++]; for (let k = 0; k < 257 - n; k++) out.push(v); }
  }
  return Uint8Array.from(out);
}

const FILTER_ALIASES = { AHx: 'ASCIIHexDecode', A85: 'ASCII85Decode', LZW: 'LZWDecode', Fl: 'FlateDecode', RL: 'RunLengthDecode', CCF: 'CCITTFaxDecode', DCT: 'DCTDecode' };

/**
 * Decode a stream through its filter chain. Returns
 * { data, filters:[names], applied:[names], stoppedAt, error }.
 * Image codecs (DCT, JPX, JBIG2, CCITT) are left encoded (not needed for triage).
 */
export function decodeStream(raw, dict, resolve = (x) => x) {
  let filters = resolve(dict.d.Filter !== undefined ? dict.d.Filter : dict.d.F);
  let parms = resolve(dict.d.DecodeParms !== undefined ? dict.d.DecodeParms : dict.d.DP);
  if (!filters) return { data: raw, filters: [], applied: [], error: null };
  if (!Array.isArray(filters)) filters = [filters];
  if (!Array.isArray(parms)) parms = [parms];
  const names = filters.map((f) => { const v = resolve(f); return isName(v) ? (FILTER_ALIASES[v.v] || v.v) : String(v); });
  let data = raw;
  const applied = [];
  let error = null;
  for (let i = 0; i < names.length; i++) {
    const f = names[i];
    const pr = resolve(parms[i]);
    const pd = isDict(pr) ? Object.fromEntries(Object.entries(pr.d).map(([k, v]) => [k, resolve(v)])) : {};
    try {
      if (f === 'FlateDecode') {
        const r = inflate(data);
        if (r.error) error = 'FlateDecode: ' + r.error + (r.data.length ? ' (partial output kept)' : '');
        data = applyPredictor(r.data, pd);
        if (r.error && !r.data.length) return { data, filters: names, applied, stoppedAt: f, error };
      } else if (f === 'ASCIIHexDecode') data = asciiHexDecode(data);
      else if (f === 'ASCII85Decode') data = ascii85Decode(data);
      else if (f === 'LZWDecode') data = applyPredictor(lzwDecode(data, numOf(pd.EarlyChange, 1)), pd);
      else if (f === 'RunLengthDecode') data = runLengthDecode(data);
      else if (f === 'Crypt') { /* identity crypt filter: decryption already handled */ }
      else return { data, filters: names, applied, stoppedAt: f, error: f + ' is an image codec or unsupported filter; data left encoded from this point' };
      applied.push(f);
    } catch (e) {
      return { data, filters: names, applied, stoppedAt: f, error: f + ': ' + e.message };
    }
  }
  return { data, filters: names, applied, error };
}

// ---------------------------------------------------------------------------
// encryption (standard security handler)
// ---------------------------------------------------------------------------
const PAD = Uint8Array.from([0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08, 0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a]);

export function rc4(key, data) {
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  for (let i = 0, j = 0; i < 256; i++) { j = (j + s[i] + key[i % key.length]) & 255; const t = s[i]; s[i] = s[j]; s[j] = t; }
  const out = new Uint8Array(data.length);
  for (let k = 0, i = 0, j = 0; k < data.length; k++) {
    i = (i + 1) & 255; j = (j + s[i]) & 255;
    const t = s[i]; s[i] = s[j]; s[j] = t;
    out[k] = data[k] ^ s[(s[i] + s[j]) & 255];
  }
  return out;
}

function concat(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let p = 0;
  for (const a of arrs) { out.set(a, p); p += a.length; }
  return out;
}

function aesCbcDecrypt(key, data, ivIncluded = true, iv0 = null) {
  let iv, body;
  if (ivIncluded) { if (data.length < 16) return new Uint8Array(0); iv = data.subarray(0, 16); body = data.subarray(16); } else { iv = iv0 || new Uint8Array(16); body = data; }
  const usable = body.length - (body.length % 16);
  if (usable <= 0) return new Uint8Array(0);
  const out = cbc(key, iv, { disablePadding: true }).decrypt(body.subarray(0, usable));
  if (!ivIncluded) return out;
  const pad = out[out.length - 1];
  if (pad >= 1 && pad <= 16 && pad <= out.length) {
    let okk = true;
    for (let i = out.length - pad; i < out.length; i++) if (out[i] !== pad) { okk = false; break; }
    if (okk) return out.subarray(0, out.length - pad);
  }
  return out;
}

function aesCbcEncryptNoPad(key, iv, data) { return cbc(key, iv, { disablePadding: true }).encrypt(data); }

// ISO 32000-2 algorithm 2.B (R6)
function hash2B(pw, salt, udata) {
  let K = sha256(concat(pw, salt, udata));
  for (let i = 0; ; i++) {
    const K1 = concat(pw, K, udata);
    const rep = new Uint8Array(K1.length * 64);
    for (let r = 0; r < 64; r++) rep.set(K1, r * K1.length);
    const E = aesCbcEncryptNoPad(K.subarray(0, 16), K.subarray(16, 32), rep);
    let sum = 0;
    for (let k = 0; k < 16; k++) sum += E[k];
    const m = sum % 3;
    K = m === 0 ? sha256(E) : m === 1 ? sha384(E) : sha512(E);
    if (i >= 63 && E[E.length - 1] <= i - 31) break;
    if (i > 2000) break;
  }
  return K.subarray(0, 32);
}

export const PERM_BITS = { 3: 'print', 4: 'modify contents', 5: 'copy / extract text and graphics', 6: 'add or modify annotations, fill forms', 9: 'fill existing form fields', 10: 'extract for accessibility', 11: 'assemble document', 12: 'high-quality print' };

/**
 * Build a decryptor from the /Encrypt dictionary using the empty user password.
 * Returns { summary, ok, decryptString(bytes,n,g), decryptStream(bytes,n,g,dict), reason }.
 */
export function buildDecryptor(enc, idFirst, resolve) {
  const g = (k) => resolve(enc.d[k]);
  const filter = g('Filter');
  const V = numOf(g('V'), 0), R = numOf(g('R'), 0);
  let lengthBits = numOf(g('Length'), 40);
  const P = numOf(g('P'), 0);
  const O = isStr(g('O')) ? g('O').b : new Uint8Array(0);
  const U = isStr(g('U')) ? g('U').b : new Uint8Array(0);
  const OE = isStr(g('OE')) ? g('OE').b : null, UE = isStr(g('UE')) ? g('UE').b : null;
  const encMeta = g('EncryptMetadata') !== false;
  const summary = { filter: isName(filter) ? filter.v : serialize(filter), subFilter: isName(g('SubFilter')) ? g('SubFilter').v : null, V, R, lengthBits, P: P | 0, permissions: [], denied: [], encryptMetadata: encMeta, algorithm: '', cryptFilters: {} };
  const pbits = (P | 0) >>> 0;
  for (const [bit, label] of Object.entries(PERM_BITS)) ((pbits >>> (Number(bit) - 1)) & 1 ? summary.permissions : summary.denied).push(label);
  // crypt filters
  let stmMethod = 'V2', strMethod = 'V2';
  if (V >= 4) {
    const cf = g('CF');
    const methodOf = (nm) => {
      if (!nm || nm === 'Identity') return 'Identity';
      const f = isDict(cf) ? resolve(cf.d[nm]) : null;
      if (isDict(f)) {
        const m = resolve(f.d.CFM);
        const len = resolve(f.d.Length);
        summary.cryptFilters[nm] = { CFM: isName(m) ? m.v : 'None', Length: len };
        if (typeof len === 'number' && V === 4) lengthBits = len <= 32 ? len * 8 : len;
        return isName(m) ? m.v : 'None';
      }
      return 'None';
    };
    const stmF = resolve(enc.d.StmF), strF = resolve(enc.d.StrF);
    stmMethod = methodOf(isName(stmF) ? stmF.v : 'Identity');
    strMethod = methodOf(isName(strF) ? strF.v : 'Identity');
  }
  if (V >= 5) lengthBits = 256;
  const algoName = (m) => m === 'AESV2' ? 'AES-128-CBC' : m === 'AESV3' ? 'AES-256-CBC' : m === 'Identity' ? 'none (Identity)' : m === 'None' ? 'none' : 'RC4-' + lengthBits;
  summary.algorithm = V >= 4 ? 'streams: ' + algoName(stmMethod) + ', strings: ' + algoName(strMethod) : (V === 1 || V === 0 ? 'RC4-40' : 'RC4-' + lengthBits);
  const res = { summary, ok: false, reason: '' };
  if (!isName(filter, 'Standard')) { res.reason = 'security handler is not the standard password handler (' + summary.filter + '); cannot decrypt'; return res; }
  const id0 = idFirst || new Uint8Array(0);
  let fileKey = null;
  const empty = new Uint8Array(0);
  if (R >= 5) {
    if (U.length < 48 || !UE) { res.reason = 'U/UE entries missing or short'; return res; }
    const vsalt = U.subarray(32, 40), ksalt = U.subarray(40, 48);
    const h = R === 5 ? sha256(concat(empty, vsalt)) : hash2B(empty, vsalt, empty);
    let match = true;
    for (let i = 0; i < 32; i++) if (h[i] !== U[i]) { match = false; break; }
    if (!match) { res.reason = 'the document needs a non-empty user password (open password); content stays encrypted'; return res; }
    const ik = R === 5 ? sha256(concat(empty, ksalt)) : hash2B(empty, ksalt, empty);
    fileKey = aesCbcDecrypt(ik, UE.subarray(0, 32), false);
  } else {
    const n = R === 2 ? 5 : Math.max(5, Math.min(16, lengthBits >> 3));
    const pBytes = Uint8Array.from([pbits & 255, (pbits >>> 8) & 255, (pbits >>> 16) & 255, (pbits >>> 24) & 255]);
    let h = md5(concat(PAD, O.subarray(0, 32), pBytes, id0, R >= 4 && !encMeta ? Uint8Array.from([255, 255, 255, 255]) : empty));
    if (R >= 3) for (let i = 0; i < 50; i++) h = md5(h.subarray(0, n));
    fileKey = h.subarray(0, n);
    // verify against U
    let check;
    if (R === 2) check = rc4(fileKey, PAD);
    else {
      check = md5(concat(PAD, id0));
      check = rc4(fileKey, check);
      for (let i = 1; i <= 19; i++) { const k2 = fileKey.map((x) => x ^ i); check = rc4(k2, check); }
    }
    const cmp = R === 2 ? 32 : 16;
    let match = true;
    for (let i = 0; i < cmp; i++) if (check[i] !== U[i]) { match = false; break; }
    if (!match) { res.reason = 'the document needs a non-empty user password (open password); content stays encrypted'; return res; }
  }
  res.ok = true;
  res.fileKey = fileKey;
  const objKey = (n, gen, aes) => {
    if (R >= 5) return fileKey;
    const ext = Uint8Array.from([n & 255, (n >> 8) & 255, (n >> 16) & 255, gen & 255, (gen >> 8) & 255]);
    const k = md5(concat(fileKey, ext, aes ? Uint8Array.from([0x73, 0x41, 0x6c, 0x54]) : empty));
    return k.subarray(0, Math.min(fileKey.length + 5, 16));
  };
  const run = (method, data, n, gen) => {
    if (method === 'Identity' || method === 'None') return data;
    if (method === 'AESV2' || method === 'AESV3') return aesCbcDecrypt(objKey(n, gen, true), data);
    return rc4(objKey(n, gen, false), data);
  };
  res.decryptString = (data, n, gen) => run(strMethod, data, n, gen);
  res.decryptStream = (data, n, gen, dict) => {
    const t = resolve(dict.d.Type);
    if (isName(t, 'XRef')) return data;
    if (isName(t, 'Metadata') && !encMeta) return data;
    // explicit Crypt filter with /Identity
    const f = resolve(dict.d.Filter);
    const fl = Array.isArray(f) ? f : f ? [f] : [];
    if (fl.length && isName(resolve(fl[0]), 'Crypt')) {
      const dp = resolve(Array.isArray(dict.d.DecodeParms) ? dict.d.DecodeParms[0] : dict.d.DecodeParms);
      const nm = isDict(dp) ? resolve(dp.d.Name) : null;
      if (!nm || isName(nm, 'Identity')) return data;
    }
    return run(stmMethod, data, n, gen);
  };
  return res;
}

// ---------------------------------------------------------------------------
// document model
// ---------------------------------------------------------------------------
function findSeq(b, seq, from, to = b.length) {
  outer: for (let i = Math.max(0, from); i <= Math.min(b.length, to) - seq.length; i++) {
    for (let k = 0; k < seq.length; k++) if (b[i + k] !== seq[k]) continue outer;
    return i;
  }
  return -1;
}
const ENDSTREAM = [0x65, 0x6e, 0x64, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d];
const ENDOBJ = [0x65, 0x6e, 0x64, 0x6f, 0x62, 0x6a];

/**
 * Parse a PDF into a model:
 *  { version, objects: Map key "n g" -> {n,g,offset,value,stream:{start,end,raw}|null,inObjStm,objStmNum},
 *    order:[keys], trailers:[dict], xrefSections:[], xrefStreams:[], eofs, warnings, resolve, getStream }
 */
export function parsePdf(bytes) {
  const warnings = [];
  const text = latin1(bytes);
  const hdr = text.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
  const headerOffset = text.indexOf('%PDF');
  const model = { version: hdr ? hdr[1] : null, headerOffset, objects: new Map(), order: [], trailers: [], xrefTables: [], xrefStreams: [], objStms: [], warnings, startxrefs: [], duplicates: [], superseded: [] };
  if (headerOffset < 0) warnings.push('no %PDF header found; parsing anyway');
  else if (headerOffset > 0) warnings.push('%PDF header found at offset ' + headerOffset + ' (data before the header)');

  // --- 1. scan for "n g obj"
  const re = /(?:^|[^0-9])(\d{1,10})[\x00\t\n\f\r ]+(\d{1,5})[\x00\t\n\f\r ]+obj(?=[\x00\t\n\f\r \/<\[(%]|$)/g;
  let m;
  const pendingLen = [];
  while ((m = re.exec(text)) !== null) {
    const n = parseInt(m[1], 10), g = parseInt(m[2], 10);
    const objOffset = m.index + (/^\d/.test(m[0]) ? 0 : 1);
    const after = m.index + m[0].length;
    let value, p;
    try { [value, p] = parseValue(bytes, after); } catch (e) { warnings.push(`object ${n} ${g}: parse error ${e.message}`); continue; }
    if (isRef(value)) { /* odd but legal-ish */ }
    p = skipWs(bytes, p);
    let stream = null;
    if (text.startsWith('stream', p)) {
      let s = p + 6;
      if (bytes[s] === 0x0d && bytes[s + 1] === 0x0a) s += 2; else if (bytes[s] === 0x0a || bytes[s] === 0x0d) s += 1;
      stream = { start: s, end: -1 };
      const L = isDict(value) ? value.d.Length : undefined;
      if (typeof L === 'number' && s + L <= bytes.length && /^[\r\n\s]*endstream/.test(text.slice(s + L, s + L + 20))) stream.end = s + L;
      else if (isRef(L)) pendingLen.push(stream), stream.lenRef = L;
      if (stream.end < 0) {
        const e = findSeq(bytes, ENDSTREAM, s);
        let end = e < 0 ? bytes.length : e;
        if (stream.lenRef === undefined && typeof L === 'number') warnings.push(`object ${n} ${g}: /Length ${L} does not match the endstream position; using the endstream marker`);
        if (end > s && bytes[end - 1] === 0x0a) end--;
        if (end > s && bytes[end - 1] === 0x0d) end--;
        stream.endByMarker = end;
        stream.end = end;
      }
      p = stream.end;
      re.lastIndex = Math.max(re.lastIndex, stream.end);
    }
    const key = n + ' ' + g;
    const rec = { n, g, offset: objOffset, value, stream, inObjStm: false };
    if (model.objects.has(key)) {
      model.duplicates.push(key);
      const old = model.objects.get(key);
      model.superseded.push({ key, rec: old, reason: 'earlier revision at offset ' + old.offset + ', replaced by the definition at offset ' + objOffset });
    } else model.order.push(key);
    model.objects.set(key, rec);
  }
  const resolve = (v, depth = 0) => {
    while (isRef(v) && depth++ < 32) {
      const r = model.objects.get(v.n + ' ' + v.g) || (v.g !== 0 ? null : null);
      if (!r) return null;
      v = r.value;
    }
    return v;
  };
  model.resolve = resolve;
  // indirect lengths
  for (const s of pendingLen) {
    const L = resolve(s.lenRef);
    if (typeof L === 'number' && s.start + L <= bytes.length && /^[\r\n\s]*endstream/.test(text.slice(s.start + L, s.start + L + 20))) s.end = s.start + L;
  }
  for (const rec of model.objects.values()) if (rec.stream) rec.stream.raw = bytes.subarray(rec.stream.start, rec.stream.end);

  // --- 2. classic xref tables and trailers
  const reX = /(?:^|[\r\n])xref[\x00\t\n\f\r ]/g;
  while ((m = reX.exec(text)) !== null) {
    const start = m.index + (m[0][0] === 'x' ? 0 : 1);
    let p = start + 4;
    const sec = { offset: start, subsections: [], entries: 0, free: 0, inUse: 0 };
    let guard = 0;
    while (guard++ < 100000) {
      const mm = /^[\s]*(\d+)[ \t]+(\d+)[ \t]*[\r\n]+/.exec(text.slice(p, p + 64));
      if (!mm) break;
      const first = parseInt(mm[1], 10), count = parseInt(mm[2], 10);
      p += mm[0].length;
      sec.subsections.push({ first, count });
      for (let k = 0; k < count; k++) {
        const line = text.slice(p, p + 20);
        const em = /^(\d{10}) (\d{5}) ([nf])/.exec(line.replace(/^\s+/, ''));
        if (!em) { warnings.push('xref at ' + start + ': malformed entry in subsection starting at ' + first); break; }
        sec.entries++;
        if (em[3] === 'n') sec.inUse++; else sec.free++;
        p += 20;
        if (k === count - 1) p += 0;
      }
    }
    model.xrefTables.push(sec);
  }
  const reT = /trailer[\x00\t\n\f\r ]*<</g;
  while ((m = reT.exec(text)) !== null) {
    try {
      const [d] = parseValue(bytes, m.index + m[0].length - 2);
      if (isDict(d)) model.trailers.push({ offset: m.index, dict: d, kind: 'trailer' });
    } catch { /* ignore */ }
  }
  const reS = /startxref[\x00\t\n\f\r ]+(\d+)/g;
  while ((m = reS.exec(text)) !== null) model.startxrefs.push(parseInt(m[1], 10));

  // --- 3. decryption setup (needs trailer /Encrypt and /ID)
  const trailerOf = () => {
    const merged = {};
    const ordered = [...model.trailers].sort((a, b) => a.offset - b.offset);
    for (const t of ordered) for (const [k, v] of Object.entries(t.dict.d)) merged[k] = v;
    return { t: 'dict', d: merged };
  };
  // xref streams act as trailers too
  for (const key of model.order) {
    const rec = model.objects.get(key);
    if (rec.stream && isDict(rec.value) && isName(rec.value.d.Type, 'XRef')) model.trailers.push({ offset: rec.offset, dict: rec.value, kind: 'xref stream', objKey: key });
  }
  let trailer = trailerOf();
  model.trailer = trailer;
  model.decryptor = null;
  const encRef = trailer.d.Encrypt;
  const encDict = resolve(encRef);
  const encKey = isRef(encRef) ? encRef.n + ' ' + encRef.g : null;
  if (isDict(encDict)) {
    const ids = resolve(trailer.d.ID);
    const id0 = Array.isArray(ids) && isStr(resolve(ids[0])) ? resolve(ids[0]).b : null;
    if (!id0) warnings.push('document is encrypted but the trailer /ID is missing');
    try { model.decryptor = buildDecryptor(encDict, id0, resolve); } catch (e) { model.decryptor = { ok: false, reason: 'error deriving key: ' + e.message, summary: {} }; }
    model.encryptKey = encKey;
    if (model.decryptor.ok) {
      const dec = model.decryptor;
      const walk = (v, n, g, depth = 0) => {
        if (depth > 100 || v === null || typeof v !== 'object') return v;
        if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = walk(v[i], n, g, depth + 1); return v; }
        if (v.t === 'str') { try { return { t: 'str', b: dec.decryptString(v.b, n, g), hex: v.hex, wasEncrypted: true }; } catch { return v; } }
        if (v.t === 'dict') { for (const k of Object.keys(v.d)) if (k !== '__obf') v.d[k] = walk(v.d[k], n, g, depth + 1); }
        return v;
      };
      for (const [key, rec] of model.objects) {
        if (key === encKey) continue;
        if (isDict(rec.value) && isName(rec.value.d.Type, 'XRef')) continue;
        rec.value = walk(rec.value, rec.n, rec.g);
        if (rec.stream) {
          try { rec.stream.decrypted = dec.decryptStream(rec.stream.raw, rec.n, rec.g, rec.value); } catch (e) { warnings.push(`object ${key}: stream decryption failed: ${e.message}`); }
        }
      }
    }
  }

  // --- 4. stream access
  const streamCache = new Map();
  model.getStream = (rec) => {
    if (!rec || !rec.stream) return null;
    const k = rec.n + ' ' + rec.g + (rec.inObjStm ? 'c' : '');
    if (streamCache.has(k)) return streamCache.get(k);
    const src = rec.stream.decrypted || rec.stream.raw;
    const r = isDict(rec.value) ? decodeStream(src, rec.value, resolve) : { data: src, filters: [], applied: [], error: 'stream object without dictionary' };
    streamCache.set(k, r);
    return r;
  };

  // --- 5. object streams
  for (const key of [...model.order]) {
    const rec = model.objects.get(key);
    if (!rec.stream || !isDict(rec.value) || !isName(rec.value.d.Type, 'ObjStm')) continue;
    const N = resolve(rec.value.d.N), First = resolve(rec.value.d.First);
    const st = model.getStream(rec);
    const info = { key, N, First, decodedSize: st ? st.data.length : 0, objects: [], error: st && st.error };
    model.objStms.push(info);
    if (!st || typeof N !== 'number' || typeof First !== 'number') { warnings.push('object stream ' + key + ' has no usable /N or /First'); continue; }
    if (N > 1e6) { warnings.push('object stream ' + key + ': absurd /N ' + N); continue; }
    const data = st.data;
    let p = 0;
    const pairs = [];
    for (let i = 0; i < N; i++) {
      const [on, p1] = parseValue(data, p);
      const [off, p2] = parseValue(data, p1);
      if (typeof on !== 'number' || typeof off !== 'number') { warnings.push('object stream ' + key + ': header truncated after ' + i + ' entries'); break; }
      pairs.push([on, off]); p = p2;
    }
    for (const [on, off] of pairs) {
      let value;
      try { [value] = parseValue(data, First + off); } catch (e) { warnings.push(`object ${on} in object stream ${key}: ${e.message}`); continue; }
      const k2 = on + ' 0';
      info.objects.push(on);
      const existing = model.objects.get(k2);
      if (existing && !existing.inObjStm) {
        model.duplicates.push(k2 + ' (also in object stream ' + key + ')');
        model.superseded.push({ key: k2, rec: { n: on, g: 0, offset: -1, value, stream: null, inObjStm: true, objStmKey: key }, reason: 'copy inside object stream ' + key + ', shadowed by the plain object at offset ' + existing.offset });
        continue;
      }
      if (existing) model.superseded.push({ key: k2, rec: existing, reason: 'copy inside object stream ' + existing.objStmKey + ', replaced by the copy in object stream ' + key });
      if (!existing) model.order.push(k2);
      model.objects.set(k2, { n: on, g: 0, offset: -1, value, stream: null, inObjStm: true, objStmKey: key });
    }
  }
  // --- 6. xref streams decoded
  for (const t of model.trailers) {
    if (t.kind !== 'xref stream') continue;
    const rec = model.objects.get(t.objKey);
    const st = model.getStream(rec);
    const W = resolve(rec.value.d.W);
    const size = resolve(rec.value.d.Size);
    let index = resolve(rec.value.d.Index);
    if (!Array.isArray(index)) index = [0, typeof size === 'number' ? size : 0];
    const xs = { key: t.objKey, W, Size: size, Index: index, entries: 0, free: 0, inUse: 0, compressed: 0, error: st ? st.error : 'no stream' };
    if (st && Array.isArray(W) && W.length === 3 && W.every((w) => typeof w === 'number' && w >= 0 && w <= 8)) {
      const rowLen = W[0] + W[1] + W[2];
      const rows = rowLen ? Math.floor(st.data.length / rowLen) : 0;
      for (let r = 0; r < rows; r++) {
        let type = 1;
        if (W[0]) { type = 0; for (let k = 0; k < W[0]; k++) type = type * 256 + st.data[r * rowLen + k]; }
        xs.entries++;
        if (type === 0) xs.free++; else if (type === 1) xs.inUse++; else if (type === 2) xs.compressed++;
      }
    }
    model.xrefStreams.push(xs);
  }
  // re-merge trailer (xref stream dicts included)
  model.trailer = trailerOf();
  for (const t of model.trailers) if (t.kind === 'xref stream') for (const [k, v] of Object.entries(t.dict.d)) if (!(k in model.trailer.d)) model.trailer.d[k] = v;
  if (!model.objects.size) warnings.push('no indirect objects found');
  return model;
}

/** Raw-byte offsets of every %%EOF marker. */
export function eofMarkers(bytes) {
  const out = [];
  const seq = [0x25, 0x25, 0x45, 0x4f, 0x46];
  let p = 0;
  for (;;) { const i = findSeq(bytes, seq, p); if (i < 0) break; out.push(i); p = i + 5; }
  return out;
}

export { findSeq, ENDOBJ };
