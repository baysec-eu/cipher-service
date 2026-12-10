// DEFLATE family (RFC 1951 raw, RFC 1950 zlib, RFC 1952 gzip, MSZIP).
// Own inflater so errors carry exact input offsets and the end of the stream is
// known exactly (needed to report compressed sizes); compression uses pako.

import pako from 'pako';
import { OutBuf, CompressError, DEFAULT_LIMIT, hexOff, crc32, adler32, u32le } from './common.js';

const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/**
 * Build a direct lookup table (size 2^maxLen) of entries (symbol << 4) | length.
 * Returns null on an over-subscribed or (disallowed) incomplete code.
 */
function buildTable(lengths, n) {
  const count = new Uint16Array(16);
  let maxLen = 0;
  for (let i = 0; i < n; i++) { count[lengths[i]]++; if (lengths[i] > maxLen) maxLen = lengths[i]; }
  count[0] = 0;
  let left = 1;
  for (let len = 1; len <= 15; len++) {
    left <<= 1;
    left -= count[len];
    if (left < 0) return { error: 'over-subscribed Huffman code' };
  }
  const used = n - 0;
  let nonzero = 0;
  for (let i = 0; i < n; i++) if (lengths[i]) nonzero++;
  if (left > 0 && !(nonzero === 1 && maxLen === 1)) {
    if (nonzero !== 0) return { error: 'incomplete Huffman code' };
  }
  if (maxLen === 0) return { table: new Uint16Array(2), bits: 1, empty: true };
  const next = new Uint16Array(16);
  let code = 0;
  for (let len = 1; len <= 15; len++) { code = (code + count[len - 1]) << 1; next[len] = code; }
  const size = 1 << maxLen;
  const table = new Uint16Array(size);
  void used;
  for (let sym = 0; sym < n; sym++) {
    const len = lengths[sym];
    if (!len) continue;
    let c = next[len]++;
    // reverse bits (deflate codes are packed MSB-first into an LSB-first stream)
    let r = 0;
    for (let k = 0; k < len; k++) { r = (r << 1) | (c & 1); c >>= 1; }
    const entry = (sym << 4) | len;
    for (let j = r; j < size; j += 1 << len) table[j] = entry;
  }
  return { table, bits: maxLen };
}

let FIXED = null;
function fixedTables() {
  if (FIXED) return FIXED;
  const l = new Uint8Array(288);
  for (let i = 0; i < 144; i++) l[i] = 8;
  for (let i = 144; i < 256; i++) l[i] = 9;
  for (let i = 256; i < 280; i++) l[i] = 7;
  for (let i = 280; i < 288; i++) l[i] = 8;
  const d = new Uint8Array(32).fill(5); // symbols 30 and 31 exist but are invalid
  FIXED = { lit: buildTable(l, 288), dist: buildTable(d, 32) };
  return FIXED;
}

/**
 * Inflate one raw DEFLATE stream from data[start..] appending to `out` (which may already
 * hold history, as MSZIP needs). Returns { end, blocks } where end is the byte offset just
 * after the final block (the partial last byte counts as consumed).
 */
// Sentinel thrown in probe mode (scanner): no message formatting or stack capture.
export const PROBE_FAIL = new CompressError('probe failed', null);

export function inflateInto(data, start, out, probe = false) {
  const n = data.length;
  let pos = start;
  let bb = 0, bc = 0;
  let blocks = 0, stored = 0, dynamic = 0;
  const bitPos = () => pos * 8 - bc; // bits consumed so far
  const errAt = (msg) => {
    const bp = bitPos();
    return new CompressError(`${msg} at input offset ${hexOff(bp >> 3)} bit ${bp & 7} (block ${blocks + 1})`, bp >> 3);
  };
  const truncated = () => errAt(`truncated DEFLATE stream (input ends after ${n - start} bytes)`);
  const need = (k) => {
    while (bc < k) {
      if (pos >= n) throw probe ? PROBE_FAIL : truncated();
      bb |= data[pos++] << bc; bc += 8;
    }
  };
  const bits = (k) => {
    if (bc < k) need(k);
    const v = bb & ((1 << k) - 1);
    bb >>>= k; bc -= k;
    return v;
  };
  const decodeSym = (t) => {
    const tb = t.bits;
    while (bc < tb && pos < n) { bb |= data[pos++] << bc; bc += 8; }
    const e = t.table[bb & ((1 << tb) - 1)];
    const len = e & 15;
    if (len === 0) {
      if (bc < tb) throw probe ? PROBE_FAIL : truncated();
      throw probe ? PROBE_FAIL : errAt('invalid Huffman code');
    }
    if (len > bc) throw probe ? PROBE_FAIL : truncated();
    bb >>>= len; bc -= len;
    return e >> 4;
  };

  let final = 0;
  do {
    out.inOffset = pos;
    final = bits(1);
    const type = bits(2);
    if (type === 0) {
      pos -= bc >> 3; // return prefetched whole bytes, drop the partial byte
      bb = 0; bc = 0;
      if (pos + 4 > n) throw probe ? PROBE_FAIL : truncated();
      const len = data[pos] | (data[pos + 1] << 8);
      const nlen = data[pos + 2] | (data[pos + 3] << 8);
      if ((len ^ 0xffff) !== nlen) {
        throw probe ? PROBE_FAIL : new CompressError(`stored block length check failed (LEN 0x${len.toString(16)}, NLEN 0x${nlen.toString(16)}) at input offset ${hexOff(pos)} (block ${blocks + 1})`, pos);
      }
      pos += 4;
      if (pos + len > n) {
        throw probe ? PROBE_FAIL : new CompressError(`truncated stored block: needs ${len} bytes at offset ${hexOff(pos)} but ${n - pos} remain (block ${blocks + 1})`, pos);
      }
      out.pushBytes(data, pos, pos + len);
      pos += len;
      stored++;
    } else if (type === 1 || type === 2) {
      let lit, dist;
      if (type === 1) {
        ({ lit, dist } = fixedTables());
      } else {
        dynamic++;
        const hlit = bits(5) + 257;
        const hdist = bits(5) + 1;
        const hclen = bits(4) + 4;
        if (hlit > 286 || hdist > 30) throw probe ? PROBE_FAIL : errAt(`invalid dynamic block header (HLIT ${hlit}, HDIST ${hdist})`);
        const cl = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) cl[CL_ORDER[i]] = bits(3);
        const clt = buildTable(cl, 19);
        if (clt.error || clt.empty) throw probe ? PROBE_FAIL : errAt(`invalid code-length code (${clt.error || 'empty'})`);
        const lens = new Uint8Array(hlit + hdist);
        let i = 0;
        while (i < hlit + hdist) {
          const sym = decodeSym(clt);
          if (sym < 16) { lens[i++] = sym; continue; }
          let rep, val = 0;
          if (sym === 16) {
            if (i === 0) throw probe ? PROBE_FAIL : errAt('repeat code with no previous length');
            val = lens[i - 1]; rep = 3 + bits(2);
          } else if (sym === 17) rep = 3 + bits(3);
          else rep = 11 + bits(7);
          if (i + rep > hlit + hdist) throw probe ? PROBE_FAIL : errAt('code lengths overflow HLIT + HDIST');
          while (rep--) lens[i++] = val;
        }
        if (lens[256] === 0) throw probe ? PROBE_FAIL : errAt('dynamic block has no end-of-block code');
        lit = buildTable(lens.subarray(0, hlit), hlit);
        if (lit.error) throw probe ? PROBE_FAIL : errAt(`invalid literal/length code (${lit.error})`);
        dist = buildTable(lens.subarray(hlit), hdist);
        if (dist.error) throw probe ? PROBE_FAIL : errAt(`invalid distance code (${dist.error})`);
      }
      for (;;) {
        const sym = decodeSym(lit);
        if (sym < 256) {
          if (out.pos >= out.buf.length) { out.inOffset = pos; out.ensure(1); }
          out.buf[out.pos++] = sym;
          continue;
        }
        if (sym === 256) break;
        const li = sym - 257;
        if (li >= 29) throw probe ? PROBE_FAIL : errAt(`invalid length symbol ${sym}`);
        const length = LEN_BASE[li] + (LEN_EXTRA[li] ? bits(LEN_EXTRA[li]) : 0);
        if (dist.empty) throw probe ? PROBE_FAIL : errAt('distance code used but distance tree is empty');
        const ds = decodeSym(dist);
        if (ds >= 30) throw probe ? PROBE_FAIL : errAt(`invalid distance symbol ${ds}`);
        const d = DIST_BASE[ds] + (DIST_EXTRA[ds] ? bits(DIST_EXTRA[ds]) : 0);
        if (d > out.pos) throw probe ? PROBE_FAIL : errAt(`distance ${d} too far back (only ${out.pos} bytes of history)`);
        out.inOffset = pos;
        out.copy(d, length);
      }
    } else {
      throw probe ? PROBE_FAIL : errAt('invalid block type 3');
    }
    blocks++;
  } while (!final);
  // Unused bits in the last byte are part of the stream; whole unused bytes are returned.
  const end = pos - (bc >> 3);
  return { end, blocks, stored, dynamic };
}

export function rawInflate(bytes, { maxOutput = DEFAULT_LIMIT, offset = 0, hint = 0 } = {}) {
  if (offset < 0 || offset > bytes.length) throw new CompressError(`offset ${offset} is outside the input (${bytes.length} bytes)`, null);
  const out = new OutBuf(maxOutput, hint || (bytes.length - offset) * 4);
  const r = inflateInto(bytes, offset, out);
  return { data: out.result(), consumed: r.end - offset, info: { blocks: r.blocks, storedBlocks: r.stored, dynamicBlocks: r.dynamic } };
}

// ---------------------------------------------------------------------------
// Scanner probe: allocation-free inflater (no closures, preallocated tables, no
// error objects). Same acceptance rules as inflateInto; returns null on failure.
// ---------------------------------------------------------------------------
const P_COUNT = new Uint16Array(16), P_NEXT = new Uint16Array(16);
const P_LIT = new Uint16Array(1 << 15), P_DIST = new Uint16Array(1 << 15), P_CL = new Uint16Array(128);
const P_LENS = new Uint8Array(320), P_CLL = new Uint8Array(19);

function fastTable(lens, off, n, table) { // max code length, 0 = empty code, -1 = invalid
  P_COUNT.fill(0);
  let maxLen = 0, nz = 0;
  for (let i = 0; i < n; i++) { const l = lens[off + i]; P_COUNT[l]++; if (l > maxLen) maxLen = l; if (l) nz++; }
  if (!nz) return 0;
  P_COUNT[0] = 0;
  let left = 1;
  for (let len = 1; len <= 15; len++) { left <<= 1; left -= P_COUNT[len]; if (left < 0) return -1; }
  if (left > 0 && !(nz === 1 && maxLen === 1)) return -1;
  let code = 0;
  for (let len = 1; len <= 15; len++) { code = (code + P_COUNT[len - 1]) << 1; P_NEXT[len] = code; }
  const size = 1 << maxLen;
  table.fill(0, 0, size);
  for (let sym = 0; sym < n; sym++) {
    const len = lens[off + sym];
    if (!len) continue;
    let c = P_NEXT[len]++, r = 0;
    for (let k = 0; k < len; k++) { r = (r << 1) | (c & 1); c >>= 1; }
    const entry = (sym << 4) | len;
    for (let j = r; j < size; j += 1 << len) table[j] = entry;
  }
  return maxLen;
}

/**
 * Probe for a raw DEFLATE stream at `start`, writing into `out` (reset here).
 * Returns { end, blocks, stored, dynamic, size } or null. OutputLimitError propagates.
 */
export function inflateProbe(d, start, out) {
  const n = d.length;
  const F = fixedTables();
  let pos = start, bb = 0, bc = 0, o = 0, buf = out.buf;
  let blocks = 0, stored = 0, dynamic = 0, fin = 0;
  do {
    while (bc < 3) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; }
    fin = bb & 1;
    const type = (bb >>> 1) & 3;
    bb >>>= 3; bc -= 3;
    if (type === 0) {
      pos -= bc >> 3; bb = 0; bc = 0;
      if (pos + 4 > n) return null;
      const len = d[pos] | (d[pos + 1] << 8), nlen = d[pos + 2] | (d[pos + 3] << 8);
      if ((len ^ 0xffff) !== nlen) return null;
      pos += 4;
      if (pos + len > n) return null;
      if (o + len > buf.length) { out.pos = o; out.ensure(len); buf = out.buf; }
      buf.set(d.subarray(pos, pos + len), o);
      o += len; pos += len; stored++;
    } else if (type === 3) {
      return null;
    } else {
      let lit, litBits, dist, distBits;
      if (type === 1) {
        lit = F.lit.table; litBits = F.lit.bits; dist = F.dist.table; distBits = F.dist.bits;
      } else {
        dynamic++;
        while (bc < 14) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; }
        const hlit = (bb & 31) + 257, hdist = ((bb >>> 5) & 31) + 1, hclen = ((bb >>> 10) & 15) + 4;
        bb >>>= 14; bc -= 14;
        if (hlit > 286 || hdist > 30) return null;
        P_CLL.fill(0);
        for (let i = 0; i < hclen; i++) {
          while (bc < 3) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; }
          P_CLL[CL_ORDER[i]] = bb & 7; bb >>>= 3; bc -= 3;
        }
        const clb = fastTable(P_CLL, 0, 19, P_CL);
        if (clb <= 0) return null;
        const tot = hlit + hdist;
        let i = 0;
        while (i < tot) {
          while (bc < clb && pos < n) { bb |= d[pos++] << bc; bc += 8; }
          const e = P_CL[bb & ((1 << clb) - 1)], l = e & 15;
          if (!l || l > bc) return null;
          bb >>>= l; bc -= l;
          const sym = e >> 4;
          if (sym < 16) { P_LENS[i++] = sym; continue; }
          let rep, val = 0, eb;
          if (sym === 16) { if (!i) return null; val = P_LENS[i - 1]; eb = 2; rep = 3; } else if (sym === 17) { eb = 3; rep = 3; } else { eb = 7; rep = 11; }
          while (bc < eb) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; }
          rep += bb & ((1 << eb) - 1); bb >>>= eb; bc -= eb;
          if (i + rep > tot) return null;
          while (rep--) P_LENS[i++] = val;
        }
        if (!P_LENS[256]) return null;
        litBits = fastTable(P_LENS, 0, hlit, P_LIT);
        if (litBits <= 0) return null;
        distBits = fastTable(P_LENS, hlit, hdist, P_DIST);
        if (distBits < 0) return null;
        lit = P_LIT; dist = P_DIST;
      }
      const litMask = (1 << litBits) - 1, distMask = (1 << distBits) - 1;
      for (;;) {
        while (bc < litBits && pos < n) { bb |= d[pos++] << bc; bc += 8; }
        let e = lit[bb & litMask], l = e & 15;
        if (!l || l > bc) return null;
        bb >>>= l; bc -= l;
        const sym = e >> 4;
        if (sym < 256) {
          if (o >= buf.length) { out.pos = o; out.ensure(1); buf = out.buf; }
          buf[o++] = sym;
          continue;
        }
        if (sym === 256) break;
        const li = sym - 257;
        if (li >= 29) return null;
        let length = LEN_BASE[li];
        const le = LEN_EXTRA[li];
        if (le) { while (bc < le) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; } length += bb & ((1 << le) - 1); bb >>>= le; bc -= le; }
        if (distBits === 0) return null;
        while (bc < distBits && pos < n) { bb |= d[pos++] << bc; bc += 8; }
        e = dist[bb & distMask]; l = e & 15;
        if (!l || l > bc) return null;
        bb >>>= l; bc -= l;
        const ds = e >> 4;
        if (ds >= 30) return null;
        let dd = DIST_BASE[ds];
        const de = DIST_EXTRA[ds];
        if (de) { while (bc < de) { if (pos >= n) return null; bb |= d[pos++] << bc; bc += 8; } dd += bb & ((1 << de) - 1); bb >>>= de; bc -= de; }
        if (dd > o) return null;
        if (o + length > buf.length) { out.pos = o; out.ensure(length); buf = out.buf; }
        let sp = o - dd;
        for (let k = 0; k < length; k++) buf[o++] = buf[sp++];
      }
    }
    blocks++;
  } while (!fin);
  out.pos = o;
  return { end: pos - (bc >> 3), blocks, stored, dynamic, size: o };
}

export function parseZlibHeader(bytes, p = 0) {
  if (p + 2 > bytes.length) return { error: `truncated zlib header at offset ${hexOff(p)}` };
  const cmf = bytes[p], flg = bytes[p + 1];
  if ((cmf & 15) !== 8) return { error: `zlib compression method ${cmf & 15} is not 8 (deflate)` };
  if ((cmf >> 4) > 7) return { error: `zlib window size field ${cmf >> 4} exceeds 7` };
  if (((cmf << 8) | flg) % 31 !== 0) return { error: `zlib header check bits invalid (0x${cmf.toString(16)} 0x${flg.toString(16)} not a multiple of 31)` };
  const fdict = (flg >> 5) & 1;
  return { window: 1 << ((cmf >> 4) + 8), level: flg >> 6, fdict, dictId: fdict && p + 6 <= bytes.length ? u32le([bytes[p + 5], bytes[p + 4], bytes[p + 3], bytes[p + 2]], 0) : null };
}

const ZLIB_LEVELS = ['fastest', 'fast', 'default', 'maximum'];

export function zlibInflate(bytes, { maxOutput = DEFAULT_LIMIT, offset = 0, verify = true } = {}) {
  const h = parseZlibHeader(bytes, offset);
  if (h.error) throw new CompressError(h.error, offset);
  if (h.fdict) throw new CompressError(`zlib stream needs a preset dictionary (DICTID 0x${(h.dictId ?? 0).toString(16).padStart(8, '0')})`, offset + 2);
  const out = new OutBuf(maxOutput, bytes.length * 4);
  const r = inflateInto(bytes, offset + 2, out);
  if (r.end + 4 > bytes.length) throw new CompressError(`truncated zlib stream: Adler-32 trailer missing at offset ${hexOff(r.end)}`, r.end);
  const want = ((bytes[r.end] << 24) | (bytes[r.end + 1] << 16) | (bytes[r.end + 2] << 8) | bytes[r.end + 3]) >>> 0;
  const data = out.result();
  const got = adler32(data);
  if (verify && got !== want) throw new CompressError(`Adler-32 mismatch: trailer 0x${want.toString(16).padStart(8, '0')}, computed 0x${got.toString(16).padStart(8, '0')} at offset ${hexOff(r.end)}`, r.end);
  return { data, consumed: r.end + 4 - offset, info: { blocks: r.blocks, window: h.window, level: ZLIB_LEVELS[h.level], adler32: got.toString(16).padStart(8, '0'), checksumOk: got === want } };
}

/** gzip with multi-member support. Stops (without error) at non-gzip trailing data after the first member. */
export function gunzip(bytes, { maxOutput = DEFAULT_LIMIT, offset = 0, verify = true } = {}) {
  const out = new OutBuf(maxOutput, bytes.length * 4);
  const members = [];
  let p = offset;
  while (p < bytes.length) {
    if (bytes[p] !== 0x1f || bytes[p + 1] !== 0x8b) {
      if (members.length === 0) throw new CompressError(`not a gzip stream (magic 1F 8B expected, found ${hexByte(bytes[p])} ${hexByte(bytes[p + 1])})`, p);
      break;
    }
    const mstart = p;
    if (p + 10 > bytes.length) throw new CompressError(`truncated gzip header at offset ${hexOff(p)}`, p);
    if (bytes[p + 2] !== 8) throw new CompressError(`gzip compression method ${bytes[p + 2]} is not 8 (deflate)`, p + 2);
    const flg = bytes[p + 3];
    if (flg & 0xe0) throw new CompressError(`gzip reserved flag bits set (FLG 0x${flg.toString(16)})`, p + 3);
    const mtime = u32le(bytes, p + 4);
    const os = bytes[p + 9];
    p += 10;
    let name = null, comment = null;
    if (flg & 4) {
      if (p + 2 > bytes.length) throw new CompressError(`truncated gzip FEXTRA at offset ${hexOff(p)}`, p);
      const xlen = bytes[p] | (bytes[p + 1] << 8);
      p += 2 + xlen;
      if (p > bytes.length) throw new CompressError(`truncated gzip FEXTRA field (${xlen} bytes)`, p - xlen);
    }
    const readZ = () => {
      const s = p;
      while (p < bytes.length && bytes[p] !== 0) p++;
      if (p >= bytes.length) throw new CompressError(`unterminated gzip header string at offset ${hexOff(s)}`, s);
      const str = new TextDecoder('latin1').decode(bytes.subarray(s, p));
      p++;
      return str;
    };
    if (flg & 8) name = readZ();
    if (flg & 16) comment = readZ();
    if (flg & 2) {
      if (p + 2 > bytes.length) throw new CompressError(`truncated gzip header CRC at offset ${hexOff(p)}`, p);
      const hc = bytes[p] | (bytes[p + 1] << 8);
      const calc = crc32(bytes, 0, mstart, p) & 0xffff;
      if (verify && hc !== calc) throw new CompressError(`gzip header CRC16 mismatch (stored 0x${hc.toString(16)}, computed 0x${calc.toString(16)})`, p);
      p += 2;
    }
    const before = out.pos;
    const r = inflateInto(bytes, p, out);
    p = r.end;
    if (p + 8 > bytes.length) throw new CompressError(`truncated gzip member: CRC32/ISIZE trailer missing at offset ${hexOff(p)}`, p);
    const wantCrc = u32le(bytes, p), wantSize = u32le(bytes, p + 4);
    const gotCrc = crc32(out.buf, 0, before, out.pos);
    const gotSize = (out.pos - before) >>> 0;
    if (verify && gotCrc !== wantCrc) throw new CompressError(`gzip CRC32 mismatch in member ${members.length + 1}: trailer 0x${wantCrc.toString(16).padStart(8, '0')}, computed 0x${gotCrc.toString(16).padStart(8, '0')} at offset ${hexOff(p)}`, p);
    if (verify && gotSize !== wantSize) throw new CompressError(`gzip ISIZE mismatch in member ${members.length + 1}: trailer ${wantSize}, decoded ${gotSize} at offset ${hexOff(p + 4)}`, p + 4);
    p += 8;
    members.push({ offset: mstart, name, comment, mtime, os, size: out.pos - before, crc32: gotCrc.toString(16).padStart(8, '0'), crcOk: gotCrc === wantCrc && gotSize === wantSize });
    // skip zero padding between members (some tools pad to block size)
    let q = p;
    while (q < bytes.length && bytes[q] === 0) q++;
    if (q < bytes.length && bytes[q] === 0x1f && bytes[q + 1] === 0x8b) p = q;
    else break;
  }
  return { data: out.result(), consumed: p - offset, info: { members, trailing: bytes.length - p } };
}

/** MSZIP: sequence of 'CK' + DEFLATE blocks; history carries over between blocks. */
export function mszipDecompress(bytes, { maxOutput = DEFAULT_LIMIT, offset = 0 } = {}) {
  const out = new OutBuf(maxOutput, bytes.length * 4);
  let p = offset;
  let blocks = 0;
  const sizes = [], starts = [];
  while (p < bytes.length) {
    if (bytes[p] !== 0x43 || bytes[p + 1] !== 0x4b) {
      if (blocks === 0) throw new CompressError(`MSZIP block signature 'CK' expected, found ${hexByte(bytes[p])} ${hexByte(bytes[p + 1])}`, p);
      break;
    }
    const before = out.pos;
    starts.push(p);
    const r = inflateInto(bytes, p + 2, out);
    if (out.pos - before > 32768) throw new CompressError(`MSZIP block ${blocks + 1} expands to ${out.pos - before} bytes (limit 32768)`, p);
    sizes.push(out.pos - before);
    p = r.end;
    blocks++;
  }
  return { data: out.result(), consumed: p - offset, info: { blocks, blockSizes: sizes, blockOffsets: starts, trailing: bytes.length - p } };
}

function hexByte(b) {
  return b === undefined ? 'end of input' : b.toString(16).padStart(2, '0').toUpperCase();
}

// ---------------------------------------------------------------------------
// Compression (pako)
// ---------------------------------------------------------------------------
function lvl(level) {
  const l = Math.round(Number(level));
  return Number.isFinite(l) ? Math.max(0, Math.min(9, l)) : 6;
}
export function rawDeflate(bytes, { level = 6 } = {}) { return pako.deflateRaw(bytes, { level: lvl(level) }); }
export function zlibDeflate(bytes, { level = 6 } = {}) { return pako.deflate(bytes, { level: lvl(level) }); }
export function gzipDeflate(bytes, { level = 6 } = {}) { return pako.gzip(bytes, { level: lvl(level) }); }

/** MSZIP compressor: 'CK' + a final DEFLATE stream per 32 KB block, history shared like CAB does. */
export function mszipCompress(bytes, { level = 6 } = {}) {
  const parts = [];
  let total = 0;
  for (let i = 0; i < bytes.length || (i === 0 && bytes.length === 0); i += 32768) {
    const chunk = bytes.subarray(i, Math.min(bytes.length, i + 32768));
    const opts = { level: lvl(level), raw: true };
    if (i > 0) opts.dictionary = bytes.subarray(Math.max(0, i - 32768), i);
    const d = pako.deflateRaw(chunk, opts);
    const block = new Uint8Array(d.length + 2);
    block[0] = 0x43; block[1] = 0x4b; block.set(d, 2);
    parts.push(block); total += block.length;
    if (bytes.length === 0) break;
  }
  const outb = new Uint8Array(total);
  let o = 0;
  for (const b of parts) { outb.set(b, o); o += b.length; }
  return outb;
}
