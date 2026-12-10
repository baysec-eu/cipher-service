// Snappy raw format and framing format (decode + encode).
import { OutBuf, OutputLimitError, fail, hexOff, crc32c, u32le, DEFAULT_LIMIT } from './common.js';

function readVarint(data, pos, end) {
  let result = 0, shift = 0, p = pos;
  while (true) {
    if (p >= end) fail(`truncated Snappy length preamble at offset ${hexOff(pos)}`, pos);
    const b = data[p++];
    if (shift === 28 && (b & 0xF0)) fail(`Snappy length preamble at offset ${hexOff(pos)} exceeds 32 bits`, pos);
    result += (b & 0x7f) * Math.pow(2, shift);
    if (!(b & 0x80)) break;
    shift += 7;
    if (shift > 28) fail(`Snappy length preamble at offset ${hexOff(pos)} is longer than 5 bytes`, pos);
  }
  return [result, p];
}

/** Decode a raw Snappy block data[start,end) into out; returns decoded length. */
function decodeRaw(data, start, end, out, maxOutput) {
  const [len, p0] = readVarint(data, start, end);
  if (out.pos + len > maxOutput) {
    throw new OutputLimitError(maxOutput, out.pos, start);
  }
  const base = out.pos;
  const target = base + len;
  out.ensure(len);
  let ip = p0;
  while (ip < end) {
    const tagPos = ip;
    const tag = data[ip++];
    const type = tag & 3;
    if (type === 0) {
      let l = tag >>> 2;
      if (l >= 60) {
        const nb = l - 59;
        if (ip + nb > end) fail(`truncated Snappy literal length at offset ${hexOff(ip)}`, ip);
        l = 0;
        for (let i = 0; i < nb; i++) l += data[ip + i] * Math.pow(2, 8 * i);
        ip += nb;
      }
      l += 1;
      if (ip + l > end) fail(`truncated Snappy literal: ${l} bytes at offset ${hexOff(ip)} but only ${end - ip} remain`, ip);
      if (out.pos + l > target) fail(`Snappy literal at offset ${hexOff(tagPos)} overruns the declared length ${len}`, tagPos);
      out.pushBytes(data, ip, ip + l);
      ip += l;
      continue;
    }
    let l, dist;
    if (type === 1) {
      if (ip + 1 > end) fail(`truncated Snappy copy at offset ${hexOff(tagPos)}`, tagPos);
      l = ((tag >>> 2) & 7) + 4;
      dist = ((tag >>> 5) << 8) | data[ip++];
    } else if (type === 2) {
      if (ip + 2 > end) fail(`truncated Snappy copy at offset ${hexOff(tagPos)}`, tagPos);
      l = (tag >>> 2) + 1;
      dist = data[ip] | (data[ip + 1] << 8);
      ip += 2;
    } else {
      if (ip + 4 > end) fail(`truncated Snappy copy at offset ${hexOff(tagPos)}`, tagPos);
      l = (tag >>> 2) + 1;
      dist = u32le(data, ip);
      ip += 4;
    }
    if (dist === 0 || dist > out.pos - base) fail(`invalid Snappy copy offset ${dist} at offset ${hexOff(tagPos)} (${out.pos - base} bytes decoded so far)`, tagPos);
    if (out.pos + l > target) fail(`Snappy copy at offset ${hexOff(tagPos)} overruns the declared length ${len}`, tagPos);
    out.copy(dist, l);
  }
  if (out.pos !== target) fail(`truncated Snappy data: decoded ${out.pos - base} of ${len} declared bytes when input ended at offset ${hexOff(end)}`, end);
  return len;
}

export function snappyDecompress(bytes, { maxOutput = DEFAULT_LIMIT } = {}) {
  if (bytes.length === 0) fail('empty input: Snappy data starts with a length preamble', 0);
  const out = new OutBuf(maxOutput, 256);
  decodeRaw(bytes, 0, bytes.length, out, maxOutput);
  return { data: out.result(), consumed: bytes.length, info: { format: 'raw' } };
}

const STREAM_ID = [0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59]; // "sNaPpY"
const mask = (c) => ((((c >>> 15) | (c << 17)) >>> 0) + 0xa282ead8) >>> 0;

export function snappyFramedDecompress(bytes, { maxOutput = DEFAULT_LIMIT, verify = true } = {}) {
  const out = new OutBuf(maxOutput, bytes.length * 2);
  const info = { format: 'framed', chunks: 0, compressedChunks: 0, uncompressedChunks: 0, skippedChunks: 0, streams: 0, checksumOk: true, trailing: 0 };
  let pos = 0;
  if (bytes.length < 10) fail(`truncated input: Snappy framed stream needs a 10-byte stream identifier, got ${bytes.length} bytes`, 0);
  for (let i = 0; i < 10; i++) if (bytes[i] !== STREAM_ID[i]) fail(`not a Snappy framed stream: stream identifier mismatch at offset ${i}`, i);
  // The framing format has no end marker. After the first data chunk, a chunk that
  // cannot be a valid chunk (reserved type, truncated, undecodable) is taken as the
  // start of unrelated trailing data: decoding stops at the end of the last data or
  // stream-identifier chunk (skippable chunks only count when real data follows).
  let lastGood = 10, lastGoodOut = 0, dataChunks = 0;
  info.streams = 1;
  pos = 10;
  const stop = (msg, at) => {
    if (dataChunks === 0) fail(msg, at);
    info.stoppedAt = { offset: lastGood, reason: msg };
    return true;
  };
  while (pos < bytes.length) {
    if (pos + 4 > bytes.length) { if (stop(`truncated Snappy chunk header at offset ${hexOff(pos)}`, pos)) break; }
    const type = bytes[pos];
    const len = bytes[pos + 1] | (bytes[pos + 2] << 8) | (bytes[pos + 3] << 16);
    const ds = pos + 4;
    if (ds + len > bytes.length) { if (stop(`truncated Snappy chunk (type 0x${type.toString(16)}) at offset ${hexOff(pos)}: ${len} bytes declared, ${bytes.length - ds} remain`, pos)) break; }
    if (type === 0xff) {
      let good = len === 6;
      for (let i = 4; good && i < 10; i++) if (bytes[pos + i] !== STREAM_ID[i]) good = false;
      if (!good) { if (stop(`bad Snappy stream identifier at offset ${hexOff(pos)}`, pos)) break; }
      info.streams++;
      lastGood = ds + len; lastGoodOut = out.pos;
    } else if (type === 0x00 || type === 0x01) {
      if (len < 4) { if (stop(`Snappy data chunk at offset ${hexOff(pos)} too short for its checksum`, pos)) break; }
      const want = u32le(bytes, ds);
      const start = out.pos;
      try {
        if (type === 0x00) decodeRaw(bytes, ds + 4, ds + len, out, maxOutput);
        else out.pushBytes(bytes, ds + 4, ds + len);
        if (out.pos - start > 65536) fail(`Snappy chunk at offset ${hexOff(pos)} decodes to ${out.pos - start} bytes, more than 65536`, pos);
      } catch (e) {
        if (e instanceof OutputLimitError || dataChunks === 0) throw e;
        out.pos = start;
        stop(e.message, pos);
        break;
      }
      const got = mask(crc32c(out.buf, 0, start, out.pos));
      if (got !== want) {
        if (verify) fail(`Snappy chunk checksum mismatch at offset ${hexOff(ds)}: stored 0x${want.toString(16)}, computed 0x${got.toString(16)}`, ds);
        info.checksumOk = false;
      }
      if (type === 0x00) info.compressedChunks++; else info.uncompressedChunks++;
      dataChunks++;
      lastGood = ds + len; lastGoodOut = out.pos;
    } else if (type >= 0x02 && type <= 0x7f) {
      if (stop(`reserved unskippable Snappy chunk type 0x${type.toString(16)} at offset ${hexOff(pos)}`, pos)) break;
    } else {
      info.skippedChunks++; // 0x80-0xfe: padding / skippable
    }
    info.chunks++;
    pos = ds + len;
  }
  if (pos >= bytes.length && !info.stoppedAt) { lastGood = bytes.length; lastGoodOut = out.pos; }
  out.pos = lastGoodOut;
  info.trailing = bytes.length - lastGood;
  return { data: out.result(), consumed: lastGood, info };
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------
function emitLiteral(dst, o, src, s, e) {
  let n = e - s - 1;
  if (n < 60) dst[o++] = n << 2;
  else if (n < 256) { dst[o++] = 60 << 2; dst[o++] = n; }
  else if (n < 65536) { dst[o++] = 61 << 2; dst[o++] = n & 255; dst[o++] = n >> 8; }
  else if (n < 16777216) { dst[o++] = 62 << 2; dst[o++] = n & 255; dst[o++] = (n >> 8) & 255; dst[o++] = n >> 16; }
  else { dst[o++] = 63 << 2; dst[o++] = n & 255; dst[o++] = (n >> 8) & 255; dst[o++] = (n >> 16) & 255; dst[o++] = n >>> 24; }
  dst.set(src.subarray(s, e), o);
  return o + (e - s);
}

function emitCopy(dst, o, dist, len) {
  while (len >= 68) { dst[o++] = 2 | (63 << 2); dst[o++] = dist & 255; dst[o++] = dist >> 8; len -= 64; }
  if (len > 64) { dst[o++] = 2 | (59 << 2); dst[o++] = dist & 255; dst[o++] = dist >> 8; len -= 60; }
  if (len >= 12 || dist >= 2048) { dst[o++] = 2 | ((len - 1) << 2); dst[o++] = dist & 255; dst[o++] = dist >> 8; }
  else { dst[o++] = 1 | ((len - 4) << 2) | ((dist >> 8) << 5); dst[o++] = dist & 255; }
  return o;
}

const HLOG = 14;
/** Compress src[s,e) (e - s <= 65536) as Snappy elements (no preamble). */
function compressFragment(src, s, e, dst, o, table) {
  table.fill(-1);
  let anchor = s, ip = s;
  const limit = e - 4;
  while (ip < limit) {
    const v = src[ip] | (src[ip + 1] << 8) | (src[ip + 2] << 16) | (src[ip + 3] << 24);
    const h = Math.imul(v, 0x1e35a7bd) >>> (32 - HLOG);
    const ref = table[h];
    table[h] = ip;
    if (ref >= s && src[ref] === src[ip] && src[ref + 1] === src[ip + 1] && src[ref + 2] === src[ip + 2] && src[ref + 3] === src[ip + 3]) {
      if (ip > anchor) o = emitLiteral(dst, o, src, anchor, ip);
      let m = ip + 4, r = ref + 4;
      while (m < e && src[m] === src[r]) { m++; r++; }
      o = emitCopy(dst, o, ip - ref, m - ip);
      anchor = ip = m;
      continue;
    }
    ip++;
  }
  if (anchor < e) o = emitLiteral(dst, o, src, anchor, e);
  return o;
}

const maxLen = (n) => 32 + n + Math.floor(n / 6);

function writeVarint(dst, o, n) {
  while (n >= 128) { dst[o++] = (n & 127) | 128; n = Math.floor(n / 128); }
  dst[o++] = n;
  return o;
}

export function snappyCompress(bytes) {
  const dst = new Uint8Array(maxLen(bytes.length) + 10);
  let o = writeVarint(dst, 0, bytes.length);
  const table = new Int32Array(1 << HLOG);
  for (let s = 0; s < bytes.length; s += 65536) {
    o = compressFragment(bytes, s, Math.min(bytes.length, s + 65536), dst, o, table);
  }
  return dst.slice(0, o);
}

export function snappyFramedCompress(bytes) {
  const n = bytes.length;
  const chunks = Math.ceil(n / 65536);
  const dst = new Uint8Array(10 + chunks * (maxLen(65536) + 16));
  dst.set(STREAM_ID, 0);
  let o = 10;
  const table = new Int32Array(1 << HLOG);
  const tmp = new Uint8Array(maxLen(65536) + 8);
  for (let s = 0; s < n; s += 65536) {
    const e = Math.min(n, s + 65536);
    let t = writeVarint(tmp, 0, e - s);
    t = compressFragment(bytes, s, e, tmp, t, table);
    const crc = mask(crc32c(bytes, 0, s, e));
    const useRaw = t >= (e - s);
    const len = 4 + (useRaw ? e - s : t);
    dst[o++] = useRaw ? 1 : 0; dst[o++] = len & 255; dst[o++] = (len >> 8) & 255; dst[o++] = len >> 16;
    dst[o++] = crc & 255; dst[o++] = (crc >>> 8) & 255; dst[o++] = (crc >>> 16) & 255; dst[o++] = crc >>> 24;
    if (useRaw) { dst.set(bytes.subarray(s, e), o); o += e - s; }
    else { dst.set(tmp.subarray(0, t), o); o += t; }
  }
  return dst.slice(0, o);
}
