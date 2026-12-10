// LZ4 block and frame formats (decode + encode), including the legacy frame.
import { OutBuf, CompressError, fail, hexOff, xxh32, u32le, DEFAULT_LIMIT } from './common.js';

const FRAME_MAGIC = 0x184D2204;
const LEGACY_MAGIC = 0x184C2102;
const BLOCK_SIZES = { 4: 65536, 5: 262144, 6: 1048576, 7: 4194304 };

/**
 * Decode one LZ4 block from data[start, end) into out. `base` is the output
 * position below which matches may not reach (0 for linked blocks / dict).
 */
function decodeBlock(data, start, end, out, base = 0) {
  let ip = start;
  if (start === end) fail(`empty LZ4 block at offset ${hexOff(start)}`, start);
  while (true) {
    if (ip >= end) fail(`truncated LZ4 block: block ends after a match at offset ${hexOff(ip)} (the last sequence must be literals only)`, ip);
    const tokenPos = ip;
    const token = data[ip++];
    let litLen = token >>> 4;
    if (litLen === 15) {
      let b;
      do {
        if (ip >= end) fail(`truncated LZ4 block: literal length continues past end at offset ${hexOff(ip)}`, ip);
        b = data[ip++];
        litLen += b;
      } while (b === 255);
    }
    if (litLen) {
      if (ip + litLen > end) fail(`truncated LZ4 block: ${litLen} literals at offset ${hexOff(ip)} but only ${end - ip} bytes remain`, ip);
      out.inOffset = ip;
      out.pushBytes(data, ip, ip + litLen);
      ip += litLen;
    }
    if (ip === end) return; // last sequence: literals only
    if (ip + 2 > end) fail(`truncated LZ4 block: match offset needs 2 bytes at offset ${hexOff(ip)}`, ip);
    const offPos = ip;
    const dist = data[ip] | (data[ip + 1] << 8);
    ip += 2;
    if (dist === 0) fail(`invalid LZ4 match offset 0 at offset ${hexOff(offPos)}`, offPos);
    let mLen = token & 15;
    if (mLen === 15) {
      let b;
      do {
        if (ip >= end) fail(`truncated LZ4 block: match length continues past end at offset ${hexOff(ip)}`, ip);
        b = data[ip++];
        mLen += b;
      } while (b === 255);
    }
    mLen += 4;
    if (dist > out.pos - base) fail(`LZ4 match offset ${dist} at offset ${hexOff(offPos)} reaches before the start of output (only ${out.pos - base} bytes available, sequence at ${hexOff(tokenPos)})`, offPos);
    out.inOffset = offPos;
    out.copy(dist, mLen);
  }
}

export function lz4BlockDecompress(bytes, { maxOutput = DEFAULT_LIMIT, outputSize } = {}) {
  const out = new OutBuf(maxOutput, outputSize || bytes.length * 4);
  if (bytes.length === 0) return { data: new Uint8Array(0), consumed: 0, info: { format: 'block' } };
  decodeBlock(bytes, 0, bytes.length, out, 0);
  if (outputSize != null && outputSize > 0 && out.pos !== outputSize) {
    fail(`LZ4 block decoded to ${out.pos} bytes but ${outputSize} were expected`, bytes.length);
  }
  return { data: out.result(), consumed: bytes.length, info: { format: 'block' } };
}

function decodeLegacy(bytes, pos, out, info) {
  // after magic: blocks of [u32 compressed size][data]; ends at EOF or next magic
  info.legacy = true;
  while (pos + 4 <= bytes.length) {
    const size = u32le(bytes, pos);
    if (size === FRAME_MAGIC || size === LEGACY_MAGIC || (size & 0xFFFFFFF0) === 0x184D2A50) break;
    if (size > 0x7E000000) fail(`invalid legacy LZ4 block size ${size} at offset ${hexOff(pos)}`, pos);
    if (pos + 4 + size > bytes.length) fail(`truncated legacy LZ4 block: ${size} bytes declared at offset ${hexOff(pos)} but only ${bytes.length - pos - 4} remain`, pos);
    const startOut = out.pos;
    decodeBlock(bytes, pos + 4, pos + 4 + size, out, startOut);
    if (out.pos - startOut > 8 * 1024 * 1024) fail(`legacy LZ4 block at offset ${hexOff(pos)} expands beyond 8 MB`, pos);
    pos += 4 + size;
    info.blocks++;
  }
  return pos;
}

export function lz4FrameDecompress(bytes, { maxOutput = DEFAULT_LIMIT, verify = true } = {}) {
  const out = new OutBuf(maxOutput, bytes.length * 3);
  const info = {
    frames: 0, skippableFrames: 0, blocks: 0, blockMaxSize: null, blockIndependence: null,
    blockChecksum: false, contentChecksum: false, contentSize: null, dictId: null,
    checksumOk: null, legacy: false,
  };
  let pos = 0;
  if (bytes.length < 4) fail(`truncated input: LZ4 frame needs a 4-byte magic number, got ${bytes.length} bytes`, 0);
  let checksumAll = true;
  let any = false;
  while (pos + 4 <= bytes.length) {
    const magic = u32le(bytes, pos);
    if ((magic & 0xFFFFFFF0) === 0x184D2A50) {
      if (pos + 8 > bytes.length) fail(`truncated skippable frame header at offset ${hexOff(pos)}`, pos);
      const sz = u32le(bytes, pos + 4);
      if (pos + 8 + sz > bytes.length) fail(`truncated skippable frame at offset ${hexOff(pos)}: ${sz} bytes declared, ${bytes.length - pos - 8} remain`, pos);
      pos += 8 + sz;
      info.skippableFrames++;
      any = true;
      continue;
    }
    if (magic === LEGACY_MAGIC) {
      pos = decodeLegacy(bytes, pos + 4, out, info);
      info.frames++;
      any = true;
      continue;
    }
    if (magic !== FRAME_MAGIC) {
      if (!any) fail(`not an LZ4 frame: magic 0x${magic.toString(16).padStart(8, '0')} at offset ${hexOff(pos)}, expected 0x184d2204`, pos);
      break; // trailing data after the last frame
    }
    const frameStart = pos;
    pos += 4;
    if (pos + 3 > bytes.length) fail(`truncated LZ4 frame descriptor at offset ${hexOff(pos)}`, pos);
    const flg = bytes[pos], bd = bytes[pos + 1];
    const version = flg >> 6;
    if (version !== 1) fail(`unsupported LZ4 frame version ${version} at offset ${hexOff(pos)}`, pos);
    if (flg & 2) fail(`reserved FLG bit set at offset ${hexOff(pos)}`, pos);
    if ((bd & 0x8F) !== 0) fail(`reserved BD bits set at offset ${hexOff(pos + 1)}`, pos + 1);
    const bsId = (bd >> 4) & 7;
    const blockMax = BLOCK_SIZES[bsId];
    if (!blockMax) fail(`invalid LZ4 block maximum size id ${bsId} at offset ${hexOff(pos + 1)}`, pos + 1);
    const indep = !!(flg & 0x20), bChk = !!(flg & 0x10), cSizeF = !!(flg & 8), cChk = !!(flg & 4), dictF = !!(flg & 1);
    let hl = 2 + (cSizeF ? 8 : 0) + (dictF ? 4 : 0);
    if (pos + hl + 1 > bytes.length) fail(`truncated LZ4 frame descriptor at offset ${hexOff(pos)}`, pos);
    let p = pos + 2;
    let contentSize = null;
    if (cSizeF) {
      contentSize = u32le(bytes, p) + u32le(bytes, p + 4) * 4294967296;
      p += 8;
    }
    let dictId = null;
    if (dictF) { dictId = u32le(bytes, p); p += 4; }
    const hc = (xxh32(bytes, 0, pos, p) >>> 8) & 0xff;
    if (verify && hc !== bytes[p]) fail(`LZ4 frame header checksum mismatch at offset ${hexOff(p)}: stored 0x${bytes[p].toString(16)}, computed 0x${hc.toString(16)}`, p);
    p++;
    if (dictF) fail(`LZ4 frame at offset ${hexOff(frameStart)} requires external dictionary id 0x${dictId.toString(16)} which is not available`, frameStart + 4);
    info.frames++;
    info.blockMaxSize = blockMax;
    info.blockIndependence = indep;
    info.blockChecksum = info.blockChecksum || bChk;
    info.contentChecksum = info.contentChecksum || cChk;
    if (contentSize != null) info.contentSize = (info.contentSize || 0) + contentSize;
    info.dictId = dictId;
    const frameOut = out.pos;
    pos = p;
    while (true) {
      if (pos + 4 > bytes.length) fail(`truncated LZ4 frame: block header expected at offset ${hexOff(pos)}`, pos);
      const bh = u32le(bytes, pos);
      if (bh === 0) { pos += 4; break; }
      const raw = !!(bh & 0x80000000);
      const sz = bh & 0x7FFFFFFF;
      if (sz > blockMax) fail(`LZ4 block size ${sz} at offset ${hexOff(pos)} exceeds the frame maximum ${blockMax}`, pos);
      const ds = pos + 4;
      if (ds + sz + (bChk ? 4 : 0) > bytes.length) fail(`truncated LZ4 block at offset ${hexOff(pos)}: ${sz} bytes declared, ${bytes.length - ds} remain`, pos);
      if (bChk && verify) {
        const want = u32le(bytes, ds + sz);
        const got = xxh32(bytes, 0, ds, ds + sz);
        if (want !== got) fail(`LZ4 block checksum mismatch at offset ${hexOff(ds + sz)}`, ds + sz);
      }
      const bStart = out.pos;
      if (raw) {
        out.inOffset = ds;
        out.pushBytes(bytes, ds, ds + sz);
      } else {
        decodeBlock(bytes, ds, ds + sz, out, indep ? bStart : frameOut);
      }
      if (out.pos - bStart > blockMax) fail(`LZ4 block at offset ${hexOff(pos)} decodes to ${out.pos - bStart} bytes, more than the frame maximum ${blockMax}`, pos);
      info.blocks++;
      pos = ds + sz + (bChk ? 4 : 0);
    }
    if (contentSize != null && out.pos - frameOut !== contentSize) {
      fail(`LZ4 frame content size mismatch: header says ${contentSize}, decoded ${out.pos - frameOut}`, pos);
    }
    if (cChk) {
      if (pos + 4 > bytes.length) fail(`truncated LZ4 frame: content checksum expected at offset ${hexOff(pos)}`, pos);
      const want = u32le(bytes, pos);
      const got = xxh32(out.buf, 0, frameOut, out.pos);
      if (want !== got) {
        if (verify) fail(`LZ4 content checksum mismatch at offset ${hexOff(pos)}: stored 0x${want.toString(16)}, computed 0x${got.toString(16)}`, pos);
        checksumAll = false;
      }
      pos += 4;
    }
    any = true;
  }
  info.checksumOk = info.contentChecksum ? checksumAll : null;
  return { data: out.result(), consumed: pos, info };
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------
const MINMATCH = 4, LASTLITERALS = 5, MFLIMIT = 12;
const HASH_LOG = 16;

function writeLen(out, o, n) {
  while (n >= 255) { out[o++] = 255; n -= 255; }
  out[o++] = n;
  return o;
}

/** Compress src[start,end) as one independent LZ4 block into dst at o; returns new o. */
function compressBlockInto(src, start, end, dst, o, table) {
  table.fill(-1);
  const len = end - start;
  let anchor = start;
  if (len >= MFLIMIT + 1) {
    const mfLimit = end - MFLIMIT;
    const matchLimit = end - LASTLITERALS;
    let ip = start;
    while (ip < mfLimit) {
      const seq = (src[ip] | (src[ip + 1] << 8) | (src[ip + 2] << 16) | (src[ip + 3] << 24));
      const h = Math.imul(seq, 2654435761) >>> (32 - HASH_LOG);
      const ref = table[h];
      table[h] = ip;
      if (ref >= start && ip - ref <= 65535 && src[ref] === src[ip] && src[ref + 1] === src[ip + 1] && src[ref + 2] === src[ip + 2] && src[ref + 3] === src[ip + 3]) {
        let s = ip, r = ref;
        while (s > anchor && r > start && src[s - 1] === src[r - 1]) { s--; r--; }
        let e = ip + MINMATCH, re = ref + MINMATCH;
        while (e < matchLimit && src[e] === src[re]) { e++; re++; }
        const litLen = s - anchor;
        const mLen = e - s - MINMATCH;
        const tokenPos = o++;
        let token = (litLen >= 15 ? 15 : litLen) << 4;
        if (litLen >= 15) o = writeLen(dst, o, litLen - 15);
        dst.set(src.subarray(anchor, s), o); o += litLen;
        const d = s - r;
        dst[o++] = d & 255; dst[o++] = d >> 8;
        token |= mLen >= 15 ? 15 : mLen;
        if (mLen >= 15) o = writeLen(dst, o, mLen - 15);
        dst[tokenPos] = token;
        anchor = ip = e;
        if (ip < mfLimit) {
          // index position ip-2 for better ratio
          const p2 = ip - 2;
          const s2 = (src[p2] | (src[p2 + 1] << 8) | (src[p2 + 2] << 16) | (src[p2 + 3] << 24));
          table[Math.imul(s2, 2654435761) >>> (32 - HASH_LOG)] = p2;
        }
        continue;
      }
      ip++;
    }
  }
  const litLen = end - anchor;
  dst[o++] = (litLen >= 15 ? 15 : litLen) << 4;
  if (litLen >= 15) o = writeLen(dst, o, litLen - 15);
  dst.set(src.subarray(anchor, end), o); o += litLen;
  return o;
}

const bound = (n) => n + Math.floor(n / 255) + 16;

export function lz4BlockCompress(bytes) {
  const dst = new Uint8Array(bound(bytes.length));
  const table = new Int32Array(1 << HASH_LOG);
  const o = compressBlockInto(bytes, 0, bytes.length, dst, 0, table);
  return dst.slice(0, o);
}

function parseBlockSize(bs) {
  const s = String(bs || '4MB').toUpperCase().replace(/\s+/g, '');
  const map = { '64KB': 4, '256KB': 5, '1MB': 6, '4MB': 7, '4': 4, '5': 5, '6': 6, '7': 7 };
  const id = map[s];
  if (!id) throw new CompressError(`unknown LZ4 block size "${bs}" (use 64KB, 256KB, 1MB or 4MB)`, null, 'input');
  return id;
}

export function lz4FrameCompress(bytes, { blockSize = '4MB', contentChecksum = true, blockChecksum = false, contentSize = true } = {}) {
  const bsId = parseBlockSize(blockSize);
  const blockMax = BLOCK_SIZES[bsId];
  const n = bytes.length;
  const nBlocks = Math.ceil(n / blockMax);
  const out = new Uint8Array(19 + nBlocks * (bound(blockMax) + 8) + 8);
  let o = 0;
  out[o++] = 0x04; out[o++] = 0x22; out[o++] = 0x4D; out[o++] = 0x18;
  const descStart = o;
  out[o++] = 0x40 | 0x20 | (blockChecksum ? 0x10 : 0) | (contentSize ? 8 : 0) | (contentChecksum ? 4 : 0);
  out[o++] = bsId << 4;
  if (contentSize) {
    out[o++] = n & 255; out[o++] = (n >>> 8) & 255; out[o++] = (n >>> 16) & 255; out[o++] = (n >>> 24) & 255;
    const hi = Math.floor(n / 4294967296);
    out[o++] = hi & 255; out[o++] = (hi >>> 8) & 255; out[o++] = (hi >>> 16) & 255; out[o++] = (hi >>> 24) & 255;
  }
  out[o] = (xxh32(out, 0, descStart, o) >>> 8) & 0xff; o++;
  const table = new Int32Array(1 << HASH_LOG);
  const w32 = (v) => { out[o++] = v & 255; out[o++] = (v >>> 8) & 255; out[o++] = (v >>> 16) & 255; out[o++] = (v >>> 24) & 255; };
  for (let s = 0; s < n; s += blockMax) {
    const e = Math.min(n, s + blockMax);
    const hdr = o;
    o += 4;
    const ce = compressBlockInto(bytes, s, e, out, o, table);
    let size = ce - o;
    if (size >= e - s) {
      out.set(bytes.subarray(s, e), o);
      size = e - s;
      o += size;
      o = hdr; w32((size | 0x80000000) >>> 0); o += size;
    } else {
      o = hdr; w32(size); o += size;
    }
    if (blockChecksum) w32(xxh32(out, 0, hdr + 4, hdr + 4 + size));
  }
  w32(0);
  if (contentChecksum) w32(xxh32(bytes));
  return out.slice(0, o);
}
