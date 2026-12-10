// Format identification for compressed data: "Decompress (auto)" at an offset and
// "Find compressed streams" scanning a blob. Every candidate is validated by actually
// decompressing it; nothing is reported on magic bytes alone.

import { Decompress as FzstdStream } from 'fzstd';
import { CompressError, OutputLimitError, OutBuf, DEFAULT_LIMIT, hexOff, u32le, xxh64 } from './common.js';
import { rawInflate, zlibInflate, gunzip, mszipDecompress, parseZlibHeader, inflateProbe } from './deflate.js';
import { lzmaAloneDecompress, xzDecompress } from './lzma.js';
import { bzip2Decompress } from './bzip2.js';
import { lz4FrameDecompress, lz4BlockDecompress } from './lz4.js';
import { snappyDecompress, snappyFramedDecompress } from './snappy.js';
import { brotliDecompress } from './brotli.js';
import { lzwDecompress } from './lzw.js';
import { lznt1Decompress, xpressHuffmanDecompress } from './mslz.js';
import { aplibDecompress } from './aplib.js';

// ---------------------------------------------------------------------------
// Zstandard: frame size walk (fzstd only returns data) + bounded decode
// ---------------------------------------------------------------------------
export function zstdFrameInfo(d, p0 = 0) {
  let p = p0;
  if (p + 4 > d.length) throw new CompressError('truncated zstd frame: magic needs 4 bytes', p);
  const magic = u32le(d, p);
  if ((magic & 0xfffffff0) === 0x184d2a50) {
    if (p + 8 > d.length) throw new CompressError(`truncated zstd skippable frame header at offset ${hexOff(p)}`, p);
    const size = u32le(d, p + 4);
    if (p + 8 + size > d.length) throw new CompressError(`truncated zstd skippable frame: needs ${size} bytes at offset ${hexOff(p + 8)}`, p + 8);
    return { size: 8 + size, skippable: true, contentSize: 0 };
  }
  if (magic !== 0xfd2fb528) throw new CompressError(`not a zstd frame (magic 28 B5 2F FD expected) at offset ${hexOff(p)}`, p);
  p += 4;
  if (p >= d.length) throw new CompressError('truncated zstd frame header', p);
  const fhd = d[p++];
  const fcsFlag = fhd >> 6, single = (fhd >> 5) & 1, checksum = (fhd >> 2) & 1, didFlag = fhd & 3;
  if (fhd & 8) throw new CompressError(`zstd frame header reserved bit set at offset ${hexOff(p - 1)}`, p - 1);
  if (!single) p++;
  p += [0, 1, 2, 4][didFlag];
  const fcsLen = [single ? 1 : 0, 2, 4, 8][fcsFlag];
  if (p + fcsLen > d.length) throw new CompressError('truncated zstd frame header', p);
  let contentSize = null;
  if (fcsLen === 1) contentSize = d[p];
  else if (fcsLen === 2) contentSize = (d[p] | (d[p + 1] << 8)) + 256;
  else if (fcsLen === 4) contentSize = u32le(d, p);
  else if (fcsLen === 8) contentSize = u32le(d, p) + u32le(d, p + 4) * 4294967296;
  p += fcsLen;
  let blocks = 0;
  const blockOffsets = [];
  for (;;) {
    if (p + 3 > d.length) throw new CompressError(`truncated zstd frame: block header expected at offset ${hexOff(p)}`, p);
    const bh = d[p] | (d[p + 1] << 8) | (d[p + 2] << 16);
    const last = bh & 1, type = (bh >> 1) & 3, bsize = bh >>> 3;
    if (type === 3) throw new CompressError(`zstd reserved block type at offset ${hexOff(p)}`, p);
    if (bsize > 131072) throw new CompressError(`zstd block size ${bsize} exceeds 128 KB at offset ${hexOff(p)}`, p);
    blockOffsets.push(p);
    p += 3 + (type === 1 ? 1 : bsize);
    if (p > d.length) throw new CompressError(`truncated zstd block ${blocks + 1}: needs ${type === 1 ? 1 : bsize} bytes`, p - (type === 1 ? 1 : bsize));
    blocks++;
    if (last) break;
  }
  if (checksum) p += 4;
  if (p > d.length) throw new CompressError('truncated zstd frame: content checksum missing', d.length);
  return { size: p - p0, skippable: false, contentSize, blocks, blockOffsets, checksum: !!checksum };
}

/**
 * Zstandard (multi-frame, skippable frames allowed anywhere). Decodes block by block
 * through fzstd's streaming API so the output limit is enforced while decoding, and
 * verifies the content checksum (low 32 bits of XXH64) when present.
 */
export function zstdDecompress(bytes, { maxOutput = DEFAULT_LIMIT, verify = true } = {}) {
  const out = new OutBuf(maxOutput, Math.min(bytes.length * 4, maxOutput));
  let p = 0, frames = 0, skippable = 0, checksumOk = true, checked = 0;
  while (p < bytes.length) {
    const m = bytes.length - p >= 4 ? u32le(bytes, p) : 0;
    if (frames + skippable > 0 && m !== 0xfd2fb528 && (m & 0xfffffff0) !== 0x184d2a50) break;
    const fi = zstdFrameInfo(bytes, p);
    if (fi.skippable) { skippable++; p += fi.size; continue; }
    if (fi.contentSize != null && out.pos + fi.contentSize > out.limit) {
      throw new OutputLimitError(out.limit, out.pos, p);
    }
    const start = out.pos;
    let blk = 0;
    const dec = new FzstdStream((chunk) => {
      out.inOffset = fi.blockOffsets[Math.min(blk, fi.blockOffsets.length - 1)];
      blk++;
      out.pushBytes(chunk); // throws OutputLimitError past the limit
    });
    try {
      dec.push(bytes.subarray(p, p + fi.size), true);
    } catch (e) {
      if (e instanceof CompressError) throw e;
      const at = fi.blockOffsets[Math.min(blk, fi.blockOffsets.length - 1)];
      throw new CompressError(`zstd frame ${frames + 1} (offset ${hexOff(p)}) failed to decode in block ${blk + 1} at offset ${hexOff(at)}: ${e.message}`, at);
    }
    if (fi.contentSize != null && out.pos - start !== fi.contentSize) {
      throw new CompressError(`zstd frame ${frames + 1} declares ${fi.contentSize} bytes but decodes to ${out.pos - start}`, p);
    }
    if (fi.checksum) {
      const at = p + fi.size - 4;
      const want = u32le(bytes, at);
      const got = xxh64(out.buf, start, out.pos)[1];
      checked++;
      if (got !== want) {
        if (verify) throw new CompressError(`zstd content checksum mismatch in frame ${frames + 1}: stored 0x${want.toString(16).padStart(8, '0')}, computed 0x${got.toString(16).padStart(8, '0')} at offset ${hexOff(at)}`, at);
        checksumOk = false;
      }
    }
    frames++;
    p += fi.size;
  }
  if (frames === 0) throw new CompressError(skippable ? `only skippable frames (${skippable}), no zstd data frame` : 'no zstd frame', 0);
  return { data: out.result(), consumed: p, info: { frames, skippableFrames: skippable, checksums: checked, checksumOk } };
}

// ---------------------------------------------------------------------------
// Format table
// ---------------------------------------------------------------------------
const isLzmaAloneHeader = (d, p) => {
  if (p + 13 > d.length) return false;
  if (d[p + 1] !== 0 || d[p + 13] !== 0) return false; // dict >= 4 KB has a zero low byte; first RC byte is 0
  const props = d[p];
  if (props >= 225) return false;
  const lc = props % 9, lp = Math.floor(props / 9) % 5;
  if (lc + lp > 4) return false; // what xz / LZMA SDK encoders accept
  const dict = u32le(d, p + 1);
  if (dict < 4096 || dict > 0x60000000) return false;
  // xz / lzma tools write 2^n or 2^n + 2^(n-1)
  const hb = 31 - Math.clz32(dict);
  if (dict !== 2 ** hb && dict !== 2 ** hb + 2 ** (hb - 1)) return false;
  const lo = u32le(d, p + 5), hi = u32le(d, p + 9);
  const unknown = lo === 0xffffffff && hi === 0xffffffff;
  if (!unknown && (hi > 0 || lo > (d.length - p) * 1024 + 65536)) return false; // plausible expansion
  return d[p + 13] === 0; // first range coder byte is always 0
};

/** Position after any leading zstd/LZ4 skippable frames (magic 0x184D2A5?), or -1 if truncated. */
function afterSkippable(d, p) {
  let q = p, guard = 0;
  while (q + 8 <= d.length && d[q + 1] === 0x2a && d[q + 2] === 0x4d && d[q + 3] === 0x18 && (d[q] & 0xf0) === 0x50) {
    q += 8 + u32le(d, q + 4);
    if (q > d.length || ++guard > 64) return -1;
  }
  return q;
}
const isZstdMagic = (d, q) => q >= 0 && d[q] === 0x28 && d[q + 1] === 0xb5 && d[q + 2] === 0x2f && d[q + 3] === 0xfd;
const isLz4Magic = (d, q) => q >= 0 && ((d[q] === 0x04 && d[q + 1] === 0x22 && d[q + 2] === 0x4d && d[q + 3] === 0x18) || (d[q] === 0x02 && d[q + 1] === 0x21 && d[q + 2] === 0x4c && d[q + 3] === 0x18));

/**
 * Formats with a recognisable signature. `test` is a cheap pre-filter;
 * `decode(bytes at offset, opts)` returns { data, consumed, info }.
 * `strong`: the signature is specific enough that a failed decode is reported as
 * that format's error rather than trying signature-less formats.
 */
export const SIGNED_FORMATS = [
  { id: 'gzip', name: 'gzip (RFC 1952)', strong: true, test: (d, p) => d[p] === 0x1f && d[p + 1] === 0x8b && d[p + 2] === 8, decode: (b, o) => gunzip(b, o) },
  { id: 'xz', name: 'XZ', strong: true, test: (d, p) => d[p] === 0xfd && d[p + 1] === 0x37 && d[p + 2] === 0x7a && d[p + 3] === 0x58 && d[p + 4] === 0x5a && d[p + 5] === 0, decode: (b, o) => xzDecompress(b, o) },
  { id: 'bzip2', name: 'bzip2', strong: true, test: (d, p) => d[p] === 0x42 && d[p + 1] === 0x5a && d[p + 2] === 0x68 && d[p + 3] >= 0x31 && d[p + 3] <= 0x39 && ((d[p + 4] === 0x31 && d[p + 5] === 0x41) || (d[p + 4] === 0x17 && d[p + 5] === 0x72)), decode: (b, o) => bzip2Decompress(b, o) },
  { id: 'zstd', name: 'Zstandard', strong: true, test: (d, p) => isZstdMagic(d, p) || (d[p + 3] === 0x18 && isZstdMagic(d, afterSkippable(d, p))), decode: (b, o) => zstdDecompress(b, o) },
  { id: 'lz4', name: 'LZ4 frame', strong: true, test: (d, p) => isLz4Magic(d, p) || (d[p + 3] === 0x18 && isLz4Magic(d, afterSkippable(d, p))), decode: (b, o) => lz4FrameDecompress(b, o) },
  { id: 'snappy_framed', name: 'Snappy framed', strong: true, test: (d, p) => d[p] === 0xff && d[p + 1] === 6 && d[p + 2] === 0 && d[p + 3] === 0 && d[p + 4] === 0x73 && d[p + 5] === 0x4e && d[p + 6] === 0x61 && d[p + 7] === 0x50, decode: (b, o) => snappyFramedDecompress(b, o) },
  { id: 'lzw_z', name: 'Unix compress .Z (LZW)', strong: true, test: (d, p) => d[p] === 0x1f && d[p + 1] === 0x9d && (d[p + 2] & 0x1f) >= 9 && (d[p + 2] & 0x1f) <= 16 && !(d[p + 2] & 0x60), decode: (b, o) => lzwDecompress(b, { ...o, variant: 'compress' }) },
  { id: 'aplib_ap32', name: 'aPLib (AP32 header)', strong: true, test: (d, p) => d[p] === 0x41 && d[p + 1] === 0x50 && d[p + 2] === 0x33 && d[p + 3] === 0x32 && d[p + 4] >= 24 && d[p + 5] === 0 && d[p + 6] === 0 && d[p + 7] === 0, decode: (b, o) => aplibDecompress(b, o) },
  { id: 'zlib', name: 'zlib (RFC 1950)', test: (d, p) => p + 2 <= d.length && !parseZlibHeader(d, p).error && !(d[p + 1] & 0x20), decode: (b, o) => zlibInflate(b, o) },
  { id: 'lzma', name: 'LZMA (.lzma alone)', test: isLzmaAloneHeader, decode: (b, o) => lzmaAloneDecompress(b, o) },
  { id: 'mszip', name: 'MSZIP (CK + DEFLATE)', test: (d, p) => d[p] === 0x43 && d[p + 1] === 0x4b && (d[p + 2] & 6) !== 6, decode: (b, o) => mszipDecompress(b, o) },
];

// Candidate formats by first byte: the scanner tests only these at each offset.
const FIRST_BYTES = {
  gzip: [0x1f], lzw_z: [0x1f], xz: [0xfd], bzip2: [0x42], snappy_framed: [0xff], aplib_ap32: [0x41], mszip: [0x43],
  zstd: [0x28, ...Array.from({ length: 16 }, (_, i) => 0x50 + i)],
  lz4: [0x04, 0x02, ...Array.from({ length: 16 }, (_, i) => 0x50 + i)],
  zlib: Array.from({ length: 8 }, (_, i) => (i << 4) | 8),
  lzma: Array.from({ length: 225 }, (_, i) => i).filter((b) => (b % 9) + (Math.floor(b / 9) % 5) <= 4),
};
const BY_FIRST = Array.from({ length: 256 }, () => []);
for (const f of SIGNED_FORMATS) for (const b of FIRST_BYTES[f.id]) BY_FIRST[b].push(f);

/** Magic prefixes used to explain inputs that are too short to hold a header. */
const MAGICS = [
  { name: 'gzip', magic: [0x1f, 0x8b], header: 18 },
  { name: 'XZ', magic: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], header: 32 },
  { name: 'bzip2', magic: [0x42, 0x5a, 0x68], header: 14 },
  { name: 'zstd', magic: [0x28, 0xb5, 0x2f, 0xfd], header: 9 },
  { name: 'LZ4 frame', magic: [0x04, 0x22, 0x4d, 0x18], header: 11 },
  { name: 'Snappy framed', magic: [0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59], header: 10 },
  { name: 'compress .Z', magic: [0x1f, 0x9d], header: 4 },
];

/** Formats without a signature, tried only by the auto op (in this order). */
export const UNSIGNED_FORMATS = [
  { id: 'deflate', name: 'raw DEFLATE (RFC 1951)', decode: (b, o) => rawInflate(b, o) },
  { id: 'xpress_huffman', name: 'XPRESS Huffman (LZ77+Huffman)', decode: (b, o) => xpressHuffmanDecompress(b, o), strict: true },
  { id: 'lznt1', name: 'LZNT1', decode: (b, o) => lznt1Decompress(b, o), strict: true },
  { id: 'brotli', name: 'Brotli', decode: (b, o) => brotliDecompress(b, o), strict: true },
  { id: 'snappy', name: 'Snappy raw', decode: (b, o) => snappyDecompress(b, o), strict: true },
  { id: 'lz4_block', name: 'LZ4 raw block', decode: (b, o) => lz4BlockDecompress(b, o), strict: true },
];
export const MIN_UNSIGNED_INPUT = 8;

function attempt(fmt, bytes, off, maxOutput, verify) {
  const sub = off ? bytes.subarray(off) : bytes;
  return fmt.decode(sub, { maxOutput, verify });
}

/** Shannon entropy in bits per byte. */
export function entropy(d, a = 0, b = d.length) {
  const n = b - a;
  if (n <= 0) return 0;
  const c = new Uint32Array(256);
  for (let i = a; i < b; i++) c[d[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (c[i]) { const q = c[i] / n; h -= q * Math.log2(q); }
  return h;
}

function printableRatio(d) {
  let k = 0;
  for (let i = 0; i < d.length; i++) { const c = d[i]; if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 || c >= 0xc2) k++; }
  return d.length ? k / d.length : 0;
}

/**
 * Plausibility of a signature-less decode: random bytes "decode" as LZ4 / Snappy /
 * XPRESS surprisingly often. Accept text-like output, or output whose entropy is
 * clearly below that of random data of the same length, or a large expansion.
 */
export function plausibleOutput(data, inputLen) {
  if (data.length < 8) return { ok: false, why: `only ${data.length} output bytes` };
  if (printableRatio(data) >= 0.95) return { ok: true };
  if (data.length >= 4 * inputLen && data.length >= 64) return { ok: true };
  const h = entropy(data);
  const max = Math.log2(Math.min(256, data.length));
  if (data.length >= 64 && h <= 0.85 * max) return { ok: true };
  return { ok: false, why: `output looks random (entropy ${h.toFixed(2)} of ${max.toFixed(2)} bits/byte)` };
}

/**
 * Identify and decompress data starting at `offset`.
 * Returns { format, name, offset, consumed, data, info, tried, bySignature, also }.
 * Throws CompressError when nothing decodes. A strong signature whose stream is
 * invalid is reported with that format's own error first.
 */
export function autoDecompress(bytes, { offset = 0, maxOutput = DEFAULT_LIMIT, verify = true } = {}) {
  if (offset < 0 || offset >= bytes.length) {
    if (bytes.length === 0) throw new CompressError('empty input', null);
    throw new CompressError(`offset ${offset} is outside the input (${bytes.length} bytes)`, null);
  }
  const rest = bytes.length - offset;
  const tried = [];
  for (const f of SIGNED_FORMATS) {
    if (!f.test(bytes, offset)) continue;
    try {
      const r = attempt(f, bytes, offset, maxOutput, verify);
      return { format: f.id, name: f.name, offset, consumed: r.consumed, data: r.data, info: r.info, tried, bySignature: true };
    } catch (e) {
      if (e instanceof OutputLimitError) throw e;
      if (f.strong) {
        const err = new CompressError(`${f.name} signature at offset ${hexOff(offset)}, but the stream is invalid: ${e.message}`, e.offset != null ? e.offset + offset : offset, e.code);
        throw err;
      }
      tried.push({ id: f.id, name: f.name, error: e.message, signature: true });
    }
  }
  // Inputs shorter than a header that start like a known magic.
  for (const m of MAGICS) {
    const k = Math.min(m.magic.length, rest);
    let match = k >= 1;
    for (let i = 0; i < k && match; i++) if (bytes[offset + i] !== m.magic[i]) match = false;
    if (match && rest < m.header && (k === m.magic.length || rest < m.magic.length)) {
      if (rest < m.magic.length && k < 2 && m.magic.length > 2) continue; // one byte is no evidence
      throw new CompressError(`truncated ${m.name} header: ${rest} byte(s) at offset ${hexOff(offset)}, a ${m.name} stream needs at least ${m.header}`, offset + rest);
    }
  }
  const candidates = [];
  if (rest >= MIN_UNSIGNED_INPUT) {
    for (const f of UNSIGNED_FORMATS) {
      try {
        const r = attempt(f, bytes, offset, maxOutput, verify);
        // Signature-less formats must use the whole input to count as a clean match,
        // except raw DEFLATE whose end is self-delimiting.
        if (f.strict && r.consumed !== rest) { tried.push({ id: f.id, name: f.name, error: `decoded but used ${r.consumed} of ${rest} bytes` }); continue; }
        const pl = plausibleOutput(r.data, r.consumed);
        if (!pl.ok) { tried.push({ id: f.id, name: f.name, error: `decoded, but rejected: ${pl.why}` }); continue; }
        candidates.push({ f, r });
      } catch (e) {
        if (e instanceof OutputLimitError) throw e;
        tried.push({ id: f.id, name: f.name, error: e.message });
      }
    }
  } else {
    tried.push({ id: 'unsigned', name: 'signature-less formats', error: `not tried: input has ${rest} bytes, fewer than ${MIN_UNSIGNED_INPUT}` });
  }
  if (candidates.length) {
    const { f, r } = candidates[0];
    return { format: f.id, name: f.name, offset, consumed: r.consumed, data: r.data, info: r.info, tried, bySignature: false, also: candidates.slice(1).map((c) => c.f.name) };
  }
  const sig = tried.filter((t) => t.signature);
  const lead = sig.length ? `${sig[0].name} header at offset ${hexOff(offset)}, but the stream is invalid: ${sig[0].error}. ` : '';
  const list = tried.filter((t) => t !== sig[0]).map((t) => `${t.name}: ${t.error}`).join('; ');
  throw new CompressError(`${lead}No supported compressed format decodes at offset ${hexOff(offset)} (tried ${list})`, offset);
}

function allZero(d, a, b) {
  for (let i = a; i < b; i++) if (d[i]) return false;
  return true;
}

/** Which integrity check confirmed a stream (beyond decoding without error). */
export function verifiedBy(id, info) {
  switch (id) {
    case 'gzip': return 'CRC32';
    case 'zlib': return 'Adler-32';
    case 'bzip2': return 'CRC32';
    case 'xz': return info && info.check && info.check !== 'none' ? info.check.toUpperCase() : 'decode only';
    case 'lz4': return info && info.contentChecksum ? 'xxHash32' : 'decode only';
    case 'zstd': return info && info.checksums ? 'XXH64' : 'decode only';
    case 'snappy_framed': return 'CRC-32C';
    case 'aplib_ap32': return 'CRC32';
    case 'deflate': case 'mszip': return 'heuristic';
    default: return 'decode only';
  }
}

/** Rough scan throughput (MB/s) measured on mixed and random data; for an up-front estimate. */
export function estimateScanSeconds(n, rawDeflate = true) {
  const mbps = rawDeflate ? 4 : 10;
  return n / (1024 * 1024) / mbps;
}

/** Quality test for checksum-less DEFLATE-family hits (raw DEFLATE, MSZIP). */
function deflateQualityOk(data, consumed, minSize) {
  if (data.length < minSize) return false;
  if (data.length * 10 < consumed * 11) return false; // must actually compress
  return entropy(data) <= 7.0;
}

/**
 * Steppable scanner shared by the sync and async front ends.
 * step(deadline) scans until performance-now passes `deadline` (or the end) and
 * returns true when finished.
 */
export function createStreamScanner(bytes, { maxOutput = DEFAULT_LIMIT, rawDeflate = true, minSize = 64, verify = true, keepData = false, wantIndex = 0 } = {}) {
  const streams = [];
  const warnings = [];
  const n = bytes.length;
  let p = 0;
  const probeOut = new OutBuf(maxOutput, 65536);
  const now = typeof performance !== 'undefined' ? () => performance.now() : () => Date.now();

  function scanOne() {
    let found = null;
    const cands = BY_FIRST[bytes[p]];
    for (let ci = 0; ci < cands.length; ci++) {
      const f = cands[ci];
      if (!f.test(bytes, p)) continue;
      try {
        const r = attempt(f, bytes, p, maxOutput, verify);
        if (r.consumed <= 0) continue;
        // No checksum and a weak or 2-byte signature (MSZIP is DEFLATE behind 'CK';
        // .Z decodes until an impossible code): same quality bar as raw DEFLATE.
        if ((f.id === 'mszip' || f.id === 'lzw_z') && !deflateQualityOk(r.data, r.consumed, minSize)) continue;
        // LZMA has no checksum: require the range coder to end exactly at 0 (true for
        // every real encoder, 2^-32 for garbage) unless an end marker closed it.
        if (f.id === 'lzma' && !(r.info.rcFinished || r.info.endMarker)) continue;
        // Runs of zero bytes decode as LZMA with the coder at 0; demand real content.
        if (f.id === 'lzma' && (r.data.length < minSize || allZero(bytes, p + 13, p + r.consumed))) continue;
        found = { f, r };
        break;
      } catch (e) {
        if (e instanceof OutputLimitError) {
          warnings.push(`${f.name} stream at offset ${hexOff(p)} exceeds the output limit (${e.limit} bytes); not decompressed`);
          found = { f, r: null, limitHit: true };
          break;
        }
      }
    }
    if (!found && rawDeflate && p + 2 <= n) {
      const b0 = bytes[p];
      const t = (b0 >> 1) & 3;
      // Cheap pre-filters (no decode): block type 3 is invalid; a stored block needs
      // LEN == ~NLEN; a dynamic header needs HLIT <= 29 and HDIST <= 29; no real
      // stream starts inside a run of 16 equal bytes (a fixed-Huffman decode there
      // would run for the whole run at every offset).
      let ok = t !== 3;
      if (ok && t === 0) ok = p + 5 <= n && (bytes[p + 1] ^ bytes[p + 3]) === 0xff && (bytes[p + 2] ^ bytes[p + 4]) === 0xff;
      if (ok && t === 2) {
        const hlit = (b0 >> 3) & 31, hdist = bytes[p + 1] & 31;
        ok = hlit <= 29 && hdist <= 29;
      }
      if (ok) {
        let run = 1;
        while (run < 16 && p + run < n && bytes[p + run] === b0) run++;
        ok = run < 16;
      }
      if (ok) {
        try {
          const r = inflateProbe(bytes, p, probeOut);
          // Fixed-Huffman blocks read structured data (tables, text) as literals, so a
          // fixed-only hit must be long (1 KB+) and compress 2:1; real encoders pick a
          // dynamic block for almost anything above a few hundred bytes.
          if (r && r.size >= minSize && (r.dynamic > 0 || (r.stored < r.blocks && r.end - p >= 1024 && r.size >= 2 * (r.end - p)))) {
            const data = probeOut.buf.slice(0, r.size);
            if (deflateQualityOk(data, r.end - p, minSize)) {
              found = { f: { id: 'deflate', name: 'raw DEFLATE (RFC 1951)' }, r: { data, consumed: r.end - p, info: { blocks: r.blocks, storedBlocks: r.stored, dynamicBlocks: r.dynamic } } };
            }
          }
        } catch (e) {
          if (e instanceof OutputLimitError) warnings.push(`raw DEFLATE candidate at offset ${hexOff(p)} exceeds the output limit; skipped`);
        }
      }
    }
    if (found) {
      const idx = streams.length + 1;
      const s = {
        index: idx, offset: p, format: found.f.id, name: found.f.name,
        compressedSize: found.r ? found.r.consumed : null,
        decompressedSize: found.r ? found.r.data.length : null,
        info: found.r ? found.r.info : null,
        limitHit: !!found.limitHit,
        verifiedBy: found.r ? verifiedBy(found.f.id, found.r.info) : null,
      };
      if (found.r && (keepData || idx === wantIndex)) s.data = found.r.data;
      streams.push(s);
      // Skip the confirmed stream entirely.
      if (found.r) { p += found.r.consumed; return; }
    }
    p++;
  }

  return {
    get position() { return p; },
    get total() { return n; },
    step(deadline = Infinity) {
      // Failed candidates throw; stack capture dominates the cost of millions of
      // attempts, so switch it off while scanning (engines without the knob ignore it).
      const savedLimit = Error.stackTraceLimit;
      try { Error.stackTraceLimit = 0; } catch { /* read-only in some engines */ }
      try {
        let k = 0;
        while (p < n) {
          scanOne();
          if ((++k & 1023) === 0 && now() > deadline) return false;
        }
        return true;
      } finally {
        try { Error.stackTraceLimit = savedLimit; } catch { /* ignore */ }
      }
    },
    result() { return { streams, scanned: Math.min(p, n), warnings }; },
  };
}

/**
 * Scan a blob for compressed streams at any offset (synchronous).
 * opts: { maxOutput, rawDeflate = true, minSize = 64, verify, keepData, wantIndex }
 * Returns { streams: [{ index, offset, format, name, compressedSize, decompressedSize, verifiedBy, data?, info }], scanned, warnings }.
 */
export function findCompressedStreams(bytes, opts = {}) {
  const sc = createStreamScanner(bytes, opts);
  sc.step(Infinity);
  return sc.result();
}

/**
 * Chunked asynchronous scan for the UI: yields to the event loop every `sliceMs`,
 * reports progress, and stops when `signal` is aborted (throws CompressError code 'cancelled').
 * onProgress({ position, total, fraction, streams, elapsedMs, etaMs })
 */
export async function findCompressedStreamsAsync(bytes, opts = {}, { onProgress, signal, sliceMs = 40 } = {}) {
  const sc = createStreamScanner(bytes, opts);
  const now = typeof performance !== 'undefined' ? () => performance.now() : () => Date.now();
  const t0 = now();
  const yieldNow = () => new Promise((res) => setTimeout(res, 0));
  for (;;) {
    if (signal && signal.aborted) throw new CompressError(`scan cancelled at offset ${hexOff(sc.position)}`, sc.position, 'cancelled');
    const done = sc.step(now() + sliceMs);
    const el = now() - t0;
    const frac = sc.total ? sc.position / sc.total : 1;
    if (onProgress) onProgress({ position: sc.position, total: sc.total, fraction: frac, streams: sc.result().streams.length, elapsedMs: el, etaMs: frac > 0 ? el / frac - el : null });
    if (done) return sc.result();
    await yieldNow();
  }
}
