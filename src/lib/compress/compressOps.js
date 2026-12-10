// Catalogue operations for the compression pack (OPS + PARAMS). Each op takes the
// catalogue's string input plus positional parameters (in the order of its `params`
// list), maps them to named values and never throws.

import {
  CompressError, inputToBytes, bytesToOutput, errorText, num, bool, limitFromMB, textLimitFromMB, hexOff, fmtBytes,
} from './common.js';
import { rawInflate, zlibInflate, mszipDecompress, rawDeflate, zlibDeflate, gzipDeflate, mszipCompress } from './deflate.js';
import { lzmaAloneDecompress, lzma2Decompress, xzDecompress, lzmaAloneCompress, xzCompress } from './lzma.js';
import { bzip2Decompress, bzip2Compress } from './bzip2.js';
import { lz4FrameDecompress, lz4BlockDecompress, lz4FrameCompress, lz4BlockCompress } from './lz4.js';
import { snappyDecompress, snappyFramedDecompress, snappyCompress, snappyFramedCompress } from './snappy.js';
import { brotliDecompress } from './brotli.js';
import { lzo1xDecompress, lzo1xCompress } from './lzo.js';
import { lzfDecompress, lzfCompress } from './lzf.js';
import { lzwDecompress, lzwCompress } from './lzw.js';
import { lzssDecompress, lzssCompress } from './lzss.js';
import { lznt1Decompress, lznt1Compress, xpressDecompress, xpressCompress, xpressHuffmanDecompress, xpressHuffmanCompress } from './mslz.js';
import { aplibDecompress, aplibCompress } from './aplib.js';
import { autoDecompress, findCompressedStreams, findCompressedStreamsAsync, createStreamScanner, estimateScanSeconds } from './detect.js';

export {
  rawInflate, zlibInflate, mszipDecompress, rawDeflate, zlibDeflate, gzipDeflate, mszipCompress,
  lzmaAloneDecompress, lzma2Decompress, xzDecompress, lzmaAloneCompress, xzCompress,
  bzip2Decompress, bzip2Compress, lz4FrameDecompress, lz4BlockDecompress, lz4FrameCompress, lz4BlockCompress,
  snappyDecompress, snappyFramedDecompress, snappyCompress, snappyFramedCompress, brotliDecompress,
  lzo1xDecompress, lzo1xCompress, lzfDecompress, lzfCompress, lzwDecompress, lzwCompress, lzssDecompress, lzssCompress,
  lznt1Decompress, lznt1Compress, xpressDecompress, xpressCompress, xpressHuffmanDecompress, xpressHuffmanCompress,
  aplibDecompress, aplibCompress, autoDecompress, findCompressedStreams, findCompressedStreamsAsync, createStreamScanner, estimateScanSeconds,
};

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------
function shiftError(e, off) {
  if (off && e instanceof CompressError && e.offset != null) {
    e.offset += off;
    e.message += ` (offsets in this message are relative to the start offset ${off})`;
  }
  return e;
}

function startOffset(v, len) {
  const off = Math.floor(num(v, 0));
  if (!(off >= 0) || off >= len) {
    throw new CompressError(`start offset ${v} is outside the input (${len} bytes)`, null, 'param');
  }
  return off;
}

function optSize(v) {
  if (v === undefined || v === null || String(v).trim() === '') return undefined;
  const n = Math.floor(num(v, -1));
  if (!(n >= 0)) throw new CompressError(`"Output size" must be a non-negative whole number (got "${v}")`, null, 'param');
  return n;
}

function describeInfo(info) {
  if (!info || typeof info !== 'object') return '';
  const parts = [];
  for (const [k, v] of Object.entries(info)) {
    if (v === null || v === undefined) continue;
    if (Array.isArray(v)) {
      if (v.length === 0) continue;
      if (typeof v[0] === 'object') parts.push(`${k}=${v.length}`);
      else parts.push(`${k}=${v.slice(0, 16).join(',')}${v.length > 16 ? ',...' : ''}`);
    } else if (typeof v === 'object') {
      const inner = Object.entries(v).filter(([, x]) => x !== null && x !== undefined && typeof x !== 'object').map(([a, b]) => `${a}:${b}`).join(' ');
      if (inner) parts.push(`${k}={${inner}}`);
    } else {
      parts.push(`${k}=${v}`);
    }
  }
  return parts.join(', ');
}

/** Notes shared by the auto op and per-format decoders (trailing data, early stop). */
function decodeNotes(r, inputLen, off) {
  const notes = [];
  const end = off + r.consumed;
  const trailing = inputLen - end;
  if (trailing > 0) notes.push(`Trailing data: ${trailing} bytes after the stream (from offset ${hexOff(end)}) were not decoded`);
  const st = r.info && r.info.stoppedAt;
  if (st) notes.push(`Stream end inferred: decoding stopped at offset ${hexOff(off + st.offset)} because ${st.reason}`);
  return notes;
}

/**
 * Decompression op body. A stream that decodes to nothing while input bytes remain
 * after it is reported as an error (e.g. input starting with 00 read as an LZMA2 or
 * LZNT1 end marker); a fully consumed stream may legitimately hold empty content.
 */
function decodeOp(fmtName, input, P, fn) {
  let off = 0;
  try {
    const maxOutput = limitFromMB(P.compressMaxOutputMB);
    const maxText = textLimitFromMB(P.compressMaxTextMB);
    const bytes = inputToBytes(input, P.compressInputFormat || 'auto');
    // Headerless formats: the compressed form of empty data is empty.
    if (bytes.length === 0 && /^(LZF|LZSS|aPLib) /.test(fmtName)) return bytesToOutput(new Uint8Array(0), P.compressOutputFormat || 'auto', 'application/octet-stream', maxText);
    if (bytes.length === 0) return `Error: ${fmtName}: empty input (paste compressed data as hex, Base64 or a data URL)`;
    off = startOffset(P.compressOffset, bytes.length);
    const sub = off ? bytes.subarray(off) : bytes;
    const r = fn(sub, { maxOutput });
    const trailing = sub.length - r.consumed;
    if (r.data.length === 0 && trailing > 0) {
      return `Error: ${fmtName}: decoded 0 bytes - the stream ended after ${r.consumed} of ${sub.length} input bytes (at offset ${hexOff(off + r.consumed)}). The input probably is not ${fmtName.replace(/ Decompress$/, '')} data, or starts at a different offset.`;
    }
    const data = bytesToOutput(r.data, P.compressOutputFormat || 'auto', 'application/octet-stream', maxText);
    if ((P.compressDecodeShow || 'data') === 'data') return data;
    const L = [fmtName, '='.repeat(fmtName.length)];
    L.push(`Offset:        ${hexOff(off)}`);
    L.push(`Compressed:    ${r.consumed} bytes`);
    L.push(`Decompressed:  ${r.data.length} bytes${r.data.length === 0 ? ' (the stream holds empty content)' : ''}`);
    const det = describeInfo(r.info);
    if (det) L.push(`Details:       ${det}`);
    for (const n of decodeNotes(r, bytes.length, off)) L.push(n);
    L.push('', data);
    return L.join('\n');
  } catch (e) {
    return errorText(fmtName, shiftError(e, off));
  }
}

/**
 * Compression op body. Input is read as UTF-8 text unless it is a data URL (the
 * pipeline's binary form) or Hex / Base64 is selected. Empty input is rejected by
 * every compressor, so no op produces a stream its decompressor refuses.
 */
function encodeOp(fmtName, input, P, fn) {
  try {
    const maxText = textLimitFromMB(P.compressMaxTextMB);
    const bytes = inputToBytes(input, P.compressPlainInputFormat || 'text');
    // Empty input is valid: every format has a valid (empty-content) stream.
    return bytesToOutput(fn(bytes), P.compressPackedFormat || 'hex', 'application/octet-stream', maxText);
  } catch (e) {
    return errorText(fmtName, e);
  }
}

// ---------------------------------------------------------------------------
// Decompress (auto) and Find compressed streams
// ---------------------------------------------------------------------------
function decompressAuto(input, P) {
  let off = 0;
  try {
    const maxOutput = limitFromMB(P.compressMaxOutputMB);
    const maxText = textLimitFromMB(P.compressMaxTextMB);
    const bytes = inputToBytes(input, P.compressInputFormat || 'auto');
    if (bytes.length === 0) return 'Error: Decompress (auto): empty input (paste compressed data as hex, Base64 or a data URL)';
    off = startOffset(P.compressOffset, bytes.length);
    const r = autoDecompress(bytes, { offset: off, maxOutput, verify: bool(P.compressVerify, true) });
    const data = bytesToOutput(r.data, P.compressOutputFormat || 'auto', 'application/octet-stream', maxText);
    if ((P.compressAutoOutput || 'report') === 'data') return data;
    const L = ['Decompress (auto)', '================='];
    L.push(`Format:        ${r.name} (${r.bySignature ? 'identified by signature' : 'no signature; decoded to plausible content'})`);
    L.push(`Offset:        ${hexOff(off)}`);
    L.push(`Compressed:    ${r.consumed} bytes`);
    L.push(`Decompressed:  ${r.data.length} bytes${r.data.length === 0 ? ' (the stream holds empty content)' : ''}`);
    const det = describeInfo(r.info);
    if (det) L.push(`Details:       ${det}`);
    for (const n of decodeNotes(r, bytes.length, off)) L.push(n);
    if (r.also && r.also.length) L.push(`Also decodes as: ${r.also.join(', ')}`);
    if (r.tried && r.tried.length) L.push(`Rejected:      ${r.tried.map((t) => `${t.name} (${t.error})`).join('; ')}`);
    L.push('', data);
    return L.join('\n');
  } catch (e) {
    return errorText('Decompress (auto)', e);
  }
}

function findStreams(input, P) {
  try {
    const maxOutput = limitFromMB(P.compressMaxOutputMB);
    const maxText = textLimitFromMB(P.compressMaxTextMB);
    const bytes = inputToBytes(input, P.compressInputFormat || 'auto');
    if (bytes.length === 0) return 'Error: Find Compressed Streams: empty input (paste a binary blob as hex, Base64 or a data URL)';
    const want = Math.floor(num(P.compressStreamIndex, 0));
    if (!(want >= 0)) return `Error: Find Compressed Streams: "Stream number" must be 0 or a positive whole number (got "${P.compressStreamIndex}")`;
    const raw = bool(P.compressScanRawDeflate, true);
    const minSize = Math.floor(num(P.compressScanMinSize, 64));
    if (!(minSize >= 1)) return `Error: Find Compressed Streams: "Min decompressed size" must be at least 1 (got "${P.compressScanMinSize}")`;
    const t0 = Date.now();
    const r = findCompressedStreams(bytes, { maxOutput, rawDeflate: raw, minSize, wantIndex: want });
    const ms = Date.now() - t0;
    if (want > 0) {
      const s = r.streams[want - 1];
      if (!s) return `Error: Find Compressed Streams: stream ${want} requested but ${r.streams.length} stream(s) were found`;
      if (!s.data) return `Error: Find Compressed Streams: stream ${want} (${s.name} at offset ${hexOff(s.offset)}) was not decompressed - it exceeds the output limit of ${fmtBytes(maxOutput)}`;
      return bytesToOutput(s.data, P.compressOutputFormat || 'auto', 'application/octet-stream', maxText);
    }
    const L = ['Compressed Streams', '=================='];
    L.push(`Input:   ${bytes.length} bytes scanned in ${(ms / 1000).toFixed(1)} s`);
    L.push(`Found:   ${r.streams.length} stream(s)${raw ? '' : ' (raw DEFLATE scanning off)'}`);
    L.push('');
    if (r.streams.length) {
      L.push('  #  Offset              Format                         Compressed   Decompressed  Confirmed by');
      for (const s of r.streams) {
        const offs = `${s.offset} (0x${s.offset.toString(16)})`;
        L.push(`${String(s.index).padStart(3)}  ${offs.padEnd(18)}  ${s.name.padEnd(30)} ${String(s.compressedSize ?? '-').padStart(10)}   ${(s.limitHit ? 'over limit' : String(s.decompressedSize)).padStart(12)}  ${s.verifiedBy || '-'}`);
      }
      L.push('', 'Set "Stream number" to N to output the decompressed bytes of stream N.');
      if (r.streams.some((s) => s.verifiedBy === 'heuristic')) L.push('Raw DEFLATE and MSZIP have no checksum: those hits passed size and content tests but can still be coincidences.');
    }
    for (const w of r.warnings) L.push(`Warning: ${w}`);
    return L.join('\n');
  } catch (e) {
    return errorText('Find Compressed Streams', e);
  }
}

// ---------------------------------------------------------------------------
// Per-format implementations (named parameters)
// ---------------------------------------------------------------------------
const verifyOf = (P) => bool(P.compressVerify, true);
const D = (name, fn) => (input, P) => decodeOp(name, input, P, (b, o) => fn(b, o, P));
const E = (name, fn) => (input, P) => encodeOp(name, input, P, (b) => fn(b, P));
const level = (P, lo = 0, hi = 9) => {
  const l = Math.floor(num(P.compressLevel, 6));
  if (!(l >= lo && l <= hi)) throw new CompressError(`"Level" must be ${lo}-${hi} (got "${P.compressLevel}")`, null, 'param');
  return l;
};

const LZ4_MAGIC = (b) => b.length >= 4 && ((b[0] === 0x04 && b[1] === 0x22 && b[2] === 0x4d && b[3] === 0x18) || (b[0] === 0x02 && b[1] === 0x21 && b[2] === 0x4c && b[3] === 0x18) || ((b[0] & 0xf0) === 0x50 && b[1] === 0x2a && b[2] === 0x4d && b[3] === 0x18));
const LZ4_PREFIX = [0x04, 0x22, 0x4d, 0x18];

function lzssOpts(P) {
  const preset = P.compressLzssPreset || 'okumura';
  const ip = P.compressLzssInitPos;
  return {
    preset,
    windowBits: Math.floor(num(P.compressLzssWindowBits, 12)), lengthBits: Math.floor(num(P.compressLzssLengthBits, 4)), threshold: Math.floor(num(P.compressLzssThreshold, 2)),
    fill: Math.floor(num(P.compressLzssFill, 0x20)), initPos: ip === undefined || ip === null || String(ip).trim() === '' ? null : Math.floor(num(ip, 0)),
    flagOrder: P.compressLzssFlagOrder || 'lsb', literalBit: Math.floor(num(P.compressLzssLiteralBit, 1)), offsetMode: P.compressLzssOffsetMode || 'absolute',
    layout: P.compressLzssLayout || (preset === 'custom' ? 'be' : 'okumura'),
  };
}
const lzwOpts = (P) => ({
  variant: P.compressLzwVariant || 'compress', maxBits: Math.floor(num(P.compressLzwMaxBits, 16)), minCodeSize: Math.floor(num(P.compressLzwMinCodeSize, 8)),
  earlyChange: bool(P.compressLzwEarlyChange, true) ? 1 : 0, gifSubBlocks: bool(P.compressLzwGifSubBlocks, false),
});

const IMPL = {
  decompress_auto: decompressAuto,
  find_compressed_streams: findStreams,
  raw_inflate: D('Raw Inflate', (b, o) => rawInflate(b, o)),
  zlib_inflate: D('Zlib Inflate', (b, o, P) => zlibInflate(b, { ...o, verify: verifyOf(P) })),
  mszip_decompress: D('MSZIP Decompress', (b, o) => mszipDecompress(b, o)),
  lzma_decompress: D('LZMA Decompress', (b, o) => lzmaAloneDecompress(b, o)),
  lzma2_raw_decompress: D('LZMA2 Raw Decompress', (b, o) => lzma2Decompress(b, o)),
  xz_decompress: D('XZ Decompress', (b, o, P) => xzDecompress(b, { ...o, verify: verifyOf(P) })),
  bzip2_decompress: D('Bzip2 Decompress', (b, o, P) => bzip2Decompress(b, { ...o, verify: verifyOf(P) })),
  lz4_decompress: D('LZ4 Decompress', (b, o, P) => {
    const m = P.compressLz4Mode || 'auto';
    if (m === 'auto' && !LZ4_MAGIC(b) && b.length < 4 && LZ4_PREFIX.slice(0, b.length).every((x, i) => b[i] === x)) {
      throw new CompressError(`truncated LZ4 frame header: ${b.length} byte(s), a frame needs at least 7`, b.length);
    }
    if (m === 'frame' || (m === 'auto' && LZ4_MAGIC(b))) return lz4FrameDecompress(b, { ...o, verify: verifyOf(P) });
    return lz4BlockDecompress(b, { ...o, outputSize: optSize(P.compressOutputSize) });
  }),
  snappy_decompress: D('Snappy Decompress', (b, o, P) => {
    const m = P.compressSnappyMode || 'auto';
    const isFramed = b.length >= 10 && b[0] === 0xff && b[1] === 6 && b[4] === 0x73 && b[5] === 0x4e;
    if (m === 'framed' || (m === 'auto' && isFramed)) return snappyFramedDecompress(b, { ...o, verify: verifyOf(P) });
    return snappyDecompress(b, o);
  }),
  brotli_decompress: D('Brotli Decompress', (b, o) => brotliDecompress(b, o)),
  lzo1x_decompress: D('LZO1X Decompress', (b, o, P) => lzo1xDecompress(b, { ...o, outputSize: optSize(P.compressOutputSize) })),
  lzf_decompress: D('LZF Decompress', (b, o, P) => lzfDecompress(b, { ...o, outputSize: optSize(P.compressOutputSize) })),
  xpress_decompress: D('XPRESS Decompress', (b, o, P) => xpressDecompress(b, { ...o, outputSize: optSize(P.compressOutputSize) })),
  xpress_huffman_decompress: D('XPRESS Huffman Decompress', (b, o, P) => xpressHuffmanDecompress(b, { ...o, outputSize: optSize(P.compressOutputSize) })),
  lznt1_decompress: D('LZNT1 Decompress', (b, o) => lznt1Decompress(b, o)),
  aplib_decompress: D('aPLib Decompress', (b, o, P) => aplibDecompress(b, { ...o, verify: verifyOf(P) })),
  lzw_decompress: D('LZW Decompress', (b, o, P) => lzwDecompress(b, { ...o, ...lzwOpts(P) })),
  lzss_decompress: D('LZSS Decompress', (b, o, P) => lzssDecompress(b, { ...o, ...lzssOpts(P), outputSize: optSize(P.compressOutputSize) })),

  raw_deflate: E('Raw Deflate', (b, P) => rawDeflate(b, { level: level(P) })),
  zlib_deflate: E('Zlib Deflate', (b, P) => zlibDeflate(b, { level: level(P) })),
  gzip_deflate: E('Gzip Compress (level)', (b, P) => gzipDeflate(b, { level: level(P) })),
  mszip_compress: E('MSZIP Compress', (b, P) => mszipCompress(b, { level: level(P) })),
  lzma_compress: E('LZMA Compress', (b, P) => lzmaAloneCompress(b, { level: level(P) })),
  xz_compress: E('XZ Compress', (b, P) => xzCompress(b, { level: level(P), check: P.compressXzCheck || 'crc64' })),
  bzip2_compress: E('Bzip2 Compress', (b, P) => bzip2Compress(b, { level: level(P, 1, 9) })),
  lz4_compress: E('LZ4 Compress', (b, P) => ((P.compressLz4Mode || 'frame') === 'block' ? lz4BlockCompress(b) : lz4FrameCompress(b, { blockSize: P.compressLz4BlockSize || '4MB' }))),
  snappy_compress: E('Snappy Compress', (b, P) => ((P.compressSnappyMode || 'raw') === 'framed' ? snappyFramedCompress(b) : snappyCompress(b))),
  lzo1x_compress: E('LZO1X Compress', (b) => lzo1xCompress(b)),
  lzf_compress: E('LZF Compress', (b) => lzfCompress(b)),
  lznt1_compress: E('LZNT1 Compress', (b) => lznt1Compress(b)),
  xpress_compress: E('XPRESS Compress', (b) => xpressCompress(b)),
  xpress_huffman_compress: E('XPRESS Huffman Compress', (b) => xpressHuffmanCompress(b)),
  aplib_compress: E('aPLib Compress', (b, P) => aplibCompress(b, { header: bool(P.compressAplibHeader, false) })),
  lzw_compress: E('LZW Compress', (b, P) => lzwCompress(b, lzwOpts(P))),
  lzss_compress: E('LZSS Compress', (b, P) => lzssCompress(b, lzssOpts(P))),
};

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------
const DEC = ['compressInputFormat', 'compressOffset', 'compressMaxOutputMB', 'compressOutputFormat', 'compressDecodeShow', 'compressMaxTextMB'];
const ENC_IN = ['compressPlainInputFormat'];
const ENC_OUT = ['compressPackedFormat', 'compressMaxTextMB'];
const ENC_LVL = [...ENC_IN, 'compressLevel', ...ENC_OUT];
const ENC = [...ENC_IN, ...ENC_OUT];
const LZSS_P = ['compressLzssPreset', 'compressLzssWindowBits', 'compressLzssLengthBits', 'compressLzssThreshold', 'compressLzssFill', 'compressLzssInitPos', 'compressLzssFlagOrder', 'compressLzssLiteralBit', 'compressLzssOffsetMode', 'compressLzssLayout'];
const LZW_D = ['compressLzwVariant', 'compressLzwMinCodeSize', 'compressLzwEarlyChange', 'compressLzwGifSubBlocks'];

const PARAM_LISTS = {
  decompress_auto: ['compressInputFormat', 'compressOffset', 'compressMaxOutputMB', 'compressOutputFormat', 'compressAutoOutput', 'compressVerify', 'compressMaxTextMB'],
  find_compressed_streams: ['compressInputFormat', 'compressStreamIndex', 'compressScanRawDeflate', 'compressScanMinSize', 'compressMaxOutputMB', 'compressOutputFormat', 'compressMaxTextMB'],
  raw_inflate: DEC, raw_deflate: ENC_LVL,
  zlib_inflate: [...DEC, 'compressVerify'], zlib_deflate: ENC_LVL, gzip_deflate: ENC_LVL,
  mszip_decompress: DEC, mszip_compress: ENC_LVL,
  lzma_decompress: DEC, lzma_compress: ENC_LVL, lzma2_raw_decompress: DEC,
  xz_decompress: [...DEC, 'compressVerify'], xz_compress: [...ENC_IN, 'compressLevel', 'compressXzCheck', ...ENC_OUT],
  bzip2_decompress: [...DEC, 'compressVerify'], bzip2_compress: ENC_LVL,
  lz4_decompress: [...DEC, 'compressLz4Mode', 'compressOutputSize', 'compressVerify'], lz4_compress: [...ENC_IN, 'compressLz4Mode', 'compressLz4BlockSize', ...ENC_OUT],
  snappy_decompress: [...DEC, 'compressSnappyMode', 'compressVerify'], snappy_compress: [...ENC_IN, 'compressSnappyMode', ...ENC_OUT],
  brotli_decompress: DEC,
  lzo1x_decompress: [...DEC, 'compressOutputSize'], lzo1x_compress: ENC,
  lzf_decompress: [...DEC, 'compressOutputSize'], lzf_compress: ENC,
  lzw_decompress: [...DEC, ...LZW_D], lzw_compress: [...ENC_IN, 'compressLzwVariant', 'compressLzwMaxBits', 'compressLzwMinCodeSize', 'compressLzwEarlyChange', 'compressLzwGifSubBlocks', ...ENC_OUT],
  lzss_decompress: [...DEC, ...LZSS_P, 'compressOutputSize'], lzss_compress: [...ENC_IN, ...LZSS_P, ...ENC_OUT],
  lznt1_decompress: DEC, lznt1_compress: ENC,
  xpress_decompress: [...DEC, 'compressOutputSize'], xpress_compress: ENC,
  xpress_huffman_decompress: [...DEC, 'compressOutputSize'], xpress_huffman_compress: ENC,
  aplib_decompress: [...DEC, 'compressVerify'], aplib_compress: [...ENC_IN, 'compressAplibHeader', ...ENC_OUT],
};

const NAMES = {
  decompress_auto: 'Decompress (auto)', find_compressed_streams: 'Find Compressed Streams', raw_inflate: 'Raw Inflate', raw_deflate: 'Raw Deflate',
  zlib_inflate: 'Zlib Inflate', zlib_deflate: 'Zlib Deflate', gzip_deflate: 'Gzip Compress (level)', mszip_decompress: 'MSZIP Decompress', mszip_compress: 'MSZIP Compress',
  lzma_decompress: 'LZMA Decompress', lzma_compress: 'LZMA Compress', lzma2_raw_decompress: 'LZMA2 Raw Decompress', xz_decompress: 'XZ Decompress', xz_compress: 'XZ Compress',
  bzip2_decompress: 'Bzip2 Decompress', bzip2_compress: 'Bzip2 Compress', lz4_decompress: 'LZ4 Decompress', lz4_compress: 'LZ4 Compress',
  snappy_decompress: 'Snappy Decompress', snappy_compress: 'Snappy Compress', brotli_decompress: 'Brotli Decompress',
  lzo1x_decompress: 'LZO1X Decompress', lzo1x_compress: 'LZO1X Compress', lzf_decompress: 'LZF Decompress', lzf_compress: 'LZF Compress',
  lzw_decompress: 'LZW Decompress', lzw_compress: 'LZW Compress', lzss_decompress: 'LZSS Decompress', lzss_compress: 'LZSS Compress',
  lznt1_decompress: 'LZNT1 Decompress', lznt1_compress: 'LZNT1 Compress', xpress_decompress: 'XPRESS Decompress', xpress_compress: 'XPRESS Compress',
  xpress_huffman_decompress: 'XPRESS Huffman Decompress', xpress_huffman_compress: 'XPRESS Huffman Compress', aplib_decompress: 'aPLib Decompress', aplib_compress: 'aPLib Compress',
};

/** Positional catalogue function: func(input, p1, p2, ...) in the order of `params`. */
function positional(id) {
  const params = PARAM_LISTS[id];
  const impl = IMPL[id];
  return (input, ...args) => {
    const P = {};
    params.forEach((name, i) => { P[name] = args[i]; });
    return impl(input, P);
  };
}

/** Named call for code and tests: runOp(id, input, { compressLevel: 9, ... }). */
export function runOp(id, input, named = {}) {
  if (!IMPL[id]) return `Error: unknown compression op "${id}"`;
  const P = {};
  for (const name of PARAM_LISTS[id]) P[name] = named[name] !== undefined ? named[name] : PARAMS[name].default;
  return IMPL[id](input, P);
}

export const OPS = Object.keys(PARAM_LISTS).map((id) => ({
  id, name: NAMES[id], type: 'compression', category: 'compression', func: positional(id), params: PARAM_LISTS[id],
}));

const sel = (label, description, options, def) => ({ type: 'select', label, description, options: options.map(([value, l]) => ({ value, label: l })), default: def });

export const PARAMS = {
  compressInputFormat: sel('Input format', 'How to read compressed input: auto detects data URL, hex or Base64 (else UTF-8 text)', [['auto', 'Auto'], ['text', 'Text (UTF-8)'], ['hex', 'Hex'], ['base64', 'Base64']], 'auto'),
  compressPlainInputFormat: sel('Input format', 'Data to compress: UTF-8 text (a data URL is taken as its bytes), or hex / Base64 when selected', [['text', 'Text (UTF-8)'], ['hex', 'Hex'], ['base64', 'Base64']], 'text'),
  compressOutputFormat: sel('Output format', 'Decompressed bytes as text when clean UTF-8 (auto), or always as text, hex, Base64, data URL or Latin-1', [['auto', 'Auto'], ['text', 'Text (UTF-8)'], ['hex', 'Hex'], ['base64', 'Base64'], ['dataurl', 'Data URL'], ['latin1', 'Latin-1']], 'auto'),
  compressPackedFormat: sel('Output format', 'Encoding of the compressed bytes', [['hex', 'Hex'], ['base64', 'Base64'], ['dataurl', 'Data URL'], ['latin1', 'Latin-1']], 'hex'),
  compressMaxOutputMB: { type: 'number', label: 'Max output (MB)', description: 'Largest decompressed size (checked while decoding); empty = Auto (the memory budget of this device). Expansion over 1000:1 asks before continuing', default: '', placeholder: 'Auto', min: 0.000001 },
  compressMaxTextMB: { type: 'number', label: 'Max text output (MB)', description: 'Show a summary instead of the data when the text result (hex, Base64, text) would be larger than this; Data URL output is exempt', default: 64, min: 1 },
  compressDecodeShow: sel('Show', 'Decompressed data only, or a report (format details, compressed size, trailing data) followed by the data', [['data', 'Data only'], ['report', 'Report + data']], 'data'),
  compressOffset: { type: 'number', label: 'Start offset', description: 'Byte offset where the compressed data starts (decimal or 0x hex)', default: 0, min: 0 },
  compressLevel: { type: 'number', label: 'Level', description: 'Compression level 0-9 (bzip2 1-9)', default: 6, min: 0, max: 9 },
  compressVerify: { type: 'boolean', label: 'Verify checksums', description: 'Fail when a stored checksum does not match the decompressed data', default: true },
  compressOutputSize: { type: 'number', label: 'Output size', description: 'Expected decompressed size for formats without an end marker; empty decodes all input', default: '', placeholder: 'optional' },
  compressAutoOutput: sel('Show', 'Report with format details followed by the data, or the decompressed data only', [['report', 'Report + data'], ['data', 'Data only']], 'report'),
  compressStreamIndex: { type: 'number', label: 'Stream number', description: '0 lists all streams; N outputs the decompressed bytes of stream N', default: 0, min: 0 },
  compressScanRawDeflate: { type: 'boolean', label: 'Scan raw DEFLATE', description: 'Also try headerless DEFLATE at every offset (about 2-4 MB/s instead of 5-10 MB/s; a 50 MB file takes 10-25 s)', default: true },
  compressScanMinSize: { type: 'number', label: 'Min decompressed size', description: 'Ignore checksum-less candidates (raw DEFLATE, MSZIP, LZMA, .Z) that decompress to fewer bytes', default: 64, min: 1 },
  compressXzCheck: sel('Integrity check', 'Check stored in each XZ block', [['crc64', 'CRC64'], ['crc32', 'CRC32'], ['sha256', 'SHA-256'], ['none', 'None']], 'crc64'),
  compressLz4Mode: sel('LZ4 format', 'Frame format (magic 04 22 4D 18) or a raw block; auto picks by signature', [['auto', 'Auto'], ['frame', 'Frame'], ['block', 'Raw block']], 'auto'),
  compressLz4BlockSize: sel('Block size', 'Maximum LZ4 frame block size', [['64KB', '64 KB'], ['256KB', '256 KB'], ['1MB', '1 MB'], ['4MB', '4 MB']], '4MB'),
  compressSnappyMode: sel('Snappy format', 'Raw Snappy or the framing format (stream identifier + CRC-32C chunks)', [['auto', 'Auto'], ['raw', 'Raw'], ['framed', 'Framed']], 'auto'),
  compressLzwVariant: sel('LZW variant', 'compress(1) .Z, GIF (LSB), TIFF (MSB, early change) or PDF LZWDecode', [['compress', 'Unix compress (.Z)'], ['gif', 'GIF'], ['tiff', 'TIFF'], ['pdf', 'PDF']], 'compress'),
  compressLzwMaxBits: { type: 'number', label: 'Max code bits', description: 'compress(1) maximum code width 9-16. Use 12-16 for other tools: macOS uncompress and gzip refuse .Z files below 12 bits', default: 16, min: 9, max: 16 },
  compressLzwMinCodeSize: { type: 'number', label: 'GIF min code size', description: 'GIF LZW minimum code size 2-8 (ignored when sub-blocks carry it)', default: 8, min: 2, max: 11 },
  compressLzwEarlyChange: { type: 'boolean', label: 'Early change', description: 'PDF EarlyChange / TIFF: widen codes one code early', default: true },
  compressLzwGifSubBlocks: { type: 'boolean', label: 'GIF sub-blocks', description: 'Data is GIF image data: min code size byte then length-prefixed sub-blocks', default: false },
  compressLzssPreset: sel('LZSS preset', 'Okumura LZSS.C, Nintendo LZ10 / LZ11, or custom parameters below', [['okumura', 'Okumura (LZSS.C)'], ['lz10', 'Nintendo LZ10'], ['lz11', 'Nintendo LZ11'], ['custom', 'Custom']], 'okumura'),
  compressLzssWindowBits: { type: 'number', label: 'Window bits', description: 'Custom: bits of the offset field (window size 2^bits)', default: 12, min: 1, max: 15 },
  compressLzssLengthBits: { type: 'number', label: 'Length bits', description: 'Custom: bits of the length field', default: 4, min: 1, max: 15 },
  compressLzssThreshold: { type: 'number', label: 'Threshold', description: 'Custom: longest match stored as literals (min match = threshold + 1)', default: 2, min: 0, max: 16 },
  compressLzssFill: { type: 'number', label: 'Window fill byte', description: 'Custom: initial window content (0x20 Okumura, 0 common)', default: 32, min: 0, max: 255 },
  compressLzssInitPos: { type: 'number', label: 'Initial position', description: 'Custom: starting ring position; empty = window size - max match', default: '', placeholder: 'N - F' },
  compressLzssFlagOrder: sel('Flag bit order', 'Custom: flag byte read from bit 0 (lsb) or bit 7 (msb)', [['lsb', 'LSB first'], ['msb', 'MSB first']], 'lsb'),
  compressLzssLiteralBit: sel('Literal flag', 'Custom: flag value that marks a literal', [['1', '1 = literal'], ['0', '0 = literal']], '1'),
  compressLzssOffsetMode: sel('Offset mode', 'Custom: offsets are ring buffer positions or backward distances', [['absolute', 'Ring position'], ['relative', 'Distance back']], 'absolute'),
  compressLzssLayout: sel('Token layout', 'Custom: 2-byte token packing (Okumura split, big-endian or little-endian offset:length)', [['okumura', 'Okumura'], ['be', 'Big-endian'], ['le', 'Little-endian']], 'be'),
  compressAplibHeader: { type: 'boolean', label: 'AP32 header', description: 'Prefix the safe AP32 header with sizes and CRC32 values', default: false },
};
