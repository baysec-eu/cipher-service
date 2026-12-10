// Format-anomaly, enhancement and audio-decode steganography tooling.
//
// This module covers the remaining stego tool-chain that is NOT handled by the
// LSB/bit-plane extractors, the pixel filters (stegFilters.js) or the classic
// detectors (steganalysis.js):
//
//   chunk_inspect           - PNG / JPEG / GIF structural parser with per-chunk
//                             CRC-32 validation, trailing-data + embedded-text dump
//   png_fix_dimensions      - recover the true IHDR width/height by brute-forcing
//                             them against the stored (unchanged) IHDR CRC-32
//   riff_wav_inspect        - RIFF / WAV chunk lister + appended-data report
//   image_enhance           - viewable enhancement filters (high-pass residual,
//                             histogram equalization, contrast stretch, gamma)
//   ela                     - Error Level Analysis (DCT re-quantization residual
//                             approximation; full JPEG-recompress ELA needs canvas)
//   whitespace_stego_encode - hide bits in trailing space/tab whitespace (SNOW-style)
//   whitespace_stego_decode - decode trailing-whitespace bit stego and SNOW raw
//   dtmf_decode             - Goertzel filter-bank DTMF digit recovery from a WAV
//   morse_audio_decode      - tone on/off envelope -> Morse -> text from a WAV
//
// Everything is pure JS (no DOM, no canvas): carriers arrive as "SIMG1:" raw-RGBA
// or "SWAV1:" WAV text containers, or as raw file bytes in hex / base64. Outputs
// are strings (reports, or a viewable "SIMG1:" carrier / PNG data-URL). These ops
// are analysis/transform helpers and never throw: on bad input they return a clear
// "Error: ..." string so a recipe is never crashed by a malformed carrier.

import pako from 'pako';
import {
  decodeImageCarrier,
  encodeImageCarrier,
  decodeAudioCarrier
} from './mediaOps.js';
import { trimEndNul, trimEndSet, trimEndWhitespace } from '../util/trimEnd.js';

const encoderUtf8 = new TextEncoder();
const decoderUtf8 = new TextDecoder('utf-8', { fatal: false });
const decoderLatin1 = new TextDecoder('latin1');

// ---------------------------------------------------------------------------
// CRC-32 (ISO 3309 / PNG / zlib: poly 0xEDB88320, init+final 0xFFFFFFFF)
// ---------------------------------------------------------------------------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes, start = 0, end = bytes.length) {
  let c = 0xFFFFFFFF;
  for (let i = start; i < end; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

// ---------------------------------------------------------------------------
// Byte-input helpers (hex / base64 / data-URL / SWAV1 carrier)
// ---------------------------------------------------------------------------
function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/\s+/g, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error('not valid hex (need an even run of 0-9a-f digits)');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

/**
 * Turn a text input into raw file bytes. Accepts an "SWAV1:" WAV carrier, a
 * data-URL, hex, or base64. `fmt` forces hex/base64; 'auto' detects.
 */
function toBytes(input, fmt) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new Error('empty input (supply file bytes as hex / base64, or an SWAV1 carrier)');
  }
  let s = input.trim();
  if (s.startsWith('SWAV1:')) {
    return new Uint8Array(decodeAudioCarrier(s));
  }
  if (s.startsWith('SIMG1:')) {
    throw new Error('"SIMG1:" is a raw-RGBA carrier, not an encoded file. This op needs real PNG/JPEG/GIF/WAV bytes (hex / base64).');
  }
  const dm = /^data:[^,]*,(.*)$/s.exec(s);
  if (dm) s = dm[1];
  s = s.replace(/\s+/g, '');
  const looksHex = /^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0;
  if (fmt === 'hex' || (fmt === 'auto' && looksHex)) {
    return hexToBytes(s);
  }
  try {
    return base64ToBytes(s);
  } catch (e) {
    if (looksHex) return hexToBytes(s);
    throw new Error('could not read input as base64 or hex');
  }
}

function hex(bytes, start = 0, end = bytes.length) {
  let s = '';
  for (let i = start; i < end; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function asciiPreview(bytes, max = 48) {
  let s = '';
  for (let i = 0; i < Math.min(bytes.length, max); i++) {
    const b = bytes[i];
    s += (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.';
  }
  if (bytes.length > max) s += '...';
  return s;
}

function u32be(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

// ===========================================================================
// 1) chunk_inspect - PNG / JPEG / GIF structural inspector
// ===========================================================================
const PNG_SIG = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const PNG_KNOWN = new Set([
  'IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB',
  'tEXt', 'zTXt', 'iTXt', 'bKGD', 'hIST', 'pHYs', 'sPLT', 'tIME', 'eXIf', 'acTL', 'fcTL', 'fdAT'
]);

function inflateMaybe(bytes) {
  try {
    return decoderLatin1.decode(pako.inflate(bytes));
  } catch (e) {
    try { return decoderLatin1.decode(pako.inflateRaw(bytes)); } catch (e2) { return null; }
  }
}

function inspectPNG(b) {
  const lines = ['Format: PNG', `Total size: ${b.length} bytes`, ''];
  let off = 8;
  let sawIEND = false;
  let iendEnd = -1;
  let badCrc = 0;
  const texts = [];
  while (off + 8 <= b.length) {
    const len = u32be(b, off);
    const type = decoderLatin1.decode(b.subarray(off + 4, off + 8));
    const dataStart = off + 8;
    const crcStart = dataStart + len;
    if (crcStart + 4 > b.length) {
      lines.push(`@${off}  ${type}  length=${len}  TRUNCATED (declared length runs past EOF)`);
      break;
    }
    const stored = u32be(b, crcStart);
    const computed = crc32(b, off + 4, crcStart);
    const crcOk = stored === computed;
    if (!crcOk) badCrc++;
    const known = /^[a-zA-Z]{4}$/.test(type) && PNG_KNOWN.has(type);
    const flags = [];
    if (!crcOk) flags.push(`BAD CRC (stored ${stored.toString(16).padStart(8, '0')}, computed ${computed.toString(16).padStart(8, '0')})`);
    if (!known) flags.push('UNKNOWN/SUSPICIOUS chunk type');
    lines.push(`@${off}  ${type}  length=${len}  crc=${stored.toString(16).padStart(8, '0')}${crcOk ? ' OK' : ''}${flags.length ? '  <= ' + flags.join('; ') : ''}`);

    if (type === 'IHDR' && len >= 13) {
      const w = u32be(b, dataStart);
      const h = u32be(b, dataStart + 4);
      lines.push(`        IHDR: ${w}x${h}, bitDepth=${b[dataStart + 8]}, colorType=${b[dataStart + 9]}, interlace=${b[dataStart + 12]}`);
    }
    if (type === 'tEXt') {
      const nul = b.indexOf(0, dataStart);
      if (nul > 0 && nul < crcStart) {
        const key = decoderLatin1.decode(b.subarray(dataStart, nul));
        const val = decoderLatin1.decode(b.subarray(nul + 1, crcStart));
        texts.push(`tEXt  ${key} = ${val}`);
      }
    } else if (type === 'zTXt') {
      const nul = b.indexOf(0, dataStart);
      if (nul > 0 && nul < crcStart) {
        const key = decoderLatin1.decode(b.subarray(dataStart, nul));
        const comp = b.subarray(nul + 2, crcStart); // skip 1-byte compression method
        const txt = inflateMaybe(comp);
        texts.push(`zTXt  ${key} = ${txt == null ? '<could not inflate>' : txt}`);
      }
    } else if (type === 'iTXt') {
      let p = b.indexOf(0, dataStart);
      if (p > 0 && p + 2 < crcStart) {
        const key = decoderLatin1.decode(b.subarray(dataStart, p));
        const compFlag = b[p + 1];
        p += 3; // compression flag + method
        const langEnd = b.indexOf(0, p); p = langEnd + 1;
        const transEnd = b.indexOf(0, p); p = transEnd + 1;
        const rest = b.subarray(p, crcStart);
        const txt = compFlag === 1 ? inflateMaybe(rest) : decoderUtf8.decode(rest);
        texts.push(`iTXt  ${key} = ${txt == null ? '<could not inflate>' : txt}`);
      }
    } else if (type === 'eXIf') {
      texts.push(`eXIf  ${len} bytes of embedded EXIF (use exif_extract)`);
    }

    off = crcStart + 4;
    if (type === 'IEND') { sawIEND = true; iendEnd = off; break; }
  }

  lines.push('');
  if (sawIEND && iendEnd < b.length) {
    const trailing = b.length - iendEnd;
    lines.push(`TRAILING DATA: ${trailing} bytes after IEND (classic hiding spot)`);
    lines.push(`  hex[0..32]: ${hex(b, iendEnd, Math.min(b.length, iendEnd + 32))}`);
    lines.push(`  ascii     : ${asciiPreview(b.subarray(iendEnd))}`);
  } else if (sawIEND) {
    lines.push('Trailing data after IEND: none');
  } else {
    lines.push('WARNING: no IEND chunk reached (image may be truncated or carry an unterminated stream)');
  }
  if (badCrc) lines.push(`CRC anomalies: ${badCrc} chunk(s) with an invalid CRC-32`);
  if (texts.length) lines.push('', 'Embedded text chunks:', ...texts.map((t) => '  ' + t));
  return lines.join('\n');
}

function inspectJPEG(b) {
  const lines = ['Format: JPEG', `Total size: ${b.length} bytes`, ''];
  const NAMES = {
    0xC0: 'SOF0 (baseline DCT)', 0xC1: 'SOF1', 0xC2: 'SOF2 (progressive)', 0xC3: 'SOF3',
    0xC4: 'DHT (Huffman table)', 0xC5: 'SOF5', 0xC6: 'SOF6', 0xC7: 'SOF7',
    0xC9: 'SOF9', 0xCA: 'SOF10', 0xCB: 'SOF11', 0xCC: 'DAC', 0xCD: 'SOF13', 0xCE: 'SOF14', 0xCF: 'SOF15',
    0xD8: 'SOI', 0xD9: 'EOI', 0xDA: 'SOS (scan)', 0xDB: 'DQT (quant table)', 0xDC: 'DNL',
    0xDD: 'DRI', 0xFE: 'COM (comment)'
  };
  let off = 2; // after SOI FFD8
  let eoiEnd = -1;
  while (off + 1 < b.length) {
    if (b[off] !== 0xFF) { off++; continue; }
    let marker = b[off + 1];
    while (marker === 0xFF && off + 2 < b.length) { off++; marker = b[off + 1]; }
    const mOff = off;
    off += 2;
    if (marker === 0xD9) { lines.push(`@${mOff}  FFD9  EOI`); eoiEnd = off; break; }
    if (marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      lines.push(`@${mOff}  FF${marker.toString(16).padStart(2, '0').toUpperCase()}  ${marker === 0x01 ? 'TEM' : 'RST' + (marker - 0xD0)} (standalone)`);
      continue;
    }
    if (off + 2 > b.length) break;
    const segLen = (b[off] << 8) | b[off + 1];
    let label = NAMES[marker];
    if (marker >= 0xE0 && marker <= 0xEF) {
      let id = '';
      const idEnd = Math.min(b.indexOf(0, off + 2), off + 2 + 16);
      if (idEnd > off + 2) id = decoderLatin1.decode(b.subarray(off + 2, idEnd));
      label = `APP${marker - 0xE0}${id ? ' (' + id + ')' : ''}`;
    }
    lines.push(`@${mOff}  FF${marker.toString(16).padStart(2, '0').toUpperCase()}  ${label || 'marker'}  length=${segLen}`);
    if (marker === 0xFE && segLen > 2) {
      lines.push(`        COM: ${asciiPreview(b.subarray(off + 2, off + segLen), 120)}`);
    }
    if (marker >= 0xC0 && marker <= 0xC3 && segLen >= 7) {
      const h = (b[off + 3] << 8) | b[off + 4];
      const w = (b[off + 5] << 8) | b[off + 6];
      lines.push(`        ${w}x${h}, ${b[off + 7]} component(s)`);
    }
    if (marker === 0xDA) {
      // SOS: entropy data follows until the next real marker
      let p = off + segLen;
      while (p + 1 < b.length) {
        if (b[p] === 0xFF && b[p + 1] !== 0x00 && !(b[p + 1] >= 0xD0 && b[p + 1] <= 0xD7)) break;
        p++;
      }
      lines.push(`        scan data: ${p - (off + segLen)} bytes`);
      off = p;
      continue;
    }
    off += segLen;
  }
  lines.push('');
  if (eoiEnd >= 0 && eoiEnd < b.length) {
    const trailing = b.length - eoiEnd;
    lines.push(`TRAILING DATA: ${trailing} bytes after EOI (FFD9) (classic hiding spot)`);
    lines.push(`  hex[0..32]: ${hex(b, eoiEnd, Math.min(b.length, eoiEnd + 32))}`);
    lines.push(`  ascii     : ${asciiPreview(b.subarray(eoiEnd))}`);
  } else if (eoiEnd >= 0) {
    lines.push('Trailing data after EOI: none');
  } else {
    lines.push('WARNING: no EOI (FFD9) marker found (truncated or data hidden past a missing end marker)');
  }
  return lines.join('\n');
}

function inspectGIF(b) {
  const lines = [`Format: GIF (${decoderLatin1.decode(b.subarray(0, 6))})`, `Total size: ${b.length} bytes`, ''];
  const w = b[6] | (b[7] << 8);
  const h = b[8] | (b[9] << 8);
  const packed = b[10];
  const gctFlag = (packed & 0x80) !== 0;
  const gctSize = gctFlag ? 3 * (1 << ((packed & 0x07) + 1)) : 0;
  lines.push(`Logical screen: ${w}x${h}, global color table: ${gctFlag ? gctSize + ' bytes' : 'none'}`);
  let off = 13 + gctSize;
  let sawTrailer = false;
  let trailerEnd = -1;
  const skipSubBlocks = (p) => {
    while (p < b.length && b[p] !== 0) p += 1 + b[p];
    return p + 1;
  };
  let frames = 0;
  while (off < b.length) {
    const sep = b[off];
    if (sep === 0x3B) { lines.push(`@${off}  3B  Trailer`); sawTrailer = true; trailerEnd = off + 1; break; }
    if (sep === 0x2C) {
      frames++;
      const iw = b[off + 5] | (b[off + 6] << 8);
      const ih = b[off + 7] | (b[off + 8] << 8);
      const ipacked = b[off + 9];
      const lctSize = (ipacked & 0x80) ? 3 * (1 << ((ipacked & 0x07) + 1)) : 0;
      lines.push(`@${off}  2C  Image Descriptor (${iw}x${ih}), local color table: ${lctSize ? lctSize + ' bytes' : 'none'}`);
      let p = off + 10 + lctSize + 1; // + LZW min code size byte
      off = skipSubBlocks(p);
      continue;
    }
    if (sep === 0x21) {
      const label = b[off + 1];
      const names = { 0xF9: 'Graphic Control', 0xFE: 'Comment', 0x01: 'Plain Text', 0xFF: 'Application' };
      lines.push(`@${off}  21 ${label.toString(16).padStart(2, '0').toUpperCase()}  Extension (${names[label] || 'unknown ' + label.toString(16)})`);
      let p = off + 2;
      if (label === 0xFE) {
        const start = p;
        const end = skipSubBlocks(p);
        lines.push(`        comment: ${asciiPreview(b.subarray(start, end), 120)}`);
        off = end;
      } else {
        off = skipSubBlocks(p);
      }
      continue;
    }
    lines.push(`@${off}  ${sep.toString(16).padStart(2, '0').toUpperCase()}  UNKNOWN/SUSPICIOUS block byte`);
    break;
  }
  lines.push('', `Frames (image descriptors): ${frames}`);
  if (sawTrailer && trailerEnd < b.length) {
    const trailing = b.length - trailerEnd;
    lines.push(`TRAILING DATA: ${trailing} bytes after the GIF trailer (0x3B) (classic hiding spot)`);
    lines.push(`  hex[0..32]: ${hex(b, trailerEnd, Math.min(b.length, trailerEnd + 32))}`);
    lines.push(`  ascii     : ${asciiPreview(b.subarray(trailerEnd))}`);
  } else if (sawTrailer) {
    lines.push('Trailing data after trailer: none');
  } else {
    lines.push('WARNING: no GIF trailer (0x3B) reached');
  }
  return lines.join('\n');
}

export function chunkInspect(input, bytesFormat) {
  try {
    const b = toBytes(input, bytesFormat || 'auto');
    if (b.length >= 8 && PNG_SIG.every((v, i) => b[i] === v)) return inspectPNG(b);
    if (b.length >= 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return inspectJPEG(b);
    if (b.length >= 6 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return inspectGIF(b);
    if (b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46) {
      return 'This is a RIFF container - use riff_wav_inspect for RIFF/WAV chunk analysis.\n\n' + riffWavInspect(input, bytesFormat);
    }
    return `Unrecognized container (first bytes: ${hex(b, 0, Math.min(b.length, 16))}). chunk_inspect supports PNG, JPEG and GIF.`;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 2) png_fix_dimensions - recover true IHDR WxH from the stored IHDR CRC-32
// ===========================================================================
export function pngFixDimensions(input, bytesFormat, pngMaxDim) {
  try {
    const b = toBytes(input, bytesFormat || 'auto');
    if (b.length < 8 || !PNG_SIG.every((v, i) => b[i] === v)) {
      return 'Error: not a PNG (bad signature). Supply the PNG file bytes as hex / base64.';
    }
    // IHDR must be the first chunk, right after the 8-byte signature.
    const ihdrLenPos = 8;
    const ihdrType = decoderLatin1.decode(b.subarray(12, 16));
    const ihdrLen = u32be(b, ihdrLenPos);
    if (ihdrType !== 'IHDR' || ihdrLen < 13) {
      return 'Error: first chunk is not a valid IHDR; cannot recover dimensions.';
    }
    const dataStart = 16;            // after length(4)+type(4), type begins at 12
    const crcPos = dataStart + ihdrLen;
    if (crcPos + 4 > b.length) return 'Error: IHDR chunk is truncated.';
    const storedCrc = u32be(b, crcPos);

    // Working copy of the CRC region: "IHDR" + 13 data bytes (we only brute w/h).
    const region = b.slice(12, crcPos); // type(4) + data(ihdrLen)
    const curW = u32be(region, 4);
    const curH = u32be(region, 8);
    const currentOk = crc32(region) === storedCrc;

    const maxDim = Math.max(1, Math.min(parseInt(pngMaxDim, 10) || 2048, 65535));
    const HARD_CAP = 64 * 1024 * 1024; // bound total CRC evaluations
    const setW = (w) => { region[4] = (w >>> 24) & 0xff; region[5] = (w >>> 16) & 0xff; region[6] = (w >>> 8) & 0xff; region[7] = w & 0xff; };
    const setH = (h) => { region[8] = (h >>> 24) & 0xff; region[9] = (h >>> 16) & 0xff; region[10] = (h >>> 8) & 0xff; region[11] = h & 0xff; };

    const matches = [];
    let evals = 0;
    outer:
    for (let w = 1; w <= maxDim; w++) {
      setW(w);
      for (let h = 1; h <= maxDim; h++) {
        setH(h);
        evals++;
        if (evals > HARD_CAP) break outer;
        if (crc32(region) === storedCrc) {
          matches.push([w, h]);
          if (matches.length >= 8) break outer;
        }
      }
    }

    const lines = [
      'PNG Dimension Recovery (IHDR CRC-32 brute-force)',
      `Stored IHDR CRC-32 : ${storedCrc.toString(16).padStart(8, '0')}`,
      `Declared WxH       : ${curW} x ${curH} ${currentOk ? '(CRC already matches - dimensions look intact)' : '(CRC MISMATCH - dimensions were altered)'}`,
      `Search bound       : 1..${maxDim} per axis, ${evals} combinations tried`,
      ''
    ];
    if (matches.length === 0) {
      lines.push('No WxH in the search range reproduces the stored CRC-32.');
      lines.push('Raise the Max dimension if the true size may be larger.');
      return lines.join('\n');
    }
    lines.push(`Recovered dimension candidate(s): ${matches.map(([w, h]) => `${w}x${h}`).join(', ')}`);
    const [fw, fh] = matches[0];
    // Rewrite IHDR with the recovered dimensions (CRC already matches them).
    const fixed = b.slice();
    fixed[dataStart] = (fw >>> 24) & 0xff; fixed[dataStart + 1] = (fw >>> 16) & 0xff; fixed[dataStart + 2] = (fw >>> 8) & 0xff; fixed[dataStart + 3] = fw & 0xff;
    fixed[dataStart + 4] = (fh >>> 24) & 0xff; fixed[dataStart + 5] = (fh >>> 16) & 0xff; fixed[dataStart + 6] = (fh >>> 8) & 0xff; fixed[dataStart + 7] = fh & 0xff;
    lines.push('', `Corrected size: ${fw} x ${fh}`);
    lines.push('Fixed PNG (data-URL, open in a browser to view):');
    lines.push(`data:image/png;base64,${bytesToBase64(fixed)}`);
    lines.push('', `Fixed PNG (hex): ${hex(fixed)}`);
    return lines.join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 3) riff_wav_inspect - RIFF / WAV chunk lister + appended data
// ===========================================================================
export function riffWavInspect(input, bytesFormat) {
  try {
    const b = toBytes(input, bytesFormat || 'auto');
    if (b.length < 12 || b[0] !== 0x52 || b[1] !== 0x49 || b[2] !== 0x46 || b[3] !== 0x46) {
      return 'Error: not a RIFF container (missing "RIFF" magic).';
    }
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const riffSize = dv.getUint32(4, true);
    const form = decoderLatin1.decode(b.subarray(8, 12));
    const lines = [
      `Format: RIFF / ${form}`,
      `Total size: ${b.length} bytes (RIFF declares ${riffSize + 8} bytes)`,
      ''
    ];
    let off = 12;
    let lastChunkEnd = 12;
    let dataEnd = -1;
    const bodyLimit = riffSize >= 4 && 8 + riffSize <= b.length ? 8 + riffSize : b.length;
    while (off + 8 <= bodyLimit) {
      const id = decoderLatin1.decode(b.subarray(off, off + 4));
      const size = dv.getUint32(off + 4, true);
      const bodyStart = off + 8;
      const padded = size + (size & 1);
      const avail = Math.min(size, b.length - bodyStart);
      lines.push(`@${off}  '${id.replace(/[^\x20-\x7e]/g, '.')}'  size=${size}`);
      if (id === 'fmt ' && avail >= 16) {
        const audioFormat = dv.getUint16(bodyStart, true);
        const channels = dv.getUint16(bodyStart + 2, true);
        const sampleRate = dv.getUint32(bodyStart + 4, true);
        const bits = dv.getUint16(bodyStart + 14, true);
        const fmtNames = { 1: 'PCM', 3: 'IEEE float', 6: 'A-law', 7: 'mu-law', 0xFFFE: 'extensible' };
        lines.push(`        audioFormat=${audioFormat} (${fmtNames[audioFormat] || 'unknown'}), channels=${channels}, sampleRate=${sampleRate}, bits=${bits}`);
      } else if (id === 'data') {
        dataEnd = bodyStart + size;
        lines.push(`        PCM data: ${size} bytes${bodyStart + size > b.length ? ' (declared length exceeds file)' : ''}`);
      } else if (id === 'LIST') {
        const listType = decoderLatin1.decode(b.subarray(bodyStart, bodyStart + 4));
        lines.push(`        LIST type='${listType}'`);
        // Shallow INFO sub-chunk dump
        if (listType === 'INFO') {
          let p = bodyStart + 4;
          const end = bodyStart + size;
          while (p + 8 <= end) {
            const sid = decoderLatin1.decode(b.subarray(p, p + 4));
            const ssize = dv.getUint32(p + 4, true);
            const val = asciiPreview(b.subarray(p + 8, p + 8 + ssize), 60);
            lines.push(`          ${sid} = ${val}`);
            p += 8 + ssize + (ssize & 1);
          }
        }
      }
      off = bodyStart + padded;
      lastChunkEnd = Math.min(bodyStart + padded, b.length);
    }
    lines.push('');
    // Appended data: everything after the logical RIFF end (declared size + pad byte).
    const end = riffLogicalEnd(b, riffSize, lastChunkEnd);
    const appended = b.length - end;
    if (dataEnd >= 0 && dataEnd < b.length) lines.push(`Bytes after the 'data' chunk: ${b.length - dataEnd}`);
    if (appended > 0) {
      lines.push(`APPENDED DATA after the end of the RIFF container (offset ${end}): ${appended} bytes (classic hiding spot)`);
      lines.push(`  hex[0..32]: ${hex(b, end, Math.min(b.length, end + 32))}`);
      lines.push(`  ascii     : ${asciiPreview(b.subarray(end))}`);
    } else {
      lines.push('No appended data after the end of the RIFF container.');
    }
    return lines.join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// WAV PCM decode (shared by DTMF + Morse)
// ===========================================================================
function readWavSamples(b) {
  if (b.length < 44 || b[0] !== 0x52 || b[1] !== 0x49 || b[2] !== 0x46 || b[3] !== 0x46) {
    throw new Error('not a RIFF/WAV container');
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let fmt = null, dataOff = -1, dataLen = 0;
  let off = 12;
  while (off + 8 <= b.length) {
    const id = decoderLatin1.decode(b.subarray(off, off + 4));
    const size = dv.getUint32(off + 4, true);
    if (id === 'fmt ') {
      fmt = {
        audioFormat: dv.getUint16(off + 8, true),
        channels: dv.getUint16(off + 10, true),
        sampleRate: dv.getUint32(off + 12, true),
        bits: dv.getUint16(off + 22, true)
      };
    } else if (id === 'data') {
      dataOff = off + 8;
      dataLen = Math.min(size, b.length - dataOff);
    }
    off += 8 + size + (size & 1);
  }
  if (!fmt || dataOff < 0) throw new Error('WAV is missing fmt or data chunk');
  const { channels, bits, audioFormat, sampleRate } = fmt;
  const bytesPerSample = bits >> 3;
  if (bytesPerSample < 1) throw new Error('unsupported WAV sample size');
  const frameBytes = bytesPerSample * channels;
  const frames = Math.floor(dataLen / frameBytes);
  const mono = new Float32Array(frames);
  for (let i = 0; i < frames; i++) {
    let acc = 0;
    for (let c = 0; c < channels; c++) {
      const p = dataOff + i * frameBytes + c * bytesPerSample;
      let v;
      if (audioFormat === 3 && bits === 32) v = dv.getFloat32(p, true);
      else if (bits === 8) v = (b[p] - 128) / 128;         // 8-bit PCM is unsigned
      else if (bits === 16) v = dv.getInt16(p, true) / 32768;
      else if (bits === 24) {
        let x = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16);
        if (x & 0x800000) x -= 0x1000000;
        v = x / 8388608;
      } else if (bits === 32) v = dv.getInt32(p, true) / 2147483648;
      else v = 0;
      acc += v;
    }
    mono[i] = acc / channels;
  }
  return { sampleRate, channels, bits, samples: mono };
}

// Generalized Goertzel power at an arbitrary frequency over a sample window.
function goertzelPower(samples, start, len, freq, sampleRate) {
  const w = (2 * Math.PI * freq) / sampleRate;
  const coeff = 2 * Math.cos(w);
  let s1 = 0, s2 = 0;
  for (let i = 0; i < len; i++) {
    const s0 = samples[start + i] + coeff * s1 - s2;
    s2 = s1;
    s1 = s0;
  }
  return s1 * s1 + s2 * s2 - coeff * s1 * s2;
}

function rms(samples, start, len) {
  let sum = 0;
  for (let i = 0; i < len; i++) { const v = samples[start + i]; sum += v * v; }
  return Math.sqrt(sum / len);
}

// ===========================================================================
// 4) dtmf_decode - Goertzel filter bank -> dialed digits
// ===========================================================================
const DTMF_ROWS = [697, 770, 852, 941];
const DTMF_COLS = [1209, 1336, 1477, 1633];
const DTMF_KEYS = [
  ['1', '2', '3', 'A'],
  ['4', '5', '6', 'B'],
  ['7', '8', '9', 'C'],
  ['*', '0', '#', 'D']
];

export function dtmfDecode(input, bytesFormat) {
  try {
    const b = toBytes(input, bytesFormat || 'auto');
    const { samples, sampleRate } = readWavSamples(b);
    const block = Math.max(80, Math.floor(sampleRate * 0.02)); // ~20ms
    const nBlocks = Math.floor(samples.length / block);
    if (nBlocks === 0) return 'DTMF digits: (signal too short)';

    const energies = new Float32Array(nBlocks);
    let maxE = 0;
    for (let i = 0; i < nBlocks; i++) { energies[i] = rms(samples, i * block, block); if (energies[i] > maxE) maxE = energies[i]; }
    const threshold = maxE * 0.2;

    const digits = [];
    let prevDigit = null;
    let inTone = false;
    for (let i = 0; i < nBlocks; i++) {
      if (energies[i] < threshold) { inTone = false; prevDigit = null; continue; }
      // Tone block: run Goertzel for all 8 tones.
      let rMax = -1, rIdx = 0, cMax = -1, cIdx = 0;
      for (let r = 0; r < 4; r++) { const p = goertzelPower(samples, i * block, block, DTMF_ROWS[r], sampleRate); if (p > rMax) { rMax = p; rIdx = r; } }
      for (let c = 0; c < 4; c++) { const p = goertzelPower(samples, i * block, block, DTMF_COLS[c], sampleRate); if (p > cMax) { cMax = p; cIdx = c; } }
      const digit = DTMF_KEYS[rIdx][cIdx];
      // Emit on the rising edge of a tone run (one digit per contiguous tone).
      if (!inTone || digit !== prevDigit) {
        if (!inTone) { digits.push(digit); prevDigit = digit; }
      }
      inTone = true;
      prevDigit = digit;
    }
    const seq = digits.join('');
    const lines = [
      `DTMF digits: ${seq || '(none detected)'}`,
      `Detected ${digits.length} tone(s) over ${nBlocks} blocks (${sampleRate} Hz, ${block}-sample windows)`
    ];
    if (seq) lines.push(`Dialed sequence: ${digits.join('-')}`);
    return lines.join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 5) morse_audio_decode - tone on/off envelope -> Morse -> text
// ===========================================================================
const MORSE_TABLE = {
  '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G',
  '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N',
  '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U',
  '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y', '--..': 'Z',
  '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
  '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
  '.-.-.-': '.', '--..--': ',', '..--..': '?', '-..-.': '/', '-....-': '-',
  '.-.-.': '+', '-...-': '=', '---...': ':', '.--.-.': '@'
};

export function morseAudioDecode(input, bytesFormat) {
  try {
    const b = toBytes(input, bytesFormat || 'auto');
    const { samples, sampleRate } = readWavSamples(b);
    const frame = Math.max(16, Math.floor(sampleRate * 0.005)); // ~5ms resolution
    const nFrames = Math.floor(samples.length / frame);
    if (nFrames === 0) return 'Morse: (signal too short)';

    let maxE = 0;
    const env = new Float32Array(nFrames);
    for (let i = 0; i < nFrames; i++) { env[i] = rms(samples, i * frame, frame); if (env[i] > maxE) maxE = env[i]; }
    if (maxE === 0) return 'Morse: (silence)';
    const thr = maxE * 0.25;

    // Run-length encode into on/off segments (durations in frames).
    const segs = [];
    let cur = env[0] >= thr ? 1 : 0, run = 1;
    for (let i = 1; i < nFrames; i++) {
      const on = env[i] >= thr ? 1 : 0;
      if (on === cur) run++;
      else { segs.push([cur, run]); cur = on; run = 1; }
    }
    segs.push([cur, run]);

    // Estimate the dot unit = shortest ON duration.
    let unit = Infinity;
    for (const [on, len] of segs) if (on === 1 && len < unit) unit = len;
    if (!Number.isFinite(unit) || unit <= 0) return 'Morse: (no tone detected)';

    let text = '';
    let symbol = '';
    for (let i = 0; i < segs.length; i++) {
      const [on, len] = segs[i];
      if (on === 1) {
        symbol += len >= unit * 2 ? '-' : '.';
      } else {
        // Ignore the leading/trailing silence.
        if (i === 0 || i === segs.length - 1) continue;
        if (len >= unit * 5) {
          if (symbol) { text += MORSE_TABLE[symbol] || '?'; symbol = ''; }
          text += ' ';
        } else if (len >= unit * 2) {
          if (symbol) { text += MORSE_TABLE[symbol] || '?'; symbol = ''; }
        }
        // < unit*2 : intra-character gap, no boundary.
      }
    }
    if (symbol) text += MORSE_TABLE[symbol] || '?';
    text = trimEndWhitespace(text);
    return `Morse decode: ${text || '(nothing)'}\n(unit ~= ${unit} frames, ${segs.filter((s) => s[0] === 1).length} tone segments, ${sampleRate} Hz)`;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 6) image_enhance - viewable enhancement filters (emit SIMG1 carrier)
// ===========================================================================
function luma(r, g, b) { return 0.299 * r + 0.587 * g + 0.114 * b; }

export function imageEnhance(input, enhance, enhanceAmount) {
  try {
    const { data, width, height } = decodeImageCarrier(input);
    const mode = (enhance && String(enhance).trim()) || 'highpass';
    const amount = (() => { const n = parseFloat(enhanceAmount); return Number.isFinite(n) && n > 0 ? n : 2; })();
    const out = new Uint8Array(data.length);
    const idx = (x, y) => (y * width + x) * 4;

    if (mode === 'highpass') {
      // Residual = original - 3x3 box blur, amplified and centred at 128.
      for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
          for (let ch = 0; ch < 3; ch++) {
            let sum = 0, cnt = 0;
            for (let dy = -1; dy <= 1; dy++) {
              for (let dx = -1; dx <= 1; dx++) {
                const nx = x + dx, ny = y + dy;
                if (nx < 0 || ny < 0 || nx >= width || ny >= height) continue;
                sum += data[idx(nx, ny) + ch]; cnt++;
              }
            }
            const blur = sum / cnt;
            const res = (data[idx(x, y) + ch] - blur) * amount + 128;
            out[idx(x, y) + ch] = Math.max(0, Math.min(255, Math.round(res)));
          }
          out[idx(x, y) + 3] = 255;
        }
      }
    } else if (mode === 'histeq') {
      // Per-channel histogram equalization.
      for (let ch = 0; ch < 3; ch++) {
        const hist = new Uint32Array(256);
        for (let i = 0; i < width * height; i++) hist[data[i * 4 + ch]]++;
        const cdf = new Uint32Array(256);
        let acc = 0;
        for (let v = 0; v < 256; v++) { acc += hist[v]; cdf[v] = acc; }
        const total = width * height;
        let cdfMin = 0;
        for (let v = 0; v < 256; v++) { if (cdf[v] > 0) { cdfMin = cdf[v]; break; } }
        const denom = Math.max(1, total - cdfMin);
        const map = new Uint8Array(256);
        for (let v = 0; v < 256; v++) map[v] = Math.max(0, Math.min(255, Math.round(((cdf[v] - cdfMin) / denom) * 255)));
        for (let i = 0; i < width * height; i++) out[i * 4 + ch] = map[data[i * 4 + ch]];
      }
      for (let i = 0; i < width * height; i++) out[i * 4 + 3] = 255;
    } else if (mode === 'contrast') {
      // Per-channel min/max contrast stretch.
      for (let ch = 0; ch < 3; ch++) {
        let mn = 255, mx = 0;
        for (let i = 0; i < width * height; i++) { const v = data[i * 4 + ch]; if (v < mn) mn = v; if (v > mx) mx = v; }
        const range = Math.max(1, mx - mn);
        for (let i = 0; i < width * height; i++) out[i * 4 + ch] = Math.max(0, Math.min(255, Math.round(((data[i * 4 + ch] - mn) / range) * 255)));
      }
      for (let i = 0; i < width * height; i++) out[i * 4 + 3] = 255;
    } else if (mode === 'gamma') {
      const g = 1 / amount;
      const map = new Uint8Array(256);
      for (let v = 0; v < 256; v++) map[v] = Math.max(0, Math.min(255, Math.round(255 * Math.pow(v / 255, g))));
      for (let i = 0; i < width * height; i++) {
        out[i * 4] = map[data[i * 4]];
        out[i * 4 + 1] = map[data[i * 4 + 1]];
        out[i * 4 + 2] = map[data[i * 4 + 2]];
        out[i * 4 + 3] = 255;
      }
    } else {
      return `Error: unknown filter '${mode}'. Use highpass, histeq, contrast or gamma.`;
    }
    return encodeImageCarrier(width, height, out);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 7) ela - Error Level Analysis (DCT re-quantization residual approximation)
// ===========================================================================
// True ELA re-encodes the image as JPEG at a fixed quality and diffs. A full
// JPEG encoder (Huffman + chroma subsampling) is not available canvas-free, so
// this is an HONEST APPROXIMATION: each 8x8 luminance/RGB block is forward-DCT'd,
// quantized with the standard JPEG luminance table scaled by `quality`,
// de-quantized and inverse-DCT'd; the per-pixel residual is amplified. Spliced /
// edited regions still light up because they carry a different error level. True
// JPEG-recompression ELA needs the browser canvas (use the in-app component).

const STD_LUM_Q = [
  16, 11, 10, 16, 24, 40, 51, 61,
  12, 12, 14, 19, 26, 58, 60, 55,
  14, 13, 16, 24, 40, 57, 69, 56,
  14, 17, 22, 29, 51, 87, 80, 62,
  18, 22, 37, 56, 68, 109, 103, 77,
  24, 35, 55, 64, 81, 104, 113, 92,
  49, 64, 78, 87, 103, 121, 120, 101,
  72, 92, 95, 98, 112, 100, 103, 99
];

// Precomputed 8-point DCT-II cosine basis.
const DCT_COS = (() => {
  const t = new Float64Array(64);
  for (let u = 0; u < 8; u++) {
    for (let x = 0; x < 8; x++) t[u * 8 + x] = Math.cos(((2 * x + 1) * u * Math.PI) / 16);
  }
  return t;
})();
const C0 = 1 / Math.sqrt(2);

function fdct8x8(block, out) {
  for (let u = 0; u < 8; u++) {
    const cu = u === 0 ? C0 : 1;
    for (let v = 0; v < 8; v++) {
      const cv = v === 0 ? C0 : 1;
      let sum = 0;
      for (let x = 0; x < 8; x++) {
        const cux = DCT_COS[u * 8 + x];
        for (let y = 0; y < 8; y++) sum += block[x * 8 + y] * cux * DCT_COS[v * 8 + y];
      }
      out[u * 8 + v] = 0.25 * cu * cv * sum;
    }
  }
}

function idct8x8(coef, out) {
  for (let x = 0; x < 8; x++) {
    for (let y = 0; y < 8; y++) {
      let sum = 0;
      for (let u = 0; u < 8; u++) {
        const cu = u === 0 ? C0 : 1;
        const cux = DCT_COS[u * 8 + x];
        for (let v = 0; v < 8; v++) {
          const cv = v === 0 ? C0 : 1;
          sum += cu * cv * coef[u * 8 + v] * cux * DCT_COS[v * 8 + y];
        }
      }
      out[x * 8 + y] = 0.25 * sum;
    }
  }
}

export function errorLevelAnalysis(input, elaQuality, elaScale) {
  try {
    const { data, width, height } = decodeImageCarrier(input);
    const quality = Math.max(1, Math.min(parseInt(elaQuality, 10) || 75, 100));
    const scale = (() => { const n = parseFloat(elaScale); return Number.isFinite(n) && n > 0 ? n : 15; })();
    const qScale = quality < 50 ? 5000 / quality : 200 - 2 * quality;
    const qtab = STD_LUM_Q.map((q) => Math.max(1, Math.floor((q * qScale + 50) / 100)));

    const out = new Uint8Array(data.length);
    const block = new Float64Array(64);
    const coef = new Float64Array(64);
    const recon = new Float64Array(64);

    for (let ch = 0; ch < 3; ch++) {
      for (let by = 0; by < height; by += 8) {
        for (let bx = 0; bx < width; bx += 8) {
          // Load block (edge-clamped), centred around 0.
          for (let x = 0; x < 8; x++) {
            for (let y = 0; y < 8; y++) {
              const sx = Math.min(width - 1, bx + x);
              const sy = Math.min(height - 1, by + y);
              block[x * 8 + y] = data[(sy * width + sx) * 4 + ch] - 128;
            }
          }
          fdct8x8(block, coef);
          for (let i = 0; i < 64; i++) coef[i] = Math.round(coef[i] / qtab[i]) * qtab[i];
          idct8x8(coef, recon);
          for (let x = 0; x < 8; x++) {
            for (let y = 0; y < 8; y++) {
              const px = bx + x, py = by + y;
              if (px >= width || py >= height) continue;
              const orig = data[(py * width + px) * 4 + ch] - 128;
              const diff = Math.abs(orig - recon[x * 8 + y]) * scale;
              out[(py * width + px) * 4 + ch] = Math.max(0, Math.min(255, Math.round(diff)));
            }
          }
        }
      }
    }
    for (let i = 0; i < width * height; i++) out[i * 4 + 3] = 255;
    return encodeImageCarrier(width, height, out);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// 8) whitespace_stego_encode / _decode - trailing space/tab bit stego (SNOW)
// ===========================================================================
// Bits ride in each line's TRAILING whitespace: space = 0, tab = 1, read in
// order, MSB-first, across all lines. A 32-bit big-endian length prefix (number
// of message bytes) lets the decoder recover an exact byte count. The decoder
// also falls back to a raw bit-dump (SNOW no-password style) when the prefix is
// not plausible, so it can read foreign trailing-whitespace carriers too.

function bitsFromByte(byte) { return byte.toString(2).padStart(8, '0'); }
function bitsFromU32(n) { return (n >>> 0).toString(2).padStart(32, '0'); }

export function whitespaceStegoEncode(input, wsCover) {
  try {
    const msg = input == null ? '' : String(input);
    const msgBytes = encoderUtf8.encode(msg);
    let bits = bitsFromU32(msgBytes.length);
    for (const byte of msgBytes) bits += bitsFromByte(byte);

    // Clean cover (strip any pre-existing trailing whitespace so it cannot be
    // mistaken for payload on decode).
    const coverText = wsCover == null ? '' : String(wsCover);
    let lines = coverText === '' ? [''] : coverText.split('\n').map((l) => trimEndSet(l, ' \t'));

    const total = bits.length;
    let numLines = lines.length;
    let per = Math.max(1, Math.ceil(total / numLines));
    if (per > 256) {
      per = 256;
      numLines = Math.ceil(total / per);
      while (lines.length < numLines) lines.push('');
    }
    let bi = 0;
    for (let li = 0; li < lines.length && bi < total; li++) {
      let chunk = '';
      for (let k = 0; k < per && bi < total; k++, bi++) chunk += bits[bi] === '1' ? '\t' : ' ';
      lines[li] = lines[li] + chunk;
    }
    // Any leftover bits (cover somehow too small) spill onto fresh lines.
    while (bi < total) {
      let chunk = '';
      for (let k = 0; k < per && bi < total; k++, bi++) chunk += bits[bi] === '1' ? '\t' : ' ';
      lines.push(chunk);
    }
    return lines.join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

export function whitespaceStegoDecode(input) {
  try {
    const text = input == null ? '' : String(input);
    const lines = text.split('\n');
    let bits = '';
    for (const line of lines) {
      const tail = line.slice(trimEndSet(line, ' \t').length);
      if (!tail) continue;
      for (const ch of tail) bits += ch === '\t' ? '1' : '0';
    }
    if (bits.length === 0) return '(no trailing-whitespace payload found)';

    // Primary: length-prefixed format (round-trips with the encoder above).
    if (bits.length >= 32) {
      const len = parseInt(bits.slice(0, 32), 2);
      if (Number.isFinite(len) && len >= 0 && 32 + len * 8 <= bits.length) {
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) bytes[i] = parseInt(bits.slice(32 + i * 8, 40 + i * 8), 2);
        return decoderUtf8.decode(bytes);
      }
    }
    // Fallback: raw bit-dump (SNOW no-password / foreign carrier).
    const nBytes = Math.floor(bits.length / 8);
    const bytes = new Uint8Array(nBytes);
    for (let i = 0; i < nBytes; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    const raw = decoderUtf8.decode(bytes);
    return `(raw trailing-whitespace bits, no length header)\n${raw}`;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ===========================================================================
// STRUCTURED HELPERS (for the Steganography view's Analyze workspace)
// Byte-in / object-out versions of the inspectors above, so the UI can render
// tables (chunk list, CRC status, text chunks, trailing data) without parsing
// the text reports. The text operations are unchanged.
// ===========================================================================

function latin1(b, s, e) { return decoderLatin1.decode(b.subarray(s, e)); }

function pngStructure(b) {
  const items = [];
  const texts = [];
  let off = 8, endOffset = -1, badCrc = 0, dims = null, truncated = false;
  while (off + 8 <= b.length) {
    const len = u32be(b, off);
    const type = latin1(b, off + 4, off + 8);
    const dataStart = off + 8;
    const crcStart = dataStart + len;
    if (crcStart + 4 > b.length) {
      items.push({ offset: off, type, length: len, status: 'truncated', note: 'declared length runs past end of file' });
      truncated = true;
      break;
    }
    const stored = u32be(b, crcStart);
    const computed = crc32(b, off + 4, crcStart);
    const crcOk = stored === computed;
    if (!crcOk) badCrc++;
    const known = /^[a-zA-Z]{4}$/.test(type) && PNG_KNOWN.has(type);
    let note = '';
    if (type === 'IHDR' && len >= 13) {
      dims = { width: u32be(b, dataStart), height: u32be(b, dataStart + 4) };
      note = `${dims.width} x ${dims.height}, bit depth ${b[dataStart + 8]}, colour type ${b[dataStart + 9]}, interlace ${b[dataStart + 12]}`;
    }
    if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') {
      const nul = b.indexOf(0, dataStart);
      if (nul > 0 && nul < crcStart) {
        const key = latin1(b, dataStart, nul);
        let value = null;
        if (type === 'tEXt') value = latin1(b, nul + 1, crcStart);
        else if (type === 'zTXt') value = inflateMaybe(b.subarray(nul + 2, crcStart));
        else {
          let p = nul;
          const compFlag = b[p + 1];
          p += 3;
          const langEnd = b.indexOf(0, p); p = langEnd + 1;
          const transEnd = b.indexOf(0, p); p = transEnd + 1;
          const rest = b.subarray(p, crcStart);
          value = compFlag === 1 ? inflateMaybe(rest) : decoderUtf8.decode(rest);
        }
        texts.push({ kind: type, key, value: value == null ? '<could not inflate>' : value, offset: off });
        note = `key "${key}"`;
      }
    }
    if (type === 'eXIf') note = `${len} bytes of embedded EXIF`;
    items.push({
      offset: off, type, length: len,
      crcStored: stored.toString(16).padStart(8, '0'),
      crcComputed: computed.toString(16).padStart(8, '0'),
      crcOk, known, status: !crcOk ? 'bad-crc' : (!known ? 'unknown' : 'ok'), note
    });
    off = crcStart + 4;
    if (type === 'IEND') { endOffset = off; break; }
  }
  return { format: 'PNG', items, texts, dims, badCrc, truncated, endFound: endOffset >= 0, endOffset };
}

function jpegStructure(b) {
  const NAMES = {
    0xC0: 'SOF0 baseline', 0xC1: 'SOF1', 0xC2: 'SOF2 progressive', 0xC3: 'SOF3', 0xC4: 'DHT Huffman table',
    0xD8: 'SOI', 0xD9: 'EOI', 0xDA: 'SOS scan', 0xDB: 'DQT quant table', 0xDD: 'DRI', 0xFE: 'COM comment'
  };
  const items = [{ offset: 0, type: 'FFD8', length: 2, status: 'ok', note: 'SOI start of image' }];
  const texts = [];
  let off = 2, endOffset = -1, dims = null;
  while (off + 1 < b.length) {
    if (b[off] !== 0xFF) { off++; continue; }
    let marker = b[off + 1];
    while (marker === 0xFF && off + 2 < b.length) { off++; marker = b[off + 1]; }
    const mOff = off;
    off += 2;
    const code = 'FF' + marker.toString(16).padStart(2, '0').toUpperCase();
    if (marker === 0xD9) { items.push({ offset: mOff, type: code, length: 2, status: 'ok', note: 'EOI end of image' }); endOffset = off; break; }
    if (marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      items.push({ offset: mOff, type: code, length: 2, status: 'ok', note: marker === 0x01 ? 'TEM' : 'RST' + (marker - 0xD0) });
      continue;
    }
    if (off + 2 > b.length) break;
    const segLen = (b[off] << 8) | b[off + 1];
    let label = NAMES[marker] || (marker >= 0xC0 && marker <= 0xCF ? 'SOF/marker' : 'marker');
    let note = '';
    if (marker >= 0xE0 && marker <= 0xEF) {
      let id = '';
      const z = b.indexOf(0, off + 2);
      const idEnd = Math.min(z < 0 ? off + 18 : z, off + 2 + 16);
      if (idEnd > off + 2) id = latin1(b, off + 2, idEnd).replace(/[^\x20-\x7e]/g, '');
      label = `APP${marker - 0xE0}`;
      note = id ? `identifier "${id}"` : '';
    }
    if (marker === 0xFE && segLen > 2) {
      const value = latin1(b, off + 2, Math.min(b.length, off + segLen));
      texts.push({ kind: 'COM', key: 'comment', value, offset: mOff });
      note = 'comment';
    }
    if (marker >= 0xC0 && marker <= 0xC3 && segLen >= 7) {
      const h = (b[off + 3] << 8) | b[off + 4];
      const w = (b[off + 5] << 8) | b[off + 6];
      dims = { width: w, height: h };
      note = `${w} x ${h}, ${b[off + 7]} component(s)`;
    }
    const item = { offset: mOff, type: code, length: segLen + 2, status: 'ok', note: label + (note ? ' - ' + note : '') };
    items.push(item);
    if (marker === 0xDA) {
      let p = off + segLen;
      while (p + 1 < b.length) {
        if (b[p] === 0xFF && b[p + 1] !== 0x00 && !(b[p + 1] >= 0xD0 && b[p + 1] <= 0xD7)) break;
        p++;
      }
      item.note += ` - ${p - (off + segLen)} bytes of entropy-coded data follow`;
      off = p;
      continue;
    }
    off += segLen;
  }
  return { format: 'JPEG', items, texts, dims, badCrc: 0, truncated: endOffset < 0, endFound: endOffset >= 0, endOffset };
}

function gifStructure(b) {
  const items = [];
  const texts = [];
  const w = b[6] | (b[7] << 8);
  const h = b[8] | (b[9] << 8);
  const packed = b[10];
  const gctSize = (packed & 0x80) ? 3 * (1 << ((packed & 0x07) + 1)) : 0;
  items.push({ offset: 0, type: latin1(b, 0, 6), length: 13 + gctSize, status: 'ok', note: `logical screen ${w} x ${h}, global colour table ${gctSize ? gctSize + ' bytes' : 'none'}` });
  let off = 13 + gctSize, endOffset = -1, frames = 0;
  const skipSubBlocks = (p) => { while (p < b.length && b[p] !== 0) p += 1 + b[p]; return p + 1; };
  while (off < b.length) {
    const sep = b[off];
    if (sep === 0x3B) { items.push({ offset: off, type: '3B', length: 1, status: 'ok', note: 'trailer' }); endOffset = off + 1; break; }
    if (sep === 0x2C) {
      frames++;
      const iw = b[off + 5] | (b[off + 6] << 8);
      const ih = b[off + 7] | (b[off + 8] << 8);
      const ip = b[off + 9];
      const lct = (ip & 0x80) ? 3 * (1 << ((ip & 0x07) + 1)) : 0;
      const end = skipSubBlocks(off + 10 + lct + 1);
      items.push({ offset: off, type: '2C', length: end - off, status: 'ok', note: `image descriptor ${iw} x ${ih}, local colour table ${lct ? lct + ' bytes' : 'none'}` });
      off = end;
      continue;
    }
    if (sep === 0x21) {
      const label = b[off + 1];
      const names = { 0xF9: 'graphic control', 0xFE: 'comment', 0x01: 'plain text', 0xFF: 'application' };
      const end = skipSubBlocks(off + 2);
      if (label === 0xFE) {
        // concatenate sub-block payloads
        let p = off + 2, s = '';
        while (p < b.length && b[p] !== 0) { s += latin1(b, p + 1, Math.min(b.length, p + 1 + b[p])); p += 1 + b[p]; }
        texts.push({ kind: 'comment', key: 'comment', value: s, offset: off });
      }
      items.push({ offset: off, type: '21 ' + label.toString(16).padStart(2, '0').toUpperCase(), length: end - off, status: names[label] ? 'ok' : 'unknown', note: `extension (${names[label] || 'unknown'})` });
      off = end;
      continue;
    }
    items.push({ offset: off, type: sep.toString(16).padStart(2, '0').toUpperCase(), length: 1, status: 'unknown', note: 'unknown block byte - parsing stopped' });
    break;
  }
  return { format: 'GIF', items, texts, dims: { width: w, height: h }, frames, badCrc: 0, truncated: endOffset < 0, endFound: endOffset >= 0, endOffset };
}

/**
 * Logical end of a RIFF file: 8 + declared RIFF size, plus the pad byte when
 * that size is odd. A plausible declared size (inside the file) wins; when it
 * is bogus, the end of the last chunk walked with pad bytes is used.
 */
export function riffLogicalEnd(b, riffSize, lastPaddedEnd) {
  const declared = 8 + riffSize + (riffSize & 1);
  if (riffSize >= 4 && 8 + riffSize <= b.length) return Math.min(declared, b.length);
  return Math.min(lastPaddedEnd, b.length);
}

/** RIFF / WAV structure as data. */
export function riffInspectData(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 12 || b[0] !== 0x52 || b[1] !== 0x49 || b[2] !== 0x46 || b[3] !== 0x46) {
    throw new Error('not a RIFF container (missing "RIFF" magic)');
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const riffSize = dv.getUint32(4, true);
  const form = latin1(b, 8, 12);
  const items = [];
  const texts = [];
  let fmt = null;
  let off = 12, lastChunkEnd = 12, dataEnd = -1;
  // Chunks are walked only inside the declared RIFF body (when the declared size is plausible).
  const bodyLimit = riffSize >= 4 && 8 + riffSize <= b.length ? 8 + riffSize : b.length;
  while (off + 8 <= bodyLimit) {
    const id = latin1(b, off, off + 4);
    const size = dv.getUint32(off + 4, true);
    const bodyStart = off + 8;
    const avail = Math.min(size, b.length - bodyStart);
    let note = '';
    let status = /^[\x20-\x7e]{4}$/.test(id) ? 'ok' : 'unknown';
    if (bodyStart + size > b.length) { status = 'truncated'; note = 'declared size runs past end of file'; }
    if (id === 'fmt ' && avail >= 16) {
      const names = { 1: 'PCM', 3: 'IEEE float', 6: 'A-law', 7: 'mu-law', 0xFFFE: 'extensible' };
      fmt = {
        audioFormat: dv.getUint16(bodyStart, true), channels: dv.getUint16(bodyStart + 2, true),
        sampleRate: dv.getUint32(bodyStart + 4, true), bits: dv.getUint16(bodyStart + 14, true)
      };
      note = `${names[fmt.audioFormat] || 'format ' + fmt.audioFormat}, ${fmt.channels} channel(s), ${fmt.sampleRate} Hz, ${fmt.bits}-bit`;
    } else if (id === 'data') {
      dataEnd = bodyStart + size;
      note = (note ? note + '; ' : '') + `${size} bytes of sample data`;
    } else if (id === 'LIST') {
      const listType = latin1(b, bodyStart, bodyStart + 4);
      note = `list type "${listType}"`;
      if (listType === 'INFO') {
        let p = bodyStart + 4;
        const end = Math.min(b.length, bodyStart + size);
        while (p + 8 <= end) {
          const sid = latin1(b, p, p + 4);
          const ssize = dv.getUint32(p + 4, true);
          texts.push({ kind: 'INFO', key: sid, value: trimEndNul(latin1(b, p + 8, Math.min(end, p + 8 + ssize))), offset: p });
          p += 8 + ssize + (ssize & 1);
        }
      }
    }
    items.push({ offset: off, type: id.replace(/[^\x20-\x7e]/g, '.'), length: size, status, note });
    off = bodyStart + size + (size & 1);
    lastChunkEnd = Math.min(bodyStart + size + (size & 1), b.length);
  }
  // Everything after the logical end (declared size + pad byte) is appended data, with or without magic.
  const end = riffLogicalEnd(b, riffSize, lastChunkEnd);
  const appendedLen = b.length - end;
  return {
    format: 'RIFF/' + form, form, riffSize, declaredTotal: riffSize + 8, size: b.length, items, texts, fmt,
    endFound: true, endOffset: end,
    trailing: appendedLen > 0 ? { offset: end, length: appendedLen } : null
  };
}

/**
 * Container structure as data (PNG / JPEG / GIF / RIFF). Returns null for an
 * unrecognised container.
 * { format, size, items:[{offset,type,length,status,note,crcStored?,crcComputed?,crcOk?}],
 *   texts:[{kind,key,value,offset}], dims, badCrc, endFound, endOffset,
 *   trailing: {offset,length} | null }
 */
export function chunkInspectData(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let r = null;
  if (b.length >= 8 && PNG_SIG.every((v, i) => b[i] === v)) r = pngStructure(b);
  else if (b.length >= 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) r = jpegStructure(b);
  else if (b.length >= 6 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) r = gifStructure(b);
  else if (b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46) return riffInspectData(b);
  if (!r) return null;
  r.size = b.length;
  r.trailing = (r.endFound && r.endOffset < b.length) ? { offset: r.endOffset, length: b.length - r.endOffset } : null;
  return r;
}

/** PNG IHDR facts: { storedCrc, width, height, crcOk } (throws if not a PNG with IHDR first). */
export function pngIhdrInfo(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 33 || !PNG_SIG.every((v, i) => b[i] === v)) throw new Error('not a PNG (bad signature)');
  if (latin1(b, 12, 16) !== 'IHDR' || u32be(b, 8) < 13) throw new Error('first chunk is not a valid IHDR');
  const crcPos = 16 + u32be(b, 8);
  if (crcPos + 4 > b.length) throw new Error('IHDR chunk is truncated');
  const storedCrc = u32be(b, crcPos);
  return { storedCrc, width: u32be(b, 16), height: u32be(b, 20), crcOk: crc32(b, 12, crcPos) === storedCrc };
}

/**
 * Brute-force a slice of the IHDR width/height space against the stored CRC
 * (same search as png_fix_dimensions, split into ranges so a caller can yield
 * between slices). Returns [[w,h], ...] matches for w in [wFrom, wTo].
 */
export function pngIhdrSearch(bytes, wFrom, wTo, maxH) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const crcPos = 16 + u32be(b, 8);
  const storedCrc = u32be(b, crcPos);
  const region = b.slice(12, crcPos);
  const matches = [];
  for (let w = wFrom; w <= wTo; w++) {
    region[4] = (w >>> 24) & 0xff; region[5] = (w >>> 16) & 0xff; region[6] = (w >>> 8) & 0xff; region[7] = w & 0xff;
    for (let h = 1; h <= maxH; h++) {
      region[8] = (h >>> 24) & 0xff; region[9] = (h >>> 16) & 0xff; region[10] = (h >>> 8) & 0xff; region[11] = h & 0xff;
      if (crc32(region) === storedCrc) matches.push([w, h]);
    }
  }
  return matches;
}

/** Copy of a PNG with the IHDR width/height rewritten (CRC left as stored). */
export function pngSetDimensions(bytes, w, h) {
  const fixed = (bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)).slice();
  fixed[16] = (w >>> 24) & 0xff; fixed[17] = (w >>> 16) & 0xff; fixed[18] = (w >>> 8) & 0xff; fixed[19] = w & 0xff;
  fixed[20] = (h >>> 24) & 0xff; fixed[21] = (h >>> 16) & 0xff; fixed[22] = (h >>> 8) & 0xff; fixed[23] = h & 0xff;
  return fixed;
}

