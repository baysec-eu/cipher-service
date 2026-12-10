/**
 * StegSolve-style image FILTERS + zsteg-style LSB brute extraction.
 *
 * These are the "various filters" of classic stego tools (StegSolve, zsteg):
 * bit-plane rendering, colour filters, XOR / AND byte masks, two-image combine,
 * ordered LSB extraction and a bounded zsteg-style brute force.
 *
 * Carrier contract (shared with mediaOps.js):
 *   image carrier = "SIMG1:" + base64( "SIMG" + u32le width + u32le height + RGBA )
 *
 * Image-producing ops emit a VIEWABLE result as a string:
 *   - stegImgFmt = 'png'  -> a "data:image/png;base64,..." URL (canvas-free PNG
 *                            encoder below; viewable directly in any <img>).
 *   - stegImgFmt = 'simg' -> a "SIMG1:" carrier (so the result can be fed into
 *                            another filter op; chaining needs this format).
 * Extraction ops (lsb_extract_ordered, zsteg_brute) emit plain TEXT.
 *
 * Nothing in here throws: every op catches and returns an error string, so the
 * linear recipe path (which drops the return straight into a textarea) is safe.
 *
 * The SIMG carrier helpers are imported read-only from mediaOps.js.
 */

import { decodeImageCarrier, encodeImageCarrier } from './mediaOps.js';

const CHANNEL_OFFSET = { r: 0, g: 1, b: 2, a: 3 };

// ---------------------------------------------------------------------------
// base64 helpers (btoa/atob exist in browser and are polyfilled in the SSR test)
// ---------------------------------------------------------------------------
function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

// ---------------------------------------------------------------------------
// Minimal, canvas-free PNG encoder (8-bit RGBA, colour type 6).
// zlib stream uses STORED (uncompressed) deflate blocks so it needs no external
// compressor and is always byte-exact and valid.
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
  for (let i = start; i < end; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function adler32(bytes) {
  let a = 1, b = 0;
  const MOD = 65521;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

function zlibStore(raw) {
  // 2-byte zlib header (0x78 0x01) + stored deflate blocks + 4-byte adler32.
  const maxBlock = 0xFFFF;
  const nBlocks = Math.max(1, Math.ceil(raw.length / maxBlock));
  const out = new Uint8Array(2 + raw.length + nBlocks * 5 + 4);
  let p = 0;
  out[p++] = 0x78; out[p++] = 0x01;
  let off = 0;
  for (let bi = 0; bi < nBlocks; bi++) {
    const len = Math.min(maxBlock, raw.length - off);
    const final = (bi === nBlocks - 1) ? 1 : 0;
    out[p++] = final;                 // BFINAL + BTYPE(00 stored)
    out[p++] = len & 0xFF; out[p++] = (len >>> 8) & 0xFF;       // LEN
    const nlen = (~len) & 0xFFFF;
    out[p++] = nlen & 0xFF; out[p++] = (nlen >>> 8) & 0xFF;     // NLEN
    out.set(raw.subarray(off, off + len), p); p += len;
    off += len;
  }
  const adler = adler32(raw);
  out[p++] = (adler >>> 24) & 0xFF; out[p++] = (adler >>> 16) & 0xFF;
  out[p++] = (adler >>> 8) & 0xFF; out[p++] = adler & 0xFF;
  return out.subarray(0, p);
}

function writeChunk(chunks, type, data) {
  const len = data.length;
  const head = new Uint8Array(8);
  head[0] = (len >>> 24) & 0xFF; head[1] = (len >>> 16) & 0xFF;
  head[2] = (len >>> 8) & 0xFF; head[3] = len & 0xFF;
  for (let i = 0; i < 4; i++) head[4 + i] = type.charCodeAt(i);
  // CRC over type + data
  const crcBuf = new Uint8Array(4 + len);
  crcBuf.set(head.subarray(4, 8), 0);
  crcBuf.set(data, 4);
  const crc = crc32(crcBuf);
  const tail = new Uint8Array(4);
  tail[0] = (crc >>> 24) & 0xFF; tail[1] = (crc >>> 16) & 0xFF;
  tail[2] = (crc >>> 8) & 0xFF; tail[3] = crc & 0xFF;
  chunks.push(head, data, tail);
}

function encodePNG(width, height, rgba) {
  const sig = new Uint8Array([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  const ihdr = new Uint8Array(13);
  ihdr[0] = (width >>> 24) & 0xFF; ihdr[1] = (width >>> 16) & 0xFF;
  ihdr[2] = (width >>> 8) & 0xFF; ihdr[3] = width & 0xFF;
  ihdr[4] = (height >>> 24) & 0xFF; ihdr[5] = (height >>> 16) & 0xFF;
  ihdr[6] = (height >>> 8) & 0xFF; ihdr[7] = height & 0xFF;
  ihdr[8] = 8;   // bit depth
  ihdr[9] = 6;   // colour type RGBA
  ihdr[10] = 0;  // compression
  ihdr[11] = 0;  // filter
  ihdr[12] = 0;  // interlace

  // Raw scanlines: 1 filter byte (0) + width*4 RGBA bytes per row.
  const stride = width * 4;
  const raw = new Uint8Array(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    const dst = y * (stride + 1);
    raw[dst] = 0;
    raw.set(rgba.subarray(y * stride, y * stride + stride), dst + 1);
  }
  const idat = zlibStore(raw);

  const chunks = [sig];
  writeChunk(chunks, 'IHDR', ihdr);
  writeChunk(chunks, 'IDAT', idat);
  writeChunk(chunks, 'IEND', new Uint8Array(0));

  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}

function pngDataURL(width, height, rgba) {
  const bytes = encodePNG(width, height, rgba instanceof Uint8Array ? rgba : new Uint8Array(rgba));
  return 'data:image/png;base64,' + bytesToBase64(bytes);
}

/**
 * Emit a produced RGBA image as the requested viewable string.
 * fmt='simg' -> SIMG1 carrier (chainable); anything else -> PNG data URL.
 */
function emitImage(width, height, rgba, fmt) {
  const u8 = rgba instanceof Uint8Array ? rgba : new Uint8Array(rgba);
  if ((fmt || 'png').toLowerCase() === 'simg') {
    return encodeImageCarrier(width, height, u8);
  }
  return pngDataURL(width, height, u8);
}

function loadCarrier(input) {
  // Returns {data: Uint8ClampedArray, width, height} or throws a clear error.
  return decodeImageCarrier(input);
}

// ---------------------------------------------------------------------------
// plane_filter - render a single channel + bit-plane as a black/white image.
// ---------------------------------------------------------------------------
export function planeFilter(input, channel, plane, outFmt) {
  try {
    const img = loadCarrier(input);
    const { data, width, height } = img;
    const ch = (channel || 'r').toLowerCase();
    const p = Math.max(0, Math.min(7, parseInt(plane, 10) || 0));
    const out = new Uint8Array(width * height * 4);
    const channels = (ch === 'all') ? ['r', 'g', 'b'] : [(CHANNEL_OFFSET[ch] !== undefined ? ch : 'r')];
    for (let i = 0; i < width * height; i++) {
      const base = i * 4;
      let bit = 0;
      for (const c of channels) bit |= (data[base + CHANNEL_OFFSET[c]] >> p) & 1;
      const v = bit ? 255 : 0;
      out[base] = v; out[base + 1] = v; out[base + 2] = v; out[base + 3] = 255;
    }
    return emitImage(width, height, out, outFmt);
  } catch (e) {
    return 'Error (plane_filter): ' + e.message;
  }
}

// ---------------------------------------------------------------------------
// plane_browser - montage of all 8 bit-planes of a channel in one image.
// For channel 'all' it stacks R, G, B rows (3 rows x 8 planes).
// ---------------------------------------------------------------------------
export function planeBrowser(input, channel, outFmt) {
  try {
    const img = loadCarrier(input);
    const { data, width, height } = img;
    const ch = (channel || 'r').toLowerCase();
    const rows = (ch === 'all') ? ['r', 'g', 'b'] : [(CHANNEL_OFFSET[ch] !== undefined ? ch : 'r')];
    const sep = 1;
    const cols = 8;
    const outW = cols * width + (cols - 1) * sep;
    const outH = rows.length * height + (rows.length - 1) * sep;
    if (outW * outH > 6000000) {
      return `Error (plane_browser): montage ${outW}x${outH} is too large to render in one image; use plane_filter on a single plane instead.`;
    }
    const out = new Uint8Array(outW * outH * 4); // starts all-transparent black; separators stay black opaque below
    // paint separators opaque black so the grid reads cleanly
    for (let i = 0; i < outW * outH; i++) out[i * 4 + 3] = 255;
    for (let ri = 0; ri < rows.length; ri++) {
      const c = rows[ri];
      const coff = CHANNEL_OFFSET[c];
      for (let plane = 0; plane < 8; plane++) {
        const originX = plane * (width + sep);
        const originY = ri * (height + sep);
        for (let y = 0; y < height; y++) {
          for (let x = 0; x < width; x++) {
            const bit = (data[(y * width + x) * 4 + coff] >> plane) & 1;
            const v = bit ? 255 : 0;
            const di = ((originY + y) * outW + (originX + x)) * 4;
            out[di] = v; out[di + 1] = v; out[di + 2] = v; out[di + 3] = 255;
          }
        }
      }
    }
    return emitImage(outW, outH, out, outFmt);
  } catch (e) {
    return 'Error (plane_browser): ' + e.message;
  }
}

// ---------------------------------------------------------------------------
// color_filters - StegSolve-style colour transforms.
// ---------------------------------------------------------------------------
function luminance(r, g, b) {
  return Math.round(0.299 * r + 0.587 * g + 0.114 * b);
}

export function colorFilters(input, filter, seed, threshold, outFmt) {
  try {
    const img = loadCarrier(input);
    const { data, width, height } = img;
    const f = (filter || 'invert').toLowerCase();
    const out = new Uint8Array(width * height * 4);
    const n = width * height;

    // deterministic 256-entry palette for random-colormap
    let palette = null;
    if (f === 'random-colormap') {
      palette = new Uint8Array(256 * 3);
      let s = (Number.isNaN(parseInt(seed, 10)) ? 1 : parseInt(seed, 10)) >>> 0;
      const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s & 0xFF; };
      for (let i = 0; i < 256 * 3; i++) palette[i] = rnd();
    }
    const thr = Math.max(0, Math.min(255, parseInt(threshold, 10)));
    const thrVal = Number.isNaN(parseInt(threshold, 10)) ? 128 : thr;

    for (let i = 0; i < n; i++) {
      const b = i * 4;
      const R = data[b], G = data[b + 1], B = data[b + 2], A = data[b + 3];
      let nr = R, ng = G, nb = B, na = A;
      switch (f) {
        case 'invert':
          nr = 255 - R; ng = 255 - G; nb = 255 - B; break;
        case 'grayscale': {
          const l = luminance(R, G, B); nr = ng = nb = l; break;
        }
        case 'gray-bits': {
          const l = luminance(R, G, B) & 1 ? 255 : 0; nr = ng = nb = l; break;
        }
        case 'isolate-red': ng = 0; nb = 0; break;
        case 'isolate-green': nr = 0; nb = 0; break;
        case 'isolate-blue': nr = 0; ng = 0; break;
        case 'isolate-alpha': nr = ng = nb = A; na = 255; break;
        case 'random-colormap': {
          const l = luminance(R, G, B);
          nr = palette[l * 3]; ng = palette[l * 3 + 1]; nb = palette[l * 3 + 2]; break;
        }
        case 'threshold': {
          const l = luminance(R, G, B) >= thrVal ? 255 : 0; nr = ng = nb = l; break;
        }
        default:
          nr = 255 - R; ng = 255 - G; nb = 255 - B; break;
      }
      out[b] = nr; out[b + 1] = ng; out[b + 2] = nb; out[b + 3] = na;
    }
    return emitImage(width, height, out, outFmt);
  } catch (e) {
    return 'Error (color_filters): ' + e.message;
  }
}

// ---------------------------------------------------------------------------
// xor_mask / and_mask - apply a constant byte mask to R,G,B bytes.
// mask accepts "0xAB", "AB" (hex) or a decimal 0-255.
// ---------------------------------------------------------------------------
function parseMask(mask) {
  const s = (mask == null ? '' : String(mask)).trim();
  if (s === '') return 0xFF;
  let v;
  if (/^0x[0-9a-f]+$/i.test(s)) v = parseInt(s.slice(2), 16);
  else if (/^[0-9a-f]{1,2}$/i.test(s) && /[a-f]/i.test(s)) v = parseInt(s, 16);
  else if (/^\d+$/.test(s)) v = parseInt(s, 10);
  else v = parseInt(s, 16);
  if (Number.isNaN(v)) v = 0xFF;
  return v & 0xFF;
}

function applyByteMask(input, mask, op, outFmt) {
  const img = loadCarrier(input);
  const { data, width, height } = img;
  const m = parseMask(mask);
  const out = new Uint8Array(width * height * 4);
  const n = width * height;
  for (let i = 0; i < n; i++) {
    const b = i * 4;
    for (let c = 0; c < 3; c++) out[b + c] = op === 'xor' ? (data[b + c] ^ m) : (data[b + c] & m);
    out[b + 3] = 255;
  }
  return emitImage(width, height, out, outFmt);
}

export function xorMask(input, mask, outFmt) {
  try { return applyByteMask(input, mask, 'xor', outFmt); }
  catch (e) { return 'Error (xor_mask): ' + e.message; }
}

export function andMask(input, mask, outFmt) {
  try { return applyByteMask(input, mask, 'and', outFmt); }
  catch (e) { return 'Error (and_mask): ' + e.message; }
}

// ---------------------------------------------------------------------------
// image_combine - pixelwise combine two carriers (StegSolve image combiner).
// ---------------------------------------------------------------------------
export function imageCombine(input, imageB, combineOp, outFmt) {
  try {
    const a = loadCarrier(input);
    if (imageB == null || String(imageB).trim() === '') {
      return 'Error (image_combine): second image (imageB) is required - paste a "SIMG1:" carrier.';
    }
    const b = loadCarrier(imageB);
    const width = Math.min(a.width, b.width);
    const height = Math.min(a.height, b.height);
    const op = (combineOp || 'xor').toLowerCase();
    const out = new Uint8Array(width * height * 4);
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < width; x++) {
        const da = (y * a.width + x) * 4;
        const db = (y * b.width + x) * 4;
        const dd = (y * width + x) * 4;
        for (let c = 0; c < 3; c++) {
          const va = a.data[da + c], vb = b.data[db + c];
          let v;
          switch (op) {
            case 'add': v = va + vb; break;
            case 'sub': v = va - vb; break;
            case 'and': v = va & vb; break;
            case 'or': v = va | vb; break;
            case 'xor': default: v = va ^ vb; break;
          }
          out[dd + c] = v < 0 ? 0 : (v > 255 ? 255 : v);
        }
        out[dd + 3] = 255;
      }
    }
    return emitImage(width, height, out, outFmt);
  } catch (e) {
    return 'Error (image_combine): ' + e.message;
  }
}

// ---------------------------------------------------------------------------
// LSB extraction (ordered) + zsteg-style brute force.
// ---------------------------------------------------------------------------
// Parse a plane spec: "b1" -> plane 0 (LSB), "b2" -> plane 1 ... or a raw 0-7.
function parsePlaneToken(tok) {
  const t = String(tok).trim().toLowerCase();
  if (t === '') return null;
  let m;
  if ((m = /^b([1-8])$/.exec(t))) return parseInt(m[1], 10) - 1;
  const n = parseInt(t, 10);
  if (!Number.isNaN(n)) return Math.max(0, Math.min(7, n));
  return null;
}

function parsePlaneList(spec) {
  const toks = String(spec == null ? 'b1' : spec).split(/[,\s]+/).filter(Boolean);
  const planes = [];
  for (const t of toks) {
    const p = parsePlaneToken(t);
    if (p !== null) planes.push(p);
  }
  return planes.length ? planes : [0];
}

function channelIndices(order) {
  const o = String(order || 'r').toLowerCase();
  const map = { r: 0, g: 1, b: 2, a: 3 };
  const idx = [];
  for (const ch of o.split('')) if (map[ch] !== undefined) idx.push(map[ch]);
  return idx.length ? idx : [0];
}

/**
 * Collect LSB-style bits from an image per the given order, assemble bytes.
 * @returns {Uint8Array} the decoded bytes
 */
function collectBits(data, width, height, planes, chIdx, bitFirst, scan) {
  const bits = [];
  const pushPixel = (px) => {
    const base = px * 4;
    for (const ci of chIdx) {
      for (const pl of planes) bits.push((data[base + ci] >> pl) & 1);
    }
  };
  if (scan === 'yx') {
    for (let x = 0; x < width; x++) for (let y = 0; y < height; y++) pushPixel(y * width + x);
  } else {
    for (let i = 0; i < width * height; i++) pushPixel(i);
  }
  const nBytes = Math.floor(bits.length / 8);
  const bytes = new Uint8Array(nBytes);
  for (let i = 0; i < nBytes; i++) {
    let byte = 0;
    for (let k = 0; k < 8; k++) {
      const bit = bits[i * 8 + k];
      if (bitFirst === 'lsb') byte |= bit << k;          // first bit is LSB of byte
      else byte = (byte << 1) | bit;                      // first bit is MSB of byte
    }
    bytes[i] = byte;
  }
  return bytes;
}

function printableRuns(bytes, minRun) {
  const runs = [];
  let cur = '';
  for (let i = 0; i <= bytes.length; i++) {
    const b = i < bytes.length ? bytes[i] : -1;
    const ok = b === 0x09 || b === 0x0A || b === 0x0D || (b >= 0x20 && b <= 0x7E);
    if (ok) cur += String.fromCharCode(b);
    else { if (cur.length >= minRun) runs.push(cur); cur = ''; }
  }
  return runs;
}

export function lsbExtractOrdered(input, bitOrder, channelOrder, bit, scan) {
  try {
    const img = loadCarrier(input);
    const { data, width, height } = img;
    const planes = parsePlaneList(bitOrder);
    const chIdx = channelIndices(channelOrder);
    const bitFirst = (String(bit || 'msb').toLowerCase() === 'lsb') ? 'lsb' : 'msb';
    const scanMode = (String(scan || 'xy').toLowerCase() === 'yx') ? 'yx' : 'xy';
    const bytes = collectBits(data, width, height, planes, chIdx, bitFirst, scanMode);

    const planeLabel = planes.map(p => 'b' + (p + 1)).join('+');
    const chLabel = String(channelOrder || 'r').toLowerCase();
    const previewLen = Math.min(bytes.length, 64);
    let hexPreview = '';
    for (let i = 0; i < previewLen; i++) hexPreview += bytes[i].toString(16).padStart(2, '0');
    const runs = printableRuns(bytes, 4);
    const asciiAll = Array.from(bytes.subarray(0, Math.min(bytes.length, 4096)))
      .map(b => (b >= 0x20 && b <= 0x7E) ? String.fromCharCode(b) : '.').join('');

    return [
      `LSB ordered extract - ${planeLabel},${chLabel},${bitFirst},${scanMode}  (${width}x${height}, ${bytes.length} bytes)`,
      '-'.repeat(60),
      `Hex (first ${previewLen}): ${hexPreview}`,
      `ASCII (first ${Math.min(bytes.length, 4096)}): ${asciiAll}`,
      '',
      `Printable runs (>=4): ${runs.length ? runs.map(r => JSON.stringify(r)).join('  ') : '(none)'}`
    ].join('\n');
  } catch (e) {
    return 'Error (lsb_extract_ordered): ' + e.message;
  }
}

// Bounded zsteg-style sweep. 2 bit depths x 5 channel orders x 2 bit directions
// x 2 scans = 40 checks; each emits labelled printable candidates.
const ZSTEG_PLANES = [[0], [1]];                 // b1, b2 (LSB plane 0 / plane 1)
const ZSTEG_CHANNELS = ['r', 'g', 'b', 'rgb', 'bgr'];
const ZSTEG_BITS = ['lsb', 'msb'];
const ZSTEG_SCANS = ['xy', 'yx'];

export function zstegBrute(input, minRun) {
  try {
    const img = loadCarrier(input);
    const { data, width, height } = img;
    const min = Math.max(2, Math.min(64, parseInt(minRun, 10) || 6));
    const lines = [
      `zsteg-style LSB brute extract - ${width}x${height}, min printable run = ${min}`,
      '-'.repeat(60)
    ];
    let hits = 0;
    for (const planes of ZSTEG_PLANES) {
      const bLabel = 'b' + (planes[0] + 1);
      for (const chStr of ZSTEG_CHANNELS) {
        const chIdx = channelIndices(chStr);
        for (const bitFirst of ZSTEG_BITS) {
          for (const scan of ZSTEG_SCANS) {
            const bytes = collectBits(data, width, height, planes, chIdx, bitFirst, scan);
            const runs = printableRuns(bytes, min);
            if (runs.length) {
              // keep the longest few candidates to stay readable
              runs.sort((a, b) => b.length - a.length);
              const top = runs.slice(0, 3).map(r => JSON.stringify(r)).join('  ');
              lines.push(`${bLabel},${chStr},${bitFirst},${scan} .. text: ${top}`);
              hits++;
            }
          }
        }
      }
    }
    if (!hits) lines.push('(no printable candidates found in any of the 40 combinations)');
    return lines.join('\n');
  } catch (e) {
    return 'Error (zsteg_brute): ' + e.message;
  }
}

// Exposed for tests / UI seeding.
export { encodePNG, pngDataURL, parseMask, collectBits };

// ===========================================================================
// STRUCTURED HELPERS (for the Steganography view's Analyze workspace)
// Operate directly on a decoded {data,width,height} pixel buffer so the UI can
// flip through planes and extract LSB streams without re-encoding a carrier
// for every step. Semantics match the text/image operations above.
// ===========================================================================

/** Same output as plane_filter, as raw RGBA (Uint8ClampedArray). channel: r|g|b|a|all. */
export function planeFilterRGBA(img, channel, plane) {
  const { data, width, height } = img;
  const ch = (channel || 'r').toLowerCase();
  const p = Math.max(0, Math.min(7, parseInt(plane, 10) || 0));
  const offs = ch === 'all' ? [0, 1, 2] : [CHANNEL_OFFSET[ch] !== undefined ? CHANNEL_OFFSET[ch] : 0];
  const n = width * height;
  const out = new Uint8ClampedArray(n * 4);
  for (let i = 0; i < n; i++) {
    const base = i * 4;
    let bit = 0;
    for (let k = 0; k < offs.length; k++) bit |= (data[base + offs[k]] >> p) & 1;
    const v = bit ? 255 : 0;
    out[base] = v; out[base + 1] = v; out[base + 2] = v; out[base + 3] = 255;
  }
  return out;
}

/**
 * Pixelwise combine of two decoded images (image_combine semantics for
 * xor/add/sub/and/or), plus 'diff' (absolute difference) and 'blend'
 * (alpha mix, alpha 0..1 = weight of the second image).
 * Returns { data, width, height } over the overlapping area.
 */
export function combineRGBA(a, b, op, alpha = 0.5) {
  const width = Math.min(a.width, b.width);
  const height = Math.min(a.height, b.height);
  const o = (op || 'xor').toLowerCase();
  const w2 = Math.max(0, Math.min(1, Number(alpha)));
  const out = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const da = (y * a.width + x) * 4;
      const db = (y * b.width + x) * 4;
      const dd = (y * width + x) * 4;
      for (let c = 0; c < 3; c++) {
        const va = a.data[da + c], vb = b.data[db + c];
        let v;
        switch (o) {
          case 'add': v = va + vb; break;
          case 'sub': v = va - vb; break;
          case 'and': v = va & vb; break;
          case 'or': v = va | vb; break;
          case 'diff': v = Math.abs(va - vb); break;
          case 'blend': v = Math.round(va * (1 - w2) + vb * w2); break;
          case 'xor': default: v = va ^ vb; break;
        }
        out[dd + c] = v;
      }
      out[dd + 3] = 255;
    }
  }
  return { data: out, width, height };
}

/**
 * Fast ordered LSB extraction straight into bytes (no intermediate bit array).
 * opts:
 *   planes   : array of bit indices 0..7, read in the given order per channel (default [0])
 *   channels : array of channel offsets 0..3 (r,g,b,a), read in the given order (default [0,1,2])
 *   bitFirst : 'msb' (first extracted bit is the byte's MSB, default) | 'lsb'
 *   scan     : 'xy' rows (default) | 'yx' columns
 *   maxBytes : stop after this many bytes (default: everything)
 * Equivalent to collectBits(...) for the same settings.
 * @returns {Uint8Array}
 */
export function lsbExtractBytes(data, width, height, opts = {}) {
  const planes = (opts.planes && opts.planes.length) ? opts.planes : [0];
  const channels = (opts.channels && opts.channels.length) ? opts.channels : [0, 1, 2];
  const lsbFirst = opts.bitFirst === 'lsb';
  const colScan = opts.scan === 'yx';
  const totalBits = width * height * planes.length * channels.length;
  const fullBytes = Math.floor(totalBits / 8);
  const limit = opts.maxBytes != null ? Math.min(fullBytes, Math.max(0, opts.maxBytes | 0)) : fullBytes;
  const out = new Uint8Array(limit);
  if (limit === 0) return out;
  let cur = 0, nb = 0, pos = 0;
  const nPix = width * height;
  for (let k = 0; k < nPix; k++) {
    const px = colScan ? ((k % height) * width + Math.floor(k / height)) : k;
    const base = px * 4;
    for (let ci = 0; ci < channels.length; ci++) {
      const v = data[base + channels[ci]];
      for (let pi = 0; pi < planes.length; pi++) {
        const bit = (v >> planes[pi]) & 1;
        if (lsbFirst) cur |= bit << nb; else cur = (cur << 1) | bit;
        if (++nb === 8) {
          out[pos++] = cur & 0xFF; cur = 0; nb = 0;
          if (pos >= limit) return out;
        }
      }
    }
  }
  return out;
}
