// Exact image decoders for steganography work: PNG (all colour types, bit depths,
// Adam7, APNG frames, chunk/zlib anomalies), BMP (1-32 bpp, RLE4/RLE8, bitfields,
// header gaps, row padding, trailing bytes), GIF (all frames, LZW, extensions,
// palettes) and TIFF (IFD walk, uncompressed strips, coverage map).
// No canvas: alpha and raw sample values stay exact (canvas premultiplies alpha).

import {
  inputBytes, u16be, u16le, u32be, u32le, i32le, crc32, latin1, pako, concatBytes, base64ToBytes,
} from './common.js';
import { trimEndNul } from '../util/trimEnd.js';

export const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** Pixel budget for any decoded raster (and for each GIF frame / the composited GIF canvas). */
export let MAX_PIXELS = 30e6;
export function setPixelBudget(n) { MAX_PIXELS = Math.max(1e5, +n || 30e6); }
function budgetError(kind, w, h) { return new Error(`${kind} ${w}x${h} (${(w * h / 1e6).toFixed(1)} megapixels) exceeds the ${(MAX_PIXELS / 1e6).toFixed(0)}-megapixel safety limit`); }

const ADAM7 = [
  [0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2],
];

function isPng(b) { return b.length >= 8 && PNG_SIG.every((v, i) => b[i] === v); }

/** Walk PNG chunks with CRC check. Never throws. */
export function pngChunks(b) {
  const chunks = [];
  const warnings = [];
  let off = 8;
  let iendEnd = -1;
  while (off + 8 <= b.length) {
    const len = u32be(b, off);
    const type = latin1(b, off + 4, off + 8);
    const dataStart = off + 8;
    if (dataStart + len + 4 > b.length) {
      warnings.push(`chunk ${JSON.stringify(type)} at ${off} declares ${len} bytes but only ${b.length - dataStart} remain`);
      chunks.push({ type, offset: off, length: len, dataStart, truncated: true, data: b.subarray(dataStart, Math.min(b.length, dataStart + len)), crcOk: false });
      off = b.length;
      break;
    }
    const stored = u32be(b, dataStart + len);
    const computed = crc32(b, off + 4, dataStart + len);
    chunks.push({ type, offset: off, length: len, dataStart, data: b.subarray(dataStart, dataStart + len), crc: stored, crcComputed: computed, crcOk: stored === computed });
    off = dataStart + len + 4;
    if (type === 'IEND') { iendEnd = off; break; }
  }
  return { chunks, warnings, end: iendEnd >= 0 ? iendEnd : off, trailing: iendEnd >= 0 && iendEnd < b.length ? b.subarray(iendEnd) : new Uint8Array(0) };
}

const CT_NAMES = { 0: 'gray', 2: 'rgb', 3: 'palette', 4: 'graya', 6: 'rgba' };
const CT_CH = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };

function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

/** Unfilter one pass. Returns { rows: Uint8Array[], filters: Uint8Array, consumed, bad: [] }. */
function unfilterPass(data, pos, w, h, bpp, bitsPerPixel) {
  const rowBytes = Math.ceil((w * bitsPerPixel) / 8);
  const rows = [];
  const filters = new Uint8Array(h);
  const bad = [];
  let prev = new Uint8Array(rowBytes);
  for (let y = 0; y < h; y++) {
    const row = new Uint8Array(rowBytes);
    if (pos >= data.length) { rows.push(row); filters[y] = 255; bad.push(y); prev = row; continue; }
    const ft = data[pos++];
    filters[y] = ft;
    const avail = Math.min(rowBytes, data.length - pos);
    row.set(data.subarray(pos, pos + avail));
    pos += avail;
    if (avail < rowBytes) bad.push(y);
    switch (ft) {
      case 0: break;
      case 1: for (let i = bpp; i < rowBytes; i++) row[i] = (row[i] + row[i - bpp]) & 0xff; break;
      case 2: for (let i = 0; i < rowBytes; i++) row[i] = (row[i] + prev[i]) & 0xff; break;
      case 3: for (let i = 0; i < rowBytes; i++) row[i] = (row[i] + ((i >= bpp ? row[i - bpp] : 0) + prev[i] >> 1)) & 0xff; break;
      case 4: for (let i = 0; i < rowBytes; i++) row[i] = (row[i] + paeth(i >= bpp ? row[i - bpp] : 0, prev[i], i >= bpp ? prev[i - bpp] : 0)) & 0xff; break;
      default: bad.push(y); break;
    }
    rows.push(row);
    prev = row;
  }
  return { rows, filters, pos, rowBytes, bad };
}

function readSample(row, x, ch, nCh, depth) {
  if (depth === 8) return row[x * nCh + ch];
  if (depth === 16) { const o = (x * nCh + ch) * 2; return (row[o] << 8) | row[o + 1]; }
  const bitPos = (x * nCh + ch) * depth;
  const byte = row[bitPos >> 3];
  const shift = 8 - (bitPos & 7) - depth;
  return (byte >> shift) & ((1 << depth) - 1);
}

/**
 * Decode PNG bytes. opts.width/opts.height override IHDR (repair previews).
 * Returns the unified image object (see loadImage) plus PNG specifics.
 */
export function decodePng(b, opts = {}) {
  const { chunks, warnings, trailing, end } = pngChunks(b);
  const ihdr = chunks.find((c) => c.type === 'IHDR');
  if (!ihdr || ihdr.data.length < 13) throw new Error('PNG has no valid IHDR chunk');
  const d = ihdr.data;
  let width = u32be(d, 0), height = u32be(d, 4);
  if (opts.width) width = opts.width;
  if (opts.height) height = opts.height;
  const depth = d[8], ct = d[9], interlace = d[12];
  if (!(ct in CT_CH)) throw new Error(`PNG colour type ${ct} is not valid`);
  if (![1, 2, 4, 8, 16].includes(depth)) throw new Error(`PNG bit depth ${depth} is not valid`);
  if (width <= 0 || height <= 0) throw new Error(`PNG dimensions ${width}x${height} are zero (try the IHDR repair operation)`);
  if (width * height > MAX_PIXELS) throw budgetError('PNG image', width, height);
  const nCh = CT_CH[ct];
  const bitsPerPixel = depth * nCh;
  const bpp = Math.max(1, bitsPerPixel >> 3);
  const plte = chunks.find((c) => c.type === 'PLTE');
  const trns = chunks.find((c) => c.type === 'tRNS');
  let palette = null;
  if (plte) {
    const n = Math.floor(plte.data.length / 3);
    palette = new Uint8Array(n * 4);
    for (let i = 0; i < n; i++) {
      palette[i * 4] = plte.data[i * 3]; palette[i * 4 + 1] = plte.data[i * 3 + 1]; palette[i * 4 + 2] = plte.data[i * 3 + 2];
      palette[i * 4 + 3] = ct === 3 && trns && i < trns.data.length ? trns.data[i] : 255;
    }
  }
  // IDAT stream (only IDAT chunks before first fdAT/IEND)
  const idats = chunks.filter((c) => c.type === 'IDAT');
  const zdata = concatBytes(idats.map((c) => c.data));
  const inf = new pako.Inflate();
  const parts = [];
  inf.onData = (c) => parts.push(c);
  let inflateError = null;
  try { inf.push(zdata, true); } catch (e) { inflateError = e.message; }
  if (inf.err) inflateError = inf.msg || ('zlib error ' + inf.err);
  const inflated = concatBytes(parts);
  const consumed = inf.strm ? inf.strm.next_in : zdata.length;
  const idatTail = inf.ended && consumed < zdata.length ? zdata.subarray(consumed) : new Uint8Array(0);
  if (!inf.ended && !inflateError) inflateError = 'zlib stream is truncated (no final block)';

  let rows = [], filters = [], passes = null, expected = 0, pos = 0, badRows = [];
  if (!interlace) {
    const r = unfilterPass(inflated, 0, width, height, bpp, bitsPerPixel);
    rows = r.rows; filters = r.filters; pos = r.pos; badRows = r.bad;
    expected = height * (r.rowBytes + 1);
  } else {
    passes = [];
    for (const [x0, y0, dx, dy] of ADAM7) {
      const pw = width > x0 ? Math.ceil((width - x0) / dx) : 0;
      const ph = height > y0 ? Math.ceil((height - y0) / dy) : 0;
      if (pw === 0 || ph === 0) { passes.push({ pw, ph, rows: [], filters: new Uint8Array(0) }); continue; }
      const r = unfilterPass(inflated, pos, pw, ph, bpp, bitsPerPixel);
      passes.push({ pw, ph, x0, y0, dx, dy, rows: r.rows, filters: r.filters, rowBytes: r.rowBytes });
      expected += ph * (r.rowBytes + 1);
      pos = r.pos;
      badRows.push(...r.bad.map((y) => `pass row ${y}`));
    }
  }
  const extraInflated = inflated.length > expected ? inflated.subarray(expected) : new Uint8Array(0);
  if (inflated.length < expected) warnings.push(`inflated image data is ${inflated.length} bytes, ${expected} expected for ${width}x${height} (missing rows are zero-filled)`);

  // samples
  const npx = width * height;
  const samples = depth === 16 ? new Uint16Array(npx * nCh) : new Uint8Array(npx * nCh);
  if (!interlace) {
    for (let y = 0; y < height; y++) {
      const row = rows[y];
      const base = y * width * nCh;
      if (depth === 8) samples.set(row.subarray(0, width * nCh), base);
      else for (let x = 0; x < width; x++) for (let c = 0; c < nCh; c++) samples[base + x * nCh + c] = readSample(row, x, c, nCh, depth);
    }
  } else {
    for (const p of passes) {
      if (!p.rows.length) continue;
      for (let py = 0; py < p.ph; py++) {
        const row = p.rows[py];
        const y = p.y0 + py * p.dy;
        for (let px = 0; px < p.pw; px++) {
          const x = p.x0 + px * p.dx;
          const base = (y * width + x) * nCh;
          for (let c = 0; c < nCh; c++) samples[base + c] = readSample(row, px, c, nCh, depth);
        }
      }
    }
  }
  // tRNS for gray/rgb
  let trnsKey = null;
  if (trns && ct === 0 && trns.data.length >= 2) trnsKey = [u16be(trns.data, 0)];
  if (trns && ct === 2 && trns.data.length >= 6) trnsKey = [u16be(trns.data, 0), u16be(trns.data, 2), u16be(trns.data, 4)];

  // APNG
  let apng = null;
  const actl = chunks.find((c) => c.type === 'acTL');
  if (actl) apng = { numFrames: actl.data.length >= 8 ? u32be(actl.data, 0) : 0, numPlays: actl.data.length >= 8 ? u32be(actl.data, 4) : 0 };

  const img = {
    format: 'png', width, height, bitDepth: depth, colorType: CT_NAMES[ct], pngColorType: ct, nChannels: nCh, interlace,
    samples, palette, trnsKey, hasAlpha: ct === 4 || ct === 6 || !!trns,
    alphaUsed: (ct & 4) !== 0,
    rows: interlace ? null : rows, filters, passes, inflated, expectedInflated: expected, extraInflated, idatTail, inflateError,
    chunks, trailing, end, warnings, badRows,
    ihdrDeclared: { width: u32be(d, 0), height: u32be(d, 4) }, ihdrCrcOk: ihdr.crcOk, apng,
  };
  return img;
}

/** 8-bit RGBA view of any decoded image (palette resolved, 16-bit high byte, gray expanded and scaled). */
export function toRGBA(img) {
  if (img.rgba) return img.rgba;
  const { width, height, nChannels: n, samples, bitDepth: dep, colorType } = img;
  const out = new Uint8Array(width * height * 4);
  const scale = (v) => (dep === 16 ? v >> 8 : dep === 8 ? v : Math.round((v * 255) / ((1 << dep) - 1)));
  for (let i = 0; i < width * height; i++) {
    const o = i * 4, s = i * n;
    if (colorType === 'palette') {
      const idx = samples[s];
      const p = img.palette;
      if (p && idx * 4 + 3 < p.length) { out[o] = p[idx * 4]; out[o + 1] = p[idx * 4 + 1]; out[o + 2] = p[idx * 4 + 2]; out[o + 3] = p[idx * 4 + 3]; }
      else out[o + 3] = 255;
    } else if (colorType === 'gray' || colorType === 'graya') {
      const g = scale(samples[s]);
      out[o] = out[o + 1] = out[o + 2] = g;
      out[o + 3] = colorType === 'graya' ? scale(samples[s + 1]) : (img.trnsKey && samples[s] === img.trnsKey[0] ? 0 : 255);
    } else {
      out[o] = scale(samples[s]); out[o + 1] = scale(samples[s + 1]); out[o + 2] = scale(samples[s + 2]);
      out[o + 3] = colorType === 'rgba' ? scale(samples[s + 3]) : (img.trnsKey && samples[s] === img.trnsKey[0] && samples[s + 1] === img.trnsKey[1] && samples[s + 2] === img.trnsKey[2] ? 0 : 255);
    }
  }
  img.rgba = out;
  return out;
}

/**
 * Per-pixel channel values with the semantics of the classic Ruby LSB scanner:
 * palette -> palette RGB(A); gray -> r=g=b=raw sample (raw bit depth, 16-bit kept);
 * 16-bit samples kept as 16-bit values; alpha = 255/65535 when the image has none.
 */
export function colorPlanes(img) {
  if (img._planes) return img._planes;
  const { width, height, nChannels: n, samples, colorType, bitDepth } = img;
  const N = width * height;
  const A = bitDepth === 16 ? Uint16Array : Uint8Array;
  const r = new A(N), g = new A(N), b = new A(N), a = new A(N);
  const full = bitDepth === 16 ? 65535 : 255;
  for (let i = 0; i < N; i++) {
    const s = i * n;
    if (colorType === 'palette') {
      const idx = samples[s];
      const p = img.palette;
      if (p && idx * 4 + 3 < p.length) { r[i] = p[idx * 4]; g[i] = p[idx * 4 + 1]; b[i] = p[idx * 4 + 2]; a[i] = p[idx * 4 + 3]; }
      else a[i] = 255;
    } else if (colorType === 'gray' || colorType === 'graya') {
      r[i] = g[i] = b[i] = samples[s];
      a[i] = colorType === 'graya' ? samples[s + 1] : full;
    } else {
      r[i] = samples[s]; g[i] = samples[s + 1]; b[i] = samples[s + 2];
      a[i] = colorType === 'rgba' ? samples[s + 3] : full;
    }
  }
  img._planes = { r, g, b, a };
  return img._planes;
}

// ---------------------------------------------------------------------------
// BMP
// ---------------------------------------------------------------------------

function maskInfo(m) {
  if (!m) return { shift: 0, bits: 0 };
  let shift = 0; while (shift < 32 && !((m >>> shift) & 1)) shift++;
  let bits = 0; while (shift + bits < 32 && ((m >>> (shift + bits)) & 1)) bits++;
  return { shift, bits };
}

export function decodeBmp(b) {
  const warnings = [];
  if (b.length < 26 || b[0] !== 0x42 || b[1] !== 0x4d) throw new Error('not a BMP file (no "BM" signature)');
  const fileSize = u32le(b, 2);
  const pixOff = u32le(b, 10);
  const dibSize = u32le(b, 14);
  let width, height, planes, bpc, comp = 0, sizeImage = 0, clrUsed = 0;
  let masks = null;
  if (dibSize === 12) {
    width = u16le(b, 18); height = (b[20] | (b[21] << 8)) << 16 >> 16; planes = u16le(b, 22); bpc = u16le(b, 24);
  } else {
    if (b.length < 54) throw new Error('BMP header truncated');
    width = i32le(b, 18); height = i32le(b, 22); planes = u16le(b, 26); bpc = u16le(b, 28);
    comp = u32le(b, 30); sizeImage = u32le(b, 34); clrUsed = u32le(b, 46);
    if (comp === 3 || comp === 6) {
      if (dibSize >= 52) masks = [u32le(b, 54), u32le(b, 58), u32le(b, 62), dibSize >= 56 ? u32le(b, 66) : 0];
      else if (b.length >= 54 + 12) masks = [u32le(b, 54), u32le(b, 58), u32le(b, 62), comp === 6 && b.length >= 70 ? u32le(b, 66) : 0];
    }
  }
  const topDown = height < 0;
  const H = Math.abs(height);
  if (width <= 0 || H <= 0) throw new Error(`BMP dimensions ${width}x${height} are not valid`);
  if (width * H > MAX_PIXELS) throw budgetError('BMP image', width, H);
  // palette
  const palStart = 14 + dibSize + (dibSize === 40 && (comp === 3 || comp === 6) ? (comp === 6 ? 16 : 12) : 0);
  const entry = dibSize === 12 ? 3 : 4;
  let palette = null;
  let paletteCount = 0;
  if (bpc <= 8) {
    paletteCount = clrUsed || (1 << bpc);
    const maxFit = Math.max(0, Math.floor((pixOff - palStart) / entry));
    if (paletteCount > maxFit) { warnings.push(`palette declares ${paletteCount} entries but only ${maxFit} fit before the pixel data`); paletteCount = maxFit; }
    palette = new Uint8Array(paletteCount * 4);
    for (let i = 0; i < paletteCount; i++) {
      const o = palStart + i * entry;
      if (o + 3 > b.length) break;
      palette[i * 4] = b[o + 2]; palette[i * 4 + 1] = b[o + 1]; palette[i * 4 + 2] = b[o]; palette[i * 4 + 3] = 255;
    }
  }
  const palEnd = palStart + paletteCount * entry;
  const gap = pixOff > palEnd ? { offset: palEnd, length: pixOff - palEnd, data: b.subarray(palEnd, Math.min(b.length, pixOff)) } : null;
  const rowSize = Math.floor((bpc * width + 31) / 32) * 4;
  const usedRowBytes = Math.ceil((bpc * width) / 8);
  const N = width * H;
  const isPal = bpc <= 8;
  const nCh = isPal ? 1 : (bpc === 32 || (masks && masks[3]) ? 4 : 3);
  const samples = new Uint8Array(N * nCh);
  const rows = [];
  let pixEnd = pixOff;
  const rle = comp === 1 || comp === 2;
  const rleInfo = rle ? { escapes: { eol: 0, eof: 0, delta: 0, absolute: 0 }, oddities: [] } : null;
  if (!rle) {
    for (let fy = 0; fy < H; fy++) {
      const y = topDown ? fy : H - 1 - fy;
      const o = pixOff + fy * rowSize;
      const row = new Uint8Array(rowSize);
      if (o < b.length) row.set(b.subarray(o, Math.min(b.length, o + rowSize)));
      if (o + rowSize > b.length) warnings.push(`pixel row ${fy} (file order) truncated`);
      rows[y] = row;
    }
    pixEnd = pixOff + rowSize * H;
    const mi = masks ? masks.map(maskInfo) : null;
    for (let y = 0; y < H; y++) {
      const row = rows[y];
      for (let x = 0; x < width; x++) {
        const s = (y * width + x) * nCh;
        if (isPal) {
          const bitPos = x * bpc;
          samples[s] = bpc === 8 ? row[x] : (row[bitPos >> 3] >> (8 - (bitPos & 7) - bpc)) & ((1 << bpc) - 1);
        } else if (bpc === 24) {
          samples[s] = row[x * 3 + 2]; samples[s + 1] = row[x * 3 + 1]; samples[s + 2] = row[x * 3];
        } else if (bpc === 32 && !masks) {
          samples[s] = row[x * 4 + 2]; samples[s + 1] = row[x * 4 + 1]; samples[s + 2] = row[x * 4]; samples[s + 3] = row[x * 4 + 3];
        } else if (bpc === 16 || bpc === 32) {
          const v = bpc === 16 ? u16le(row, x * 2) : u32le(row, x * 4);
          const m = mi || [{ shift: 10, bits: 5 }, { shift: 5, bits: 5 }, { shift: 0, bits: 5 }, { shift: 0, bits: 0 }];
          for (let c = 0; c < nCh; c++) {
            const { shift, bits } = m[c];
            const raw = bits ? ((v >>> shift) & ((1 << bits) - 1)) : 0;
            samples[s + c] = bits >= 8 ? raw >> (bits - 8) : bits ? Math.round((raw * 255) / ((1 << bits) - 1)) : 255;
          }
        }
      }
    }
  } else {
    // RLE8 / RLE4 (bottom-up), records escapes and anomalies
    let x = 0, fy = 0, p = pixOff;
    const idx = new Uint8Array(N);
    const put = (v) => {
      if (x < width && fy < H) idx[(H - 1 - fy) * width + x] = v;
      else rleInfo.oddities.push(`pixel written outside the image at x=${x}, row=${fy}`);
      x++;
    };
    while (p + 1 < b.length) {
      const c0 = b[p], c1 = b[p + 1]; p += 2;
      if (c0 > 0) {
        for (let i = 0; i < c0; i++) put(comp === 1 ? c1 : (i & 1 ? c1 & 15 : c1 >> 4));
      } else if (c1 === 0) { rleInfo.escapes.eol++; if (x !== width && x !== 0) rleInfo.oddities.push(`end-of-line at x=${x} (width ${width}) on row ${fy}`); x = 0; fy++; }
      else if (c1 === 1) { rleInfo.escapes.eof++; break; }
      else if (c1 === 2) { rleInfo.escapes.delta++; if (p + 1 < b.length) { x += b[p]; fy += b[p + 1]; p += 2; } }
      else {
        rleInfo.escapes.absolute++;
        const n = c1;
        const nbytes = comp === 1 ? n : Math.ceil(n / 2);
        for (let i = 0; i < n; i++) put(comp === 1 ? b[p + i] : (i & 1 ? b[p + (i >> 1)] & 15 : b[p + (i >> 1)] >> 4));
        const padded = nbytes + (nbytes & 1);
        if (nbytes & 1 && b[p + nbytes] !== 0) rleInfo.oddities.push(`non-zero pad byte 0x${b[p + nbytes].toString(16)} after absolute run at offset ${p + nbytes}`);
        p += padded;
      }
      if (fy > H + 1) { rleInfo.oddities.push('rows beyond image height'); break; }
    }
    pixEnd = p;
    samples.set(idx);
    for (let y = 0; y < H; y++) rows[y] = idx.subarray(y * width, (y + 1) * width);
    if (rleInfo.escapes.eof === 0) rleInfo.oddities.push('no end-of-bitmap escape');
  }
  const declaredEnd = sizeImage && rle ? pixOff + sizeImage : pixEnd;
  const trailStart = Math.max(pixEnd, rle ? pixEnd : 0);
  const trailing = trailStart < b.length ? b.subarray(trailStart) : new Uint8Array(0);
  return {
    format: 'bmp', width, height: H, bitDepth: isPal ? bpc : 8, bmpBitCount: bpc, compression: comp, colorType: isPal ? 'palette' : nCh === 4 ? 'rgba' : 'rgb',
    nChannels: nCh, samples, palette, hasAlpha: nCh === 4, alphaUsed: nCh === 4, rows, rowSize, usedRowBytes, topDown, pixOff, pixEnd, declaredEnd,
    dibSize, fileSizeField: fileSize, gap, trailing, masks, rleInfo, paletteCount, palStart, warnings,
  };
}

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

function lzwDecode(data, minCode, count) {
  const out = new Uint8Array(count);
  const clear = 1 << minCode, eoi = clear + 1;
  let codeSize = minCode + 1, next = eoi + 1;
  const prefix = new Int32Array(4096), suffix = new Uint8Array(4096), lenArr = new Uint16Array(4096);
  for (let i = 0; i < clear; i++) { prefix[i] = -1; suffix[i] = i; lenArr[i] = 1; }
  let prev = -1, op = 0, bitBuf = 0, bitCnt = 0, i = 0;
  let sawEoi = false;
  const stack = new Uint8Array(4097);
  while (op < count) {
    while (bitCnt < codeSize && i < data.length) { bitBuf |= data[i++] << bitCnt; bitCnt += 8; }
    if (bitCnt < codeSize) break;
    const code = bitBuf & ((1 << codeSize) - 1);
    bitBuf >>>= codeSize; bitCnt -= codeSize;
    if (code === clear) { codeSize = minCode + 1; next = eoi + 1; prev = -1; continue; }
    if (code === eoi) { sawEoi = true; break; }
    let c = code, first;
    if (code > next || (code === next && prev < 0)) break; // corrupt
    let sp = 0;
    if (code === next) { c = prev; }
    while (c >= 0 && sp < 4097) { stack[sp++] = suffix[c]; c = prefix[c]; }
    first = stack[sp - 1];
    while (sp > 0 && op < count) out[op++] = stack[--sp];
    if (code === next && op < count) out[op++] = first;
    if (prev >= 0 && next < 4096) { prefix[next] = prev; suffix[next] = first; lenArr[next] = lenArr[prev] + 1; next++; if (next === (1 << codeSize) && codeSize < 12) codeSize++; }
    prev = code;
  }
  // All pixels decoded: the end code normally follows (possibly after clear codes); consume it so
  // its bits are not counted as data after the end code.
  if (!sawEoi && op >= count) {
    for (let guard = 0; guard < 4; guard++) {
      while (bitCnt < codeSize && i < data.length) { bitBuf |= data[i++] << bitCnt; bitCnt += 8; }
      if (bitCnt < codeSize) break;
      const code = bitBuf & ((1 << codeSize) - 1);
      if (code === clear) { bitBuf >>>= codeSize; bitCnt -= codeSize; codeSize = minCode + 1; continue; }
      if (code === eoi) { bitBuf >>>= codeSize; bitCnt -= codeSize; sawEoi = true; }
      break;
    }
  }
  return { indices: out, produced: op, sawEoi, consumedBits: i * 8 - bitCnt, dataLength: data.length };
}

function readSubBlocks(b, p) {
  const parts = [];
  const sizes = [];
  while (p < b.length) {
    const n = b[p++];
    if (n === 0) break;
    parts.push(b.subarray(p, Math.min(b.length, p + n)));
    sizes.push(n);
    p += n;
  }
  return { data: concatBytes(parts), end: p, sizes };
}

export function decodeGif(b) {
  if (b.length < 13 || latin1(b, 0, 3) !== 'GIF') throw new Error('not a GIF file');
  const warnings = [];
  const version = latin1(b, 3, 6);
  const screenW = u16le(b, 6), screenH = u16le(b, 8);
  const flags = b[10];
  const bgIndex = b[11], aspect = b[12];
  let p = 13;
  let gct = null;
  if (flags & 0x80) {
    const n = 2 << (flags & 7);
    gct = new Uint8Array(n * 4);
    for (let i = 0; i < n; i++) { gct[i * 4] = b[p + i * 3]; gct[i * 4 + 1] = b[p + i * 3 + 1]; gct[i * 4 + 2] = b[p + i * 3 + 2]; gct[i * 4 + 3] = 255; }
    p += n * 3;
  }
  const frames = [];
  const extensions = [];
  let gce = null;
  let decodedTotal = 0;
  let trailerAt = -1;
  while (p < b.length) {
    const t = b[p];
    if (t === 0x3b) { trailerAt = p; p++; break; }
    if (t === 0x21) {
      const label = b[p + 1];
      const start = p;
      if (label === 0xf9 && b[p + 2] === 4) {
        const f = b[p + 3];
        gce = { offset: p, disposal: (f >> 2) & 7, userInput: (f >> 1) & 1, transparentFlag: f & 1, reservedBits: f >> 5, delay: u16le(b, p + 4), transparentIndex: b[p + 6] };
        const sb = readSubBlocks(b, p + 2);
        if (sb.data.length !== 4) warnings.push(`graphic control extension at ${p} carries ${sb.data.length} bytes (4 expected)`);
        p = sb.end;
        extensions.push({ kind: 'graphic-control', offset: start, ...gce });
      } else if (label === 0xff) {
        const bl = b[p + 2];
        const ident = latin1(b, p + 3, p + 3 + Math.min(bl, 11));
        const sb = readSubBlocks(b, p + 3 + bl);
        extensions.push({ kind: 'application', offset: start, identifier: ident, data: sb.data, blockSizes: sb.sizes });
        p = sb.end;
      } else if (label === 0xfe) {
        const sb = readSubBlocks(b, p + 2);
        extensions.push({ kind: 'comment', offset: start, data: sb.data });
        p = sb.end;
      } else if (label === 0x01) {
        const bl = b[p + 2];
        const sb = readSubBlocks(b, p + 3 + bl);
        extensions.push({ kind: 'plain-text', offset: start, header: b.subarray(p + 3, p + 3 + bl), data: sb.data });
        p = sb.end;
      } else {
        const sb = readSubBlocks(b, p + 2);
        extensions.push({ kind: 'unknown-0x' + label.toString(16), offset: start, data: sb.data });
        p = sb.end;
      }
      continue;
    }
    if (t === 0x2c) {
      const off = p;
      const left = u16le(b, p + 1), top = u16le(b, p + 3), fw = u16le(b, p + 5), fh = u16le(b, p + 7);
      const f = b[p + 9];
      p += 10;
      let lct = null;
      if (f & 0x80) {
        const n = 2 << (f & 7);
        lct = new Uint8Array(n * 4);
        for (let i = 0; i < n; i++) { lct[i * 4] = b[p + i * 3]; lct[i * 4 + 1] = b[p + i * 3 + 1]; lct[i * 4 + 2] = b[p + i * 3 + 2]; lct[i * 4 + 3] = 255; }
        p += n * 3;
      }
      const minCode = b[p++];
      const sb = readSubBlocks(b, p);
      p = sb.end;
      const count = fw * fh;
      if (count > MAX_PIXELS || decodedTotal + count > 4 * MAX_PIXELS) {
        warnings.push(`frame ${frames.length} (${fw}x${fh}) not decoded: ${count > MAX_PIXELS ? 'exceeds the pixel safety limit' : 'total decoded pixels over all frames exceed four times the pixel safety limit'}`);
        frames.push({ index: frames.length, offset: off, left, top, width: fw, height: fh, interlaced: !!(f & 0x40), localPalette: lct, sortFlag: !!(f & 0x20), lzwMinCode: minCode, lzwBytes: sb.data.length, lzwBlockSizes: sb.sizes, indices: new Uint8Array(0), produced: 0, sawEoi: false, unusedLzwBits: 0, skipped: true, gce: gce ? { ...gce } : null });
        gce = null;
        continue;
      }
      decodedTotal += count;
      let dec = { indices: new Uint8Array(count), produced: 0, sawEoi: false };
      if (minCode >= 1 && minCode <= 11) dec = lzwDecode(sb.data, minCode, count);
      else warnings.push(`frame ${frames.length}: invalid LZW minimum code size ${minCode}`);
      let indices = dec.indices;
      if (f & 0x40) {
        const di = new Uint8Array(count);
        let r = 0;
        for (const [start, step] of [[0, 8], [4, 8], [2, 4], [1, 2]]) for (let y = start; y < fh; y += step) { di.set(indices.subarray(r * fw, (r + 1) * fw), y * fw); r++; }
        indices = di;
      }
      if (dec.produced < count) warnings.push(`frame ${frames.length}: LZW data produced ${dec.produced} of ${count} pixels`);
      frames.push({
        index: frames.length, offset: off, left, top, width: fw, height: fh, interlaced: !!(f & 0x40), localPalette: lct, sortFlag: !!(f & 0x20),
        lzwMinCode: minCode, lzwBytes: sb.data.length, lzwBlockSizes: sb.sizes, indices, produced: dec.produced, sawEoi: dec.sawEoi,
        unusedLzwBits: dec.consumedBits != null ? sb.data.length * 8 - dec.consumedBits : 0,
        gce: gce ? { ...gce } : null,
      });
      gce = null;
      continue;
    }
    warnings.push(`unexpected block byte 0x${t.toString(16)} at offset ${p}; parsing stopped`);
    break;
  }
  if (trailerAt < 0) warnings.push('no GIF trailer (0x3B) found');
  const trailing = trailerAt >= 0 && p < b.length ? b.subarray(p) : new Uint8Array(0);
  const img = {
    format: 'gif', version, width: screenW, height: screenH, globalPalette: gct, gctSorted: !!(flags & 0x08), colorResolution: ((flags >> 4) & 7) + 1, bgIndex, aspect,
    frames, extensions, trailing, trailerAt, warnings,
  };
  // logical screen: never allocate a declared screen larger than the budget; crop to the frames actually present
  let width = screenW, height = screenH;
  if (width * height > MAX_PIXELS) {
    const live = frames.filter((fr) => !fr.skipped && fr.width * fr.height > 0);
    if (!live.length) throw new Error(`GIF logical screen ${screenW}x${screenH} exceeds the ${(MAX_PIXELS / 1e6).toFixed(0)}-megapixel safety limit and no decodable frame is present`);
    const x0 = Math.min(...live.map((fr) => fr.left)), y0 = Math.min(...live.map((fr) => fr.top));
    const x1 = Math.max(...live.map((fr) => fr.left + fr.width)), y1 = Math.max(...live.map((fr) => fr.top + fr.height));
    if ((x1 - x0) * (y1 - y0) > MAX_PIXELS) throw budgetError('GIF frame area', x1 - x0, y1 - y0);
    for (const fr of frames) { fr.left -= x0; fr.top -= y0; }
    width = x1 - x0; height = y1 - y0;
    warnings.push(`logical screen ${screenW}x${screenH} exceeds the pixel safety limit; showing the ${width}x${height} area covered by frames (offset ${x0},${y0})`);
  }
  img.width = width; img.height = height; img.screenWidth = screenW; img.screenHeight = screenH;
  // first frame as the main image (indices on logical screen)
  const first = frames.find((fr) => !fr.skipped);
  const N = width * height;
  const samples = new Uint8Array(N).fill(bgIndex);
  if (first) {
    for (let y = 0; y < first.height; y++) for (let x = 0; x < first.width; x++) {
      const X = first.left + x, Y = first.top + y;
      if (X < width && Y < height) samples[Y * width + X] = first.indices[y * first.width + x];
    }
  }
  const pal = (first && first.localPalette) || gct || new Uint8Array(1024);
  const palette = new Uint8Array(pal);
  if (first && first.gce && first.gce.transparentFlag && first.gce.transparentIndex * 4 + 3 < palette.length) palette[first.gce.transparentIndex * 4 + 3] = 0;
  Object.assign(img, { bitDepth: 8, colorType: 'palette', nChannels: 1, samples, palette, hasAlpha: !!(first && first.gce && first.gce.transparentFlag), alphaUsed: false });
  return img;
}

/** Composite GIF frames honouring disposal (returns RGBA arrays per frame). */
export function gifComposite(gif) {
  const { width, height } = gif;
  const out = [];
  let canvas = new Uint8Array(width * height * 4);
  let prevCanvas = null;
  const maxFrames = Math.max(1, Math.floor((4 * MAX_PIXELS) / Math.max(1, width * height)));
  for (const f of gif.frames) {
    if (f.skipped) continue;
    if (out.length >= maxFrames) { gif.warnings.push(`only the first ${maxFrames} composited frames are kept (memory safety limit)`); break; }
    const pal = f.localPalette || gif.globalPalette || new Uint8Array(1024);
    const disp = f.gce ? f.gce.disposal : 0;
    if (disp === 3) prevCanvas = canvas.slice();
    const tIdx = f.gce && f.gce.transparentFlag ? f.gce.transparentIndex : -1;
    for (let y = 0; y < f.height; y++) for (let x = 0; x < f.width; x++) {
      const X = f.left + x, Y = f.top + y;
      if (X >= width || Y >= height) continue;
      const idx = f.indices[y * f.width + x];
      if (idx === tIdx) continue;
      const o = (Y * width + X) * 4;
      canvas[o] = pal[idx * 4] || 0; canvas[o + 1] = pal[idx * 4 + 1] || 0; canvas[o + 2] = pal[idx * 4 + 2] || 0; canvas[o + 3] = 255;
    }
    out.push(canvas.slice());
    if (disp === 2) {
      for (let y = 0; y < f.height; y++) for (let x = 0; x < f.width; x++) {
        const X = f.left + x, Y = f.top + y;
        if (X < width && Y < height) canvas.fill(0, (Y * width + X) * 4, (Y * width + X) * 4 + 4);
      }
    } else if (disp === 3 && prevCanvas) canvas = prevCanvas;
  }
  return out;
}

// ---------------------------------------------------------------------------
// TIFF
// ---------------------------------------------------------------------------

const TIFF_TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8 };

export function decodeTiff(b) {
  if (b.length < 8) throw new Error('not a TIFF file');
  const le = b[0] === 0x49 && b[1] === 0x49;
  if (!le && !(b[0] === 0x4d && b[1] === 0x4d)) throw new Error('not a TIFF file (no II/MM byte order mark)');
  const r16 = (o) => (le ? u16le(b, o) : u16be(b, o));
  const r32 = (o) => (le ? u32le(b, o) : u32be(b, o));
  if (r16(2) !== 42) throw new Error('not a classic TIFF (magic 42 missing)');
  const warnings = [];
  const regions = [{ start: 0, end: 8, what: 'header' }];
  const ifds = [];
  const seen = new Set();
  const queue = [r32(4)];
  while (queue.length && ifds.length < 1000) {
    const off = queue.shift();
    if (!off || seen.has(off)) continue;
    if (off + 2 > b.length) { warnings.push(`IFD offset ${off} beyond end of file`); continue; }
    seen.add(off);
    const n = r16(off);
    if (off + 2 + n * 12 + 4 > b.length) { warnings.push(`IFD at ${off} with ${n} entries truncated`); continue; }
    regions.push({ start: off, end: off + 2 + n * 12 + 4, what: `IFD ${ifds.length}` });
    const tags = {};
    for (let i = 0; i < n; i++) {
      const e = off + 2 + i * 12;
      const tag = r16(e), type = r16(e + 2), cnt = r32(e + 4);
      const sz = (TIFF_TYPE_SIZE[type] || 1) * cnt;
      const vOff = sz <= 4 ? e + 8 : r32(e + 8);
      if (sz > 4) {
        if (vOff + sz <= b.length) regions.push({ start: vOff, end: vOff + sz, what: `tag ${tag} value` });
        else warnings.push(`tag ${tag} value at ${vOff} (${sz} bytes) runs past end of file`);
      }
      const vals = [];
      if (type === 3 || type === 4 || type === 1 || type === 13 || type === 16) {
        for (let k = 0; k < cnt && k < 1e6; k++) {
          const o = vOff + k * (TIFF_TYPE_SIZE[type] || 1);
          if (o + (TIFF_TYPE_SIZE[type] || 1) > b.length) break;
          vals.push(type === 3 ? r16(o) : type === 1 ? b[o] : r32(o));
        }
      }
      tags[tag] = { type, count: cnt, valueOffset: vOff, values: vals, ascii: type === 2 && vOff + cnt <= b.length ? trimEndNul(latin1(b, vOff, vOff + cnt)) : null };
      if (tag === 330 || tag === 34665 || tag === 34853 || tag === 40965) for (const v of vals) queue.push(v);
    }
    const next = r32(off + 2 + n * 12);
    ifds.push({ offset: off, tags });
    if (next) queue.push(next);
  }
  // data regions
  for (const [k, ifd] of ifds.entries()) {
    const t = ifd.tags;
    const pairs = [[273, 279, 'strip'], [324, 325, 'tile'], [513, 514, 'JPEG interchange']];
    for (const [oT, cT, what] of pairs) {
      if (t[oT] && t[cT]) {
        const offs = t[oT].values, cnts = t[cT].values;
        for (let i = 0; i < offs.length; i++) {
          const s = offs[i], e = s + (cnts[i] || 0);
          if (e > b.length) warnings.push(`IFD ${k} ${what} ${i} (${s}..${e}) runs past end of file`);
          regions.push({ start: s, end: Math.min(e, b.length), what: `IFD ${k} ${what} ${i}` });
        }
      }
    }
  }
  regions.sort((a, c) => a.start - c.start || a.end - c.end);
  const gaps = [];
  let cur = 0;
  for (const r of regions) {
    if (r.start > cur) gaps.push({ start: cur, end: r.start, length: r.start - cur });
    cur = Math.max(cur, r.end);
  }
  if (cur < b.length) gaps.push({ start: cur, end: b.length, length: b.length - cur, trailing: true });
  // word-alignment padding (1 byte gaps after odd-length values) is normal
  for (const g of gaps) { g.alignmentPad = g.length === 1 && b[g.start] === 0; g.data = b.subarray(g.start, g.end); }
  const res = { format: 'tiff', littleEndian: le, ifds, regions, gaps, warnings };
  // pixel decode for the first IFD when uncompressed 8-bit chunky
  const t0 = ifds[0] && ifds[0].tags;
  if (t0) {
    const W = t0[256] ? t0[256].values[0] : 0, Hh = t0[257] ? t0[257].values[0] : 0;
    const bps = t0[258] ? t0[258].values[0] || 8 : 1;
    const spp = t0[277] ? t0[277].values[0] : 1;
    const comp = t0[259] ? t0[259].values[0] : 1;
    const photo = t0[262] ? t0[262].values[0] : 1;
    const planar = t0[284] ? t0[284].values[0] : 1;
    res.width = W; res.height = Hh; res.compression = comp; res.photometric = photo;
    if (comp === 1 && bps === 8 && planar === 1 && W > 0 && Hh > 0 && W * Hh <= MAX_PIXELS && t0[273] && t0[279]) {
      const raw = concatBytes(t0[273].values.map((o, i) => b.subarray(o, Math.min(b.length, o + (t0[279].values[i] || 0)))));
      const nCh = spp;
      const samples = new Uint8Array(W * Hh * nCh);
      samples.set(raw.subarray(0, samples.length));
      let palette = null;
      if (photo === 3 && t0[320]) {
        const cm = t0[320].values; const n = cm.length / 3;
        palette = new Uint8Array(n * 4);
        for (let i = 0; i < n; i++) { palette[i * 4] = cm[i] >> 8; palette[i * 4 + 1] = cm[n + i] >> 8; palette[i * 4 + 2] = cm[2 * n + i] >> 8; palette[i * 4 + 3] = 255; }
      }
      const colorType = photo === 3 ? 'palette' : nCh === 1 ? 'gray' : nCh === 2 ? 'graya' : nCh === 3 ? 'rgb' : 'rgba';
      if (photo === 0 && nCh === 1) for (let i = 0; i < samples.length; i++) samples[i] = 255 - samples[i];
      const rows = [];
      for (let y = 0; y < Hh; y++) rows.push(samples.subarray(y * W * nCh, (y + 1) * W * nCh));
      Object.assign(res, { bitDepth: 8, colorType, nChannels: nCh, samples: nCh > 4 ? null : samples, palette, hasAlpha: nCh === 2 || nCh === 4, alphaUsed: nCh === 2 || nCh === 4, rows });
      if (nCh > 4) { res.samples = null; warnings.push(`${nCh} samples per pixel: pixel view not decoded`); }
    } else {
      res.pixelNote = `pixel data not decoded (compression ${comp}, ${bps} bits per sample, planar ${planar}); structure analysis only`;
    }
  }
  return res;
}

// ---------------------------------------------------------------------------
// SIMG1 carrier and the unified loader
// ---------------------------------------------------------------------------

export function decodeSimg(b) {
  const w = u32le(b, 4), h = u32le(b, 8);
  if (b.length < 12 + w * h * 4) throw new Error('SIMG carrier truncated');
  const samples = b.slice(12, 12 + w * h * 4);
  const rows = [];
  for (let y = 0; y < h; y++) rows.push(samples.subarray(y * w * 4, (y + 1) * w * 4));
  return { format: 'simg', width: w, height: h, bitDepth: 8, colorType: 'rgba', nChannels: 4, samples, palette: null, hasAlpha: true, alphaUsed: true, rows, warnings: [] };
}

export function sniffFormat(b) {
  if (isPng(b)) return 'png';
  if (b.length > 2 && b[0] === 0x42 && b[1] === 0x4d) return 'bmp';
  if (b.length > 6 && latin1(b, 0, 4) === 'GIF8') return 'gif';
  if (b.length > 4 && ((b[0] === 0x49 && b[1] === 0x49 && b[2] === 42) || (b[0] === 0x4d && b[1] === 0x4d && b[3] === 42))) return 'tiff';
  if (b.length > 12 && b[0] === 0x53 && b[1] === 0x49 && b[2] === 0x4d && b[3] === 0x47) return 'simg';
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
  if (b.length > 3 && b[0] === 0x50 && (b[1] === 0x36 || b[1] === 0x33) && /\s/.test(String.fromCharCode(b[2]))) return 'ppm';
  return null;
}

function decodePpm(b) {
  // P6 / P3 (8-bit) for Piet programs saved as PPM
  const txt = latin1(b, 0, Math.min(b.length, 256));
  const m = /^(P[36])\s+(?:#[^\n]*\s+)*(\d+)\s+(?:#[^\n]*\s+)*(\d+)\s+(?:#[^\n]*\s+)*(\d+)\s/.exec(txt);
  if (!m) throw new Error('PPM header not understood');
  const w = +m[2], h = +m[3], maxv = +m[4];
  const samples = new Uint8Array(w * h * 3);
  if (m[1] === 'P6') samples.set(b.subarray(m[0].length, m[0].length + w * h * 3));
  else { const nums = latin1(b, m[0].length).trim().split(/\s+/).map(Number); for (let i = 0; i < samples.length; i++) samples[i] = Math.round(((nums[i] || 0) * 255) / maxv); }
  return { format: 'ppm', width: w, height: h, bitDepth: 8, colorType: 'rgb', nChannels: 3, samples, palette: null, hasAlpha: false, alphaUsed: false, rows: null, warnings: [] };
}

/** Decode any supported raster (PNG, BMP, GIF, uncompressed TIFF, PPM, SIMG1). Throws Error with a clear message. */
export function decodeImageBytes(b, opts = {}) {
  const f = sniffFormat(b);
  switch (f) {
    case 'png': return decodePng(b, opts);
    case 'bmp': return decodeBmp(b);
    case 'gif': return decodeGif(b);
    case 'tiff': { const t = decodeTiff(b); if (!t.samples) throw new Error(t.pixelNote || 'TIFF pixel data not decodable'); return t; }
    case 'simg': return decodeSimg(b);
    case 'ppm': return decodePpm(b);
    case 'jpeg': throw new Error('JPEG input: pixel-domain tools need a lossless image (PNG, BMP, GIF, TIFF); JPEG hides data in DCT coefficients instead');
    default: throw new Error('unrecognised image format (expected PNG, BMP, GIF, TIFF, PPM or an SIMG1 carrier)');
  }
}

/** Load from an op input string. */
export function loadImage(input, opts = {}) {
  const b = inputBytes(input);
  if (!b.length) throw new Error('empty input: supply image bytes as hex, base64 or a data URL');
  const img = decodeImageBytes(b, opts);
  img.fileBytes = b;
  return img;
}

// ---------------------------------------------------------------------------
// Minimal PNG encoder (stored or deflated) for viewable outputs and fixtures
// ---------------------------------------------------------------------------

function chunkBytes(type, data) {
  const out = new Uint8Array(12 + data.length);
  out[0] = data.length >>> 24; out[1] = (data.length >>> 16) & 255; out[2] = (data.length >>> 8) & 255; out[3] = data.length & 255;
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const c = crc32(out, 4, 8 + data.length);
  out[8 + data.length] = c >>> 24; out[9 + data.length] = (c >>> 16) & 255; out[10 + data.length] = (c >>> 8) & 255; out[11 + data.length] = c & 255;
  return out;
}
export { chunkBytes as pngChunk };

/** Encode 8-bit RGBA (or RGB with channels=3, gray with 1) as PNG. */
export function encodePng(width, height, data, channels = 4, extraChunks = []) {
  const ct = { 1: 0, 2: 4, 3: 2, 4: 6 }[channels];
  const ihdr = new Uint8Array(13);
  ihdr[0] = width >>> 24; ihdr[1] = (width >>> 16) & 255; ihdr[2] = (width >>> 8) & 255; ihdr[3] = width & 255;
  ihdr[4] = height >>> 24; ihdr[5] = (height >>> 16) & 255; ihdr[6] = (height >>> 8) & 255; ihdr[7] = height & 255;
  ihdr[8] = 8; ihdr[9] = ct;
  const stride = width * channels;
  const raw = new Uint8Array((stride + 1) * height);
  for (let y = 0; y < height; y++) raw.set(data.subarray(y * stride, (y + 1) * stride), y * (stride + 1) + 1);
  const z = pako.deflate(raw);
  return concatBytes([new Uint8Array(PNG_SIG), chunkBytes('IHDR', ihdr), ...extraChunks.map(([t, d]) => chunkBytes(t, d)), chunkBytes('IDAT', z), chunkBytes('IEND', new Uint8Array(0))]);
}

export function pngDataUrl(width, height, rgba) {
  const png = encodePng(width, height, rgba, 4);
  let s = '';
  for (let i = 0; i < png.length; i += 0x8000) s += String.fromCharCode.apply(null, png.subarray(i, i + 0x8000));
  return 'data:image/png;base64,' + btoa(s);
}

export { base64ToBytes };
