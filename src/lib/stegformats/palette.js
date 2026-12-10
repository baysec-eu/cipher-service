/**
 * Palette-based images (pure): a GIF decoder with every frame (indices,
 * palette, disposal, composited RGBA) and an indexed-PNG decoder that keeps the
 * palette indices - for frame browsing, palette viewing and index-plane views.
 */
import pako from 'pako';

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------
function lzwDecode(minCodeSize, data, pixelCount) {
  const out = new Uint8Array(pixelCount);
  const clear = 1 << minCodeSize, eoi = clear + 1;
  let codeSize = minCodeSize + 1, next = eoi + 1;
  const prefix = new Int32Array(4096), suffix = new Uint8Array(4096), lens = new Int32Array(4096);
  for (let i = 0; i < clear; i++) { prefix[i] = -1; suffix[i] = i; lens[i] = 1; }
  let prev = -1, pos = 0, bitBuf = 0, bitCnt = 0, dp = 0;
  const stack = new Uint8Array(4097);
  while (pos < pixelCount) {
    while (bitCnt < codeSize && dp < data.length) { bitBuf |= data[dp++] << bitCnt; bitCnt += 8; }
    if (bitCnt < codeSize) break;
    const code = bitBuf & ((1 << codeSize) - 1); bitBuf >>>= codeSize; bitCnt -= codeSize;
    if (code === clear) { codeSize = minCodeSize + 1; next = eoi + 1; prev = -1; continue; }
    if (code === eoi) break;
    let c = code, first;
    if (code >= next) { // KwKwK case
      if (prev < 0) break;
      c = prev;
    }
    let sp = 0;
    while (c >= 0 && sp < 4097) { stack[sp++] = suffix[c]; c = prefix[c]; }
    first = stack[sp - 1];
    if (code >= next) { // emit prev string + first char
      for (let i = sp - 1; i >= 0 && pos < pixelCount; i--) out[pos++] = stack[i];
      if (pos < pixelCount) out[pos++] = first;
    } else {
      for (let i = sp - 1; i >= 0 && pos < pixelCount; i--) out[pos++] = stack[i];
    }
    if (prev >= 0 && next < 4096) { prefix[next] = prev; suffix[next] = first; lens[next] = lens[prev] + 1; next++; if (next === (1 << codeSize) && codeSize < 12) codeSize++; }
    prev = code;
  }
  return out;
}

function readPalette(b, o, n) { const p = new Uint8Array(n * 3); p.set(b.subarray(o, o + n * 3)); return p; }

function deinterlace(idx, w, h) {
  const out = new Uint8Array(w * h); let row = 0;
  for (const [start, step] of [[0, 8], [4, 8], [2, 4], [1, 2]]) for (let y = start; y < h; y += step) { out.set(idx.subarray(row * w, row * w + w), y * w); row++; }
  return out;
}

/** Decode every frame of a GIF. */
export function decodeGif(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (!(b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46)) throw new Error('not a GIF');
  const width = b[6] | (b[7] << 8), height = b[8] | (b[9] << 8);
  const packed = b[10];
  const gctSize = (packed & 0x80) ? 1 << ((packed & 7) + 1) : 0;
  const bgIndex = b[11];
  let o = 13;
  const globalPalette = gctSize ? readPalette(b, o, gctSize) : null;
  o += gctSize * 3;
  const frames = [], comments = [], apps = [];
  let gce = null;
  const canvas = new Uint8ClampedArray(width * height * 4);
  let prevCanvas = null;
  const subBlocks = (p) => { const parts = []; let len = 0; while (p < b.length && b[p] !== 0) { parts.push(b.subarray(p + 1, p + 1 + b[p])); len += b[p]; p += 1 + b[p]; } const d = new Uint8Array(len); let q = 0; for (const x of parts) { d.set(x, q); q += x.length; } return { data: d, end: p + 1 }; };
  while (o < b.length) {
    const t = b[o];
    if (t === 0x3b) { o++; break; }
    if (t === 0x21) {
      const label = b[o + 1];
      if (label === 0xf9 && b[o + 2] >= 4) { const f = b[o + 3]; gce = { disposal: (f >> 2) & 7, transparent: (f & 1) ? b[o + 6] : -1, delay: (b[o + 4] | (b[o + 5] << 8)) * 10 }; }
      const sb = subBlocks(o + 2);
      if (label === 0xfe) comments.push(new TextDecoder('latin1').decode(sb.data));
      if (label === 0xff) apps.push(new TextDecoder('latin1').decode(sb.data.subarray(0, 11)));
      o = sb.end; continue;
    }
    if (t === 0x2c) {
      const fx = b[o + 1] | (b[o + 2] << 8), fy = b[o + 3] | (b[o + 4] << 8), fw = b[o + 5] | (b[o + 6] << 8), fh = b[o + 7] | (b[o + 8] << 8);
      const ip = b[o + 9]; const lctSize = (ip & 0x80) ? 1 << ((ip & 7) + 1) : 0; const interlaced = (ip & 0x40) !== 0;
      o += 10;
      const palette = lctSize ? readPalette(b, o, lctSize) : globalPalette;
      o += lctSize * 3;
      const minCode = b[o]; const sb = subBlocks(o + 1); o = sb.end;
      let indices = lzwDecode(minCode, sb.data, fw * fh);
      if (interlaced) indices = deinterlace(indices, fw, fh);
      const g = gce || { disposal: 0, transparent: -1, delay: 0 };
      if (g.disposal === 3) prevCanvas = canvas.slice();
      for (let y = 0; y < fh; y++) for (let x = 0; x < fw; x++) {
        const cx = fx + x, cy = fy + y; if (cx >= width || cy >= height) continue;
        const ix = indices[y * fw + x]; if (ix === g.transparent || !palette) continue;
        const d = (cy * width + cx) * 4; canvas[d] = palette[ix * 3]; canvas[d + 1] = palette[ix * 3 + 1]; canvas[d + 2] = palette[ix * 3 + 2]; canvas[d + 3] = 255;
      }
      frames.push({ x: fx, y: fy, w: fw, h: fh, indices, palette, local: lctSize > 0, interlaced, transparent: g.transparent, delay: g.delay, disposal: g.disposal, rgba: canvas.slice() });
      if (g.disposal === 2) { for (let y = fy; y < Math.min(height, fy + fh); y++) for (let x = fx; x < Math.min(width, fx + fw); x++) canvas.fill(0, (y * width + x) * 4, (y * width + x) * 4 + 4); }
      else if (g.disposal === 3 && prevCanvas) canvas.set(prevCanvas);
      gce = null; continue;
    }
    break; // unknown block
  }
  return { width, height, globalPalette, bgIndex, frames, comments, apps, end: o };
}

// ---------------------------------------------------------------------------
// Indexed PNG (colour type 3, non-interlaced)
// ---------------------------------------------------------------------------
export function decodeIndexedPng(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const u32 = (o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  if (b[0] !== 0x89 || b[1] !== 0x50) throw new Error('not a PNG');
  let o = 8, w = 0, h = 0, depth = 8, ctype = 0, interlace = 0, palette = null, trns = null; const idat = [];
  while (o + 8 <= b.length) {
    const len = u32(o); const type = String.fromCharCode(b[o + 4], b[o + 5], b[o + 6], b[o + 7]); const d = b.subarray(o + 8, o + 8 + len);
    if (type === 'IHDR') { w = u32(o + 8); h = u32(o + 12); depth = d[8]; ctype = d[9]; interlace = d[12]; }
    else if (type === 'PLTE') palette = d.slice();
    else if (type === 'tRNS') trns = d.slice();
    else if (type === 'IDAT') idat.push(d);
    else if (type === 'IEND') break;
    o += 12 + len;
  }
  if (ctype !== 3) throw new Error('not a palette (indexed) PNG');
  if (interlace) throw new Error('interlaced indexed PNG is not supported here');
  const total = idat.reduce((n, x) => n + x.length, 0); const z = new Uint8Array(total); let q = 0; for (const x of idat) { z.set(x, q); q += x.length; }
  const raw = pako.inflate(z);
  const stride = Math.ceil((w * depth) / 8);
  const rows = new Uint8Array(stride * h);
  let prev = new Uint8Array(stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)]; const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1)); const out = rows.subarray(y * stride, (y + 1) * stride);
    for (let i = 0; i < stride; i++) {
      const a = i > 0 ? out[i - 1] : 0, up = prev[i], c = i > 0 ? prev[i - 1] : 0; let v = line[i];
      if (f === 1) v += a; else if (f === 2) v += up; else if (f === 3) v += (a + up) >> 1;
      else if (f === 4) { const p = a + up - c, pa = Math.abs(p - a), pb = Math.abs(p - up), pc = Math.abs(p - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? up : c; }
      out[i] = v & 0xff;
    }
    prev = out;
  }
  const indices = new Uint8Array(w * h);
  const per = 8 / depth, mask = (1 << depth) - 1;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    if (depth === 8) indices[y * w + x] = rows[y * stride + x];
    else { const byte = rows[y * stride + Math.floor(x / per)]; const shift = 8 - depth * ((x % per) + 1); indices[y * w + x] = (byte >> shift) & mask; }
  }
  return { width: w, height: h, depth, palette, trns, indices };
}

/** Usage count per palette index. */
export function paletteUsage(indices, size = 256) {
  const c = new Uint32Array(size);
  for (let i = 0; i < indices.length; i++) c[indices[i]]++;
  return c;
}
