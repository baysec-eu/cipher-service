/**
 * PNG writer for stego output (pure, worker friendly): keeps the narrowest colour type that holds the
 * pixels exactly (grey, grey+alpha, RGB, RGBA) and picks a row filter per row (minimum sum of absolute
 * differences, estimated on a sample of wide rows), fast deflate (level 2, filtered strategy).
 */
import pako from 'pako';

const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function chunk(type, data) {
  const out = new Uint8Array(12 + data.length), dv = new DataView(out.buffer);
  dv.setUint32(0, data.length); for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8); dv.setUint32(8 + data.length, crc(out.subarray(4, 8 + data.length))); return out;
}

/** @returns {{ png: Uint8Array, channels: number }} */
export function encodePngSmart(width, height, rgba) {
  const n = width * height;
  let gray = true, opaque = true;
  for (let i = 0; i < n && (gray || opaque); i++) { const o = i * 4; if (gray && (rgba[o] !== rgba[o + 1] || rgba[o + 1] !== rgba[o + 2])) gray = false; if (opaque && rgba[o + 3] !== 255) opaque = false; }
  const ch = gray ? (opaque ? 1 : 2) : (opaque ? 3 : 4);
  const px = new Uint8Array(n * ch);
  for (let i = 0; i < n; i++) { const o = i * 4, p = i * ch; if (gray) { px[p] = rgba[o]; if (ch === 2) px[p + 1] = rgba[o + 3]; } else { px[p] = rgba[o]; px[p + 1] = rgba[o + 1]; px[p + 2] = rgba[o + 2]; if (ch === 4) px[p + 3] = rgba[o + 3]; } }
  const stride = width * ch, raw = new Uint8Array((stride + 1) * height);
  const pred = (f, row, prev, i) => {
    const a = i >= ch ? row[i - ch] : 0, b = prev ? prev[i] : 0;
    if (f === 1) return a; if (f === 2) return b; if (f === 3) return (a + b) >> 1;
    if (f === 4) { const c = prev && i >= ch ? prev[i - ch] : 0, p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); return pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
    return 0;
  };
  const step = stride > 3000 ? 5 : 1; // choose the filter on a sample of the row (wide rows), then filter the whole row
  for (let y = 0; y < height; y++) {
    const row = px.subarray(y * stride, (y + 1) * stride), prev = y ? px.subarray((y - 1) * stride, y * stride) : null;
    let best = 0, bestSum = Infinity;
    for (let f = 0; f < 5; f++) {
      let sum = 0;
      for (let i = 0; i < stride; i += step) { const v = (row[i] - pred(f, row, prev, i)) & 255; sum += v < 128 ? v : 256 - v; }
      if (sum < bestSum) { bestSum = sum; best = f; }
    }
    const o = y * (stride + 1); raw[o] = best;
    for (let i = 0; i < stride; i++) raw[o + 1 + i] = (row[i] - pred(best, row, prev, i)) & 255;
  }
  const ihdr = new Uint8Array(13), dv = new DataView(ihdr.buffer);
  dv.setUint32(0, width); dv.setUint32(4, height); ihdr[8] = 8; ihdr[9] = { 1: 0, 2: 4, 3: 2, 4: 6 }[ch];
  const parts = [new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', pako.deflate(raw, { level: 2, strategy: 1 })), chunk('IEND', new Uint8Array(0))];
  const png = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let q = 0; for (const p of parts) { png.set(p, q); q += p.length; }
  return { png, channels: ch };
}
