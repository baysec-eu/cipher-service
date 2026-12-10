/**
 * JPEG -> RGBA pixels from the coefficient decoder (pure, worker friendly): float IDCT per component,
 * centre-aligned bilinear upsampling of subsampled chroma, JFIF YCbCr -> RGB. Grey (one component)
 * gives R = G = B. CMYK / Adobe-RGB-transform files are not converted (throws).
 */
import { decodeJpegCoefficients } from './jpegDecode.js';
import { inverseDct } from './dctMath.js';

function plane(comp, quant) {
  const W = comp.paddedBlocksW * 8, H = comp.paddedBlocksH * 8, out = new Float32Array(W * H);
  const F = new Float64Array(64), f = new Float64Array(64);
  for (let by = 0; by < comp.paddedBlocksH; by++) for (let bx = 0; bx < comp.paddedBlocksW; bx++) {
    const base = (by * comp.paddedBlocksW + bx) * 64;
    for (let k = 0; k < 64; k++) F[k] = comp.coeffs[base + k] * quant[k];
    inverseDct(F, f);
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) out[(by * 8 + y) * W + bx * 8 + x] = f[y * 8 + x] + 128;
  }
  return { W, H, p: out };
}

/** dec: decodeJpegCoefficients result. @returns {{ width, height, data: Uint8ClampedArray, grey }} */
export function jpegCoeffsToRgba(dec) {
  const { width: w, height: h } = dec, comps = dec.components;
  if (comps.length !== 1 && comps.length !== 3) throw new Error(`JPEG with ${comps.length} components (CMYK?) is not converted to RGB here`);
  const hmax = Math.max(...comps.map((c) => c.h)), vmax = Math.max(...comps.map((c) => c.v));
  const planes = comps.map((c) => plane(c, c.quant));
  const sample = (ci, x, y) => {
    const c = comps[ci], P = planes[ci], sx = c.h / hmax, sy = c.v / vmax;
    if (sx === 1 && sy === 1) return P.p[y * P.W + x];
    const fx = Math.max(0, (x + 0.5) * sx - 0.5), fy = Math.max(0, (y + 0.5) * sy - 0.5);
    const x0 = Math.floor(fx), y0 = Math.floor(fy), x1 = Math.min(P.W - 1, x0 + 1), y1 = Math.min(P.H - 1, y0 + 1), ax = fx - x0, ay = fy - y0;
    return (P.p[y0 * P.W + x0] * (1 - ax) + P.p[y0 * P.W + x1] * ax) * (1 - ay) + (P.p[y1 * P.W + x0] * (1 - ax) + P.p[y1 * P.W + x1] * ax) * ay;
  };
  const data = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const o = (y * w + x) * 4;
    if (comps.length === 1) { const v = Math.round(sample(0, x, y)); data[o] = data[o + 1] = data[o + 2] = v; }
    else {
      const Y = sample(0, x, y), cb = sample(1, x, y) - 128, cr = sample(2, x, y) - 128;
      data[o] = Math.round(Y + 1.402 * cr); data[o + 1] = Math.round(Y - 0.344136 * cb - 0.714136 * cr); data[o + 2] = Math.round(Y + 1.772 * cb);
    }
    data[o + 3] = 255;
  }
  return { width: w, height: h, data, grey: comps.length === 1 };
}

/** JPEG bytes -> RGBA (throws with the decoder's reason when unsupported). */
export function decodeJpegRgba(bytes) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) throw new Error(dec.error || 'not a decodable JPEG');
  return jpegCoeffsToRgba(dec);
}
