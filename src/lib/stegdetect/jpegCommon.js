/**
 * Shared JPEG helpers for the calibrated detectors (pure, worker friendly):
 * a seeded PRNG, fast 8x8 IDCT / DCT with preallocated buffers, luminance plane
 * reconstruction, crop-and-recompress calibration, and a block-aligned analysis window.
 */
import { decodeJpegCoefficients } from '../stegjpeg/jpegDecode.js';
import { estimateQuality } from '../stegjpeg/jpegInspect.js';

/** mulberry32: deterministic 32-bit PRNG, returns floats in [0, 1). */
export function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const C = (() => {
  const t = new Float64Array(64);
  for (let u = 0; u < 8; u++) {
    const cu = u === 0 ? Math.SQRT1_2 : 1;
    for (let x = 0; x < 8; x++) t[u * 8 + x] = 0.5 * cu * Math.cos(((2 * x + 1) * u * Math.PI) / 16);
  }
  return t;
})();
const TMP = new Float64Array(64);

/** In-place style IDCT: F (dequantised, natural order) -> out (spatial, level-shifted removed). */
export function idct8(F, out) {
  for (let u = 0; u < 8; u++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let v = 0; v < 8; v++) s += C[v * 8 + x] * F[u * 8 + v];
    TMP[u * 8 + x] = s;
  }
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let u = 0; u < 8; u++) s += C[u * 8 + y] * TMP[u * 8 + x];
    out[y * 8 + x] = s;
  }
}
export function fdct8(f, out) {
  for (let y = 0; y < 8; y++) for (let v = 0; v < 8; v++) {
    let s = 0; for (let x = 0; x < 8; x++) s += C[v * 8 + x] * f[y * 8 + x];
    TMP[y * 8 + v] = s;
  }
  for (let u = 0; u < 8; u++) for (let v = 0; v < 8; v++) {
    let s = 0; for (let y = 0; y < 8; y++) s += C[u * 8 + y] * TMP[y * 8 + v];
    out[u * 8 + v] = s;
  }
}

/**
 * Compact luminance coefficients of a block window: { bw, bh, coeffs: Int16Array(bw*bh*64) natural order }.
 * The window is block aligned and centred, at most maxBlocks blocks (keeps 12-24 MP images fast).
 */
export function lumaWindow(dec, maxBlocks = 65536) {
  const c = dec.components[0];
  let bw = c.blocksW, bh = c.blocksH, x0 = 0, y0 = 0;
  if (bw * bh > maxBlocks) {
    const s = Math.sqrt(maxBlocks / (bw * bh));
    const nw = Math.max(32, Math.min(bw, Math.floor(bw * s))), nh = Math.max(32, Math.min(bh, Math.floor(maxBlocks / nw)));
    x0 = (bw - nw) >> 1; y0 = (bh - nh) >> 1; bw = nw; bh = nh;
  }
  const out = new Int16Array(bw * bh * 64);
  for (let by = 0; by < bh; by++) {
    const src = ((y0 + by) * c.paddedBlocksW + x0) * 64;
    out.set(c.coeffs.subarray(src, src + bw * 64), by * bw * 64);
  }
  return { bw, bh, coeffs: out, full: bw === c.blocksW && bh === c.blocksH, totalBlocks: c.blocksW * c.blocksH };
}

/** Spatial plane (Float64, unrounded unless round) from compact coefficients. */
export function planeOf(coeffs, bw, bh, quant, round = true) {
  const W = bw * 8, H = bh * 8;
  const px = new Float64Array(W * H);
  const F = new Float64Array(64), f = new Float64Array(64);
  for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
    const base = (by * bw + bx) * 64;
    for (let k = 0; k < 64; k++) F[k] = coeffs[base + k] * quant[k];
    idct8(F, f);
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
      let v = f[y * 8 + x] + 128;
      if (round) { v = rnd(v); v = v < 0 ? 0 : v > 255 ? 255 : v; }
      px[(by * 8 + y) * W + bx * 8 + x] = v;
    }
  }
  return { width: W, height: H, pixels: px };
}

/** Crop dx,dy and requantise with `quant` (JPEG calibration). Returns { bw, bh, coeffs: Int16Array }. */
export function recompress(plane, quant, dx = 4, dy = 4) {
  const W = plane.width - dx, H = plane.height - dy;
  const bw = Math.floor(W / 8), bh = Math.floor(H / 8);
  const out = new Int16Array(bw * bh * 64);
  const f = new Float64Array(64), F = new Float64Array(64);
  for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) f[y * 8 + x] = plane.pixels[(dy + by * 8 + y) * plane.width + dx + bx * 8 + x] - 128;
    fdct8(f, F);
    const base = (by * bw + bx) * 64;
    for (let k = 0; k < 64; k++) out[base + k] = rnd(F[k] / quant[k]);
  }
  return { bw, bh, coeffs: out };
}

// IJG standard luminance table, natural (row-major) order.
const IJG_LUM = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
  18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99];
/** IJG-scaled luminance table for a quality factor (baseline clamp 1..255). */
export function ijgTable(q) {
  const s = q < 50 ? Math.floor(5000 / q) : 200 - 2 * q;
  return IJG_LUM.map((v) => Math.min(255, Math.max(1, Math.floor((v * s + 50) / 100))));
}
/** Quality factor whose IJG table equals this natural-order luminance table exactly, or null (non-standard table). */
export function standardQuality(quant) {
  for (let q = 1; q <= 100; q++) { const t = ijgTable(q); let ok = true; for (let k = 0; k < 64 && ok; k++) if (t[k] !== quant[k]) ok = false; if (ok) return q; }
  return null;
}

/** Decode and describe a JPEG for the detectors: { ok, why?, dec, quality, standard, lumQuant }. */
export function openJpeg(bytes) {
  const dec = decodeJpegCoefficients(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  if (!dec.ok) return { ok: false, why: dec.error || 'not a decodable JPEG' };
  const c = dec.components[0];
  if (!c.coeffs || !c.quant) return { ok: false, why: 'no luminance coefficients' };
  const std = standardQuality(c.quant);
  const quality = std != null ? std : estimateQuality(c.quant, false).quality;
  return { ok: true, dec, quality, standard: std != null, approximate: std == null, lumQuant: c.quant };
}

/**
 * Rounding used by decompression / recompression: ties (frequent for DC terms and flat blocks,
 * whose exact values are multiples of 1/2) go up; the 1e-7 margin makes this independent of the
 * order of floating-point operations, so independent implementations agree exactly.
 */
export const rnd = (v) => Math.floor(v + 0.5 + 1e-7);

export const progress = (f) => { try { if (globalThis.__stegProgress) globalThis.__stegProgress(f); } catch (e) { /* ignore */ } };
