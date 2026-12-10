/**
 * 8x8 DCT-II / DCT-III in double precision (orthonormal JPEG scaling) plus the
 * decompress / crop / recompress step used by JPEG calibration (Fridrich).
 *
 * forwardDct(pixels64) expects level-shifted samples (value - 128) in natural
 * order and returns 64 unquantised coefficients; inverseDct is its inverse.
 */

const C = (() => {
  const t = new Float64Array(64);
  for (let u = 0; u < 8; u++) {
    const cu = u === 0 ? Math.SQRT1_2 : 1;
    for (let x = 0; x < 8; x++) t[u * 8 + x] = 0.5 * cu * Math.cos(((2 * x + 1) * u * Math.PI) / 16);
  }
  return t;
})(); // C[u*8+x]

/** F(u,v) = sum_x sum_y C[u,y] C[v,x] f(y,x) with u = row frequency. */
export function forwardDct(f, out = new Float64Array(64)) {
  const tmp = new Float64Array(64);
  for (let y = 0; y < 8; y++) for (let v = 0; v < 8; v++) {
    let s = 0; for (let x = 0; x < 8; x++) s += C[v * 8 + x] * f[y * 8 + x];
    tmp[y * 8 + v] = s;
  }
  for (let u = 0; u < 8; u++) for (let v = 0; v < 8; v++) {
    let s = 0; for (let y = 0; y < 8; y++) s += C[u * 8 + y] * tmp[y * 8 + v];
    out[u * 8 + v] = s;
  }
  return out;
}

export function inverseDct(F, out = new Float64Array(64)) {
  const tmp = new Float64Array(64);
  for (let u = 0; u < 8; u++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let v = 0; v < 8; v++) s += C[v * 8 + x] * F[u * 8 + v];
    tmp[u * 8 + x] = s;
  }
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let u = 0; u < 8; u++) s += C[u * 8 + y] * tmp[u * 8 + x];
    out[y * 8 + x] = s;
  }
  return out;
}

/**
 * Reconstruct a component's sample plane (blocksW*8 x blocksH*8, 0..255,
 * rounded) from quantised coefficients and the natural-order quant table.
 */
export function componentPixels(comp, quant) {
  const W = comp.blocksW * 8, H = comp.blocksH * 8;
  const px = new Uint8ClampedArray(W * H);
  const F = new Float64Array(64), f = new Float64Array(64);
  for (let by = 0; by < comp.blocksH; by++) for (let bx = 0; bx < comp.blocksW; bx++) {
    const base = (by * comp.paddedBlocksW + bx) * 64;
    for (let k = 0; k < 64; k++) F[k] = comp.coeffs[base + k] * quant[k];
    inverseDct(F, f);
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) px[(by * 8 + y) * W + bx * 8 + x] = Math.round(f[y * 8 + x] + 128);
  }
  return { width: W, height: H, pixels: px };
}

/**
 * Crop `dx`,`dy` pixels from the top-left of a plane, re-split into 8x8 blocks
 * and quantise with `quant`. Returns Int32Array of blocks*64 natural-order
 * coefficients plus block counts.
 */
export function recompressPlane(plane, quant, dx = 4, dy = 4) {
  const W = plane.width - dx, H = plane.height - dy;
  const bw = Math.floor(W / 8), bh = Math.floor(H / 8);
  const out = new Int32Array(bw * bh * 64);
  const f = new Float64Array(64), F = new Float64Array(64);
  for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) f[y * 8 + x] = plane.pixels[(dy + by * 8 + y) * plane.width + dx + bx * 8 + x] - 128;
    forwardDct(f, F);
    const base = (by * bw + bx) * 64;
    for (let k = 0; k < 64; k++) out[base + k] = Math.round(F[k] / quant[k]);
  }
  return { blocksW: bw, blocksH: bh, coeffs: out };
}
