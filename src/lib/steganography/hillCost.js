/**
 * HILL-style additive cost for +-1 changes of one 8-bit plane (Li, Wang, Huang, Li, "A new cost
 * function for spatial image steganography", ICIP 2014):
 *   R  = |X * KB|          KB = [-1 2 -1; 2 -4 2; -1 2 -1] (high-pass residual)
 *   xi = R * L1            L1 = 3x3 mean (low-pass)
 *   rho = 1 / (xi + eps)   (reciprocal: smooth areas are expensive)
 *   rho = rho * L2         L2 = 15x15 mean (spreads the cost, makes it smooth)
 * Mirror padding at the borders. All filters are separable box sums (O(1) per pixel), so the cost of
 * a 12 MP plane is a few hundred milliseconds. Chosen over the wavelet-based relative distortion
 * (three 16x16 directional filter banks) for quality per millisecond.
 */
const EPS = 1e-10;

const mirror = (i, n) => (i < 0 ? -i - 1 : i >= n ? 2 * n - i - 1 : i);

/** Mean filter of size k (odd) with mirror padding, separable. */
function boxMean(src, w, h, k) {
  const r = k >> 1, tmp = new Float32Array(w * h), out = new Float32Array(w * h), inv = 1 / k;
  for (let y = 0; y < h; y++) {
    const o = y * w; let s = 0;
    for (let d = -r; d <= r; d++) s += src[o + mirror(d, w)];
    for (let x = 0; x < w; x++) { tmp[o + x] = s * inv; s += src[o + mirror(x + r + 1, w)] - src[o + mirror(x - r, w)]; }
  }
  for (let x = 0; x < w; x++) {
    let s = 0;
    for (let d = -r; d <= r; d++) s += tmp[mirror(d, h) * w + x];
    for (let y = 0; y < h; y++) { out[y * w + x] = s * inv; s += tmp[mirror(y + r + 1, h) * w + x] - tmp[mirror(y - r, h) * w + x]; }
  }
  return out;
}

/**
 * @param {ArrayLike<number>} plane  w*h samples (0..255)
 * @returns {Float32Array} cost per sample (finite, > 0)
 */
export function hillCost(plane, w, h) {
  const R = new Float32Array(w * h);
  for (let y = 0; y < h; y++) {
    const ym = mirror(y - 1, h) * w, y0 = y * w, yp = mirror(y + 1, h) * w;
    for (let x = 0; x < w; x++) {
      const xm = mirror(x - 1, w), xp = mirror(x + 1, w);
      const v = -plane[ym + xm] + 2 * plane[ym + x] - plane[ym + xp]
        + 2 * plane[y0 + xm] - 4 * plane[y0 + x] + 2 * plane[y0 + xp]
        - plane[yp + xm] + 2 * plane[yp + x] - plane[yp + xp];
      R[y0 + x] = v < 0 ? -v : v;
    }
  }
  const xi = boxMean(R, w, h, 3);
  for (let i = 0; i < xi.length; i++) xi[i] = 1 / (xi[i] + EPS);
  const md = Math.min(w, h), k2 = Math.min(15, md % 2 ? md : md - 1);
  return boxMean(xi, w, h, Math.max(1, k2));
}
