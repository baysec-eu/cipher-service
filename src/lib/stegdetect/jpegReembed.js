/**
 * Re-embedding (blockiness) attack on the seeded random-walk DCT scheme
 * (Fridrich, Goljan, Hogea 2002), pure and worker friendly.
 *
 * The scheme flips LSBs of DCT coefficients (values other than 0 and 1) along a keyed
 * random walk and then flips as many unused coefficients the other way, so the
 * histogram stays exact and the classic pair tests are blind. Each flip still adds
 * discontinuity at 8x8 block borders. Embedding a maximal message raises the blockiness
 * of a clean image by some amount; in an image that already carries a payload part of the
 * coefficients have been randomised, so the same re-embedding raises it less. Dividing the
 * increase by the increase measured on the crop-and-recompress reference (which does not
 * carry the payload) cancels the image content:
 *
 *   S = (B(re-embedded) - B(image)) / (B(re-embedded reference) - B(reference))
 *
 * S is near 1 for clean images and falls with the payload. The re-embedding below follows
 * the scheme only as far as the statistic needs (selection of usable coefficients, LSB
 * flips at random walk positions, histogram-restoring corrections); it writes no payload and
 * is not an embedding feature.
 */
import { prng, lumaWindow, planeOf, recompress, openJpeg, progress } from './jpegCommon.js';

/** Average absolute difference across 8x8 block borders (rows and columns), per pixel. */
export function blockiness(plane) {
  const { width: W, height: H, pixels: p } = plane;
  let s = 0;
  for (let y = 7; y + 1 < H; y += 8) { const a = y * W, b = a + W; for (let x = 0; x < W; x++) s += Math.abs(p[a + x] - p[b + x]); }
  for (let y = 0; y < H; y++) { const r = y * W; for (let x = 7; x + 1 < W; x += 8) s += Math.abs(p[r + x] - p[r + x + 1]); }
  return s / (W * H);
}

/**
 * Re-embed: flip the LSB of each selected usable coefficient with probability 1/2 (random
 * message bits) at `rate` x usable positions, then restore every LSB-pair histogram bin
 * with flips of unused coefficients. Calls onChange(index, delta) for every flip and
 * returns the number of changes and usable coefficients (the input is not modified).
 */
export function reembedTwin(coeffs, rate, seed, onChange) {
  const usable = [];
  for (let i = 0; i < coeffs.length; i++) { const v = coeffs[i]; if (v !== 0 && v !== 1) usable.push(i); }
  const n = usable.length, m = Math.round(rate * n);
  const rnd = prng(seed);
  // partial Fisher-Yates: the first m entries are the walk positions, the rest is a random order of unused ones
  for (let i = 0; i < n - 1; i++) { const j = i + Math.floor(rnd() * (n - i)); const t = usable[i]; usable[i] = usable[j]; usable[j] = t; }
  const net = new Map();
  let changes = 0;
  const flip = (p, v) => { const w = v ^ 1; if (onChange) onChange(p, w - v); changes++; };
  for (let i = 0; i < m; i++) {
    if (rnd() < 0.5) continue;
    const p = usable[i], v = coeffs[p], k = v >> 1;
    net.set(k, (net.get(k) || 0) + ((v & 1) ? -1 : 1));
    flip(p, v);
  }
  for (let i = m; i < n; i++) {
    const p = usable[i], v = coeffs[p], k = v >> 1, d = net.get(k);
    if (!d) continue;
    if ((v & 1) && d > 0) { flip(p, v); net.set(k, d - 1); } else if (!(v & 1) && d < 0) { flip(p, v); net.set(k, d + 1); }
  }
  return { changes, usable: n };
}

// Border basis: value of row 0 / row 7 / column 0 / column 7 of an 8x8 block for each DCT mode.
const BASIS = (() => {
  const Cm = (u, x) => 0.5 * (u === 0 ? Math.SQRT1_2 : 1) * Math.cos(((2 * x + 1) * u * Math.PI) / 16);
  const b = new Float64Array(64 * 32); // [k][side*8 + t], sides: top, bottom, left, right
  for (let u = 0; u < 8; u++) for (let v = 0; v < 8; v++) {
    const k = u * 8 + v;
    for (let t = 0; t < 8; t++) {
      b[k * 32 + t] = Cm(u, 0) * Cm(v, t); b[k * 32 + 8 + t] = Cm(u, 7) * Cm(v, t);
      b[k * 32 + 16 + t] = Cm(u, t) * Cm(v, 0); b[k * 32 + 24 + t] = Cm(u, t) * Cm(v, 7);
    }
  }
  return b;
})();

/** Border values (unrounded) of every block: Float64Array(blocks * 32), sparse over non-zero coefficients. */
export function borders(coeffs, bw, bh, quant) {
  const out = new Float64Array(bw * bh * 32);
  for (let b = 0; b < bw * bh; b++) {
    const o = b * 32, base = b * 64;
    for (let k = 0; k < 64; k++) {
      const c = coeffs[base + k]; if (!c) continue;
      const f = c * quant[k], bk = k * 32;
      for (let t = 0; t < 32; t++) out[o + t] += f * BASIS[bk + t];
    }
  }
  return out;
}
const addMode = (bd, q, idx, d) => { const b = idx >> 6, k = idx & 63, f = d * q[k], o = b * 32, bk = k * 32; for (let t = 0; t < 32; t++) bd[o + t] += f * BASIS[bk + t]; };

/** Blockiness from border values: mean |difference| across interior block borders per pixel. */
export function blockinessOfBorders(bd, bw, bh) {
  let s = 0;
  for (let by = 0; by + 1 < bh; by++) for (let bx = 0; bx < bw; bx++) {
    const a = (by * bw + bx) * 32 + 8, c = ((by + 1) * bw + bx) * 32;
    for (let t = 0; t < 8; t++) s += Math.abs(bd[a + t] - bd[c + t]);
  }
  for (let by = 0; by < bh; by++) for (let bx = 0; bx + 1 < bw; bx++) {
    const a = (by * bw + bx) * 32 + 24, c = (by * bw + bx + 1) * 32 + 16;
    for (let t = 0; t < 8; t++) s += Math.abs(bd[a + t] - bd[c + t]);
  }
  return s / (bw * bh * 64);
}

/** Blockiness increase of one re-embedding (border values updated linearly per change). */
function increase(coeffs, bw, bh, quant, rate, seed) {
  const bd0 = borders(coeffs, bw, bh, quant), bd = Float64Array.from(bd0);
  const r = reembedTwin(coeffs, rate, seed, (i, d) => addMode(bd, quant, i, d));
  return { b0: blockinessOfBorders(bd0, bw, bh), d: blockinessOfBorders(bd, bw, bh) - blockinessOfBorders(bd0, bw, bh), usable: r.usable };
}

/**
 * Calibration for the random-walk statistic (QA corpora + held-out CC0 photos, see the
 * evaluation notes in the module tests): RATE is the fraction of usable coefficients the
 * re-embedding visits (close to the scheme's capacity), SEEDS the number of averaged walks.
 */
export const REEMBED = { rate: 0.2, seeds: 3, threshold: 0.76, minUsable: 20000, minSide: 256, maxBlocks: 65536 };

/** Core statistic on decoded coefficients. */
export function reembedStatistic(dec, quant, opts = {}) {
  const o = { ...REEMBED, ...opts };
  const win = lumaWindow(dec, o.maxBlocks);
  const cal = recompress(planeOf(win.coeffs, win.bw, win.bh, quant, false), quant, 4, 4);
  progress(0.3);
  let dn = 0, dd = 0, usable = 0, b0 = 0, c0 = 0;
  for (let s = 0; s < o.seeds; s++) {
    const r1 = increase(win.coeffs, win.bw, win.bh, quant, o.rate, 0x51ed + s * 7919);
    const r2 = increase(cal.coeffs, cal.bw, cal.bh, quant, o.rate, 0x51ed + s * 7919);
    dn += r1.d; dd += r2.d; usable = r1.usable; b0 = r1.b0; c0 = r2.b0;
    progress(0.3 + (0.7 * (s + 1)) / o.seeds);
  }
  const ratio = dd > 0 ? dn / dd : 1;
  return { ratio, blockiness: b0, reference: c0, increase: dn / o.seeds, referenceIncrease: dd / o.seeds, usable, window: win.full ? 'whole image' : `central ${win.bw * 8}x${win.bh * 8} px` };
}

/** Bytes in, report out: { applicable, why?, ratio, threshold, below, quality, ... }. */
export function reembedReport(bytes) {
  const j = openJpeg(bytes);
  if (!j.ok) return { applicable: false, why: j.why };
  const { dec } = j;
  if (Math.min(dec.width, dec.height) < REEMBED.minSide) return { applicable: false, why: `image smaller than ${REEMBED.minSide} px` };
  const st = reembedStatistic(dec, j.lumQuant);
  if (st.usable < REEMBED.minUsable) return { applicable: false, why: `too few usable coefficients (${st.usable}; the test needs ${REEMBED.minUsable})` };
  if (!(st.referenceIncrease > 0)) return { applicable: false, why: 'reference image does not respond to re-embedding' };
  return { applicable: true, ...st, threshold: REEMBED.threshold, below: st.ratio < REEMBED.threshold, quality: j.quality };
}
