// LSB steganalysis detectors not covered by the existing module:
// Primary Sets and Sample Pairs (as in the published fusion detector source), progressive
// chi-square p-value mean, mean fusion with the documented 0.2 threshold, weighted-stego (WS)
// payload estimator, LSB matching indicator (calibrated histogram characteristic function centre
// of mass), palette-image detectors, and per-block LSB maps rendered as image data.

import { toRGBA } from './imageDecode.js';
import { rsEstimate } from '../steganography/steganalysis.js';

// ---------------------------------------------------------------------------
// numeric helpers
// ---------------------------------------------------------------------------

function gammaln(x) {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x, tmp = x + 5.5; tmp -= (x + 0.5) * Math.log(tmp);
  let ser = 1.000000000190015; for (const v of c) ser += v / ++y;
  return -tmp + Math.log((2.5066282746310005 * ser) / x);
}
/** Regularized lower incomplete gamma P(a,x). */
function gammp(a, x) {
  if (x <= 0) return 0;
  if (x < a + 1) { let sum = 1 / a, del = sum, ap = a; for (let n = 0; n < 500; n++) { ap++; del *= x / ap; sum += del; if (Math.abs(del) < Math.abs(sum) * 1e-14) break; } return sum * Math.exp(-x + a * Math.log(x) - gammaln(a)); }
  let b = x + 1 - a, c = 1e300, d = 1 / b, h = d;
  for (let i = 1; i < 500; i++) { const an = -i * (i - a); b += 2; d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300; c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300; d = 1 / d; const del = d * c; h *= del; if (Math.abs(del - 1) < 1e-14) break; }
  return 1 - Math.exp(-x + a * Math.log(x) - gammaln(a)) * h;
}
export function chi2Sf(stat, df) { return 1 - gammp(df / 2, stat / 2); }

function channels(img) {
  const rgba = toRGBA(img);
  const N = img.width * img.height;
  const R = new Uint8Array(N), G = new Uint8Array(N), B = new Uint8Array(N);
  for (let i = 0; i < N; i++) { R[i] = rgba[i * 4]; G[i] = rgba[i * 4 + 1]; B[i] = rgba[i * 4 + 2]; }
  return { R, G, B, W: img.width, H: img.height, rgba };
}

// ---------------------------------------------------------------------------
// Primary Sets (red channel, horizontal non-overlapping pairs, as in the reference source)
// ---------------------------------------------------------------------------

export function primarySets(ch, W, H) {
  let P = 0, X = 0, Y = 0, V = 0, Wc = 0, Z = 0;
  for (let j = 0; j < H; j++) for (let i = 0; i + 1 < W; i += 2) {
    const u = ch[j * W + i], v = ch[j * W + i + 1];
    P++;
    if (((v & 1) === 0 && u < v) || ((v & 1) === 1 && u > v)) X++;
    else if (((v & 1) === 0 && u > v) || ((v & 1) === 1 && u < v)) {
      Y++;
      // the reference tests (v & 0x0) == 0 in the second clause, which is always true
      if (((u & 1) === 0 && (v & 1) === 1) || (u & 1) === 1) Wc++; else V++;
    } else if (u === v) Z++;
  }
  const a = 0.5 * (Wc + Z), b = 2 * X - P, c = Y - X;
  const delta = b * b - 4 * a * c;
  const p1 = (-b + Math.sqrt(delta)) / (2 * a), p2 = (-b - Math.sqrt(delta)) / (2 * a);
  return p1 < p2 ? p1 : p2;
}

/** Sample Pairs as in the reference fusion tool (horizontal + vertical pairs, root of smaller magnitude). */
export function samplePairs(ch, W, H) {
  let P = 0, X = 0, Y = 0, Z = 0, Wc = 0;
  const pair = (u, v) => {
    if (u >> 1 === v >> 1 && (v & 1) !== (u & 1)) Wc++;
    if (u === v) Z++;
    const even = (v & 1) === 0;
    if ((even && u < v) || (!even && u > v)) X++;
    if ((even && u > v) || (!even && u < v)) Y++;
    P++;
  };
  // the reference reads x+1 even for the last column of odd widths (exception aborts); pairs stay inside here
  for (let y = 0; y < H; y++) for (let x = 0; x + 1 < W; x += 2) pair(ch[y * W + x], ch[y * W + x + 1]);
  for (let y = 0; y + 1 < H; y += 2) for (let x = 0; x < W; x++) pair(ch[y * W + x], ch[(y + 1) * W + x]);
  const a = 0.5 * (Wc + Z), b = 2 * X - P, c = Y - X;
  let x;
  const disc = b * b - 4 * a * c;
  if (disc >= 0 && a !== 0) { const rp = (-b + Math.sqrt(disc)) / (2 * a), rn = (-b - Math.sqrt(disc)) / (2 * a); x = Math.abs(rp) <= Math.abs(rn) ? rp : rn; } else x = c / b;
  if (x === 0) x = c / b;
  return x;
}

/** Progressive chi-square (cumulative histogram over R,G,B samples in row order, blocks of `size` samples): mean p-value. */
export function chiSquareMean(rgba, N, size = 1024) {
  const nb = Math.floor((3 * N) / size) - 1;
  if (nb < 1) return { mean: NaN, blocks: 0, note: 'image too small' };
  const values = new Float64Array(256).fill(1);
  const ps = [];
  let nbBytes = 1;
  for (let i = 0; i < N && ps.length < nb; i++) for (let c = 0; c < 3 && ps.length < nb; c++) {
    values[rgba[i * 4 + c]]++;
    if (++nbBytes > size) {
      let sumE = 0, sumO = 0;
      const e = new Float64Array(128), o = new Float64Array(128);
      for (let k = 0; k < 128; k++) { e[k] = Math.floor((values[2 * k] + values[2 * k + 1]) / 2); o[k] = values[2 * k]; sumE += e[k]; sumO += o[k]; }
      const ratio = sumO / sumE;
      let stat = 0; for (let k = 0; k < 128; k++) { const ex = e[k] * ratio; stat += (o[k] - ex) ** 2 / ex; }
      ps.push(chi2Sf(stat, 127));
      nbBytes = 1;
    }
  }
  return { mean: ps.reduce((a, v) => a + v, 0) / ps.length, blocks: ps.length, reference256Limit: nb < 256 };
}

const steralize = (x) => (Number.isFinite(x) ? Math.min(1, Math.abs(x)) : NaN);

/**
 * Mean fusion of Primary Sets, Sample Pairs (R,G,B mean), chi-square mean and RS (R,G,B mean); threshold default 0.2.
 * Quantitative estimate = fusion * fileLength / 3 bytes (as documented).
 */
export function fusionDetect(img, opts = {}) {
  const { R, G, B, W, H, rgba } = channels(img);
  const N = W * H;
  const ps = steralize(primarySets(R, W, H));
  const sp = steralize((samplePairs(R, W, H) + samplePairs(G, W, H) + samplePairs(B, W, H)) / 3);
  const cs = chiSquareMean(rgba, N, opts.chiBlock || 1024);
  const csv = steralize(cs.mean);
  let rs = NaN;
  try { rs = steralize((rsEstimate(R) + rsEstimate(G) + rsEstimate(B)) / 3); } catch { /* ignore */ }
  const vals = [ps, sp, csv, rs].filter((v) => Number.isFinite(v));
  const fusion = vals.reduce((a, v) => a + v, 0) / vals.length;
  const threshold = opts.threshold == null ? 0.2 : opts.threshold;
  const fileLength = opts.fileLength || N * 3;
  return { primarySets: ps, samplePairs: sp, chiSquare: csv, rs, fusion, threshold, aboveThreshold: fusion > threshold, estimatedBytes: Math.round((fusion * fileLength) / 3) };
}

// ---------------------------------------------------------------------------
// Weighted stego (WS) estimator, per channel
// ---------------------------------------------------------------------------

/**
 * WS payload estimate (Fridrich-Goljan, with Ker-Boehme predictor and weights):
 * p = 2 * sum w_i (s_i - sbar_i)(s_i - F(s)_i) / sum w_i, F = 3x3 kernel [-1 2 -1; 2 0 2; -1 2 -1]/4,
 * w_i = 1 / (5 + local variance of the 4-neighbourhood), normalised.
 */
export function wsEstimate(ch, W, H) {
  let num = 0, den = 0;
  for (let y = 1; y < H - 1; y++) for (let x = 1; x < W - 1; x++) {
    const i = y * W + x;
    const n = ch[i - W], s = ch[i + W], e = ch[i + 1], w = ch[i - 1];
    const nw = ch[i - W - 1], ne = ch[i - W + 1], sw = ch[i + W - 1], se = ch[i + W + 1];
    const pred = (2 * (n + s + e + w) - (nw + ne + sw + se)) / 4;
    const m = (n + s + e + w) / 4;
    const v = ((n - m) ** 2 + (s - m) ** 2 + (e - m) ** 2 + (w - m) ** 2) / 4;
    const wt = 1 / (5 + v);
    const val = ch[i];
    if (val === 0 || val === 255) continue; // saturated pixels carry no usable predictor residual
    const sbar = val ^ 1;
    const p = Math.min(255, Math.max(0, pred));
    num += wt * (val - sbar) * (val - p);
    den += wt;
  }
  return den ? (2 * num) / den : NaN;
}

/** Share of interior pixels with real local texture (4-neighbour variance > 2) and of saturated pixels. */
export function textureInfo(ch, W, H) {
  let tex = 0, sat = 0, n = 0;
  for (let y = 1; y < H - 1; y++) for (let x = 1; x < W - 1; x++) {
    const i = y * W + x; const a = ch[i - W], b = ch[i + W], c = ch[i - 1], d = ch[i + 1];
    const m = (a + b + c + d) / 4; const v = ((a - m) ** 2 + (b - m) ** 2 + (c - m) ** 2 + (d - m) ** 2) / 4;
    if (v > 2) tex++; if (ch[i] === 0 || ch[i] === 255) sat++; n++;
  }
  return { textured: n ? tex / n : 0, saturated: n ? sat / n : 1 };
}

export function wsDetect(img) {
  const { R, G, B, W, H } = channels(img);
  const est = { r: wsEstimate(R, W, H), g: wsEstimate(G, W, H), b: wsEstimate(B, W, H) };
  est.mean = (est.r + est.g + est.b) / 3;
  const t = textureInfo(G, W, H);
  est.texture = t;
  est.applicable = W >= 16 && H >= 16 && t.textured >= 0.25 && t.saturated < 0.5 && Number.isFinite(est.mean);
  return est;
}

// ---------------------------------------------------------------------------
// LSB matching (+-1): calibrated HCF centre of mass
// ---------------------------------------------------------------------------

function hcfCom(hist) {
  const n = hist.length; // 256
  let num = 0, den = 0;
  for (let k = 1; k <= n / 2; k++) {
    let re = 0, im = 0;
    for (let j = 0; j < n; j++) { const a = (2 * Math.PI * j * k) / n; re += hist[j] * Math.cos(a); im -= hist[j] * Math.sin(a); }
    const mag = Math.hypot(re, im);
    num += k * mag; den += mag;
  }
  return den ? num / den : 0;
}

/** Ratio of HCF centre of mass of the image to that of its 2x2-averaged downsample (Ker 2005 calibration); lower ratio = more likely +-1 embedding. */
export function hcfComRatio(ch, W, H) {
  const h1 = new Float64Array(256); for (let i = 0; i < W * H; i++) h1[ch[i]]++;
  const w2 = W >> 1, h2 = H >> 1;
  const hd = new Float64Array(256);
  for (let y = 0; y < h2; y++) for (let x = 0; x < w2; x++) {
    const s = ch[2 * y * W + 2 * x] + ch[2 * y * W + 2 * x + 1] + ch[(2 * y + 1) * W + 2 * x] + ch[(2 * y + 1) * W + 2 * x + 1];
    hd[s >> 2]++;
  }
  const c1 = hcfCom(h1), c2 = hcfCom(hd);
  return { com: c1, calibratedCom: c2, ratio: c2 ? c1 / c2 : NaN };
}

export function lsbmDetect(img) {
  const { R, G, B, W, H } = channels(img);
  const r = hcfComRatio(R, W, H), g = hcfComRatio(G, W, H), b = hcfComRatio(B, W, H);
  return { r, g, b, meanRatio: (r.ratio + g.ratio + b.ratio) / 3 };
}

// ---------------------------------------------------------------------------
// Palette-image detectors
// ---------------------------------------------------------------------------

/**
 * Chi-square on index pairs of the luminance-sorted palette (LSB of sorted position, the target of
 * EzStego-style embedding), and the close-colour pair ratio of the colours actually used.
 */
export function paletteDetect(indices, palette) {
  const n = palette.length / 4;
  const lum = (i) => 0.299 * palette[i * 4] + 0.587 * palette[i * 4 + 1] + 0.114 * palette[i * 4 + 2];
  const order = Array.from({ length: n }, (_, i) => i).sort((a, b) => lum(a) - lum(b) || a - b);
  const pos = new Uint16Array(256); order.forEach((o, i) => { pos[o] = i; });
  const h = new Float64Array(256);
  for (const v of indices) h[pos[v]]++;
  let stat = 0, df = 0;
  for (let k = 0; k < 128; k++) { const e = (h[2 * k] + h[2 * k + 1]) / 2; if (e > 4) { stat += (h[2 * k] - e) ** 2 / e; df++; } }
  const p = df > 1 ? chi2Sf(stat, df - 1) : NaN;
  // close colour pairs among used colours
  const usedSet = new Set(indices);
  const cols = [...usedSet].map((i) => [palette[i * 4], palette[i * 4 + 1], palette[i * 4 + 2]]);
  const U = cols.length;
  let close = 0;
  for (let i = 0; i < U; i++) for (let j = i + 1; j < U; j++) if (Math.abs(cols[i][0] - cols[j][0]) <= 1 && Math.abs(cols[i][1] - cols[j][1]) <= 1 && Math.abs(cols[i][2] - cols[j][2]) <= 1) close++;
  return { sortedIndexChiP: p, usedColours: U, closePairs: close, closeRatio: U > 1 ? close / ((U * (U - 1)) / 2) : 0 };
}

// ---------------------------------------------------------------------------
// LSB maps
// ---------------------------------------------------------------------------

/** Per-block mean of LSBs (R,G,B pooled) as a heat map; mid grey (0.5) = random-looking LSBs. */
export function lsbBlockMap(img, block = 8) {
  const { rgba } = channels(img);
  const W = img.width, H = img.height;
  const bw = Math.ceil(W / block), bh = Math.ceil(H / block);
  const means = new Float64Array(bw * bh);
  for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
    let s = 0, n = 0;
    for (let y = by * block; y < Math.min(H, (by + 1) * block); y++) for (let x = bx * block; x < Math.min(W, (bx + 1) * block); x++) { const o = (y * W + x) * 4; s += (rgba[o] & 1) + (rgba[o + 1] & 1) + (rgba[o + 2] & 1); n += 3; }
    means[by * bw + bx] = s / n;
  }
  // render at full size: deviation from 0.5 -> dark, near 0.5 -> bright
  const out = new Uint8Array(W * H * 4);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const m = means[Math.floor(y / block) * bw + Math.floor(x / block)];
    const v = Math.round(255 * (1 - Math.min(1, Math.abs(m - 0.5) * 2)));
    const o = (y * W + x) * 4; out[o] = v; out[o + 1] = Math.round(255 * m); out[o + 2] = v; out[o + 3] = 255;
  }
  return { blocksX: bw, blocksY: bh, means, rgba: out };
}

/** Sum of the n lowest bits of R, G and B normalised to 0..255 (visual LSB map). */
export function lsbSumMap(img, nBits = 1) {
  const { rgba } = channels(img);
  const N = img.width * img.height;
  const m = (1 << nBits) - 1;
  const max = 3 * m;
  const out = new Uint8Array(N * 4);
  for (let i = 0; i < N; i++) { const s = (rgba[i * 4] & m) + (rgba[i * 4 + 1] & m) + (rgba[i * 4 + 2] & m); const v = Math.round((s * 255) / max); out[i * 4] = out[i * 4 + 1] = out[i * 4 + 2] = v; out[i * 4 + 3] = 255; }
  return out;
}

// ---------------------------------------------------------------------------
// Verdicts (thresholds measured on 295 photographic covers, see report)
// ---------------------------------------------------------------------------

export const THRESHOLDS = { fusion: 0.2, fusionCalibrated: 0.345, ws: 0.1, lsbmRatio: 0.72 };

export function verdictFor(value, threshold, higherIsStego = true) {
  const hit = higherIsStego ? value > threshold : value < threshold;
  return hit ? 'above the detection threshold (consistent with LSB embedding; natural images can also trigger this)' : 'below the detection threshold (no evidence; low-rate or adaptive embedding can stay undetected)';
}
