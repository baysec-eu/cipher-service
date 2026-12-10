/**
 * JPEG (DCT-domain) steganalysis detectors. Every verdict is one of
 * 'likely' | 'inconclusive' | 'nothing found'; thresholds were set from the
 * measurements recorded in the pack report (clean set + stego sets), and each
 * result carries its raw score and threshold so the UI can show them.
 *
 *  - dctHistograms: global and per-frequency coefficient histograms (chart data)
 *  - chiSquareDct: Westfeld chi-square attack on LSB pairs (2k, 2k+1) excluding
 *    {0,1}, with the progressive p-value curve along the scan order
 *  - jstegPairs: pair-equalisation statistics typical for JSteg-style LSB
 *  - f5Calibration: Fridrich calibration (decompress, crop 4x4 px, recompress
 *    with the same table) -> estimated modification rate beta
 *  - doubleCompression: periodic peaks/dips in low-frequency histograms
 *  - thumbnailMismatch: quality of embedded thumbnails vs main image
 *  - signatures: F5 encoder fingerprint, data after EOI
 */

import { decodeJpegCoefficients, ZIGZAG } from './jpegDecode.js';
import { mcuBlockOrder } from './jpegSamples.js';
import { componentPixels, recompressPlane } from './dctMath.js';
import { inspectJpegStruct } from './jpegInspect.js';

// ---------------------------------------------------------------------------
// chi-square distribution (regularised upper incomplete gamma)
// ---------------------------------------------------------------------------
function lnGamma(x) {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x; const tmp = x + 5.5 - (x + 0.5) * Math.log(x + 5.5);
  let ser = 1.000000000190015;
  for (let j = 0; j < 6; j++) ser += c[j] / ++y;
  return -tmp + Math.log((2.5066282746310005 * ser) / x);
}
function gammaP(a, x) {
  if (x <= 0) return 0;
  if (x < a + 1) {
    let sum = 1 / a, del = sum, ap = a;
    for (let n = 0; n < 1000; n++) { ap++; del *= x / ap; sum += del; if (Math.abs(del) < Math.abs(sum) * 1e-15) break; }
    return sum * Math.exp(-x + a * Math.log(x) - lnGamma(a));
  }
  // continued fraction for Q
  let b = x + 1 - a, c = 1 / 1e-300, d = 1 / b, h = d;
  for (let i = 1; i < 1000; i++) {
    const an = -i * (i - a); b += 2;
    d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300;
    c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300;
    d = 1 / d; const del = d * c; h *= del;
    if (Math.abs(del - 1) < 1e-15) break;
  }
  return 1 - Math.exp(-x + a * Math.log(x) - lnGamma(a)) * h;
}
/** Upper tail P(X >= x) for chi-square with df degrees of freedom. */
export function chiSquareSurvival(x, df) { return Math.max(0, Math.min(1, 1 - gammaP(df / 2, x / 2))); }

// ---------------------------------------------------------------------------
// Histograms
// ---------------------------------------------------------------------------
/**
 * @returns { range, values:[-R..R], global:{counts, below, above}, perFrequency:[64]{counts,below,above},
 *            totals:{coefficients, zeros, ones, minusOnes} } (per-frequency is luminance, natural index)
 */
export function dctHistograms(dec, range = 20) {
  const R = range, n = 2 * R + 1;
  const glob = { counts: new Array(n).fill(0), below: 0, above: 0 };
  const perF = Array.from({ length: 64 }, () => ({ counts: new Array(n).fill(0), below: 0, above: 0 }));
  let total = 0, zeros = 0, ones = 0, minusOnes = 0;
  dec.components.forEach((c, ci) => {
    for (let by = 0; by < c.blocksH; by++) for (let bx = 0; bx < c.blocksW; bx++) {
      const base = (by * c.paddedBlocksW + bx) * 64;
      for (let k = 1; k < 64; k++) {
        const v = c.coeffs[base + k];
        total++; if (v === 0) zeros++; else if (v === 1) ones++; else if (v === -1) minusOnes++;
        if (v < -R) glob.below++; else if (v > R) glob.above++; else glob.counts[v + R]++;
        if (ci === 0) { const h = perF[k]; if (v < -R) h.below++; else if (v > R) h.above++; else h.counts[v + R]++; }
      }
    }
  });
  return { range: R, values: Array.from({ length: n }, (_, i) => i - R), global: glob, perFrequency: perF, totals: { acCoefficients: total, zeros, ones, minusOnes } };
}

// ---------------------------------------------------------------------------
// Chi-square attack (pairs of values with equal LSB-flip partner)
// ---------------------------------------------------------------------------
// Two LSB-pair conventions: two's complement (classic JSteg, OutGuess, plain
// DCT-LSB: -2<->-1) and magnitude (lukechampine jsteg: -2<->-3).
function pairIndexTwos(v) { return v >> 1; }
function pairIndexMag(v) { return v < 0 ? -1 - ((-v) >> 1) : v >> 1; }

function chiForCounts(counts) {
  let chi = 0, df = 0;
  for (const [, [e, o]] of counts) {
    const exp = (e + o) / 2;
    if (exp < 5) continue;
    chi += ((e - exp) * (e - exp)) / exp;
    df++;
  }
  if (df < 2) return { chi, df: 0, p: 0 };
  return { chi, df: df - 1, p: chiSquareSurvival(chi, df - 1) };
}

export const CHI_VARIANTS = {
  classic: { label: 'all components, DC+AC, values not 0/1, two\'s-complement pairs (JSteg classic, OutGuess, DCT-LSB)', luma: false, dc: true, accept: (v) => v !== 0 && v !== 1, pair: pairIndexTwos, odd: (v) => v & 1 },
  magnitude: { label: 'luminance AC, |value| > 1, magnitude pairs (jsteg with "jsteg" header)', luma: true, dc: false, accept: (v) => v < -1 || v > 1, pair: pairIndexMag, odd: (v) => (v < 0 ? -v : v) & 1 },
};

/**
 * Sequential-embedding run on a progressive chi-square curve (Westfeld): an
 * initial stretch where the p-value stays high, followed by a drop (or lasting
 * to the end). Returns { fraction: N (0 when none), highPoints, dropAfter }.
 * Rule: the run ends at the last point e with p > pHigh such that at least
 * `minShare` of the points up to e are above pHigh; it must contain at least
 * `minPoints` high points, and fewer than `dropShare` of the points after it may
 * stay above pHigh (the drop) unless the run reaches the end. Thresholds calibrated on clean JPEGs (see report).
 */
export const RUN_RULE = { pHigh: 0.5, minShare: 0.8, minPoints: 3, dropShare: 0.2 };
export function sequentialRun(curve, opts = {}) {
  const pHigh = opts.pHigh ?? RUN_RULE.pHigh, minShare = opts.minShare ?? RUN_RULE.minShare, minPoints = opts.minPoints ?? RUN_RULE.minPoints;
  const pts = curve.filter((p) => p.df >= 2);
  let high = 0, best = -1, bestHigh = 0;
  for (let i = 0; i < pts.length; i++) {
    if (pts[i].p > pHigh) high++;
    if (pts[i].p > pHigh && high / (i + 1) >= minShare) { best = i; bestHigh = high; }
    if (i >= 4 && high / (i + 1) < 0.5) break;
  }
  if (best < 0 || bestHigh < minPoints) return { fraction: 0, highPoints: bestHigh, dropAfter: false };
  const rest = pts.slice(best + 1);
  const dropShare = opts.dropShare ?? RUN_RULE.dropShare;
  const restHigh = rest.filter((p) => p.p > pHigh).length;
  // after a sequential payload ends, the p-value stays low
  return { fraction: pts[best].fraction, highPoints: bestHigh, dropAfter: rest.length > 0 && restHigh / rest.length < dropShare, toEnd: rest.length === 0 };
}

/**
 * Westfeld/Provos chi-square along the MCU scan order for one pair convention.
 * p close to 1 = pairs equalised (LSB replacement). curve: p of each prefix.
 * highPrefix: largest prefix fraction f such that at least 90% of the curve
 * points up to f have p > 0.9 (after a warm-up of at most 10% of the scan) -
 * the sequentially embedded part.
 */
export function chiSquareDct(dec, steps = 50, variant = 'classic', opts = {}) {
  const V = CHI_VARIANTS[variant] || CHI_VARIANTS.classic;
  const order = mcuBlockOrder(dec);
  const vals = [];
  for (const { comp, base } of order) {
    if (V.luma && comp !== 0) continue;
    const c = dec.components[comp];
    const blk = base / 64, row = Math.floor(blk / c.paddedBlocksW), col = blk % c.paddedBlocksW;
    if (row >= c.blocksH || col >= c.blocksW) continue;
    for (let k = V.dc ? 0 : 1; k < 64; k++) { const v = c.coeffs[base + ZIGZAG[k]]; if (V.accept(v)) vals.push(v); }
  }
  const counts = new Map();
  const curve = [];
  const stepSize = Math.max(1, Math.floor(vals.length / steps));
  for (let i = 0; i < vals.length; i++) {
    const v = vals[i], pi = V.pair(v);
    let cc = counts.get(pi); if (!cc) { cc = [0, 0]; counts.set(pi, cc); }
    cc[V.odd(v)]++;
    if ((i + 1) % stepSize === 0 || i === vals.length - 1) {
      const r = chiForCounts(counts);
      curve.push({ fraction: (i + 1) / vals.length, p: r.p, df: r.df });
    }
  }
  const full = chiForCounts(counts);
  const run = sequentialRun(curve, opts);
  const prefix = run.fraction;
  return { variant, label: V.label, samples: vals.length, chi: full.chi, df: full.df, p: full.p, curve, highPrefix: prefix, run };
}

// ---------------------------------------------------------------------------
// JSteg pair statistics
// ---------------------------------------------------------------------------
export function jstegPairs(dec) {
  const h = dctHistograms(dec, 16);
  const allAt = (v) => h.global.counts[v + h.range];
  const lumAt = (v) => h.perFrequency.reduce((sum, f, k) => sum + (k ? f.counts[v + h.range] : 0), 0);
  const build = (at, list) => list.map(([a, b]) => { const x = at(a), y = at(b); return { values: [a, b], counts: [x, y], ratio: y ? x / y : null }; });
  const score = (pairs) => { const m = pairs.filter((p) => p.counts[0] + p.counts[1] >= 50); return m.length ? m.reduce((s2, p) => s2 + Math.abs(Math.log((p.counts[0] + 1) / (p.counts[1] + 1))), 0) / m.length : null; };
  // natural JPEGs: h(2) clearly above h(3); LSB replacement drives each pair ratio to 1
  const twos = build(allAt, [[2, 3], [4, 5], [6, 7], [-2, -1], [-4, -3], [-6, -5]]);
  const mag = build(lumAt, [[2, 3], [4, 5], [6, 7], [-2, -3], [-4, -5], [-6, -7]]);
  const st = score(twos), sm = score(mag);
  const best = st == null ? sm : sm == null ? st : Math.min(st, sm);
  return { pairs: twos, magnitudePairs: mag, twosScore: st, magnitudeScore: sm, meanAbsLogRatio: best, ones: h.totals.ones, minusOnes: h.totals.minusOnes, zeros: h.totals.zeros, ac: h.totals.acCoefficients };
}

// 3x3 cross low-pass [0 e 0; e 1-4e e; 0 e 0] applied before recompression to
// suppress blocking artefacts of the cropped image (Fridrich et al.)
export const CAL_BLUR = 0.05;
function blurPlane(p, e) {
  const { width: W, height: H, pixels } = p;
  const out = new Float64Array(W * H);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const c = pixels[y * W + x];
    const u = pixels[Math.max(0, y - 1) * W + x], d = pixels[Math.min(H - 1, y + 1) * W + x];
    const l = pixels[y * W + Math.max(0, x - 1)], r = pixels[y * W + Math.min(W - 1, x + 1)];
    out[y * W + x] = (1 - 4 * e) * c + e * (u + d + l + r);
  }
  return { width: W, height: H, pixels: out };
}

// ---------------------------------------------------------------------------
// F5 calibration (luminance)
// ---------------------------------------------------------------------------
export function f5Calibration(dec, opts = {}) {
  const c = dec.components[0];
  if (!c.quant) return { ok: false, error: 'no quantisation table' };
  if (c.blocksW < 4 || c.blocksH < 4) return { ok: false, error: 'image too small for calibration' };
  let plane = componentPixels(c, c.quant);
  const e = opts.blur != null ? opts.blur : CAL_BLUR;
  if (e > 0) plane = blurPlane(plane, e);
  const cal = recompressPlane(plane, c.quant, 4, 4);
  const modes = [1, 8, 9]; // natural indices of (0,1), (1,0), (1,1)
  const hist = (getter, blocksW, blocksH, padW, mode) => {
    const hh = [0, 0, 0];
    for (let by = 0; by < blocksH; by++) for (let bx = 0; bx < blocksW; bx++) {
      const a = Math.abs(getter((by * padW + bx) * 64 + mode));
      if (a < 3) hh[a]++;
    }
    return hh;
  };
  const betas = [];
  const detail = [];
  for (const m of modes) {
    const hs = hist((i) => c.coeffs[i], c.blocksW, c.blocksH, c.paddedBlocksW, m);
    const hc = hist((i) => cal.coeffs[i], cal.blocksW, cal.blocksH, cal.blocksW, m);
    // scale calibrated counts to the stego block count
    const s = (c.blocksW * c.blocksH) / (cal.blocksW * cal.blocksH);
    const H0 = hc[0] * s, H1 = hc[1] * s, H2 = hc[2] * s;
    const den = H1 * H1 + (H2 - H1) * (H2 - H1);
    const beta = den > 0 ? (H1 * (hs[0] - H0) + (hs[1] - H1) * (H2 - H1)) / den : 0;
    betas.push(beta);
    detail.push({ mode: m, stego: hs, calibrated: [H0, H1, H2].map((v) => Math.round(v)), beta });
  }
  const beta = betas.reduce((a, b) => a + b, 0) / betas.length;
  const frac = detail.reduce((sum, d) => sum + d.stego[1] + d.stego[2], 0) / (c.blocksW * c.blocksH * modes.length);
  return { ok: true, beta, lowFrequencyFraction: frac, modes: detail };
}

// ---------------------------------------------------------------------------
// Double compression indicator
// ---------------------------------------------------------------------------
export function doubleCompression(dec) {
  const c = dec.components[0];
  const modesZig = [1, 2, 3, 4, 5, 6, 7, 8, 9]; // first AC positions in zig-zag order
  const perMode = [];
  let peakSum = 0, mass = 0;
  for (const z of modesZig) {
    const nat = ZIGZAG[z];
    const h = new Array(17).fill(0);
    for (let by = 0; by < c.blocksH; by++) for (let bx = 0; bx < c.blocksW; bx++) {
      const a = Math.abs(c.coeffs[(by * c.paddedBlocksW + bx) * 64 + nat]);
      if (a <= 16) h[a]++;
    }
    // natural (single-compressed) histograms are convex and decreasing on d>=1;
    // double quantisation produces bins above the neighbour average (peaks) or near-empty bins (dips)
    let peaks = 0, dips = 0, m = 0;
    for (let d = 2; d <= 14; d++) {
      const avg = (h[d - 1] + h[d + 1]) / 2;
      if (avg < 10) continue;
      m += h[d];
      if (h[d] > avg * 1.15) peaks += h[d] - avg;
      if (h[d] < avg * 0.35) dips += avg - h[d];
    }
    perMode.push({ zigzag: z, histogram: h, peaks: Math.round(peaks), dips: Math.round(dips) });
    peakSum += peaks + dips; mass += m;
  }
  const score = mass > 0 ? peakSum / mass : 0;
  return { score, usableMass: mass, modes: perMode };
}

// ---------------------------------------------------------------------------
// Thumbnail mismatch + signatures
// ---------------------------------------------------------------------------
export function thumbnailMismatch(bytes, struct) {
  const s = struct || inspectJpegStruct(bytes);
  const mainQ = s.quantTables.find((q) => q.id === 0);
  const out = [];
  for (const t of s.thumbnails) {
    if (t.format !== 'JPEG' || t.offset + t.length > bytes.length) continue;
    const ts = inspectJpegStruct(bytes.subarray(t.offset, t.offset + t.length));
    const tq = ts.quantTables.find((q) => q.id === 0);
    out.push({
      source: t.source, offset: t.offset, length: t.length,
      thumbQuality: tq ? tq.estimatedQuality : null, mainQuality: mainQ ? mainQ.estimatedQuality : null,
      thumbSize: ts.frame ? `${ts.frame.width}x${ts.frame.height}` : null,
      aspectMain: s.frame ? s.frame.width / s.frame.height : null,
      aspectThumb: ts.frame ? ts.frame.width / ts.frame.height : null,
    });
  }
  return out;
}

export function signatures(bytes, struct) {
  const s = struct || inspectJpegStruct(bytes);
  const found = [];
  const gd = s.comments.find((c) => /^CREATOR: gd-jpeg v1\.0 \(using IJG JPEG v62\), quality = \d+/.test(c.text));
  const dqtSegs = s.markers.filter((m) => m.name === 'DQT').length;
  const dhtSegs = s.markers.filter((m) => m.name === 'DHT').length;
  const combinedTables = dqtSegs === 1 && s.quantTables.length >= 2 && dhtSegs === 1 && s.huffmanTables.length === 4;
  if (gd && combinedTables) found.push({ id: 'f5_encoder', text: 'written by the F5 tool encoder (gd-jpeg comment with all tables in one DQT and one DHT segment; genuine libgd writes separate segments). The encoder leaves this layout with or without a payload: try F5 extraction with candidate passwords' });
  else if (gd) found.push({ id: 'gd_comment', text: 'gd-jpeg comment (F5 default comment, but the table layout matches genuine libgd)' });
  if (s.trailing && s.trailing.length > 0) found.push({ id: 'trailing', text: `${s.trailing.length} bytes after EOI at offset ${s.trailing.offset}` });
  return found;
}

// ---------------------------------------------------------------------------
// Combined detectors with honest verdicts
// ---------------------------------------------------------------------------
// Thresholds from the measured clean / stego sets (see report):
export const THRESHOLDS = {
  chiPrefix: 0.02,    // the sequential run must cover at least 2% of the scan
  chiFullP: 0.95,
  jstegLogRatio: 0.08,
  f5Beta: 0.25,        // likely above this
  f5BetaLow: 0.15,     // inconclusive band
  calMinFrac: 0.20,    // calibration needs >= 20% of tested-mode coefficients at |1| or |2|
  dqScore: 1.0,        // likely above this (0.9% of 340 clean JPEGs, 16/20 finer-second double saves)
  dqScoreLow: 0.4,     // 'possible' band, reported as inconclusive
};

export function jpegDetectorsFromDecoded(bytes, dec) {
  const struct = inspectJpegStruct(bytes);
  const results = [];
  const chiA = chiSquareDct(dec, 50, 'classic'), chiB = chiSquareDct(dec, 50, 'magnitude');
  const chi = (chiB.highPrefix > chiA.highPrefix || (chiB.highPrefix === chiA.highPrefix && chiB.p > chiA.p)) ? chiB : chiA;
  const pairs = jstegPairs(dec);
  const cal = f5Calibration(dec);
  const dq = doubleCompression(dec);
  const thumbs = thumbnailMismatch(bytes, struct);
  const sigs = signatures(bytes, struct);

  // chi-square (sequential LSB replacement: JSteg classic / jsteg / plain DCT-LSB)
  {
    let verdict = 'nothing found', detail;
    const run = chi.run || { fraction: 0 };
    const seq = run.fraction >= THRESHOLDS.chiPrefix && (run.dropAfter || run.toEnd);
    if (chi.df < 5 || chi.samples < 2000) { verdict = 'inconclusive'; detail = `too few usable coefficients for the test (${chi.samples} values, df=${chi.df})`; }
    else if (seq) {
      verdict = 'likely';
      detail = run.toEnd
        ? `LSB pairs equalised over the whole scan (${run.highPoints} curve points with p > ${RUN_RULE.pHigh}; ${chi.label}): sequential LSB replacement filling the image`
        : `sequential embedding in the first ${Math.round(run.fraction * 100)}% of the scan: p stays high there, then drops (${chi.label})`;
    } else if (chi.p >= THRESHOLDS.chiFullP) {
      verdict = 'likely'; detail = `whole-image p=${chi.p.toFixed(3)}: LSB pairs equalised (${chi.label})`;
    } else detail = `no initial high-p run followed by a drop (best run ${Math.round(run.fraction * 100)}%), whole-image p=${chi.p.toFixed(3)}; randomly spread schemes such as F5, Steghide and OutGuess are not detected by this test`;
    results.push({ id: 'chi_square', name: 'Chi-square attack on DCT LSB pairs', verdict, score: chi.p, embeddedFraction: seq ? run.fraction : 0, variant: chi.variant,
      threshold: `initial run with p > ${RUN_RULE.pHigh} on >= ${RUN_RULE.minShare * 100}% of points, covering >= ${THRESHOLDS.chiPrefix * 100}% of the scan, followed by a drop or reaching the end`, detail });
  }
  // JSteg pair ratio
  {
    let verdict = 'nothing found';
    if (pairs.meanAbsLogRatio == null) verdict = 'inconclusive';
    else if (pairs.meanAbsLogRatio < THRESHOLDS.jstegLogRatio) verdict = 'likely';
    results.push({ id: 'jsteg_pairs', name: 'JSteg pair equalisation', verdict, score: pairs.meanAbsLogRatio, threshold: `mean |ln h(2k)/h(2k+1)| < ${THRESHOLDS.jstegLogRatio}`,
      detail: `two's complement pairs ${pairs.pairs.map((p) => `${p.values[0]}/${p.values[1]}=${p.counts[0]}/${p.counts[1]}`).join(' ')}; luminance magnitude pairs ${pairs.magnitudePairs.map((p) => `${p.values[0]}/${p.values[1]}=${p.counts[0]}/${p.counts[1]}`).join(' ')}` });
  }
  // F5 calibration
  {
    let verdict = 'inconclusive', detail;
    if (!cal.ok) detail = cal.error;
    else if (cal.lowFrequencyFraction < THRESHOLDS.calMinFrac) {
      detail = `image too smooth for calibration (only ${(cal.lowFrequencyFraction * 100).toFixed(0)}% of tested coefficients are +-1/+-2; the estimate is unreliable below ${THRESHOLDS.calMinFrac * 100}%), beta=${cal.beta.toFixed(3)}`;
    } else {
      verdict = cal.beta > THRESHOLDS.f5Beta ? 'likely' : cal.beta > THRESHOLDS.f5BetaLow ? 'inconclusive' : 'nothing found';
      detail = `estimated modification rate beta=${cal.beta.toFixed(3)} (likely above ${THRESHOLDS.f5Beta}, inconclusive ${THRESHOLDS.f5BetaLow}-${THRESHOLDS.f5Beta}). Measured on three test sets: flags about 1 in 8 to 1 in 2 F5 files at half capacity and under 2 in 3 at full capacity, almost none below that, with about 1% of clean files flagged; a negative result means little`;
      if (verdict === 'likely' && dq.score > THRESHOLDS.dqScore) { verdict = 'inconclusive'; detail += '; the image also looks double-compressed, which raises beta on clean images'; }
    }
    results.push({ id: 'f5_calibration', name: 'F5 calibration (crop and recompress)', verdict, score: cal.ok ? cal.beta : null, threshold: `beta > ${THRESHOLDS.f5Beta} with >= ${THRESHOLDS.calMinFrac * 100}% +-1/+-2 coefficients`, detail, modes: cal.modes });
  }
  // double compression
  {
    const verdict = dq.usableMass < 500 ? 'inconclusive' : dq.score > THRESHOLDS.dqScore ? 'likely' : dq.score > THRESHOLDS.dqScoreLow ? 'inconclusive' : 'nothing found';
    results.push({ id: 'double_compression', name: 'Double compression (quantisation periodicity)', verdict, score: dq.score, threshold: `likely above ${THRESHOLDS.dqScore}, inconclusive ${THRESHOLDS.dqScoreLow}-${THRESHOLDS.dqScore}`,
      detail: verdict === 'likely' ? 'low-frequency histograms show strong periodic peaks/dips: the image was likely JPEG-compressed twice, the second time at higher quality (editing or re-saving, not steganography by itself; about 1% of clean single-save JPEGs score this high)' : verdict === 'inconclusive' ? (dq.usableMass < 500 ? 'too few coefficients in the tested modes' : `possible double compression: moderate periodic artefacts (score ${dq.score.toFixed(2)}); about 4% of clean JPEGs reach this band`) : 'no periodic artefacts in low-frequency histograms (a second compression at lower quality is not detectable this way)' });
  }
  // thumbnails
  {
    let verdict = thumbs.length ? 'nothing found' : 'inconclusive';
    const notes = [];
    for (const t of thumbs) {
      if (t.thumbQuality != null && t.mainQuality != null && Math.abs(t.thumbQuality - t.mainQuality) > 15) notes.push(`${t.source} thumbnail quality ~${t.thumbQuality} vs main ~${t.mainQuality}`);
      if (t.aspectMain && t.aspectThumb && Math.abs(t.aspectMain - t.aspectThumb) / t.aspectMain > 0.1) notes.push(`${t.source} thumbnail aspect ${t.aspectThumb.toFixed(2)} vs main ${t.aspectMain.toFixed(2)}`);
    }
    if (notes.length) verdict = 'likely';
    results.push({ id: 'thumbnail', name: 'Thumbnail vs main image', verdict, detail: thumbs.length ? (notes.length ? notes.join('; ') + ' (the main image was likely re-encoded or edited after the thumbnail was made)' : 'thumbnail quality and aspect consistent with the main image') : 'no JPEG thumbnail present' });
  }
  // signatures
  results.push({ id: 'signatures', name: 'Tool signatures and appended data', verdict: sigs.some((s) => s.id === 'f5_encoder' || s.id === 'trailing') ? 'likely' : 'nothing found', detail: sigs.length ? sigs.map((s) => s.text).join('; ') : 'no known tool signature, no data after EOI', signatures: sigs });

  return { results, chiCurve: chi.curve, chiCurves: { classic: chiA.curve, magnitude: chiB.curve }, f5: cal, doubleCompression: dq, jsteg: pairs, thumbnails: thumbs };
}

export function jpegDetectorsBytes(bytes) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error };
  return { ok: true, ...jpegDetectorsFromDecoded(bytes, dec) };
}
