/**
 * SSTV (slow-scan television) decoder and encoder.
 *
 * Timings: JL Barber N7CXI "Proposal for SSTV Mode Specifications" (Dayton
 * 2000) as transcribed in slowrx modespec.c, cross-checked against two
 * independent implementations (an SSTV decoder's spec.py and an SSTV encoder
 * library). VIS: 300 ms 1900 Hz, 10 ms 1200 Hz, 300 ms 1900 Hz, 30 ms 1200 Hz
 * start bit, 7 data bits LSB first (1100 Hz = 1, 1300 Hz = 0), even parity,
 * 30 ms 1200 Hz stop bit. Pixels: 1500 Hz black .. 2300 Hz white.
 *
 * decodeSstv(pcm, rate, opts) works at any sample rate, detects the VIS code
 * (or the mode from the line-sync spacing when the VIS is missing), estimates
 * the line period from every sync pulse (automatic slant correction) and
 * returns RGBA pixels.
 */

import { fmDemod, progressor, bandpass } from './dsp.js';

const F_SYNC = 1200, F_BLACK = 1500, F_WHITE = 2300, F_LEADER = 1900;

// Sequence items per line period: ['s', ms] sync | ['t', hz, ms] tone | ['c', channel, ms] pixels.
function martin(id, name, vis, scan) {
  return { id, name, vis, width: 320, height: 256, color: 'GBR', syncMs: 4.862, seq: [['s', 4.862], ['t', F_BLACK, 0.572], ['c', 'G', scan], ['t', F_BLACK, 0.572], ['c', 'B', scan], ['t', F_BLACK, 0.572], ['c', 'R', scan], ['t', F_BLACK, 0.572]] };
}
function scottie(id, name, vis, scan) {
  return { id, name, vis, width: 320, height: 256, color: 'GBR', syncMs: 9, startSync: 9, seq: [['t', F_BLACK, 1.5], ['c', 'G', scan], ['t', F_BLACK, 1.5], ['c', 'B', scan], ['s', 9], ['t', F_BLACK, 1.5], ['c', 'R', scan]] };
}
function pd(id, name, vis, width, height, px) {
  const s = width * px;
  return { id, name, vis, width, height, rowsPerLine: 2, color: 'PD', syncMs: 20, seq: [['s', 20], ['t', F_BLACK, 2.08], ['c', 'Y0', s], ['c', 'V', s], ['c', 'U', s], ['c', 'Y1', s]] };
}
function pasokon(id, name, vis, unitMs) {
  const u = unitMs, sc = 640 * u;
  return { id, name, vis, width: 640, height: 496, color: 'RGB', syncMs: 25 * u, seq: [['s', 25 * u], ['t', F_BLACK, 5 * u], ['c', 'R', sc], ['t', F_BLACK, 5 * u], ['c', 'G', sc], ['t', F_BLACK, 5 * u], ['c', 'B', sc], ['t', F_BLACK, 5 * u]] };
}
function bw(id, name, vis, width, height, scan) {
  return { id, name, vis, width, height, color: 'BW', syncMs: 7, seq: [['s', 7], ['c', 'Y', scan]] };
}

export const SSTV_MODES = [
  martin('m1', 'Martin M1', 44, 146.432),
  martin('m2', 'Martin M2', 40, 73.216),
  scottie('s1', 'Scottie S1', 60, 138.24),
  scottie('s2', 'Scottie S2', 56, 88.064),
  scottie('sdx', 'Scottie DX', 76, 345.6),
  { id: 'r36', name: 'Robot 36', vis: 8, width: 320, height: 240, color: 'R36', syncMs: 9, seq: [['s', 9], ['t', F_BLACK, 3], ['c', 'Y', 88], ['t', 'SEP', 4.5], ['t', F_LEADER, 1.5], ['c', 'C', 44]] },
  { id: 'r72', name: 'Robot 72', vis: 12, width: 320, height: 240, color: 'R72', syncMs: 9, seq: [['s', 9], ['t', F_BLACK, 3], ['c', 'Y', 138], ['t', F_BLACK, 4.5], ['t', F_LEADER, 1.5], ['c', 'V', 69], ['t', F_WHITE, 4.5], ['t', F_LEADER, 1.5], ['c', 'U', 69]] },
  bw('r8bw', 'Robot 8 BW', 2, 160, 120, 59.9),
  bw('r12bw', 'Robot 12 BW', 6, 320, 120, 93),
  bw('r24bw', 'Robot 24 BW', 10, 320, 240, 93),
  pd('pd50', 'PD 50', 93, 320, 256, 0.286),
  pd('pd90', 'PD 90', 99, 320, 256, 0.532),
  pd('pd120', 'PD 120', 95, 640, 496, 0.19),
  pd('pd160', 'PD 160', 98, 512, 400, 0.382),
  pd('pd180', 'PD 180', 96, 640, 496, 0.286),
  pd('pd240', 'PD 240', 97, 640, 496, 0.382),
  pd('pd290', 'PD 290', 94, 800, 616, 0.286),
  pasokon('p3', 'Pasokon P3', 113, 1000 / 4800),
  pasokon('p5', 'Pasokon P5', 114, 1000 / 3200),
  pasokon('p7', 'Pasokon P7', 115, 1000 / 2400),
  { id: 'sc2180', name: 'Wraase SC2-180', vis: 55, width: 320, height: 256, color: 'RGB', syncMs: 5.5225, seq: [['s', 5.5225], ['t', F_BLACK, 0.5], ['c', 'R', 235], ['c', 'G', 235], ['c', 'B', 235]] },
];

// Derived layout: period, sync offset, channel offsets relative to the sync start.
for (const m of SSTV_MODES) {
  let t = 0, syncAt = 0;
  const chans = [];
  for (const it of m.seq) {
    const dur = it[0] === 't' ? it[2] : it[it.length - 1];
    if (it[0] === 's') syncAt = t;
    if (it[0] === 'c') chans.push({ name: it[1], start: t, dur });
    if (it[0] === 't' && it[1] === 'SEP') m.sepAt = t;
    t += dur;
  }
  m.periodMs = t;
  m.syncAt = syncAt;
  m.channels = chans.map((c) => ({ ...c, rel: c.start - syncAt }));
  if (m.sepAt != null) m.sepRel = m.sepAt - syncAt;
  m.periods = m.height / (m.rowsPerLine || 1);
  m.durationS = (m.periods * m.periodMs + (m.startSync || 0)) / 1000;
}

export const SSTV_BY_VIS = Object.fromEntries(SSTV_MODES.map((m) => [m.vis, m]));
export function sstvMode(id) {
  if (id == null || id === '' || id === 'auto') return null;
  const s = String(id).toLowerCase().replace(/[\s_-]/g, '');
  return SSTV_MODES.find((m) => m.id === s || m.name.toLowerCase().replace(/[\s_-]/g, '') === s || String(m.vis) === s) || null;
}

// ---------------------------------------------------------------------------
// colour
// ---------------------------------------------------------------------------
const clamp8 = (v) => (v < 0 ? 0 : v > 255 ? 255 : Math.round(v));
function yuvToRgb(y, u, v, studio) {
  if (studio) {
    const c = 1.164383 * (y - 16), d = u - 128, e = v - 128;
    return [clamp8(c + 1.596027 * e), clamp8(c - 0.391762 * d - 0.812968 * e), clamp8(c + 2.017232 * d)];
  }
  const d = u - 128, e = v - 128;
  return [clamp8(y + 1.402 * e), clamp8(y - 0.344136 * d - 0.714136 * e), clamp8(y + 1.772 * d)];
}
function rgbToYuv(r, g, b, studio) {
  if (studio) {
    return [16 + 0.256788 * r + 0.504129 * g + 0.097906 * b, 128 - 0.148223 * r - 0.290993 * g + 0.439216 * b, 128 + 0.439216 * r - 0.367788 * g - 0.071427 * b];
  }
  return [0.299 * r + 0.587 * g + 0.114 * b, 128 - 0.168736 * r - 0.331264 * g + 0.5 * b, 128 + 0.5 * r - 0.418688 * g - 0.081312 * b];
}
const freqToLum = (f) => (Number.isFinite(f) ? (f - F_BLACK) * (255 / (F_WHITE - F_BLACK)) : 0);

// ---------------------------------------------------------------------------
// demodulation front end
// ---------------------------------------------------------------------------
/**
 * Instantaneous frequency at a decimated working rate. Returns { f, rate, dec }.
 */
export function sstvFrequencyTrack(pcm, rate, opts = {}) {
  const bwHz = opts.bandwidth || 1300;
  // band-pass first: harmonics of hard-clipped tones (3 x 1200 Hz) would bias the discriminator
  // (only when the signal is clipped: the filter's phase response costs some sharpness)
  let peak = 0, hits = 0;
  const stride = Math.max(1, Math.floor(pcm.length / 200000));
  for (let k = 0; k < pcm.length; k += stride) peak = Math.max(peak, Math.abs(pcm[k]));
  for (let k = 0; k < pcm.length; k += stride) if (Math.abs(pcm[k]) >= peak * 0.999) hits++;
  const clipped = opts.prefilter === true || (opts.prefilter !== false && hits / (pcm.length / stride) > 0.2);
  const x = clipped ? bandpass(pcm, 900, Math.min(2800, rate * 0.45), rate, 4) : pcm;
  const { i, q } = fmDemodIQ(x, rate, 1900, bwHz);
  const dec = Math.max(1, Math.floor(rate / 11025));
  const n = Math.floor(i.length / dec);
  const f = new Float32Array(n);
  const r2 = rate / dec;
  const k = r2 / (2 * Math.PI);
  let pi = i[0], pq = q[0];
  for (let t = 1; t < n; t++) {
    const ci = i[t * dec], cq = q[t * dec];
    const re = ci * pi + cq * pq, im = cq * pi - ci * pq;
    f[t] = 1900 + Math.atan2(im, re) * k;
    pi = ci; pq = cq;
  }
  f[0] = f[1] || 1900;
  return { f, rate: r2, dec };
}
function fmDemodIQ(pcm, rate, fc, bw) {
  const r = fmDemod(pcm, rate, fc, bw, 4);
  return { i: r.i, q: r.q };
}

function prefixSum(f) {
  const p = new Float64Array(f.length + 1);
  let a = 0;
  for (let i = 0; i < f.length; i++) { a += f[i]; p[i + 1] = a; }
  return p;
}
function meanAt(pre, a, b) {
  const n = pre.length - 1;
  let x = Math.floor(a), y = Math.ceil(b);
  if (y <= x) y = x + 1;
  if (x < 0) x = 0;
  if (y > n) y = n;
  if (y <= x) return NaN;
  return (pre[y] - pre[x]) / (y - x);
}

// ---------------------------------------------------------------------------
// VIS header
// ---------------------------------------------------------------------------
/** Find every VIS header. Returns [{ time (s, start bit), code, parityOk, mode, endTime }]. */
export function findVis(f, rate, pre = prefixSum(f)) {
  const ms = rate / 1000;
  const found = [];
  const step = Math.max(1, Math.round(ms));
  const near = (v, c, tol) => Math.abs(v - c) < tol;
  for (let t = Math.round(250 * ms); t + 300 * ms < f.length; t += step) {
    // candidate start bit at t: 1200 Hz for 30 ms, leader 1900 Hz before it
    const sb = meanAt(pre, t + 5 * ms, t + 25 * ms);
    if (!near(sb, F_SYNC, 90)) continue;
    const lead = meanAt(pre, t - 200 * ms, t - 20 * ms);
    if (!near(lead, F_LEADER, 90)) continue;
    // refine the start-bit edge: first sample after the leader below 1550 Hz
    let e = t - Math.round(20 * ms);
    const lim = t + Math.round(15 * ms);
    const sm = Math.max(1, Math.round(ms));
    while (e < lim && meanAt(pre, e, e + sm) > 1550) e++;
    const bits = [];
    for (let k = 0; k < 8; k++) {
      const a = e + (30 * (k + 1) + 6) * ms, b = e + (30 * (k + 2) - 6) * ms;
      const v = meanAt(pre, a, b);
      bits.push(v < F_SYNC ? 1 : 0);
      if (!(v > 1000 && v < 1420)) { bits.length = 0; break; }
    }
    if (bits.length !== 8) continue;
    const stop = meanAt(pre, e + 276 * ms, e + 294 * ms);
    let code = 0;
    for (let k = 0; k < 7; k++) code |= bits[k] << k;
    const ones = bits.slice(0, 7).reduce((a, v) => a + v, 0);
    const parityOk = (ones & 1) === bits[7];
    found.push({ time: e / rate, code, parityOk, stopOk: near(stop, F_SYNC, 120), mode: SSTV_BY_VIS[code] || null, endTime: (e + 300 * ms) / rate });
    t = Math.round(e + 300 * ms);
  }
  return found;
}

// ---------------------------------------------------------------------------
// sync pulses
// ---------------------------------------------------------------------------
/** Sync pulse start times (in samples) for pulses of roughly `syncMs`. */
export function findSyncPulses(f, rate, syncMs, from = 0, to = f.length) {
  const W = Math.max(2, Math.round(syncMs * rate / 1000));
  const ind = new Float32Array(f.length);
  for (let i = 0; i < f.length; i++) ind[i] = f[i] < 1350 && f[i] > 1000 ? 1 : 0;
  const pre = prefixSum(ind);
  const out = [];
  const thr = 0.6 * W;
  let i = Math.max(0, from);
  const end = Math.min(f.length - W, to);
  while (i < end) {
    const s = pre[i + W] - pre[i];
    if (s >= thr) {
      // walk to the best-aligned window within the next W samples
      let best = i, bs = s;
      for (let j = i + 1; j < Math.min(end, i + W); j++) {
        const v = pre[j + W] - pre[j];
        if (v > bs) { bs = v; best = j; }
      }
      // the low tone must end with the window: longer runs (VIS bits, a sync
      // merged with the VIS stop bit) are re-scanned so the window ends at the run end
      const h = W >> 1;
      const tail = best + W + h <= f.length ? pre[best + W + h] - pre[best + W] : 0;
      if (tail > 0.5 * h) { i = best + 1; continue; }
      // measured length of the low run that ends with this window
      let st = best;
      const lim = Math.max(0, best - 8 * W);
      while (st > lim && ind[st - 1]) st--;
      out.push({ t: best, score: bs / W, runMs: (best + W - st) * 1000 / rate });
      i = best + W;
    } else i++;
  }
  return out;
}

/**
 * Fit sync_k = a + b*k to pulse times with a period search (handles sample
 * clock errors up to +-maxSlant). Returns { a, b, inliers, lines }.
 */
export function fitLines(pulses, periodS, rate, opts = {}) {
  const P = periodS * rate;
  const maxSlant = opts.maxSlant == null ? 0.02 : opts.maxSlant;
  const tol = Math.max(2, Math.min(P * 0.01, 0.003 * rate));
  const ts = pulses.map((p) => p.t);
  if (ts.length < 2) return null;
  const span = Math.max(1, (ts[ts.length - 1] - ts[0]) / P);
  let step = tol / (2 * span);
  let best = { score: -1 };
  const bins = Math.max(8, Math.ceil(P / tol));
  const hist = new Float64Array(bins);
  const tryP = (Pc) => {
    hist.fill(0);
    for (const t of ts) {
      const ph = ((t % Pc) + Pc) % Pc;
      hist[Math.floor(ph / Pc * bins) % bins]++;
    }
    for (let k = 0; k < bins; k++) {
      const s = hist[k] + hist[(k + 1) % bins];
      if (s > best.score) best = { score: s, P: Pc, phase: (k + 1) / bins * Pc };
    }
  };
  if (opts.fixedPeriod) tryP(P);
  else {
    const n = Math.min(20000, Math.ceil(2 * maxSlant * P / step) + 1);
    step = 2 * maxSlant * P / Math.max(1, n - 1);
    for (let k = 0; k < n; k++) tryP(P * (1 - maxSlant) + k * step);
  }
  // inliers + least squares refinement
  let a = best.phase, b = best.P;
  let inl = [];
  for (let it = 0; it < 4; it++) {
    inl = [];
    const k0 = Math.round((ts[0] - a) / b);
    for (const t of ts) {
      const k = Math.round((t - a) / b);
      const r = t - (a + k * b);
      if (Math.abs(r) < tol * (it === 0 ? 2 : 1.2)) inl.push([k - k0, t]);
    }
    if (inl.length < 2) break;
    let sk = 0, st = 0, skk = 0, skt = 0;
    for (const [k, t] of inl) { sk += k; st += t; skk += k * k; skt += k * t; }
    const n = inl.length, den = n * skk - sk * sk;
    if (opts.fixedPeriod || !den) { a = (st - b * sk) / n; }
    else { b = (n * skt - sk * st) / den; a = (st - b * sk) / n; }
  }
  return { a, b, inliers: inl.length, total: ts.length, tol };
}

/** Guess the mode from sync spacing and pulse length (no VIS). */
export function guessModeFromSync(f, rate, from = 0) {
  const scores = [];
  for (const m of SSTV_MODES) {
    const pulses = findSyncPulses(f, rate, m.syncMs, from);
    if (pulses.length < 4) continue;
    const fit = fitLines(pulses, m.periodMs / 1000, rate, { maxSlant: 0.01 });
    if (!fit) continue;
    const expected = Math.min(m.periods, Math.floor((f.length - from) / (m.periodMs * rate / 1000)));
    // inliers relative to what the mode would produce, penalise extra pulses
    const e = Math.max(1, expected);
    // the measured sync length must fit the mode (20 ms PD vs 5.5 ms Wraase ...)
    const runs = pulses.map((p) => p.runMs).sort((x, y) => x - y);
    const medRun = runs[runs.length >> 1];
    const lenFit = medRun / m.syncMs;
    // more grid hits than the mode has lines means its period is a multiple of the true one
    const s = Math.min(fit.inliers, e) / e - 0.5 * Math.max(0, fit.inliers - e * 1.05) / e - 0.25 * Math.max(0, pulses.length - fit.inliers) / e;
    scores.push({ mode: m, score: lenFit > 0.7 && lenFit < 1.45 ? s : s * 0.3, inliers: fit.inliers, syncRunMs: medRun });
  }
  scores.sort((x, y) => y.score - x.score || y.mode.syncMs - x.mode.syncMs);
  return scores;
}

// ---------------------------------------------------------------------------
// decoder
// ---------------------------------------------------------------------------
/**
 * Decode SSTV from mono PCM.
 * opts: mode ('auto' | id | VIS number), slant (fractional clock error, e.g.
 * 0.001 = line period 0.1% longer, disables auto slant), offsetMs (shift of
 * the image start), autoSlant (default true), yuv ('full' | 'studio'),
 * bandwidth (Hz, demodulator half bandwidth), start (seconds to skip),
 * onProgress(fraction, stage).
 * Returns { ok, error?, mode, modeSource, vis, width, height, rgba, slant,
 *   startTime, linesDecoded, syncInliers, syncPulses, warnings[] }.
 */
export function decodeSstv(pcm, rate, opts = {}) {
  const warnings = [];
  const prog = typeof opts.onProgress === 'function' ? opts.onProgress : null;
  if (!pcm || pcm.length < rate * 0.5) return { ok: false, error: `audio too short (${pcm ? pcm.length : 0} samples at ${rate} Hz); SSTV needs at least several seconds`, warnings };
  if (rate < 6000) return { ok: false, error: `sample rate ${rate} Hz is too low; SSTV needs at least 6000 Hz (tones up to 2300 Hz)`, warnings };
  const skip = Math.max(0, Math.round((opts.start || 0) * rate));
  const x = skip ? pcm.subarray(skip) : pcm;
  if (prog) prog(0.05, 'demodulating');
  const { f, rate: r2 } = sstvFrequencyTrack(x, rate, opts);
  if (prog) prog(0.35, 'searching VIS');
  const pre = prefixSum(f);
  const visList = findVis(f, r2, pre);
  let mode = sstvMode(opts.mode);
  let modeSource = mode ? 'manual' : '';
  let vis = null;
  const goodVis = visList.find((v) => v.mode && v.parityOk) || visList.find((v) => v.mode);
  if (goodVis) vis = goodVis;
  if (!mode && vis) { mode = vis.mode; modeSource = vis.parityOk ? 'VIS' : 'VIS (parity error)'; }
  if (opts.mode && opts.mode !== 'auto' && !mode) return { ok: false, error: `unknown SSTV mode "${opts.mode}"; expected one of ${SSTV_MODES.map((m) => m.id).join(', ')}`, warnings };
  if (visList.length && !goodVis) warnings.push(`VIS code ${visList[0].code} is not a supported mode`);
  if (!mode) {
    if (prog) prog(0.45, 'guessing mode from sync');
    const g = guessModeFromSync(f, r2, 0);
    if (!g.length || g[0].score < 0.3) return { ok: false, error: 'no VIS header and no regular line-sync pulse train found; not SSTV or too noisy (try setting the mode manually)', warnings, visCandidates: visList };
    mode = g[0].mode; modeSource = `sync spacing (no VIS, score ${g[0].score.toFixed(2)})`;
    warnings.push('no valid VIS header; mode chosen from the line-sync period');
  }
  const ms = r2 / 1000;
  const P = mode.periodMs * ms;
  // expected first sync
  let t0 = null;
  if (vis && vis.mode === mode) t0 = vis.endTime * r2 + (mode.startSync || 0) * ms + mode.syncAt * ms;
  if (prog) prog(0.5, 'locating sync pulses');
  const from = vis ? Math.max(0, Math.round(vis.endTime * r2 - 2 * ms)) : 0;
  const pulses = findSyncPulses(f, r2, mode.syncMs, from);
  const manualSlant = opts.slant != null && opts.slant !== '' && Number.isFinite(+opts.slant);
  const autoSlant = opts.autoSlant !== false && !manualSlant;
  let a, b;
  let syncInliers = 0;
  const fit = pulses.length >= 2 ? fitLines(pulses, mode.periodMs / 1000, r2, { fixedPeriod: !autoSlant }) : null;
  if (manualSlant) b = P * (1 + +opts.slant);
  if (fit && fit.inliers >= Math.min(8, Math.max(2, mode.periods * 0.1))) {
    b = manualSlant ? b : fit.b;
    syncInliers = fit.inliers;
    a = fit.a;
    if (manualSlant) {
      // re-anchor phase with the fixed period
      const fx = fitLines(pulses, b / r2, r2, { fixedPeriod: true });
      if (fx) a = fx.a;
    }
    // choose line 0
    if (t0 != null) {
      const k = Math.round((t0 - a) / b);
      a += k * b;
    } else {
      // earliest inlier
      // earliest grid position that starts a run of three consecutive sync pulses
      const ks = new Set();
      for (const p of pulses) { const k = Math.round((p.t - a) / b); if (Math.abs(p.t - (a + k * b)) < fit.tol * 1.2) ks.add(k); }
      const sorted = [...ks].sort((x, y) => x - y);
      let first = sorted.find((k) => ks.has(k + 1) && ks.has(k + 2));
      if (first === undefined) first = sorted[0];
      if (first !== undefined) {
        // a sync merged with a preceding low tone (VIS stop bit) is missed by the
        // pulse finder: accept earlier grid slots that look like a real line start
        const isLineStart = (t) => {
          if (t < 0) return false;
          const sy = meanAt(pre, t, t + mode.syncMs * ms * 0.9);
          const after = meanAt(pre, t + (mode.syncMs + 0.5) * ms, t + (mode.syncMs + 5) * ms);
          return sy < 1350 && sy > 1000 && after > 1400;
        };
        let guard = 0;
        while (guard++ < 4 && isLineStart(a + (first - 1) * b)) first--;
        a += first * b;
      }
    }
  } else {
    if (t0 == null) return { ok: false, error: `could not lock onto ${mode.name} line sync pulses`, warnings, mode: mode.id };
    warnings.push('few sync pulses found; decoding on the nominal timing from the VIS header');
    a = t0; b = b || P;
  }
  if (opts.offsetMs) a += +opts.offsetMs * ms;
  const scale = b / P;
  const studio = opts.yuv === 'studio';
  const W = mode.width, H = mode.height;
  const rgba = new Uint8ClampedArray(W * H * 4);
  for (let i = 3; i < rgba.length; i += 4) rgba[i] = 255;
  const rpl = mode.rowsPerLine || 1;
  const chanMap = {};
  for (const c of mode.channels) chanMap[c.name] = c;
  const px = (ch, lineStart, i, width = W) => {
    const c = chanMap[ch];
    const pt = c.dur * ms * scale / width;
    const s = lineStart + c.rel * ms * scale + i * pt;
    return freqToLum(meanAt(pre, s, s + pt));
  };
  const row = (name, lineStart) => {
    const out = new Float32Array(W);
    for (let i = 0; i < W; i++) out[i] = px(name, lineStart, i);
    return out;
  };
  let linesDecoded = 0;
  const put = (y, xx, r, g, bb) => { const o = (y * W + xx) * 4; rgba[o] = clamp8(r); rgba[o + 1] = clamp8(g); rgba[o + 2] = clamp8(bb); };
  const p = progressor(prog ? (v) => prog(0.55 + 0.45 * v, 'decoding lines') : null, mode.periods);
  let r36Pending = null;
  let partial = false;
  for (let k = 0; k < mode.periods; k++) {
    const ls = a + k * b;
    // the line must fit inside the audio
    let lo = Infinity, hi = -Infinity;
    for (const c of mode.channels) { lo = Math.min(lo, ls + c.rel * ms * scale); hi = Math.max(hi, ls + (c.rel + c.dur) * ms * scale); }
    if (lo >= f.length - 2) break;
    if (lo < 0) continue;
    if (hi > f.length + 0.02 * P) partial = true;
    linesDecoded++;
    if (mode.color === 'GBR' || mode.color === 'RGB') {
      const R = row('R', ls), G = row('G', ls), B = row('B', ls);
      for (let i = 0; i < W; i++) put(k, i, R[i], G[i], B[i]);
    } else if (mode.color === 'BW') {
      const Y = row('Y', ls);
      for (let i = 0; i < W; i++) put(k, i, Y[i], Y[i], Y[i]);
    } else if (mode.color === 'PD') {
      const Y0 = row('Y0', ls), V = row('V', ls), U = row('U', ls), Y1 = row('Y1', ls);
      for (let i = 0; i < W; i++) {
        const c0 = yuvToRgb(Y0[i], U[i], V[i], studio), c1 = yuvToRgb(Y1[i], U[i], V[i], studio);
        put(2 * k, i, ...c0); if (2 * k + 1 < H) put(2 * k + 1, i, ...c1);
      }
    } else if (mode.color === 'R72') {
      const Y = row('Y', ls), V = row('V', ls), U = row('U', ls);
      for (let i = 0; i < W; i++) put(k, i, ...yuvToRgb(Y[i], U[i], V[i], studio));
    } else if (mode.color === 'R36') {
      const Y = row('Y', ls), C = row('C', ls);
      // separator: 1500 Hz before R-Y (even lines), 2300 Hz before B-Y (odd lines)
      const sepS = ls + (mode.sepRel + 0.75) * ms * scale;
      const sep = meanAt(pre, sepS, sepS + 3 * ms * scale);
      const isV = Number.isFinite(sep) ? sep < F_LEADER : (k % 2 === 0);
      if (isV) { r36Pending = { k, Y, V: C }; if (k === mode.periods - 1) for (let i = 0; i < W; i++) put(k, i, ...yuvToRgb(Y[i], 128, C[i], studio)); }
      else {
        const pv = r36Pending && r36Pending.k === k - 1 ? r36Pending : null;
        const V = pv ? pv.V : new Float32Array(W).fill(128);
        for (let i = 0; i < W; i++) {
          if (pv) put(k - 1, i, ...yuvToRgb(pv.Y[i], C[i], V[i], studio));
          put(k, i, ...yuvToRgb(Y[i], C[i], V[i], studio));
        }
        r36Pending = null;
      }
    }
    if (k % 8 === 0) p(k);
  }
  p(mode.periods);
  if (!linesDecoded) return { ok: false, error: 'the image starts after the end of the audio', warnings, mode: mode.id };
  if (linesDecoded < mode.periods) warnings.push(`audio ended after ${linesDecoded} of ${mode.periods} lines`);
  if (partial) warnings.push('the last line is cut off by the end of the audio');
  const slant = b / P - 1;
  return {
    ok: true, mode: mode.id, modeName: mode.name, modeSource, vis: vis ? { code: vis.code, parityOk: vis.parityOk, time: vis.time + skip / rate } : null,
    width: W, height: H, rgba, slant, slantPpm: Math.round(slant * 1e6), startTime: (a / r2) + skip / rate,
    lineTime: b / r2, linesDecoded, rowsDecoded: Math.min(H, linesDecoded * rpl), syncInliers, syncPulses: pulses.length, warnings,
  };
}

// ---------------------------------------------------------------------------
// encoder
// ---------------------------------------------------------------------------
function sampleImage(rgba, w, h, W, H) {
  // bilinear resize to W x H, returns Float32Array RGB
  const out = new Float32Array(W * H * 3);
  for (let y = 0; y < H; y++) {
    const sy = Math.min(h - 1, Math.max(0, (y + 0.5) * h / H - 0.5));
    const y0 = Math.floor(sy), y1 = Math.min(h - 1, y0 + 1), fy = sy - y0;
    for (let x = 0; x < W; x++) {
      const sx = Math.min(w - 1, Math.max(0, (x + 0.5) * w / W - 0.5));
      const x0 = Math.floor(sx), x1 = Math.min(w - 1, x0 + 1), fx = sx - x0;
      for (let c = 0; c < 3; c++) {
        const v00 = rgba[(y0 * w + x0) * 4 + c], v01 = rgba[(y0 * w + x1) * 4 + c], v10 = rgba[(y1 * w + x0) * 4 + c], v11 = rgba[(y1 * w + x1) * 4 + c];
        out[(y * W + x) * 3 + c] = (v00 * (1 - fx) + v01 * fx) * (1 - fy) + (v10 * (1 - fx) + v11 * fx) * fy;
      }
    }
  }
  return out;
}

/**
 * Encode an RGBA image as SSTV audio. Returns Float32Array PCM (amplitude 0.8).
 * opts: vis (default true), leadSilence / tailSilence (s), yuv ('full' | 'studio').
 */
export function encodeSstv(rgba, w, h, modeId, rate = 44100, opts = {}) {
  const m = sstvMode(modeId);
  if (!m) throw new Error(`unknown SSTV mode "${modeId}"`);
  const W = m.width, H = m.height;
  const img = sampleImage(rgba, w, h, W, H);
  const studio = opts.yuv === 'studio';
  const tones = []; // [freq, ms]
  if (opts.vis !== false) {
    tones.push([F_LEADER, 300], [F_SYNC, 10], [F_LEADER, 300], [F_SYNC, 30]);
    let ones = 0;
    for (let k = 0; k < 7; k++) { const bit = (m.vis >> k) & 1; ones += bit; tones.push([bit ? 1100 : 1300, 30]); }
    tones.push([ones & 1 ? 1100 : 1300, 30], [F_SYNC, 30]);
  }
  if (m.startSync) tones.push([F_SYNC, m.startSync]);
  const lumF = (v) => F_BLACK + (F_WHITE - F_BLACK) * Math.min(255, Math.max(0, v)) / 255;
  const pix = (x, y) => { const o = (Math.min(H - 1, y) * W + x) * 3; return [img[o], img[o + 1], img[o + 2]]; };
  const chanValues = (name, k) => {
    const vals = new Float32Array(W);
    for (let x = 0; x < W; x++) {
      if (m.color === 'GBR' || m.color === 'RGB') { const p = pix(x, k); vals[x] = p['RGB'.indexOf(name)]; }
      else if (m.color === 'BW') { const p = pix(x, k); vals[x] = 0.299 * p[0] + 0.587 * p[1] + 0.114 * p[2]; }
      else if (m.color === 'PD') {
        const a = rgbToYuv(...pix(x, 2 * k), studio), b = rgbToYuv(...pix(x, 2 * k + 1), studio);
        vals[x] = name === 'Y0' ? a[0] : name === 'Y1' ? b[0] : name === 'U' ? (a[1] + b[1]) / 2 : (a[2] + b[2]) / 2;
      } else if (m.color === 'R72') { const a = rgbToYuv(...pix(x, k), studio); vals[x] = name === 'Y' ? a[0] : name === 'U' ? a[1] : a[2]; }
      else if (m.color === 'R36') {
        const a = rgbToYuv(...pix(x, k), studio);
        if (name === 'Y') vals[x] = a[0];
        else {
          // even line carries R-Y, odd line B-Y (average of the line pair)
          const pair = k % 2 === 0 ? [k, k + 1] : [k - 1, k];
          const c0 = rgbToYuv(...pix(x, pair[0]), studio), c1 = rgbToYuv(...pix(x, pair[1]), studio);
          vals[x] = k % 2 === 0 ? (c0[2] + c1[2]) / 2 : (c0[1] + c1[1]) / 2;
        }
      }
    }
    return vals;
  };
  const perLine = [];
  for (let k = 0; k < m.periods; k++) {
    const seg = [];
    for (const it of m.seq) {
      if (it[0] === 's') seg.push([F_SYNC, it[1]]);
      else if (it[0] === 't') seg.push([it[1] === 'SEP' ? (k % 2 === 0 ? F_BLACK : F_WHITE) : it[1], it[2]]);
      else {
        const vals = chanValues(it[1], k);
        const pt = it[2] / W;
        for (let x = 0; x < W; x++) seg.push([lumF(vals[x]), pt]);
      }
    }
    perLine.push(seg);
  }
  let totalMs = 0;
  for (const t of tones) totalMs += t[1];
  for (const s of perLine) for (const t of s) totalMs += t[1];
  const lead = Math.round((opts.leadSilence || 0) * rate), tail = Math.round((opts.tailSilence == null ? 0.1 : opts.tailSilence) * rate);
  const out = new Float32Array(lead + Math.ceil(totalMs * rate / 1000) + tail + 2);
  let pos = lead, phase = 0, tAcc = 0;
  const amp = opts.amplitude || 0.8;
  const emit = (freq, msDur) => {
    tAcc += msDur * rate / 1000;
    const end = lead + Math.round(tAcc);
    const dph = 2 * Math.PI * freq / rate;
    while (pos < end) { out[pos++] = amp * Math.sin(phase); phase += dph; }
    if (phase > 1e6) phase %= 2 * Math.PI;
  };
  for (const t of tones) emit(t[0], t[1]);
  for (const s of perLine) for (const t of s) emit(t[0], t[1]);
  return out.subarray(0, pos + tail);
}
