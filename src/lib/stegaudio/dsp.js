/**
 * Small DSP toolkit for the audio decoders: FFT, Goertzel, RBJ biquads,
 * complex down-mixing, FM / AM demodulation and envelopes. Pure JS, works on
 * Float32Array / Float64Array, no DOM, safe inside a Web Worker.
 */

/** In-place iterative radix-2 complex FFT. re/im length must be a power of 2. */
export function fft(re, im, inverse = false) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) { let t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t; }
  }
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (inverse ? 2 : -2) * Math.PI / len;
    const wr = Math.cos(ang), wi = Math.sin(ang);
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let cr = 1, ci = 0;
      for (let k = 0; k < half; k++) {
        const a = i + k, b = a + half;
        const xr = re[b] * cr - im[b] * ci, xi = re[b] * ci + im[b] * cr;
        re[b] = re[a] - xr; im[b] = im[a] - xi; re[a] += xr; im[a] += xi;
        const t = cr * wr - ci * wi; ci = cr * wi + ci * wr; cr = t;
      }
    }
  }
  if (inverse) for (let i = 0; i < n; i++) { re[i] /= n; im[i] /= n; }
}

export function nextPow2(n) { let p = 1; while (p < n) p <<= 1; return p; }

export function hann(n) {
  const w = new Float64Array(n);
  for (let i = 0; i < n; i++) w[i] = 0.5 - 0.5 * Math.cos(2 * Math.PI * i / (n - 1 || 1));
  return w;
}

/** Magnitude spectrum (bins 0..N/2) of x[start..start+n) with a Hann window, zero padded to N. */
export function magSpectrum(x, start, n, N = nextPow2(n), win = null) {
  const re = new Float64Array(N), im = new Float64Array(N);
  const w = win || hann(n);
  for (let i = 0; i < n; i++) { const v = x[start + i]; re[i] = (v === undefined ? 0 : v) * w[i]; }
  fft(re, im);
  const m = new Float64Array(N / 2 + 1);
  for (let i = 0; i <= N / 2; i++) m[i] = Math.hypot(re[i], im[i]);
  return m;
}

/** Peak frequency with parabolic interpolation from a magnitude spectrum. */
export function peakFreq(mag, N, rate, fLo = 0, fHi = rate / 2) {
  const lo = Math.max(1, Math.floor(fLo * N / rate)), hi = Math.min(mag.length - 2, Math.ceil(fHi * N / rate));
  let k = lo;
  for (let i = lo; i <= hi; i++) if (mag[i] > mag[k]) k = i;
  const a = mag[k - 1] || 0, b = mag[k], c = mag[k + 1] || 0;
  const den = a - 2 * b + c;
  const d = den ? 0.5 * (a - c) / den : 0;
  return { freq: (k + d) * rate / N, mag: b, bin: k };
}

/** Goertzel power at freq over x[start..start+len), normalised by len^2. */
export function goertzel(x, start, len, freq, rate) {
  const w = 2 * Math.PI * freq / rate;
  const c = 2 * Math.cos(w);
  let s1 = 0, s2 = 0;
  const end = Math.min(x.length, start + len);
  for (let i = start; i < end; i++) { const s0 = x[i] + c * s1 - s2; s2 = s1; s1 = s0; }
  const p = s1 * s1 + s2 * s2 - c * s1 * s2;
  return p / (len * len) * 4;
}

/** RBJ biquad coefficients. type: 'lowpass' | 'highpass' | 'bandpass' | 'notch'. */
export function biquad(type, f0, rate, q = Math.SQRT1_2) {
  const w0 = 2 * Math.PI * Math.min(f0, rate * 0.49) / rate;
  const cw = Math.cos(w0), sw = Math.sin(w0), alpha = sw / (2 * q);
  let b0, b1, b2;
  const a0 = 1 + alpha, a1 = -2 * cw, a2 = 1 - alpha;
  if (type === 'lowpass') { b0 = (1 - cw) / 2; b1 = 1 - cw; b2 = b0; }
  else if (type === 'highpass') { b0 = (1 + cw) / 2; b1 = -(1 + cw); b2 = b0; }
  else if (type === 'bandpass') { b0 = alpha; b1 = 0; b2 = -alpha; }
  else { b0 = 1; b1 = -2 * cw; b2 = 1; }
  return { b0: b0 / a0, b1: b1 / a0, b2: b2 / a0, a1: a1 / a0, a2: a2 / a0 };
}

/** Butterworth Q values for an order-N (even) low/high-pass cascade. */
export function butterQs(order) {
  const qs = [];
  for (let k = 0; k < order / 2; k++) qs.push(1 / (2 * Math.cos(Math.PI * (2 * k + 1) / (2 * order))));
  return qs;
}

/** Apply a cascade of biquads to x (returns a new Float32Array unless inPlace). */
export function filterCascade(x, stages, inPlace = false) {
  const y = inPlace ? x : new Float32Array(x);
  for (const s of stages) {
    let x1 = 0, x2 = 0, y1 = 0, y2 = 0;
    const { b0, b1, b2, a1, a2 } = s;
    for (let i = 0; i < y.length; i++) {
      const xi = y[i];
      const yi = b0 * xi + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2;
      x2 = x1; x1 = xi; y2 = y1; y1 = yi;
      y[i] = yi;
    }
  }
  return y;
}

export function lowpass(x, fc, rate, order = 4, inPlace = false) {
  return filterCascade(x, butterQs(order).map((q) => biquad('lowpass', fc, rate, q)), inPlace);
}
export function highpass(x, fc, rate, order = 4, inPlace = false) {
  return filterCascade(x, butterQs(order).map((q) => biquad('highpass', fc, rate, q)), inPlace);
}
export function bandpass(x, lo, hi, rate, order = 4) {
  return lowpass(highpass(x, lo, rate, order), hi, rate, order, true);
}

/**
 * Complex down-mix of x by fc, then low-pass both rails (Butterworth, `order`).
 * Returns { i, q } Float32Arrays at the input rate.
 */
export function downmix(x, fc, rate, cutoff, order = 4, zeroPhase = false) {
  const n = x.length;
  const I = new Float32Array(n), Q = new Float32Array(n);
  const w = 2 * Math.PI * fc / rate;
  // recurrence oscillator, renormalised every 1024 samples
  let c = 1, s = 0;
  const cw = Math.cos(w), sw = Math.sin(w);
  for (let k = 0; k < n; k++) {
    I[k] = x[k] * c; Q[k] = -x[k] * s;
    const t = c * cw - s * sw; s = c * sw + s * cw; c = t;
    if ((k & 1023) === 1023) { const g = 1 / Math.hypot(c, s); c *= g; s *= g; }
  }
  const stages = butterQs(order).map((q) => biquad('lowpass', cutoff, rate, q));
  filterCascade(I, stages, true);
  filterCascade(Q, stages, true);
  if (zeroPhase) {
    // forward-backward pass cancels the group delay
    I.reverse(); Q.reverse();
    filterCascade(I, stages, true); filterCascade(Q, stages, true);
    I.reverse(); Q.reverse();
  }
  return { i: I, q: Q };
}

/**
 * Instantaneous frequency (Hz) of a narrowband signal centred near fc with
 * half-bandwidth `bw`. Phase-difference discriminator on the analytic baseband.
 */
export function fmDemod(x, rate, fc, bw, order = 4) {
  const { i, q } = downmix(x, fc, rate, bw, order);
  const n = x.length;
  const f = new Float32Array(n);
  const k = rate / (2 * Math.PI);
  let pi = i[0], pq = q[0];
  for (let t = 1; t < n; t++) {
    const ci = i[t], cq = q[t];
    // angle(z[t] * conj(z[t-1]))
    const re = ci * pi + cq * pq, im = cq * pi - ci * pq;
    f[t] = fc + Math.atan2(im, re) * k;
    pi = ci; pq = cq;
  }
  f[0] = f[1] || fc;
  return { freq: f, i, q };
}

/** Magnitude envelope of the band around fc (half-bandwidth bw). */
export function toneEnvelope(x, rate, fc, bw, order = 4) {
  const { i, q } = downmix(x, fc, rate, bw, order);
  const e = new Float32Array(x.length);
  for (let t = 0; t < e.length; t++) e[t] = 2 * Math.hypot(i[t], q[t]);
  return e;
}

/** Centred moving average with window w (samples). */
export function movingAverage(x, w) {
  w = Math.max(1, Math.round(w));
  const n = x.length, out = new Float32Array(n);
  const half = w >> 1;
  let acc = 0;
  const pre = new Float64Array(n + 1);
  for (let i = 0; i < n; i++) { acc += x[i]; pre[i + 1] = acc; }
  for (let i = 0; i < n; i++) {
    const a = Math.max(0, i - half), b = Math.min(n, i - half + w);
    out[i] = (pre[b] - pre[a]) / (b - a);
  }
  return out;
}

/** Linear-interpolation resampler (factor = outRate / inRate). */
export function resampleLinear(x, factor) {
  const n = Math.max(0, Math.floor(x.length * factor));
  const out = new Float32Array(n);
  const step = 1 / factor;
  for (let i = 0; i < n; i++) {
    const p = i * step, k = Math.floor(p), f = p - k;
    const a = x[k] || 0, b = x[k + 1] === undefined ? a : x[k + 1];
    out[i] = a + (b - a) * f;
  }
  return out;
}

/**
 * Band-limited resampler: low-pass (when decimating) then linear interpolation.
 * Good enough for analysis; not a mastering-grade SRC.
 */
export function resample(x, inRate, outRate) {
  if (inRate === outRate) return new Float32Array(x);
  let y = x;
  if (outRate < inRate) y = lowpass(x, outRate * 0.45, inRate, 8);
  return resampleLinear(y, outRate / inRate);
}

/** Percentile of a numeric array (copy + sort; p in 0..1). */
export function percentile(arr, p) {
  if (!arr.length) return 0;
  const a = Float64Array.from(arr).sort();
  return a[Math.min(a.length - 1, Math.max(0, Math.floor(p * (a.length - 1))))];
}

/** Root-mean-square of x[start..end). */
export function rms(x, start = 0, end = x.length) {
  let s = 0;
  for (let i = start; i < end; i++) s += x[i] * x[i];
  return Math.sqrt(s / Math.max(1, end - start));
}

/** Two-level threshold (Otsu) for an envelope; returns the threshold value. */
export function otsu(values, bins = 256) {
  let lo = Infinity, hi = -Infinity;
  for (const v of values) { if (v < lo) lo = v; if (v > hi) hi = v; }
  if (!(hi > lo)) return lo;
  const h = new Float64Array(bins);
  const sc = (bins - 1) / (hi - lo);
  for (const v of values) h[Math.round((v - lo) * sc)]++;
  const total = values.length;
  let sum = 0;
  for (let i = 0; i < bins; i++) sum += i * h[i];
  let sumB = 0, wB = 0, best = 0, thr = 0;
  for (let i = 0; i < bins; i++) {
    wB += h[i]; if (!wB) continue;
    const wF = total - wB; if (!wF) break;
    sumB += i * h[i];
    const mB = sumB / wB, mF = (sum - sumB) / wF;
    const between = wB * wF * (mB - mF) * (mB - mF);
    if (between > best) { best = between; thr = i; }
  }
  return lo + (thr + 0.5) / sc;
}

/** Find the dominant tone frequencies (local maxima) in an averaged spectrum. */
export function dominantFrequencies(x, rate, opts = {}) {
  const N = opts.fftSize || nextPow2(Math.min(8192, Math.max(256, Math.round(rate * 0.1))));
  const hop = N >> 1;
  const w = hann(N);
  const acc = new Float64Array(N / 2 + 1);
  let frames = 0;
  const maxFrames = opts.maxFrames || 2000;
  const stride = Math.max(1, Math.floor((x.length - N) / hop / maxFrames));
  for (let s = 0; s + N <= x.length && frames < maxFrames; s += hop * stride) {
    const m = magSpectrum(x, s, N, N, w);
    for (let i = 0; i < m.length; i++) acc[i] += m[i] * m[i];
    frames++;
  }
  if (!frames) return { peaks: [], spectrum: acc, N };
  const lo = Math.floor((opts.fLo || 20) * N / rate), hi = Math.min(acc.length - 2, Math.ceil((opts.fHi || rate / 2) * N / rate));
  const peaks = [];
  let maxv = 0;
  for (let i = lo; i <= hi; i++) maxv = Math.max(maxv, acc[i]);
  for (let i = Math.max(1, lo); i <= hi; i++) {
    if (acc[i] > acc[i - 1] && acc[i] >= acc[i + 1] && acc[i] > maxv * (opts.rel || 0.02)) {
      const a = Math.sqrt(acc[i - 1]), b = Math.sqrt(acc[i]), c = Math.sqrt(acc[i + 1]);
      const den = a - 2 * b + c;
      const d = den ? 0.5 * (a - c) / den : 0;
      peaks.push({ freq: (i + d) * rate / N, power: acc[i] / frames });
    }
  }
  peaks.sort((p, q) => q.power - p.power);
  return { peaks, spectrum: acc, N, frames };
}

/** Call a progress callback at most every `every` units. */
export function progressor(cb, total, stage) {
  if (typeof cb !== 'function') return () => {};
  let last = -1;
  return (done) => {
    const f = total ? done / total : 1;
    if (f - last >= 0.02 || f >= 1) { last = f; try { cb(Math.min(1, f), stage); } catch { /* ignore */ } }
  };
}

/** Remove DC and sub-audio drift: mean subtraction then a 2nd-order 15 Hz high-pass. Returns a new array. */
export function removeDc(x, rate) {
  let m = 0;
  for (let i = 0; i < x.length; i++) m += x[i];
  m /= x.length || 1;
  const y = new Float32Array(x.length);
  for (let i = 0; i < x.length; i++) y[i] = x[i] - m;
  if (rate > 100) filterCascade(y, [biquad('highpass', 15, rate, Math.SQRT1_2)], true);
  return y;
}
