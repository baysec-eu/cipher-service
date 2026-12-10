/**
 * Sample-domain audio steganography: LSB readers (sample LSBs, the byte layout
 * of the common Python WAV LSB tool, raw bytes), length-prefix variants and
 * an automatic scan, mid / side and L-R extraction, phase coding and echo
 * hiding detectors / decoders, spread-spectrum detection (detection only),
 * parity / amplitude / silence-interval coding, PCM transforms, high-band
 * energy and ultrasonic carrier demodulation, level / DC / bit-depth oddities,
 * spectrogram matrix and an image -> spectrogram WAV encoder.
 */

import { fft, nextPow2, hann, magSpectrum, peakFreq, downmix, otsu, resample, resampleLinear, highpass, lowpass, progressor, rms } from './dsp.js';
import { rawIntSamples, packBits, printableRatio, magicName, readInt } from './wav.js';

// ---------------------------------------------------------------------------
// LSB
// ---------------------------------------------------------------------------
/**
 * Read LSB bits from a parsed WAV (needs wav.bytes).
 * opts: bits (1..8 per sample), channels ('all' interleaved | 'left' | 'right' |
 * channel index), layout ('sample' = integer sample value | 'stegolsb' = LSBs
 * of the last byte of each little-endian sample, the layout of the common
 * Python WAV LSB tool | 'bytes' = every byte of the data chunk),
 * groupOrder ('msb' = highest of the n bits first | 'lsb'), offset (samples
 * to skip), step (use every step-th sample), maxBits.
 * Returns Uint8Array of bits.
 */
export function lsbBits(wav, opts = {}) {
  const n = Math.max(1, Math.min(16, opts.bits || 1));
  const layout = opts.layout || 'sample';
  const step = Math.max(1, opts.step || 1);
  const off = Math.max(0, opts.offset || 0);
  const nch = wav.numChannels;
  const b = wav.bytes;
  const bps = wav.bytesPerSample;
  let units, getter;
  if (layout === 'bytes') {
    units = wav.dataLength;
    getter = (i) => b[wav.dataOffset + i];
  } else if (layout === 'stegolsb') {
    units = wav.frames * nch;
    getter = (i) => b[wav.dataOffset + i * bps + bps - 1];
  } else {
    units = wav.frames * nch;
    const d0 = wav.dataOffset;
    const be = wav.container === 'RIFX';
    if (bps === 2 && !be) { const dv = new DataView(b.buffer, b.byteOffset, b.byteLength); getter = (i) => dv.getInt16(d0 + 2 * i, true); }
    else if (bps === 1) getter = (i) => b[d0 + i];
    else getter = (i) => readInt(b, d0 + i * bps, bps, be);
  }
  const ch = opts.channels == null || opts.channels === 'all' || opts.channels === 'interleaved' ? -1 : opts.channels === 'left' ? 0 : opts.channels === 'right' ? 1 : +opts.channels;
  const maxBits = opts.maxBits || Infinity;
  const out = new Uint8Array(Math.min(maxBits, units * n));
  let k = 0, e = 0;
  const unitCh = layout === 'bytes' ? (i) => Math.floor(i / bps) % nch : (i) => i % nch;
  for (let i = 0; i < units && k < out.length; i++) {
    if (ch >= 0 && unitCh(i) !== ch) continue;
    const ei = e++;
    if (ei < off || (ei - off) % step) continue;
    const v = getter(i);
    if (opts.groupOrder === 'lsb') for (let j = 0; j < n && k < out.length; j++) out[k++] = (v >> j) & 1;
    else for (let j = n - 1; j >= 0 && k < out.length; j--) out[k++] = (v >> j) & 1;
  }
  return out.subarray(0, k);
}

/**
 * Apply a length-prefix convention to a bit stream.
 * prefix: 'none' | 'u32be' | 'u32le' | 'u32be-bits' | 'u16be' | 'u8' |
 * 'ascii-colon' (decimal digits then ':') | 'nul' (stop at the first 0x00).
 * bitOrder: 'msb' | 'lsb' (packing of each byte).
 * Returns { bytes, declared, warnings }.
 */
export function applyPrefix(bits, prefix = 'none', bitOrder = 'msb', maxBytes = Infinity) {
  const msb = bitOrder !== 'lsb';
  const warnings = [];
  const all = () => packBits(bits, msb);
  const bytesAt = (byteOff, count) => packBits(bits.subarray(byteOff * 8, (byteOff + count) * 8), msb);
  const total = Math.floor(bits.length / 8);
  const take = (start, len, what) => {
    if (len > total - start) { warnings.push(`declared length ${len} ${what} exceeds the ${total - start} available; returning what is available`); len = total - start; }
    if (len > maxBytes) len = maxBytes;
    return bytesAt(start, Math.max(0, len));
  };
  switch (prefix) {
    case 'u32be': case 'u32le': case 'u16be': case 'u8': case 'u32be-bits': {
      const sz = prefix === 'u16be' ? 2 : prefix === 'u8' ? 1 : 4;
      if (total < sz) return { bytes: new Uint8Array(0), declared: null, warnings: ['too few bits for the length prefix'] };
      const h = bytesAt(0, sz);
      let len = 0;
      if (prefix === 'u32le') len = (h[0] | (h[1] << 8) | (h[2] << 16) | (h[3] << 24)) >>> 0;
      else for (let i = 0; i < sz; i++) len = len * 256 + h[i];
      if (prefix === 'u32be-bits') {
        const nb = Math.min(len, bits.length - 32);
        const body = packBits(bits.subarray(32, 32 + nb), msb);
        if (len > bits.length - 32) warnings.push(`declared ${len} bits exceeds the ${bits.length - 32} available`);
        return { bytes: body, declared: len, warnings };
      }
      return { bytes: take(sz, len, 'bytes'), declared: len, warnings };
    }
    case 'ascii-colon': {
      const head = bytesAt(0, Math.min(total, 12));
      let s = '', i = 0;
      while (i < head.length && head[i] >= 0x30 && head[i] <= 0x39) s += String.fromCharCode(head[i++]);
      if (!s || head[i] !== 0x3a) return { bytes: new Uint8Array(0), declared: null, warnings: ['no "<digits>:" length header'] };
      return { bytes: take(i + 1, parseInt(s, 10), 'bytes'), declared: parseInt(s, 10), warnings };
    }
    case 'nul': {
      const a = all();
      const z = a.indexOf(0);
      return { bytes: z >= 0 ? a.subarray(0, Math.min(z, maxBytes)) : a.subarray(0, Math.min(a.length, maxBytes)), declared: z >= 0 ? z : null, warnings: z < 0 ? ['no NUL terminator found'] : [] };
    }
    default: {
      const a = all();
      return { bytes: a.length > maxBytes ? a.subarray(0, maxBytes) : a, declared: null, warnings };
    }
  }
}

/** Score a byte candidate: printable text, known magic, plausible length prefix. */
function scoreBytes(bytes) {
  const head = bytes.subarray(0, 256);
  const magic = magicName(head);
  const pr = printableRatio(head);
  // a readable run at the very start (text header before binary data)
  let run = 0;
  while (run < head.length && ((head[run] >= 0x20 && head[run] < 0x7f) || head[run] === 10 || head[run] === 13 || head[run] === 9)) run++;
  // tool markers at the start of the payload
  const lead = String.fromCharCode(...head.subarray(0, 8));
  const marker = lead.startsWith('stegv3') ? 'stegv3 marker (Python LSB tool header)' : '';
  // repetitive output (a square wave or silence gives "ffff..." or "UUUU") is not text
  const counts = new Map();
  for (const c of head) counts.set(c, (counts.get(c) || 0) + 1);
  let ent = 0;
  for (const c of counts.values()) { const q = c / head.length; ent -= q * Math.log2(q); }
  const variety = Math.min(1, ent / 4.2);
  const textScore = (pr + Math.min(1, Math.max(0, run - 4) / 12)) * variety;
  return { score: (magic || marker ? 2 : 0) + textScore, magic: magic || marker, printable: pr, leadingText: run, entropy: ent };
}

/**
 * Try LSB layouts and rank them. Returns [{ opts, prefix, bitOrder, score,
 * magic, printable, preview (bytes), declared }] sorted by score.
 */
export function lsbScan(wav, opts = {}) {
  const res = [];
  const chans = wav.numChannels > 1 ? ['all', 'left', 'right'] : ['all'];
  const layouts = wav.bytesPerSample > 1 ? ['sample', 'stegolsb'] : ['sample'];
  const sampleBits = Math.min(wav.frames * wav.numChannels * 4, 8 * 8192 * 4);
  for (const layout of layouts) for (const channels of chans) for (let n = 1; n <= (opts.maxBits || 4); n++) for (const groupOrder of n > 1 ? ['msb', 'lsb'] : ['msb']) {
    const bits = lsbBits(wav, { bits: n, channels, layout, groupOrder, maxBits: sampleBits });
    for (const bitOrder of ['msb', 'lsb']) for (const prefix of ['none', 'u32be', 'u32le', 'u32be-bits', 'ascii-colon']) {
      const r = applyPrefix(bits, prefix, bitOrder, 4096);
      if (!r.bytes.length) continue;
      if (prefix !== 'none' && (r.declared == null || r.declared === 0 || r.warnings.length)) continue;
      const sc = scoreBytes(r.bytes);
      const bonus = prefix !== 'none' ? 0.3 : 0;
      res.push({ opts: { bits: n, channels, layout, groupOrder }, prefix, bitOrder, score: sc.score + bonus, magic: sc.magic, printable: sc.printable, declared: r.declared, preview: r.bytes.subarray(0, 64) });
    }
  }
  // byte-wise layout with the 10000-byte skip used by a common Python LSB tool
  const skip = 10000 - wav.dataOffset;
  for (const off of skip > 0 ? [0, skip] : [0]) for (let n = 1; n <= 2; n++) {
    const bits = lsbBits(wav, { bits: n, layout: 'bytes', offset: off, maxBits: sampleBits });
    for (const bitOrder of ['msb', 'lsb']) {
      const r = applyPrefix(bits, 'none', bitOrder, 4096);
      if (!r.bytes.length) continue;
      const sc = scoreBytes(r.bytes);
      res.push({ opts: { bits: n, channels: 'all', layout: 'bytes', groupOrder: 'msb', offset: off }, prefix: 'none', bitOrder, score: sc.score, magic: sc.magic, printable: sc.printable, declared: null, preview: r.bytes.subarray(0, 64) });
    }
  }
  res.sort((a, b) => b.score - a.score);
  return res;
}

// ---------------------------------------------------------------------------
// stereo
// ---------------------------------------------------------------------------
/** Mid / side / L-R / R-L / L / R channel extraction. Returns Float32Array. */
export function stereoExtract(channels, mode = 'side') {
  if (channels.length < 2) return new Float32Array(channels[0] || []);
  const L = channels[0], R = channels[1], n = L.length;
  const out = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    out[i] = mode === 'mid' ? (L[i] + R[i]) / 2 : mode === 'l-r' ? L[i] - R[i] : mode === 'r-l' ? R[i] - L[i] : mode === 'left' ? L[i] : mode === 'right' ? R[i] : (L[i] - R[i]) / 2;
  }
  return out;
}

// ---------------------------------------------------------------------------
// phase coding
// ---------------------------------------------------------------------------
/**
 * Phase coding detector / decoder (first-segment phase, +-pi/2 per bit).
 * Searches segment lengths 2^6..2^maxLog2 for the longest run of bins whose
 * phase sits at +-pi/2 (within tol), decodes phase > 0 as 0 and < 0 as 1.
 * opts: segment (force length), tol (rad, 0.25), minRun (16), channel data.
 * Returns { found, segment, startBin, bins, bits, bytes, probability, candidates }.
 */
export function phaseCoding(pcm, opts = {}) {
  const tol = opts.tol || 0.25;
  const minRun = opts.minRun || 16;
  const maxLog = Math.min(opts.maxLog2 || 17, Math.floor(Math.log2(pcm.length)));
  const sizes = opts.segment ? [opts.segment] : [];
  if (!sizes.length) for (let k = 6; k <= maxLog; k++) sizes.push(1 << k);
  const cands = [];
  for (const N of sizes) {
    if (N > pcm.length) continue;
    const re = new Float64Array(N), im = new Float64Array(N);
    for (let i = 0; i < N; i++) re[i] = pcm[i];
    fft(re, im);
    let peakMag = 0;
    for (let k = 1; k < N / 2; k++) peakMag = Math.max(peakMag, Math.hypot(re[k], im[k]));
    let run = 0, best = { len: 0 };
    for (let k = 1; k <= N / 2; k++) {
      const mag = Math.hypot(re[k], im[k]);
      const ph = Math.atan2(im[k], re[k]);
      const ok = mag > peakMag * 1e-6 && Math.abs(Math.abs(ph) - Math.PI / 2) < tol;
      if (ok) { run++; if (run > best.len) best = { len: run, end: k }; } else run = 0;
    }
    if (best.len >= minRun) {
      const start = best.end - best.len + 1;
      const bits = [];
      for (let k = start; k <= best.end; k++) bits.push(Math.atan2(im[k], re[k]) > 0 ? 0 : 1);
      // chance of a random run: p^len with p = 2*tol*2/(2pi)
      const p = (4 * tol) / (2 * Math.PI);
      const c = { segment: N, startBin: start, bins: best.len, bits, log10Chance: best.len * Math.log10(p) + Math.log10(N / 2) };
      // phase coding touches only the first segment: the same bins in the second
      // segment must look random (pure tones and other periodic signals fail this)
      if (2 * N <= pcm.length) {
        const r2 = new Float64Array(N), i2 = new Float64Array(N);
        for (let i = 0; i < N; i++) r2[i] = pcm[N + i];
        fft(r2, i2);
        let hit = 0;
        for (let k = start; k <= best.end; k++) if (Math.abs(Math.abs(Math.atan2(i2[k], r2[k])) - Math.PI / 2) < tol) hit++;
        c.secondSegmentFraction = hit / best.len;
      } else c.secondSegmentFraction = null;
      const ones = bits.reduce((a, v) => a + v, 0) / bits.length;
      c.onesFraction = ones;
      const why = [];
      if (c.log10Chance > -8) why.push(`run chance 1e${c.log10Chance.toFixed(1)} (need <= 1e-8)`);
      if (ones < 0.05 || ones > 0.95) why.push(`bits are ${Math.round(ones * 100)} % ones (constant phase: a tone, not data)`);
      let changes = 0; for (let k = 1; k < bits.length; k++) if (bits[k] !== bits[k - 1]) changes++;
      c.transitionRate = changes / Math.max(1, bits.length - 1);
      // a short repeating bit pattern comes from harmonics of a periodic signal, not data
      let rep = 0;
      for (let per = 1; per <= Math.floor(bits.length / 3) && !rep; per++) {
        let agree = 0; for (let k = per; k < bits.length; k++) if (bits[k] === bits[k - per]) agree++;
        if (agree / (bits.length - per) >= 0.9) rep = per;
      }
      if (rep) why.push(`bit pattern repeats every ${rep} bits (harmonic structure, not data)`);
      if (c.transitionRate < 0.2) why.push(`only ${Math.round(c.transitionRate * 100)} % bit transitions (long runs: smooth phase of a synthetic signal, need >= 20 %)`);
      if (c.secondSegmentFraction != null && c.secondSegmentFraction > 0.35) why.push(`${Math.round(c.secondSegmentFraction * 100)} % of the same bins also sit at +-pi/2 in the second segment (signal structure, need <= 35 %)`);
      c.significant = why.length === 0;
      c.reasons = why;
      cands.push(c);
    }
  }
  cands.sort((a, b) => (b.significant - a.significant) || a.log10Chance - b.log10Chance);
  const top = cands[0];
  if (!top) return { found: false, candidates: [], reason: `no run of ${minRun}+ bins at +-pi/2 for segment lengths 64 .. ${1 << maxLog}` };
  if (!top.significant) return { found: false, candidates: cands.slice(0, 8), reason: `best run: segment ${top.segment}, ${top.bins} bins; rejected: ${top.reasons.join('; ')}` };
  // the payload can start at a byte boundary inside the run; keep the whole run
  return { found: true, segment: top.segment, startBin: top.startBin, bins: top.bins, secondSegmentFraction: top.secondSegmentFraction, bits: top.bits, bytes: packBits(top.bits, true), bytesFromEnd: packBits(top.bits.slice(top.bits.length % 8), true), log10Chance: top.log10Chance, candidates: cands.slice(0, 8) };
}

// ---------------------------------------------------------------------------
// echo hiding
// ---------------------------------------------------------------------------
const strong0 = (peaks) => peaks.some((p) => p.prominence > 4);

function realCepstrum(x, start, N, win) {
  const re = new Float64Array(N), im = new Float64Array(N);
  for (let i = 0; i < N; i++) re[i] = (x[start + i] || 0) * win[i];
  fft(re, im);
  for (let i = 0; i < N; i++) { re[i] = Math.log(Math.hypot(re[i], im[i]) + 1e-12); im[i] = 0; }
  fft(re, im, true);
  return re;
}

/**
 * Echo hiding analysis. Average real cepstrum over frames reveals echo delays
 * (0.3 .. maxDelayMs); the two strongest are the 0 / 1 kernels. The bit
 * segment length is estimated from the switching of the per-frame decision
 * (or given). opts: delay0Ms, delay1Ms, segmentMs / segment (samples),
 * frame (samples), maxDelayMs (5), onProgress.
 * Returns { detected, peaks: [{ delayMs, delaySamples, prominence }], d0, d1,
 * segment, bits, bytes, warnings }.
 */
export function echoAnalysis(pcm, rate, opts = {}) {
  const warnings = [];
  const maxD = Math.round((opts.maxDelayMs || 5) * rate / 1000);
  const minD = Math.max(2, Math.round(0.3 * rate / 1000));
  const F = opts.frame || nextPow2(Math.max(1024, Math.min(8192, Math.round(rate * 0.05))));
  const win = hann(F);
  const hop = F >> 1;
  const nF = Math.max(0, Math.floor((pcm.length - F) / hop) + 1);
  const avg = new Float64Array(maxD + 2);
  let used = 0;
  const frameCeps = [];
  const prog = progressor(opts.onProgress, nF, 'cepstrum');
  const fStride = Math.max(1, Math.floor(nF / (opts.maxFrames || 600)));
  for (let f = 0; f < nF; f += fStride) {
    if (f % 32 === 0) prog(f);
    if (rms(pcm, f * hop, f * hop + F) < 1e-4) continue;
    const c = realCepstrum(pcm, f * hop, F, win);
    const keep = new Float32Array(maxD + 2);
    for (let d = 0; d <= maxD + 1; d++) { avg[d] += c[d]; keep[d] = c[d]; }
    frameCeps.push(keep);
    used++;
  }
  prog(nF);
  if (!used) return { detected: false, peaks: [], warnings: ['audio is silent'] };
  for (let d = 0; d < avg.length; d++) avg[d] /= used;
  const vals = Array.from(avg.slice(minD, maxD + 1)).map(Math.abs).sort((a, b) => a - b);
  const med = vals[vals.length >> 1] || 1e-9;
  const peaks = [];
  for (let d = minD; d <= maxD; d++) if (avg[d] > avg[d - 1] && avg[d] >= avg[d + 1] && avg[d] > 0) peaks.push({ delaySamples: d, delayMs: Math.round(d / rate * 1e5) / 100, prominence: avg[d] / med });
  peaks.sort((a, b) => b.prominence - a.prominence);
  const res = { detected: strong0(peaks), peaks: peaks.slice(0, 10), warnings, frame: F };
  let d0 = opts.delay0Ms ? Math.round(opts.delay0Ms * rate / 1000) : null;
  let d1 = opts.delay1Ms ? Math.round(opts.delay1Ms * rate / 1000) : null;
  const strong = peaks.filter((p) => p.prominence > 4);
  if (d0 == null || d1 == null) {
    if (strong.length >= 2) {
      // the 0 / 1 kernels alternate between frames (anti-correlated cepstral
      // peaks); a constant peak (pitch period, fixed echo) does not
      const cand = peaks.filter((p) => p.prominence > 3).slice(0, 10);
      let bestPair = [cand[0].delaySamples, cand[1].delaySamples], bestC = Infinity;
      const corr = (da, db) => {
        let sa = 0, sb = 0, n = frameCeps.length;
        for (const c of frameCeps) { sa += c[da]; sb += c[db]; }
        const ma = sa / n, mb = sb / n;
        let sab = 0, saa = 0, sbb = 0;
        for (const c of frameCeps) { const x = c[da] - ma, y = c[db] - mb; sab += x * y; saa += x * x; sbb += y * y; }
        return sab / Math.sqrt(saa * sbb || 1e-30);
      };
      for (let i = 0; i < cand.length; i++) for (let j = i + 1; j < cand.length; j++) {
        if (Math.abs(cand[i].delaySamples - cand[j].delaySamples) < 3) continue; // one split peak
        const r = corr(cand[i].delaySamples, cand[j].delaySamples);
        if (r < bestC) { bestC = r; bestPair = [cand[i].delaySamples, cand[j].delaySamples]; }
      }
      res.pairCorrelation = Math.round(bestC * 1000) / 1000;
      const pair = bestPair.sort((a, b) => a - b);
      // convention: the shorter delay carries 1 (classic 1.0 ms / 1.3 ms kernels give 1 -> shorter)
      if (opts.shortIsOne === false) { d0 = d0 || pair[0]; d1 = d1 || pair[1]; } else { d1 = d1 || pair[0]; d0 = d0 || pair[1]; }
    }
  }
  if (d0 == null || d1 == null) { res.note = strong.length === 1 ? 'one echo delay present (constant echo, no bit modulation)' : 'no echo kernel pair found'; return res; }
  res.d0 = { samples: d0, ms: d0 / rate * 1000 };
  res.d1 = { samples: d1, ms: d1 / rate * 1000 };
  // per-frame decision track with small frames
  const sf = nextPow2(Math.max(256, Math.min(4096, Math.round(rate * 0.02))));
  const sw = hann(sf);
  const sh = sf >> 2;
  const nS = Math.max(0, Math.floor((pcm.length - sf) / sh) + 1);
  const dtrack = new Float32Array(nS);
  for (let f = 0; f < nS; f++) { const c = realCepstrum(pcm, f * sh, sf, sw); dtrack[f] = c[d1] - c[d0]; }
  let seg = opts.segment || (opts.segmentMs ? Math.round(opts.segmentMs * rate / 1000) : 0);
  if (!seg) {
    // run lengths of the sign of the smoothed decision track
    const runs = [];
    let last = 0;
    for (let i = 1; i < nS; i++) if ((dtrack[i] > 0) !== (dtrack[i - 1] > 0)) { runs.push((i - last) * sh); last = i; }
    if (runs.length >= 4) {
      const sorted = runs.slice().sort((a, b) => a - b);
      const p = sorted[Math.floor(sorted.length * 0.2)];
      const near = sorted.filter((r) => r < p * 1.6);
      seg = Math.round(near.reduce((a, v) => a + v, 0) / near.length);
      // snap to common sizes (powers of two, multiples of 1024 / 1000)
      const snaps = [];
      for (let k = 8; k <= 17; k++) snaps.push(1 << k);
      for (let k = 1; k <= 64; k++) snaps.push(k * 1024, k * 1000, Math.round(k * rate / 100));
      let bs = seg;
      for (const s of snaps) if (Math.abs(s - seg) < Math.abs(bs - seg)) bs = s;
      if (Math.abs(bs - seg) < seg * 0.15) seg = bs;
      res.segmentEstimated = true;
    } else { warnings.push('could not estimate the segment length (set it manually)'); return res; }
  }
  if (res.segmentEstimated) {
    // refine: the segment length that makes per-segment means of the decision
    // track most decisive
    const score = (L) => {
      const step = L / sh; let tot = 0, cnt = 0;
      for (let s0 = 0; s0 + step <= nS; s0 += step) {
        const a = Math.ceil(s0 + step * 0.15), b = Math.floor(s0 + step * 0.85);
        let m = 0, c = 0;
        for (let i = a; i <= b && i < nS; i++) { m += dtrack[i]; c++; }
        if (c) { tot += Math.abs(m / c); cnt++; }
      }
      return cnt ? tot / cnt : 0;
    };
    let best = seg, bs = score(seg);
    for (let L = Math.round(seg * 0.85); L <= Math.round(seg * 1.15); L++) { const v = score(L); if (v > bs * 1.0005) { bs = v; best = L; } }
    seg = best;
    const snaps = [];
    for (let k = 8; k <= 17; k++) snaps.push(1 << k);
    for (let k = 1; k <= 64; k++) snaps.push(k * 1024, k * 1000, Math.round(k * rate / 100));
    for (const sn of snaps) if (Math.abs(sn - seg) <= Math.max(2, seg * 0.002)) { seg = sn; break; }
  }
  res.segment = seg;
  const bits = [], conf = [];
  for (let s = 0; s + seg <= pcm.length; s += seg) {
    const N = nextPow2(seg) > seg ? nextPow2(seg) >> 1 : seg;
    const off = s + ((seg - N) >> 1);
    const c = realCepstrum(pcm, off, N, hann(N));
    bits.push(c[d1] > c[d0] ? 1 : 0);
    conf.push(Math.abs(c[d1] - c[d0]));
  }
  res.bits = bits;
  res.bytes = packBits(bits, true);
  res.meanMargin = conf.reduce((a, v) => a + v, 0) / Math.max(1, conf.length);
  // significance: both halves of every segment must agree on the bit (a real
  // echo kernel is constant over the segment; natural cepstral wobble is not),
  // the two kernels must alternate (anti-correlated) and stand above the floor
  let agree = 0, tot = 0;
  for (let s0 = 0; s0 + seg <= pcm.length; s0 += seg) {
    const H = Math.min(nextPow2(seg >> 1) > (seg >> 1) ? nextPow2(seg >> 1) >> 1 : seg >> 1, 1 << 16);
    if (H < 128) break;
    const w2 = hann(H);
    const ca = realCepstrum(pcm, s0 + ((seg >> 1) - H) / 2 | 0, H, w2), cb = realCepstrum(pcm, s0 + (seg >> 1) + (((seg >> 1) - H) / 2 | 0), H, w2);
    if ((ca[d1] > ca[d0]) === (cb[d1] > cb[d0])) agree++;
    tot++;
  }
  res.halfAgreement = tot ? agree / tot : 0;
  const pk = (d) => (peaks.find((q) => Math.abs(q.delaySamples - d) <= 1) || { prominence: 0 }).prominence;
  res.kernelProminence = Math.min(pk(d0), pk(d1));
  const manual = !!(opts.delay0Ms && opts.delay1Ms);
  const why = [];
  if (bits.length < 8) why.push(`${bits.length} segments (need 8)`);
  if (res.halfAgreement < 0.8) why.push(`segment halves agree on ${Math.round(res.halfAgreement * 100)} % of bits (need 80 %)`);
  if (!manual && !(res.pairCorrelation <= -0.5)) why.push(`kernel correlation ${res.pairCorrelation} (need <= -0.5)`);
  if (!manual && res.kernelProminence < 4) why.push(`kernel prominence ${res.kernelProminence.toFixed(1)}x (need 4x)`);
  res.significant = why.length === 0;
  res.reasons = why;
  return res;
}

// ---------------------------------------------------------------------------
// spread spectrum (detection only)
// ---------------------------------------------------------------------------
/**
 * Spread-spectrum DETECTION ONLY (decoding needs the PN key). A repeating
 * spread sequence (or looped noise) gives a sharp, isolated peak in the
 * phase-transform (whitened) autocorrelation of the high-band residual at the
 * sequence period, repeated at twice the period. Tonal music gives broad
 * peaks and fails the sharpness test; silence is never judged.
 * Returns { verdict, detected, residualRms, peak: { lag, r, sharpness, z, harmonic } | null, thresholds }.
 */
export function spreadSpectrumDetect(pcm, rate, opts = {}) {
  const n = Math.min(pcm.length, opts.maxSamples || rate * 20);
  const th = { minResidualRms: 3e-5, r: 0.15, sharpness: 4, z: 12, harmonic: 0.5 };
  const note = 'detection only: extracting a spread-spectrum payload requires the PN sequence / key';
  if (n < 4096) return { verdict: 'too short to analyse', detected: false, residualRms: 0, peak: null, thresholds: th, note };
  const res = highpass(pcm.subarray(0, n), Math.min(rate * 0.25, 8000), rate, 4);
  const rr = rms(res);
  if (rr < th.minResidualRms) return { verdict: `too quiet to analyse (high-band residual RMS ${rr.toExponential(2)} below ${th.minResidualRms})`, detected: false, residualRms: rr, peak: null, thresholds: th, note };
  const N = nextPow2(2 * n);
  const re = new Float64Array(N), im = new Float64Array(N);
  for (let i = 0; i < n; i++) re[i] = res[i];
  fft(re, im);
  // whitening: divide the power spectrum by its smoothed envelope (+-64 bins), so
  // the autocorrelation reflects fine (comb) structure, not the spectral tilt
  const P = new Float64Array(N);
  for (let k = 0; k < N; k++) P[k] = re[k] * re[k] + im[k] * im[k];
  const pre = new Float64Array(N + 1);
  for (let k = 0; k < N; k++) pre[k + 1] = pre[k] + P[k];
  const hw = 64;
  let pmax = 0; for (let k = 0; k < N; k++) pmax = Math.max(pmax, P[k]);
  for (let k = 0; k < N; k++) { const a = Math.max(0, k - hw), b = Math.min(N, k + hw + 1); const env = (pre[b] - pre[a]) / (b - a) + pmax * 1e-9; re[k] = P[k] / env; im[k] = 0; }
  fft(re, im, true);
  const r0 = re[0] || 1;
  const maxLag = Math.min(n >> 1, opts.maxLag || rate * 2);
  let best = null;
  let s1 = 0, s2 = 0, cnt = 0;
  for (let l = 64; l < maxLag; l++) { const v = re[l] / r0; s1 += v; s2 += v * v; cnt++; if (!best || v > best.r) best = { lag: l, r: v }; }
  const sd = Math.sqrt(Math.max(1e-30, s2 / cnt - (s1 / cnt) ** 2));
  let peak = null;
  if (best) {
    let side = 0;
    for (let d = 3; d <= 8; d++) side = Math.max(side, Math.abs(re[best.lag - d] / r0), Math.abs((re[best.lag + d] || 0) / r0));
    const h = 2 * best.lag < maxLag ? re[2 * best.lag] / r0 : null;
    peak = { lag: best.lag, seconds: best.lag / rate, r: Math.round(best.r * 1000) / 1000, sharpness: Math.round(best.r / (side || 1e-9) * 10) / 10, z: Math.round(best.r / sd * 10) / 10, harmonic: h == null ? null : Math.round(h / best.r * 100) / 100 };
  }
  let detected = !!peak && peak.r >= th.r && peak.sharpness >= th.sharpness && peak.z >= th.z && (peak.harmonic == null || peak.harmonic >= th.harmonic);
  let looped = false;
  if (detected) {
    // a looped sample repeats in every band; a spread sequence added to audio repeats
    // only where the sequence dominates (the low band, i.e. the cover, does not repeat)
    const low = lowpass(pcm.subarray(0, n), Math.min(rate * 0.2, 4000), rate, 4);
    let ab = 0, aa = 0, bb = 0;
    for (let i = 0; i + peak.lag < n; i++) { const x = low[i], y = low[i + peak.lag]; ab += x * y; aa += x * x; bb += y * y; }
    const lowCorr = ab / Math.sqrt(aa * bb || 1e-30);
    peak.lowBandCorrelation = Math.round(lowCorr * 1000) / 1000;
    if (lowCorr > 0.6) { looped = true; detected = false; }
  }
  const verdict = looped
    ? `no spread-spectrum indicator: the whole signal repeats every ${peak.lag} samples (low band correlation ${peak.lowBandCorrelation}), i.e. looped audio`
    : detected
    ? `high-band content repeats exactly with period ${peak.lag} samples (${(peak.seconds * 1000).toFixed(2)} ms): a looped spread sequence, looped noise or a looped sample`
    : `no spread-spectrum indicator (best whitened autocorrelation peak r ${peak ? peak.r : 0} at lag ${peak ? peak.lag : '-'}, sharpness ${peak ? peak.sharpness : 0}, z ${peak ? peak.z : 0}; thresholds r >= ${th.r}, sharpness >= ${th.sharpness}, z >= ${th.z})`;
  return { verdict, detected, looped, residualRms: rr, peak, periodicPeaks: detected ? [peak] : [], thresholds: th, note };
}

// ---------------------------------------------------------------------------
// parity / amplitude / silence coding
// ---------------------------------------------------------------------------
/** Parity coding: bit k = XOR of sample LSBs in region k (regionSize samples). */
export function parityBits(ints, regionSize = 8, channelStride = 1, channel = 0) {
  const out = [];
  const sel = [];
  for (let i = channel; i < ints.length; i += channelStride) sel.push(ints[i]);
  for (let s = 0; s + regionSize <= sel.length; s += regionSize) {
    let p = 0;
    for (let i = s; i < s + regionSize; i++) p ^= sel[i] & 1;
    out.push(p);
  }
  return Uint8Array.from(out);
}

/** Amplitude coding: block RMS split into two levels (Otsu). blockMs or blockSamples. */
export function amplitudeBits(pcm, rate, opts = {}) {
  const B = opts.blockSamples || Math.max(1, Math.round(rate * (opts.blockMs || 10) / 1000));
  const lv = [];
  for (let s = 0; s + B <= pcm.length; s += B) lv.push(rms(pcm, s, s + B));
  const thr = otsu(Float32Array.from(lv));
  return { bits: Uint8Array.from(lv.map((v) => (v > thr ? 1 : 0))), levels: lv, threshold: thr, blockSamples: B };
}

/**
 * Silence intervals: gaps where |x| stays below a threshold for at least minMs.
 * opts: threshold (linear, default -50 dBFS relative to peak), minMs (5),
 * exactZero (only digital silence). Returns { gaps: [{ start, samples, ms }],
 * sounds: [...] , decodings: { ... } }.
 */
export function silenceIntervals(pcm, rate, opts = {}) {
  let peak = 0;
  for (let i = 0; i < pcm.length; i++) peak = Math.max(peak, Math.abs(pcm[i]));
  const thr = opts.exactZero ? 0 : (opts.threshold > 0 ? +opts.threshold : peak * 10 ** (-50 / 20));
  const minS = Math.max(1, Math.round((opts.minMs == null ? 5 : opts.minMs) * rate / 1000));
  const gaps = [], sounds = [];
  let i = 0, soundStart = 0;
  while (i < pcm.length) {
    if (Math.abs(pcm[i]) <= thr) {
      let j = i;
      while (j < pcm.length && Math.abs(pcm[j]) <= thr) j++;
      if (j - i >= minS) {
        if (i > soundStart) sounds.push({ start: soundStart / rate, samples: i - soundStart, ms: (i - soundStart) / rate * 1000 });
        gaps.push({ start: i / rate, startSample: i, samples: j - i, ms: Math.round((j - i) / rate * 1e5) / 100 });
        soundStart = j;
      }
      i = j;
    } else i++;
  }
  if (soundStart < pcm.length) sounds.push({ start: soundStart / rate, samples: pcm.length - soundStart, ms: (pcm.length - soundStart) / rate * 1000 });
  const inner = gaps.filter((g) => g.startSample > 0 && g.startSample + g.samples < pcm.length);
  const durs = inner.map((g) => g.samples);
  const dec = {};
  if (durs.length) {
    const thr2 = otsu(Float32Array.from(durs));
    dec.longShortBits = durs.map((d) => (d > thr2 ? 1 : 0)).join('');
    dec.parityBits = durs.map((d) => d & 1).join('');
    dec.samplesMod256 = Uint8Array.from(durs.map((d) => d & 255));
    dec.msAsChars = inner.map((g) => Math.round(g.ms)).filter((v) => v > 0 && v < 0x110000).map((v) => String.fromCharCode(v)).join('');
    const sd = sounds.map((s) => s.samples);
    if (sd.length > 1) { const t3 = otsu(Float32Array.from(sd)); dec.soundLongShortBits = sd.map((d) => (d > t3 ? 1 : 0)).join(''); }
  }
  return { threshold: thr, gaps, sounds, decodings: dec };
}

// ---------------------------------------------------------------------------
// transforms
// ---------------------------------------------------------------------------
/**
 * PCM transforms. kind: 'reverse' | 'speed' (factor > 1 faster, pitch follows)
 * | 'invert' | 'swap' (channels) | 'normalize' | 'gain' (factor) | 'resample' (rate).
 * Returns { channels, rate }.
 */
export function transformPcm(channels, rate, kind, value) {
  const v = +value;
  switch (kind) {
    case 'reverse': return { channels: channels.map((c) => Float32Array.from(c).reverse()), rate };
    case 'speed': { const f = v > 0 ? v : 1; return { channels: channels.map((c) => (f > 1 ? resampleLinear(lowpass(c, rate * 0.45 / f, rate, 8), 1 / f) : resampleLinear(c, 1 / f))), rate }; }
    case 'invert': return { channels: channels.map((c) => c.map((x) => -x)), rate };
    case 'swap': return { channels: channels.length > 1 ? [channels[1], channels[0], ...channels.slice(2)] : channels, rate };
    case 'normalize': {
      let p = 0;
      for (const c of channels) for (const x of c) p = Math.max(p, Math.abs(x));
      const g = p > 0 ? 0.999 / p : 1;
      return { channels: channels.map((c) => c.map((x) => x * g)), rate };
    }
    case 'gain': return { channels: channels.map((c) => c.map((x) => x * (Number.isFinite(v) ? v : 1))), rate };
    case 'resample': { const r = v > 0 ? Math.round(v) : rate; return { channels: channels.map((c) => resample(c, rate, r)), rate: r }; }
    default: throw new Error(`unknown transform "${kind}"`);
  }
}

// ---------------------------------------------------------------------------
// high band / ultrasonic
// ---------------------------------------------------------------------------
/**
 * Band energy report and narrowband carriers above `carrierMin` Hz.
 * Returns { bands: [{ lo, hi, db }], carriers: [{ freq, db, snrDb }], perSecondHigh: [db] }.
 */
export function bandEnergy(pcm, rate, opts = {}) {
  const N = 8192;
  const w = hann(N);
  const acc = new Float64Array(N / 2 + 1);
  let frames = 0;
  const hop = N;
  const nFrames = Math.max(1, Math.floor((pcm.length - N) / hop) + 1);
  const stride = Math.max(1, Math.floor(nFrames / (opts.maxFrames || 400)));
  for (let f = 0; f + N <= pcm.length; f += hop * stride) {
    const m = magSpectrum(pcm, f, N, N, w);
    for (let k = 0; k < m.length; k++) acc[k] += m[k] * m[k];
    frames++;
  }
  if (!frames) return { bands: [], carriers: [], perSecondHigh: [] };
  const edges = [0, 4000, 8000, 12000, 16000, 18000, 20000, 22050, 24000, 48000, 96000].filter((e) => e < rate / 2);
  edges.push(rate / 2);
  let total = 0;
  for (let k = 1; k < acc.length; k++) total += acc[k];
  const bands = [];
  for (let i = 0; i + 1 < edges.length; i++) {
    const a = Math.ceil(edges[i] * N / rate), b = Math.floor(edges[i + 1] * N / rate);
    let e = 0;
    for (let k = Math.max(1, a); k <= b && k < acc.length; k++) e += acc[k];
    bands.push({ lo: edges[i], hi: edges[i + 1], db: Math.round(10 * Math.log10(e / (total || 1) + 1e-15) * 10) / 10 });
  }
  const cmin = opts.carrierMin || 15000;
  const carriers = [];
  const k0 = Math.ceil(cmin * N / rate);
  for (let k = Math.max(k0, 3); k < acc.length - 3; k++) {
    if (acc[k] > acc[k - 1] && acc[k] >= acc[k + 1]) {
      const local = [];
      for (let j = -40; j <= 40; j++) if (Math.abs(j) > 3 && acc[k + j] !== undefined) local.push(acc[k + j]);
      local.sort((a, b) => a - b);
      const floorV = local[local.length >> 1] || 1e-30;
      const snr = 10 * Math.log10(acc[k] / floorV);
      if (snr > 15 && acc[k] / (total || 1) > 1e-7) carriers.push({ freq: Math.round(peakFreq(acc.map(Math.sqrt), N, rate, (k - 2) * rate / N, (k + 2) * rate / N).freq * 10) / 10, db: Math.round(10 * Math.log10(acc[k] / (total || 1)) * 10) / 10, snrDb: Math.round(snr * 10) / 10 });
    }
  }
  carriers.sort((a, b) => b.db - a.db);
  // energy above 16 kHz per second
  const perSecondHigh = [];
  if (rate / 2 > 16000) {
    const hp = highpass(pcm, 16000, rate, 8);
    for (let s = 0; s + rate <= pcm.length; s += rate) perSecondHigh.push(Math.round(20 * Math.log10(rms(hp, s, s + rate) + 1e-12) * 10) / 10);
  }
  return { bands, carriers: carriers.slice(0, 20), perSecondHigh };
}

/**
 * Demodulate a narrowband carrier to baseband audio. mode: 'am' | 'fm' |
 * 'usb' (band [fc, fc + bw] shifted to [0, bw]) | 'lsb' (band [fc - bw, fc]
 * mirrored to [0, bw]). fc auto = strongest carrier above 15 kHz.
 * Returns { pcm: Float32Array, rate, fc, mode }.
 */
export function demodCarrier(pcm, rate, opts = {}) {
  let fc = opts.fc > 0 ? +opts.fc : 0;
  if (!fc) {
    const be = bandEnergy(pcm, rate, { carrierMin: opts.carrierMin || 15000 });
    if (!be.carriers.length) throw new Error('no narrowband carrier found above ' + (opts.carrierMin || 15000) + ' Hz; set the carrier frequency');
    fc = be.carriers[0].freq;
  }
  const bw = opts.bandwidth > 0 ? +opts.bandwidth : 3000;
  const mode = opts.mode || 'am';
  const n = pcm.length;
  const out = new Float32Array(n);
  if (mode === 'usb' || mode === 'lsb') {
    const shift = mode === 'usb' ? fc + bw / 2 : fc - bw / 2;
    const { i, q } = downmix(pcm, shift, rate, bw / 2, 6);
    // re-modulate the complex baseband to bw/2 to get a real signal in [0, bw]
    const w = 2 * Math.PI * (bw / 2) / rate;
    for (let t = 0; t < n; t++) {
      const c = Math.cos(w * t), s = Math.sin(w * t);
      out[t] = 2 * (mode === 'usb' ? i[t] * c - q[t] * s : i[t] * c + q[t] * s);
    }
  } else {
    const { i, q } = downmix(pcm, fc, rate, bw, 4, true);
    if (mode === 'fm') {
      let pi = i[0], pq = q[0];
      for (let t = 1; t < n; t++) { const re = i[t] * pi + q[t] * pq, im = q[t] * pi - i[t] * pq; out[t] = Math.atan2(im, re); pi = i[t]; pq = q[t]; }
    } else {
      for (let t = 0; t < n; t++) out[t] = Math.hypot(i[t], q[t]);
      let m = 0;
      for (let t = 0; t < n; t++) m += out[t];
      m /= n || 1;
      for (let t = 0; t < n; t++) out[t] -= m;
    }
  }
  let p = 0;
  for (let t = 0; t < n; t++) p = Math.max(p, Math.abs(out[t]));
  if (p > 0) for (let t = 0; t < n; t++) out[t] *= 0.9 / p;
  return { pcm: out, rate, fc, mode, bandwidth: bw };
}

// ---------------------------------------------------------------------------
// level / DC / bit depth oddities
// ---------------------------------------------------------------------------
/** Per-channel statistics on integer samples and PCM. Needs wav.bytes for integer files. */
export function levelStats(wav) {
  const nch = wav.numChannels;
  const ints = wav.sampleKind === 'int' ? rawIntSamples(wav, wav.bytes) : null;
  const chans = [];
  for (let c = 0; c < nch; c++) {
    const x = wav.channels[c];
    let sum = 0, sq = 0, peak = 0, clip = 0, zeros = 0;
    const full = 1 - 1 / 2 ** ((wav.bytesPerSample || 2) * 8 - 1);
    for (let i = 0; i < x.length; i++) {
      const v = x[i];
      sum += v; sq += v * v; const a = Math.abs(v);
      if (a > peak) peak = a;
      if (a >= full - 1e-9) clip++;
      if (v === 0) zeros++;
    }
    const n = x.length || 1;
    const st = { channel: c, dc: sum / n, rms: Math.sqrt(sq / n), peak, clipped: clip, zeros, crestDb: 20 * Math.log10(peak / (Math.sqrt(sq / n) || 1e-12)) };
    if (ints) {
      let orAll = 0, ones = 0, cnt = 0, mn = Infinity, mx = -Infinity;
      const small = wav.bytesPerSample <= 2;
      const hist = small ? new Uint32Array(65536) : null;
      const used = new Set();
      for (let i = c; i < ints.length; i += nch) {
        const v = ints[i];
        orAll |= v; ones += v & 1; cnt++;
        if (v < mn) mn = v; if (v > mx) mx = v;
        if (small) hist[(v + 32768) & 0xffff]++;
        else if (used.size < 70000 && (cnt & 7) === 0) used.add(v);
      }
      if (small) for (let k = 0; k < 65536; k++) if (hist[k]) used.add(k - 32768);
      let tz = 0;
      while (tz < 32 && orAll !== 0 && ((orAll >> tz) & 1) === 0) tz++;
      st.unusedLowBits = orAll === 0 ? null : tz;
      st.lsbOnesRatio = cnt ? ones / cnt : 0;
      st.min = mn; st.max = mx;
      st.distinctValues = used.size;
      const span = mx - mn + 1;
      st.missingCodesInRange = span <= 70000 && used.size < 70000 ? span - used.size : null;
      // common step between used values (gcd of differences)
      const gcd = (a, b) => { while (b) { const t = a % b; a = b; b = t; } return a; };
      let g = 0;
      const vals = [...used].sort((a, b) => a - b);
      for (let i = 1; i < vals.length && g !== 1; i++) g = gcd(g, vals[i] - vals[i - 1]);
      st.valueStep = vals.length > 16 ? g : 0;
    }
    chans.push(st);
  }
  const res = { channels: chans, notes: [] };
  if (nch >= 2) {
    const L = wav.channels[0], R = wav.channels[1];
    let diff = 0, first = -1;
    for (let i = 0; i < L.length; i++) if (L[i] !== R[i]) { diff++; if (first < 0) first = i; }
    res.stereoDifferentSamples = diff;
    res.firstDifference = first;
    if (diff === 0) res.notes.push('left and right are identical (mono stored as stereo)');
    else if (diff < L.length * 0.2) res.notes.push(`left and right differ in only ${diff} of ${L.length} samples (first at sample ${first}): look at the L-R difference`);
  }
  for (const c of chans) {
    if (Math.abs(c.dc) > 0.01) res.notes.push(`channel ${c.channel}: DC offset ${c.dc.toFixed(4)}`);
    if (c.unusedLowBits) res.notes.push(`channel ${c.channel}: the lowest ${c.unusedLowBits} bit(s) are always 0 (effective depth lower than the container)`);
    if (c.clipped > 10) res.notes.push(`channel ${c.channel}: ${c.clipped} clipped samples`);
    if (c.valueStep > 1) res.notes.push(`channel ${c.channel}: every sample value is a multiple of ${c.valueStep} (scaled or re-quantised audio; low bits carry nothing)`);
  }
  return res;
}

// ---------------------------------------------------------------------------
// spectrogram matrix and image -> spectrogram encoder
// ---------------------------------------------------------------------------
/**
 * Magnitude spectrogram. opts: fftSize (2048), hop (fftSize/4), fMin, fMax,
 * db (true). Returns { mag: Float32Array (frames x bins, row = frame),
 * frames, bins, binLo, hop, fftSize, times(i), freqs(k) }.
 */
export function spectrogramMatrix(pcm, rate, opts = {}) {
  const N = nextPow2(opts.fftSize || 2048);
  let hop = Math.max(1, opts.hop || (N >> 2));
  // long files that will be pooled anyway: half-overlap frames are enough
  if (!opts.hop && opts.maxColumns > 0 && Math.floor((pcm.length - N) / hop) + 1 > 2 * opts.maxColumns) hop = N >> 1;
  const w = hann(N);
  const kLo = Math.max(0, Math.floor((opts.fMin || 0) * N / rate));
  const kHi = Math.min(N / 2, Math.ceil((opts.fMax || rate / 2) * N / rate));
  const bins = kHi - kLo + 1;
  const allFrames = Math.max(0, Math.floor((pcm.length - N) / hop) + 1);
  // optional max-pooling over time while computing (bounded memory for long files)
  const pool = opts.maxColumns > 0 ? Math.max(1, Math.ceil(allFrames / opts.maxColumns)) : 1;
  const frames = Math.ceil(allFrames / pool);
  const mag = new Float32Array(frames * bins).fill(pool > 1 ? -Infinity : 0);
  const re = new Float64Array(N), im = new Float64Array(N);
  const prog = progressor(opts.onProgress, allFrames, 'spectrogram');
  for (let f = 0; f < allFrames; f++) {
    if (f % 64 === 0) prog(f);
    for (let i = 0; i < N; i++) { re[i] = pcm[f * hop + i] * w[i]; im[i] = 0; }
    fft(re, im);
    const row = Math.floor(f / pool) * bins;
    for (let k = 0; k < bins; k++) {
      const m = Math.hypot(re[kLo + k], im[kLo + k]);
      const v = opts.db === false ? m : 20 * Math.log10(m + 1e-9);
      if (pool === 1 || v > mag[row + k]) mag[row + k] = v;
    }
  }
  prog(allFrames);
  return { mag, frames, bins, binLo: kLo, hop: hop * pool, frameHop: hop, decimation: pool, fftSize: N, rate, time: (i) => (i * hop * pool + N / 2) / rate, freq: (k) => (kLo + k) * rate / N };
}

/** Render a spectrogram matrix to RGBA (low frequencies at the bottom), dB range. */
export function spectrogramImage(sp, opts = {}) {
  const H = sp.bins;
  // time decimation by max-pooling keeps narrow events visible; maxColumns caps the width
  const maxCols = opts.maxColumns > 0 ? Math.floor(opts.maxColumns) : Infinity;
  const factor = Math.max(1, Math.ceil(sp.frames / maxCols));
  const W = Math.ceil(sp.frames / factor);
  let mag = sp.mag;
  if (factor > 1) {
    mag = new Float32Array(W * H).fill(-Infinity);
    for (let f = 0; f < sp.frames; f++) { const x = Math.floor(f / factor); for (let k = 0; k < H; k++) { const v = sp.mag[f * H + k]; if (v > mag[x * H + k]) mag[x * H + k] = v; } }
  }
  let mx = -Infinity;
  for (const v of mag) if (v > mx) mx = v;
  const range = opts.rangeDb || 80;
  const rgba = new Uint8ClampedArray(W * H * 4);
  for (let x = 0; x < W; x++) for (let k = 0; k < H; k++) {
    const v = Math.max(0, Math.min(1, (mag[x * H + k] - (mx - range)) / range));
    const g = Math.round(v * 255);
    const o = ((H - 1 - k) * W + x) * 4;
    rgba[o] = rgba[o + 1] = rgba[o + 2] = opts.invert ? 255 - g : g; rgba[o + 3] = 255;
  }
  return { width: W, height: H, rgba, decimation: factor };
}

/**
 * Image -> audio whose spectrogram shows the image (additive synthesis, one
 * sinusoid per image row, amplitude = brightness, linear interpolation between
 * columns). opts: fMin (200), fMax (min(20000, 0.45 rate)), duration (s) or
 * pxPerSec, rate (44100), invert (dark = loud), logFreq (false), gamma (1).
 * Returns { pcm, rate }.
 */
export function imageToSpectrogramAudio(rgba, w, h, opts = {}) {
  const rate = opts.rate || 44100;
  const fMin = opts.fMin != null ? +opts.fMin : 200;
  const fMax = Math.min(opts.fMax != null ? +opts.fMax : 20000, rate * 0.49);
  const dur = opts.duration > 0 ? +opts.duration : w / (opts.pxPerSec || 30);
  const n = Math.max(1, Math.round(dur * rate));
  const out = new Float64Array(n);
  const gamma = opts.gamma || 1;
  const spc = n / w; // samples per column
  const lum = new Float32Array(w * h);
  for (let i = 0; i < w * h; i++) {
    let v = (0.299 * rgba[i * 4] + 0.587 * rgba[i * 4 + 1] + 0.114 * rgba[i * 4 + 2]) / 255 * (rgba[i * 4 + 3] / 255);
    if (opts.invert) v = 1 - v;
    lum[i] = v ** gamma;
  }
  let seed = 12345;
  const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
  for (let y = 0; y < h; y++) {
    const fr = h === 1 ? fMin : opts.logFreq ? fMin * (fMax / fMin) ** ((h - 1 - y) / (h - 1)) : fMin + (fMax - fMin) * (h - 1 - y) / (h - 1);
    const wv = 2 * Math.PI * fr / rate;
    let any = false;
    for (let x = 0; x < w; x++) if (lum[y * w + x] > 0.002) { any = true; break; }
    if (!any) continue;
    const ph = rnd() * 2 * Math.PI;
    let c = Math.cos(ph), s = Math.sin(ph);
    const cw = Math.cos(wv), sw = Math.sin(wv);
    for (let t = 0; t < n; t++) {
      const xc = t / spc - 0.5;
      const x0 = Math.max(0, Math.min(w - 1, Math.floor(xc))), x1 = Math.min(w - 1, x0 + 1);
      const fx = Math.max(0, Math.min(1, xc - Math.floor(xc)));
      const a = lum[y * w + x0] * (1 - fx) + lum[y * w + x1] * fx;
      if (a) out[t] += a * s;
      const tt = c * cw - s * sw; s = c * sw + s * cw; c = tt;
      if ((t & 4095) === 4095) { const g = 1 / Math.hypot(c, s); c *= g; s *= g; }
    }
  }
  let p = 0;
  for (let t = 0; t < n; t++) p = Math.max(p, Math.abs(out[t]));
  const pcm = new Float32Array(n);
  const g = p > 0 ? 0.9 / p : 0;
  for (let t = 0; t < n; t++) pcm[t] = out[t] * g;
  return { pcm, rate, fMin, fMax, duration: dur };
}

/**
 * Extract the image back from audio made by imageToSpectrogramAudio (or any
 * band): spectrogram over [fMin, fMax], resampled to width x height.
 * Returns { width, height, gray: Float32Array (0..1, row 0 = fMax) }.
 */
export function spectrogramToImage(pcm, rate, opts = {}) {
  const fMin = opts.fMin || 0, fMax = opts.fMax || rate / 2;
  const N = nextPow2(opts.fftSize || Math.max(1024, Math.round(rate / ((fMax - fMin) / (opts.height || 256)) )));
  const sp = spectrogramMatrix(pcm, rate, { fftSize: Math.min(N, 32768), hop: opts.hop, fMin, fMax, db: false });
  const W = opts.width || sp.frames, H = opts.height || sp.bins;
  const gray = new Float32Array(W * H);
  let mx = 0;
  for (let y = 0; y < H; y++) {
    const fr = opts.logFreq ? fMin * (fMax / fMin) ** ((H - 1 - y) / (H - 1)) : fMax - (fMax - fMin) * y / (H - 1);
    const kf = fr * sp.fftSize / rate - sp.binLo;
    const k0 = Math.max(0, Math.min(sp.bins - 1, Math.round(kf)));
    for (let x = 0; x < W; x++) {
      const tc = (x + 0.5) / W * pcm.length / rate;
      const f0 = Math.max(0, Math.min(sp.frames - 1, Math.round((tc * rate - sp.fftSize / 2) / sp.hop)));
      const v = sp.mag[f0 * sp.bins + k0];
      gray[y * W + x] = v; if (v > mx) mx = v;
    }
  }
  if (mx > 0) for (let i = 0; i < gray.length; i++) gray[i] /= mx;
  return { width: W, height: H, gray };
}


// ---------------------------------------------------------------------------
// activity segmentation
// ---------------------------------------------------------------------------
/**
 * Split audio into active segments separated by quiet gaps (>= minGapMs) or by
 * a change of the dominant frequency band. opts: minGapMs (250), minSegMs (150).
 * Returns [{ start, end }] in seconds.
 */
export function activitySegments(pcm, rate, opts = {}) {
  const hop = Math.max(1, Math.round(rate * 0.01));
  const nF = Math.floor(pcm.length / hop);
  if (!nF) return [];
  const lv = new Float32Array(nF);
  for (let f = 0; f < nF; f++) lv[f] = Math.log10(rms(pcm, f * hop, (f + 1) * hop) + 1e-9);
  const sorted = Float32Array.from(lv).sort();
  const lo = sorted[Math.floor(nF * 0.1)], hi = sorted[Math.floor(nF * 0.98)];
  if (hi - lo < 0.5) return [{ start: 0, end: pcm.length / rate }];
  const thr = lo + (hi - lo) * 0.35;
  const minGap = Math.round((opts.minGapMs || 250) / 10), minSeg = Math.round((opts.minSegMs || 150) / 10);
  const segs = [];
  let f = 0;
  while (f < nF) {
    while (f < nF && lv[f] < thr) f++;
    if (f >= nF) break;
    let e = f, quiet = 0;
    while (e < nF && quiet < minGap) { if (lv[e] < thr) quiet++; else quiet = 0; e++; }
    const end = e - quiet;
    if (end - f >= minSeg) segs.push({ start: f * hop / rate, end: Math.min(pcm.length, end * hop) / rate });
    f = e;
  }
  return segs;
}
