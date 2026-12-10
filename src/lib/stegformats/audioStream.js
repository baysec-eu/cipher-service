/**
 * Whole-file streaming audio scan for long recordings (pure, worker friendly):
 * walks the PCM of a WAV / AIFF in chunks (no full decode) and runs
 *  - sample-bit text search on every channel separately and on the interleaved
 *    stream, bit planes 0-2, all 8 byte alignments, both bit orders;
 *  - DTMF, Morse / CW and two-tone (FSK) modem detection per chunk and channel;
 *  - SSTV VIS header and line-sync detection (Goertzel on 5 ms frames);
 * every hit carries its time so the audio tools can open that region.
 * Progress goes to globalThis.__stegProgress(fraction) when the worker provides it.
 */
import { detectDtmf, decodeMorse, detectFsk, demodFsk, magSpectrum } from '../stegaudio/index.js';
import { FLAG_RE, dictionaryScore } from './sniff.js';
import { morsePlausible, modemPlausible, dtmfPlausible } from './signalsReport.js';

function layout(b) {
  const s4 = (o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (s4(0) === 'RIFF') {
    let o = 12, fmt = null;
    while (o + 8 <= b.length) {
      const id = s4(o), sz = dv.getUint32(o + 4, true);
      if (id === 'fmt ') {
        fmt = { format: dv.getUint16(o + 8, true), ch: dv.getUint16(o + 10, true), rate: dv.getUint32(o + 12, true), block: dv.getUint16(o + 20, true), bits: dv.getUint16(o + 22, true) };
        if (fmt.format === 0xfffe && sz >= 40) fmt.format = dv.getUint16(o + 32, true);
      }
      if (id === 'data' && fmt) return { ...fmt, le: true, off: o + 8, len: Math.min(sz, b.length - o - 8) };
      o += 8 + sz + (sz & 1);
    }
  } else if (s4(0) === 'FORM') {
    let o = 12, c = null;
    while (o + 8 <= b.length) {
      const id = s4(o), sz = dv.getUint32(o + 4);
      if (id === 'COMM') { const exp = dv.getUint16(o + 16) & 0x7fff; const hi = dv.getUint32(o + 18), lo = dv.getUint32(o + 22); c = { format: 1, ch: dv.getUint16(o + 8), bits: dv.getUint16(o + 14), rate: Math.round((hi * 2 ** 32 + lo) * 2 ** (exp - 16383 - 63)) }; c.block = c.ch * Math.ceil(c.bits / 8); if (s4(8) === 'AIFC' && sz >= 22) c.comp = s4(o + 26); }
      if (id === 'SSND' && c) { const so = o + 16 + dv.getUint32(o + 8); return { ...c, le: c.comp === 'sowt', off: so, len: Math.min(sz - 8, b.length - so) }; }
      o += 8 + sz + (sz & 1);
    }
  }
  return null;
}

const textOk = (t) => FLAG_RE.test(t) || (() => { const d = dictionaryScore(t); return d.words >= 3 && d.ratio >= 0.6; })();
const PRINT = new Uint8Array(256); for (let c = 32; c < 127; c++) PRINT[c] = 1; PRINT[9] = PRINT[10] = PRINT[13] = 1;
const REV = new Uint8Array(256); for (let i = 0; i < 256; i++) { let r = 0; for (let k = 0; k < 8; k++) if (i & (1 << k)) r |= 0x80 >> k; REV[i] = r; }

/** Bit-stream text finders in flat typed arrays (S streams x 8 alignments x 2 orders, sliding window). */
function finders(S, minChars = 12) {
  const W = new Int32Array(S), P = new Float64Array(S), RL = new Int32Array(S * 16), RS = new Float64Array(S * 16);
  const cands = Array.from({ length: S }, () => []);
  const push = (k, bit) => {
    const w = ((W[k] << 1) | bit) & 0xff; W[k] = w; const pos = ++P[k];
    if (pos < 8) return;
    const ph = pos & 7, base = k * 16;
    let a = base + ph;
    if (PRINT[w]) { if (!RL[a]++) RS[a] = pos - 8; } else { if (RL[a] >= minChars && cands[k].length < 400) cands[k].push({ start: RS[a], chars: RL[a], msb: true }); RL[a] = 0; }
    a = base + 8 + ph; const c2 = REV[w];
    if (PRINT[c2]) { if (!RL[a]++) RS[a] = pos - 8; } else { if (RL[a] >= minChars && cands[k].length < 400) cands[k].push({ start: RS[a], chars: RL[a], msb: false }); RL[a] = 0; }
  };
  const end = () => { for (let k = 0; k < S; k++) for (let i = 0; i < 16; i++) if (RL[k * 16 + i] >= minChars) cands[k].push({ start: RS[k * 16 + i], chars: RL[k * 16 + i], msb: i < 8 }); };
  return { push, end, cands };
}

/** Cheap tonality screen on a decimated chunk: strongest averaged spectral peak (200-3500 Hz) over the median. */
function tonal(x, rate) {
  const N = 1024; if (x.length < N * 2) return true;
  const avg = new Float64Array(N / 2); const step = Math.max(N, Math.floor((x.length - N) / 24));
  let frames = 0;
  for (let s0 = 0; s0 + N <= x.length; s0 += step) { const m = magSpectrum(x, s0, N, N); for (let i = 0; i < N / 2; i++) avg[i] += m[i] * m[i]; frames++; }
  const lo = Math.floor((200 * N) / rate), hi = Math.min(N / 2 - 1, Math.ceil((3500 * N) / rate));
  const band = Array.from(avg.subarray(lo, hi)).sort((p, q) => p - q);
  const med = band[band.length >> 1] || 1e-12, peak = band[band.length - 1];
  return peak / med > 12;
}


// Common two-tone modems: [lower, upper, baud].
const FSK_PAIRS = [[1200, 2200, 1200], [1300, 2100, 1200], [1070, 1270, 300], [2025, 2225, 300], [980, 1180, 300], [1650, 1850, 300], [2125, 2295, 45.45]];
const FFT128 = [Float64Array.from({ length: 64 }, (_, k) => Math.cos((-2 * Math.PI * k) / 128)), Float64Array.from({ length: 64 }, (_, k) => Math.sin((-2 * Math.PI * k) / 128))];
/** Bursts where the band of one known tone pair carries most of the energy and both tones are used
 *  (10 ms frames, 128-point spectrum: phase-continuous FSK spreads around the two tones). */
export function burstFsk(x, R) {
  const N = Math.round(R / 100), M = 128, fr = Math.floor(x.length / N), out = [];
  const re = new Float64Array(M), im = new Float64Array(M), win = new Float64Array(N);
  for (let i = 0; i < N; i++) win[i] = 0.5 - 0.5 * Math.cos((2 * Math.PI * i) / (N - 1));
  const P = Array.from({ length: fr }, () => new Float32Array(M / 2));
  const TW = FFT128;
  const fft = (r, m) => { const n = M; for (let i = 1, j = 0; i < n; i++) { let bit = n >> 1; for (; j & bit; bit >>= 1) j ^= bit; j ^= bit; if (i < j) { let t = r[i]; r[i] = r[j]; r[j] = t; t = m[i]; m[i] = m[j]; m[j] = t; } } for (let len = 2; len <= n; len <<= 1) { const step = n / len; for (let i = 0; i < n; i += len) for (let k = 0; k < len / 2; k++) { const wr = TW[0][k * step], wi = TW[1][k * step], a = i + k, b2 = a + len / 2; const xr = r[b2] * wr - m[b2] * wi, xi = r[b2] * wi + m[b2] * wr; r[b2] = r[a] - xr; m[b2] = m[a] - xi; r[a] += xr; m[a] += xi; } } };
  for (let k = 0; k < fr; k++) { re.fill(0); im.fill(0); for (let i = 0; i < N; i++) re[i] = x[k * N + i] * win[i]; fft(re, im); for (let j = 0; j < M / 2; j++) P[k][j] = re[j] * re[j] + im[j] * im[j]; }
  const bin = (f) => Math.round((f * M) / R);
  for (const [f0, f1, baud] of FSK_PAIRS) {
    if (f1 + 200 > R / 2) continue;
    const lo = bin(f0 - 200), hi = bin(f1 + 200), b0 = bin(f0), b1 = bin(f1);
    let run = 0, sa = 0, sb = 0;
    const flush = (k) => { if (run >= 25 && Math.min(sa, sb) / (sa + sb) > 0.12) out.push({ from: ((k - run) * N) / R, to: (k * N) / R, f0, f1, baud }); run = 0; sa = 0; sb = 0; };
    for (let k = 0; k < fr; k++) {
      let t = 0, band = 0; for (let j = 1; j < M / 2; j++) { t += P[k][j]; if (j >= lo && j <= hi) band += P[k][j]; }
      if (t > 1e-9 && band / t > 0.75) { run++; sa += P[k][b0 - 1] + P[k][b0] + P[k][b0 + 1]; sb += P[k][b1 - 1] + P[k][b1] + P[k][b1 + 1]; } else if (run) flush(k);
    }
    if (run) flush(fr);
  }
  return out;
}

export function wholeAudioScan(bytes, chunkSec = 10) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const L = layout(b);
  if (!L) return { error: 'not a PCM WAV / AIFF' };
  if (L.format !== 1 && L.format !== 3) return { error: `sample format ${L.format} is not PCM` };
  const t0 = Date.now();
  const bps = Math.ceil(L.bits / 8), isFloat = L.format === 3, frames = Math.floor(L.len / L.block), CH = L.ch;
  const planes = isFloat ? [] : [0, 1, 2].filter((p) => p < L.bits - 1);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const read = (p) => {
    if (isFloat) return bps === 8 ? dv.getFloat64(p, L.le) : dv.getFloat32(p, L.le);
    if (bps === 1) return b[p] - 128;
    if (bps === 2) return dv.getInt16(p, L.le);
    if (bps === 3) { const v = L.le ? b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) : (b[p] << 16) | (b[p + 1] << 8) | b[p + 2]; return (v << 8) >> 8; }
    return dv.getInt32(p, L.le);
  };
  const scale = isFloat ? 1 : 2 ** (L.bits - 1);
  // Streams: each channel (c) and, for 2+ channels, the interleaved stream (c = -1); per bit plane.
  const streams = [];
  for (const pl of planes) { for (let c = 0; c < CH; c++) streams.push({ c, pl, label: `channel ${c + 1}` }); if (CH > 1) streams.push({ c: -1, pl, label: 'interleaved' }); }
  streams.forEach((s, k) => { s.k = k; });
  const F = finders(streams.length);
  const perCh = Array.from({ length: CH }, (_, c) => Int32Array.from(streams.filter((s) => s.c === c).map((s) => s.k)));
  const perChPl = Array.from({ length: CH }, (_, c) => Int32Array.from(streams.filter((s) => s.c === c).map((s) => s.pl)));
  const inter = Int32Array.from(streams.filter((s) => s.c === -1).map((s) => s.k));
  const interPl = Int32Array.from(streams.filter((s) => s.c === -1).map((s) => s.pl));
  const D = Math.max(1, Math.floor(L.rate / 11025)), drate = L.rate / D;

  const dtmf = [], morse = [], fsk = [], sstv = [];
  const chunk = Math.max(1, Math.floor(L.rate * chunkSec));
  // SSTV: Goertzel on 10 ms frames of the channel mix (tones on the 100 Hz grid are orthogonal); dominant tone per frame.
  const FR = Math.max(16, Math.round(L.rate / 100)), TONES = [1100, 1200, 1300, 1500, 1900, 2300];
  const coef = TONES.map((f) => 2 * Math.cos((2 * Math.PI * f) / L.rate));
  const g1 = new Float64Array(TONES.length), g2 = new Float64Array(TONES.length);
  let fe = 0, fn = 0; const dom = []; // per frame: index of dominant tone or -1
  const pushFrame = () => {
    let best = -1, bv = 0, sum = 0;
    for (let k = 0; k < TONES.length; k++) { const p = g1[k] * g1[k] + g2[k] * g2[k] - coef[k] * g1[k] * g2[k]; sum += p; if (p > bv) { bv = p; best = k; } g1[k] = 0; g2[k] = 0; }
    // the tone must carry most of the frame energy (Parseval: total = fe * FR / 2 for a pure tone)
    dom.push(fe > 1e-6 * FR && bv / (fe * FR / 2) > 0.45 && bv / sum > 0.6 ? best : -1);
    fe = 0; fn = 0;
  };
  const visScan = (baseFrame) => {
    // 1900 leader (300 ms = 30 frames), 1200 break, 1900 leader, 1200 start (3 frames), 8 bits 1100/1300 (3 each), 1200 stop.
    const T = (i) => dom[i];
    for (let i = 0; i + 80 < dom.length; i++) {
      if (T(i) !== 4) continue;
      let j = i; while (j < dom.length && T(j) === 4) j++;
      if (j - i < 15) { i = j; continue; }
      // Break, second leader and start bit (frames straddling two tones read as -1 and are passed over).
      let k = j; while (k < dom.length && k - j < 60 && (T(k) === 4 || T(k) === 1 || T(k) === -1)) k++;
      if (T(k) !== 0 && T(k) !== 2) { i = j; continue; }
      let last1 = k - 1; while (last1 > j && T(last1) === -1) last1--;
      let s = last1; while (s > j && T(s) === 1) s--;
      if (T(last1) !== 1 || last1 - s < 2) { i = j; continue; }
      // Bit n is centred 1.5 + 3n frames after the end of the start bit (frame and bit grids are not
      // aligned): the centre frame decides, its neighbours break a tie.
      const edge = (last1 + 1 + k) / 2, st = Math.round(edge); let code = 0, ok = true;
      for (let bit = 0; bit < 8; bit++) {
        const c = Math.floor(edge + 1.5 + 3 * bit);
        let v = T(c) === 0 ? 1 : T(c) === 2 ? 0 : -1;
        if (v < 0) { let one = 0, zero = 0; for (const q of [c - 1, c + 1]) { if (T(q) === 0) one++; else if (T(q) === 2) zero++; } v = one > zero ? 1 : zero > one ? 0 : -1; }
        if (v < 0) { ok = false; break; } if (v) code |= 1 << bit;
      }
      const par = [0, 1, 2, 3, 4, 5, 6].reduce((p, x) => p ^ ((code >> x) & 1), 0);
      if (ok && par === ((code >> 7) & 1) && (code & 0x7f)) { sstv.push({ sec: ((baseFrame + i) * FR) / L.rate, vis: code & 0x7f, why: 'VIS header with valid parity' }); i = st + 24; }
      else i = j;
    }
  };
  // Line sync (4.9-9 ms 1200 Hz pulses): 1200 Hz share on 5 ms sub-frames, rising edges, regular period 100-1200 ms.
  const FR2 = Math.max(16, Math.round(L.rate / 200)), c12 = 2 * Math.cos((2 * Math.PI * 1200) / L.rate);
  let h1 = 0, h2 = 0, he = 0, hn = 0; let syn = [];
  const syncScan = (f0) => {
    const starts = []; for (let i = 1; i < syn.length; i++) if (syn[i] && !syn[i - 1]) starts.push(i);
    syn = [];
    if (starts.length < 15) return;
    const d = []; for (let i = 1; i < starts.length; i++) d.push(starts[i] - starts[i - 1]);
    const sorted = [...d].sort((x, y) => x - y), med = sorted[sorted.length >> 1];
    if (med < 20 || med > 240) return;
    const share = d.filter((x) => Math.abs(x - med) <= 1).length / d.length;
    if (share > 0.7) sstv.push({ sec: (f0 + starts[0] * FR2) / L.rate, vis: null, why: `${starts.length} line-sync pulses every ${Math.round((med * FR2 * 1000) / L.rate)} ms` });
  };

  const report = (f) => { try { if (typeof globalThis.__stegProgress === 'function') globalThis.__stegProgress(f); } catch (e) { /* ignore */ } };
  let frameBase = 0;
  const overlap = Math.round(5 * L.rate), prevTail = new Array(CH).fill(null), lastDtmf = new Array(CH).fill(-1);
  const concat = (a, c) => { const o = new Float32Array(a.length + c.length); o.set(a); o.set(c, a.length); return o; };
  for (let f0 = 0; f0 < frames; f0 += chunk) {
    const n = Math.min(chunk, frames - f0);
    const pcm = Array.from({ length: CH }, () => new Float32Array(n));
    for (let i = 0; i < n; i++) {
      const fp = L.off + (f0 + i) * L.block;
      let mix = 0;
      for (let c = 0; c < CH; c++) {
        const v = read(fp + c * bps);
        const x = v / scale; pcm[c][i] = x; mix += x;
        if (planes.length) {
          const iv = v | 0;
          const ks = perCh[c], ps = perChPl[c]; for (let q = 0; q < ks.length; q++) F.push(ks[q], (iv >> ps[q]) & 1);
          for (let q = 0; q < inter.length; q++) F.push(inter[q], (iv >> interPl[q]) & 1);
        }
      }
      mix /= CH; fe += mix * mix;
      for (let k = 0; k < TONES.length; k++) { const s0 = mix + coef[k] * g1[k] - g2[k]; g2[k] = g1[k]; g1[k] = s0; }
      if (++fn === FR) pushFrame();
      { const s0 = mix + c12 * h1 - h2; h2 = h1; h1 = s0; he += mix * mix; if (++hn === FR2) { const pw = h1 * h1 + h2 * h2 - c12 * h1 * h2; syn.push(he > 1e-6 * FR2 && pw / (he * FR2 / 2) > 0.3 ? 1 : 0); h1 = h2 = he = 0; hn = 0; } }
    }
    const sec0 = f0 / L.rate;
    // Channels that carry the same signal (correlation > 0.98) are analysed once.
    const same = (a, c2) => { let ab = 0, aa = 0, bb = 0; for (let i = 0; i < a.length; i += 7) { ab += a[i] * c2[i]; aa += a[i] * a[i]; bb += c2[i] * c2[i]; } return aa && bb ? ab / Math.sqrt(aa * bb) > 0.98 : aa === bb; };
    for (let c = 0; c < CH; c++) {
      if (c > 0 && same(pcm[0], pcm[c])) { prevTail[c] = pcm[c].slice(Math.max(0, n - overlap)); continue; }
      const tag = CH > 1 ? ` (channel ${c + 1})` : '';
      // Tone detectors run on a ~11 kHz copy, and only when the chunk has a narrowband peak.
      // 5 s of the previous chunk are prepended so a burst crossing the boundary is seen whole.
      let x = prevTail[c] ? concat(prevTail[c], pcm[c]) : pcm[c];
      prevTail[c] = pcm[c].slice(Math.max(0, n - overlap));
      const xSec0 = sec0 - (x.length - n) / L.rate;
      const xo = x;
      if (D > 1) { const m = Math.floor(x.length / D), y = new Float32Array(m); for (let i = 0; i < m; i++) { let acc = 0; for (let q = 0; q < D; q++) acc += x[i * D + q]; y[i] = acc / D; } x = y; }
      if (!tonal(x, drate)) continue;
      const R = drate;
      try { const d = detectDtmf(x, R); for (const t of d.tones || []) if (xSec0 + t.start >= lastDtmf[c]) { dtmf.push({ key: t.key, sec: xSec0 + t.start, duration: t.duration, ch: c }); lastDtmf[c] = xSec0 + t.start + 0.01; } } catch (e) { /* skip */ }
      try { const m = decodeMorse(x, R); if (morsePlausible(m) && (FLAG_RE.test(m.text) || (() => { const d = dictionaryScore(m.text); return d.words >= 2 && d.ratio >= 0.5; })())) morse.push({ sec: xSec0 + ((m.characters && m.characters[0] && m.characters[0].start) || 0), text: m.text.slice(0, 200), wpm: m.wpm, where: tag }); } catch (e) { /* skip */ }
      // Modems: 5 s sub-windows (hop 2.5 s), so a short burst next to another signal is judged on its own.
      // Short modem bursts (>= 0.25 s): mark/space energy on 10 ms frames, then demodulate each burst at full rate.
      const doneBursts = [];
      for (const bz of burstFsk(x, R).filter((z) => z.to - z.from <= 8).slice(0, 8)) {
        if (doneBursts.some((d) => bz.from < d.to && bz.to > d.from)) continue;
        const a = Math.max(0, Math.floor((bz.from - 0.15) * L.rate)), e = Math.min(xo.length, Math.ceil((bz.to + 0.15) * L.rate));
        const seg = xo.subarray(a, e);
        for (const [mk, sp] of [[bz.f1, bz.f0], [bz.f0, bz.f1]]) {
          let r = null; try { r = demodFsk(seg, L.rate, { mark: mk, space: sp, baud: bz.baud }); } catch (err) { r = null; }
          const ok = r && modemPlausible(r);
          if (ok && ok.ok) { fsk.push({ sec: xSec0 + a / L.rate, mark: mk, space: sp, baud: bz.baud, text: (r.text || '').slice(0, 200), why: `${ok.why}; ${Math.round((bz.to - bz.from) * 1000)} ms burst`, where: tag }); doneBursts.push(bz); break; }
        }
      }
      // Longer transmissions on other tone pairs: one detection over the window.
      if (!doneBursts.length) {
        try {
          const d = detectFsk(x, R, { maxSeconds: 15 });
          if (d.kind === 'fsk') {
            let r = null, why = '';
            try { r = demodFsk(x, R, { mark: d.mark, space: d.space, baud: d.baud, auto: true }); const ok = modemPlausible(r); if (ok.ok) why = ok.why; else r = null; } catch (e) { r = null; }
            if (r) fsk.push({ sec: xSec0, mark: Math.round(d.mark), space: Math.round(d.space), baud: Math.round(d.baud), text: (r.text || '').slice(0, 200), why, where: tag });
          }
        } catch (e) { /* skip */ }
      }
    }
    visScan(frameBase); syncScan(f0);
    // keep a 2 s tail of frames so headers spanning chunks are seen once (scan restarts on the tail)
    const keep = Math.min(dom.length, 200);
    frameBase += dom.length - keep; dom.splice(0, dom.length - keep);
    report(Math.min(1, (f0 + n) / frames));
  }
  F.end();
  // Decode candidates from the stream definition (bit i of a stream -> sample position).
  const bitAt = (s, i) => {
    let frame, c;
    if (s.c >= 0) { frame = i; c = s.c; } else { frame = Math.floor(i / CH); c = i % CH; }
    if (frame >= frames) return 0;
    return ((read(L.off + frame * L.block + c * bps) | 0) >> s.pl) & 1;
  };
  const lsb = [];
  for (const s of streams) for (const cd of F.cands[s.k]) {
    if (lsb.length >= 20) break;
    let t = '';
    for (let k = 0; k < Math.min(cd.chars, 400); k++) { let byte = 0; for (let q = 0; q < 8; q++) { const bit = bitAt(s, cd.start + k * 8 + q); byte = cd.msb ? (byte << 1) | bit : byte | (bit << q); } t += String.fromCharCode(byte); }
    if (!textOk(t)) continue;
    // Random bits just before a message often read as printable too: start at the flag / first word.
    let cut = 0; const fm = /(flag|ctf|htb|thm)\{/i.exec(t); if (fm && fm.index > 0 && fm.index <= 2) cut = fm.index; else { const wm = /^[^A-Za-z0-9]{1,3}(?=[A-Za-z]{3})|^[^ ]{1,2}(?= [A-Za-z]{3})/.exec(t); if (wm) cut = wm[0].length; }
    if (cut) { t = t.slice(cut); cd.start += cut * 8; }
    if (lsb.some((h) => h.text === t.slice(0, 300))) continue;
    const frame = s.c >= 0 ? cd.start : Math.floor(cd.start / CH);
    lsb.push({ sample: frame, sec: frame / L.rate, plane: s.pl, stream: s.label, order: cd.msb ? 'MSB first' : 'LSB first', text: t.slice(0, 300) });
  }
  // DTMF digits only count as a regular sequence of 3+ tones close together (per channel).
  const seqs = [];
  for (let c = 0; c < CH; c++) {
    let cur = [];
    const flush = () => { if (cur.length >= 3 && dtmfPlausible({ tones: cur }).ok) seqs.push({ digits: cur.map((t) => t.key).join(''), sec: cur[0].sec, ch: c }); cur = []; };
    for (const t of dtmf.filter((x) => x.ch === c)) { if (cur.length && t.sec - cur[cur.length - 1].sec > 3) flush(); cur.push(t); }
    flush();
  }
  const uniq = (arr, key) => arr.filter((x, i) => arr.findIndex((y) => key(y) === key(x)) === i);
  return {
    seconds: frames / L.rate,
    ms: Date.now() - t0,
    coverage: `${CH} channel${CH === 1 ? '' : 's'}${CH > 1 ? ' + interleaved' : ''}, ${planes.length ? `bit planes 0-${planes[planes.length - 1]}` : 'no bit planes (float samples)'}, 8 alignments, both bit orders; DTMF, Morse, FSK per ${chunkSec} s chunk; SSTV VIS and line sync`,
    dtmf: uniq(seqs, (x) => `${x.digits}@${Math.round(x.sec)}`),
    morse: uniq(morse, (x) => x.text),
    // overlapping sub-windows see the same burst: keep the longest decode per burst (within 6 s)
    fsk: fsk.reduce((acc, x) => { const j = acc.findIndex((y) => Math.abs(x.sec - y.sec) < 6 || y.text === x.text); if (j < 0) acc.push(x); else if (x.text.trim().length > acc[j].text.trim().length) acc[j] = x; return acc; }, []),
    sstv: (() => {
      const vis = sstv.filter((x) => x.vis != null), sync = sstv.filter((x) => x.vis == null).sort((a, c) => a.sec - c.sec), merged = [];
      for (const x of sync) { const m = merged[merged.length - 1]; if (m && x.sec - m.until <= chunkSec + 1) { m.until = x.sec + chunkSec; m.n += 1; } else merged.push({ ...x, until: x.sec + chunkSec, n: 1 }); }
      return [...uniq(vis, (x) => `${x.vis}@${Math.round(x.sec / 5)}`), ...merged.map((m) => ({ sec: m.sec, vis: null, why: `${m.why.replace(/^\d+ /, '')} for about ${Math.round(Math.min(frames / L.rate, m.until) - m.sec)} s` }))].sort((a, c) => a.sec - c.sec);
    })(),
    lsb,
  };
}
