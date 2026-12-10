/**
 * Tone decoders: DTMF (all 16 keys, twist / relative-peak / duration checks,
 * timing), MF R1 (blue box) with 2600 Hz supervisory tone, 5-tone selcall
 * (CCIR, ZVEI1, EEA, EIA), Morse with automatic tone / WPM / Farnsworth
 * detection and per-character timing confidence, and a melody (pitch track ->
 * notes) analyser with note -> letter helpers.
 */

import { goertzel, downmix, otsu, dominantFrequencies, magSpectrum, hann, peakFreq, progressor, resample } from './dsp.js';

// ---------------------------------------------------------------------------
// generic dual / single tone frame analysis
// ---------------------------------------------------------------------------
// AC energy of a frame (DC removed, so an offset does not dilute the tone share)
function frameEnergy(x, s, n) {
  let e = 0, m = 0;
  const end = Math.min(x.length, s + n), c = Math.max(1, end - s);
  for (let i = s; i < end; i++) { e += x[i] * x[i]; m += x[i]; }
  m /= c;
  return Math.max(0, e / c - m * m);
}

const DTMF_LOW = [697, 770, 852, 941];
const DTMF_HIGH = [1209, 1336, 1477, 1633];
const DTMF_KEYS = ['123A', '456B', '789C', '*0#D'];

/**
 * DTMF detection. opts: frameMs (25.6), hopMs (frame/2), minToneMs (40),
 * minGapMs (30), twistDb (normal twist limit, row louder, 8), reverseTwistDb
 * (column louder, 8), relPeakDb (other tones in the group at least this much
 * weaker, 6), minLevelDb (relative to loudest frame, -45), onProgress.
 * Returns { digits: string, tones: [{ key, start, end, duration, low, high,
 * twistDb, levelDb }], rejected: [{ start, reason }], params }.
 */
export function detectDtmf(pcm, rate, opts = {}) {
  const N = Math.max(32, Math.round(rate * (opts.frameMs || 25.6) / 1000));
  const hop = Math.max(1, Math.round(opts.hopMs ? rate * opts.hopMs / 1000 : N / 2));
  const twist = opts.twistDb == null ? 8 : +opts.twistDb;
  const rtwist = opts.reverseTwistDb == null ? 8 : +opts.reverseTwistDb;
  const rel = 10 ** ((opts.relPeakDb == null ? 6 : +opts.relPeakDb) / 10);
  const minTone = (opts.minToneMs == null ? 40 : +opts.minToneMs) / 1000;
  const minGap = (opts.minGapMs == null ? 30 : +opts.minGapMs) / 1000;
  const nFrames = Math.max(0, Math.floor((pcm.length - N) / hop) + 1);
  let maxE = 0;
  const energies = new Float64Array(nFrames);
  for (let f = 0; f < nFrames; f++) { energies[f] = frameEnergy(pcm, f * hop, N); if (energies[f] > maxE) maxE = energies[f]; }
  const floorE = maxE * 10 ** ((opts.minLevelDb == null ? -45 : +opts.minLevelDb) / 10);
  const prog = progressor(opts.onProgress, nFrames, 'dtmf');
  const frameKeys = new Array(nFrames).fill(null);
  const info = new Array(nFrames);
  for (let f = 0; f < nFrames; f++) {
    if (f % 256 === 0) prog(f);
    const e = energies[f];
    if (e <= floorE || e === 0) continue;
    const s = f * hop;
    const lp = DTMF_LOW.map((fr) => goertzel(pcm, s, N, fr, rate));
    const hp = DTMF_HIGH.map((fr) => goertzel(pcm, s, N, fr, rate));
    let li = 0, hi = 0;
    for (let k = 1; k < 4; k++) { if (lp[k] > lp[li]) li = k; if (hp[k] > hp[hi]) hi = k; }
    const L = lp[li], H = hp[hi];
    // relative peak inside each group
    let okRel = true;
    for (let k = 0; k < 4; k++) { if (k !== li && lp[k] * rel > L) okRel = false; if (k !== hi && hp[k] * rel > H) okRel = false; }
    // tones must carry most of the frame energy (a sine of amplitude A gives power A^2, energy A^2 / 2)
    const frac = (L + H) / (2 * e);
    const tw = 10 * Math.log10(L / (H || 1e-30));
    let reason = '';
    if (!okRel) reason = 'other tone in group too strong';
    else if (frac < 0.5) reason = 'tones are a small part of the frame energy';
    else if (tw > twist) reason = `twist ${tw.toFixed(1)} dB (row louder) above ${twist}`;
    else if (-tw > rtwist) reason = `reverse twist ${(-tw).toFixed(1)} dB above ${rtwist}`;
    info[f] = { L, H, tw, reason, frac };
    if (!reason) frameKeys[f] = DTMF_KEYS[li][hi];
  }
  prog(nFrames);
  // debounce: runs of identical keys, bridging single-frame dropouts
  const tones = [], rejected = [];
  let f = 0;
  while (f < nFrames) {
    const k = frameKeys[f];
    if (!k) { f++; continue; }
    let g = f + 1, miss = 0, last = f;
    while (g < nFrames && (frameKeys[g] === k || (frameKeys[g] === null && miss < 1))) { if (frameKeys[g] === k) { last = g; miss = 0; } else miss++; g++; }
    const start = f * hop / rate, end = (last * hop + N) / rate;
    const dur = end - start;
    let tw = 0, lv = 0, c = 0;
    for (let j = f; j <= last; j++) if (info[j] && frameKeys[j] === k) { tw += info[j].tw; lv += energies[j]; c++; }
    const rec = { key: k, start, end, duration: dur, low: DTMF_LOW['123A456B789C*0#D'.indexOf(k) >> 2], high: DTMF_HIGH['123A456B789C*0#D'.indexOf(k) & 3], twistDb: tw / c, levelDb: 10 * Math.log10((lv / c) / (maxE || 1)) };
    if (dur + 1e-9 < minTone) rejected.push({ start, key: k, reason: `too short (${(dur * 1000).toFixed(0)} ms < ${minTone * 1000} ms)` });
    else if (tones.length && tones[tones.length - 1].key === k && start - tones[tones.length - 1].end < minGap) {
      const t = tones[tones.length - 1]; t.end = end; t.duration = t.end - t.start; // gap too short: same press
    } else tones.push(rec);
    f = last + 1;
  }
  return { digits: tones.map((t) => t.key).join(''), tones, rejected, params: { frame: N, hop, rate } };
}

// ---------------------------------------------------------------------------
// MF R1 / blue box
// ---------------------------------------------------------------------------
const MF_FREQS = [700, 900, 1100, 1300, 1500, 1700];
const MF_PAIRS = { '700+900': '1', '700+1100': '2', '900+1100': '3', '700+1300': '4', '900+1300': '5', '1100+1300': '6', '700+1500': '7', '900+1500': '8', '1100+1500': '9', '1300+1500': '0', '1100+1700': 'KP', '1500+1700': 'ST', '900+1700': 'STP', '1300+1700': 'ST2P', '700+1700': 'ST3P' };

/** Generic "two of N" + single-tone segmenter used by MF R1. */
function twoOfN(pcm, rate, freqs, opts) {
  const N = Math.max(32, Math.round(rate * (opts.frameMs || 20) / 1000));
  const hop = Math.max(1, Math.round(N / 2));
  const nFrames = Math.max(0, Math.floor((pcm.length - N) / hop) + 1);
  let maxE = 0;
  const en = new Float64Array(nFrames);
  for (let f = 0; f < nFrames; f++) { en[f] = frameEnergy(pcm, f * hop, N); maxE = Math.max(maxE, en[f]); }
  const floorE = maxE * 1e-4;
  const keys = new Array(nFrames).fill(null);
  for (let f = 0; f < nFrames; f++) {
    if (en[f] <= floorE) continue;
    const s = f * hop;
    const p = freqs.map((fr) => goertzel(pcm, s, N, fr, rate));
    const idx = p.map((v, i) => i).sort((a, b) => p[b] - p[a]);
    const a = idx[0], b = idx[1], c = idx[2];
    const sup = opts.single ? goertzel(pcm, s, N, opts.single, rate) : 0;
    if (opts.single && sup / (2 * en[f]) > 0.6) { keys[f] = `${opts.single} Hz`; continue; }
    if ((p[a] + p[b]) / (2 * en[f]) < 0.5 || p[c] * 4 > p[b] || p[a] > p[b] * 6.3) continue;
    const lo = Math.min(freqs[a], freqs[b]), hi = Math.max(freqs[a], freqs[b]);
    keys[f] = `${lo}+${hi}`;
  }
  const out = [];
  let f = 0;
  while (f < nFrames) {
    const k = keys[f];
    if (!k) { f++; continue; }
    let g = f;
    while (g + 1 < nFrames && keys[g + 1] === k) g++;
    const start = f * hop / rate, end = (g * hop + N) / rate;
    if (end - start >= (opts.minToneMs || 30) / 1000) out.push({ pair: k, start, end, duration: end - start });
    f = g + 1;
  }
  return out;
}

/** MF R1 decoder. Returns { digits, tones: [{ symbol, pair, start, end, duration }] }. */
export function detectMf(pcm, rate, opts = {}) {
  const segs = twoOfN(pcm, rate, MF_FREQS, { ...opts, single: 2600 });
  const tones = segs.map((s) => ({ ...s, symbol: s.pair === '2600 Hz' ? '2600' : (MF_PAIRS[s.pair] || '?') }));
  return { digits: tones.filter((t) => t.symbol !== '2600').map((t) => (t.symbol.length > 1 ? `[${t.symbol}]` : t.symbol)).join(''), tones };
}

// ---------------------------------------------------------------------------
// selcall (single tone sequences)
// ---------------------------------------------------------------------------
export const SELCALL_TABLES = {
  ccir: { name: 'CCIR', freqs: [1981, 1124, 1197, 1275, 1358, 1446, 1540, 1640, 1747, 1860, 2400, 930, 2247, 991, 2110, 1055], toneMs: 100 },
  zvei1: { name: 'ZVEI1', freqs: [2400, 1060, 1160, 1270, 1400, 1530, 1670, 1830, 2000, 2200, 2800, 810, 970, 885, 2600, 680], toneMs: 70 },
  eea: { name: 'EEA', freqs: [1981, 1124, 1197, 1275, 1358, 1446, 1540, 1640, 1747, 1860, 1055, 930, 2400, 991, 2110, 2247], toneMs: 40 },
  eia: { name: 'EIA', freqs: [600, 741, 882, 1023, 1164, 1305, 1446, 1587, 1728, 1869, 2151, 2433, 2010, 2292, 459, 1091], toneMs: 33 },
};

/**
 * Selcall decoder. opts: standard ('auto' | ccir | zvei1 | eea | eia).
 * The repeat tone (E) is expanded to the previous digit.
 * Returns { standard, sequence, raw, tones: [{ symbol, freq, start, duration }] }.
 */
export function detectSelcall(pcm0, rate0, opts = {}) {
  // work at 8 kHz (all tables are below 3 kHz), 20 ms frames every 10 ms for all
  // standards at once
  const rate = rate0 > 9000 ? 8000 : rate0;
  const pcm = rate !== rate0 ? resample(pcm0, rate0, rate) : pcm0;
  const stds = opts.standard && opts.standard !== 'auto' ? [opts.standard] : Object.keys(SELCALL_TABLES);
  const freqs = [...new Set(stds.flatMap((k) => (SELCALL_TABLES[k] ? SELCALL_TABLES[k].freqs : [])))];
  const N = Math.round(rate * 0.02), hop = Math.round(rate * 0.01);
  const nF = Math.max(0, Math.floor((pcm.length - N) / hop) + 1);
  const en = new Float64Array(nF);
  let maxE = 0;
  for (let f = 0; f < nF; f++) { en[f] = frameEnergy(pcm, f * hop, N); maxE = Math.max(maxE, en[f]); }
  const pw = new Float32Array(nF * freqs.length);
  for (let f = 0; f < nF; f++) {
    if (en[f] < maxE * 1e-3) continue;
    for (let j = 0; j < freqs.length; j++) pw[f * freqs.length + j] = goertzel(pcm, f * hop, N, freqs[j], rate) / (2 * en[f]);
  }
  let best = null;
  for (const sid of stds) {
    const tab = SELCALL_TABLES[sid];
    if (!tab) continue;
    const idx = tab.freqs.map((fr) => freqs.indexOf(fr));
    const sym = new Int8Array(nF).fill(-1);
    for (let f = 0; f < nF; f++) {
      let k = 0;
      for (let j = 1; j < 16; j++) if (pw[f * freqs.length + idx[j]] > pw[f * freqs.length + idx[k]]) k = j;
      if (pw[f * freqs.length + idx[k]] > 0.7) sym[f] = k;
    }
    // tone runs whose length matches the standard
    const runs = [];
    let f = 0;
    while (f < nF) {
      if (sym[f] < 0) { f++; continue; }
      let g = f;
      while (g + 1 < nF && sym[g + 1] === sym[f]) g++;
      const dur = ((g - f) * hop + N) / rate;
      runs.push({ k: sym[f], start: f * hop / rate, duration: dur, end: f * hop / rate + dur });
      f = g + 1;
    }
    // steady tone: power balance at f -+ 20 Hz must not drift from the start to the end of the run (a sweep does)
    const steady = (r) => {
      const fr = tab.freqs[r.k];
      const a = Math.round(r.start * rate), b = Math.max(a, Math.round(r.end * rate) - N);
      const bal = (pos) => Math.log((goertzel(pcm, pos, N, fr + 20, rate) + 1e-12) / (goertzel(pcm, pos, N, fr - 20, rate) + 1e-12));
      return Math.abs(bal(b) - bal(a)) < 1.0;
    };
    const fit = (r) => r.duration >= tab.toneMs * 0.6 / 1000 && r.duration <= tab.toneMs * 1.6 / 1000 + N / rate && steady(r);
    // bursts: consecutive fitting tones with gaps below one tone length
    const bursts = [];
    let cur = [];
    for (const r of runs) {
      if (fit(r) && (!cur.length || r.start - cur[cur.length - 1].end < tab.toneMs / 1000)) cur.push(r);
      else { if (cur.length) bursts.push(cur); cur = fit(r) ? [r] : []; }
    }
    if (cur.length) bursts.push(cur);
    const good = bursts.filter((bb) => bb.length >= 4 && bb.length <= 20);
    const tones = good.flat().map((r) => ({ symbol: '0123456789ABCDEF'[r.k], freq: tab.freqs[r.k], start: r.start, duration: r.duration }));
    const total = tones.length;
    if (total && (!best || total > best.total)) best = { standard: tab.name, id: sid, tones, total, bursts: good.length };
  }
  if (!best) return { standard: null, sequence: '', raw: '', tones: [] };
  const raw = best.tones.map((t) => t.symbol).join('');
  let seq = '';
  for (const t of best.tones) seq += t.symbol === 'E' && seq ? seq[seq.length - 1] : t.symbol;
  return { standard: best.standard, sequence: seq, raw, tones: best.tones, bursts: best.bursts };
}

// ---------------------------------------------------------------------------
// Morse
// ---------------------------------------------------------------------------
export const MORSE = {
  '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M',
  '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y', '--..': 'Z',
  '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
  '.-.-.-': '.', '--..--': ',', '..--..': '?', '.----.': "'", '-.-.--': '!', '-..-.': '/', '-.--.': '(', '-.--.-': ')', '.-...': '&', '---...': ':',
  '-.-.-.': ';', '-...-': '=', '.-.-.': '+', '-....-': '-', '..--.-': '_', '.-..-.': '"', '...-..-': '$', '.--.-.': '@',
  '.-.-': 'Ä', '---.': 'Ö', '..--': 'Ü', '----': 'CH', '..-..': 'É', '--.--': 'Ñ',
  '...-.-': '<SK>', '-.-.-': '<KA>', '...-.': '<SN>', '........': '<HH>', '...---...': '<SOS>',
};
export const MORSE_PROSIGNS = { '.-.-.': 'AR', '-...-': 'BT', '-.--.': 'KN', '.-...': 'AS', '...-.-': 'SK', '-.-.-': 'KA', '...-.': 'SN', '........': 'HH', '...---...': 'SOS' };

function twoMeansLog(vals) {
  // returns threshold splitting log-durations into two clusters
  const lv = vals.map((v) => Math.log(v));
  let lo = Math.min(...lv), hi = Math.max(...lv);
  if (hi - lo < 0.3) return null;
  let c1 = lo, c2 = hi;
  for (let it = 0; it < 30; it++) {
    let s1 = 0, n1 = 0, s2 = 0, n2 = 0;
    const t = (c1 + c2) / 2;
    for (const v of lv) { if (v < t) { s1 += v; n1++; } else { s2 += v; n2++; } }
    if (!n1 || !n2) break;
    c1 = s1 / n1; c2 = s2 / n2;
  }
  return Math.exp((c1 + c2) / 2);
}

/**
 * Morse decoder. opts: tone (Hz, auto), bandwidth (Hz, 100), wpm (force unit),
 * threshold (envelope level), onProgress.
 * Returns { text, tone, wpm, unitMs, farnsworthWpm, characters: [{ char, code,
 * start, confidence }], marks, warnings }.
 */
export function decodeMorse(pcm, rate, opts = {}) {
  const warnings = [];
  let tone = opts.tone > 0 ? +opts.tone : 0;
  if (!tone && !opts.broadband) {
    const dom = dominantFrequencies(pcm, rate, { fLo: 150, fHi: Math.min(rate / 2 - 20, 4000) });
    tone = dom.peaks.length ? dom.peaks[0].freq : 0;
  }
  const bw = opts.bandwidth || 100;
  const dec = Math.max(1, Math.floor(rate / 1000));
  let env;
  if (tone) {
    const { i, q } = downmix(pcm, tone, rate, bw, 4);
    env = new Float32Array(Math.floor(pcm.length / dec));
    for (let k = 0; k < env.length; k++) env[k] = Math.hypot(i[k * dec], q[k * dec]);
  } else {
    warnings.push('no tone found, using the broadband envelope');
    env = new Float32Array(Math.floor(pcm.length / dec));
    for (let k = 0; k < env.length; k++) { let m = 0; for (let j = 0; j < dec; j++) m = Math.max(m, Math.abs(pcm[k * dec + j])); env[k] = m; }
  }
  const r2 = rate / dec;
  const thr = opts.threshold > 0 ? +opts.threshold : otsu(env);
  const segs = [];
  let on = env[0] > thr, st = 0;
  for (let k = 1; k < env.length; k++) {
    const v = env[k];
    const now = on ? v > thr * 0.8 : v > thr * 1.2;
    if (now !== on) { segs.push({ on, start: st / r2, dur: (k - st) / r2 }); on = now; st = k; }
  }
  segs.push({ on, start: st / r2, dur: (env.length - st) / r2 });
  // merge glitches shorter than 4 ms
  const clean = [];
  for (const s of segs) {
    if (clean.length && s.dur < 0.004) { clean[clean.length - 1].dur += s.dur; continue; }
    if (clean.length && clean[clean.length - 1].on === s.on) { clean[clean.length - 1].dur += s.dur; continue; }
    clean.push({ ...s });
  }
  const marks = clean.filter((s) => s.on).map((s) => s.dur);
  if (!marks.length) return { text: '', tone, wpm: 0, characters: [], warnings: [...warnings, 'no keyed tone found'] };
  let unit, dahDit = null;
  if (opts.wpm > 0) unit = 1.2 / +opts.wpm;
  else {
    const t = twoMeansLog(marks);
    if (t) {
      const dits = marks.filter((m) => m < t), dahs = marks.filter((m) => m >= t);
      unit = (dits.reduce((a, v) => a + v, 0) + dahs.reduce((a, v) => a + v, 0) / 3) / (dits.length + dahs.length);
      const ratio = (dahs.reduce((a, v) => a + v, 0) / dahs.length) / (dits.reduce((a, v) => a + v, 0) / dits.length);
      dahDit = ratio;
      if (ratio < 2 || ratio > 4.5) warnings.push(`dah / dit ratio ${ratio.toFixed(2)} is unusual (3 expected)`);
    } else {
      // only one mark length: decide from the gaps
      const gaps = clean.filter((s) => !s.on).slice(1, -1).map((s) => s.dur).sort((a, b) => a - b);
      const g0 = gaps.length ? gaps[0] : marks[0];
      unit = marks[0] / g0 > 2 ? g0 : marks[0];
      warnings.push('all marks have the same length; unit taken from the shortest gap');
    }
  }
  // threshold bias shortens marks and stretches gaps equally: refine the unit from
  // mark + intra-character gap pairs (dit + gap = 2 units, dah + gap = 4 units)
  let bias = 0;
  if (!(opts.wpm > 0)) {
    let su = 0, cu = 0, sg = 0, cg = 0;
    for (let i = 0; i + 1 < clean.length; i++) {
      const m = clean[i], g = clean[i + 1];
      if (!m.on || g.on || i + 1 === clean.length - 1 || g.dur >= 2 * unit) continue;
      const ideal = m.dur / unit >= 2 ? 3 : 1;
      su += (m.dur + g.dur) / (ideal + 1); cu++;
      sg += g.dur; cg++;
    }
    if (cu >= 3) { unit = su / cu; bias = (sg / cg - unit) ; }
  }
  for (const s of clean) s.dur = s.on ? s.dur + bias : Math.max(0, s.dur - bias);
  const gapDurs = clean.filter((s, i) => !s.on && i > 0 && i < clean.length - 1).map((s) => s.dur);
  // letter vs word gaps: cluster gaps longer than 2 units
  const longG = gapDurs.filter((g) => g > 2 * unit);
  let wordThr = 5 * unit;
  if (longG.length >= 4) { const t = twoMeansLog(longG); if (t && t > 4 * unit) wordThr = t; }
  const letterGaps = longG.filter((g) => g < wordThr);
  const letterGapUnits = letterGaps.length ? letterGaps.reduce((a, v) => a + v, 0) / letterGaps.length / unit : 3;
  const characters = [];
  let code = '', cStart = null, conf = [], text = '';
  const flush = () => {
    if (!code) return;
    const ch = MORSE[code] || '?';
    const c = conf.reduce((a, v) => a + v, 0) / conf.length;
    characters.push({ char: ch, code, start: cStart, confidence: Math.round(c * 100) / 100, prosign: MORSE_PROSIGNS[code] || null });
    text += ch;
    code = ''; conf = []; cStart = null;
  };
  for (let i = 0; i < clean.length; i++) {
    const s = clean[i];
    if (s.on) {
      const u = s.dur / unit;
      const isDah = u >= 2;
      code += isDah ? '-' : '.';
      const ideal = isDah ? 3 : 1;
      conf.push(Math.max(0, 1 - Math.abs(u - ideal) / ideal));
      if (cStart == null) cStart = s.start;
    } else {
      if (i === 0 || i === clean.length - 1) continue;
      if (s.dur >= wordThr) { flush(); text += ' '; }
      else if (s.dur >= 2 * unit) flush();
    }
  }
  flush();
  const wpm = 1.2 / unit;
  let farnsworthWpm = null;
  if (letterGapUnits > 4.2) {
    // effective speed from PARIS timing with stretched gaps: 31 units of elements + 19 units of spacing
    const ta = letterGapUnits * unit / 3;
    farnsworthWpm = 60 / (31 * unit + 19 * ta);
  }
  // keyed-tone signature: enough marks, two mark lengths near 1:3, marks on the
  // unit grid, strong on / off contrast, plausible speed, few unknown codes
  const onLv = [], offLv = [];
  for (const sg of clean) { const a = Math.floor(sg.start * r2), b = Math.min(env.length, Math.floor((sg.start + sg.dur) * r2)); for (let k = a; k < b; k += 4) (sg.on ? onLv : offLv).push(env[k]); }
  const med = (a) => { if (!a.length) return 0; const c = Float32Array.from(a).sort(); return c[c.length >> 1]; };
  const contrast = med(onLv) / (med(offLv) + 1e-12);
  let onGrid = 0;
  for (const sg of clean) if (sg.on) { const u = sg.dur / unit, ideal = u >= 2 ? 3 : 1; if (Math.abs(u - ideal) / ideal < 0.5) onGrid++; }
  const gridFrac = onGrid / Math.max(1, marks.length);
  const unknown = characters.filter((c) => c.char === '?').length / Math.max(1, characters.length);
  const reasons = [];
  if (marks.length < 6) reasons.push(`${marks.length} marks (need 6)`);
  if (!(opts.wpm > 0) && (dahDit == null || dahDit < 2 || dahDit > 4.5)) reasons.push(dahDit == null ? 'one mark length only (no dit / dah pair)' : `dah / dit ratio ${dahDit.toFixed(2)} (need 2 .. 4.5)`);
  if (gridFrac < 0.8) reasons.push(`${Math.round(gridFrac * 100)} % of marks on the 1 / 3 unit grid (need 80 %)`);
  if (contrast < 4) reasons.push(`on / off contrast ${contrast.toFixed(1)}x (need 4x)`);
  if (wpm < 3 || wpm > 70) reasons.push(`${wpm.toFixed(1)} WPM outside 3 .. 70`);
  if (unknown > 0.2) reasons.push(`${Math.round(unknown * 100)} % unknown codes (need <= 20 %)`);
  const signature = { ok: reasons.length === 0, reasons, contrast: Math.min(9999, Math.round(contrast * 10) / 10), gridFraction: Math.round(gridFrac * 100) / 100, dahDitRatio: dahDit == null ? null : Math.round(dahDit * 100) / 100 };
  // characters below 0.4 timing confidence are left out of the text (kept in the list)
  const minConf = opts.minConfidence == null ? 0.4 : +opts.minConfidence;
  const ctext = characters.length ? rebuildText(clean, unit, wordThr, characters, minConf) : '';
  return { text: ctext.trim(), rawText: text.trim(), suppressed: characters.filter((c) => c.confidence < minConf).length, signature, tone, wpm: Math.round(wpm * 10) / 10, unitMs: Math.round(unit * 10000) / 10, farnsworthWpm: farnsworthWpm ? Math.round(farnsworthWpm * 10) / 10 : null, letterGapUnits: Math.round(letterGapUnits * 100) / 100, characters, marks: marks.length, threshold: thr, warnings };
}

function rebuildText(clean, unit, wordThr, characters, minConf) {
  // word boundaries: gaps >= wordThr between characters
  const gaps = clean.filter((g) => !g.on && g.dur >= wordThr).map((g) => g.start);
  let out = '', gi = 0;
  for (const c of characters) {
    while (gi < gaps.length && gaps[gi] < c.start) { if (out && !out.endsWith(' ')) out += ' '; gi++; }
    if (c.confidence >= minConf) out += c.char;
  }
  return out;
}

/** Morse audio generator (for tests and challenge building). opts: wpm, farnsworth, tone, rate, rampMs. */
export function encodeMorse(text, opts = {}) {
  const rate = opts.rate || 8000, wpm = opts.wpm || 20, tone = opts.tone || 700;
  const unit = 1.2 / wpm;
  const fw = opts.farnsworth && opts.farnsworth < wpm ? opts.farnsworth : null;
  const ta = fw ? (60 / fw - 31 * unit) / 19 : unit;
  const rev = {};
  for (const [k, v] of Object.entries(MORSE)) if (!(v in rev)) rev[v] = k;
  const segs = [[0, 0.3]];
  const words = text.toUpperCase().split(/\s+/).filter(Boolean);
  words.forEach((w, wi) => {
    [...w].forEach((ch, ci) => {
      const code = rev[ch];
      if (!code) return;
      [...code].forEach((el, ei) => { segs.push([1, el === '-' ? 3 * unit : unit]); if (ei < code.length - 1) segs.push([0, unit]); });
      if (ci < w.length - 1) segs.push([0, 3 * ta]);
    });
    if (wi < words.length - 1) segs.push([0, 7 * ta]);
  });
  segs.push([0, 0.3]);
  const total = segs.reduce((a, s) => a + s[1], 0);
  const out = new Float32Array(Math.ceil(total * rate));
  let t = 0;
  const ramp = (opts.rampMs == null ? 5 : opts.rampMs) / 1000 * rate;
  for (const [on, d] of segs) {
    const a = Math.round(t * rate), b = Math.round((t + d) * rate);
    if (on) for (let n = a; n < b && n < out.length; n++) {
      const r = Math.min(1, (n - a) / ramp, (b - n) / ramp);
      out[n] = 0.6 * r * Math.sin(2 * Math.PI * tone * n / rate);
    }
    t += d;
  }
  return out;
}

// ---------------------------------------------------------------------------
// melody / notes
// ---------------------------------------------------------------------------
const NOTE_NAMES = ['C', 'C#', 'D', 'D#', 'E', 'F', 'F#', 'G', 'G#', 'A', 'A#', 'B'];
/** Frequency -> { midi, name, octave, cents } (A4 = 440 Hz unless a4 given). */
export function freqToNote(f, a4 = 440) {
  if (!(f > 0)) return null;
  const m = 69 + 12 * Math.log2(f / a4);
  const midi = Math.round(m);
  return { midi, name: NOTE_NAMES[((midi % 12) + 12) % 12], octave: Math.floor(midi / 12) - 1, cents: Math.round((m - midi) * 100) };
}
export function noteToFreq(midi, a4 = 440) { return a4 * 2 ** ((midi - 69) / 12); }

/**
 * Pitch track -> note segments. opts: frameMs (40), hopMs (10), minNoteMs (60),
 * fLo (60), fHi (5000), a4 (440), maxCents (60, pitch steadiness).
 * Returns { notes: [{ start, duration, freq, midi, name, octave, cents, level }] }.
 */
export function detectNotes(pcm, rate, opts = {}) {
  const N = Math.max(64, Math.round(rate * (opts.frameMs || 40) / 1000));
  const hop = Math.max(1, Math.round(rate * (opts.hopMs || 20) / 1000));
  const NF = 1 << Math.ceil(Math.log2(N * 2));
  const w = hann(N);
  const nF = Math.max(0, Math.floor((pcm.length - N) / hop) + 1);
  const pitches = new Float64Array(nF), levels = new Float64Array(nF);
  let maxL = 0;
  const prog = progressor(opts.onProgress, nF, 'pitch');
  for (let f = 0; f < nF; f++) {
    const e = frameEnergy(pcm, f * hop, N);
    levels[f] = e;
    if (e > maxL) maxL = e;
  }
  for (let f = 0; f < nF; f++) {
    if (f % 128 === 0) prog(f);
    if (levels[f] < maxL * 1e-3) continue;
    const m = magSpectrum(pcm, f * hop, N, NF, w);
    const pk = peakFreq(m, NF, rate, opts.fLo || 60, Math.min(rate / 2 - 1, opts.fHi || 5000));
    pitches[f] = pk.freq;
  }
  prog(nF);
  const a4 = opts.a4 || 440;
  const maxC = opts.maxCents || 60;
  const notes = [];
  let f = 0;
  while (f < nF) {
    if (!pitches[f]) { f++; continue; }
    const m0 = 69 + 12 * Math.log2(pitches[f] / a4);
    let g = f;
    while (g + 1 < nF && pitches[g + 1] && Math.abs(69 + 12 * Math.log2(pitches[g + 1] / a4) - m0) * 100 < maxC) g++;
    const dur = (g - f) * hop / rate + N / rate;
    if (dur * 1000 >= (opts.minNoteMs || 60)) {
      const sl = Array.from(pitches.subarray(f, g + 1)).sort((a, b) => a - b);
      const fr = sl[sl.length >> 1];
      const nn = freqToNote(fr, a4);
      let lv = 0;
      for (let k = f; k <= g; k++) lv += levels[k];
      notes.push({ start: f * hop / rate, duration: dur, freq: Math.round(fr * 10) / 10, ...nn, level: Math.round(10 * Math.log10(lv / (g - f + 1) / maxL) * 10) / 10 });
    }
    f = g + 1;
  }
  return { notes };
}

/**
 * Map notes to letters. scheme: 'name' (note letter, sharps kept), 'name-nosharp',
 * 'midi' (numbers), 'midi-ascii' (MIDI number as a character code),
 * 'semitone-alpha' (semitones above the lowest note: 0 = A),
 * 'freq-ascii' (rounded Hz as a character code), 'freq-div10-ascii'.
 */
export function notesToText(notes, scheme = 'name') {
  if (!notes.length) return '';
  const lowest = Math.min(...notes.map((n) => n.midi));
  return notes.map((n) => {
    switch (scheme) {
      case 'name-nosharp': return n.name[0];
      case 'midi': return String(n.midi) + ' ';
      case 'midi-ascii': return String.fromCharCode(n.midi);
      case 'semitone-alpha': { const k = n.midi - lowest; return k < 26 ? String.fromCharCode(65 + k) : '?'; }
      case 'freq-ascii': return String.fromCharCode(Math.round(n.freq) & 0xffff);
      case 'freq-div10-ascii': return String.fromCharCode(Math.round(n.freq / 10));
      default: return n.name;
    }
  }).join(scheme === 'name' ? ' ' : '').trim();
}

/** Tone sequence synthesiser (pairs of [freq | [f1, f2], seconds]). */
export function synthTones(seq, rate = 8000, amp = 0.4, gap = 0) {
  let total = 0;
  for (const [, d] of seq) total += d + gap;
  const out = new Float32Array(Math.ceil(total * rate) + 1);
  let t = 0;
  for (const [f, d] of seq) {
    const a = Math.round(t * rate), b = Math.round((t + d) * rate);
    const fs = Array.isArray(f) ? f : [f];
    if (fs[0]) for (let n = a; n < b && n < out.length; n++) {
      let v = 0;
      for (const fr of fs) v += Math.sin(2 * Math.PI * fr * (n - a) / rate);
      out[n] = amp * v / fs.length;
    }
    t += d + gap;
  }
  return out;
}
