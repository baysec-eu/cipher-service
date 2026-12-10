/**
 * Audio modem decoders: generic FSK / AFSK with presets (Bell 103, Bell 202,
 * V.21, V.23, RTTY / TDD Baudot, NOAA SAME, Caller ID, AX.25 / APRS, Kansas
 * City standard / CUTS), auto-detection of mark / space / baud, BPSK31
 * (PSK31 varicode), OOK / ASK slicing, line-code decoders (NRZ, NRZI,
 * Manchester, differential Manchester, PWM) and Feld Hell as an image.
 *
 * Preset values follow the public protocol definitions (common software-modem defaults
 * for mark / space where the protocol leaves them open, e.g. RTTY 1585 / 1415).
 */

import { dominantFrequencies, otsu, downmix, magSpectrum, nextPow2, peakFreq, progressor, lowpass, fmDemod, movingAverage } from './dsp.js';

// ---------------------------------------------------------------------------
// presets
// ---------------------------------------------------------------------------
export const MODEM_PRESETS = {
  bell103: { name: 'Bell 103 originate (300 baud)', mark: 1270, space: 1070, baud: 300, dataBits: 8, parity: 'none', stopBits: 1 },
  bell103ans: { name: 'Bell 103 answer (300 baud)', mark: 2225, space: 2025, baud: 300, dataBits: 8, parity: 'none', stopBits: 1 },
  bell202: { name: 'Bell 202 (1200 baud)', mark: 1200, space: 2200, baud: 1200, dataBits: 8, parity: 'none', stopBits: 1 },
  v21: { name: 'V.21 channel 1 (300 baud)', mark: 980, space: 1180, baud: 300, dataBits: 8, parity: 'none', stopBits: 1 },
  v21ans: { name: 'V.21 channel 2 (300 baud)', mark: 1650, space: 1850, baud: 300, dataBits: 8, parity: 'none', stopBits: 1 },
  v23: { name: 'V.23 forward (1200 baud)', mark: 1300, space: 2100, baud: 1200, dataBits: 8, parity: 'none', stopBits: 1 },
  v23back: { name: 'V.23 backward (75 baud)', mark: 390, space: 450, baud: 75, dataBits: 8, parity: 'none', stopBits: 1 },
  rtty: { name: 'RTTY 45.45 baud Baudot (tones found by shift)', mark: 2125, space: 2295, baud: 45.45, dataBits: 5, parity: 'none', stopBits: 1.5, code: 'baudot', autoTones: [170, 425, 850, 200] },
  rtty50: { name: 'RTTY 50 baud Baudot (tones found by shift)', mark: 2125, space: 2295, baud: 50, dataBits: 5, parity: 'none', stopBits: 1.5, code: 'baudot', autoTones: [170, 425, 850, 200] },
  tdd: { name: 'TTY / TDD 45.45 baud', mark: 1400, space: 1800, baud: 45.45, dataBits: 5, parity: 'none', stopBits: 2, code: 'baudot' },
  same: { name: 'NOAA SAME / EAS (520.83 baud)', mark: 2083 + 1 / 3, space: 1562.5, baud: 520 + 5 / 6, framing: 'sync', code: 'same' },
  callerid: { name: 'Caller ID (Bell 202 SDMF / MDMF)', mark: 1200, space: 2200, baud: 1200, dataBits: 8, parity: 'none', stopBits: 1, code: 'callerid' },
  ax25: { name: 'AX.25 / APRS (Bell 202, NRZI, HDLC)', mark: 1200, space: 2200, baud: 1200, framing: 'hdlc', code: 'ax25' },
  kcs: { name: 'Kansas City standard (300 baud)', mark: 2400, space: 1200, baud: 300, dataBits: 8, parity: 'none', stopBits: 2 },
  cuts: { name: 'CUTS (1200 baud)', mark: 2400, space: 1200, baud: 1200, dataBits: 8, parity: 'none', stopBits: 2 },
};

// ---------------------------------------------------------------------------
// FSK discriminator (bit-length matched filter per tone)
// ---------------------------------------------------------------------------
/**
 * Non-coherent FSK discriminator. For each tone the complex baseband is
 * integrated over one bit (boxcar matched filter). Output is decimated so
 * that one bit spans >= 16 samples.
 * Returns { d: Float32Array (+1 mark .. -1 space), e: Float32Array energy, rate, spb, dec }.
 */
export function fskDiscriminator(pcm, rate, mark, space, baud, opts = {}) {
  const W = Math.max(2, Math.round(rate / baud * (opts.window || 1)));
  const dec = Math.max(1, Math.floor(rate / baud / 16));
  const n = pcm.length;
  const m = Math.floor(n / dec);
  const d = new Float32Array(m), e = new Float32Array(m);
  const wm = 2 * Math.PI * mark / rate, ws = 2 * Math.PI * space / rate;
  const bufMr = new Float64Array(W), bufMi = new Float64Array(W), bufSr = new Float64Array(W), bufSi = new Float64Array(W);
  let mr = 0, mi = 0, sr = 0, si = 0;
  let cm = 1, sm = 0, cs = 1, ss = 0;
  const cwm = Math.cos(wm), swm = Math.sin(wm), cws = Math.cos(ws), sws = Math.sin(ws);
  const prog = progressor(opts.onProgress, n, 'fsk demod');
  const half = W >> 1;
  for (let t = 0; t < n + half; t++) {
    const x = t < n ? pcm[t] : 0;
    const k = t % W;
    const a = x * cm, b = -x * sm, c = x * cs, dd = -x * ss;
    mr += a - bufMr[k]; mi += b - bufMi[k]; sr += c - bufSr[k]; si += dd - bufSi[k];
    bufMr[k] = a; bufMi[k] = b; bufSr[k] = c; bufSi[k] = dd;
    let tt = cm * cwm - sm * swm; sm = cm * swm + sm * cwm; cm = tt;
    tt = cs * cws - ss * sws; ss = cs * sws + ss * cws; cs = tt;
    if ((t & 1023) === 1023) {
      let g = 1 / Math.hypot(cm, sm); cm *= g; sm *= g;
      g = 1 / Math.hypot(cs, ss); cs *= g; ss *= g;
      // re-sum to stop drift of the running sums
      mr = 0; mi = 0; sr = 0; si = 0;
      for (let j = 0; j < W; j++) { mr += bufMr[j]; mi += bufMi[j]; sr += bufSr[j]; si += bufSi[j]; }
      prog(t);
    }
    // the window ending at t is centred at t - half
    const c0 = t - half;
    if (c0 >= 0 && c0 % dec === 0) {
      const o = c0 / dec;
      if (o < m) {
        const M = Math.hypot(mr, mi), S = Math.hypot(sr, si);
        e[o] = (M + S) / W;
        d[o] = (M - S) / (M + S + 1e-12);
      }
    }
  }
  prog(n);
  return { d, e, rate: rate / dec, spb: rate / dec / baud, dec, W };
}

/** Carrier-present mask from the energy track (Otsu threshold over log energy). */
export function carrierMask(e, minLevel = 0) {
  const n = e.length;
  const le = new Float32Array(n);
  let mx = 0;
  for (let i = 0; i < n; i++) { if (e[i] > mx) mx = e[i]; }
  const floor = mx * 1e-4 + 1e-12;
  for (let i = 0; i < n; i++) le[i] = Math.log(e[i] + floor);
  let thr = otsu(le);
  // a signal that is on the whole time has no bimodal histogram: fall back to a level test
  const sorted = Float32Array.from(le).sort();
  const p10 = sorted[Math.floor(n * 0.1)], p90 = sorted[Math.floor(n * 0.9)];
  if (p90 - p10 < Math.log(4)) thr = Math.log(mx * 0.05 + floor);
  if (minLevel) thr = Math.max(thr, Math.log(minLevel + floor));
  const mask = new Uint8Array(n);
  for (let i = 0; i < n; i++) mask[i] = le[i] > thr ? 1 : 0;
  return mask;
}

// ---------------------------------------------------------------------------
// async (UART) framing
// ---------------------------------------------------------------------------
function bitMean(d, a, b) {
  a = Math.max(0, Math.floor(a)); b = Math.min(d.length, Math.ceil(b));
  if (b <= a) return 0;
  let s = 0;
  for (let i = a; i < b; i++) s += d[i];
  return s / (b - a);
}

/**
 * Async start/stop framing on a discriminator track.
 * opts: dataBits (8), parity ('none'|'even'|'odd'|'mark'|'space'), stopBits (1),
 * msbFirst (false), invert (false), mask (carrier mask).
 * Returns { frames: [{ t (s), value, bits, parityOk, stopOk, confidence }] }.
 */
export function uartFrames(d, rate, baud, opts = {}) {
  const spb = rate / baud;
  const nb = opts.dataBits || 8;
  const parity = opts.parity || 'none';
  const stop = opts.stopBits == null ? 1 : +opts.stopBits;
  const sign = opts.invert ? -1 : 1;
  const mask = opts.mask;
  const frames = [];
  const frameLen = (1 + nb + (parity !== 'none' ? 1 : 0)) * spb;
  const n = d.length;
  let t = 1;
  const maxFrames = opts.maxFrames || Infinity;
  while (t < n - frameLen && frames.length < maxFrames) {
    // falling edge mark -> space
    if (!(sign * d[t - 1] >= 0 && sign * d[t] < 0) || (mask && !mask[t])) { t++; continue; }
    const s0 = t;
    const start = sign * bitMean(d, s0 + spb * 0.2, s0 + spb * 0.8);
    if (start > -0.15) { t++; continue; }
    let v = 0, ones = 0, conf = Math.abs(start);
    const bits = [];
    // sign changes inside the central part of a bit: genuine FSK switches only at bit edges
    let glitches = 0;
    const cnt = (a, b) => { let g = 0; a = Math.max(1, Math.floor(a)); b = Math.min(n, Math.ceil(b)); for (let i = a; i < b; i++) if ((d[i] >= 0) !== (d[i - 1] >= 0)) g++; return g; };
    glitches += cnt(s0 + 0.25 * spb, s0 + 0.75 * spb);
    for (let k = 0; k < nb; k++) {
      glitches += cnt(s0 + (k + 1.25) * spb, s0 + (k + 1.75) * spb);
      const c = sign * bitMean(d, s0 + (k + 1.2) * spb, s0 + (k + 1.8) * spb);
      const bit = c > 0 ? 1 : 0;
      bits.push(bit); ones += bit; conf += Math.abs(c);
      if (opts.msbFirst) v = (v << 1) | bit; else v |= bit << k;
    }
    let pos = 1 + nb;
    let parityOk = true;
    if (parity !== 'none') {
      const c = sign * bitMean(d, s0 + (pos + 0.2) * spb, s0 + (pos + 0.8) * spb);
      const pb = c > 0 ? 1 : 0;
      conf += Math.abs(c);
      parityOk = parity === 'even' ? ((ones + pb) & 1) === 0 : parity === 'odd' ? ((ones + pb) & 1) === 1 : parity === 'mark' ? pb === 1 : pb === 0;
      pos++;
    }
    let stopOk = true;
    if (stop > 0) {
      const c = sign * bitMean(d, s0 + (pos + 0.2) * spb, s0 + (pos + Math.min(0.8, stop * 0.8)) * spb);
      stopOk = c > 0;
      conf += Math.abs(c);
    }
    frames.push({ t: s0 / rate, value: v, bits, parityOk, stopOk, glitches, confidence: conf / (nb + 2 + (parity !== 'none' ? 1 : 0)) });
    // resume searching inside the stop bit (allows slightly fast senders)
    t = Math.floor(s0 + (pos + (stop > 0 ? Math.min(stop, 1) * 0.5 : 0)) * spb);
    if (!stopOk) t = Math.floor(s0 + spb);
  }
  return { frames, spb };
}

// ---------------------------------------------------------------------------
// synchronous bit recovery (DPLL)
// ---------------------------------------------------------------------------
/**
 * Recover a synchronous bit stream from a discriminator track with a
 * transition-tracking DPLL and integrate-and-dump decisions.
 * Returns { bits: Uint8Array, times: Float64Array (bit centre, s), soft: Float32Array }.
 */
export function recoverBits(d, rate, baud, opts = {}) {
  const spb = rate / baud;
  const gain = opts.gain == null ? 0.2 : opts.gain;
  const mask = opts.mask;
  const sign = opts.invert ? -1 : 1;
  const bits = [], times = [], soft = [];
  let phase = 0, acc = 0, cnt = 0, active = false;
  for (let t = 1; t < d.length; t++) {
    if (mask && !mask[t]) { if (active) { active = false; acc = 0; cnt = 0; phase = 0; bits.push(2); times.push(t / rate); soft.push(0); } continue; }
    if (!active) { active = true; phase = 0; acc = 0; cnt = 0; }
    const v = sign * d[t];
    if ((d[t - 1] >= 0) !== (d[t] >= 0)) {
      // transition should fall on a bit boundary (phase 0 or spb)
      let err = phase > spb / 2 ? phase - spb : phase;
      phase -= err * gain;
    }
    acc += v; cnt++;
    phase += 1;
    if (phase >= spb) {
      phase -= spb;
      bits.push(acc > 0 ? 1 : 0);
      soft.push(cnt ? acc / cnt : 0);
      times.push((t - spb / 2) / rate);
      acc = 0; cnt = 0;
    }
  }
  return { bits: Uint8Array.from(bits), times: Float64Array.from(times), soft: Float32Array.from(soft) };
}

// ---------------------------------------------------------------------------
// Baudot / ITA2
// ---------------------------------------------------------------------------
const ITA2_LTRS = ['\0', 'E', '\n', 'A', ' ', 'S', 'I', 'U', '\r', 'D', 'R', 'J', 'N', 'F', 'C', 'K', 'T', 'Z', 'L', 'W', 'H', 'Y', 'P', 'Q', 'O', 'B', 'G', null, 'M', 'X', 'V', null];
const FIGS_US = ['\0', '3', '\n', '-', ' ', '\x07', '8', '7', '\r', '$', '4', "'", ',', '!', ':', '(', '5', '"', ')', '2', '#', '6', '0', '1', '9', '?', '&', null, '.', '/', ';', null];
const FIGS_ITA2 = ['\0', '3', '\n', '-', ' ', "'", '8', '7', '\r', '\x05', '4', '\x07', ',', '!', ':', '(', '5', '+', ')', '2', '£', '6', '0', '1', '9', '?', '&', null, '.', '/', '=', null];
/** Decode 5-bit Baudot codes (0..31). opts: figs 'us' | 'ita2', usos (true). */
export function baudotDecode(codes, opts = {}) {
  const figsTab = opts.figs === 'ita2' ? FIGS_ITA2 : FIGS_US;
  const usos = opts.usos !== false;
  let figs = false, out = '';
  for (const c of codes) {
    if (c === 0x1b) { figs = true; continue; }
    if (c === 0x1f) { figs = false; continue; }
    if (c === 0x04 && usos) figs = false;
    const ch = (figs ? figsTab : ITA2_LTRS)[c & 31];
    if (ch === '\0') continue;
    out += ch;
  }
  return out;
}
/** Encode text to Baudot codes with shifts (used for building test signals). */
export function baudotEncode(text, opts = {}) {
  const figsTab = opts.figs === 'ita2' ? FIGS_ITA2 : FIGS_US;
  const out = [0x1f];
  let figs = false;
  for (const ch0 of text.toUpperCase()) {
    const ch = ch0;
    let i = ITA2_LTRS.indexOf(ch);
    if (ch === ' ' || ch === '\n' || ch === '\r') { out.push(ITA2_LTRS.indexOf(ch)); if (ch === ' ' && opts.usos !== false) figs = false; continue; }
    if (i > 0) { if (figs) { out.push(0x1f); figs = false; } out.push(i); continue; }
    i = figsTab.indexOf(ch);
    if (i > 0) { if (!figs) { out.push(0x1b); figs = true; } out.push(i); }
  }
  return out;
}

// ---------------------------------------------------------------------------
// HDLC / AX.25
// ---------------------------------------------------------------------------
/** CRC-16/X-25 (AX.25 FCS): reflected 0x1021, init 0xFFFF, xorout 0xFFFF. */
export function crc16x25(bytes, start = 0, end = bytes.length) {
  let c = 0xffff;
  for (let i = start; i < end; i++) {
    c ^= bytes[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x8408 : c >>> 1;
  }
  return (c ^ 0xffff) & 0xffff;
}

/** NRZI decode: 0 = transition, 1 = no transition (HDLC convention). Value 2 resets. */
export function nrziDecode(bits, transitionIsZero = true) {
  const out = new Uint8Array(bits.length);
  let prev = 1;
  for (let i = 0; i < bits.length; i++) {
    if (bits[i] === 2) { out[i] = 2; prev = 1; continue; }
    const same = bits[i] === prev;
    out[i] = transitionIsZero ? (same ? 1 : 0) : (same ? 0 : 1);
    prev = bits[i];
  }
  return out;
}

/**
 * HDLC deframer: flags 0x7E, bit unstuffing, LSB-first bytes, FCS check.
 * Returns [{ bitIndex, bytes (without FCS), fcsOk, fcs, raw }].
 */
export function hdlcFrames(bits, opts = {}) {
  const frames = [];
  const minLen = opts.minLength || 4;
  let ones = 0, inFrame = false, fb = [], startIdx = 0;
  const emit = (endIdx) => {
    const nBytes = Math.floor(fb.length / 8);
    if (nBytes < minLen) return;
    const raw = new Uint8Array(nBytes);
    for (let i = 0; i < nBytes; i++) { let v = 0; for (let k = 0; k < 8; k++) v |= fb[i * 8 + k] << k; raw[i] = v; }
    const fcs = raw[nBytes - 2] | (raw[nBytes - 1] << 8);
    const calc = crc16x25(raw, 0, nBytes - 2);
    frames.push({ bitIndex: startIdx, endBit: endIdx, bytes: raw.subarray(0, nBytes - 2), fcs, fcsCalc: calc, fcsOk: fcs === calc, leftoverBits: fb.length % 8, raw });
  };
  for (let i = 0; i < bits.length; i++) {
    const b = bits[i];
    if (b === 2) { inFrame = false; ones = 0; fb = []; continue; }
    if (b === 1) {
      ones++;
      if (ones >= 7) { inFrame = false; fb = []; continue; } // abort / idle marks
      fb.push(1);
      continue;
    }
    if (ones === 6) {
      // closing / opening flag 01111110: drop its leading 0 and six 1s
      fb.length = Math.max(0, fb.length - 7);
      if (inFrame) emit(i);
      inFrame = true; fb = []; ones = 0; startIdx = i + 1;
      continue;
    }
    if (ones === 5) { ones = 0; continue; } // stuffed zero
    ones = 0;
    fb.push(0);
    if (fb.length > 8 * 4100) { inFrame = false; fb = []; }
  }
  return frames;
}

/** Parse an AX.25 frame body (without FCS). */
export function parseAx25(b) {
  const r = { addresses: [], warnings: [] };
  let o = 0;
  const call = (p) => {
    let s = '';
    for (let i = 0; i < 6; i++) s += String.fromCharCode(b[p + i] >> 1);
    return { call: s.trim(), ssid: (b[p + 6] >> 1) & 15, last: (b[p + 6] & 1) === 1, hBit: (b[p + 6] & 0x80) !== 0 };
  };
  while (o + 7 <= b.length) {
    const a = call(o);
    r.addresses.push(a);
    o += 7;
    if (a.last || r.addresses.length >= 10) break;
  }
  if (r.addresses.length < 2) { r.warnings.push('fewer than two address fields'); return r; }
  r.dest = r.addresses[0]; r.src = r.addresses[1]; r.path = r.addresses.slice(2);
  if (o >= b.length) return r;
  r.control = b[o++];
  const isI = (r.control & 1) === 0;
  const isUI = (r.control & 0xef) === 0x03;
  r.frameType = isI ? 'I' : (r.control & 3) === 1 ? 'S' : isUI ? 'UI' : 'U';
  if ((isI || isUI) && o < b.length) r.pid = b[o++];
  r.info = b.subarray(o);
  r.infoText = new TextDecoder('latin1').decode(r.info);
  const fmt = (a) => a.call + (a.ssid ? '-' + a.ssid : '');
  r.summary = `${fmt(r.src)}>${fmt(r.dest)}${r.path.map((p) => ',' + fmt(p) + (p.hBit ? '*' : '')).join('')}:${r.infoText}`;
  return r;
}

// ---------------------------------------------------------------------------
// SAME / EAS
// ---------------------------------------------------------------------------
/** Find SAME messages in a synchronous bit stream (bytes LSB first, 0xAB preamble). */
export function sameMessages(bits) {
  const out = [];
  const n = bits.length;
  const byteAt = (i) => { let v = 0; for (let k = 0; k < 8; k++) { const b = bits[i + k]; if (b > 1) return -1; v |= b << k; } return v; };
  let i = 0;
  while (i + 32 < n) {
    if (byteAt(i) === 0xab && byteAt(i + 8) === 0xab) {
      let p = i;
      while (p + 8 <= n && byteAt(p) === 0xab) p += 8;
      let s = '';
      while (p + 8 <= n) {
        const v = byteAt(p);
        if (v < 0x20 || v > 0x7e) break;
        s += String.fromCharCode(v); p += 8;
        if (s.length > 268) break;
      }
      if (s.length) out.push({ bitIndex: i, text: s, parsed: parseSame(s) });
      i = p;
    } else i++;
  }
  return out;
}

/** Parse a SAME header string ZCZC-ORG-EEE-PSSCCC...+TTTT-JJJHHMM-LLLLLLLL- or NNNN. */
export function parseSame(s) {
  if (/^NNNN/.test(s)) return { type: 'EOM' };
  const m = /^ZCZC-([A-Z]{3})-([A-Z0-9?]{3})-((?:\d{6}-?)+)\+(\d{4})-(\d{7})-([^-]{1,8})-?/.exec(s);
  if (!m) return { type: 'unparsed' };
  return { type: 'header', originator: m[1], event: m[2], locations: m[3].split('-').filter(Boolean), purge: m[4], issued: m[5], sender: m[6] };
}

// ---------------------------------------------------------------------------
// Caller ID
// ---------------------------------------------------------------------------
/** Parse Caller ID SDMF / MDMF messages out of a byte stream. */
export function parseCallerId(bytes) {
  const msgs = [];
  for (let i = 0; i + 3 < bytes.length; i++) {
    const type = bytes[i];
    if (type !== 0x80 && type !== 0x04 && type !== 0x82) continue;
    const len = bytes[i + 1];
    if (len < 2 || i + 2 + len >= bytes.length) continue;
    let sum = 0;
    for (let k = i; k <= i + 2 + len; k++) sum = (sum + bytes[k]) & 0xff;
    const ok = sum === 0;
    if (!ok) continue;
    const body = bytes.subarray(i + 2, i + 2 + len);
    const latin = (u) => new TextDecoder('latin1').decode(u);
    const m = { offset: i, type: type === 0x04 ? 'SDMF' : 'MDMF', length: len, checksumOk: ok, fields: [] };
    if (type === 0x04) {
      m.fields.push({ name: 'Date/time', value: latin(body.subarray(0, 8)) });
      m.fields.push({ name: 'Number', value: latin(body.subarray(8)) });
    } else {
      let p = 0;
      const names = { 1: 'Date/time', 2: 'Number', 3: 'Dialable DN', 4: 'Number absent reason', 7: 'Name', 8: 'Name absent reason', 0x11: 'Call type' };
      while (p + 2 <= body.length) {
        const t = body[p], l = body[p + 1];
        const v = body.subarray(p + 2, p + 2 + l);
        let val = latin(v);
        if ((t === 4 || t === 8) && l === 1) val = val === 'O' ? 'O (unavailable)' : val === 'P' ? 'P (private)' : val;
        m.fields.push({ name: names[t] || `param 0x${t.toString(16)}`, value: val });
        p += 2 + l;
      }
    }
    msgs.push(m);
    i += 2 + len;
  }
  return msgs;
}

// ---------------------------------------------------------------------------
// auto detection
// ---------------------------------------------------------------------------
const STD_BAUDS = [45.45, 50, 75, 100, 110, 150, 200, 300, 520.8333, 600, 1200, 2400, 4800];

/** Estimate the symbol rate from run lengths of a sign track. */
export function estimateBaud(d, rate, opts = {}) {
  const runs = [];
  let last = 0;
  for (let i = 1; i < d.length; i++) {
    if ((d[i] >= 0) !== (d[i - 1] >= 0)) { const r = i - last; if (r >= 2) runs.push(r); last = i; }
  }
  if (runs.length < 8) return null;
  const sorted = Float64Array.from(runs).sort();
  const p = sorted[Math.floor(sorted.length * 0.15)];
  // free estimate: mean of runs near the short-run cluster
  let s = 0, c = 0;
  for (const r of sorted) if (r < p * 1.5) { s += r; c++; }
  const T0 = s / c;
  const cands = [...STD_BAUDS.map((b) => rate / b), T0];
  let best = null;
  const scored = [];
  for (const T of cands) {
    if (T < 2) continue;
    let err = 0, used = 0;
    for (const r of runs) {
      const k = Math.round(r / T);
      if (k < 1) { err += 1; used++; continue; }
      if (k > 12) continue;
      err += Math.abs(r / T - k) / Math.sqrt(k);
      used++;
    }
    const score = used ? err / used : 9;
    // prefer standard rates when tied; penalise rates whose period exceeds the shortest runs
    const tooLong = sorted[Math.floor(sorted.length * 0.05)] < T * 0.6 ? 0.2 : 0;
    const total = score + tooLong;
    scored.push({ T, score: total, baud: rate / T });
    if (!best || total < best.score - 1e-9) best = { T, score: total, baud: rate / T };
  }
  // when several rates fit (multiples), the slowest one that still fits wins
  if (best) for (const c of scored) if (c.score <= best.score + 0.03 && c.T > best.T * 1.3) best = c;
  return best;
}

/**
 * Detect FSK parameters. Returns { mark, space, baud, kind ('fsk'|'ook'|'none'),
 * peaks, confidence, framing? }.
 */
/** Loudest window of at most maxSeconds (keeps long-file analysis fast). */
export function loudestWindow(pcm0, rate, maxSeconds = 30) {
  const maxN = Math.round(rate * maxSeconds);
  if (pcm0.length <= maxN) return pcm0;
  const B = Math.round(rate * 0.5), nb = Math.floor(pcm0.length / B);
  const e = new Float64Array(nb);
  for (let k = 0; k < nb; k++) { let s = 0; for (let i = k * B; i < (k + 1) * B; i++) s += pcm0[i] * pcm0[i]; e[k] = s; }
  const wb = Math.max(1, Math.floor(maxN / B));
  let acc = 0, best = -1, bi = 0;
  for (let k = 0; k < nb; k++) { acc += e[k]; if (k >= wb) acc -= e[k - wb]; if (acc > best) { best = acc; bi = Math.max(0, k - wb + 1); } }
  return pcm0.subarray(bi * B, Math.min(pcm0.length, bi * B + maxN));
}

function framingScore(pcm, rate, mark, space, baud, framings) {
  const dd = fskDiscriminator(pcm, rate, mark, space, baud);
  const mask = carrierMask(dd.e);
  let best = null;
  for (const inv of [false, true]) for (const fr of framings) {
    const r = uartFrames(dd.d, dd.rate, baud, { ...fr, invert: inv, mask, maxFrames: 3000 });
    const good = r.frames.filter((x) => x.stopOk && x.parityOk).length;
    const conf = r.frames.length ? r.frames.reduce((a, f) => a + f.confidence, 0) / r.frames.length : 0;
    const score = r.frames.length ? good / r.frames.length * Math.min(1, r.frames.length / 8) * Math.min(1, conf / 0.3) : 0;
    if (!best || score > best.score + 1e-9) best = { score, inv, framing: fr, frames: r.frames.length };
  }
  return best;
}

const COMMON_FRAMINGS = [{ dataBits: 8, stopBits: 1, parity: 'none' }, { dataBits: 7, stopBits: 1, parity: 'even' }, { dataBits: 5, stopBits: 1.5, parity: 'none' }];

/**
 * Search tone pairs at known shifts (and the preset pairs) and keep the pair,
 * polarity, baud and framing with the best stop-bit score. Used when the tones
 * are unknown (RTTY at any audio offset) or the spectrum is crowded (music).
 * opts: shifts (Hz), bauds, framings, pairs ([{ mark, space, baud }]), maxSeconds.
 * Returns { mark, space, baud, framing, score } or null.
 */
export function findTonePair(pcm0, rate, opts = {}) {
  const pcm = loudestWindow(pcm0, rate, opts.maxSeconds || 10);
  const framings = opts.framings || COMMON_FRAMINGS;
  const cands = [];
  const dom = dominantFrequencies(pcm, rate, { fLo: 100, fHi: Math.min(rate / 2 - 50, 5000), rel: 0.01 });
  const sp = dom.spectrum, N = dom.N, hz = rate / N;
  const sm = new Float64Array(sp.length);
  const hw = Math.max(1, Math.round(6 / hz));
  for (let k = 0; k < sp.length; k++) { let v = 0, c = 0; for (let j = -hw; j <= hw; j++) if (sp[k + j] !== undefined) { v += sp[k + j]; c++; } sm[k] = v / c; }
  let tot = 0; for (let k = Math.round(100 / hz); k < sp.length; k++) tot += sp[k];
  // share of the spectrum within +-25 Hz of a tone: a pair is only tried when both tones are present
  const share = (f) => { const k0 = Math.round(f / hz), w = Math.max(1, Math.round(25 / hz)); let e = 0; for (let k = k0 - w; k <= k0 + w; k++) e += sp[k] || 0; return e / (tot || 1); };
  for (const p of opts.pairs || []) if (Math.max(p.mark, p.space) < rate / 2 && share(p.mark) > 0.01 && share(p.space) > 0.01) cands.push({ lo: p.mark, hi: p.space, bauds: [p.baud] });
  if (opts.shifts && opts.shifts.length) {
    for (const sh of opts.shifts) {
      const ks = Math.round(sh / hz);
      const loK = Math.round(200 / hz), hiK = Math.min(sm.length - 1 - ks, Math.round(4500 / hz));
      const local = [];
      for (let k = loK; k <= hiK; k++) local.push([Math.min(sm[k], sm[k + ks]), k]);
      local.sort((a, b) => b[0] - a[0]);
      const picked = [];
      for (const [v, k] of local) { if (picked.length >= 2) break; if (share(k * hz) < 0.01 || share((k + ks) * hz) < 0.01) continue; if (picked.every((q) => Math.abs(q - k) * hz > 40)) picked.push(k); void v; }
      for (const k of picked) cands.push({ lo: k * hz, hi: (k + ks) * hz, bauds: opts.bauds || [45.45, 300, 1200] });
    }
  }
  let best = null;
  for (const c of cands) for (const bd of c.bauds) {
    if (Math.max(c.lo, c.hi) >= rate / 2) continue;
    const r = framingScore(pcm, rate, c.lo, c.hi, bd, framings);
    if (r && (!best || r.score > best.score + 1e-9)) best = { mark: r.inv ? c.hi : c.lo, space: r.inv ? c.lo : c.hi, baud: bd, framing: r.framing, score: r.score };
  }
  return best;
}

export function detectFsk(pcm0, rate, opts = {}) {
  const pcm = loudestWindow(pcm0, rate, opts.maxSeconds || 30);
  const dom = dominantFrequencies(pcm, rate, { fLo: opts.fLo || 50, fHi: Math.min(rate / 2 - 50, opts.fHi || 20000), rel: 0.01 });
  const peaks = dom.peaks.slice(0, 12);
  if (!peaks.length) return { kind: 'none', peaks };
  // occupied band: contiguous region around the strongest peak (smoothed spectrum
  // above 3 % of its maximum), widened to include a second strong peak
  const sp = dom.spectrum, N = dom.N;
  const sm = new Float64Array(sp.length);
  const hw = Math.max(1, Math.round(15 * N / rate));
  for (let k = 0; k < sp.length; k++) { let v = 0, c = 0; for (let j = -hw; j <= hw; j++) if (sp[k + j] !== undefined) { v += sp[k + j]; c++; } sm[k] = v / c; }
  const kp = Math.round(peaks[0].freq * N / rate);
  const lvl = sm[kp] * 0.03;
  let lo = kp, hi = kp;
  while (lo > 1 && sm[lo - 1] > lvl) lo--;
  while (hi < sm.length - 2 && sm[hi + 1] > lvl) hi++;
  for (const p of peaks.slice(1, 4)) {
    const k = Math.round(p.freq * N / rate);
    if (p.power > peaks[0].power * 0.1 && Math.abs(p.freq - peaks[0].freq) < 3000) { lo = Math.min(lo, k - hw); hi = Math.max(hi, k + hw); }
  }
  const fLo = lo * rate / N, fHi = hi * rate / N;
  const fc = (fLo + fHi) / 2, half = Math.max(100, (fHi - fLo) / 2 + 50);
  const fm = fmDemod(pcm, rate, fc, Math.min(half, rate / 2 - fc - 1, fc - 1 > 50 ? fc - 1 : half), 4);
  const f = movingAverage(fm.freq, Math.max(1, Math.round(rate * 0.0002)));
  const amp = new Float32Array(f.length);
  let amax = 0;
  for (let t = 0; t < f.length; t++) { amp[t] = Math.hypot(fm.i[t], fm.q[t]); if (amp[t] > amax) amax = amp[t]; }
  const athr = amax * 0.25;
  const binHz = 5;
  const h0 = Math.max(0, fLo - 200), nb = Math.ceil((fHi + 200 - h0) / binHz) + 1;
  const hist = new Float64Array(nb);
  for (let t = 0; t < f.length; t++) {
    if (amp[t] < athr) continue;
    const k = Math.round((f[t] - h0) / binHz);
    if (k >= 0 && k < nb) hist[k] += amp[t] * amp[t];
  }
  // smooth the histogram, pick the two strongest separated maxima
  const hs = new Float64Array(nb);
  for (let k = 0; k < nb; k++) { let v = 0; for (let j = -3; j <= 3; j++) v += hist[k + j] || 0; hs[k] = v; }
  const maxima = [];
  for (let k = 1; k < nb - 1; k++) if (hs[k] > hs[k - 1] && hs[k] >= hs[k + 1]) maxima.push({ freq: h0 + k * binHz, w: hs[k] });
  maxima.sort((x, y) => y.w - x.w);
  const m0 = maxima[0];
  // the second tone must be separated from the first by a clear valley
  const valleyOk = (a, c) => { const ka = Math.round((a.freq - h0) / binHz), kc = Math.round((c.freq - h0) / binHz); let mn = Infinity; for (let k = Math.min(ka, kc); k <= Math.max(ka, kc); k++) mn = Math.min(mn, hs[k]); return mn < 0.6 * Math.min(a.w, c.w); };
  const m1 = m0 && maxima.find((m) => Math.abs(m.freq - m0.freq) >= 40 && m.w > m0.w * 0.08 && valleyOk(m0, m));
  if (!m0) return { kind: 'none', peaks };
  if (!m1) return { kind: 'ook', tone: peaks[0].freq, peaks };
  const fa = Math.min(m0.freq, m1.freq), fb = Math.max(m0.freq, m1.freq);
  const mid = (fa + fb) / 2;
  const dtrack = new Float32Array(f.length);
  for (let t = 0; t < f.length; t++) dtrack[t] = amp[t] < athr ? 0 : f[t] - mid;
  const est = opts.baud ? { baud: opts.baud, score: 0 } : estimateBaud(dtrack.filter((v, t) => amp[t] >= athr), rate);
  const baud0 = est && est.baud <= 9600 ? est.baud : 300;
  // mark / space and baud ambiguity (half-bit runs from 1.5 stop bits): try both
  // polarities, common async framings and the half rate; keep the best stop-bit score
  const framings = opts.framings || [{ dataBits: 8, stopBits: 1 }, { dataBits: 7, stopBits: 1, parity: 'even' }, { dataBits: 5, stopBits: 1.5 }];
  let best = null;
  for (const bd of opts.baud ? [baud0] : [baud0, baud0 / 2]) {
    const dd = fskDiscriminator(pcm, rate, fa, fb, bd);
    const mask = carrierMask(dd.e);
    for (const inv of [false, true]) {
      for (const fr of framings) {
        const r = uartFrames(dd.d, dd.rate, bd, { ...fr, invert: inv, mask, maxFrames: 3000 });
        const good = r.frames.filter((x) => x.stopOk && x.parityOk).length;
        const score = r.frames.length ? good / r.frames.length * Math.min(1, r.frames.length / 8) : 0;
        if (!best || score > best.score + 0.02) best = { score, inv, fr, frames: r.frames.length, baud: bd };
      }
    }
  }
  const baud = best ? best.baud : baud0;
  const mark = best && best.inv ? fb : fa;
  const space = best && best.inv ? fa : fb;
  return { kind: 'fsk', mark, space, baud, baudScore: est ? est.score : null, framing: best ? best.fr : null, framingScore: best ? best.score : 0, peaks, band: [fLo, fHi] };
}

// ---------------------------------------------------------------------------
// top-level FSK decode
// ---------------------------------------------------------------------------
function resolveParams(rate, opts) {
  const pre = opts.preset && MODEM_PRESETS[opts.preset] ? MODEM_PRESETS[opts.preset] : null;
  const p = { ...(pre || {}) };
  for (const k of ['mark', 'space', 'baud', 'dataBits', 'parity', 'stopBits', 'msbFirst', 'invert', 'framing', 'code']) {
    if (opts[k] !== undefined && opts[k] !== null && opts[k] !== '' && !(typeof opts[k] === 'number' && !Number.isFinite(opts[k]))) p[k] = opts[k];
  }
  if (!p.dataBits) p.dataBits = 8;
  if (!p.parity) p.parity = 'none';
  if (p.stopBits == null) p.stopBits = 1;
  return { p, pre };
}

/**
 * Demodulate FSK / AFSK. opts: preset, mark, space, baud, dataBits, parity,
 * stopBits, msbFirst, invert, framing ('async'|'sync'|'hdlc'), code
 * ('bytes'|'baudot'|'same'|'callerid'|'ax25'), auto (detect missing values),
 * figs ('us'|'ita2'), usos, onProgress.
 * Returns { ok, params, frames?, bytes?, text?, bits?, ax25?, same?, callerId?, warnings }.
 */
export function demodFsk(pcm, rate, opts = {}) {
  const warnings = [];
  const { p } = resolveParams(rate, opts);
  let detected = null;
  const userFraming = opts.dataBits != null && opts.dataBits !== '' && Number.isFinite(+opts.dataBits);
  const pre = opts.preset && MODEM_PRESETS[opts.preset] ? MODEM_PRESETS[opts.preset] : null;
  if (pre && pre.autoTones && !(opts.mark > 0) && !(opts.space > 0)) {
    // RTTY: audio tones depend on the receiver offset; find the pair by shift
    const fr = [{ dataBits: p.dataBits, stopBits: p.stopBits, parity: p.parity }];
    const tp = findTonePair(pcm, rate, { shifts: pre.autoTones, bauds: [p.baud], framings: fr, pairs: [{ mark: pre.mark, space: pre.space, baud: pre.baud }] });
    if (tp && tp.score > 0.2) { p.mark = tp.mark; p.space = tp.space; detected = { kind: 'fsk', mark: tp.mark, space: tp.space, baud: tp.baud, framing: tp.framing, framingScore: tp.score, method: 'shift search' }; }
    else warnings.push(`no tone pair at shifts ${pre.autoTones.join('/')} Hz gave valid frames; using the preset tones ${pre.mark} / ${pre.space} Hz`);
  } else if (opts.auto || !p.mark || !p.space || !p.baud) {
    detected = detectFsk(pcm, rate, { baud: opts.baud || (opts.preset ? p.baud : undefined), framings: userFraming ? [{ dataBits: p.dataBits, stopBits: p.stopBits, parity: p.parity }] : undefined });
    if (detected.kind !== 'fsk' || detected.framingScore < 0.5) {
      // crowded spectrum or one dominant tone: try every preset pair and known shifts
      const pairs = Object.values(MODEM_PRESETS).filter((q) => q.mark && (!q.framing || q.framing === 'async')).map((q) => ({ mark: q.mark, space: q.space, baud: q.baud }));
      const tp = findTonePair(pcm, rate, { pairs, shifts: [170, 200, 425, 850, 1000], framings: userFraming ? [{ dataBits: p.dataBits, stopBits: p.stopBits, parity: p.parity }] : undefined });
      if (tp && tp.score > Math.max(0.3, detected.framingScore || 0)) detected = { kind: 'fsk', mark: tp.mark, space: tp.space, baud: tp.baud, framing: tp.framing, framingScore: tp.score, peaks: detected.peaks || [], method: 'preset / shift search' };
    }
    if (detected.kind !== 'fsk') {
      if (!p.mark || !p.space) return { ok: false, error: detected.kind === 'ook' ? `only one tone found (${detected.tone.toFixed(1)} Hz) and no known tone pair gave valid frames: looks like on-off keying, use the OOK slicer` : 'no tones found', detected, warnings };
    } else {
      if (!p.mark || opts.auto) p.mark = detected.mark;
      if (!p.space || opts.auto) p.space = detected.space;
      if (!p.baud || (opts.auto && !(opts.baud > 0))) p.baud = detected.baud;
      // use the detected framing unless the caller fixed it
      if (opts.auto && !userFraming && detected.framing) {
        p.dataBits = detected.framing.dataBits; p.stopBits = detected.framing.stopBits; p.parity = detected.framing.parity || 'none';
        if (p.dataBits === 5) p.code = 'baudot';
      }
    }
  }
  if (!(p.mark > 0 && p.space > 0 && p.baud > 0)) return { ok: false, error: 'mark, space and baud must be positive numbers', warnings };
  if (Math.max(p.mark, p.space) >= rate / 2) return { ok: false, error: `tone ${Math.max(p.mark, p.space)} Hz is above the Nyquist frequency (${rate / 2} Hz)`, warnings };
  const disc = fskDiscriminator(pcm, rate, p.mark, p.space, p.baud, { onProgress: opts.onProgress });
  const mask = carrierMask(disc.e);
  const res = { ok: true, params: { ...p }, detected, warnings, rate: disc.rate };
  const framing = p.framing || 'async';
  if (framing === 'async') {
    const uf = uartFrames(disc.d, disc.rate, p.baud, { dataBits: p.dataBits, parity: p.parity, stopBits: p.stopBits, msbFirst: p.msbFirst, invert: p.invert, mask });
    res.frames = uf.frames;
    const vals = uf.frames.map((f) => f.value);
    res.bytes = Uint8Array.from(vals.map((v) => v & 0xff));
    res.framingErrors = uf.frames.filter((f) => !f.stopOk).length;
    res.parityErrors = uf.frames.filter((f) => !f.parityOk).length;
    const nf = uf.frames.length;
    res.quality = { frames: nf, goodRatio: nf ? (nf - res.framingErrors - res.parityErrors) / nf : 0, meanConfidence: nf ? uf.frames.reduce((a, f) => a + f.confidence, 0) / nf : 0 };
    // variety of decoded values and use of both tones (a steady tone or a chord
    // yields 'frames' of one repeated value with the line sitting on one tone)
    const counts = new Map();
    for (const f of uf.frames) counts.set(f.value, (counts.get(f.value) || 0) + 1);
    let top = 0; for (const c of counts.values()) top = Math.max(top, c);
    let on = 0, sp = 0;
    for (let i = 0; i < disc.d.length; i++) if (mask[i]) { on++; if ((p.invert ? -disc.d[i] : disc.d[i]) < 0) sp++; }
    res.quality.distinct = counts.size;
    res.quality.topValueShare = nf ? top / nf : 1;
    res.quality.spaceShare = on ? sp / on : 0;
    res.quality.glitchRate = nf ? uf.frames.reduce((a, f) => a + f.glitches, 0) / (nf * (p.dataBits + 1)) : 1;
    res.quality.minConfidence = p.baud < 100 ? 0.5 : 0.25;
    res.quality.valid = nf >= 6 && res.quality.goodRatio >= 0.85 && res.quality.meanConfidence >= res.quality.minConfidence && counts.size >= 3 && res.quality.topValueShare <= 0.6 && res.quality.spaceShare >= 0.08 && res.quality.spaceShare <= 0.92 && res.quality.glitchRate <= 0.1;
    if (p.code === 'baudot' || p.dataBits === 5) res.text = baudotDecode(vals, { figs: opts.figs, usos: opts.usos });
    else res.text = new TextDecoder('latin1').decode(res.bytes);
    if (p.code === 'callerid') res.callerId = parseCallerId(res.bytes);
  } else {
    const rb = recoverBits(disc.d, disc.rate, p.baud, { mask, invert: p.invert });
    res.bits = rb.bits;
    res.bitTimes = rb.times;
    if (framing === 'hdlc' || p.code === 'ax25') {
      const nrzi = nrziDecode(rb.bits);
      const fr = hdlcFrames(nrzi);
      res.hdlc = fr;
      res.ax25 = fr.filter((f) => f.fcsOk || opts.keepBadFcs).map((f) => ({ ...parseAx25(f.bytes), fcsOk: f.fcsOk, time: rb.times[Math.min(rb.times.length - 1, f.bitIndex)] }));
      res.badFcs = fr.filter((f) => !f.fcsOk).length;
    } else if (p.code === 'same') {
      res.same = sameMessages(rb.bits);
    }
  }
  return res;
}

// ---------------------------------------------------------------------------
// PSK31
// ---------------------------------------------------------------------------
const VARICODE = '1010101011 1011011011 1011101101 1101110111 1011101011 1101011111 1011101111 1011111101 1011111111 11101111 11101 1101101111 1011011101 11111 1101110101 1110101011 1011110111 1011110101 1110101101 1110101111 1101011011 1101101011 1101101101 1101010111 1101111011 1101111101 1110110111 1101010101 1101011101 1110111011 1011111011 1101111111 1 111111111 101011111 111110101 111011011 1011010101 1010111011 101111111 11111011 11110111 101101111 111011111 1110101 110101 1010111 110101111 10110111 10111101 11101101 11111111 101110111 101011011 101101011 110101101 110101011 110110111 11110101 110111101 111101101 1010101 111010111 1010101111 1010111101 1111101 11101011 10101101 10110101 1110111 11011011 11111101 101010101 1111111 111111101 101111101 11010111 10111011 11011101 10101011 11010101 111011101 10101111 1101111 1101101 101010111 110110101 101011101 101110101 101111011 1010101101 111110111 111101111 111111011 1010111111 101101101 1011011111 1011 1011111 101111 101101 11 111101 1011011 101011 1101 111101011 10111111 11011 111011 1111 111 111111 110111111 10101 10111 101 110111 1111011 1101011 11011111 1011101 111010101 1010110111 110111011 1010110101 1011010111 1110110101'.split(' ');
const VARI_DEC = new Map(VARICODE.map((c, i) => [c, i]));
export const PSK31_VARICODE = VARICODE;

/** Decode a PSK31 bit stream (1 = no phase change, 0 = reversal) with varicode. */
export function varicodeDecode(bits) {
  let out = '', cur = '', zeros = 0, errors = 0, synced = false;
  for (const b of bits) {
    if (!synced) { if (b === 0) { zeros++; if (zeros >= 2) synced = true; } else zeros = 0; if (!synced) continue; cur = ''; continue; }
    if (b === 1) { cur += '1'; zeros = 0; continue; }
    zeros++;
    if (zeros === 1) { cur += '0'; continue; }
    if (zeros === 2) {
      const code = cur.slice(0, -1);
      if (code) { const c = VARI_DEC.get(code); if (c !== undefined) out += String.fromCharCode(c); else errors++; }
      cur = '';
    }
  }
  return { text: out, errors };
}

/** PSK31 carrier estimate via the squaring method (line at 2 fc). */
export function pskCarrier(pcm, rate, fLo = 200, fHi = 3500, detail = false) {
  const n = Math.min(pcm.length, rate * 30);
  const sq = new Float32Array(n);
  for (let i = 0; i < n; i++) sq[i] = pcm[i] * pcm[i];
  const N = nextPow2(Math.min(n, 1 << 20));
  const m = magSpectrum(sq, 0, Math.min(n, N), N);
  const pk = peakFreq(m, N, rate, 2 * fLo, Math.min(2 * fHi, rate / 2 - 1));
  if (!detail) return pk.freq / 2;
  // line strength against the local floor (median of +-60 Hz, excluding +-3 bins)
  const hz = rate / N, w = Math.round(60 / hz), loc = [];
  for (let k = pk.bin - w; k <= pk.bin + w; k++) if (Math.abs(k - pk.bin) > 3 && m[k] !== undefined) loc.push(m[k]);
  loc.sort((a, b) => a - b);
  return { freq: pk.freq / 2, lineSnrDb: 20 * Math.log10(pk.mag / (loc[loc.length >> 1] || 1e-30)) };
}

/**
 * BPSK31 decoder. opts: carrier (Hz, auto when absent), baud (31.25),
 * invert (swap 0/1). Returns { ok, carrier, text, bits, errors, warnings }.
 */
export function decodePsk31(pcm, rate, opts = {}) {
  const baud = opts.baud || 31.25;
  const pc = pskCarrier(pcm, rate, 200, 3500, true);
  const manual = opts.carrier > 0;
  const fc = manual ? +opts.carrier : pc.freq;
  if (!(fc > 0 && fc < rate / 2)) return { ok: false, error: 'could not find a PSK carrier' };
  const spb0 = rate / baud;
  // boxcar matched filter over one symbol on the complex baseband, decimated to 16 samples/symbol
  const dec = Math.max(1, Math.floor(spb0 / 16));
  const { i: I, q: Q } = downmix(pcm, fc, rate, baud * 1.5, 2);
  const m = Math.floor(pcm.length / dec);
  const zi = new Float32Array(m), zq = new Float32Array(m), amp = new Float32Array(m);
  const W = Math.round(spb0);
  let si = 0, sq = 0;
  const preI = new Float64Array(pcm.length + 1), preQ = new Float64Array(pcm.length + 1);
  for (let t = 0; t < pcm.length; t++) { si += I[t]; sq += Q[t]; preI[t + 1] = si; preQ[t + 1] = sq; }
  for (let o = 0; o < m; o++) {
    const c = o * dec, a = Math.max(0, c - (W >> 1)), b = Math.min(pcm.length, a + W);
    zi[o] = (preI[b] - preI[a]) / W; zq[o] = (preQ[b] - preQ[a]) / W;
    amp[o] = Math.hypot(zi[o], zq[o]);
  }
  const spb = spb0 / dec;
  // initial symbol phase: fold the amplitude (matched-filter output peaks mid-symbol)
  const bins = 32;
  const fold = new Float64Array(bins);
  for (let o = 0; o < m; o++) fold[Math.floor(((o % spb) / spb) * bins) % bins] += amp[o];
  let bk = 0;
  for (let k = 1; k < bins; k++) if (fold[k] > fold[bk]) bk = k;
  const mask = carrierMask(amp);
  const bits = [];
  let prevI = 0, prevQ = 0, have = false;
  // early-late gate keeps the sampling instant on the amplitude peak (tracks +-2 % rate errors)
  const d = Math.max(1, Math.round(spb / 4));
  const at = (x) => amp[Math.max(0, Math.min(m - 1, Math.round(x)))];
  let s = (bk + 0.5) / bins * spb;
  while (s < m) {
    const o = Math.round(s);
    if (o >= m) break;
    if (!mask[o]) { have = false; s += spb; continue; }
    const ci = zi[o], cq = zq[o];
    if (have) {
      const dot = ci * prevI + cq * prevQ;
      let bit = dot > 0 ? 1 : 0;
      if (opts.invert) bit ^= 1;
      bits.push(bit);
    }
    prevI = ci; prevQ = cq; have = true;
    const e = at(s - d), l = at(s + d);
    const err = (l - e) / (l + e + 1e-12);
    s += spb * (1 + 0.15 * err);
  }
  const vd = varicodeDecode(bits);
  const chars = vd.text.replace(/\s/g, '').length;
  const errRate = vd.errors / Math.max(1, chars + vd.errors);
  const warnings = [];
  const signature = pc.lineSnrDb >= 25 && chars >= 3 && errRate < 0.25;
  if (!signature && !manual && !opts.force) return { ok: false, error: `no PSK31 signature (carrier line ${pc.lineSnrDb.toFixed(1)} dB, need 25; ${chars} characters, ${(errRate * 100).toFixed(0)} % invalid varicode words, need < 25 %)`, carrier: fc, lineSnrDb: pc.lineSnrDb };
  if (!signature) warnings.push(`weak PSK31 signature (carrier line ${pc.lineSnrDb.toFixed(1)} dB, ${(errRate * 100).toFixed(0)} % invalid varicode words): the text may be noise`);
  return { ok: true, carrier: fc, baud, text: vd.text, errors: vd.errors, lineSnrDb: pc.lineSnrDb, bits: Uint8Array.from(bits), warnings };
}

/** Generate BPSK31 audio for text (raised-cosine reversals). Used for tests and challenge building. */
export function encodePsk31(text, rate = 8000, fc = 1000, opts = {}) {
  const baud = opts.baud || 31.25;
  const bits = [];
  for (let k = 0; k < (opts.preamble || 32); k++) bits.push(0);
  for (const ch of text) { const c = VARICODE[ch.charCodeAt(0) & 127]; for (const b of c) bits.push(+b); bits.push(0, 0); }
  for (let k = 0; k < (opts.postamble || 32); k++) bits.push(1);
  const spb = rate / baud;
  const out = new Float32Array(Math.ceil(bits.length * spb) + 1);
  let sign = 1;
  const signs = bits.map((b) => (b === 0 ? (sign = -sign) : sign));
  for (let n = 0; n < out.length; n++) {
    const t = n / spb, k = Math.min(signs.length - 1, Math.floor(t)), frac = t - k;
    const prev = k > 0 ? signs[k - 1] : signs[0], cur = signs[k];
    // raised-cosine amplitude transition across the symbol on a reversal
    const env = prev === cur ? cur : (prev + cur) / 2 + (prev - cur) / 2 * Math.cos(Math.PI * frac);
    out[n] = 0.7 * env * Math.sin(2 * Math.PI * fc * n / rate);
  }
  return out;
}

// ---------------------------------------------------------------------------
// OOK / ASK slicer and line codes
// ---------------------------------------------------------------------------
/**
 * Slice an on-off keyed signal into pulses. opts: tone (Hz, auto), bandwidth,
 * smoothMs. Returns { tone, threshold, segments: [{ on, start, dur }] (s), rate }.
 */
export function ookSlice(pcm, rate, opts = {}) {
  let tone = opts.tone > 0 ? +opts.tone : 0;
  if (!tone && !opts.broadband) {
    const dom = dominantFrequencies(pcm, rate, { fLo: 30, fHi: rate / 2 - 10 });
    tone = dom.peaks.length ? dom.peaks[0].freq : 0;
  }
  const smooth = (opts.smoothMs || 2) / 1000;
  const dec = Math.max(1, Math.floor(rate * smooth / 4));
  let env;
  if (tone) {
    const bw = opts.bandwidth || Math.max(50, Math.min(tone * 0.3, 1 / smooth));
    const { i, q } = downmix(pcm, tone, rate, bw, 4);
    env = new Float32Array(Math.floor(pcm.length / dec));
    for (let k = 0; k < env.length; k++) env[k] = Math.hypot(i[k * dec], q[k * dec]);
  } else {
    const r = new Float32Array(pcm.length);
    for (let k = 0; k < r.length; k++) r[k] = Math.abs(pcm[k]);
    const l = lowpass(r, 1 / smooth, rate, 2, true);
    env = new Float32Array(Math.floor(pcm.length / dec));
    for (let k = 0; k < env.length; k++) env[k] = l[k * dec];
  }
  const r2 = rate / dec;
  const thr = opts.threshold > 0 ? +opts.threshold : otsu(env);
  // hysteresis
  const hi = thr * 1.1, lo = thr * 0.9;
  const segments = [];
  let on = env[0] > thr, start = 0;
  for (let k = 1; k < env.length; k++) {
    const v = env[k];
    const nowOn = on ? v > lo : v > hi;
    if (nowOn !== on) { segments.push({ on, start: start / r2, dur: (k - start) / r2 }); on = nowOn; start = k; }
  }
  segments.push({ on, start: start / r2, dur: (env.length - start) / r2 });
  return { tone, threshold: thr, segments, rate: r2, env };
}

/** Turn OOK segments into NRZ bits at a bit time (s); estimates it when absent. */
export function segmentsToBits(segments, bitTime) {
  const inner = segments.slice(1, -1);
  if (!bitTime) {
    const durs = inner.map((s) => s.dur).sort((a, b) => a - b);
    if (!durs.length) return { bits: [], bitTime: 0 };
    const p = durs[Math.floor(durs.length * 0.1)];
    const near = durs.filter((d) => d < p * 1.5);
    bitTime = near.reduce((a, v) => a + v, 0) / near.length;
  }
  const bits = [];
  for (const s of inner) { const k = Math.max(1, Math.round(s.dur / bitTime)); for (let i = 0; i < k; i++) bits.push(s.on ? 1 : 0); }
  return { bits, bitTime };
}

/**
 * Line-code decoder on a bit array. code: 'nrz' | 'nrz-inverted' | 'nrzi' |
 * 'nrzi-s' | 'manchester' (IEEE 802.3: 01 = 1) | 'manchester-thomas' (10 = 1) |
 * 'diff-manchester' | 'pwm' (bits = pulses: each run of 1s, long = 1).
 * Returns { bits: number[], offset, errors, note }.
 */
export function lineDecode(bits, code) {
  const b = Array.from(bits, (v) => (v ? 1 : 0));
  if (code === 'nrz') return { bits: b, offset: 0, errors: 0 };
  if (code === 'nrz-inverted') return { bits: b.map((v) => 1 - v), offset: 0, errors: 0 };
  if (code === 'nrzi' || code === 'nrzi-s') {
    const out = [];
    for (let i = 1; i < b.length; i++) { const t = b[i] !== b[i - 1]; out.push(code === 'nrzi' ? (t ? 1 : 0) : (t ? 0 : 1)); }
    return { bits: out, offset: 0, errors: 0, note: code === 'nrzi' ? 'transition = 1 (NRZ-M)' : 'transition = 0 (NRZ-S / HDLC / USB)' };
  }
  if (code === 'manchester' || code === 'manchester-thomas' || code === 'diff-manchester') {
    let best = null;
    for (const off of [0, 1]) {
      const out = []; let errors = 0; let prev = b[off - 1] === undefined ? 0 : b[off - 1];
      for (let i = off; i + 1 < b.length; i += 2) {
        const a = b[i], c = b[i + 1];
        if (a === c) errors++;
        if (code === 'diff-manchester') out.push(a !== prev ? 0 : 1);
        else if (code === 'manchester') out.push(a === 0 && c === 1 ? 1 : 0);
        else out.push(a === 1 && c === 0 ? 1 : 0);
        prev = c;
      }
      if (!best || errors < best.errors) best = { bits: out, offset: off, errors };
    }
    best.note = code === 'manchester' ? 'IEEE 802.3 (low-high = 1)' : code === 'manchester-thomas' ? 'G.E. Thomas (high-low = 1)' : 'transition at bit start = 0';
    return best;
  }
  if (code === 'pwm') {
    const runs = [];
    let r = 0;
    for (const v of b) { if (v) r++; else if (r) { runs.push(r); r = 0; } }
    if (r) runs.push(r);
    if (!runs.length) return { bits: [], offset: 0, errors: 0 };
    const thr = otsu(Float32Array.from(runs));
    return { bits: runs.map((x) => (x > thr ? 1 : 0)), offset: 0, errors: 0, note: `pulse length threshold ${thr.toFixed(2)} bit times` };
  }
  return { bits: b, offset: 0, errors: 0, note: `unknown code "${code}", passed through` };
}

/** PWM from OOK segments directly: pulse widths split into short (0) / long (1). */
export function pwmFromSegments(segments, useGaps = false) {
  const durs = segments.slice(1, -1).filter((s) => s.on !== useGaps).map((s) => s.dur);
  if (!durs.length) return { bits: [], threshold: 0 };
  const thr = otsu(Float32Array.from(durs));
  return { bits: durs.map((d) => (d > thr ? 1 : 0)), threshold: thr };
}

// ---------------------------------------------------------------------------
// Feld Hell
// ---------------------------------------------------------------------------
/**
 * Feld Hell (122.5 baud, 14 pixels per column, 7 columns per character) as an
 * image: column height 14, printed twice. opts: tone (auto), baud (122.5).
 * Returns { width, height, rgba }.
 */
export function decodeHell(pcm, rate, opts = {}) {
  const baud = opts.baud || 122.5;
  const sl = ookSlice(pcm, rate, { tone: opts.tone, smoothMs: 1000 / baud / 2 });
  const env = sl.env, r2 = sl.rate;
  const pt = r2 / baud;
  const cols = Math.floor(env.length / (pt * 14));
  let mx = 0;
  for (const v of env) if (v > mx) mx = v;
  const H = 28, W = Math.max(1, cols);
  const rgba = new Uint8ClampedArray(W * H * 4);
  for (let c = 0; c < W; c++) {
    for (let r = 0; r < 14; r++) {
      const s = Math.floor((c * 14 + r) * pt), e = Math.floor((c * 14 + r + 1) * pt);
      let a = 0;
      for (let k = s; k < e; k++) a += env[k] || 0;
      const v = 255 - Math.min(255, Math.round(255 * a / Math.max(1, e - s) / (mx || 1)));
      for (const y of [13 - r, 27 - r]) {
        const o = (y * W + c) * 4;
        rgba[o] = rgba[o + 1] = rgba[o + 2] = v; rgba[o + 3] = 255;
      }
    }
  }
  return { width: W, height: H, rgba, tone: sl.tone };
}

// ---------------------------------------------------------------------------
// encoders for building test signals / challenges
// ---------------------------------------------------------------------------
/** Phase-continuous FSK for a bit array (1 = mark). */
export function encodeFskBits(bits, rate, mark, space, baud, amp = 0.7) {
  const spb = rate / baud;
  const out = new Float32Array(Math.ceil(bits.length * spb));
  let ph = 0, pos = 0, tAcc = 0;
  for (const b of bits) {
    tAcc += spb;
    const end = Math.round(tAcc);
    const w = 2 * Math.PI * (b ? mark : space) / rate;
    while (pos < end && pos < out.length) { out[pos++] = amp * Math.sin(ph); ph += w; }
  }
  return out;
}

/** UART frame bits for bytes. opts: dataBits, parity, stopBits, msbFirst, leadBits. */
export function uartBits(values, opts = {}) {
  const nb = opts.dataBits || 8, parity = opts.parity || 'none';
  const stop = opts.stopBits == null ? 1 : opts.stopBits;
  const bits = [];
  for (let k = 0; k < (opts.leadBits == null ? 20 : opts.leadBits); k++) bits.push(1);
  const stopSlots = Math.round(stop * 2); // half-bit resolution
  const half = [];
  for (const v of values) {
    const fb = [0];
    let ones = 0;
    for (let k = 0; k < nb; k++) { const bit = opts.msbFirst ? (v >> (nb - 1 - k)) & 1 : (v >> k) & 1; fb.push(bit); ones += bit; }
    if (parity !== 'none') fb.push(parity === 'even' ? ones & 1 : parity === 'odd' ? 1 - (ones & 1) : parity === 'mark' ? 1 : 0);
    for (const b of fb) half.push(b, b);
    for (let k = 0; k < stopSlots; k++) half.push(1);
  }
  for (let k = 0; k < 20; k++) half.push(1, 1);
  return { lead: bits, half };
}

/** FSK audio for bytes with async framing (supports 1.5 stop bits). */
export function encodeFskUart(values, rate, opts = {}) {
  const { lead, half } = uartBits(values, opts);
  const bits = [];
  for (const b of lead) bits.push(b, b);
  bits.push(...half);
  return encodeFskBits(bits, rate, opts.mark, opts.space, opts.baud * 2, opts.amplitude || 0.7);
}

