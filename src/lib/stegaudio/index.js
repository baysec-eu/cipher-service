/**
 * Audio and signal steganography decoders: catalogue operations (OPS / PARAMS)
 * and the structured API re-exported for the Steganography view.
 *
 * Operation input: WAV bytes as hex, base64, a data URL or an "SWAV1:" carrier
 * (MIDI / tracker / MP3 ops take those files; image ops take PNG / BMP / GIF /
 * SIMG1). Compressed audio (MP3, Ogg, FLAC ...) must be decoded to WAV first;
 * the UI does that with the browser's decoder.
 *
 * The PCM functions (decodeSstv, demodFsk, detectDtmf, decodeMorse,
 * echoAnalysis ...) are synchronous, take (Float32Array, sampleRate, opts) and
 * accept opts.onProgress(fraction, stage); run them in a Web Worker for long files.
 */

import { loadWav, parseWav, selectChannel, writeWav, encodeBytes, packBits, printable, describeWav, title, fmtTime, inputBytes } from './wav.js';
import { decodeSstv, encodeSstv, SSTV_MODES, sstvMode, sstvFrequencyTrack, findVis } from './sstv.js';
import { demodFsk, detectFsk, MODEM_PRESETS, fskDiscriminator, carrierMask, recoverBits, decodePsk31, ookSlice, segmentsToBits, pwmFromSegments, lineDecode, decodeHell } from './modem.js';
import { detectDtmf, detectMf, detectSelcall, SELCALL_TABLES, decodeMorse, detectNotes, notesToText } from './tones.js';
import { activitySegments, lsbBits, applyPrefix, lsbScan, stereoExtract, phaseCoding, echoAnalysis, spreadSpectrumDetect, parityBits, amplitudeBits, silenceIntervals, transformPcm, bandEnergy, demodCarrier, levelStats, spectrogramMatrix, spectrogramImage, imageToSpectrogramAudio } from './samples.js';
import { parseMidi, midiChannelData, parseTracker, deepSoundScan, mp3SideInfo, mp3BitStream } from './formats.js';
import { rawIntSamples } from './wav.js';
import { removeDc, dominantFrequencies } from './dsp.js';
import { encodeImageCarrier } from '../steganography/mediaOps.js';
import { loadImage, toRGBA, pngDataUrl } from '../stegpixel/imageDecode.js';
import { bytesToHex, bytesToBase64 } from '../binary/binUtils.js';
import { trimSet } from '../util/trimEnd.js';

export * from './wav.js';
export * from './dsp.js';
export * from './sstv.js';
export * from './modem.js';
export * from './tones.js';
export * from './samples.js';
export * from './formats.js';

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const err = (e) => `Error: ${e && e.message ? e.message : e}`;
const num = (v, d) => { const n = parseFloat(v); return Number.isFinite(n) ? n : d; };
const optNum = (v) => { if (v === '' || v == null) return undefined; const n = parseFloat(v); return Number.isFinite(n) ? n : undefined; };
const bool = (v) => v === true || v === 'true' || v === 1 || v === '1' || v === 'on';
const ms = (s) => `${(s * 1000).toFixed(1)} ms`;

function pcmOf(input, channel, raw = false, opts = {}) {
  const w = loadWav(input);
  if (!w.frames) throw new Error('WAV has no samples');
  if (!opts.allowSilent) {
    let pk = 0;
    for (const ch of w.channels) for (let i = 0; i < ch.length; i += 7) { const a = Math.abs(ch[i]); if (a > pk) pk = a; }
    if (pk < 1e-4) throw new Error(`audio is silent (peak ${pk === 0 ? 'digital zero' : (20 * Math.log10(pk)).toFixed(1) + ' dBFS'}); nothing to decode`);
  }
  if (raw) return { w, pcm: selectChannel(w.channels, channel || 'mix'), rate: w.sampleRate };
  return { w, pcm: removeDc(selectChannel(w.channels, channel || 'mix'), w.sampleRate), rate: w.sampleRate };
}

function bytesOut(bytes, fmt) {
  if (!fmt || fmt === 'auto') {
    let ok = bytes.length > 0;
    for (const c of bytes) if (!((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13)) { ok = false; break; }
    return ok ? new TextDecoder('latin1').decode(bytes) : bytesToHex(bytes);
  }
  return encodeBytes(bytes, fmt);
}

function imageOut(w, h, rgba, fmt) {
  const px = rgba instanceof Uint8Array ? rgba : new Uint8Array(rgba.buffer, rgba.byteOffset, rgba.length);
  if (fmt === 'png') return pngDataUrl(w, h, px);
  if (fmt === 'both') return encodeImageCarrier(w, h, px) + '\n' + pngDataUrl(w, h, px);
  return encodeImageCarrier(w, h, px);
}

function wavOut(channels, rate, fmt, bits = 16) {
  const bytes = writeWav(channels, rate, bits);
  if (fmt === 'carrier') return 'SWAV1:' + bytesToBase64(bytes);
  if (fmt === 'base64') return bytesToBase64(bytes);
  if (fmt === 'hex') return bytesToHex(bytes);
  return 'data:audio/wav;base64,' + bytesToBase64(bytes);
}

function hexdump(bytes) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const row = bytes.subarray(i, i + 16);
    lines.push(`${i.toString(16).padStart(8, '0')}  ${Array.from(row, (v) => v.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${printable(row).replace(/\n/g, '.')}`);
  }
  return lines.join('\n');
}

function bitsFromText(s) {
  const t = String(s || '').replace(/[^01]/g, '');
  return Uint8Array.from(t, (c) => (c === '1' ? 1 : 0));
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------
export function wavInspectReport(input) {
  try {
    const bytes = inputBytes(input);
    const w = parseWav(bytes);
    if (!w.ok) return err(w.error);
    w.bytes = bytes;
    const L = [title('Audio Stego Inspect'), describeWav(w), `Container: ${w.container}, sample encoding: ${w.sampleKind}, ${w.bytesPerSample} byte(s) per sample`];
    if (w.format.validBits) L.push(`Valid bits per sample: ${w.format.validBits}, channel mask 0x${(w.format.channelMask >>> 0).toString(16)}`);
    L.push('', 'Chunks:');
    for (const c of w.chunks) L.push(`  ${c.id.replace(/[^\x20-\x7e]/g, '.')}  @${c.offset}  ${c.size} bytes${c.size & 1 ? ' (odd)' : ''}${c.note ? '  ' + c.note : ''}`);
    if (w.trailing) L.push(`Trailing data: ${w.trailing.length} bytes at offset ${w.trailing.offset}: ${printable(bytes.subarray(w.trailing.offset, w.trailing.offset + 48)).replace(/\n/g, '.')}`);
    for (const x of w.warnings) L.push(`Warning: ${x}`);
    const st = levelStats(w);
    L.push('', 'Levels per channel:');
    for (const c of st.channels) {
      L.push(`  ch${c.channel}: DC ${c.dc.toFixed(5)}, RMS ${(20 * Math.log10(c.rms + 1e-12)).toFixed(1)} dBFS, peak ${(20 * Math.log10(c.peak + 1e-12)).toFixed(1)} dBFS, clipped ${c.clipped}, zeros ${c.zeros}${c.min != null ? `, range [${c.min}, ${c.max}], LSB ones ${(c.lsbOnesRatio * 100).toFixed(2)} %, distinct values ${c.distinctValues}, unused low bits ${c.unusedLowBits}` : ''}`);
    }
    if (st.stereoDifferentSamples != null) L.push(`  L != R in ${st.stereoDifferentSamples} samples${st.firstDifference >= 0 ? ` (first at ${st.firstDifference})` : ''}`);
    const mono = selectChannel(w.channels, 'mix');
    const be = bandEnergy(mono, w.sampleRate);
    L.push('', 'Band energy (share of total):');
    for (const b of be.bands) L.push(`  ${b.lo}-${b.hi} Hz: ${b.db} dB`);
    if (be.carriers.length) L.push(`Narrowband carriers above 15 kHz: ${be.carriers.map((c) => `${c.freq} Hz (SNR ${c.snrDb} dB)`).join(', ')}`);
    const ds = deepSoundScan(bytes);
    if (ds.found) L.push('', `DeepSound header at byte ${ds.offset}: mode ${ds.modeName}, encrypted ${ds.encrypted}${ds.hashLine ? `, hash ${ds.hashLine}` : ''}`);
    if (st.notes.length) { L.push('', 'Findings:'); for (const n of st.notes) L.push(`  - ${n}`); }
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function sstvDecodeReport(input, mode, slant, offsetMs, yuv, channel, imageFmt) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = decodeSstv(pcm, rate, { mode: mode || 'auto', slant: optNum(slant), offsetMs: num(offsetMs, 0), yuv: yuv || 'full' });
    if (!r.ok) return err(r.error);
    const L = [title('SSTV Decode'), `Mode: ${r.modeName} (${r.modeSource})${r.vis ? `, VIS ${r.vis.code} at ${fmtTime(r.vis.time)}${r.vis.parityOk ? '' : ' (parity error)'}` : ''}`,
      `Image: ${r.width}x${r.height}, ${r.rowsDecoded} rows decoded, start ${fmtTime(r.startTime)}, line ${(r.lineTime * 1000).toFixed(3)} ms, slant ${r.slantPpm} ppm, sync pulses ${r.syncInliers}/${r.syncPulses} on the line grid`];
    for (const x of r.warnings) L.push(`Warning: ${x}`);
    return L.join('\n') + '\n' + imageOut(r.width, r.height, r.rgba, imageFmt);
  } catch (e) { return err(e); }
}

export function sstvEncodeOp(input, mode, rate, wavFmt) {
  try {
    const img = loadImage(input);
    const rgba = toRGBA(img);
    const m = sstvMode(mode || 'm1');
    if (!m) return err(`unknown SSTV mode "${mode}"`);
    const r = Math.round(num(rate, 44100));
    const pcm = encodeSstv(rgba, img.width, img.height, m.id, r, { leadSilence: 0.25 });
    return wavOut([pcm], r, wavFmt);
  } catch (e) { return err(e); }
}

function fskReport(r, outFmt) {
  const p = r.params;
  const L = [title('FSK Decode'), `Mark ${p.mark.toFixed(2)} Hz, space ${p.space.toFixed(2)} Hz, ${p.baud.toFixed(3)} baud${p.framing && p.framing !== 'async' ? `, ${p.framing} framing` : `, ${p.dataBits}${(p.parity || 'none')[0].toUpperCase()}${p.stopBits}`}${p.msbFirst ? ', MSB first' : ''}${p.invert ? ', inverted' : ''}`];
  if (r.detected && r.detected.kind === 'fsk') L.push(`Auto-detected: mark ${r.detected.mark.toFixed(1)} / space ${r.detected.space.toFixed(1)} Hz, ${r.detected.baud.toFixed(2)} baud${r.detected.framing ? `, framing guess ${r.detected.framing.dataBits} data bits (score ${r.detected.framingScore.toFixed(2)})` : ''}`);
  if (r.frames) {
    const conf = r.frames.length ? r.frames.reduce((a, f) => a + f.confidence, 0) / r.frames.length : 0;
    L.push(`Frames: ${r.frames.length}, framing errors ${r.framingErrors}, parity errors ${r.parityErrors}, mean confidence ${conf.toFixed(2)}`);
    if (r.quality && !r.quality.valid) L.push('Warning: framing quality is low; the text below may be noise (wrong tones, baud or framing)');
    if (r.callerId && r.callerId.length) {
      L.push('', 'Caller ID:');
      for (const m of r.callerId) { L.push(`  ${m.type} message at byte ${m.offset}, checksum ok`); for (const f of m.fields) L.push(`    ${f.name}: ${f.value}`); }
    }
    L.push('', 'Text:', r.text.replace(/\r\n?/g, '\n'), '', 'Bytes:', bytesOut(r.bytes, outFmt === 'auto' ? 'hex' : outFmt));
  }
  if (r.ax25) {
    L.push(`HDLC frames: ${r.hdlc.length} (${r.badFcs} with bad FCS)`);
    for (const f of r.ax25) L.push(`  [${fmtTime(f.time)}] ${f.summary || '(no address)'}  type ${f.frameType}${f.pid != null ? ` PID 0x${f.pid.toString(16)}` : ''}`);
    for (const f of r.hdlc.filter((x) => !x.fcsOk)) L.push(`  bad FCS frame (${f.bytes.length} bytes): ${printable(f.bytes).replace(/\n/g, '.')}`);
  }
  if (r.same) {
    L.push(`SAME messages: ${r.same.length}`);
    for (const m of r.same) {
      L.push(`  ${m.text}`);
      const q = m.parsed;
      if (q.type === 'header') L.push(`    originator ${q.originator}, event ${q.event}, locations ${q.locations.join(' ')}, purge +${q.purge}, issued ${q.issued}, sender ${q.sender}`);
      else if (q.type === 'EOM') L.push('    end of message');
    }
  }
  for (const x of r.warnings) L.push(`Warning: ${x}`);
  return L.join('\n');
}

export function fskDecodeReport(input, preset, mark, space, baud, dataBits, parity, stopBits, bitOrder, invert, figs, channel, outFmt) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const pr = preset && preset !== 'custom' && preset !== 'auto' ? preset : undefined;
    const P = pr ? MODEM_PRESETS[pr] : null;
    if (pr && !P) return err(`unknown preset "${preset}"`);
    const opts = { preset: pr, auto: preset === 'auto', mark: optNum(mark), space: optNum(space), baud: optNum(baud), invert: bool(invert), msbFirst: bitOrder === 'msb', figs };
    if (!P || preset === 'auto') { opts.dataBits = optNum(dataBits); opts.parity = parity || undefined; opts.stopBits = optNum(stopBits); if (opts.dataBits === 5) opts.code = 'baudot'; }
    let r = demodFsk(pcm, rate, opts);
    if (preset === 'auto' && (!r.ok || (r.quality && !r.quality.valid))) {
      // mixed files: decode each active segment on its own
      const segs = activitySegments(pcm, rate);
      if (segs.length > 1) {
        const parts = [];
        for (const sg of segs) {
          const sub = pcm.subarray(Math.floor(sg.start * rate), Math.ceil(sg.end * rate));
          const q = demodFsk(sub, rate, opts);
          if (q.ok && q.quality && q.quality.valid) parts.push({ sg, q });
        }
        if (parts.length) {
          const L = [title('FSK Decode'), `${segs.length} active segments, FSK found in ${parts.length}:`];
          for (const { sg, q } of parts) {
            const pp = q.params;
            L.push('', `[${fmtTime(sg.start)} - ${fmtTime(sg.end)}] mark ${pp.mark.toFixed(1)} / space ${pp.space.toFixed(1)} Hz, ${pp.baud.toFixed(2)} baud, ${pp.dataBits}${(pp.parity || 'none')[0].toUpperCase()}${pp.stopBits}, ${q.frames.length} frames`, 'Text:', q.text.replace(/\r\n?/g, '\n'), 'Bytes:', bytesOut(q.bytes, outFmt === 'auto' ? 'hex' : outFmt));
          }
          return L.join('\n');
        }
      }
    }
    if (!r.ok) return err(r.error);
    if (preset === 'auto' && r.quality && !r.quality.valid) {
      const q = r.quality;
      return `${title('FSK Decode')}\nNo FSK signal with valid async framing found (best: ${q.frames} frames, ${(q.goodRatio * 100).toFixed(0)} % with valid stop / parity bits, mean confidence ${q.meanConfidence.toFixed(2)}; need >= 6 frames, >= 85 %, >= ${q.minConfidence}). Choose a preset or set mark / space / baud to force a decode.`;
    }
    return fskReport(r, outFmt);
  } catch (e) { return err(e); }
}

export function fskDetectReport(input, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const d = detectFsk(pcm, rate);
    const L = [title('FSK Parameter Detect'), `Spectral peaks: ${d.peaks.slice(0, 6).map((p) => p.freq.toFixed(1) + ' Hz').join(', ') || 'none'}`];
    if (d.kind === 'fsk') {
      L.push(`Kind: FSK`, `Mark: ${d.mark.toFixed(1)} Hz`, `Space: ${d.space.toFixed(1)} Hz`, `Shift: ${Math.abs(d.mark - d.space).toFixed(1)} Hz`, `Baud: ${d.baud.toFixed(2)}`);
      if (d.framing) L.push(`Framing guess: ${d.framing.dataBits} data bits, ${d.framing.parity || 'no'} parity, ${d.framing.stopBits} stop (score ${d.framingScore.toFixed(2)})`);
      let best = null;
      for (const [k, p] of Object.entries(MODEM_PRESETS)) {
        const e = Math.abs(p.mark - d.mark) + Math.abs(p.space - d.space) + Math.abs(p.baud - d.baud) * 2;
        if (!best || e < best.e) best = { k, e, p };
      }
      if (best && best.e < 150) L.push(`Closest preset: ${best.k} (${best.p.name})`);
    } else if (d.kind === 'ook') L.push(`Kind: single tone (on-off keying?) at ${d.tone.toFixed(1)} Hz`);
    else L.push('Kind: no tones found');
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function rawBitsOp(input, source, mark, space, baud, invert, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    if (source === 'ook') {
      const s = ookSlice(pcm, rate, {});
      const b = optNum(baud);
      const r = segmentsToBits(s.segments, b ? 1 / b : 0);
      return r.bits.map((v) => (bool(invert) ? 1 - v : v)).join('');
    }
    let m = optNum(mark), sp = optNum(space), bd = optNum(baud);
    if (!m || !sp || !bd) {
      const d = detectFsk(pcm, rate, { baud: bd });
      if (d.kind !== 'fsk') return err('could not detect two FSK tones; set mark, space and baud');
      m = m || d.mark; sp = sp || d.space; bd = bd || d.baud;
    }
    const disc = fskDiscriminator(pcm, rate, m, sp, bd);
    const rb = recoverBits(disc.d, disc.rate, bd, { mask: carrierMask(disc.e), invert: bool(invert) });
    let s = '';
    for (const b of rb.bits) s += b === 2 ? '\n' : b;
    return trimSet(s, '\n');
  } catch (e) { return err(e); }
}

export function lineDecodeOp(input, code, bitOrder, outFmt) {
  try {
    const bits = bitsFromText(input);
    if (!bits.length) return err('no 0/1 bits in the input; expected a bit string such as 0110...');
    const r = lineDecode(bits, code || 'manchester');
    const L = [title('Line Code Decode'), `Code: ${code || 'manchester'}${r.note ? ' - ' + r.note : ''}, alignment offset ${r.offset}, invalid symbols ${r.errors}`, `Bits (${r.bits.length}):`, r.bits.join('')];
    const by = packBits(r.bits, bitOrder !== 'lsb');
    if (by.length) L.push('', 'Bytes:', bytesOut(by, outFmt));
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function psk31Report(input, carrier, invert, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = decodePsk31(pcm, rate, { carrier: optNum(carrier), invert: bool(invert) });
    if (!r.ok) return err(r.error);
    return [title('PSK31 Decode'), `Carrier ${r.carrier.toFixed(2)} Hz, ${r.baud} baud, ${r.bits.length} symbols, ${r.errors} invalid varicode words`, '', r.text].join('\n');
  } catch (e) { return err(e); }
}

export function ookReport(input, tone, bitMs, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const s = ookSlice(pcm, rate, { tone: optNum(tone) });
    const b = optNum(bitMs);
    const nrz = segmentsToBits(s.segments, b ? b / 1000 : 0);
    const pwm = pwmFromSegments(s.segments);
    const L = [title('OOK / ASK Slicer'), `Tone ${s.tone ? s.tone.toFixed(1) + ' Hz' : 'broadband envelope'}, threshold ${s.threshold.toExponential(3)}, ${s.segments.length} segments`, `Bit time ${(nrz.bitTime * 1000).toFixed(3)} ms (${nrz.bitTime ? (1 / nrz.bitTime).toFixed(2) : '?'} baud)`, '', 'NRZ bits:', nrz.bits.join(''), '', `PWM bits (pulse width threshold ${ms(pwm.threshold)}):`, pwm.bits.join(''), '', 'Segments (on/off, start, duration):'];
    for (const g of s.segments) L.push(`  ${g.on ? 'ON ' : 'off'} ${g.start.toFixed(4)} s  ${ms(g.dur)}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function hellReport(input, tone, imageFmt) {
  try {
    const { pcm, rate } = pcmOf(input, 'mix');
    const r = decodeHell(pcm, rate, { tone: optNum(tone) });
    return `${title('Feld Hell Decode')}\nTone ${r.tone ? r.tone.toFixed(1) + ' Hz' : 'broadband'}, ${r.width} columns (text is printed twice, read either half)\n` + imageOut(r.width, r.height, r.rgba, imageFmt);
  } catch (e) { return err(e); }
}

export function dtmfReport(input, twist, minTone, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = detectDtmf(pcm, rate, { twistDb: optNum(twist), reverseTwistDb: optNum(twist), minToneMs: optNum(minTone) });
    const L = [title('DTMF Decode'), `Digits: ${r.digits || '(none)'}`, `${r.tones.length} tones, ${r.rejected.length} rejected bursts, frame ${r.params.frame} samples at ${rate} Hz`, ''];
    for (const t of r.tones) L.push(`  ${t.key}  ${fmtTime(t.start)}  ${ms(t.duration)}  ${t.low}+${t.high} Hz  twist ${t.twistDb.toFixed(1)} dB  level ${t.levelDb.toFixed(1)} dB`);
    for (const t of r.rejected) L.push(`  rejected ${t.key} at ${fmtTime(t.start)}: ${t.reason}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function mfReport(input, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = detectMf(pcm, rate);
    const L = [title('MF R1 Decode'), `Digits: ${r.digits || '(none)'}`, ''];
    for (const t of r.tones) L.push(`  ${t.symbol.padEnd(5)} ${t.pair.padEnd(10)} ${fmtTime(t.start)}  ${ms(t.duration)}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function selcallReport(input, std, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = detectSelcall(pcm, rate, { standard: std || 'auto' });
    const L = [title('Selcall Decode'), `Standard: ${r.standard || 'none matched'}`, `Sequence: ${r.sequence || '(none)'} (raw ${r.raw}, E = repeat)`, ''];
    for (const t of r.tones) L.push(`  ${t.symbol}  ${t.freq} Hz  ${fmtTime(t.start)}  ${ms(t.duration)}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function morseReport(input, tone, wpm, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = decodeMorse(pcm, rate, { tone: optNum(tone), wpm: optNum(wpm) });
    if (r.signature && !r.signature.ok && !(optNum(wpm) > 0)) return `${title('Morse Decode')}\nNo Morse signature found (${r.signature.reasons.join('; ')}). Set the WPM to force a decode.`;
    const L = [title('Morse Decode'), `Text: ${r.text || '(none)'}`, ...(r.suppressed ? [`${r.suppressed} low-confidence character(s) left out of the text (shown in the list)`] : []), `Tone ${r.tone ? r.tone.toFixed(1) + ' Hz' : 'broadband'}, ${r.wpm} WPM (unit ${r.unitMs} ms)${r.farnsworthWpm ? `, Farnsworth effective ${r.farnsworthWpm} WPM (letter gap ${r.letterGapUnits} units)` : ''}`];
    for (const x of r.warnings) L.push(`Warning: ${x}`);
    L.push('', 'Characters (time, code, confidence):');
    for (const c of r.characters) L.push(`  ${fmtTime(c.start)}  ${c.char.padEnd(6)} ${c.code.padEnd(9)} ${c.confidence.toFixed(2)}${c.prosign ? '  prosign ' + c.prosign : ''}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function notesReport(input, scheme, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = detectNotes(pcm, rate);
    const L = [title('Melody To Notes'), `${r.notes.length} notes`, `As ${scheme || 'name'}: ${notesToText(r.notes, scheme || 'name')}`, `Names: ${notesToText(r.notes, 'name')}`, `MIDI as text: ${notesToText(r.notes, 'midi-ascii').replace(/[^\x20-\x7e]/g, '.')}`, `Semitones above lowest (A = 0): ${notesToText(r.notes, 'semitone-alpha')}`, ''];
    for (const n of r.notes) L.push(`  ${fmtTime(n.start)}  ${ms(n.duration)}  ${n.freq} Hz  ${n.name}${n.octave} (MIDI ${n.midi}, ${n.cents >= 0 ? '+' : ''}${n.cents} cents)`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function lsbExtractOp(input, bits, channels, layout, groupOrder, bitOrder, prefix, offset, step, maxBytes, outFmt) {
  try {
    const w = loadWav(input);
    if (w.sampleKind !== 'int') return err(`LSB extraction needs integer PCM, this WAV is ${w.format.formatName}`);
    const b = lsbBits(w, { bits: Math.round(num(bits, 1)), channels: channels || 'all', layout: layout || 'sample', groupOrder: groupOrder || 'msb', offset: Math.round(num(offset, 0)), step: Math.round(num(step, 1)) });
    const mb = Math.round(num(maxBytes, 0));
    const r = applyPrefix(b, prefix || 'none', bitOrder || 'msb', mb > 0 ? mb : Infinity);
    const head = r.declared != null ? `(declared length ${r.declared}) ` : '';
    const warn = r.warnings.length ? r.warnings.map((x) => `[${x}] `).join('') : '';
    if (!head && !warn) return bytesOut(r.bytes, outFmt);
    return `${head}${warn}\n${bytesOut(r.bytes, outFmt)}`;
  } catch (e) { return err(e); }
}

export function lsbScanReport(input) {
  try {
    const w = loadWav(input);
    if (w.sampleKind !== 'int') return err(`LSB scan needs integer PCM, this WAV is ${w.format.formatName}`);
    const res = lsbScan(w);
    const best = res[0];
    const verdict = best && best.score >= 1.2 ? `readable candidate found (score ${best.score.toFixed(2)} >= 1.2)` : `nothing readable (best score ${best ? best.score.toFixed(2) : 0}, threshold 1.2: text with varied characters or a known file / tool signature)`;
    const L = [title('Audio LSB Scan'), describeWav(w), `Verdict: ${verdict}`, `${res.length} layouts tried, best first:`, ''];
    for (const c of res.slice(0, 25)) {
      L.push(`score ${c.score.toFixed(2)}  bits=${c.opts.bits} channels=${c.opts.channels} layout=${c.opts.layout}${c.opts.offset ? ` offset=${c.opts.offset}` : ''} group=${c.opts.groupOrder} byte=${c.bitOrder} prefix=${c.prefix}${c.declared != null ? ` (len ${c.declared})` : ''}${c.magic ? `  [${c.magic}]` : ''}`);
      L.push(`    ${printable(c.preview).replace(/\n/g, '.')}`);
    }
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function stereoExtractOp(input, mode, wavFmt) {
  try {
    const w = loadWav(input);
    if (w.numChannels < 2) return err('input is mono; mid / side extraction needs a stereo WAV');
    const x = stereoExtract(w.channels, mode || 'side');
    let p = 0;
    for (const v of x) p = Math.max(p, Math.abs(v));
    const g = p > 0 && p < 0.25 ? 0.9 / p : 1;
    return wavOut([g === 1 ? x : x.map((v) => v * g)], w.sampleRate, wavFmt);
  } catch (e) { return err(e); }
}

export function phaseCodingReport(input, segment, channel, outFmt) {
  try {
    const { pcm } = pcmOf(input, channel || 'left', true);
    const r = phaseCoding(pcm, { segment: optNum(segment) });
    if (!r.found) return `${title('Phase Coding')}\nNo phase-coding signature found (${r.reason}).`;
    const L = [title('Phase Coding'), `Segment length ${r.segment} samples, bins ${r.startBin}..${r.startBin + r.bins - 1} (${r.bins} bits) sit at +-pi/2 (chance of a random run 1e${r.log10Chance.toFixed(1)}; same bins in segment 2: ${r.secondSegmentFraction == null ? 'n/a' : Math.round(r.secondSegmentFraction * 100) + ' %'})`, `Bits: ${r.bits.join('')}`, 'Bytes (from the first bin):', bytesOut(r.bytes, outFmt), 'Bytes (aligned to the last bin):', bytesOut(r.bytesFromEnd, outFmt)];
    if (r.candidates.length > 1) L.push('', 'Other candidates:', ...r.candidates.slice(1).map((c) => `  segment ${c.segment}, ${c.bins} bins from ${c.startBin}`));
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function echoReport(input, d0, d1, segment, channel, outFmt) {
  try {
    const { pcm, rate } = pcmOf(input, channel || 'left', true);
    const r = echoAnalysis(pcm, rate, { delay0Ms: optNum(d0), delay1Ms: optNum(d1), segment: optNum(segment) });
    const L = [title('Echo Hiding Analysis'), `Cepstral peaks (delay, prominence over median): ${r.peaks.map((p) => `${p.delayMs} ms x${p.prominence.toFixed(1)}`).join(', ') || 'none'}`];
    if (r.note) L.push(r.note);
    if (r.d0) L.push(`Kernels: 0 -> ${r.d0.ms.toFixed(3)} ms (${r.d0.samples} samples), 1 -> ${r.d1.ms.toFixed(3)} ms (${r.d1.samples} samples)`);
    if (r.segment && r.bits && !r.significant && !(optNum(d0) && optNum(d1) && optNum(segment))) L.push(`No echo-hiding signature found (${r.reasons.join('; ')}). Set both delays and the segment to force a decode.`);
    else if (r.segment && r.bits) L.push(`Segment ${r.segment} samples${r.segmentEstimated ? ' (estimated)' : ''}, ${r.bits.length} bits, segment-half agreement ${Math.round(r.halfAgreement * 100)} %, kernel correlation ${r.pairCorrelation ?? 'n/a'}${r.significant ? '' : ' (below the significance thresholds: may be noise)'}`, `Bits: ${r.bits.join('')}`, 'Bytes:', bytesOut(r.bytes, outFmt));
    for (const x of r.warnings) L.push(`Warning: ${x}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function spreadReport(input, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel, true);
    const r = spreadSpectrumDetect(pcm, rate);
    const L = [title('Spread Spectrum Detect'), `Verdict: ${r.verdict}`, `High-band residual RMS ${r.residualRms.toExponential(3)}`];
    if (r.peak) L.push(`Best whitened autocorrelation peak: lag ${r.peak.lag} samples, r ${r.peak.r}, sharpness ${r.peak.sharpness}, z ${r.peak.z}${r.peak.harmonic != null ? `, at 2x lag ${r.peak.harmonic} of the peak` : ''}`);
    L.push(`Note: ${r.note}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function parityReport(input, mode, region, channel, bitOrder, outFmt) {
  try {
    const w = loadWav(input);
    let bits, info;
    if (mode === 'amplitude') {
      const pcm = selectChannel(w.channels, channel || 'mix');
      const r = amplitudeBits(pcm, w.sampleRate, { blockMs: num(region, 10) });
      bits = r.bits; info = `amplitude coding, ${r.blockSamples}-sample blocks, RMS threshold ${r.threshold.toExponential(3)}`;
    } else {
      if (w.sampleKind !== 'int') return err('parity coding needs integer PCM');
      const ints = rawIntSamples(w, w.bytes);
      const ch = channel === 'right' ? 1 : 0;
      const rs = Math.max(1, Math.round(num(region, 8)));
      bits = parityBits(ints, rs, w.numChannels, Math.min(ch, w.numChannels - 1));
      info = `parity coding, XOR of sample LSBs over ${rs}-sample regions, channel ${Math.min(ch, w.numChannels - 1)}`;
    }
    return [title('Parity / Amplitude Decode'), info, `${bits.length} bits`, 'Bytes:', bytesOut(packBits(bits, bitOrder !== 'lsb'), outFmt), '', 'Bits:', Array.from(bits).join('')].join('\n');
  } catch (e) { return err(e); }
}

export function silenceReport(input, minMs, db, exactZero, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel, true, { allowSilent: true });
    let peak = 0;
    for (const v of pcm) peak = Math.max(peak, Math.abs(v));
    const r = silenceIntervals(pcm, rate, { minMs: num(minMs, 5), threshold: optNum(db) != null ? peak * 10 ** (num(db, -50) / 20) : undefined, exactZero: bool(exactZero) });
    const d = r.decodings;
    const L = [title('Silence Intervals'), `${r.gaps.length} gaps, ${r.sounds.length} sounds, threshold ${r.threshold.toExponential(3)}`];
    if (d.longShortBits) L.push(`Gap long/short bits: ${d.longShortBits}`, `Gap length parity bits: ${d.parityBits}`, `Gap lengths mod 256 as text: ${printable(d.samplesMod256).replace(/\n/g, '.')}`, `Gap lengths in ms as characters: ${d.msAsChars.replace(/[^\x20-\x7e]/g, '.')}`);
    if (d.soundLongShortBits) L.push(`Sound long/short bits: ${d.soundLongShortBits}`);
    L.push('', 'Gaps (start, samples, ms):');
    for (const g of r.gaps) L.push(`  ${fmtTime(g.start)}  ${g.samples}  ${g.ms}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function transformOp(input, kind, value, wavFmt) {
  try {
    const w = loadWav(input);
    const r = transformPcm(w.channels, w.sampleRate, kind || 'reverse', value);
    return wavOut(r.channels, r.rate, wavFmt);
  } catch (e) { return err(e); }
}

export function bandEnergyReport(input, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = bandEnergy(pcm, rate);
    const L = [title('High Band / Ultrasonic Scan'), `Sample rate ${rate} Hz (Nyquist ${rate / 2} Hz)`, '', 'Band energy (share of total):'];
    for (const b of r.bands) L.push(`  ${String(b.lo).padStart(6)}-${String(b.hi).padEnd(6)} Hz  ${b.db} dB`);
    L.push('', r.carriers.length ? 'Narrowband carriers above 15 kHz:' : 'No narrowband carrier above 15 kHz.');
    for (const c of r.carriers) L.push(`  ${c.freq} Hz  level ${c.db} dB  SNR ${c.snrDb} dB`);
    if (r.perSecondHigh.length) L.push('', `Energy above 16 kHz per second (dBFS): ${r.perSecondHigh.join(' ')}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function carrierDemodOp(input, fc, mode, bw, channel, wavFmt) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const r = demodCarrier(pcm, rate, { fc: optNum(fc), mode: mode || 'am', bandwidth: optNum(bw) });
    return wavOut([r.pcm], r.rate, wavFmt);
  } catch (e) { return err(e); }
}

export function spectrogramBandOp(input, fMin, fMax, fftSize, rangeDb, maxColumns, channel, imageFmt) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const mc = Math.round(num(maxColumns, 4096));
    const sp = spectrogramMatrix(pcm, rate, { fftSize: Math.round(num(fftSize, 2048)), fMin: num(fMin, 0), fMax: num(fMax, rate / 2), maxColumns: mc > 0 ? mc : 0 });
    if (!sp.frames) return err('audio shorter than one FFT frame');
    const im = spectrogramImage(sp, { rangeDb: num(rangeDb, 80) });
    im.decimation = sp.decimation;
    return `${title('Spectrogram Band')}\n${sp.frames} frames x ${sp.bins} bins, ${sp.freq(0).toFixed(1)}-${sp.freq(sp.bins - 1).toFixed(1)} Hz, hop ${sp.frameHop}, FFT ${sp.fftSize}\nImage ${im.width} x ${im.height}${im.decimation > 1 ? `, time decimated ${im.decimation}x by max-pooling (raise "Max columns" for full resolution)` : ''}\n` + imageOut(im.width, im.height, im.rgba, imageFmt);
  } catch (e) { return err(e); }
}

export function imageToSpectrogramOp(input, fMin, fMax, duration, rate, invert, logFreq, wavFmt) {
  try {
    const img = loadImage(input);
    const rgba = toRGBA(img);
    const r = imageToSpectrogramAudio(rgba, img.width, img.height, { fMin: num(fMin, 200), fMax: num(fMax, 20000), duration: optNum(duration), rate: Math.round(num(rate, 44100)), invert: bool(invert), logFreq: bool(logFreq) });
    return wavOut([r.pcm], r.rate, wavFmt);
  } catch (e) { return err(e); }
}

export function midiReport(input) {
  try {
    const m = parseMidi(inputBytes(input));
    if (!m.ok) return err(m.error);
    const L = [title('MIDI Analyse'), `Format ${m.format}, ${m.tracks.length} tracks, division ${m.division}${m.ticksPerQuarter ? ' ticks per quarter' : ' (SMPTE)'}, ${m.notes.length} notes`];
    for (const x of m.warnings) L.push(`Warning: ${x}`);
    L.push('', 'Tracks:');
    for (const t of m.tracks) L.push(`  ${t.index}: "${t.name}" ${t.events.length} events, ${t.bytes} bytes`);
    if (m.texts.length) { L.push('', 'Text / lyric / marker events:'); for (const t of m.texts) L.push(`  track ${t.track} tick ${t.tick} ${t.type}: ${t.text}`); }
    if (m.sysex.length) { L.push('', 'SysEx:'); for (const s of m.sysex) L.push(`  track ${s.track} tick ${s.tick} ${s.status.toString(16)}: ${bytesToHex(s.data)}  ${printable(s.data).replace(/\n/g, '.')}`); }
    if (m.seqSpecific.length) { L.push('', 'Sequencer-specific meta:'); for (const s of m.seqSpecific) L.push(`  track ${s.track} tick ${s.tick}: ${bytesToHex(s.data)}`); }
    if (m.programs.length) L.push('', `Program changes: ${m.programs.map((p) => `ch${p.channel}:${p.program}`).join(' ')}`, `  as text: ${midiChannelData(m, 'program').text}`);
    if (m.zeroVelocityOrphans.length) { L.push('', `Note events without an open note: ${m.zeroVelocityOrphans.length}`); for (const o of m.zeroVelocityOrphans) L.push(`  track ${o.track} ch${o.channel} note ${o.note} tick ${o.tick}: ${o.kind}`); }
    const vels = new Set(m.notes.map((n) => n.velocity));
    L.push('', 'Hidden-channel views:', `  velocity LSBs as text: ${midiChannelData(m, 'velocity-lsb').text}`, `  velocities as text: ${midiChannelData(m, 'velocity').text}`, `  note numbers as text: ${midiChannelData(m, 'note').text}`, `  duration LSBs as text: ${midiChannelData(m, 'duration-lsb').text}`, `  distinct velocities: ${[...vels].sort((a, b) => a - b).join(' ')}`);
    L.push('', 'Notes (track, channel, note, velocity, start s, duration s):');
    for (const n of m.notes) L.push(`  ${n.track} ch${n.channel} ${n.name.padEnd(4)} (${n.note}) vel ${n.velocity}  ${n.start.toFixed(3)}  ${n.duration == null ? 'unterminated' : n.duration.toFixed(3)}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function midiExtractOp(input, source, outFmt) {
  try {
    const m = parseMidi(inputBytes(input));
    if (!m.ok) return err(m.error);
    const r = midiChannelData(m, source || 'velocity-lsb');
    if (r.bits) return bytesOut(packBits(r.bits, true), outFmt);
    if (source === 'note-name') return r.text;
    return bytesOut(Uint8Array.from((r.values || []).map((v) => v & 255)), outFmt);
  } catch (e) { return err(e); }
}

export function trackerReport(input) {
  try {
    const r = parseTracker(inputBytes(input));
    if (!r.ok) return err(r.error);
    const L = [title('Tracker Module Analyse'), `Format: ${r.format}`, `Title: "${r.title}"`, `Channels: ${r.channels ?? '?'}, patterns: ${r.patternCount}, orders: ${r.orders.join(',')}`];
    if (r.unusedPatterns.length) L.push(`Patterns stored but never played: ${r.unusedPatterns.join(', ')}`);
    L.push('', 'Text fields (titles, sample / instrument names, messages):');
    for (const t of r.texts) L.push(`  ${t.kind}${t.index ? ' ' + t.index : ''}: ${t.text.replace(/\n/g, '\n      ')}`);
    const names = r.texts.filter((t) => t.kind === 'sample name' || t.kind === 'instrument name').map((t) => t.text).join('');
    if (names) L.push('', `Sample / instrument names joined: ${names}`);
    if (r.trailing) L.push('', `Data after the module end: ${r.trailing.length} bytes at ${r.trailing.offset}: ${r.trailing.preview}`);
    for (const x of r.warnings) L.push(`Warning: ${x}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

export function deepSoundReport(input) {
  try {
    const b = inputBytes(input);
    const r = deepSoundScan(b);
    if (!r.found) return `${title('DeepSound Detect')}\nNo DeepSound header found (scanned every byte offset for the "DSCF" nibble pattern).`;
    return [title('DeepSound Detect'), `Header at byte ${r.offset}`, `Mode: ${r.modeName} (${r.mode})`, `Encrypted: ${r.encrypted === 1 ? 'yes' : r.encrypted === 0 ? 'no' : 'unexpected value ' + r.encrypted}`, r.hashLine ? `Password hash line (dynamic_1529 format): ${r.hashLine}` : 'No hash line (not encrypted or unexpected mode)', `Header bytes: ${bytesToHex(r.header)}`, 'Note: only the header layout is known; payload extraction is not implemented.'].join('\n');
  } catch (e) { return err(e); }
}

export function mp3SideInfoOp(input, field, bitOrder, outFmt) {
  try {
    const b = inputBytes(input);
    const si = mp3SideInfo(b);
    if (!si.frames.length) return err('no MPEG Layer III frames found');
    const bits = mp3BitStream(b, si, field || 'part23-parity');
    const by = packBits(bits, bitOrder !== 'lsb');
    return [title('MP3 Side Info Bit Stream'), `${si.frames.length} frames, field ${field || 'part23-parity'}, ${bits.length} bits, bit reservoir check ${si.reservoir.violations ? si.reservoir.violations + ' violations' : 'consistent'}`, 'Bytes:', bytesOut(by, outFmt), '', 'Bits:', Array.from(bits).join('')].join('\n');
  } catch (e) { return err(e); }
}

// ---------------------------------------------------------------------------
// byte-in structured wrappers for the Steganography view (WAV bytes -> objects)
// ---------------------------------------------------------------------------
function wavFromBytes(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const w = parseWav(b);
  if (!w.ok) throw new Error(w.error);
  w.bytes = b;
  return w;
}
const monoOf = (w, ch) => removeDc(selectChannel(w.channels, ch || 'mix'), w.sampleRate);
export function sstvData(bytes, opts = {}) { const w = wavFromBytes(bytes); return decodeSstv(monoOf(w, opts.channel), w.sampleRate, opts); }
export function fskData(bytes, opts = {}) { const w = wavFromBytes(bytes); return demodFsk(monoOf(w, opts.channel), w.sampleRate, opts); }
export function fskDetectData(bytes, opts = {}) { const w = wavFromBytes(bytes); return detectFsk(monoOf(w, opts.channel), w.sampleRate, opts); }
export function psk31Data(bytes, opts = {}) { const w = wavFromBytes(bytes); return decodePsk31(monoOf(w, opts.channel), w.sampleRate, opts); }
export function dtmfData(bytes, opts = {}) { const w = wavFromBytes(bytes); return detectDtmf(monoOf(w, opts.channel), w.sampleRate, opts); }
export function morseData(bytes, opts = {}) { const w = wavFromBytes(bytes); return decodeMorse(monoOf(w, opts.channel), w.sampleRate, opts); }
export function notesData(bytes, opts = {}) { const w = wavFromBytes(bytes); return detectNotes(monoOf(w, opts.channel), w.sampleRate, opts); }
export function echoData(bytes, opts = {}) { const w = wavFromBytes(bytes); return echoAnalysis(monoOf(w, opts.channel || 'left'), w.sampleRate, opts); }
export function phaseData(bytes, opts = {}) { const w = wavFromBytes(bytes); return phaseCoding(selectChannel(w.channels, opts.channel || 'left'), opts); }
export function lsbScanData(bytes) { const w = wavFromBytes(bytes); return w.sampleKind === 'int' ? lsbScan(w) : []; }
export function levelData(bytes) { return levelStats(wavFromBytes(bytes)); }
export function bandData(bytes, opts = {}) { const w = wavFromBytes(bytes); return bandEnergy(monoOf(w, opts.channel), w.sampleRate, opts); }
export function timelineData(bytes, opts = {}) { const w = wavFromBytes(bytes); return audioTimelineData(monoOf(w, opts.channel), w.sampleRate, opts); }
export function silenceData(bytes, opts = {}) { const w = wavFromBytes(bytes); return silenceIntervals(selectChannel(w.channels, opts.channel || 'mix'), w.sampleRate, opts); }
export function spectrogramData(bytes, opts = {}) { const w = wavFromBytes(bytes); return spectrogramMatrix(monoOf(w, opts.channel), w.sampleRate, opts); }

/**
 * Quick triage of WAV bytes: runs the cheap detectors and returns findings
 * sorted by score: [{ id, title, score (0..100), headline }]. opts.onProgress.
 */
export function audioQuickScan(bytes, opts = {}) {
  const w = wavFromBytes(bytes);
  const pcm = monoOf(w, 'mix'), rate = w.sampleRate;
  const out = [];
  const step = (k, n) => { if (typeof opts.onProgress === 'function') try { opts.onProgress(k / n, 'scan'); } catch { /* ignore */ } };
  const N = 9;
  const tryRun = (id, title, fn) => { try { const r = fn(); if (r) out.push({ id, title, ...r }); } catch (e) { out.push({ id, title, score: 0, headline: `failed: ${e.message}` }); } };
  tryRun('levels', 'Levels and stereo', () => { const st = levelStats(w); return { score: st.notes.some((n) => /differ in only|unused sample values/.test(n)) ? 60 : st.notes.length ? 20 : 0, headline: st.notes.join('; ') || 'nothing unusual' }; }); step(1, N);
  tryRun('band', 'High band / carriers', () => { const b = bandEnergy(pcm, rate); return { score: b.carriers.length ? 45 : 0, headline: b.carriers.length ? `carriers at ${b.carriers.slice(0, 3).map((c) => c.freq + ' Hz').join(', ')}` : 'no narrowband carrier above 15 kHz' }; }); step(2, N);
  tryRun('dtmf', 'DTMF', () => { const r = detectDtmf(pcm, rate); return { score: r.tones.length >= 2 ? 80 : r.tones.length ? 40 : 0, headline: r.digits ? `digits ${r.digits}` : 'no DTMF' }; }); step(3, N);
  tryRun('sstv', 'SSTV header', () => { if (rate < 6000) return null; const n = Math.min(pcm.length, rate * 600); const ft = sstvFrequencyTrack(pcm.subarray(0, n), rate); const v = findVis(ft.f, ft.rate).filter((x) => x.mode); return { score: v.length ? 90 : 0, headline: v.length ? `VIS ${v[0].code} (${v[0].mode.name}) at ${fmtTime(v[0].time)}` : 'no VIS header' }; }); step(4, N);
  tryRun('fsk', 'FSK / AFSK', () => { const f = demodFsk(pcm, rate, { auto: true }); if (!f.ok || !f.quality || !f.quality.valid) return { score: 0, headline: 'no FSK with valid framing' }; return { score: 85, headline: `mark ${f.params.mark.toFixed(0)} / space ${f.params.space.toFixed(0)} Hz, ${f.params.baud.toFixed(1)} baud: ${printable(f.bytes).replace(/\n/g, ' ').slice(0, 40)}` }; }); step(5, N);
  tryRun('morse', 'Morse', () => { const r = decodeMorse(pcm, rate); const valid = r.characters.filter((c) => c.char !== '?').length / Math.max(1, r.characters.length); const ok = /[A-Z0-9]{3,}/.test(r.text) && r.characters.length >= 4 && r.wpm >= 4 && r.wpm <= 60 && valid > 0.8 && r.characters.reduce((a, c) => a + c.confidence, 0) / r.characters.length > 0.7; return { score: ok ? 70 : 0, headline: ok ? `${r.text.slice(0, 60)} (${r.wpm} WPM)` : 'no Morse' }; }); step(6, N);
  tryRun('lsb', 'Sample LSBs', () => { if (w.sampleKind !== 'int') return null; const c = lsbScan(w)[0]; return c ? { score: c.magic ? 90 : c.printable > 0.95 ? 75 : 0, headline: `best ${c.opts.bits} LSB ${c.opts.channels} ${c.opts.layout} ${c.prefix}: "${printable(c.preview).replace(/\n/g, '.').slice(0, 40)}"` } : null; }); step(7, N);
  tryRun('echo', 'Echo hiding', () => { const r = echoAnalysis(selectChannel(w.channels, 'left'), rate); return { score: r.significant ? 70 : 0, headline: r.d0 ? `kernels ${r.d0.ms.toFixed(2)} / ${r.d1.ms.toFixed(2)} ms, correlation ${r.pairCorrelation}` : (r.note || 'no echo pair') }; }); step(8, N);
  tryRun('deepsound', 'DeepSound', () => { const d = deepSoundScan(w.bytes); return { score: d.found ? 95 : 0, headline: d.found ? `header at ${d.offset}${d.hashLine ? ', hash ' + d.hashLine : ''}` : 'no header' }; }); step(9, N);
  out.sort((a, b) => b.score - a.score);
  return out;
}

/**
 * Timeline of active segments with what each contains (DTMF, Morse, FSK, SSTV
 * header, tone, noise / broadband). Returns [{ start, end, kind, detail }].
 */
export function audioTimelineData(pcm, rate, opts = {}) {
  const segs = activitySegments(pcm, rate, opts);
  const out = [];
  segs.forEach((sg, k) => {
    if (typeof opts.onProgress === 'function') try { opts.onProgress(k / segs.length, 'timeline'); } catch { /* ignore */ }
    const x = pcm.subarray(Math.floor(sg.start * rate), Math.ceil(sg.end * rate));
    const res = { start: sg.start, end: sg.end, kind: '', detail: '' };
    try {
      const d = detectDtmf(x, rate);
      if (d.tones.length) { res.kind = 'DTMF'; res.detail = d.digits; out.push(res); return; }
      if (rate >= 6000 && x.length > rate * 0.7) { const ft = sstvFrequencyTrack(x, rate); const v = findVis(ft.f, ft.rate).filter((q) => q.mode); if (v.length) { res.kind = 'SSTV'; res.detail = `${v[0].mode.name} header`; out.push(res); return; } }
      const m = decodeMorse(x, rate);
      if (m.signature && m.signature.ok) { res.kind = 'Morse'; res.detail = `${m.text} (${m.wpm} WPM, ${m.tone.toFixed(0)} Hz)`; out.push(res); return; }
      const f = demodFsk(x, rate, { auto: true });
      if (f.ok && f.quality && f.quality.valid) { res.kind = 'FSK'; res.detail = `${f.params.mark.toFixed(0)} / ${f.params.space.toFixed(0)} Hz, ${f.params.baud.toFixed(1)} baud: ${printable(f.bytes).replace(/\n/g, ' ').slice(0, 60)}`; out.push(res); return; }
      const dom = dominantFrequencies(x, rate, { fLo: 30, fHi: rate / 2 - 10 });
      let lg = 0, ar = 0, n = 0;
      for (let i = 1; i < dom.spectrum.length; i++) { const v = dom.spectrum[i] + 1e-30; lg += Math.log(v); ar += v; n++; }
      const flat = n ? Math.exp(lg / n) / (ar / n) : 0;
      const pk = dom.peaks[0];
      const top = pk ? pk.power * dom.frames / (ar || 1) : 0;
      const top3 = dom.peaks.slice(0, 3).reduce((a, q) => a + q.power, 0) * dom.frames / (ar || 1);
      if (pk && top > 0.3) { res.kind = 'tone'; res.detail = `${pk.freq.toFixed(1)} Hz`; }
      else if (pk && top3 > 0.5) { res.kind = 'tones'; res.detail = dom.peaks.slice(0, 3).map((q) => q.freq.toFixed(1) + ' Hz').join(', '); }
      else if (flat > 0.5) { res.kind = 'noise'; res.detail = `spectral flatness ${flat.toFixed(2)}`; }
      else { res.kind = 'broadband'; res.detail = `speech / music / other${pk ? `, strongest ${pk.freq.toFixed(0)} Hz` : ''}`; }
    } catch (e) { res.kind = 'error'; res.detail = e.message; }
    out.push(res);
  });
  return out;
}

export function timelineReport(input, channel) {
  try {
    const { pcm, rate } = pcmOf(input, channel);
    const t = audioTimelineData(pcm, rate);
    const L = [title('Audio Timeline'), `${t.length} active segment(s) in ${(pcm.length / rate).toFixed(2)} s`, ''];
    for (const x of t) L.push(`  ${fmtTime(x.start)} - ${fmtTime(x.end)}  ${x.kind.padEnd(9)} ${x.detail}`);
    return L.join('\n');
  } catch (e) { return err(e); }
}

// ---------------------------------------------------------------------------
// catalogue
// ---------------------------------------------------------------------------
const C = 'stego_audio';
export const OPS = [
  { id: 'stegaudio_wav_inspect', name: 'Audio Stego Inspect', category: C, func: wavInspectReport, params: [] },
  { id: 'stegaudio_sstv_decode', name: 'SSTV Decode', category: C, func: sstvDecodeReport, params: ['stegaudioSstvMode', 'stegaudioSstvSlant', 'stegaudioSstvOffset', 'stegaudioSstvYuv', 'stegaudioChannel', 'stegaudioImageOutput'] },
  { id: 'stegaudio_sstv_encode', name: 'SSTV Encode', category: C, func: sstvEncodeOp, params: ['stegaudioSstvEncMode', 'stegaudioRate', 'stegaudioWavOutput'] },
  { id: 'stegaudio_fsk_decode', name: 'FSK / AFSK Decode', category: C, func: fskDecodeReport, params: ['stegaudioModemPreset', 'stegaudioMark', 'stegaudioSpace', 'stegaudioBaud', 'stegaudioDataBits', 'stegaudioParity', 'stegaudioStopBits', 'stegaudioBitOrder', 'stegaudioInvert', 'stegaudioBaudotFigs', 'stegaudioChannel', 'stegaudioOutput'] },
  { id: 'stegaudio_timeline', name: 'Audio Timeline', category: C, func: timelineReport, params: ['stegaudioChannel'] },
  { id: 'stegaudio_fsk_detect', name: 'FSK Parameter Detect', category: C, func: fskDetectReport, params: ['stegaudioChannel'] },
  { id: 'stegaudio_raw_bits', name: 'Audio Raw Bitstream', category: C, func: rawBitsOp, params: ['stegaudioBitSource', 'stegaudioMark', 'stegaudioSpace', 'stegaudioBaud', 'stegaudioInvert', 'stegaudioChannel'] },
  { id: 'stegaudio_line_decode', name: 'Line Code Decode', category: C, func: lineDecodeOp, params: ['stegaudioLineCode', 'stegaudioPackOrder', 'stegaudioOutput'] },
  { id: 'stegaudio_psk31_decode', name: 'PSK31 Decode', category: C, func: psk31Report, params: ['stegaudioCarrier', 'stegaudioInvert', 'stegaudioChannel'] },
  { id: 'stegaudio_ook_decode', name: 'OOK / ASK Slicer', category: C, func: ookReport, params: ['stegaudioTone', 'stegaudioBitMs', 'stegaudioChannel'] },
  { id: 'stegaudio_hell_decode', name: 'Feld Hell Decode', category: C, func: hellReport, params: ['stegaudioTone', 'stegaudioImageOutput'] },
  { id: 'stegaudio_dtmf_decode', name: 'DTMF Decode (timed)', category: C, func: dtmfReport, params: ['stegaudioTwist', 'stegaudioMinTone', 'stegaudioChannel'] },
  { id: 'stegaudio_mf_decode', name: 'MF R1 Decode', category: C, func: mfReport, params: ['stegaudioChannel'] },
  { id: 'stegaudio_selcall_decode', name: 'Selcall Decode', category: C, func: selcallReport, params: ['stegaudioSelcallStd', 'stegaudioChannel'] },
  { id: 'stegaudio_morse_decode', name: 'Morse Decode (auto WPM)', category: C, func: morseReport, params: ['stegaudioTone', 'stegaudioWpm', 'stegaudioChannel'] },
  { id: 'stegaudio_notes', name: 'Melody To Notes', category: C, func: notesReport, params: ['stegaudioNoteScheme', 'stegaudioChannel'] },
  { id: 'stegaudio_lsb_extract', name: 'Audio LSB Extract', category: C, func: lsbExtractOp, params: ['stegaudioLsbBits', 'stegaudioLsbChannels', 'stegaudioLsbLayout', 'stegaudioLsbGroupOrder', 'stegaudioPackOrder', 'stegaudioLsbPrefix', 'stegaudioLsbOffset', 'stegaudioLsbStep', 'stegaudioLsbMaxBytes', 'stegaudioOutput'] },
  { id: 'stegaudio_lsb_scan', name: 'Audio LSB Scan', category: C, func: lsbScanReport, params: [] },
  { id: 'stegaudio_stereo_extract', name: 'Stereo Mid / Side Extract', category: C, func: stereoExtractOp, params: ['stegaudioStereoMode', 'stegaudioWavOutput'] },
  { id: 'stegaudio_phase_coding', name: 'Phase Coding Decode', category: C, func: phaseCodingReport, params: ['stegaudioPhaseSegment', 'stegaudioChannel', 'stegaudioOutput'] },
  { id: 'stegaudio_echo_decode', name: 'Echo Hiding Decode', category: C, func: echoReport, params: ['stegaudioEchoD0', 'stegaudioEchoD1', 'stegaudioEchoSegment', 'stegaudioChannel', 'stegaudioOutput'] },
  { id: 'stegaudio_spread_detect', name: 'Spread Spectrum Detect', category: C, func: spreadReport, params: ['stegaudioChannel'] },
  { id: 'stegaudio_parity_decode', name: 'Parity / Amplitude Decode', category: C, func: parityReport, params: ['stegaudioParityMode', 'stegaudioRegion', 'stegaudioChannel', 'stegaudioPackOrder', 'stegaudioOutput'] },
  { id: 'stegaudio_silence_intervals', name: 'Silence Interval Decode', category: C, func: silenceReport, params: ['stegaudioSilenceMs', 'stegaudioSilenceDb', 'stegaudioExactZero', 'stegaudioChannel'] },
  { id: 'stegaudio_transform', name: 'Audio Transform', category: C, func: transformOp, params: ['stegaudioTransform', 'stegaudioTransformValue', 'stegaudioWavOutput'] },
  { id: 'stegaudio_band_energy', name: 'High Band / Ultrasonic Scan', category: C, func: bandEnergyReport, params: ['stegaudioChannel'] },
  { id: 'stegaudio_carrier_demod', name: 'Ultrasonic Carrier Demod', category: C, func: carrierDemodOp, params: ['stegaudioCarrier', 'stegaudioDemodMode', 'stegaudioDemodBw', 'stegaudioChannel', 'stegaudioWavOutput'] },
  { id: 'stegaudio_spectrogram_band', name: 'Spectrogram Band Zoom', category: C, func: spectrogramBandOp, params: ['stegaudioFMin', 'stegaudioFMax', 'stegaudioFftSize', 'stegaudioRangeDb', 'stegaudioMaxColumns', 'stegaudioChannel', 'stegaudioImageOutput'] },
  { id: 'stegaudio_image_to_spectrogram', name: 'Image To Spectrogram WAV', category: C, func: imageToSpectrogramOp, params: ['stegaudioFMin', 'stegaudioFMax', 'stegaudioDuration', 'stegaudioRate', 'stegaudioInvertImage', 'stegaudioLogFreq', 'stegaudioWavOutput'] },
  { id: 'stegaudio_midi_analyze', name: 'MIDI Analyse', category: C, func: midiReport, params: [] },
  { id: 'stegaudio_midi_extract', name: 'MIDI Hidden Channel Extract', category: C, func: midiExtractOp, params: ['stegaudioMidiSource', 'stegaudioOutput'] },
  { id: 'stegaudio_tracker_analyze', name: 'Tracker Module Analyse', category: C, func: trackerReport, params: [] },
  { id: 'stegaudio_deepsound_detect', name: 'DeepSound Detect', category: C, func: deepSoundReport, params: [] },
  { id: 'stegaudio_mp3_sideinfo', name: 'MP3 Side Info Bit Stream', category: C, func: mp3SideInfoOp, params: ['stegaudioMp3Field', 'stegaudioPackOrder', 'stegaudioOutput'] },
];

const OUT_OPTS = [{ value: 'auto', label: 'Auto (text when printable, else hex)' }, { value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' }, { value: 'dataurl', label: 'Data URL' }, { value: 'text', label: 'Text (UTF-8)' }, { value: 'latin1', label: 'Text (Latin-1)' }];
const CH_OPTS = [{ value: 'mix', label: 'Mix of all channels' }, { value: 'left', label: 'Left' }, { value: 'right', label: 'Right' }, { value: 'mid', label: 'Mid (L+R)/2' }, { value: 'side', label: 'Side (L-R)/2' }];

export const PARAMS = {
  stegaudioChannel: { type: 'select', label: 'Channel', description: 'Which channel (or stereo combination) to analyse', default: 'mix', options: CH_OPTS },
  stegaudioOutput: { type: 'select', label: 'Output format', description: 'Encoding of recovered bytes', default: 'auto', options: OUT_OPTS },
  stegaudioImageOutput: { type: 'select', label: 'Image output', description: 'SIMG1 carrier for the image viewer or a PNG data URL', default: 'carrier', options: [{ value: 'carrier', label: 'SIMG1 image carrier' }, { value: 'png', label: 'PNG data URL' }, { value: 'both', label: 'Carrier + PNG data URL' }] },
  stegaudioWavOutput: { type: 'select', label: 'WAV output', description: 'Encoding of the produced WAV', default: 'dataurl', options: [{ value: 'dataurl', label: 'WAV data URL' }, { value: 'carrier', label: 'SWAV1 carrier' }, { value: 'base64', label: 'Base64' }, { value: 'hex', label: 'Hex' }] },
  stegaudioRate: { type: 'number', label: 'Sample rate (Hz)', description: 'Sample rate of the generated WAV', default: 44100 },
  stegaudioSstvMode: { type: 'select', label: 'SSTV mode', description: 'Auto uses the VIS code, or the line-sync period when the VIS is missing', default: 'auto', options: [{ value: 'auto', label: 'Auto (VIS / sync)' }, ...SSTV_MODES.map((m) => ({ value: m.id, label: `${m.name} (VIS ${m.vis})` }))] },
  stegaudioSstvEncMode: { type: 'select', label: 'SSTV mode', description: 'Mode to encode the image with', default: 'm1', options: SSTV_MODES.map((m) => ({ value: m.id, label: `${m.name} (${m.width}x${m.height}, ${m.durationS.toFixed(0)} s)` })) },
  stegaudioSstvSlant: { type: 'string', label: 'Slant (clock error)', description: 'Blank = automatic slant correction; a fraction such as 0.001 stretches the line period by 0.1 %', default: '', placeholder: 'auto' },
  stegaudioSstvOffset: { type: 'number', label: 'Horizontal offset (ms)', description: 'Shift the decoded lines in time (positive moves the image left)', default: 0 },
  stegaudioSstvYuv: { type: 'select', label: 'YUV range', description: 'Colour conversion for Robot and PD modes', default: 'full', options: [{ value: 'full', label: 'Full range (JPEG)' }, { value: 'studio', label: 'Studio range (BT.601 16-235)' }] },
  stegaudioModemPreset: { type: 'select', label: 'Modem preset', description: 'Protocol preset; Auto detects mark / space / baud from the signal; Custom uses the fields below', default: 'auto', options: [{ value: 'auto', label: 'Auto detect' }, { value: 'custom', label: 'Custom (fields below)' }, ...Object.entries(MODEM_PRESETS).map(([k, p]) => ({ value: k, label: p.name }))] },
  stegaudioMark: { type: 'string', label: 'Mark (Hz)', description: 'Mark (binary 1) tone; blank = preset or auto', default: '' },
  stegaudioSpace: { type: 'string', label: 'Space (Hz)', description: 'Space (binary 0) tone; blank = preset or auto', default: '' },
  stegaudioBaud: { type: 'string', label: 'Baud', description: 'Symbol rate; blank = preset or auto', default: '' },
  stegaudioDataBits: { type: 'string', label: 'Data bits', description: 'Bits per character (5 = Baudot); blank = preset or 8', default: '' },
  stegaudioParity: { type: 'select', label: 'Parity', description: 'Parity bit after the data bits', default: '', options: [{ value: '', label: 'Preset / none' }, { value: 'none', label: 'None' }, { value: 'even', label: 'Even' }, { value: 'odd', label: 'Odd' }, { value: 'mark', label: 'Mark' }, { value: 'space', label: 'Space' }] },
  stegaudioStopBits: { type: 'string', label: 'Stop bits', description: '1, 1.5 or 2; blank = preset', default: '' },
  stegaudioBitOrder: { type: 'select', label: 'Bit order', description: 'Bit order inside each byte', default: 'lsb', options: [{ value: 'lsb', label: 'LSB first' }, { value: 'msb', label: 'MSB first' }] },
  stegaudioPackOrder: { type: 'select', label: 'Byte packing', description: 'Order in which recovered bits fill each byte', default: 'msb', options: [{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }] },
  stegaudioInvert: { type: 'boolean', label: 'Invert', description: 'Swap mark and space (or 0 and 1)', default: false },
  stegaudioBaudotFigs: { type: 'select', label: 'Baudot figures', description: 'Figures-shift table for 5-bit codes', default: 'us', options: [{ value: 'us', label: 'US TTY' }, { value: 'ita2', label: 'ITA2 (CCITT No. 2)' }] },
  stegaudioBitSource: { type: 'select', label: 'Modulation', description: 'How the bits are carried', default: 'fsk', options: [{ value: 'fsk', label: 'FSK (two tones)' }, { value: 'ook', label: 'OOK (tone on / off)' }] },
  stegaudioLineCode: { type: 'select', label: 'Line code', description: 'Decoding applied to the input bit string', default: 'manchester', options: [{ value: 'manchester', label: 'Manchester (IEEE, 01 = 1)' }, { value: 'manchester-thomas', label: 'Manchester (Thomas, 10 = 1)' }, { value: 'diff-manchester', label: 'Differential Manchester' }, { value: 'nrzi', label: 'NRZI (transition = 1)' }, { value: 'nrzi-s', label: 'NRZI (transition = 0)' }, { value: 'nrz', label: 'NRZ' }, { value: 'nrz-inverted', label: 'NRZ inverted' }, { value: 'pwm', label: 'PWM (run length)' }] },
  stegaudioCarrier: { type: 'string', label: 'Carrier (Hz)', description: 'Carrier frequency; blank = automatic', default: '' },
  stegaudioTone: { type: 'string', label: 'Tone (Hz)', description: 'Tone frequency; blank = strongest tone', default: '' },
  stegaudioBitMs: { type: 'string', label: 'Bit time (ms)', description: 'Bit duration; blank = estimated from the shortest pulses', default: '' },
  stegaudioTwist: { type: 'string', label: 'Max twist (dB)', description: 'Largest allowed level difference between the two tones', default: '8' },
  stegaudioMinTone: { type: 'string', label: 'Min tone (ms)', description: 'Shortest accepted key press', default: '40' },
  stegaudioSelcallStd: { type: 'select', label: 'Selcall standard', description: 'Tone table', default: 'auto', options: [{ value: 'auto', label: 'Auto' }, ...Object.entries(SELCALL_TABLES).map(([k, t]) => ({ value: k, label: `${t.name} (${t.toneMs} ms)` }))] },
  stegaudioWpm: { type: 'string', label: 'WPM', description: 'Force the speed; blank = automatic', default: '' },
  stegaudioNoteScheme: { type: 'select', label: 'Note mapping', description: 'How notes become characters', default: 'name', options: [{ value: 'name', label: 'Note names' }, { value: 'name-nosharp', label: 'Note letters (A-G)' }, { value: 'midi', label: 'MIDI numbers' }, { value: 'midi-ascii', label: 'MIDI number as character' }, { value: 'semitone-alpha', label: 'Semitones above lowest (A = 0)' }, { value: 'freq-ascii', label: 'Frequency (Hz) as character' }, { value: 'freq-div10-ascii', label: 'Frequency / 10 as character' }] },
  stegaudioLsbBits: { type: 'number', label: 'LSBs per sample', description: 'Number of low bits read from each sample', default: 1 },
  stegaudioLsbChannels: { type: 'select', label: 'Channels', description: 'Interleaved over all channels or one channel', default: 'all', options: [{ value: 'all', label: 'All (interleaved)' }, { value: 'left', label: 'Left only' }, { value: 'right', label: 'Right only' }] },
  stegaudioLsbLayout: { type: 'select', label: 'Layout', description: 'Where the bits are taken from', default: 'sample', options: [{ value: 'sample', label: 'Integer sample value' }, { value: 'stegolsb', label: 'Last byte of each sample (Python WAV LSB tool layout)' }, { value: 'bytes', label: 'Every data byte' }] },
  stegaudioLsbGroupOrder: { type: 'select', label: 'Bit group order', description: 'Order of the n bits taken from one sample', default: 'msb', options: [{ value: 'msb', label: 'Highest of the n bits first' }, { value: 'lsb', label: 'Lowest bit first' }] },
  stegaudioLsbPrefix: { type: 'select', label: 'Length prefix', description: 'Length header convention in front of the payload', default: 'none', options: [{ value: 'none', label: 'None (all bits)' }, { value: 'u32be', label: '32-bit big-endian byte count' }, { value: 'u32le', label: '32-bit little-endian byte count' }, { value: 'u32be-bits', label: '32-bit big-endian bit count' }, { value: 'u16be', label: '16-bit big-endian byte count' }, { value: 'u8', label: '8-bit byte count' }, { value: 'ascii-colon', label: 'Decimal digits then ":"' }, { value: 'nul', label: 'Stop at first NUL byte' }] },
  stegaudioLsbOffset: { type: 'number', label: 'Skip samples', description: 'Samples (of the selected channel) skipped before reading', default: 0 },
  stegaudioLsbStep: { type: 'number', label: 'Step', description: 'Read every n-th sample', default: 1 },
  stegaudioLsbMaxBytes: { type: 'number', label: 'Max bytes', description: '0 = everything', default: 0 },
  stegaudioStereoMode: { type: 'select', label: 'Extract', description: 'Stereo combination written to the output WAV', default: 'side', options: [{ value: 'side', label: 'Side (L-R)/2' }, { value: 'mid', label: 'Mid (L+R)/2' }, { value: 'l-r', label: 'L - R' }, { value: 'r-l', label: 'R - L' }, { value: 'left', label: 'Left' }, { value: 'right', label: 'Right' }] },
  stegaudioPhaseSegment: { type: 'string', label: 'Segment length', description: 'Samples in the first segment; blank = search powers of two', default: '' },
  stegaudioEchoD0: { type: 'string', label: 'Delay for 0 (ms)', description: 'Blank = from the cepstrum', default: '' },
  stegaudioEchoD1: { type: 'string', label: 'Delay for 1 (ms)', description: 'Blank = from the cepstrum', default: '' },
  stegaudioEchoSegment: { type: 'string', label: 'Segment (samples)', description: 'Samples per bit; blank = estimated', default: '' },
  stegaudioParityMode: { type: 'select', label: 'Scheme', description: 'Parity of sample LSBs per region or two-level amplitude per block', default: 'parity', options: [{ value: 'parity', label: 'Parity coding' }, { value: 'amplitude', label: 'Amplitude coding' }] },
  stegaudioRegion: { type: 'string', label: 'Region', description: 'Parity: samples per bit; amplitude: block length in ms', default: '8' },
  stegaudioSilenceMs: { type: 'number', label: 'Min gap (ms)', description: 'Shortest silence counted as a gap', default: 5 },
  stegaudioSilenceDb: { type: 'string', label: 'Threshold (dB)', description: 'Level below the peak counted as silence; blank = -50', default: '' },
  stegaudioExactZero: { type: 'boolean', label: 'Digital silence only', description: 'Count only runs of exact zero samples', default: false },
  stegaudioTransform: { type: 'select', label: 'Transform', description: 'Operation applied to all channels', default: 'reverse', options: [{ value: 'reverse', label: 'Reverse' }, { value: 'speed', label: 'Speed change (value = factor)' }, { value: 'invert', label: 'Invert polarity' }, { value: 'swap', label: 'Swap channels' }, { value: 'normalize', label: 'Normalise' }, { value: 'gain', label: 'Gain (value = factor)' }, { value: 'resample', label: 'Resample (value = Hz)' }] },
  stegaudioTransformValue: { type: 'string', label: 'Value', description: 'Factor or rate for speed, gain and resample', default: '0.5' },
  stegaudioDemodMode: { type: 'select', label: 'Demodulation', description: 'How the carrier is brought to baseband', default: 'am', options: [{ value: 'am', label: 'AM (envelope)' }, { value: 'fm', label: 'FM (frequency)' }, { value: 'usb', label: 'Upper sideband shift' }, { value: 'lsb', label: 'Lower sideband shift (mirrored)' }] },
  stegaudioDemodBw: { type: 'string', label: 'Bandwidth (Hz)', description: 'Audio bandwidth kept around the carrier', default: '3000' },
  stegaudioFMin: { type: 'number', label: 'Min frequency (Hz)', description: 'Lower edge of the frequency range', default: 0 },
  stegaudioFMax: { type: 'number', label: 'Max frequency (Hz)', description: 'Upper edge of the frequency range', default: 22050 },
  stegaudioFftSize: { type: 'number', label: 'FFT size', description: 'Window length (power of two)', default: 2048 },
  stegaudioMaxColumns: { type: 'number', label: 'Max columns', description: 'Image width cap; longer audio is time-decimated by max-pooling (0 = no cap)', default: 4096 },
  stegaudioRangeDb: { type: 'number', label: 'Range (dB)', description: 'Dynamic range shown', default: 80 },
  stegaudioDuration: { type: 'string', label: 'Duration (s)', description: 'Length of the generated audio; blank = 30 image columns per second', default: '' },
  stegaudioInvertImage: { type: 'boolean', label: 'Dark is loud', description: 'Use dark pixels as energy (for black text on white)', default: false },
  stegaudioLogFreq: { type: 'boolean', label: 'Log frequency', description: 'Map image rows to a logarithmic frequency axis', default: false },
  stegaudioMidiSource: { type: 'select', label: 'Source', description: 'MIDI field carrying the data', default: 'velocity-lsb', options: [{ value: 'velocity-lsb', label: 'Velocity LSBs (bits)' }, { value: 'velocity', label: 'Velocities as bytes' }, { value: 'note', label: 'Note numbers as bytes' }, { value: 'note-name', label: 'Note names' }, { value: 'duration-lsb', label: 'Duration LSBs (bits)' }, { value: 'duration', label: 'Durations (ticks) as bytes' }, { value: 'program', label: 'Program changes as bytes' }, { value: 'controller', label: 'Controller values as bytes' }, { value: 'delta-lsb', label: 'Note-on delta-time LSBs (bits)' }, { value: 'sysex', label: 'SysEx payload' }] },
  stegaudioMp3Field: { type: 'select', label: 'Field', description: 'Per-frame / per-granule value turned into bits', default: 'part23-parity', options: [{ value: 'part23-parity', label: 'part2_3_length parity (all granules)' }, { value: 'part23-parity-ch0', label: 'part2_3_length parity (channel 0)' }, { value: 'globalgain-lsb', label: 'global_gain LSB' }, { value: 'private-side', label: 'Side-info private bits' }, { value: 'header-private', label: 'Header private bit' }, { value: 'header-copyright', label: 'Header copyright bit' }, { value: 'header-original', label: 'Header original bit' }, { value: 'header-padding', label: 'Header padding bit' }] },
};
