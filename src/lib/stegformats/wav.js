/** WAV decoding to per-channel float and integer samples (pure). */

// WAV decode: every channel as float (-1..1) and as raw integer samples.
// ---------------------------------------------------------------------------
export function decodeWavChannels(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 44 || b[0] !== 0x52 || b[1] !== 0x49 || b[2] !== 0x46 || b[3] !== 0x46) throw new Error('not a RIFF / WAV file');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let fmt = null, dataOff = -1, dataLen = 0, off = 12;
  while (off + 8 <= b.length) {
    const id = String.fromCharCode(b[off], b[off + 1], b[off + 2], b[off + 3]);
    const size = dv.getUint32(off + 4, true);
    if (id === 'fmt ') {
      fmt = { audioFormat: dv.getUint16(off + 8, true), channels: dv.getUint16(off + 10, true) || 1, sampleRate: dv.getUint32(off + 12, true) || 8000, bits: dv.getUint16(off + 22, true) || 16 };
      // WAVE_FORMAT_EXTENSIBLE: the real format code is the first 2 bytes of the sub-format GUID.
      if (fmt.audioFormat === 0xFFFE && size >= 40) fmt.audioFormat = dv.getUint16(off + 8 + 24, true);
    }
    else if (id === 'data') { dataOff = off + 8; dataLen = Math.min(size, b.length - dataOff); break; }
    off += 8 + size + (size & 1);
  }
  if (!fmt || dataOff < 0) throw new Error('WAV is missing its fmt or data chunk');
  const { audioFormat, channels, sampleRate, bits } = fmt;
  const bps = bits >> 3;
  if (bps < 1) throw new Error('unsupported sample size');
  if (audioFormat !== 1 && audioFormat !== 3) throw new Error(`WAV sample format ${audioFormat} (${({ 6: 'A-law', 7: 'mu-law', 2: 'ADPCM', 0x11: 'IMA ADPCM' })[audioFormat] || 'compressed'}) needs conversion`);
  const frame = bps * channels;
  const frames = Math.floor(dataLen / frame);
  const floats = [], ints = [];
  for (let c = 0; c < channels; c++) { floats.push(new Float32Array(frames)); ints.push(new Int32Array(frames)); }
  const isFloat = audioFormat === 3;
  for (let i = 0; i < frames; i++) {
    for (let c = 0; c < channels; c++) {
      const p = dataOff + i * frame + c * bps;
      let iv = 0, fv = 0;
      if (isFloat && bits === 32) { fv = dv.getFloat32(p, true); iv = Math.round(fv * 32767); }
      else if (isFloat && bits === 64) { fv = dv.getFloat64(p, true); iv = Math.round(fv * 32767); }
      else if (bits === 8) { iv = b[p]; fv = (b[p] - 128) / 128; }
      else if (bits === 16) { iv = dv.getInt16(p, true); fv = iv / 32768; }
      else if (bits === 24) { iv = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16); if (iv & 0x800000) iv -= 0x1000000; fv = iv / 8388608; }
      else if (bits === 32) { iv = dv.getInt32(p, true); fv = iv / 2147483648; }
      floats[c][i] = fv; ints[c][i] = iv;
    }
  }
  return { sampleRate, channels, bits, isFloat, frames, floats, ints, duration: frames / sampleRate };
}


/** Convert AIFF / AIFF-C (uncompressed: NONE, sowt, twos, raw) to a 16-bit-or-deeper PCM WAV. */
export function aiffToWav(bytes, maxDataBytes = Infinity, startFrame = 0) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const str = (o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  if (str(0) !== 'FORM' || (str(8) !== 'AIFF' && str(8) !== 'AIFC')) throw new Error('not AIFF');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let o = 12, ch = 0, frames = 0, bits = 16, rate = 44100, comp = 'NONE', ssnd = -1, ssndLen = 0;
  while (o + 8 <= b.length) {
    const id = str(o), size = dv.getUint32(o + 4);
    if (id === 'COMM') {
      ch = dv.getUint16(o + 8); frames = dv.getUint32(o + 10); bits = dv.getUint16(o + 14);
      // 80-bit IEEE extended sample rate
      const exp = dv.getUint16(o + 16) & 0x7fff; const hi = dv.getUint32(o + 18), lo = dv.getUint32(o + 22);
      rate = Math.round((hi * 2 ** 32 + lo) * 2 ** (exp - 16383 - 63));
      if (str(8) === 'AIFC' && size >= 22) comp = str(o + 26);
    } else if (id === 'SSND') { ssnd = o + 16 + dv.getUint32(o + 8); ssndLen = size - 8; }
    o += 8 + size + (size & 1);
  }
  if (ssnd < 0 || !ch) throw new Error('AIFF without COMM / SSND');
  if (!['NONE', 'sowt', 'twos', 'raw '].includes(comp)) throw new Error(`compressed AIFF-C (${comp}) is not supported`);
  const bps = Math.ceil(bits / 8), le = comp === 'sowt';
  if (startFrame > 0) { const sf = Math.min(startFrame, frames); ssnd += sf * ch * bps; ssndLen -= sf * ch * bps; frames -= sf; }
  const n = Math.min(frames * ch, Math.floor(ssndLen / bps), Math.floor(Math.min(maxDataBytes, Math.max(0, b.length - ssnd)) / bps / ch) * ch);
  const out = new Uint8Array(44 + n * bps); const ov = new DataView(out.buffer);
  const w = (p, s) => { for (let i = 0; i < 4; i++) out[p + i] = s.charCodeAt(i); };
  w(0, 'RIFF'); ov.setUint32(4, 36 + n * bps, true); w(8, 'WAVE'); w(12, 'fmt '); ov.setUint32(16, 16, true); ov.setUint16(20, 1, true); ov.setUint16(22, ch, true);
  ov.setUint32(24, rate, true); ov.setUint32(28, rate * ch * bps, true); ov.setUint16(32, ch * bps, true); ov.setUint16(34, bps * 8, true); w(36, 'data'); ov.setUint32(40, n * bps, true);
  for (let i = 0; i < n; i++) {
    const s = ssnd + i * bps, d = 44 + i * bps;
    if (bps === 1) out[d] = (b[s] + 128) & 0xff; // AIFF 8-bit is signed, WAV 8-bit unsigned
    else for (let k = 0; k < bps; k++) out[d + k] = le ? b[s + k] : b[s + bps - 1 - k];
  }
  return out;
}


/**
 * First maxDataBytes of the sample data of a large WAV / AIFF as a small PCM
 * WAV (worker-friendly): the main thread never decodes the whole file.
 * Returns { wav, totalFrames, keptFrames, sampleRate, channels }.
 */
export function audioHead(bytes, maxDataBytes = 16 * 1048576, startFrame = 0) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const s4 = (o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  if (s4(0) === 'FORM') {
    const wav = aiffToWav(b, maxDataBytes, startFrame);
    const dv = new DataView(wav.buffer);
    const ch = dv.getUint16(22, true), bps = dv.getUint16(34, true) / 8;
    let total = null; for (let o = 12; o + 18 <= b.length && o < 65536;) { const id = s4(o); const sz = (b[o + 4] << 24 | b[o + 5] << 16 | b[o + 6] << 8 | b[o + 7]) >>> 0; if (id === 'COMM') { total = (b[o + 10] << 24 | b[o + 11] << 16 | b[o + 12] << 8 | b[o + 13]) >>> 0; break; } o += 8 + sz + (sz & 1); }
    return { wav, keptFrames: (wav.length - 44) / (ch * bps), sampleRate: dv.getUint32(24, true), channels: ch, totalFrames: total, startFrame };
  }
  if (s4(0) !== 'RIFF') throw new Error('not WAV / AIFF');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let o = 12, fmt = null, dataOff = -1, dataLen = 0, declared = 0;
  while (o + 8 <= b.length) {
    const id = s4(o), size = dv.getUint32(o + 4, true);
    if (id === 'fmt ') fmt = b.subarray(o + 8, o + 8 + size);
    if (id === 'data') { dataOff = o + 8; dataLen = Math.min(size, b.length - dataOff); declared = size; break; }
    o += 8 + size + (size & 1);
  }
  if (!fmt || dataOff < 0) throw new Error('WAV without fmt / data');
  const fv = new DataView(fmt.buffer, fmt.byteOffset, fmt.byteLength);
  const block = fv.getUint16(12, true) || 1;
  const declaredFull = declared || dataLen;
  if (startFrame > 0) { const skip = Math.min(dataLen, startFrame * block); dataOff += skip; dataLen -= skip; }
  const keep = Math.floor(Math.min(dataLen, maxDataBytes) / block) * block;
  const out = new Uint8Array(12 + 8 + fmt.length + 8 + keep);
  const ov = new DataView(out.buffer);
  const w4 = (p, t) => { for (let i = 0; i < 4; i++) out[p + i] = t.charCodeAt(i); };
  w4(0, 'RIFF'); ov.setUint32(4, out.length - 8, true); w4(8, 'WAVE');
  w4(12, 'fmt '); ov.setUint32(16, fmt.length, true); out.set(fmt, 20);
  const d = 20 + fmt.length; w4(d, 'data'); ov.setUint32(d + 4, keep, true); out.set(b.subarray(dataOff, dataOff + keep), d + 8);
  return { wav: out, totalFrames: Math.floor(declaredFull / block), keptFrames: keep / block, sampleRate: fv.getUint32(4, true), channels: fv.getUint16(2, true), startFrame };
}
