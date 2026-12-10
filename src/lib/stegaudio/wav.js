/**
 * WAV / RIFF reader and writer plus shared input / output helpers for the
 * audio steganography decoders (src/lib/stegaudio/).
 *
 * Reader: PCM 8 (unsigned) / 16 / 24 / 32-bit and any container width up to
 * 32 bits (12, 20 ... left-justified), IEEE float 32 / 64, A-law, mu-law,
 * WAVE_FORMAT_EXTENSIBLE (PCM / float / A-law / mu-law sub-formats), RF64 /
 * BW64 (ds64), extra chunks before or after data, odd chunk sizes with or
 * without the pad byte, zero / 0xFFFFFFFF streaming data sizes and truncated
 * files (warnings, never an exception).
 *
 * Everything works on plain typed arrays: decoded PCM is one Float32Array per
 * channel in [-1, 1) plus the sample rate.
 */

import { toBytes, bytesToBase64, bytesToHex } from '../binary/binUtils.js';

const latin1 = new TextDecoder('latin1');

const FORMAT_NAMES = {
  0x0001: 'PCM', 0x0003: 'IEEE float', 0x0006: 'A-law', 0x0007: 'mu-law',
  0x0002: 'Microsoft ADPCM', 0x0011: 'IMA ADPCM', 0x0055: 'MPEG Layer 3', 0x0050: 'MPEG',
  0x0031: 'GSM 6.10', 0xfffe: 'Extensible',
};

/** Turn an op input string (hex, base64, data URL, "SWAV1:" carrier) into bytes. */
export function inputBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  let s = input == null ? '' : String(input).trim();
  if (s.startsWith('SWAV1:')) s = s.slice(6);
  return toBytes(s);
}

function guidSubFormat(b, o) {
  // KSDATAFORMAT_SUBTYPE_xxx = {0000XXXX-0000-0010-8000-00aa00389b71}
  const tag = b[o] | (b[o + 1] << 8);
  const tail = [0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71];
  let std = true;
  for (let i = 0; i < 14; i++) if (b[o + 2 + i] !== tail[i]) { std = false; break; }
  let hex = '';
  for (let i = 0; i < 16; i++) hex += b[o + i].toString(16).padStart(2, '0');
  return { tag, standard: std, guid: hex };
}

function alaw(v) {
  v ^= 0x55;
  let t = (v & 0x0f) << 4;
  const seg = (v & 0x70) >> 4;
  if (seg === 0) t += 8; else if (seg === 1) t += 0x108; else { t += 0x108; t <<= seg - 1; }
  return (v & 0x80) ? t : -t;
}
function ulaw(v) {
  v = ~v & 0xff;
  let t = ((v & 0x0f) << 3) + 0x84;
  t <<= (v & 0x70) >> 4;
  return (v & 0x80) ? 0x84 - t : t - 0x84;
}

/**
 * Parse WAV bytes. Returns
 * { ok, error?, warnings[], chunks[{id, offset, size, note}], format{...},
 *   dataOffset, dataLength, frames, sampleRate, numChannels,
 *   channels: Float32Array[] (only when decode !== false),
 *   trailing: {offset, length} | null }
 */
export function parseWav(bytes, opts = {}) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const res = { ok: false, warnings: [], chunks: [], format: null, dataOffset: -1, dataLength: 0, frames: 0, sampleRate: 0, numChannels: 0, channels: [], trailing: null };
  if (b.length < 12) { res.error = `only ${b.length} bytes, a WAV file needs at least a 12-byte RIFF header`; return res; }
  const magic = latin1.decode(b.subarray(0, 4));
  const wave = latin1.decode(b.subarray(8, 12));
  if (!['RIFF', 'RIFX', 'RF64', 'BW64'].includes(magic) || wave !== 'WAVE') {
    res.error = `not a RIFF/WAVE file (found "${latin1.decode(b.subarray(0, 4)).replace(/[^\x20-\x7e]/g, '.')}" / "${wave.replace(/[^\x20-\x7e]/g, '.')}", expected "RIFF" ... "WAVE")`;
    return res;
  }
  const be = magic === 'RIFX';
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u16 = (o) => dv.getUint16(o, !be);
  const u32 = (o) => dv.getUint32(o, !be);
  res.container = magic;
  const riffSize = u32(4);
  if (magic === 'RIFF' && riffSize + 8 !== b.length) {
    res.warnings.push(riffSize + 8 > b.length ? `RIFF size field says ${riffSize + 8} bytes but the file has ${b.length} (truncated)` : `RIFF size field says ${riffSize + 8} bytes but the file has ${b.length} (${b.length - riffSize - 8} bytes after the RIFF chunk)`);
    if (riffSize + 8 < b.length) res.trailing = { offset: riffSize + 8, length: b.length - riffSize - 8 };
  }
  let ds64Data = null;
  let off = 12;
  let fmt = null;
  let guard = 0;
  while (off + 8 <= b.length && guard++ < 100000) {
    const id = latin1.decode(b.subarray(off, off + 4));
    let size = u32(off + 4);
    const body = off + 8;
    const chunk = { id, offset: off, size, note: '' };
    if (!/^[\x20-\x7e]{4}$/.test(id)) {
      // Lost sync: a missing pad byte is the usual cause. Retry one byte back.
      const prev = res.chunks[res.chunks.length - 1];
      if (prev && prev.size & 1 && !prev.retried) {
        prev.retried = true; off -= 1; res.warnings.push(`chunk "${prev.id}" has odd size ${prev.size} without a pad byte`); continue;
      }
      res.warnings.push(`garbage at offset ${off} where a chunk header was expected; stopped walking chunks`);
      res.trailing = res.trailing || { offset: off, length: b.length - off };
      break;
    }
    if (id === 'ds64' && size >= 24) ds64Data = Number(dv.getBigUint64(body + 8, true));
    if (id === 'data' && (magic === 'RF64' || magic === 'BW64') && size === 0xffffffff && ds64Data != null) size = ds64Data;
    if (id === 'data' && (size === 0 || size === 0xffffffff)) {
      chunk.note = `size field ${size === 0 ? '0' : '0xFFFFFFFF'} (streamed); using the rest of the file`;
      size = b.length - body;
    }
    if (body + size > b.length) {
      chunk.note = (chunk.note ? chunk.note + '; ' : '') + `declares ${size} bytes but only ${b.length - body} remain (truncated)`;
      res.warnings.push(`chunk "${id}" at ${off} is truncated (${size} declared, ${b.length - body} present)`);
      size = b.length - body;
    }
    chunk.size = size;
    if (id === 'fmt ') {
      if (size < 14) { res.warnings.push(`fmt chunk too small (${size} bytes)`); }
      else {
        fmt = {
          tag: u16(body), channels: u16(body + 2), sampleRate: u32(body + 4), byteRate: u32(body + 8), blockAlign: u16(body + 12),
          bitsPerSample: size >= 16 ? u16(body + 14) : 8,
        };
        fmt.formatName = FORMAT_NAMES[fmt.tag] || `0x${fmt.tag.toString(16).padStart(4, '0')}`;
        fmt.effectiveTag = fmt.tag;
        if (fmt.tag === 0xfffe && size >= 40) {
          fmt.validBits = u16(body + 18);
          fmt.channelMask = u32(body + 20);
          const sf = guidSubFormat(b, body + 24);
          fmt.subFormat = sf.guid; fmt.effectiveTag = sf.standard ? sf.tag : -1;
          fmt.formatName = `Extensible (${sf.standard ? (FORMAT_NAMES[sf.tag] || 'tag 0x' + sf.tag.toString(16)) : 'non-standard GUID ' + sf.guid})`;
        } else if (fmt.tag === 0xfffe) res.warnings.push('WAVE_FORMAT_EXTENSIBLE without the 22-byte extension');
        chunk.note = `${fmt.formatName}, ${fmt.channels} ch, ${fmt.sampleRate} Hz, ${fmt.bitsPerSample} bits`;
      }
    } else if (id === 'data') {
      if (res.dataOffset < 0) { res.dataOffset = body; res.dataLength = size; }
      else res.warnings.push(`second data chunk at ${off} ignored for decoding`);
    } else if (id === 'LIST' && size >= 4) {
      chunk.note = `type ${latin1.decode(b.subarray(body, body + 4))}`;
    }
    res.chunks.push(chunk);
    const next = body + size + (size & 1);
    if (next <= off) break;
    off = next;
  }
  if (off < b.length && !res.trailing) res.trailing = { offset: off, length: b.length - off };
  if (!fmt) { res.error = 'WAV has no usable fmt chunk'; return res; }
  if (res.dataOffset < 0) { res.error = 'WAV has no data chunk'; res.format = fmt; return res; }
  res.format = fmt;
  res.sampleRate = fmt.sampleRate;
  res.numChannels = fmt.channels;
  if (!fmt.channels) { res.error = 'fmt chunk declares 0 channels'; return res; }
  if (!fmt.sampleRate) res.warnings.push('fmt chunk declares a 0 Hz sample rate');
  const t = fmt.effectiveTag;
  let bytesPerSample = fmt.blockAlign && fmt.blockAlign % fmt.channels === 0 ? fmt.blockAlign / fmt.channels : Math.ceil(fmt.bitsPerSample / 8);
  if (bytesPerSample * 8 < fmt.bitsPerSample) bytesPerSample = Math.ceil(fmt.bitsPerSample / 8);
  if (fmt.blockAlign !== bytesPerSample * fmt.channels) res.warnings.push(`blockAlign ${fmt.blockAlign} does not match ${fmt.channels} x ${bytesPerSample} bytes`);
  res.bytesPerSample = bytesPerSample;
  const kind = t === 1 ? 'int' : t === 3 ? 'float' : t === 6 ? 'alaw' : t === 7 ? 'ulaw' : null;
  if (!kind) { res.error = `unsupported WAV encoding ${fmt.formatName}; expected PCM, IEEE float, A-law or mu-law (decode compressed audio to PCM first)`; return res; }
  if (kind === 'float' && bytesPerSample !== 4 && bytesPerSample !== 8) { res.error = `IEEE float with ${bytesPerSample * 8}-bit samples is not supported`; return res; }
  if (kind === 'int' && (bytesPerSample < 1 || bytesPerSample > 4)) { res.error = `integer PCM with ${bytesPerSample} bytes per sample is not supported (1-4)`; return res; }
  res.sampleKind = kind;
  const frameBytes = bytesPerSample * fmt.channels;
  res.frames = Math.floor(res.dataLength / frameBytes);
  if (res.dataLength % frameBytes) res.warnings.push(`data length ${res.dataLength} is not a multiple of the ${frameBytes}-byte frame; ${res.dataLength % frameBytes} bytes ignored`);
  res.ok = true;
  if (opts.decode === false) return res;
  const nch = fmt.channels, n = res.frames;
  for (let c = 0; c < nch; c++) res.channels.push(new Float32Array(n));
  const d0 = res.dataOffset;
  if (kind === 'int') {
    const scale = 1 / 2 ** (bytesPerSample * 8 - 1);
    if (bytesPerSample === 2 && !be) {
      for (let i = 0, p = d0; i < n; i++) for (let c = 0; c < nch; c++, p += 2) res.channels[c][i] = dv.getInt16(p, true) * scale;
    } else if (bytesPerSample === 1) {
      for (let i = 0, p = d0; i < n; i++) for (let c = 0; c < nch; c++, p++) res.channels[c][i] = (b[p] - 128) * scale;
    } else {
      for (let i = 0, p = d0; i < n; i++) for (let c = 0; c < nch; c++, p += bytesPerSample) res.channels[c][i] = readInt(b, p, bytesPerSample, be) * scale;
    }
  } else if (kind === 'float') {
    for (let i = 0, p = d0; i < n; i++) for (let c = 0; c < nch; c++, p += bytesPerSample) {
      const v = bytesPerSample === 4 ? dv.getFloat32(p, !be) : dv.getFloat64(p, !be);
      res.channels[c][i] = Number.isFinite(v) ? v : 0;
    }
  } else {
    const f = kind === 'alaw' ? alaw : ulaw;
    const sc = 1 / 32768;
    for (let i = 0, p = d0; i < n; i++) for (let c = 0; c < nch; c++, p++) res.channels[c][i] = f(b[p]) * sc;
  }
  return res;
}

/** Signed integer of `n` bytes (1..4) at p; 8-bit WAV is unsigned so it is re-centred. */
export function readInt(b, p, n, be = false) {
  if (n === 1) return b[p] - 128;
  let v = 0;
  if (be) for (let i = 0; i < n; i++) v = v * 256 + b[p + i];
  else for (let i = n - 1; i >= 0; i--) v = v * 256 + b[p + i];
  const lim = 2 ** (n * 8 - 1);
  return v >= lim ? v - 2 * lim : v;
}

/**
 * Interleaved integer samples (Int32Array) straight from the data chunk, for
 * LSB work. 8-bit samples are returned as their unsigned byte value (0..255)
 * because that is what LSB tools modify.
 */
export function rawIntSamples(wav, bytes) {
  const b = bytes;
  const n = wav.frames * wav.numChannels;
  const out = new Int32Array(n);
  const bps = wav.bytesPerSample;
  const be = wav.container === 'RIFX';
  for (let i = 0, p = wav.dataOffset; i < n; i++, p += bps) out[i] = bps === 1 ? b[p] : readInt(b, p, bps, be);
  return out;
}

/** Load audio from an op input string. Returns the parsed WAV or throws Error. */
export function loadWav(input) {
  const bytes = inputBytes(input);
  if (!bytes.length) throw new Error('empty input; expected WAV bytes as hex, base64, a data URL or an SWAV1 carrier');
  const w = parseWav(bytes);
  if (!w.ok) throw new Error(w.error);
  w.bytes = bytes;
  return w;
}

/** Mix channels to mono (or pick one: 'left' | 'right' | 'mid' | 'side' | index). */
export function selectChannel(channels, which = 'mix') {
  if (!channels.length) return new Float32Array(0);
  if (channels.length === 1) return channels[0];
  const L = channels[0], R = channels[1];
  if (which === 'left' || which === 0 || which === '0') return L;
  if (which === 'right' || which === 1 || which === '1') return R;
  if (/^\d+$/.test(String(which)) && channels[+which]) return channels[+which];
  const n = L.length;
  const out = new Float32Array(n);
  if (which === 'side' || which === 'diff') { for (let i = 0; i < n; i++) out[i] = (L[i] - R[i]) * 0.5; return out; }
  if (which === 'mid') { for (let i = 0; i < n; i++) out[i] = (L[i] + R[i]) * 0.5; return out; }
  const k = 1 / channels.length;
  for (const ch of channels) for (let i = 0; i < n; i++) out[i] += ch[i] * k;
  return out;
}

/**
 * Write PCM to WAV bytes. bits: 8 | 16 | 24 | 32 | 'float'. Values are clipped
 * to [-1, 1). Returns Uint8Array.
 */
export function writeWav(channels, sampleRate, bits = 16) {
  const nch = channels.length;
  const n = nch ? channels[0].length : 0;
  const isFloat = bits === 'float' || bits === 'f32';
  const bps = isFloat ? 4 : bits / 8;
  const dataLen = n * nch * bps;
  const out = new Uint8Array(44 + dataLen + (dataLen & 1));
  const dv = new DataView(out.buffer);
  const w = (o, s) => { for (let i = 0; i < 4; i++) out[o + i] = s.charCodeAt(i); };
  w(0, 'RIFF'); dv.setUint32(4, out.length - 8, true); w(8, 'WAVE');
  w(12, 'fmt '); dv.setUint32(16, 16, true); dv.setUint16(20, isFloat ? 3 : 1, true); dv.setUint16(22, nch, true);
  dv.setUint32(24, sampleRate, true); dv.setUint32(28, sampleRate * nch * bps, true); dv.setUint16(32, nch * bps, true); dv.setUint16(34, bps * 8, true);
  w(36, 'data'); dv.setUint32(40, dataLen, true);
  let p = 44;
  const max = isFloat ? 1 : 2 ** (bps * 8 - 1);
  for (let i = 0; i < n; i++) {
    for (let c = 0; c < nch; c++) {
      let v = channels[c][i];
      if (isFloat) { dv.setFloat32(p, v, true); p += 4; continue; }
      v = Math.round(v * max);
      if (v > max - 1) v = max - 1; else if (v < -max) v = -max;
      if (bps === 1) out[p] = v + 128;
      else if (bps === 2) dv.setInt16(p, v, true);
      else if (bps === 3) { out[p] = v & 255; out[p + 1] = (v >> 8) & 255; out[p + 2] = (v >> 16) & 255; }
      else dv.setInt32(p, v, true);
      p += bps;
    }
  }
  return out;
}

/** Encode binary output: 'hex' | 'base64' | 'dataurl' | 'text' | 'carrier' (SWAV1) */
export function encodeBytes(bytes, fmt = 'hex', mime = 'application/octet-stream') {
  switch (fmt) {
    case 'base64': return bytesToBase64(bytes);
    case 'dataurl': return `data:${mime};base64,` + bytesToBase64(bytes);
    case 'carrier': return 'SWAV1:' + bytesToBase64(bytes);
    case 'text': return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    case 'latin1': return latin1.decode(bytes);
    default: return bytesToHex(bytes);
  }
}

/** Pack a bit array (0/1 numbers) into bytes. msbFirst = true for MSB-first packing. */
export function packBits(bits, msbFirst = true, offset = 0) {
  const n = Math.floor((bits.length - offset) / 8);
  const out = new Uint8Array(Math.max(0, n));
  for (let i = 0; i < n; i++) {
    let v = 0;
    for (let k = 0; k < 8; k++) {
      const bit = bits[offset + i * 8 + k] & 1;
      v |= msbFirst ? bit << (7 - k) : bit << k;
    }
    out[i] = v;
  }
  return out;
}

/** Printable preview of bytes (non-printables as '.'). */
export function printable(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    s += c === 10 ? '\n' : (c >= 0x20 && c < 0x7f) ? String.fromCharCode(c) : '.';
  }
  return s;
}

/** Fraction of printable ASCII bytes. */
export function printableRatio(bytes) {
  if (!bytes.length) return 0;
  let k = 0;
  for (const c of bytes) if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) k++;
  return k / bytes.length;
}

const MAGICS = [
  ['PNG image', [0x89, 0x50, 0x4e, 0x47]], ['JPEG image', [0xff, 0xd8, 0xff]], ['GIF image', [0x47, 0x49, 0x46, 0x38]],
  ['ZIP archive', [0x50, 0x4b, 0x03, 0x04]], ['PDF document', [0x25, 0x50, 0x44, 0x46]], ['gzip', [0x1f, 0x8b]],
  ['RIFF', [0x52, 0x49, 0x46, 0x46]], ['7z archive', [0x37, 0x7a, 0xbc, 0xaf]], ['RAR archive', [0x52, 0x61, 0x72, 0x21]],
  ['bzip2', [0x42, 0x5a, 0x68]], ['ELF', [0x7f, 0x45, 0x4c, 0x46]], ['PE (MZ)', [0x4d, 0x5a]], ['OGG', [0x4f, 0x67, 0x67, 0x53]],
  ['ID3 / MP3', [0x49, 0x44, 0x33]], ['FLAC', [0x66, 0x4c, 0x61, 0x43]], ['xz', [0xfd, 0x37, 0x7a, 0x58, 0x5a]], ['BMP', [0x42, 0x4d]],
];
/** Name of a known file signature at offset 0, or ''. */
export function magicName(bytes) {
  for (const [name, sig] of MAGICS) {
    if (bytes.length >= sig.length && sig.every((v, i) => bytes[i] === v)) return name;
  }
  return '';
}

/** Common one-line description of a WAV for report headers. */
export function describeWav(w) {
  const f = w.format;
  return `${f.formatName}, ${w.numChannels} ch, ${w.sampleRate} Hz, ${f.bitsPerSample}-bit, ${w.frames} frames (${(w.frames / (w.sampleRate || 1)).toFixed(3)} s)`;
}

export function fmtTime(sec) {
  if (!Number.isFinite(sec)) return '?';
  const m = Math.floor(sec / 60);
  const s = sec - m * 60;
  return `${m}:${s.toFixed(3).padStart(6, '0')}`;
}

export function title(t) { return `${t}\n${'='.repeat(t.length)}`; }
