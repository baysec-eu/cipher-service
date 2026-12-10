/** Browser audio decoding helpers shared by the Steganography view. */

import { nativeSampleRate } from '../lib/stegformats/index.js';

// Encode an AudioBuffer as a 16-bit PCM little-endian WAV (interleaved).
export function audioBufferToWav(buffer) {
  const numCh = buffer.numberOfChannels;
  const sampleRate = buffer.sampleRate;
  const numFrames = buffer.length;
  const bytesPerSample = 2;
  const dataSize = numFrames * numCh * bytesPerSample;
  const ab = new ArrayBuffer(44 + dataSize);
  const view = new DataView(ab);
  const u8 = new Uint8Array(ab);
  const w = (off, str) => { for (let i = 0; i < str.length; i++) u8[off + i] = str.charCodeAt(i); };
  w(0, 'RIFF'); view.setUint32(4, 44 + dataSize - 8, true); w(8, 'WAVE');
  w(12, 'fmt '); view.setUint32(16, 16, true); view.setUint16(20, 1, true);
  view.setUint16(22, numCh, true); view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * numCh * bytesPerSample, true);
  view.setUint16(32, numCh * bytesPerSample, true); view.setUint16(34, 16, true);
  w(36, 'data'); view.setUint32(40, dataSize, true);
  const chans = [];
  for (let c = 0; c < numCh; c++) chans.push(buffer.getChannelData(c));
  let off = 44;
  for (let i = 0; i < numFrames; i++) {
    for (let c = 0; c < numCh; c++) {
      // Web Audio decodes integer PCM as s / 32768, so * 32768 restores 16-bit samples exactly.
      const v = Math.round(chans[c][i] * 32768);
      view.setInt16(off, v > 32767 ? 32767 : v < -32768 ? -32768 : v, true);
      off += 2;
    }
  }
  return new Uint8Array(ab);
}

// Decode any browser-decodable audio (MP3, Ogg, FLAC, M4A, WebM, AIFF, video
// soundtracks ...) to a 16-bit PCM WAV.
// The browser resamples to the AudioContext rate, so the context is created at
// the file's native rate when the headers reveal it.
export async function decodeToWav(buf) {
  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) throw new Error('Web Audio is unavailable in this browser.');
  const rate = nativeSampleRate(new Uint8Array(buf));
  let ac;
  try { ac = rate ? new Ctx({ sampleRate: rate }) : new Ctx(); } catch (e) { ac = new Ctx(); }
  try {
    const audioBuffer = await ac.decodeAudioData(buf.slice(0));
    return audioBufferToWav(audioBuffer);
  } catch (e) {
    throw new Error(`this browser cannot decode the audio (${e && e.message ? e.message : 'unsupported codec'})`);
  } finally {
    if (typeof ac.close === 'function') ac.close();
  }
}

