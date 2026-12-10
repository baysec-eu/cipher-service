/**
 * Steganography operations layer (single-text-input contract).
 *
 * The rich carrier-upload flow (decoding a real PNG/JPEG/WAV, previews, PSNR)
 * is driven by the MediaSteganography React component, which uses the browser
 * canvas / Web Audio to turn an uploaded file into a pixel / sample buffer.
 * That component is NOT mounted here - it is wired in a later UI wave.
 *
 * Because an operation receives a single text `input`, these ops carry the
 * carrier as a compact, self-describing text container that is independent of
 * the browser canvas and fully round-trippable in Node:
 *
 *   Image carrier : "SIMG1:" + base64( "SIMG" + u32le width + u32le height + RGBA bytes )
 *   Audio carrier : "SWAV1:" + base64( raw WAV file bytes )
 *
 * steg_embed takes the carrier as `input`, the secret + technique + password as
 * params, and returns the MODIFIED carrier (same text container). steg_extract
 * takes the modified carrier and returns the recovered message. The UI component
 * can reuse encode/decode here to bridge a real image to this container.
 */

import {
  lsbEmbed, lsbExtract,
  lsbEnhancedEmbed, lsbEnhancedExtract,
  dctEmbed, dctExtract,
  dwtEmbed, dwtExtract,
  adaptiveEmbed, adaptiveExtract,
  spreadSpectrumEmbed, spreadSpectrumExtract,
  pvrEmbed, pvrExtract
} from '../steganography.js';
import { audioLSBEmbed, audioLSBExtract } from './audioSteganography.js';

const IMAGE_PREFIX = 'SIMG1:';
const AUDIO_PREFIX = 'SWAV1:';
const IMAGE_MAGIC = [0x53, 0x49, 0x4D, 0x47]; // "SIMG"

export const IMAGE_TECHNIQUES = ['lsb', 'lsb_enhanced', 'pvd', 'adaptive', 'dct', 'dwt', 'spread_spectrum'];

const IMAGE_TECH_MAP = {
  lsb: { embed: lsbEmbed, extract: lsbExtract },
  lsb_enhanced: { embed: lsbEnhancedEmbed, extract: lsbEnhancedExtract },
  pvd: { embed: pvrEmbed, extract: pvrExtract },
  adaptive: { embed: adaptiveEmbed, extract: adaptiveExtract },
  dct: { embed: dctEmbed, extract: dctExtract },
  dwt: { embed: dwtEmbed, extract: dwtExtract },
  spread_spectrum: { embed: spreadSpectrumEmbed, extract: spreadSpectrumExtract }
};

// ---------------------------------------------------------------------------
// base64 helpers (browser + Node both expose btoa/atob; the SSR test polyfills
// them in binary mode). These operate on raw bytes via a latin1 binary string.
// ---------------------------------------------------------------------------
function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// ---------------------------------------------------------------------------
// Image carrier container
// ---------------------------------------------------------------------------
/**
 * Encode a raw RGBA pixel buffer into an image carrier string.
 * @param {number} width
 * @param {number} height
 * @param {Uint8Array|Uint8ClampedArray} rgba - length must be width*height*4
 * @returns {string} carrier string
 */
export function encodeImageCarrier(width, height, rgba) {
  const w = width >>> 0;
  const h = height >>> 0;
  if (rgba.length !== w * h * 4) {
    throw new Error('RGBA buffer length does not match width*height*4');
  }
  const buf = new Uint8Array(12 + rgba.length);
  buf.set(IMAGE_MAGIC, 0);
  buf[4] = w & 0xff; buf[5] = (w >>> 8) & 0xff; buf[6] = (w >>> 16) & 0xff; buf[7] = (w >>> 24) & 0xff;
  buf[8] = h & 0xff; buf[9] = (h >>> 8) & 0xff; buf[10] = (h >>> 16) & 0xff; buf[11] = (h >>> 24) & 0xff;
  buf.set(rgba instanceof Uint8Array ? rgba : new Uint8Array(rgba.buffer, rgba.byteOffset, rgba.length), 12);
  return IMAGE_PREFIX + bytesToBase64(buf);
}

/**
 * Decode an image carrier string into {data, width, height}.
 * @param {string} input
 * @returns {{data: Uint8ClampedArray, width: number, height: number}}
 */
/** Width and height from the SIMG header only (no decode of the pixel data). */
function carrierDims(input) {
  const t = typeof input === 'string' ? input.trim() : '';
  if (t.startsWith(IMAGE_PREFIX)) {
    try {
      const h = base64ToBytes(t.slice(IMAGE_PREFIX.length, IMAGE_PREFIX.length + 16));
      if (h.length >= 12 && h[0] === IMAGE_MAGIC[0] && h[1] === IMAGE_MAGIC[1] && h[2] === IMAGE_MAGIC[2] && h[3] === IMAGE_MAGIC[3]) {
        const width = h[4] | (h[5] << 8) | (h[6] << 16) | (h[7] << 24), height = h[8] | (h[9] << 8) | (h[10] << 16) | (h[11] << 24);
        if (width > 0 && height > 0) return { width, height };
      }
    } catch (e) { /* fall back to the full decode */ }
  }
  const { width, height } = decodeImageCarrier(input);
  return { width, height };
}

export function decodeImageCarrier(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new Error('No image: upload an image file (PNG, BMP, GIF, TIFF, JPEG) or feed the image output of an earlier step');
  }
  let payload = input.trim();
  if (payload.startsWith(IMAGE_PREFIX)) {
    payload = payload.slice(IMAGE_PREFIX.length);
  } else if (payload.startsWith('data:image') || /^(89504e47|ffd8ff|47494638|52494646)/i.test(payload)) {
    throw new Error('the image arrived as text (hex / data URL) - give this operation the image itself: upload the file, or feed the image output (bytes) of an earlier step');
  }
  let buf;
  try {
    buf = base64ToBytes(payload);
  } catch (e) {
    throw new Error('Invalid image carrier: not valid base64');
  }
  if (buf.length < 12 || buf[0] !== IMAGE_MAGIC[0] || buf[1] !== IMAGE_MAGIC[1] || buf[2] !== IMAGE_MAGIC[2] || buf[3] !== IMAGE_MAGIC[3]) {
    throw new Error('Invalid image carrier: missing SIMG header');
  }
  const width = buf[4] | (buf[5] << 8) | (buf[6] << 16) | (buf[7] << 24);
  const height = buf[8] | (buf[9] << 8) | (buf[10] << 16) | (buf[11] << 24);
  if (width <= 0 || height <= 0 || buf.length < 12 + width * height * 4) {
    throw new Error('Invalid image carrier: truncated pixel data');
  }
  const data = new Uint8ClampedArray(buf.buffer, buf.byteOffset + 12, width * height * 4);
  // Copy out so the returned buffer is standalone
  return { data: new Uint8ClampedArray(data), width, height };
}

// ---------------------------------------------------------------------------
// Audio carrier container (raw WAV bytes)
// ---------------------------------------------------------------------------
export function encodeAudioCarrier(wavBytes) {
  const bytes = wavBytes instanceof Uint8Array ? wavBytes
    : wavBytes instanceof ArrayBuffer ? new Uint8Array(wavBytes)
    : new Uint8Array(wavBytes.buffer || wavBytes);
  return AUDIO_PREFIX + bytesToBase64(bytes);
}

export function decodeAudioCarrier(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new Error('No audio carrier supplied. Expected an "SWAV1:" WAV carrier.');
  }
  let payload = input.trim();
  if (payload.startsWith(AUDIO_PREFIX)) payload = payload.slice(AUDIO_PREFIX.length);
  let bytes;
  try {
    bytes = base64ToBytes(payload);
  } catch (e) {
    throw new Error('Invalid audio carrier: not valid base64');
  }
  if (bytes.length < 44 || bytes[0] !== 0x52 || bytes[1] !== 0x49 || bytes[2] !== 0x46 || bytes[3] !== 0x46) {
    throw new Error('Invalid audio carrier: not a RIFF/WAV container');
  }
  // Return an ArrayBuffer sized exactly to the WAV bytes
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length);
}

// ---------------------------------------------------------------------------
// Technique option builders
// ---------------------------------------------------------------------------
function buildImageOptions(technique, password) {
  const pw = password && String(password).length > 0 ? String(password) : undefined;
  switch (technique) {
    case 'lsb':
      return {};
    case 'lsb_enhanced':
      // Sequential embedding keeps round-trip robust on any carrier; flags are
      // stored in the header so extraction mirrors automatically.
      return { password: pw, useAdaptiveEmbedding: false, useMagicMatrix: true, encryptMessage: true };
    case 'pvd':
      return {};
    case 'adaptive':
      return { useRedundancy: true };
    case 'dct':
      return { channel: 1, quantStep: 16 };
    case 'dwt':
      return { channel: 1, levels: 2, quantStep: 16 };
    case 'spread_spectrum':
      return { password: pw, embeddingStrength: 2, useErrorCorrection: true };
    default:
      return {};
  }
}

function normaliseTechnique(technique) {
  const t = (technique && String(technique).trim()) || 'lsb';
  if (!IMAGE_TECH_MAP[t]) {
    throw new Error(`Unknown steganography technique '${t}'. Supported: ${IMAGE_TECHNIQUES.join(', ')}`);
  }
  return t;
}

// ---------------------------------------------------------------------------
// Operation functions (registered in index.js)
// ---------------------------------------------------------------------------
/**
 * steg_embed: hide a message inside an image carrier.
 * @param {string} input - image carrier ("SIMG1:...")
 * @param {string} message - secret message
 * @param {string} technique - one of IMAGE_TECHNIQUES
 * @param {string} password - optional (used by lsb_enhanced / spread_spectrum)
 * @returns {string} modified image carrier
 */
export function stegEmbedImage(input, message, technique, password) {
  const tech = normaliseTechnique(technique);
  const carrier = decodeImageCarrier(input);
  const msg = message == null ? '' : String(message);
  if (msg.length === 0) {
    throw new Error('Nothing to hide: the secret message is empty.');
  }
  const opts = buildImageOptions(tech, password);
  const imageData = { data: carrier.data, width: carrier.width, height: carrier.height };
  const modified = IMAGE_TECH_MAP[tech].embed(imageData, msg, opts);
  return encodeImageCarrier(carrier.width, carrier.height, modified);
}

/**
 * steg_extract: recover a message from an image carrier.
 * @param {string} input - modified image carrier
 * @param {string} technique - must match the embed technique
 * @param {string} password - must match the embed password (if any)
 * @param {string} original - ONLY for spread_spectrum: the original (cover) carrier
 * @returns {string} recovered message
 */
/** Pixel-level embed / extract (no SIMG base64 round trip): { data, width, height } in, RGBA / string out. */
export function stegEmbedPixels(imageData, message, technique, password) {
  const tech = normaliseTechnique(technique);
  if (!message) throw new Error('Nothing to hide: the secret message is empty.');
  return IMAGE_TECH_MAP[tech].embed(imageData, String(message), buildImageOptions(tech, password));
}
export function stegExtractPixels(imageData, technique, password, originalImageData) {
  const tech = normaliseTechnique(technique);
  const opts = buildImageOptions(tech, password);
  if (tech === 'spread_spectrum') return spreadSpectrumExtract(imageData, originalImageData, opts);
  return IMAGE_TECH_MAP[tech].extract(imageData, opts);
}

export function stegExtractImage(input, technique, password, original) {
  const tech = normaliseTechnique(technique);
  const carrier = decodeImageCarrier(input);
  const opts = buildImageOptions(tech, password);
  const imageData = { data: carrier.data, width: carrier.width, height: carrier.height };

  if (tech === 'spread_spectrum') {
    if (!original || String(original).trim() === '') {
      throw new Error('Spread-spectrum extraction requires the original (cover) carrier in stegOriginal.');
    }
    const orig = decodeImageCarrier(original);
    const origData = { data: orig.data, width: orig.width, height: orig.height };
    return spreadSpectrumExtract(imageData, origData, opts);
  }
  return IMAGE_TECH_MAP[tech].extract(imageData, opts);
}

/**
 * steg_analyze_capacity: report how many bytes a carrier+technique can hold.
 * @param {string} input - image carrier
 * @param {string} technique
 * @returns {string} formatted capacity report
 */
export function stegAnalyzeCapacity(input, technique) {
  const tech = normaliseTechnique(technique);
  const { width, height } = carrierDims(input);
  const pixels = width * height;
  let maxBytes;
  let note = '';
  switch (tech) {
    case 'lsb':
      maxBytes = Math.floor(pixels * 3 / 8) - 4; break;
    case 'lsb_enhanced':
      maxBytes = Math.floor((pixels * 3 - 64) / 8); note = 'header 64 bits, optional MLEA + magic matrix'; break;
    case 'pvd':
      maxBytes = Math.floor((Math.floor(pixels / 2) - 32) / 8); note = 'single channel, 1 bit / 2 pixels (simplified)'; break;
    case 'adaptive':
      maxBytes = Math.floor((Math.floor(pixels * 0.2) - 56) / 16); note = 'edge/texture-adaptive, 3x redundancy'; break;
    case 'dct': {
      const blocks = Math.floor(width / 8) * Math.floor(height / 8);
      maxBytes = Math.floor((blocks * 39 - 32) / 8); note = 'mid-frequency DCT coefficients of luminance, 8x8 blocks (one flag coefficient per block)'; break;
    }
    case 'dwt': {
      // 2-level Haar on 4x4 tiles: 15 detail coefficients per tile (tiles that would clip are skipped).
      const tiles = Math.floor(width / 4) * Math.floor(height / 4);
      maxBytes = Math.floor((tiles * 14 - 32) / 8); note = 'Haar detail coefficients of luminance, 2 levels, 4x4 tiles (one flag coefficient per tile)'; break;
    }
    case 'spread_spectrum': {
      const locations = (width - 2) * (height - 2) * 3;
      const bits = Math.floor((locations - 56 * 31) / 31);
      maxBytes = Math.floor(Math.floor(bits / 8) / 3); note = '31-chip spreading, 3x ECC, needs original to extract'; break;
    }
    default:
      maxBytes = 0;
  }
  maxBytes = Math.max(0, maxBytes);
  const lines = [
    `Technique: ${tech}`,
    `Carrier: ${width}x${height} (${pixels} pixels)`,
    `Max payload: ${maxBytes} bytes`
  ];
  if (note) lines.push(`Note: ${note}`);
  return lines.join('\n');
}

/**
 * steg_audio_embed: hide a message inside a WAV audio carrier (LSB).
 * @param {string} input - audio carrier ("SWAV1:...")
 * @param {string} message - secret message
 * @returns {string} modified audio carrier
 */
export function stegEmbedAudio(input, message) {
  const wav = decodeAudioCarrier(input);
  const msg = message == null ? '' : String(message);
  if (msg.length === 0) {
    throw new Error('Nothing to hide: the secret message is empty.');
  }
  const modified = audioLSBEmbed(wav, msg, {});
  return encodeAudioCarrier(modified);
}

/**
 * steg_audio_extract: recover a message from a WAV audio carrier.
 * @param {string} input - modified audio carrier
 * @returns {string} recovered message
 */
export function stegExtractAudio(input) {
  const wav = decodeAudioCarrier(input);
  return audioLSBExtract(wav, {});
}

// ---------------------------------------------------------------------------
// Synthetic carrier generators (used by tests; also handy for the UI to seed a
// demo carrier without an upload).
// ---------------------------------------------------------------------------
/**
 * Build a textured, mid-range synthetic image carrier (deterministic).
 */
export function makeSyntheticImageCarrier(width = 64, height = 64, seed = 1) {
  const rgba = new Uint8Array(width * height * 4);
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let i = 0; i < width * height; i++) {
    rgba[i * 4] = Math.floor(60 + rnd() * 140);
    rgba[i * 4 + 1] = Math.floor(60 + rnd() * 140);
    rgba[i * 4 + 2] = Math.floor(60 + rnd() * 140);
    rgba[i * 4 + 3] = 255;
  }
  return encodeImageCarrier(width, height, rgba);
}

/**
 * Build a 16-bit mono WAV synthetic audio carrier (deterministic).
 */
export function makeSyntheticAudioCarrier(numSamples = 4000, seed = 3, sampleRate = 8000) {
  const numChannels = 1;
  const bytesPerSample = 2;
  const dataSize = numSamples * numChannels * bytesPerSample;
  const buffer = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buffer);
  const u8 = new Uint8Array(buffer);
  u8.set([0x52, 0x49, 0x46, 0x46], 0); view.setUint32(4, 44 + dataSize - 8, true);
  u8.set([0x57, 0x41, 0x56, 0x45], 8);
  u8.set([0x66, 0x6D, 0x74, 0x20], 12); view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); view.setUint16(22, numChannels, true);
  view.setUint32(24, sampleRate, true); view.setUint32(28, sampleRate * numChannels * bytesPerSample, true);
  view.setUint16(32, numChannels * bytesPerSample, true); view.setUint16(34, 16, true);
  u8.set([0x64, 0x61, 0x74, 0x61], 36); view.setUint32(40, dataSize, true);
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  let off = 44;
  for (let i = 0; i < numSamples * numChannels; i++) { view.setInt16(off, Math.floor((rnd() - 0.5) * 20000), true); off += 2; }
  return encodeAudioCarrier(new Uint8Array(buffer));
}
