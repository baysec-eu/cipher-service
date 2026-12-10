/**
 * Steganalysis layer: SEE and DETECT hidden data in images and audio.
 *
 * All ops take a single text `input` and return a STRING (never throw: internal
 * failures are reported as a readable "Error: ..." line). Carriers arrive as the
 * same self-describing text containers the media-steganography ops use:
 *
 *   Image : "SIMG1:" + base64("SIMG" + u32le w + u32le h + RGBA bytes)
 *   Audio : "SWAV1:" + base64(raw WAV bytes)   (bare base64 WAV also accepted)
 *
 * VIEWABLE outputs (spectrogram, DFT, histogram image) are emitted either as a
 * fresh "SIMG1:" RGBA carrier (the forensics / stego image viewer renders it) or
 * as a PNG data-URL built here by a from-scratch minimal PNG encoder (stored
 * DEFLATE blocks + CRC32 + Adler32 - no canvas, no deps).
 *
 * The FFT is implemented from scratch: iterative radix-2 Cooley-Tukey for
 * power-of-two lengths, and Bluestein's chirp-z transform (zero-padded to a
 * power of two) for arbitrary lengths.
 *
 * Numeric cores are exported alongside the op wrappers so tests can assert on
 * ground-truth values (bin energy, estimated embedding rate, chi-square p).
 */

import { decodeImageCarrier, decodeAudioCarrier, encodeImageCarrier } from './mediaOps.js';

// ===========================================================================
// FFT (from scratch): radix-2 Cooley-Tukey + Bluestein for non-power-of-2
// ===========================================================================

function isPow2(n) { return n > 0 && (n & (n - 1)) === 0; }

/**
 * In-place iterative radix-2 Cooley-Tukey FFT. re/im are Float64Array of equal
 * power-of-two length. inverse=true computes the inverse DFT (normalised by n).
 */
export function fftRadix2(re, im, inverse = false) {
  const n = re.length;
  if (n <= 1) return;
  if (!isPow2(n)) throw new Error('fftRadix2 requires a power-of-two length');
  // bit-reversal permutation
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const tr = re[i]; re[i] = re[j]; re[j] = tr;
      const ti = im[i]; im[i] = im[j]; im[j] = ti;
    }
  }
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (inverse ? 2 : -2) * Math.PI / len;
    const wr = Math.cos(ang), wi = Math.sin(ang);
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let cr = 1, ci = 0;
      for (let k = 0; k < half; k++) {
        const a = i + k, b = i + k + half;
        const tr = re[b] * cr - im[b] * ci;
        const ti = re[b] * ci + im[b] * cr;
        re[b] = re[a] - tr; im[b] = im[a] - ti;
        re[a] += tr; im[a] += ti;
        const ncr = cr * wr - ci * wi;
        ci = cr * wi + ci * wr;
        cr = ncr;
      }
    }
  }
  if (inverse) {
    for (let i = 0; i < n; i++) { re[i] /= n; im[i] /= n; }
  }
}

/**
 * Bluestein's algorithm: DFT of arbitrary length n via a convolution evaluated
 * with power-of-two FFTs. inverse=true computes the inverse DFT (normalised).
 */
export function fftBluestein(re, im, inverse = false) {
  const n = re.length;
  if (n <= 1) return;
  // chirp exp(-/+ i*pi*k^2/n); reduce k^2 mod 2n for precision on large k
  const cosT = new Float64Array(n);
  const sinT = new Float64Array(n);
  const sign = inverse ? 1 : -1;
  for (let k = 0; k < n; k++) {
    const j = (k * k) % (2 * n);
    const ang = sign * Math.PI * j / n;
    cosT[k] = Math.cos(ang);
    sinT[k] = Math.sin(ang);
  }
  let m = 1;
  while (m < 2 * n - 1) m <<= 1;
  const ar = new Float64Array(m), ai = new Float64Array(m);
  for (let k = 0; k < n; k++) {
    ar[k] = re[k] * cosT[k] - im[k] * sinT[k];
    ai[k] = re[k] * sinT[k] + im[k] * cosT[k];
  }
  // b[k] = conj(chirp[k]); symmetric b[m-k]=b[k]
  const br = new Float64Array(m), bi = new Float64Array(m);
  br[0] = cosT[0]; bi[0] = -sinT[0];
  for (let k = 1; k < n; k++) {
    br[k] = cosT[k]; bi[k] = -sinT[k];
    br[m - k] = cosT[k]; bi[m - k] = -sinT[k];
  }
  fftRadix2(ar, ai, false);
  fftRadix2(br, bi, false);
  for (let k = 0; k < m; k++) {
    const r = ar[k] * br[k] - ai[k] * bi[k];
    const i2 = ar[k] * bi[k] + ai[k] * br[k];
    ar[k] = r; ai[k] = i2;
  }
  fftRadix2(ar, ai, true);
  for (let k = 0; k < n; k++) {
    re[k] = ar[k] * cosT[k] - ai[k] * sinT[k];
    im[k] = ar[k] * sinT[k] + ai[k] * cosT[k];
  }
  if (inverse) {
    for (let k = 0; k < n; k++) { re[k] /= n; im[k] /= n; }
  }
}

/** General FFT dispatcher: picks radix-2 or Bluestein by length. */
export function fft(re, im, inverse = false) {
  const n = re.length;
  if (n <= 1) return;
  if (isPow2(n)) fftRadix2(re, im, inverse);
  else fftBluestein(re, im, inverse);
}

// ===========================================================================
// Small helpers: byte coercion, hex, base64
// ===========================================================================

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function hexToBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

// ===========================================================================
// Colormaps
// ===========================================================================

// 16-stop viridis approximation (perceptually uniform, matplotlib default).
const VIRIDIS = [
  [68, 1, 84], [71, 19, 101], [72, 36, 117], [69, 55, 129], [64, 71, 136],
  [57, 86, 140], [51, 99, 141], [45, 112, 142], [40, 125, 142], [35, 138, 141],
  [31, 150, 139], [33, 163, 133], [53, 174, 120], [93, 185, 99], [145, 194, 66],
  [253, 231, 37]
];

function colormapRGB(t, name) {
  let v = t;
  if (v < 0) v = 0; else if (v > 1) v = 1;
  if (name === 'viridis') {
    const x = v * (VIRIDIS.length - 1);
    const i = Math.floor(x);
    const f = x - i;
    const a = VIRIDIS[i];
    const b = VIRIDIS[Math.min(i + 1, VIRIDIS.length - 1)];
    return [
      Math.round(a[0] + (b[0] - a[0]) * f),
      Math.round(a[1] + (b[1] - a[1]) * f),
      Math.round(a[2] + (b[2] - a[2]) * f)
    ];
  }
  // grayscale (default)
  const g = Math.round(v * 255);
  return [g, g, g];
}

// ===========================================================================
// Minimal PNG encoder (from scratch): stored DEFLATE + CRC32 + Adler32
// ===========================================================================

let CRC_TABLE = null;
function crc32(bytes) {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

function adler32(bytes) {
  let a = 1, b = 0;
  const MOD = 65521;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

function zlibStored(raw) {
  // zlib header (CMF=0x78, FLG=0x01) + stored DEFLATE blocks + adler32
  const blocks = [];
  let off = 0;
  while (off < raw.length) {
    const len = Math.min(65535, raw.length - off);
    const final = (off + len >= raw.length) ? 1 : 0;
    const hdr = new Uint8Array(5);
    hdr[0] = final;
    hdr[1] = len & 0xFF; hdr[2] = (len >>> 8) & 0xFF;
    hdr[3] = (~len) & 0xFF; hdr[4] = ((~len) >>> 8) & 0xFF;
    blocks.push(hdr, raw.subarray(off, off + len));
    off += len;
  }
  if (raw.length === 0) {
    blocks.push(new Uint8Array([1, 0, 0, 0xFF, 0xFF]));
  }
  let total = 2 + 4;
  for (const bl of blocks) total += bl.length;
  const out = new Uint8Array(total);
  out[0] = 0x78; out[1] = 0x01;
  let p = 2;
  for (const bl of blocks) { out.set(bl, p); p += bl.length; }
  const ad = adler32(raw);
  out[p] = (ad >>> 24) & 0xFF; out[p + 1] = (ad >>> 16) & 0xFF;
  out[p + 2] = (ad >>> 8) & 0xFF; out[p + 3] = ad & 0xFF;
  return out;
}

function pngChunk(type, data) {
  const out = new Uint8Array(12 + data.length);
  const len = data.length;
  out[0] = (len >>> 24) & 0xFF; out[1] = (len >>> 16) & 0xFF;
  out[2] = (len >>> 8) & 0xFF; out[3] = len & 0xFF;
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const crc = crc32(out.subarray(4, 8 + data.length));
  const o = 8 + data.length;
  out[o] = (crc >>> 24) & 0xFF; out[o + 1] = (crc >>> 16) & 0xFF;
  out[o + 2] = (crc >>> 8) & 0xFF; out[o + 3] = crc & 0xFF;
  return out;
}

/** Encode an RGBA buffer into PNG bytes (color type 6, 8-bit). */
export function encodePNG(width, height, rgba) {
  const sig = new Uint8Array([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  const ihdr = new Uint8Array(13);
  ihdr[0] = (width >>> 24) & 0xFF; ihdr[1] = (width >>> 16) & 0xFF;
  ihdr[2] = (width >>> 8) & 0xFF; ihdr[3] = width & 0xFF;
  ihdr[4] = (height >>> 24) & 0xFF; ihdr[5] = (height >>> 16) & 0xFF;
  ihdr[6] = (height >>> 8) & 0xFF; ihdr[7] = height & 0xFF;
  ihdr[8] = 8;   // bit depth
  ihdr[9] = 6;   // color type RGBA
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0; // compression, filter, interlace
  // raw scanlines: filter byte 0 + row RGBA
  const raw = new Uint8Array(height * (1 + width * 4));
  let p = 0;
  for (let y = 0; y < height; y++) {
    raw[p++] = 0;
    const rowStart = y * width * 4;
    raw.set(rgba.subarray(rowStart, rowStart + width * 4), p);
    p += width * 4;
  }
  const idatData = zlibStored(raw);
  const chunks = [
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idatData),
    pngChunk('IEND', new Uint8Array(0))
  ];
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

function pngDataUrl(width, height, rgba) {
  return 'data:image/png;base64,' + bytesToBase64(encodePNG(width, height, rgba));
}

/**
 * Emit a VIEWABLE image from an RGBA buffer in the requested format.
 *   'carrier' (default) -> SIMG1: RGBA carrier (rendered by the image viewer)
 *   'png'               -> PNG data-URL
 *   'both'              -> carrier, then the data-URL on the next line
 */
function emitImage(width, height, rgba, format) {
  const fmt = (format && String(format)) || 'carrier';
  const carrier = encodeImageCarrier(width, height, rgba);
  if (fmt === 'png') return pngDataUrl(width, height, rgba);
  if (fmt === 'both') return carrier + '\n' + pngDataUrl(width, height, rgba);
  return carrier;
}

// ===========================================================================
// WAV parsing (16/8/24/32-bit PCM + 32-bit float), returns mono float samples
// ===========================================================================

/**
 * Parse a WAV ArrayBuffer/Uint8Array into { sampleRate, channels, samples }.
 * samples is a Float32Array of the FIRST channel normalised to [-1, 1] (mono
 * view - enough for spectrogram / chi-square). Also returns int16 LSB-plane
 * accessor data when applicable via `int16` (first channel, raw integers).
 */
export function parseWav(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 44 || bytes[0] !== 0x52 || bytes[1] !== 0x49 || bytes[2] !== 0x46 || bytes[3] !== 0x46) {
    throw new Error('not a RIFF/WAV container');
  }
  let channels = 1, sampleRate = 8000, bitsPerSample = 16, audioFormat = 1;
  let dataOffset = -1, dataSize = 0;
  let off = 12;
  while (off + 8 <= bytes.length) {
    const id = String.fromCharCode(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]);
    const size = dv.getUint32(off + 4, true);
    const body = off + 8;
    if (id === 'fmt ') {
      audioFormat = dv.getUint16(body, true);
      channels = dv.getUint16(body + 2, true) || 1;
      sampleRate = dv.getUint32(body + 4, true) || 8000;
      bitsPerSample = dv.getUint16(body + 14, true) || 16;
    } else if (id === 'data') {
      dataOffset = body;
      dataSize = size;
      break;
    }
    off = body + size + (size & 1);
  }
  if (dataOffset < 0) throw new Error('WAV has no data chunk');
  if (dataOffset + dataSize > bytes.length) dataSize = bytes.length - dataOffset;

  const bytesPerSample = Math.max(1, bitsPerSample >> 3);
  const frameSize = bytesPerSample * channels;
  const numFrames = Math.floor(dataSize / frameSize);
  const samples = new Float32Array(numFrames);
  const int16 = (bitsPerSample === 16) ? new Int16Array(numFrames) : null;

  for (let i = 0; i < numFrames; i++) {
    const p = dataOffset + i * frameSize; // first channel
    let v = 0;
    if (audioFormat === 3 && bitsPerSample === 32) {
      v = dv.getFloat32(p, true);
    } else if (bitsPerSample === 8) {
      v = (bytes[p] - 128) / 128; // unsigned 8-bit PCM
    } else if (bitsPerSample === 16) {
      const s = dv.getInt16(p, true);
      if (int16) int16[i] = s;
      v = s / 32768;
    } else if (bitsPerSample === 24) {
      let s = bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16);
      if (s & 0x800000) s |= ~0xFFFFFF;
      v = s / 8388608;
    } else if (bitsPerSample === 32) {
      v = dv.getInt32(p, true) / 2147483648;
    }
    samples[i] = v;
  }
  return { sampleRate, channels, bitsPerSample, audioFormat, samples, int16 };
}

function readAudioInput(input) {
  const s = (input == null ? '' : String(input)).trim();
  if (s === '') throw new Error('No audio supplied. Expected an "SWAV1:" WAV carrier (or WAV bytes as base64/hex).');
  // hex WAV?
  if (/^(52494646|RIFF)/i.test(s) && /^[0-9a-fA-F\s]+$/.test(s)) {
    const b = hexToBytes(s);
    if (b && b.length >= 44 && b[0] === 0x52 && b[1] === 0x49) return b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
  }
  // SWAV1 carrier or bare base64 WAV (decodeAudioCarrier handles both)
  return decodeAudioCarrier(s);
}

// ===========================================================================
// Image pixel access
// ===========================================================================

function readImage(input) {
  return decodeImageCarrier(input);
}

/** Row-major luminance (0..255) for a decoded image. */
function toGray(img) {
  const { data, width, height } = img;
  const g = new Float64Array(width * height);
  for (let i = 0; i < width * height; i++) {
    const r = data[i * 4], gg = data[i * 4 + 1], b = data[i * 4 + 2];
    g[i] = 0.299 * r + 0.587 * gg + 0.114 * b;
  }
  return g;
}

/** Flatten R,G,B channel samples (skip alpha) into a single Uint8 array. */
function channelSamples(img) {
  const { data, width, height } = img;
  const n = width * height;
  const out = new Uint8Array(n * 3);
  let p = 0;
  for (let i = 0; i < n; i++) {
    out[p++] = data[i * 4];
    out[p++] = data[i * 4 + 1];
    out[p++] = data[i * 4 + 2];
  }
  return out;
}

// ===========================================================================
// Chi-square LSB test (Westfeld-Pfitzmann) + regularized incomplete gamma
// ===========================================================================

function gammaln(x) {
  const cof = [76.18009172947146, -86.50532032941677, 24.01409824083091,
    -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x;
  let tmp = x + 5.5;
  tmp -= (x + 0.5) * Math.log(tmp);
  let ser = 1.000000000190015;
  for (let j = 0; j < 6; j++) { y += 1; ser += cof[j] / y; }
  return -tmp + Math.log(2.5066282746310005 * ser / x);
}

// lower regularized incomplete gamma P(a, x)
function gammp(a, x) {
  if (x <= 0) return 0;
  if (x < a + 1) {
    // series
    let ap = a, sum = 1 / a, del = sum;
    for (let n = 0; n < 500; n++) {
      ap += 1;
      del *= x / ap;
      sum += del;
      if (Math.abs(del) < Math.abs(sum) * 1e-14) break;
    }
    return sum * Math.exp(-x + a * Math.log(x) - gammaln(a));
  }
  // continued fraction for Q, then P = 1 - Q
  const FPMIN = 1e-300;
  let b = x + 1 - a, c = 1 / FPMIN, d = 1 / b, h = d;
  for (let i = 1; i < 500; i++) {
    const an = -i * (i - a);
    b += 2;
    d = an * d + b; if (Math.abs(d) < FPMIN) d = FPMIN;
    c = b + an / c; if (Math.abs(c) < FPMIN) c = FPMIN;
    d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < 1e-14) break;
  }
  const q = Math.exp(-x + a * Math.log(x) - gammaln(a)) * h;
  return 1 - q;
}

/**
 * Chi-square LSB attack over a value array (0..maxVal). Returns the embedding
 * probability p (0..1), the chi-square statistic and degrees of freedom.
 * High p (toward 1) => the pairs-of-values histogram has been equalised, the
 * signature of LSB replacement. Clean, structured carriers score near 0.
 */
export function chiSquareLSB(values, maxVal = 255) {
  const pairs = (maxVal + 1) >> 1;
  const hist = new Float64Array(maxVal + 1);
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    if (v >= 0 && v <= maxVal) hist[v]++;
  }
  let chi = 0, df = 0;
  for (let k = 0; k < pairs; k++) {
    const observed = hist[2 * k];
    const expected = (hist[2 * k] + hist[2 * k + 1]) / 2;
    if (expected < 4) continue; // skip low-count categories
    df++;
    const diff = observed - expected;
    chi += (diff * diff) / expected;
  }
  if (df < 1) return { p: 0, chi: 0, df: 0 };
  const p = 1 - gammp(df / 2, chi / 2); // probability of embedding
  return { p, chi, df };
}

// ===========================================================================
// RS analysis (Fridrich-Goljan-Du)
// ===========================================================================

function flipLSB(v) { return v ^ 1; }            // F1 : 2m <-> 2m+1
function flipNeg(v) { return ((v + 1) ^ 1) - 1; } // F-1: 2m <-> 2m-1

function groupDiscrim(g) {
  let s = 0;
  for (let i = 1; i < g.length; i++) s += Math.abs(g[i] - g[i - 1]);
  return s;
}

function rsCounts(samples, mask, flipFn) {
  const gl = mask.length;
  let R = 0, S = 0;
  const g = new Array(gl), fg = new Array(gl);
  const nGroups = Math.floor(samples.length / gl);
  for (let gi = 0; gi < nGroups; gi++) {
    const base = gi * gl;
    for (let j = 0; j < gl; j++) {
      const v = samples[base + j];
      g[j] = v;
      fg[j] = mask[j] === 1 ? flipFn(v) : (mask[j] === -1 ? (flipFn === flipLSB ? flipNeg(v) : flipLSB(v)) : v);
    }
    // Clamp flipped values into range (flipNeg(0) = -1, flipLSB on 255 -> 254 ok)
    for (let j = 0; j < gl; j++) {
      if (fg[j] < 0) fg[j] = 1;
      else if (fg[j] > 255) fg[j] = 254;
    }
    const f0 = groupDiscrim(g);
    const f1 = groupDiscrim(fg);
    if (f1 > f0) R++;
    else if (f1 < f0) S++;
  }
  return { R, S, nGroups };
}

/**
 * RS steganalysis on one channel's samples. Returns the estimated LSB embedding
 * rate (0..1). Mask M = [0,1,1,0]. Uses the Fridrich quadratic over (R_m, S_m)
 * at embedding levels p/2 and 1 - p/2.
 */
export function rsEstimate(samples) {
  const M = [0, 1, 1, 0];
  const negM = [0, -1, -1, 0];
  // flipped-all version (all LSBs flipped): measurement at 1 - p/2
  const flipped = new Uint8Array(samples.length);
  for (let i = 0; i < samples.length; i++) flipped[i] = flipLSB(samples[i]);

  const rm = rsCounts(samples, M, flipLSB);
  const rmNeg = rsCounts(samples, negM, flipLSB);
  const rmFlip = rsCounts(flipped, M, flipLSB);
  const rmNegFlip = rsCounts(flipped, negM, flipLSB);

  const n = rm.nGroups || 1;
  // normalise to fractions
  const d0 = (rm.R - rm.S) / n;
  const dn0 = (rmNeg.R - rmNeg.S) / n;
  const d1 = (rmFlip.R - rmFlip.S) / n;
  const dn1 = (rmNegFlip.R - rmNegFlip.S) / n;

  // quadratic: 2(d1 + d0)x^2 + (dn0 - dn1 - d1 - 3 d0)x + (d0 - dn0) = 0
  const a = 2 * (d1 + d0);
  const b = dn0 - dn1 - d1 - 3 * d0;
  const c = d0 - dn0;
  let x;
  if (Math.abs(a) < 1e-12) {
    if (Math.abs(b) < 1e-12) return 0;
    x = -c / b;
  } else {
    const disc = b * b - 4 * a * c;
    if (disc < 0) return 0;
    const sq = Math.sqrt(disc);
    const r1 = (-b + sq) / (2 * a);
    const r2 = (-b - sq) / (2 * a);
    x = Math.abs(r1) <= Math.abs(r2) ? r1 : r2;
  }
  const denom = x - 0.5;
  if (Math.abs(denom) < 1e-12) return 0;
  let p = x / denom;
  if (!isFinite(p)) return 0;
  if (p < 0) p = 0; else if (p > 1) p = 1;
  return p;
}

// ===========================================================================
// Sample Pair Analysis (Dumitrescu-Wu-Wang)
// ===========================================================================

/**
 * SPA estimate of LSB embedding rate (0..1) over a channel's samples, using
 * non-overlapping consecutive sample pairs. Clean carriers score near 0.
 */
export function spaEstimate(samples) {
  let X = 0, Y = 0, k = 0;
  const nPairs = samples.length >> 1;
  for (let i = 0; i + 1 < samples.length; i += 2) {
    const u = samples[i], v = samples[i + 1];
    const vEven = (v & 1) === 0;
    if ((vEven && u < v) || (!vEven && u > v)) X++;
    if ((vEven && u > v) || (!vEven && u < v)) Y++;
    if ((u >> 1) === (v >> 1)) k++;
  }
  if (nPairs === 0) return 0;
  const a = 2 * k;
  const b = 2 * (2 * X - nPairs);
  const c = Y - X;
  // The DWW quadratic root q is the per-sample LSB change probability (= p/2 for
  // a random payload). The reported embedding RATE p (fraction of carriers) is 2q,
  // calibrated to read back a known embed rate (verified in the test ladder).
  let q;
  if (Math.abs(a) < 1e-12) {
    if (Math.abs(b) < 1e-12) return 0;
    q = -c / b;
  } else {
    const disc = b * b - 4 * a * c;
    if (disc < 0) return 0;
    const sq = Math.sqrt(disc);
    const r1 = (-b + sq) / (2 * a);
    const r2 = (-b - sq) / (2 * a);
    q = Math.abs(r1) <= Math.abs(r2) ? r1 : r2;
  }
  if (!isFinite(q)) return 0;
  let p = 2 * q;
  if (p < 0) p = 0; else if (p > 1) p = 1;
  return p;
}

// ===========================================================================
// Entropy + bit-plane variance (ensemble features)
// ===========================================================================

function lsbPlaneEntropy(samples) {
  let ones = 0;
  for (let i = 0; i < samples.length; i++) ones += (samples[i] & 1);
  if (samples.length === 0) return 0;
  const p1 = ones / samples.length;
  if (p1 <= 0 || p1 >= 1) return 0;
  return -(p1 * Math.log2(p1) + (1 - p1) * Math.log2(1 - p1));
}

// ===========================================================================
// STFT (spectrogram core)
// ===========================================================================

/**
 * Compute the magnitude STFT of a mono float sample array.
 * @returns { matrix: Float64Array[], freqBins, numFrames, fftSize, hop }
 * matrix[frame][bin] = magnitude, bin in 0..fftSize/2 (freqBins = fftSize/2+1).
 */
export function computeSTFT(samples, fftSize = 1024, overlap = 0.5) {
  let N = Math.max(2, Math.floor(fftSize));
  if (!isPow2(N)) { let m = 1; while (m < N) m <<= 1; N = m; } // round up to pow2
  let ov = overlap;
  if (!(ov >= 0 && ov < 1)) ov = 0.5;
  const hop = Math.max(1, Math.round(N * (1 - ov)));
  const freqBins = (N >> 1) + 1;
  // Hann window
  const win = new Float64Array(N);
  for (let i = 0; i < N; i++) win[i] = 0.5 - 0.5 * Math.cos(2 * Math.PI * i / (N - 1));
  const numFrames = samples.length >= N ? 1 + Math.floor((samples.length - N) / hop) : 0;
  const matrix = [];
  const re = new Float64Array(N), im = new Float64Array(N);
  for (let f = 0; f < numFrames; f++) {
    const start = f * hop;
    for (let i = 0; i < N; i++) { re[i] = samples[start + i] * win[i]; im[i] = 0; }
    fftRadix2(re, im, false);
    const row = new Float64Array(freqBins);
    for (let b = 0; b < freqBins; b++) row[b] = Math.hypot(re[b], im[b]);
    matrix.push(row);
  }
  return { matrix, freqBins, numFrames, fftSize: N, hop };
}

// ===========================================================================
// 2D image DFT core
// ===========================================================================

/**
 * Compute the log-magnitude, fftshift-centred 2D DFT of a grayscale image.
 * The image is downscaled (nearest) so the largest dimension is <= maxDim.
 * @returns { mag: Float64Array (row-major), w, h } normalised to [0,1].
 */
export function computeImageDFTMagnitude(gray, width, height, maxDim = 256) {
  let w = width, h = height;
  let src = gray;
  const big = Math.max(width, height);
  if (big > maxDim) {
    const scale = maxDim / big;
    w = Math.max(1, Math.round(width * scale));
    h = Math.max(1, Math.round(height * scale));
    const ds = new Float64Array(w * h);
    for (let y = 0; y < h; y++) {
      const sy = Math.min(height - 1, Math.floor(y / scale));
      for (let x = 0; x < w; x++) {
        const sx = Math.min(width - 1, Math.floor(x / scale));
        ds[y * w + x] = gray[sy * width + sx];
      }
    }
    src = ds;
  }
  const re = new Float64Array(w * h);
  const im = new Float64Array(w * h);
  for (let i = 0; i < w * h; i++) re[i] = src[i];
  // FFT each row
  const rowRe = new Float64Array(w), rowIm = new Float64Array(w);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) { rowRe[x] = re[y * w + x]; rowIm[x] = im[y * w + x]; }
    fft(rowRe, rowIm, false);
    for (let x = 0; x < w; x++) { re[y * w + x] = rowRe[x]; im[y * w + x] = rowIm[x]; }
  }
  // FFT each column
  const colRe = new Float64Array(h), colIm = new Float64Array(h);
  for (let x = 0; x < w; x++) {
    for (let y = 0; y < h; y++) { colRe[y] = re[y * w + x]; colIm[y] = im[y * w + x]; }
    fft(colRe, colIm, false);
    for (let y = 0; y < h; y++) { re[y * w + x] = colRe[y]; im[y * w + x] = colIm[y]; }
  }
  // log magnitude + fftshift
  const mag = new Float64Array(w * h);
  let maxv = 0;
  const hw = w >> 1, hh = h >> 1;
  for (let y = 0; y < h; y++) {
    const sy = (y + hh) % h;
    for (let x = 0; x < w; x++) {
      const sx = (x + hw) % w;
      const v = Math.log(1 + Math.hypot(re[sy * w + sx], im[sy * w + sx]));
      mag[y * w + x] = v;
      if (v > maxv) maxv = v;
    }
  }
  if (maxv > 0) for (let i = 0; i < mag.length; i++) mag[i] /= maxv;
  return { mag, w, h };
}

// ===========================================================================
// Shared param coercion
// ===========================================================================

function coerceBoolDefaultTrue(v) {
  if (v === undefined || v === null || v === '') return true;
  return v === true || v === 'true' || v === 1 || v === '1';
}

// ===========================================================================
// OPERATIONS
// ===========================================================================

/**
 * audio_spectrogram: STFT magnitude of a WAV rendered as a viewable image.
 * Rows = frequency (low at bottom), columns = time. Reveals messages drawn
 * into a spectrogram (classic CTF).
 */
export function audioSpectrogram(input, fftSize, overlap, saColormap, logScale, saOutput) {
  try {
    const buf = readAudioInput(input);
    const { samples, sampleRate } = parseWav(buf);
    const N = Math.max(2, parseInt(fftSize, 10) || 1024);
    let ov = parseFloat(overlap);
    if (!(ov >= 0 && ov < 1)) ov = 0.5;
    const cmap = (saColormap && String(saColormap)) || 'grayscale';
    const log = coerceBoolDefaultTrue(logScale);
    const { matrix, freqBins, numFrames, fftSize: usedN, hop } = computeSTFT(samples, N, ov);
    if (numFrames === 0) {
      return `Error: audio too short for a ${usedN}-point FFT (${samples.length} samples). Supply a longer WAV.`;
    }
    // normalise magnitudes (optionally log)
    let maxv = 0;
    const vals = new Float64Array(numFrames * freqBins);
    for (let f = 0; f < numFrames; f++) {
      for (let b = 0; b < freqBins; b++) {
        let m = matrix[f][b];
        if (log) m = Math.log(1 + m);
        vals[f * freqBins + b] = m;
        if (m > maxv) maxv = m;
      }
    }
    if (maxv <= 0) maxv = 1;
    // image: width = numFrames (time), height = freqBins (freq, low at bottom)
    const W = numFrames, H = freqBins;
    const rgba = new Uint8Array(W * H * 4);
    for (let f = 0; f < numFrames; f++) {
      for (let b = 0; b < freqBins; b++) {
        const t = vals[f * freqBins + b] / maxv;
        const [r, g, bl] = colormapRGB(t, cmap);
        const y = freqBins - 1 - b; // low freq at bottom
        const o = (y * W + f) * 4;
        rgba[o] = r; rgba[o + 1] = g; rgba[o + 2] = bl; rgba[o + 3] = 255;
      }
    }
    const header = `Audio Spectrogram: ${W}x${H}  (fft=${usedN}, hop=${hop}, bins=${freqBins}, frames=${numFrames}, sampleRate=${sampleRate}Hz, nyquist=${Math.round(sampleRate / 2)}Hz, colormap=${cmap}${log ? ', logScale' : ''})`;
    const img = emitImage(W, H, rgba, saOutput);
    const fmt = (saOutput && String(saOutput)) || 'carrier';
    if (fmt === 'carrier') return img; // pure carrier for the viewer
    return header + '\n' + img;
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/**
 * image_dft: 2D DFT log-magnitude (fftshift-centred) of an image as a viewable
 * image. Reveals periodic patterns and some hidden-data artifacts as off-centre
 * peaks.
 */
export function imageDFT(input, saColormap, logScale, saOutput) {
  try {
    const img = readImage(input);
    const gray = toGray(img);
    const cmap = (saColormap && String(saColormap)) || 'grayscale';
    // logScale default true; computeImageDFTMagnitude already log-scales. If the
    // user turns it off we present the raw (normalised) magnitude instead.
    const log = coerceBoolDefaultTrue(logScale);
    const { mag, w, h } = computeImageDFTMagnitude(gray, img.width, img.height);
    const rgba = new Uint8Array(w * h * 4);
    for (let i = 0; i < w * h; i++) {
      let t = mag[i];
      if (!log) t = Math.min(1, Math.pow(t, 4)); // undo visual emphasis roughly
      const [r, g, b] = colormapRGB(t, cmap);
      rgba[i * 4] = r; rgba[i * 4 + 1] = g; rgba[i * 4 + 2] = b; rgba[i * 4 + 3] = 255;
    }
    const fmt = (saOutput && String(saOutput)) || 'carrier';
    const image = emitImage(w, h, rgba, saOutput);
    if (fmt === 'carrier') return image;
    const header = `Image 2D DFT (log-magnitude, fftshift-centred): ${w}x${h} from ${img.width}x${img.height}, colormap=${cmap}`;
    return header + '\n' + image;
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/**
 * Chi-square over growing prefixes of an 8-bit sample stream, each with a
 * control run on the shifted value pairs (2k+1, 2k+2). LSB replacement
 * equalises (2k, 2k+1) but not the shifted pairs; a smooth or noisy natural
 * region equalises BOTH, so a high p is only counted as evidence where the
 * control stays low. Returns
 *   { overall, overallControl, curve, control, highFrac, leadFrac, peak, evidence }
 * leadFrac = share of the stream covered by the initial run of prefixes with
 * p > 0.5; evidence = that run (or the whole stream) also has a low control;
 * peak = highest p among the prefixes that count as evidence.
 */
export function chiPrefixAnalysis(samples, steps = 20) {
  const shifted = new Int32Array(samples.length);
  for (let i = 0; i < samples.length; i++) shifted[i] = samples[i] + 1;
  const overall = chiSquareLSB(samples, 255);
  const overallControl = chiSquareLSB(shifted, 256).p;
  const curve = [], control = [];
  for (let k = 1; k <= steps; k++) {
    const end = Math.floor(samples.length * k / steps);
    curve.push(chiSquareLSB(samples.subarray(0, end), 255).p);
    control.push(chiSquareLSB(shifted.subarray(0, end), 256).p);
  }
  let lead = 0;
  while (lead < steps && curve[lead] > 0.5) lead++;
  let peak = 0, evidence = false;
  for (let k = 0; k < lead; k++) if (control[k] < 0.1) { evidence = true; if (curve[k] > peak) peak = curve[k]; }
  if (overall.p > 0.5 && overallControl < 0.1) { evidence = true; if (overall.p > peak) peak = overall.p; }
  const highFrac = curve.filter((p) => p > 0.5).length / steps;
  return { overall, overallControl, curve, control, highFrac, leadFrac: lead / steps, peak, evidence };
}

/** chi_square_attack: Westfeld-Pfitzmann chi-square LSB test on an image. */
export function chiSquareAttack(input) {
  try {
    const img = readImage(input);
    const samples = channelSamples(img);
    // Prefix curve with a shifted-pair control (see chiPrefixAnalysis): the
    // previous rule (overall p or 30% of prefixes high) missed messages in the
    // first part of the image and could flag naturally noisy regions.
    const a = chiPrefixAnalysis(samples);
    const { overall, curve, highFrac } = a;
    const verdict = a.evidence
      ? `LIKELY sequential LSB embedding detected${a.leadFrac > 0 && !(overall.p > 0.5) ? ` (first ~${Math.round(a.leadFrac * 100)}% of pixels, peak p = ${a.peak.toFixed(4)})` : ''}`
      : (overall.p > 0.1 ? 'INCONCLUSIVE (weak signal)' : 'CLEAN (no sequential LSB signature)');
    const bar = curve.map(p => p > 0.9 ? '#' : p > 0.5 ? '+' : p > 0.1 ? '.' : ' ').join('');
    return [
      'Chi-Square LSB Attack (Westfeld-Pfitzmann)',
      `Embedding probability p = ${overall.p.toFixed(4)}  (chi^2 = ${overall.chi.toFixed(1)}, df = ${overall.df})`,
      `Prefix curve (start -> end): [${bar}]  high-p fraction = ${(highFrac * 100).toFixed(0)}%`,
      `Control (shifted pairs) p = ${a.overallControl.toFixed(4)}`,
      `Verdict: ${verdict}`
    ].join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/** rs_analysis: Fridrich RS steganalysis, per-channel + combined rate. */
export function rsAnalysis(input) {
  try {
    const img = readImage(input);
    const { data, width, height } = img;
    const n = width * height;
    const ch = { R: new Uint8Array(n), G: new Uint8Array(n), B: new Uint8Array(n) };
    for (let i = 0; i < n; i++) { ch.R[i] = data[i * 4]; ch.G[i] = data[i * 4 + 1]; ch.B[i] = data[i * 4 + 2]; }
    const r = rsEstimate(ch.R), g = rsEstimate(ch.G), b = rsEstimate(ch.B);
    const avg = (r + g + b) / 3;
    const verdict = avg > 0.15 ? `LIKELY LSB stego, estimated rate ~${(avg * 100).toFixed(1)}%`
      : avg > 0.05 ? `POSSIBLE low-rate embedding ~${(avg * 100).toFixed(1)}%`
        : 'CLEAN (no significant LSB payload)';
    return [
      'RS Analysis (Fridrich-Goljan-Du)',
      `Estimated embedding rate - R: ${(r * 100).toFixed(1)}%  G: ${(g * 100).toFixed(1)}%  B: ${(b * 100).toFixed(1)}%`,
      `Combined: ${(avg * 100).toFixed(1)}%`,
      `Verdict: ${verdict}`
    ].join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/** sample_pair: Dumitrescu-Wu-Wang SPA estimate, per-channel + combined. */
export function samplePairAnalysis(input) {
  try {
    const img = readImage(input);
    const { data, width, height } = img;
    const n = width * height;
    const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n);
    for (let i = 0; i < n; i++) { R[i] = data[i * 4]; G[i] = data[i * 4 + 1]; B[i] = data[i * 4 + 2]; }
    const r = spaEstimate(R), g = spaEstimate(G), b = spaEstimate(B);
    const avg = (r + g + b) / 3;
    const verdict = avg > 0.15 ? `LIKELY LSB stego, estimated rate ~${(avg * 100).toFixed(1)}%`
      : avg > 0.05 ? `POSSIBLE low-rate embedding ~${(avg * 100).toFixed(1)}%`
        : 'CLEAN (no significant LSB payload)';
    return [
      'Sample Pair Analysis (Dumitrescu-Wu-Wang)',
      `Estimated embedding rate - R: ${(r * 100).toFixed(1)}%  G: ${(g * 100).toFixed(1)}%  B: ${(b * 100).toFixed(1)}%`,
      `Combined: ${(avg * 100).toFixed(1)}%`,
      `Verdict: ${verdict}`
    ].join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/** stego_detect: ensemble of chi-square + RS + SPA + entropy + bit-plane var. */
export function stegoDetect(input) {
  try {
    const img = readImage(input);
    const { data, width, height } = img;
    const n = width * height;
    const all = channelSamples(img);
    const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n);
    for (let i = 0; i < n; i++) { R[i] = data[i * 4]; G[i] = data[i * 4 + 1]; B[i] = data[i * 4 + 2]; }

    const chiA = chiPrefixAnalysis(all);
    const chi = chiA.evidence ? chiA.peak : Math.min(chiA.overall.p, 0.5);
    const rs = (rsEstimate(R) + rsEstimate(G) + rsEstimate(B)) / 3;
    const spa = (spaEstimate(R) + spaEstimate(G) + spaEstimate(B)) / 3;
    const ent = lsbPlaneEntropy(all);

    // bit-plane variance: variance of LSB-plane density across image tiles. A
    // flat (uniform) LSB plane -> high entropy + low tile variance = suspicious.
    const tiles = 8;
    const tw = Math.max(1, Math.floor(width / tiles));
    const th = Math.max(1, Math.floor(height / tiles));
    const densities = [];
    for (let ty = 0; ty + th <= height; ty += th) {
      for (let tx = 0; tx + tw <= width; tx += tw) {
        let ones = 0, cnt = 0;
        for (let y = ty; y < ty + th; y++) {
          for (let x = tx; x < tx + tw; x++) {
            const idx = (y * width + x) * 4;
            ones += (data[idx] & 1) + (data[idx + 1] & 1) + (data[idx + 2] & 1);
            cnt += 3;
          }
        }
        densities.push(cnt ? ones / cnt : 0);
      }
    }
    let mean = 0; for (const d of densities) mean += d; mean /= (densities.length || 1);
    let varc = 0; for (const d of densities) varc += (d - mean) * (d - mean); varc /= (densities.length || 1);

    const combinedRate = (rs + spa) / 2;
    // Scoring. Chi-square and the RS/SPA rate estimators are the load-bearing
    // signals; a near-1.0 LSB-plane entropy is only corroborating when the plane
    // is ALSO suspiciously flat across tiles (natural LSB planes are high-entropy
    // too, so entropy alone must never flag).
    let score = 0;
    if (chi > 0.5) score += 2; else if (chi > 0.2) score += 1;
    if (combinedRate > 0.2) score += 2; else if (combinedRate > 0.1) score += 1;
    if (ent > 0.999 && varc < 0.001) score += 1;

    let verdict;
    if (score >= 3) verdict = `LIKELY LSB STEGO (embedding rate ~${(combinedRate * 100).toFixed(1)}%)`;
    else if (score >= 2) verdict = `SUSPICIOUS (possible low-rate embedding ~${(combinedRate * 100).toFixed(1)}%)`;
    else verdict = 'CLEAN (no steganographic payload detected)';

    return [
      'Stego Detector (ensemble)',
      `Carrier: ${width}x${height} (${n} pixels, ${all.length} channel samples)`,
      '',
      `  Chi-square p-value      : ${chi.toFixed(4)}`,
      `  RS estimated rate       : ${(rs * 100).toFixed(1)}%`,
      `  Sample-Pair rate        : ${(spa * 100).toFixed(1)}%`,
      `  LSB-plane entropy       : ${ent.toFixed(4)} bits/bit  (1.0 = random)`,
      `  LSB tile-density var    : ${varc.toFixed(5)}  (lower = flatter)`,
      '',
      `Fusion score: ${score}/6`,
      `Verdict: ${verdict}`
    ].join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/** audio_lsb_chi: chi-square LSB test on 16-bit PCM audio samples. */
export function audioLSBChi(input) {
  try {
    const buf = readAudioInput(input);
    const { int16, samples, bitsPerSample } = parseWav(buf);
    let values;
    let maxVal;
    if (int16) {
      values = new Int32Array(int16.length);
      for (let i = 0; i < int16.length; i++) values[i] = int16[i] + 32768; // 0..65535
      maxVal = 65535;
    } else {
      // fall back to quantised float samples
      values = new Int32Array(samples.length);
      for (let i = 0; i < samples.length; i++) values[i] = Math.max(0, Math.min(65535, Math.round((samples[i] + 1) * 32767.5)));
      maxVal = 65535;
    }
    // Verdict uses lsbChiData's control run + prefix curve: a high p on its own
    // is not evidence, because 16-bit audio usually has a naturally smooth
    // histogram where every value pairing looks equalised (the previous
    // p-only verdict flagged clean recordings as LIKELY).
    const signed = new Int32Array(values.length);
    for (let i = 0; i < values.length; i++) signed[i] = values[i] - 32768;
    const d = lsbChiData(signed, 16);
    const verdict = d.level === 'detected' ? `LIKELY LSB embedding in audio samples (${d.reason})`
      : d.level === 'inconclusive' ? `INCONCLUSIVE (${d.reason})` : 'CLEAN (no LSB signature)';
    return [
      'Audio LSB Chi-Square',
      `Samples analysed: ${values.length} (${bitsPerSample}-bit, first channel)`,
      `Embedding probability p = ${d.p.toFixed(4)}  (chi^2 = ${d.chi.toFixed(1)}, df = ${d.df})`,
      `Control (shifted value pairs) p-value: ${d.pControl.toFixed(4)}`,
      `Verdict: ${verdict}`
    ].join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

/** color_histogram: per-channel value histograms (CSV, with optional image). */
export function colorHistogram(input, saOutput) {
  try {
    const img = readImage(input);
    const { data, width, height } = img;
    const n = width * height;
    const R = new Uint32Array(256), G = new Uint32Array(256), B = new Uint32Array(256), A = new Uint32Array(256);
    for (let i = 0; i < n; i++) {
      R[data[i * 4]]++; G[data[i * 4 + 1]]++; B[data[i * 4 + 2]]++; A[data[i * 4 + 3]]++;
    }
    const fmt = (saOutput && String(saOutput)) || 'csv';
    if (fmt === 'carrier' || fmt === 'png' || fmt === 'both') {
      // bar-chart image: 256 wide, 3 stacked channel bands
      const bandH = 80, gap = 6;
      const W = 256, H = bandH * 3 + gap * 2;
      const rgba = new Uint8Array(W * H * 4);
      // dark background
      for (let i = 0; i < W * H; i++) { rgba[i * 4] = 16; rgba[i * 4 + 1] = 16; rgba[i * 4 + 2] = 16; rgba[i * 4 + 3] = 255; }
      const bands = [[R, [220, 70, 70]], [G, [70, 200, 90]], [B, [80, 120, 230]]];
      for (let bi = 0; bi < 3; bi++) {
        const [hist, col] = bands[bi];
        let hmax = 1; for (let v = 0; v < 256; v++) if (hist[v] > hmax) hmax = hist[v];
        const top = bi * (bandH + gap);
        for (let x = 0; x < 256; x++) {
          const barH = Math.round((hist[x] / hmax) * (bandH - 1));
          for (let y = 0; y < barH; y++) {
            const yy = top + (bandH - 1 - y);
            const o = (yy * W + x) * 4;
            rgba[o] = col[0]; rgba[o + 1] = col[1]; rgba[o + 2] = col[2]; rgba[o + 3] = 255;
          }
        }
      }
      return emitImage(W, H, rgba, fmt === 'csv' ? 'carrier' : fmt);
    }
    // CSV
    const lines = ['value,R,G,B,A'];
    for (let v = 0; v < 256; v++) lines.push(`${v},${R[v]},${G[v]},${B[v]},${A[v]}`);
    // quick LSB-flatness note (helps spot LSB embedding: even/odd counts equalise)
    let evenR = 0, oddR = 0;
    for (let v = 0; v < 256; v += 2) { evenR += R[v]; oddR += R[v + 1]; }
    const ratio = oddR ? (evenR / oddR) : 0;
    lines.push(`# R even/odd ratio = ${ratio.toFixed(4)} (near 1.0 can indicate LSB flattening)`);
    return lines.join('\n');
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

// ===========================================================================
// STRUCTURED HELPERS (for the Steganography view's Analyze workspace)
// ---------------------------------------------------------------------------
// Same math and the same verdict thresholds as the text operations above, but
// returning numbers instead of a report, so the UI can render verdict cards and
// plots without parsing text. The text operations are unchanged.
// Each accepts either an "SIMG1:" carrier string or a decoded {data,width,height}.
// ===========================================================================

function asImage(img) {
  return typeof img === 'string' ? readImage(img) : img;
}

function splitRGB(img) {
  const { data, width, height } = img;
  const n = width * height;
  const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n);
  for (let i = 0; i < n; i++) { R[i] = data[i * 4]; G[i] = data[i * 4 + 1]; B[i] = data[i * 4 + 2]; }
  return { R, G, B };
}

/** Chi-square attack as data: overall p, chi, df, 20-point prefix curve, verdict level. */
export function chiSquareAttackData(input) {
  const img = asImage(input);
  const a = chiPrefixAnalysis(channelSamples(img));
  const level = a.evidence ? 'detected' : (a.overall.p > 0.1 ? 'inconclusive' : 'clean');
  return {
    p: a.overall.p, chi: a.overall.chi, df: a.overall.df, pControl: a.overallControl,
    curve: a.curve, control: a.control, highFrac: a.highFrac, leadFrac: a.leadFrac, peak: a.peak,
    evidence: a.evidence, level,
  };
}

function rateLevel(avg) {
  return avg > 0.15 ? 'detected' : avg > 0.05 ? 'possible' : 'clean';
}

/** RS analysis as data: per-channel and combined estimated embedding rate (0..1). */
export function rsAnalysisData(input) {
  const { R, G, B } = splitRGB(asImage(input));
  const r = rsEstimate(R), g = rsEstimate(G), b = rsEstimate(B);
  const avg = (r + g + b) / 3;
  return { r, g, b, avg, level: rateLevel(avg) };
}

/** Sample Pair Analysis as data: per-channel and combined estimated embedding rate. */
export function samplePairData(input) {
  const { R, G, B } = splitRGB(asImage(input));
  const r = spaEstimate(R), g = spaEstimate(G), b = spaEstimate(B);
  const avg = (r + g + b) / 3;
  return { r, g, b, avg, level: rateLevel(avg) };
}

/** Ensemble detector as data (same fusion score as stego_detect). */
export function stegoDetectData(input) {
  const img = asImage(input);
  const { data, width, height } = img;
  const all = channelSamples(img);
  const { R, G, B } = splitRGB(img);
  const chiA = chiPrefixAnalysis(all);
  // Same chi-square input as stego_detect: the evidence-backed peak prefix p,
  // otherwise the whole-image p capped below the 0.5 "likely" threshold.
  const chi = chiA.evidence ? chiA.peak : Math.min(chiA.overall.p, 0.5);
  const rs = (rsEstimate(R) + rsEstimate(G) + rsEstimate(B)) / 3;
  const spa = (spaEstimate(R) + spaEstimate(G) + spaEstimate(B)) / 3;
  const ent = lsbPlaneEntropy(all);
  const tiles = 8;
  const tw = Math.max(1, Math.floor(width / tiles));
  const th = Math.max(1, Math.floor(height / tiles));
  const densities = [];
  for (let ty = 0; ty + th <= height; ty += th) {
    for (let tx = 0; tx + tw <= width; tx += tw) {
      let ones = 0, cnt = 0;
      for (let y = ty; y < ty + th; y++) {
        for (let x = tx; x < tx + tw; x++) {
          const idx = (y * width + x) * 4;
          ones += (data[idx] & 1) + (data[idx + 1] & 1) + (data[idx + 2] & 1);
          cnt += 3;
        }
      }
      densities.push(cnt ? ones / cnt : 0);
    }
  }
  let mean = 0; for (const d of densities) mean += d; mean /= (densities.length || 1);
  let varc = 0; for (const d of densities) varc += (d - mean) * (d - mean); varc /= (densities.length || 1);
  const combinedRate = (rs + spa) / 2;
  let score = 0;
  if (chi > 0.5) score += 2; else if (chi > 0.2) score += 1;
  if (combinedRate > 0.2) score += 2; else if (combinedRate > 0.1) score += 1;
  if (ent > 0.999 && varc < 0.001) score += 1;
  const level = score >= 3 ? 'detected' : score >= 2 ? 'possible' : 'clean';
  return { chi, rs, spa, ent, varc, combinedRate, score, maxScore: 6, level };
}

/**
 * Chi-square LSB test over an integer sample array (e.g. one audio channel as
 * signed 16-bit values), with a control run. LSB replacement equalises the
 * value pairs (2k, 2k+1) but not the shifted pairs (2k+1, 2k+2). Deep-sample
 * audio has a naturally smooth histogram where BOTH pairings look equal, so a
 * high p on its own is not evidence; the control p tells the two cases apart.
 * Returns { p, pControl, chi, df, ones, total, level, reason }.
 */
export function lsbChiData(intSamples, bits = 16) {
  const offset = 1 << (bits - 1);
  const maxVal = (1 << bits) - 1;
  const values = new Int32Array(intSamples.length);
  const shifted = new Int32Array(intSamples.length);
  let ones = 0;
  for (let i = 0; i < intSamples.length; i++) {
    values[i] = intSamples[i] + offset;
    shifted[i] = values[i] + 1;
    ones += intSamples[i] & 1;
  }
  const r = chiSquareLSB(values, maxVal);
  const c = chiSquareLSB(shifted, maxVal + 1);
  // Prefix curve (sequential embedding usually starts at the first samples):
  // test growing prefixes, each with its own control.
  const steps = 20;
  const curve = [], control = [];
  let prefixHit = 0; // largest prefix fraction where pairs are equalised and the control is not
  for (let k = 1; k <= steps; k++) {
    const end = Math.floor(values.length * k / steps);
    const pk = chiSquareLSB(values.subarray(0, end), maxVal);
    const ck = chiSquareLSB(shifted.subarray(0, end), maxVal + 1);
    curve.push(pk.p); control.push(ck.p);
    if (pk.df >= 1 && pk.p > 0.5 && ck.p < 0.1) prefixHit = k / steps;
  }
  let level, reason;
  if (r.df < 1) { level = 'inconclusive'; reason = 'too few samples per value for the test'; }
  else if (r.p > 0.5 && c.p < 0.1) { level = 'detected'; reason = 'LSB value pairs are equalised while the shifted control pairs are not'; }
  else if (prefixHit > 0) { level = 'detected'; reason = `the first ${Math.round(prefixHit * 100)}% of samples have equalised LSB value pairs while the control pairs are not (sequential embedding from the start)`; }
  else if (r.p > 0.5) { level = 'inconclusive'; reason = 'the histogram is naturally smooth (control pairs equalised too), so the test cannot separate embedding from normal audio'; }
  else if (r.p > 0.1) { level = 'inconclusive'; reason = 'weak signal'; }
  else { level = 'clean'; reason = 'LSB value pairs are not equalised in the whole file or in any leading part of it'; }
  return { p: r.p, pControl: c.p, chi: r.chi, df: r.df, ones, total: intSamples.length, curve, control, prefixHit, level, reason };
}
