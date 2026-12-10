/**
 * Steghide extractor and wordlist cracker (JPEG, BMP, WAV, AU carriers), ported
 * from steghide 0.6 (EmbData.cc, Selector.cc, PseudoRandomSource.cc,
 * MCryptPP.cc, MHashKeyGen.cc, JpegFile.cc, BmpFile.cc, WavFile.cc, AuFile.cc).
 *
 * Pipeline: carrier -> sample list -> seed = folded MD5(passphrase) -> LCG PRNG
 * -> lazy Fisher-Yates Selector -> embedded values (sum of SamplesPerVertex
 * sample parities mod EmbValueModulus) -> BitString -> magic/version/enc-id/
 * NPlainBits -> (optional AES decrypt) -> compression flag -> CRC32 -> filename
 * -> data.
 *
 * Default cipher is rijndael-128 (AES) 256-bit key, CBC, IV prepended; the key
 * is mcrypt's KEYGEN_MCRYPT (iterated MD5, no salt). Decryption uses WebCrypto-
 * free @noble/ciphers; decompression uses pako (already a dependency).
 */

import { md5 } from '@noble/hashes/legacy.js';
import { unsafe as aesUnsafe } from '@noble/ciphers/aes.js';
import { CIPHER_FACTORIES } from './stegHideCiphers.js';
import { inflate } from 'pako';
import { decodeJpegCoefficients, realBlocks } from './jpegDecode.js';

const MAGIC = 0x73688d; // 24 bits
const ENC_NAMES = ['none', 'twofish', 'rijndael-128', 'rijndael-192', 'rijndael-256', 'saferplus', 'rc2', 'xtea', 'serpent', 'safer-sk64', 'safer-sk128', 'cast-256', 'loki97', 'gost', 'threeway', 'cast-128', 'blowfish', 'des', 'tripledes', 'enigma', 'arcfour', 'panama', 'wake'];
const MODE_NAMES = ['ecb', 'cbc', 'ofb', 'cfb', 'nofb', 'ncfb', 'ctr', 'stream'];
// libmcrypt _mcrypt_get_key_size / _mcrypt_get_block_size per algorithm
const ENC_KEYSIZE = { 'rijndael-128': 32, twofish: 32, serpent: 32, 'cast-128': 16, blowfish: 56, des: 8, tripledes: 24 };
const ENC_BLOCKSIZE = { 'rijndael-128': 16, 'rijndael-192': 24, 'rijndael-256': 32, twofish: 16, serpent: 16, 'cast-128': 8, blowfish: 8, des: 8, tripledes: 8, saferplus: 16, rc2: 8, xtea: 8, 'safer-sk64': 8, 'safer-sk128': 8, 'cast-256': 16, loki97: 16, gost: 8, threeway: 12 };

// ---------------------------------------------------------------------------
// PRNG (PseudoRandomSource) + Selector (lazy Fisher-Yates), from the sources
// ---------------------------------------------------------------------------
class PRNG {
  constructor(seed) { this.value = seed >>> 0; }
  getValue(n) {
    // Value = A*Value + C (mod 2^32); return floor(n * Value / 2^32)
    this.value = (Math.imul(1367208549, this.value) + 1) >>> 0;
    return Math.floor((n * this.value) / 4294967296);
  }
}

/** Seed = XOR of the four little-endian 32-bit words of MD5(passphrase). */
export function steghideSeed(passphrase) {
  const h = md5(utf8(passphrase));
  let seed = 0;
  for (let i = 0; i < 4; i++) {
    const w = (h[i * 4] | (h[i * 4 + 1] << 8) | (h[i * 4 + 2] << 16) | (h[i * 4 + 3] << 24)) >>> 0;
    seed = (seed ^ w) >>> 0;
  }
  return seed;
}

/**
 * Faithful port of Selector::calculate (lazy permutation using X/Y history).
 * selector[i] returns the i-th selected sample index without materialising the
 * whole permutation up front.
 */
class Selector {
  constructor(maximum, seed) {
    this.maximum = maximum;
    this.prng = new PRNG(seed);
    this.X = []; this.Y = []; this.num = 0;
    this.Xrev = new Map();
  }
  setX(i, v) { this.X[i] = v; this.Xrev.set(v, i); }
  idxX(v, m) { const it = this.Xrev.get(v); return (it !== undefined && it < m) ? it : -1; }
  calculate(m) {
    let j = this.num;
    if (m > this.num) this.num = m;
    for (; j < m; j++) {
      const k = j + this.prng.getValue(this.maximum - j);
      const i = this.idxX(k, j);
      if (i >= 0) {
        this.setX(j, this.Y[i]);
        if (this.X[j] > j) this.Y[j] = j;
        if (this.X[i] > j) {
          this.Y[i] = j;
          const l = this.idxX(this.Y[i], j);
          if (l >= 0) this.Y[i] = this.Y[l];
        }
      } else {
        this.setX(j, k);
        this.Y[j] = j;
      }
      if (this.X[j] > j) {
        const i2 = this.idxX(this.Y[j], j);
        if (i2 >= 0) this.Y[j] = this.Y[i2];
      }
    }
  }
  at(i) { this.calculate(i + 1); return this.X[i]; }
}

// ---------------------------------------------------------------------------
// BitString reader: bits are appended LSB-first; getValue reads bit i as <<i.
// ---------------------------------------------------------------------------
class BitSink {
  constructor() { this.bits = []; }
  appendNAry(v, nbits) { for (let i = 0; i < nbits; i++) this.bits.push((v >> i) & 1); }
  length() { return this.bits.length; }
  getValue(s, l) { let v = 0; for (let i = 0; i < l; i++) v |= (this.bits[s + i] || 0) << i; return v >>> 0; }
}

// ---------------------------------------------------------------------------
// Carrier sample extraction
// ---------------------------------------------------------------------------
/** Returns { ok, error?, samples: Int32Array of embedded values (0..modulus-1),
 *  spv, modulus, carrier } where samples[i] = getEmbeddedValue(i). */
export function steghideSamples(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) return jpegSamples(bytes);
  if (bytes.length >= 2 && bytes[0] === 0x42 && bytes[1] === 0x4D) return bmpSamples(bytes);
  if (bytes.length >= 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46) return wavSamples(bytes);
  if (bytes.length >= 4 && bytes[0] === 0x2E && bytes[1] === 0x73 && bytes[2] === 0x6E && bytes[3] === 0x64) return auSamples(bytes);
  return { ok: false, error: 'carrier is not a JPEG, BMP, WAV or AU file (steghide supports those four)' };
}

function jpegSamples(bytes) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: 'JPEG decode failed: ' + dec.error };
  // JpegFile::read: components in order, real block rows/cols, the 64 values of
  // libjpeg's JBLOCK (NATURAL order); samples = non-zero ones, value = |c| % 2
  const vals = [];
  for (const c of dec.components) {
    const rb = realBlocks(c);
    for (let i = 0; i < rb.length; i++) { const v = rb[i]; if (v !== 0) vals.push((v < 0 ? -v : v) & 1); }
  }
  return { ok: true, samples: Int32Array.from(vals), spv: 3, modulus: 2, carrier: 'JPEG' };
}

function rd32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
function rd16le(b, o) { return b[o] | (b[o + 1] << 8); }

function bmpSamples(bytes) {
  if (bytes.length < 26) return { ok: false, error: 'BMP too short' };
  const hdr = rd32le(bytes, 14);
  let width, height, bitCount, clrUsed = 0, compression = 0;
  if (hdr === 40) {
    width = rd32le(bytes, 18) | 0; height = rd32le(bytes, 22) | 0; bitCount = rd16le(bytes, 28);
    compression = rd32le(bytes, 30); clrUsed = rd32le(bytes, 46);
  } else if (hdr === 12) { width = rd16le(bytes, 18); height = rd16le(bytes, 20); bitCount = rd16le(bytes, 24); }
  else return { ok: false, error: `BMP header size ${hdr} is not supported by steghide (only 40-byte Windows and 12-byte OS/2 headers)` };
  if (compression !== 0) return { ok: false, error: 'compressed BMP not supported (steghide only reads BI_RGB)' };
  if (width <= 0 || height <= 0) return { ok: false, error: `BMP dimensions ${width}x${height} not supported by steghide` };
  // steghide reads pixel data directly after the headers and palette (it ignores bfOffBits)
  let ncolors = 0;
  if (bitCount !== 24) ncolors = clrUsed || (1 << bitCount);
  const palEntry = hdr === 12 ? 3 : 4;
  const dataOff = 14 + hdr + ncolors * palEntry;
  const lineLen = Math.ceil((bitCount * width) / 8);
  const stride = lineLen + ((4 - (lineLen % 4)) % 4); // padding stripped by steghide's readdata
  const need = dataOff + stride * height;
  if (need > bytes.length) return { ok: false, error: `BMP declares ${width}x${height} at ${bitCount} bits (${need} bytes needed) but the file has ${bytes.length} bytes (steghide also rejects this: premature end of file)` };
  const n = width * height;
  const vals = new Int32Array(n);
  let spv, modulus;
  if (bitCount === 24) {
    spv = 2; modulus = 4;
    for (let pos = 0; pos < n; pos++) {
      const row = (pos / width) | 0, col = (pos % width) * 3;
      const idx = dataOff + row * stride + col;
      if (idx + 2 >= bytes.length) continue;
      const B = bytes[idx], G = bytes[idx + 1], R = bytes[idx + 2];
      vals[pos] = (((R & 1) ^ (G & 1)) << 1) | ((R & 1) ^ (B & 1));
    }
  } else if (bitCount === 8 || bitCount === 4 || bitCount === 1) {
    const large = bitCount === 8;
    spv = large ? 3 : 2; modulus = large ? 4 : 2;
    const perByte = 8 / bitCount;
    for (let pos = 0; pos < n; pos++) {
      const row = (pos / width) | 0, p = pos % width;
      const col = (p / perByte) | 0;
      const firstbit = (perByte - (p % perByte) - 1) * bitCount;
      const idx = dataOff + row * stride + col;
      if (idx >= bytes.length) continue;
      const v = (bytes[idx] >> firstbit) & ((1 << bitCount) - 1);
      vals[pos] = v % modulus;
    }
  } else return { ok: false, error: `BMP bit depth ${bitCount} not supported by steghide` };
  return { ok: true, samples: vals, spv, modulus, carrier: `BMP ${bitCount}-bit` };
}

function wavSamples(bytes) {
  // find 'fmt ' and 'data' chunks
  let p = 12, bitsPerSample = 0, dataStart = -1, dataLen = 0;
  while (p + 8 <= bytes.length) {
    const id = String.fromCharCode(bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]);
    const sz = rd32le(bytes, p + 4);
    if (id === 'fmt ') bitsPerSample = rd16le(bytes, p + 8 + 14);
    else if (id === 'data') { dataStart = p + 8; dataLen = sz; break; }
    p += 8 + sz + (sz & 1);
  }
  if (dataStart < 0 || !bitsPerSample) return { ok: false, error: 'WAV missing fmt/data chunk' };
  const bytesPerSample = Math.ceil(bitsPerSample / 8);
  const firstbit = bitsPerSample % 8 === 0 ? 0 : (8 - (bitsPerSample % 8));
  const end = Math.min(dataStart + dataLen, bytes.length);
  const vals = [];
  if (bitsPerSample <= 8) {
    for (let o = dataStart; o < end; o += bytesPerSample) vals.push((bytes[o] >> firstbit) & 1);
  } else {
    for (let o = dataStart; o + bytesPerSample <= end; o += bytesPerSample) {
      let v = 0; for (let i = 0; i < bytesPerSample; i++) v |= bytes[o + i] << (8 * i);
      v >>= firstbit;
      vals.push(v & 1); // WavPCMSampleValue::calcEValue = v & 1
    }
  }
  return { ok: true, samples: Int32Array.from(vals), spv: 2, modulus: 2, carrier: `WAV ${bitsPerSample}-bit` };
}

function auSamples(bytes) {
  const rd32be = (o) => ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
  const offset = rd32be(4), size = rd32be(8), encoding = rd32be(12);
  let bps, minValue, signed;
  if (encoding === 1) { bps = 1; minValue = 0; signed = false; }       // MuLaw8 (byte)
  else if (encoding === 2) { bps = 1; minValue = -128; signed = true; } // PCM8 (sbyte)
  else if (encoding === 3) { bps = 2; minValue = -32768; signed = true; } // PCM16 be
  else return { ok: false, error: `unsupported AU encoding ${encoding}` };
  const start = offset;
  const end = size === 0xffffffff ? bytes.length : Math.min(start + size, bytes.length);
  const vals = [];
  const mod = 2;
  for (let o = start; o + bps <= end; o += bps) {
    let v;
    if (bps === 1) v = signed ? ((bytes[o] << 24) >> 24) : bytes[o];
    else v = (bytes[o] << 8) | bytes[o + 1], v = (v << 16) >> 16; // signed 16 be
    let ev = (v - minValue) % mod; if (ev < 0) ev += mod;
    vals.push(ev);
  }
  return { ok: true, samples: Int32Array.from(vals), spv: 2, modulus: 2, carrier: `AU encoding ${encoding}` };
}

// ---------------------------------------------------------------------------
// mcrypt KEYGEN_MCRYPT key derivation (iterated MD5, no salt)
// ---------------------------------------------------------------------------
export function mcryptKeygenMD5(passphrase, keySize) {
  const pw = utf8(passphrase);
  const key = new Uint8Array(keySize);
  let filled = 0;
  while (filled < keySize) {
    const h = md5.create();
    h.update(pw);
    if (filled > 0) h.update(key.subarray(0, filled));
    const digest = h.digest(); // 16 bytes
    const n = Math.min(16, keySize - filled);
    key.set(digest.subarray(0, n), filled);
    filled += n;
  }
  return key;
}

// mhash CRC32 (polynomial 0x04c11db7 table, init 0xffffffff, final complement)
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n << 24;
    for (let k = 0; k < 8; k++) c = (c & 0x80000000) ? ((c << 1) ^ 0x04c11db7) >>> 0 : (c << 1) >>> 0;
    t[n] = c >>> 0;
  }
  return t;
})();
export function mhashCrc32(data) {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) crc = ((crc << 8) ^ CRC_TABLE[((crc >>> 24) ^ data[i]) & 0xff]) >>> 0;
  return (~crc) >>> 0;
}

// ---------------------------------------------------------------------------
// Core extraction from a prepared sample list
// ---------------------------------------------------------------------------
const NB_MAGIC = 24, NB_NPLAINBITS = 32, NB_CRC32 = 32, NB_NUNCOMP = 32;
const ENC_IREP = 5, MODE_IREP = 3;

/**
 * Try one passphrase against a prepared carrier. Returns a rich result object:
 * { found, reason, encryption, mode, compressed, checksum, crcOK, filename,
 *   data, error }. `found` is true only when the magic matches (right key).
 */
export function steghideExtractFromSamples(prepared, passphrase, opts = {}) {
  const { samples, spv, modulus } = prepared;
  const nbitsPerVal = Math.log2(modulus) | 0;
  const numSamples = samples.length;
  if (numSamples < spv * 64) return { found: false, reason: 'carrier too small' };
  const seed = steghideSeed(passphrase);
  const sel = new Selector(numSamples, seed);
  const sink = new BitSink();
  let svIdx = 0;
  // read `nvals` embedded values (each contributes nbitsPerVal bits)
  const readVals = (nbits) => {
    const nvals = Math.ceil(nbits / nbitsPerVal);
    for (let i = 0; i < nvals; i++) {
      if (svIdx + spv > numSamples) return false;
      let ev = 0;
      for (let j = 0; j < spv; j++) { ev = (ev + samples[sel.at(svIdx++)]) % modulus; }
      sink.appendNAry(ev, nbitsPerVal);
    }
    return true;
  };

  if (!readVals(NB_MAGIC)) return { found: false, reason: 'carrier too small for header' };
  if (sink.getValue(0, NB_MAGIC) !== MAGIC) return { found: false, reason: 'magic mismatch (wrong passphrase or no steghide data)' };

  // version: unary ones terminated by a 0
  let pos = NB_MAGIC;
  let version = 0;
  for (;;) {
    if (pos >= sink.length() && !readVals(1)) return { found: true, error: 'truncated version field' };
    const b = sink.getValue(pos, 1); pos++;
    if (b === 1) version++; else break;
    if (version > 8) return { found: true, error: 'implausible code version (corrupt)' };
  }
  // enc algo (5 bits) + mode (3 bits)
  if (!ensure(sink, pos + ENC_IREP + MODE_IREP, readVals)) return { found: true, error: 'truncated encryption info' };
  const encId = sink.getValue(pos, ENC_IREP); pos += ENC_IREP;
  const modeId = sink.getValue(pos, MODE_IREP); pos += MODE_IREP;
  // NPlainBits (32)
  if (!ensure(sink, pos + NB_NPLAINBITS, readVals)) return { found: true, error: 'truncated plain-bits length' };
  const nPlainBits = sink.getValue(pos, NB_NPLAINBITS); pos += NB_NPLAINBITS;

  const encName = ENC_NAMES[encId] || `enc#${encId}`;
  const modeName = MODE_NAMES[modeId] || `mode#${modeId}`;
  const base = { found: true, encryption: encName, mode: modeName, version, nPlainBits };

  // encrypted size in bits (IV + padded blocks) for block ciphers
  let encBits;
  if (encId === 0) encBits = nPlainBits;
  else {
    const bs = ENC_BLOCKSIZE[encName];
    if (!bs) return { ...base, error: `encryption "${encName}" is not supported by this extractor (payload is encrypted)` };
    const blockBits = 8 * bs;
    const hasIV = modeName !== 'ecb' && modeName !== 'stream';
    const ivBits = hasIV ? blockBits : 0;
    const blocks = Math.ceil(nPlainBits / blockBits);
    encBits = ivBits + blocks * blockBits;
  }
  if (nPlainBits > numSamples * nbitsPerVal + 64) return { ...base, error: `declared plain length (${nPlainBits} bits) exceeds carrier capacity` };
  if (!ensure(sink, pos + encBits, readVals)) return { ...base, error: 'carrier too short to contain the declared embedded data' };

  // gather the encrypted/plain stream bytes
  const streamBits = [];
  for (let i = 0; i < encBits; i++) streamBits.push(sink.getValue(pos + i, 1));
  const streamBytes = bitsToBytes(streamBits);

  let plain; // Uint8Array of plain stream bytes (nPlainBits long)
  if (encId === 0) {
    plain = bitsToBytes(streamBits.slice(0, nPlainBits));
  } else {
    if (opts.noDecrypt) return { ...base, encrypted: true, encBytes: streamBytes, note: 'payload is encrypted; decryption not requested' };
    const dec = steghideDecrypt(streamBytes, encName, modeName, passphrase);
    if (!dec.ok) return { ...base, error: dec.error };
    // keep only nPlainBits
    plain = bitsToBytes(bytesToBits(dec.plain).slice(0, nPlainBits));
  }

  return parsePlainStream(plain, base);
}

function ensure(sink, needBits, readVals) { while (sink.length() < needBits) { if (!readVals(needBits - sink.length())) return false; } return true; }

function parsePlainStream(plain, base) {
  const bits = bytesToBits(plain);
  let p = 0;
  const get = (l) => { let v = 0; for (let i = 0; i < l; i++) v |= (bits[p + i] || 0) << i; p += l; return v >>> 0; };
  const compressed = get(1) === 1;
  let out = plain, dataBits = bits;
  if (compressed) {
    const nUncomp = get(NB_NUNCOMP);
    // remaining bits are a zlib stream (level 9) of nUncomp bits when uncompressed
    const compBytes = bitsToBytes(bits.slice(p));
    try {
      const inflated = inflate(compBytes);
      dataBits = bytesToBits(inflated).slice(0, nUncomp);
      p = 0;
    } catch (e) { return { ...base, compressed: true, error: 'zlib decompression failed: ' + (e && e.message ? e.message : e) }; }
  } else { dataBits = bits; }
  const g2 = (l) => { let v = 0; for (let i = 0; i < l; i++) v |= (dataBits[p + i] || 0) << i; p += l; return v >>> 0; };
  const checksum = g2(1) === 1;
  let crc = null;
  if (checksum) crc = g2(NB_CRC32);
  // NUL-terminated filename
  let filename = '';
  for (;;) { const c = g2(8); if (c === 0) break; filename += String.fromCharCode(c); if (filename.length > 65535) break; }
  // remaining bits -> data bytes
  const remain = dataBits.length - p;
  const nBytes = Math.floor(remain / 8);
  const data = new Uint8Array(nBytes);
  for (let i = 0; i < nBytes; i++) { let v = 0; for (let b = 0; b < 8; b++) v |= (dataBits[p + b] || 0) << b; data[i] = v; p += 8; }
  const result = { ...base, compressed, checksum, filename, data };
  if (checksum) { result.crc = crc; result.crcOK = mhashCrc32(data) === crc; }
  return result;
}

// ---------------------------------------------------------------------------
// Block ciphers (libmcrypt-compatible) and mcrypt modes
// ---------------------------------------------------------------------------
function rev4(b, o) { const t0 = b[o], t1 = b[o + 1]; b[o] = b[o + 3]; b[o + 1] = b[o + 2]; b[o + 2] = t1; b[o + 3] = t0; }
function swapWords(block) { const out = Uint8Array.from(block); for (let o = 0; o < out.length; o += 4) rev4(out, o); return out; }

/** Returns { bs, enc(Uint8Array)->Uint8Array, dec(Uint8Array)->Uint8Array } or null. */
export function makeBlockCipher(encName, key, variant = CIPHER_VARIANT[encName]) {
  if (encName === 'rijndael-128') {
    const xk = aesUnsafe.expandKeyLE(key), xkd = aesUnsafe.expandKeyDecLE(key);
    return {
      bs: 16,
      enc: (x) => { const b = new Uint8Array(16); b.set(x); return aesUnsafe.encryptBlock(xk, b); },
      dec: (x) => { const b = new Uint8Array(16); b.set(x); return aesUnsafe.decryptBlock(xkd, b); },
    };
  }
  const prim = PRIMITIVES[encName];
  if (!prim) return null;
  const core = prim(key);
  if (!core) return null;
  if (variant === 'wordswap') {
    return { bs: core.bs, enc: (x) => swapWords(core.enc(swapWords(x))), dec: (x) => swapWords(core.dec(swapWords(x))) };
  }
  return core;
}

const PRIMITIVES = { ...CIPHER_FACTORIES };
export function registerPrimitive(name, factory) { PRIMITIVES[name] = factory; }
// byte-order variant per algorithm that reproduces libmcrypt (determined against steghide output)
const CIPHER_VARIANT = {}; // all verified algorithms use the plain byte order
export function setCipherVariant(name, v) { CIPHER_VARIANT[name] = v; }

function xorInto(dst, a, b, n) { for (let i = 0; i < n; i++) dst[i] = a[i] ^ b[i]; }

/** Decrypt per libmcrypt mode semantics. iv may be null (ecb). */
export function mcryptDecrypt(cipher, modeName, iv, ct) {
  const bs = cipher.bs;
  const out = new Uint8Array(ct.length);
  if (modeName === 'ecb') {
    for (let o = 0; o + bs <= ct.length; o += bs) out.set(cipher.dec(ct.subarray(o, o + bs)), o);
    return out;
  }
  if (modeName === 'cbc') {
    let prev = Uint8Array.from(iv);
    for (let o = 0; o + bs <= ct.length; o += bs) {
      const c = ct.subarray(o, o + bs);
      const p = cipher.dec(c);
      for (let i = 0; i < bs; i++) out[o + i] = p[i] ^ prev[i];
      prev = Uint8Array.from(c);
    }
    return out;
  }
  if (modeName === 'cfb') { // 8-bit CFB: shift register, ciphertext byte fed back
    const reg = Uint8Array.from(iv);
    for (let j = 0; j < ct.length; j++) {
      const e = cipher.enc(reg);
      out[j] = ct[j] ^ e[0];
      reg.copyWithin(0, 1); reg[bs - 1] = ct[j];
    }
    return out;
  }
  if (modeName === 'ofb') { // 8-bit OFB: keystream byte fed back
    const reg = Uint8Array.from(iv);
    for (let j = 0; j < ct.length; j++) {
      const e = cipher.enc(reg);
      out[j] = ct[j] ^ e[0];
      reg.copyWithin(0, 1); reg[bs - 1] = e[0];
    }
    return out;
  }
  if (modeName === 'ncfb') { // n-bit (full block) CFB
    let reg = Uint8Array.from(iv);
    for (let o = 0; o < ct.length; o += bs) {
      const e = cipher.enc(reg);
      const n = Math.min(bs, ct.length - o);
      const c = ct.subarray(o, o + n);
      xorInto(out.subarray(o, o + n), c, e, n);
      if (n === bs) reg = Uint8Array.from(c);
    }
    return out;
  }
  if (modeName === 'nofb') { // n-bit OFB
    let reg = Uint8Array.from(iv);
    for (let o = 0; o < ct.length; o += bs) {
      reg = cipher.enc(reg);
      const n = Math.min(bs, ct.length - o);
      xorInto(out.subarray(o, o + n), ct.subarray(o, o + n), reg, n);
    }
    return out;
  }
  if (modeName === 'ctr') { // big-endian counter increment, as libmcrypt ctr.c
    const ctr = Uint8Array.from(iv);
    for (let o = 0; o < ct.length; o += bs) {
      const e = cipher.enc(ctr);
      const n = Math.min(bs, ct.length - o);
      xorInto(out.subarray(o, o + n), ct.subarray(o, o + n), e, n);
      for (let i = bs - 1; i >= 0; i--) { ctr[i] = (ctr[i] + 1) & 0xff; if (ctr[i] !== 0) break; }
    }
    return out;
  }
  return null;
}

function steghideDecrypt(streamBytes, encName, modeName, passphrase) {
  const keySize = ENC_KEYSIZE[encName];
  if (!keySize) return { ok: false, error: `cipher ${encName} is not implemented` };
  const key = mcryptKeygenMD5(passphrase, keySize);
  let cipher;
  try { cipher = makeBlockCipher(encName, key); } catch (e) { cipher = null; }
  if (!cipher) return { ok: false, error: `cipher ${encName} is not implemented` };
  const hasIV = modeName !== 'ecb' && modeName !== 'stream';
  if (modeName === 'stream') return { ok: false, error: 'stream mode applies only to stream ciphers, not implemented' };
  const iv = hasIV ? streamBytes.subarray(0, cipher.bs) : null;
  const ct = hasIV ? streamBytes.subarray(cipher.bs) : streamBytes;
  try {
    const plain = mcryptDecrypt(cipher, modeName, iv, ct);
    if (!plain) return { ok: false, error: `mode ${modeName} not implemented` };
    return { ok: true, plain };
  } catch (e) { return { ok: false, error: 'decryption error: ' + (e && e.message ? e.message : e) }; }
}

// bit helpers (LSB-first within byte, matching BitString)
function bytesToBits(bytes) { const out = new Array(bytes.length * 8); for (let i = 0; i < bytes.length; i++) for (let b = 0; b < 8; b++) out[i * 8 + b] = (bytes[i] >> b) & 1; return out; }
function bitsToBytes(bits) { const n = Math.ceil(bits.length / 8); const out = new Uint8Array(n); for (let i = 0; i < bits.length; i++) if (bits[i]) out[i >> 3] |= 1 << (i & 7); return out; }
function utf8(s) { if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s); const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 0xff; return o; }

// ---------------------------------------------------------------------------
// Public one-shot + cracker
// ---------------------------------------------------------------------------
export function steghideExtract(bytes, passphrase, opts = {}) {
  const prep = steghideSamples(bytes);
  if (!prep.ok) return { ok: false, error: prep.error };
  const r = steghideExtractFromSamples(prep, passphrase, opts);
  if (!r.found) return { ok: false, found: false, reason: r.reason, carrier: prep.carrier };
  return { ok: !r.error, found: true, carrier: prep.carrier, ...r };
}

export const COMMON_PASSWORDS = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111', '1234567', 'dragon',
  '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein', 'shadow', 'master', '666666', 'qwertyuiop',
  '123321', 'mustang', '1234567890', 'michael', '654321', 'superman', '1qaz2wsx', '7777777', '121212', '000000',
  'qazwsx', '123qwe', 'killer', 'trustno1', 'jordan', 'jennifer', 'zxcvbnm', 'asdfgh', 'hunter', 'buster',
  'soccer', 'harley', 'batman', 'andrew', 'tigger', 'sunshine', 'iloveyou', '2000', 'charlie', 'robert',
  'thomas', 'hockey', 'ranger', 'daniel', 'starwars', 'klaster', '112233', 'george', 'computer', 'michelle',
  'jessica', 'pepper', '1111', 'zxcvbn', '555555', '11111111', '131313', 'freedom', '777777', 'pass',
  'maggie', '159753', 'aaaaaa', 'ginger', 'princess', 'joshua', 'cheese', 'amanda', 'summer', 'love',
  'ashley', 'nicole', 'chelsea', 'biteme', 'matthew', 'access', 'yankees', '987654321', 'dallas', 'austin',
  'thunder', 'taylor', 'matrix', 'secret', 'steghide', 'stego', 'hidden', 'flag', 'ctf', 'admin',
  'root', 'toor', 'test', 'changeme', 'welcome', 'passw0rd', 'P@ssw0rd', 'qwerty123', 'google', 'whatever',
];

/**
 * Wordlist attack. Chunked and cancelable for Web Worker use.
 * @param bytes carrier
 * @param opts { wordlist:[], useBuiltin, onProgress({tried,total,password}), signal:{aborted}, chunk }
 * @returns { ok, found, password?, result?, tried, exhausted }
 */
export async function crackSteghide(bytes, opts = {}) {
  const prep = steghideSamples(bytes);
  if (!prep.ok) return { ok: false, error: prep.error };
  let list = [];
  if (Array.isArray(opts.wordlist)) list = opts.wordlist;
  else if (typeof opts.wordlist === 'string') list = opts.wordlist.split(/\r?\n/);
  if (opts.useBuiltin !== false) list = list.concat(COMMON_PASSWORDS);
  // de-dup while keeping order, drop blanks except the empty passphrase once
  const seen = new Set(); const words = [];
  let sawEmpty = false;
  for (let w of list) { if (w === '') { if (!sawEmpty) { words.push(''); sawEmpty = true; } continue; } if (!seen.has(w)) { seen.add(w); words.push(w); } }
  const total = words.length;
  const chunk = opts.chunk || 500;
  let tried = 0;
  for (let i = 0; i < total; i++) {
    if (opts.signal && opts.signal.aborted) return { ok: true, found: false, canceled: true, tried, total };
    const pw = words[i];
    const r = steghideExtractFromSamples(prep, pw, { noDecrypt: false });
    tried++;
    if (r.found && !r.reason) {
      // magic matched; accept if no checksum, or checksum OK, or payload present
      if (!r.error && (r.crcOK !== false)) {
        return { ok: true, found: true, password: pw, tried, total, carrier: prep.carrier, result: { ...r } };
      }
      // magic, version and a fitting length matched but the cipher is not implemented here:
      // report it (the 24-bit magic plus field checks make a chance match unlikely, not impossible)
      if (r.error && /not (supported|implemented)/.test(r.error) && r.nPlainBits > 0 && r.nPlainBits <= prep.samples.length) {
        return { ok: true, found: true, unsupportedCipher: true, password: pw, tried, total, carrier: prep.carrier, result: { ...r } };
      }
    }
    if (opts.onProgress && (tried % chunk === 0 || i === total - 1)) {
      opts.onProgress({ tried, total, password: pw });
      if (typeof opts.yield === 'function') await opts.yield();
      else await new Promise((res) => setTimeout(res, 0));
    }
  }
  return { ok: true, found: false, exhausted: true, tried, total, carrier: prep.carrier };
}
