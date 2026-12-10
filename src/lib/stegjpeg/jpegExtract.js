/**
 * DCT-domain payload extractors, each implemented from its reference source and
 * verified against a stego file produced by that reference tool.
 *
 *  - jstegClassic: Derek Upham's JSteg (IJG v4 patch). Every coefficient except
 *    0 and 1 (DC and AC, all components), MCU order; 5-bit field length header
 *    then that-many-bit byte length (MSB-first), payload MSB-first per byte.
 *  - jstegMagic: lukechampine's jsteg. Luminance AC only, |coeff|>1, LSB of the
 *    coefficient, bits LSB-first per byte; CLI wrapper = "jsteg" + uint32 LE
 *    length + payload.
 *  - dctLsb: generic DCT-LSB reader with a selectable coefficient subset, scan
 *    order and bit order (for CTF images without a known tool).
 *  - f5Extract: Westfeld's F5 (matthewgao port). SHA1PRNG permutation, (1,n,k)
 *    matrix decoding with k from the length header, shrinkage.
 */

import { decodeJpegCoefficients, ZIGZAG } from './jpegDecode.js';
import { mcuBlockOrder, f5CoeffArray } from './jpegSamples.js';
import { sha1, md5 as md5h } from '@noble/hashes/legacy.js';

// ---------------------------------------------------------------------------
// JSteg (Upham / classic)
// ---------------------------------------------------------------------------
/** @returns {{ok, length?, data?, error?}} data is Uint8Array */
export function jstegClassic(dec) {
  const order = mcuBlockOrder(dec);
  // bit stream of LSBs of every coefficient with value not in {0,1}, MCU order.
  // Pull bits lazily. We read MSB-first inside each byte for the payload, and
  // the length header (A=5 bits, then B bits) also MSB-first.
  const bits = [];
  let idx = 0; // position in `order`
  let kpos = 0; // coefficient 0..63 (zig-zag) within current block
  const pull = () => {
    while (idx < order.length) {
      const { comp, base } = order[idx];
      const co = dec.components[comp].coeffs;
      while (kpos < 64) {
        const v = co[base + ZIGZAG[kpos]];
        kpos++;
        if (v !== 0 && v !== 1) return v & 1;
      }
      kpos = 0; idx++;
    }
    return -1;
  };
  const readBits = (n) => { let v = 0; for (let i = 0; i < n; i++) { const b = pull(); if (b < 0) return null; v = (v << 1) | b; } return v; };
  const aw = readBits(5); // field width of the length field
  if (aw === null) return { ok: false, error: 'not enough coefficients for a JSteg header' };
  if (aw > 31) return { ok: false, error: `JSteg length-field width ${aw} is out of range (not a classic JSteg stream)` };
  const len = aw === 0 ? 0 : readBits(aw);
  if (len === null) return { ok: false, error: 'truncated JSteg length header' };
  const maxCap = order.length * 64;
  if (len * 8 > maxCap) return { ok: false, error: `JSteg declares ${len} bytes but the image holds at most ${Math.floor(maxCap / 8)} - not JSteg or wrong variant` };
  const data = new Uint8Array(len);
  for (let i = 0; i < len; i++) { const byte = readBits(8); if (byte === null) return { ok: false, length: len, error: `truncated payload at byte ${i}` }; data[i] = byte; }
  return { ok: true, length: len, data };
}

// ---------------------------------------------------------------------------
// JSteg (lukechampine, with "jsteg" magic + uint32 LE length)
// ---------------------------------------------------------------------------
export function jstegMagic(dec, opts = {}) {
  const lsbFirst = opts.bitOrder !== 'msb'; // lukechampine packs LSB-first
  const c0 = dec.components[0];
  const order = mcuBlockOrder(dec).filter((o) => o.comp === 0);
  const co = c0.coeffs;
  // produce the raw LSB byte stream exactly like jsteg.Reveal
  const bytesOut = [];
  let cur = 0, nbit = 0;
  for (const { base } of order) {
    for (let k = 1; k < 64; k++) {
      const v = co[base + ZIGZAG[k]];
      if (v < -1 || v > 1) {
        const bit = v & 1;
        if (lsbFirst) cur |= bit << nbit; else cur |= bit << (7 - nbit);
        nbit++;
        if (nbit === 8) { bytesOut.push(cur); cur = 0; nbit = 0; }
      }
    }
  }
  const raw = Uint8Array.from(bytesOut);
  // CLI wrapper: "jsteg" + uint32 LE length + payload
  if (raw.length >= 9 && raw[0] === 0x6a && raw[1] === 0x73 && raw[2] === 0x74 && raw[3] === 0x65 && raw[4] === 0x67) {
    const len = raw[5] | (raw[6] << 8) | (raw[7] << 16) | (raw[8] << 24);
    if (len >= 0 && 9 + len <= raw.length) return { ok: true, magic: true, length: len, data: raw.subarray(9, 9 + len), raw };
    return { ok: true, magic: true, truncated: true, length: len, data: raw.subarray(9), raw, error: `"jsteg" magic found, declared length ${len} but only ${raw.length - 9} payload bytes present` };
  }
  return { ok: true, magic: false, data: raw, raw, note: 'no "jsteg" CLI magic; returning the raw luminance-AC LSB stream' };
}

// ---------------------------------------------------------------------------
// Generic DCT-LSB reader
// ---------------------------------------------------------------------------
/**
 * @param dec decoded coefficients
 * @param opts { components:'luma'|'all', coeffSet:'ac'|'all'|'nonzero'|'not01',
 *   order:'zigzag'|'natural', bitOrder:'lsb'|'msb', maxBytes }
 */
export function dctLsb(dec, opts = {}) {
  const which = opts.components || 'luma';
  const coeffSet = opts.coeffSet || 'not01';
  const useZig = (opts.order || 'zigzag') === 'zigzag';
  const lsbFirst = (opts.bitOrder || 'lsb') === 'lsb';
  const maxBytes = opts.maxBytes || 1 << 20;
  const order = mcuBlockOrder(dec).filter((o) => which === 'all' || o.comp === 0);
  const out = [];
  let cur = 0, nbit = 0;
  const accept = (v, k) => {
    if (coeffSet === 'ac' && k === 0) return false;
    if (coeffSet === 'nonzero') return v !== 0;
    if (coeffSet === 'not01') return v !== 0 && v !== 1;
    if (coeffSet === 'ac') return v !== 0; // AC non-zero (jsteg-like)
    return true; // 'all'
  };
  outer:
  for (const { comp, base } of order) {
    const co = dec.components[comp].coeffs;
    const kStart = coeffSet === 'ac' ? 1 : 0;
    for (let k = kStart; k < 64; k++) {
      const nat = useZig ? ZIGZAG[k] : k;
      const v = co[base + nat];
      if (!accept(v, k)) continue;
      const bit = v & 1;
      if (lsbFirst) cur |= bit << nbit; else cur |= bit << (7 - nbit);
      nbit++;
      if (nbit === 8) { out.push(cur); cur = 0; nbit = 0; if (out.length >= maxBytes) break outer; }
    }
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// F5 (SHA1PRNG permutation + matrix decoding + shrinkage)
// ---------------------------------------------------------------------------
// SHA-1 of exactly 20 bytes (one padded 64-byte block), allocation-free; used
// by SHA1PRNG for every 20 output bytes. Checked against @noble/hashes sha1.
const SHA20_W = new Int32Array(80);
export function sha1Of20(m, out = new Uint8Array(20)) {
  const w = SHA20_W;
  for (let i = 0; i < 5; i++) w[i] = (m[4 * i] << 24) | (m[4 * i + 1] << 16) | (m[4 * i + 2] << 8) | m[4 * i + 3];
  w[5] = 0x80000000; for (let i = 6; i < 15; i++) w[i] = 0; w[15] = 160;
  for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
  let a = 0x67452301, b = 0xefcdab89 | 0, c = 0x98badcfe | 0, d = 0x10325476, e = 0xc3d2e1f0 | 0;
  for (let i = 0; i < 80; i++) {
    let f, k;
    if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
    else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc | 0; }
    else { f = b ^ c ^ d; k = 0xca62c1d6 | 0; }
    const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
    e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
  }
  const h = [(0x67452301 + a) | 0, ((0xefcdab89 | 0) + b) | 0, ((0x98badcfe | 0) + c) | 0, (0x10325476 + d) | 0, ((0xc3d2e1f0 | 0) + e) | 0];
  for (let i = 0; i < 5; i++) { out[4 * i] = h[i] >>> 24; out[4 * i + 1] = (h[i] >>> 16) & 0xff; out[4 * i + 2] = (h[i] >>> 8) & 0xff; out[4 * i + 3] = h[i] & 0xff; }
  return out;
}

// Java sun.security.provider.SecureRandom "SHA1PRNG", seeded directly via
// engineSetSeed (state starts null), then engineNextBytes a byte at a time.
class SHA1PRNG {
  constructor(seedBytes) {
    this.state = sha1(seedBytes);          // state = SHA1(seed)
    this.remainder = new Uint8Array(20);
    this.remCount = 0;
  }
  static updateState(state, output) {
    let last = 1, zf = false;
    for (let i = 0; i < state.length; i++) {
      // Java adds (int)state[i] + (int)output[i], both SIGNED bytes.
      const sState = (state[i] << 24) >> 24;
      const sOut = (output[i] << 24) >> 24;
      const v = sState + sOut + last;
      const t = (v << 24) >> 24;   // (byte) v, signed
      if (sState !== t) zf = true;  // Java compares signed byte values
      state[i] = t & 0xff;
      last = v >> 8;
    }
    if (!zf) state[0] = (state[0] + 1) & 0xff;
  }
  nextBytes(result) {
    let index = 0;
    let output = this.remainder;
    let r = this.remCount;
    if (r > 0) {
      const todo = Math.min(result.length - index, 20 - r);
      for (let i = 0; i < todo; i++) { result[i] = output[r]; output[r++] = 0; }
      this.remCount += todo; index += todo;
    }
    while (index < result.length) {
      // output = SHA1(state); updateState(state, output)
      output = sha1Of20(this.state);
      SHA1PRNG.updateState(this.state, output);
      const todo = (result.length - index) > 20 ? 20 : (result.length - index);
      for (let i = 0; i < todo; i++) { result[index++] = output[i]; output[i] = 0; }
      this.remCount += todo;
    }
    this.remainder = output;
    this.remCount %= 20;
  }
  // Single-byte fast path, equivalent to nextBytes(new Uint8Array(1)).
  nextByte() {
    let v;
    if (this.remCount > 0) { v = this.remainder[this.remCount]; this.remainder[this.remCount] = 0; this.remCount = (this.remCount + 1) % 20; }
    else {
      const out = sha1Of20(this.state, this.remainder);
      SHA1PRNG.updateState(this.state, out);
      v = out[0]; out[0] = 0; this.remainder = out; this.remCount = 1;
    }
    return (v << 24) >> 24; // signed, like Java's byte
  }
  nextValue(max) {
    const v = (this.nextByte() | (this.nextByte() << 8) | (this.nextByte() << 16) | (this.nextByte() << 24)) | 0;
    let r = v % max;
    if (r < 0) r += max;
    return r;
  }
}

/** Fisher-Yates permutation driven by the PRNG, as crypt/Permutation.java. */
function f5Permutation(size, prng) {
  const shuffled = new Int32Array(size);
  for (let i = 0; i < size; i++) shuffled[i] = i;
  let maxRandom = size;
  for (let i = 0; i < size; i++) {
    const randomIndex = prng.nextValue(maxRandom--);
    const tmp = shuffled[randomIndex];
    shuffled[randomIndex] = shuffled[maxRandom];
    shuffled[maxRandom] = tmp;
  }
  return shuffled;
}

const F5_DEZIGZAG = Int32Array.from([
  0, 1, 5, 6, 14, 15, 27, 28, 2, 4, 7, 13, 16, 26, 29, 42,
  3, 8, 12, 17, 25, 30, 41, 43, 9, 11, 18, 24, 31, 40, 44, 53,
  10, 19, 23, 32, 39, 45, 52, 54, 20, 22, 33, 38, 46, 51, 55, 60,
  21, 34, 37, 47, 50, 56, 59, 61, 35, 36, 48, 49, 57, 58, 62, 63,
]);

/** Extract an F5 payload. Password default "abc123" (as the reference tool). */
export function f5Extract(dec, opts = {}) {
  const password = opts.password != null ? opts.password : 'abc123';
  const coeff = opts.coeff || f5CoeffArray(dec); // zig-zag per block, MCU interleaved
  const prng = new SHA1PRNG(utf8(password));
  const perm = f5Permutation(coeff.length, prng);
  const getCoeff = (permIndex) => {
    let shuffledIndex = perm[permIndex];
    if (shuffledIndex % 64 === 0) return { skip: true };
    shuffledIndex = shuffledIndex - (shuffledIndex % 64) + F5_DEZIGZAG[shuffledIndex % 64];
    const c = coeff[shuffledIndex];
    if (c === 0) return { skip: true };
    return { bit: c > 0 ? (c & 1) : (1 - (c & 1)) };
  };

  // 1. length header: 32 bits (1-sided shrinkage skip), then de-pad with PRNG bytes.
  let extractedFileLength = 0;
  let avail = 0;
  let i = 0;
  for (; avail < 32 && i < coeff.length; i++) {
    const r = getCoeff(i);
    if (r.skip) continue;
    extractedFileLength |= r.bit << avail++;
  }
  if (avail < 32) return { ok: false, error: 'image too small for an F5 length header' };
  // Java XORs with the SIGN-EXTENDED byte (getNextByte() returns a signed int).
  extractedFileLength ^= prng.nextByte();
  extractedFileLength ^= prng.nextByte() << 8;
  extractedFileLength ^= prng.nextByte() << 16;
  extractedFileLength ^= prng.nextByte() << 24;
  let k = (extractedFileLength >> 24) % 32;
  const n = (1 << k) - 1;
  const len = extractedFileLength & 0x007fffff;
  // The F5 encoder writes len | k<<24 with k in 0..7, so bits 23 and 27-31 are zero
  // and len fits the non-zero AC coefficients; a wrong password matches this rarely.
  let nonzeroAC = opts.nonzeroAC;
  if (nonzeroAC == null) { nonzeroAC = 0; for (let q = 0; q < coeff.length; q++) if (q % 64 !== 0 && coeff[q] !== 0) nonzeroAC++; }
  const headerConsistent = (extractedFileLength >>> 27) === 0 && (extractedFileLength & 0x00800000) === 0 && len > 0 && len * 8 <= nonzeroAC;
  if (len < 0 || len > (coeff.length / 8 + 64)) return { ok: false, error: `F5 length ${len} implausible for this image (wrong password?)`, length: len, k };

  const out = new Uint8Array(len);
  let nBytes = 0, byteVal = 0; avail = 0;
  if (n > 0) {
    let startOfN = i;
    extract:
    while (true) {
      let hash = 0, code = 1;
      let j = 0;
      for (; code <= n; j++) {
        if (startOfN + j >= coeff.length) break extract;
        const r = getCoeff(startOfN + j);
        if (r.skip) continue;
        if (r.bit === 1) hash ^= code;
        code++;
      }
      startOfN += j;
      for (let b = 0; b < k; b++) {
        byteVal |= ((hash >> b) & 1) << avail++;
        if (avail === 8) {
          byteVal ^= prng.nextByte() & 0xff;
          out[nBytes++] = byteVal & 0xff;
          byteVal = 0; avail = 0;
          if (nBytes === len) break extract;
        }
      }
    }
  } else {
    for (; i < coeff.length; i++) {
      const r = getCoeff(i);
      if (r.skip) continue;
      byteVal |= r.bit << avail++;
      if (avail === 8) {
        byteVal ^= prng.nextByte() & 0xff;
        out[nBytes++] = byteVal & 0xff;
        byteVal = 0; avail = 0;
        if (nBytes === len) break;
      }
    }
  }
  return { ok: true, length: len, data: out.subarray(0, nBytes), complete: nBytes === len, k, n, matrix: n > 0 ? `(1,${n},${k})` : 'default', headerConsistent, capacityBits: nonzeroAC };
}

// ---------------------------------------------------------------------------
// OutGuess 0.2 (Provos): RC4-keyed skip iterator over LSBs of coefficients not
// in {0,1}, single-pass MCU order, dummy edge blocks skipped, natural order in
// a block. 4-byte header (seed, length) and payload are RC4-"Encryption"
// XORed from the same keystream start; optional Golay (23,12) ECC (-e).
// ---------------------------------------------------------------------------
class Arc4 {
  constructor() { this.s = new Uint8Array(256); for (let n = 0; n < 256; n++) this.s[n] = n; this.i = 0; this.j = 0; }
  clone() { const a = new Arc4(); a.s.set(this.s); a.i = this.i; a.j = this.j; return a; }
  getByte() {
    this.i = (this.i + 1) & 0xff; const si = this.s[this.i];
    this.j = (this.j + si) & 0xff; const sj = this.s[this.j];
    this.s[this.i] = sj; this.s[this.j] = si;
    return this.s[(si + sj) & 0xff];
  }
  getWord() { return ((this.getByte() << 24) | (this.getByte() << 16) | (this.getByte() << 8) | this.getByte()) >>> 0; }
  addRandom(dat) {
    this.i = (this.i - 1) & 0xff;
    for (let n = 0; n < 256; n++) {
      this.i = (this.i + 1) & 0xff; const si = this.s[this.i];
      this.j = (this.j + si + dat[n % dat.length]) & 0xff;
      this.s[this.i] = this.s[this.j]; this.s[this.j] = si;
    }
  }
  static initKey(type, key) {
    const h = md5h.create(); h.update(utf8(type)); h.update(key);
    const a = new Arc4(); a.addRandom(h.digest()); return a;
  }
}

/** Bit list exactly as OutGuess' steg_use_bit sees it during decompression. */
export function outguessBits(dec) {
  const order = mcuBlockOrder(dec);
  const bits = [];
  for (const { comp, base } of order) {
    const c = dec.components[comp];
    const blk = base / 64, row = Math.floor(blk / c.paddedBlocksW), col = blk % c.paddedBlocksW;
    if (row >= c.blocksH || col >= c.blocksW) continue; // dummy blocks are skipped
    for (let k = 0; k < 64; k++) { const v = c.coeffs[base + k]; if (v !== 0 && v !== 1) bits.push(v & 1); }
  }
  return Uint8Array.from(bits);
}

// Golay (23,12,7) tables as golay.c init_golay()
let GOLAY = null;
function golayTables() {
  if (GOLAY) return GOLAY;
  const X22 = 0x00400000, X11 = 0x00000800, MASK12 = 0xfffff800, GENPOL = 0x00000c75;
  const syn = (p) => { let aux = X22; if (p >= X11) { while (p & MASK12) { while (!(aux & p)) aux >>>= 1; p ^= (aux / X11) * GENPOL; } } return p; };
  const enc = new Int32Array(4096), dect = new Int32Array(2048);
  for (let p = 0; p < 4096; p++) { const t = p << 11; enc[p] = t + syn(t); }
  const arr2int = (a, r) => { let res = 0; for (let i = 1; i <= r; i++) res += 1 << (a[i] - 1); return res; };
  const nextcomb = (n, r, a) => { a[r]++; if (a[r] <= n) return; let j = r - 1; while (a[j] === n - r + j) j--; for (let i = r; i >= j; i--) a[i] = a[j] + i - j + 1; };
  dect[0] = 0; dect[1] = 1; let t = 1;
  for (let i = 2; i <= 23; i++) { t *= 2; dect[syn(t)] = t; }
  let a = [0, 1, 2, 0]; t = arr2int(a, 2); dect[syn(t)] = t;
  for (let i = 1; i < 253; i++) { nextcomb(23, 2, a); t = arr2int(a, 2); dect[syn(t)] = t; }
  a = [0, 1, 2, 3]; t = arr2int(a, 3); dect[syn(t)] = t;
  for (let i = 1; i < 1771; i++) { nextcomb(23, 3, a); t = arr2int(a, 3); dect[syn(t)] = t; }
  GOLAY = { enc, dect, syn };
  return GOLAY;
}

/** decode_data(): XOR with keystream, then optional Golay decode + padding check. */
function ogDecodeData(enc, as, ecc) {
  const e = Uint8Array.from(enc);
  for (let j = 0; j < e.length; j++) e[j] ^= as.getByte();
  if (!ecc) return { ok: true, data: e };
  const { dect, syn } = golayTables();
  const DATABITS = 12, CODEBITS = 23, CODEMASK = (1 << 23) - 1;
  const declen = Math.floor((e.length * DATABITS) / CODEBITS);
  const data = new Uint8Array(declen);
  let inbits = 0, outbits = 0, etmp = 0, dtmp = 0;
  for (let i = 0, j = 0; i < e.length && j < declen;) {
    while (outbits < CODEBITS) { etmp += e[i] * 2 ** outbits; i++; outbits += 8; }
    const cw = etmp % 2 ** 23 & CODEMASK;
    dtmp += ((cw ^ dect[syn(cw)]) >>> (CODEBITS - DATABITS)) * 2 ** inbits;
    inbits += DATABITS; etmp = Math.floor(etmp / 2 ** CODEBITS); outbits -= CODEBITS;
    while (inbits >= 8) { data[j++] = dtmp % 256; dtmp = Math.floor(dtmp / 256); inbits -= 8; }
  }
  const pad = data[declen - 1];
  if (pad > 2) return { ok: false, error: `ECC padding is incorrect (${pad})` };
  for (let j = pad; j >= 0; j--) if (data[declen - 1 - pad + j] !== j) return { ok: false, error: `ECC padding is incorrect (${pad})` };
  return { ok: true, data: data.subarray(0, declen - pad - 1) };
}

/**
 * @param opts { key (default "Default key"), ecc: 'auto'|true|false }
 */
export function outguessExtract(dec, opts = {}) {
  const key = utf8(opts.key != null ? opts.key : 'Default key');
  const bits = outguessBits(dec);
  const nbits = bits.length, nbytes = (nbits + 7) >> 3;
  const tries = opts.ecc === true ? [true] : opts.ecc === false ? [false] : [false, true];
  const errs = [];
  let last = null;
  for (const ecc of tries) {
    const r = ogRetrieve(bits, nbits, nbytes, key, ecc);
    if (r.ok) return { ...r, ecc, usableBits: nbits };
    errs.push((tries.length > 1 ? (ecc ? 'with error correction: ' : 'without error correction: ') : '') + r.error);
    last = { ...r, ecc, usableBits: nbits };
  }
  return { ...last, error: errs.join('; ') };
}

function ogRetrieve(bits, nbits, nbytes, key, ecc) {
  const as = Arc4.initKey('Encryption', key);
  const tas = as.clone();
  const iter = { as: Arc4.initKey('Seeding', key), skipmod: 32, off: 0 };
  iter.off = iter.as.getWord() % iter.skipmod;
  let overrun = false, beyond = 0;
  // skipmod 0 would trap on x86 (division by zero); treat as a failed retrieval
  const next = () => { if (!iter.skipmod) { overrun = true; return iter.off; } iter.off += (iter.as.getWord() % iter.skipmod) + 1; return iter.off; };
  // positions past the last usable bit read the (zeroed) bitmap slack, as the reference does
  const retrByte = () => { let i = iter.off, v = 0; for (let w = 0; w < 8; w++) { if (i >= nbits || i < 0) beyond++; else v |= bits[i] << w; i = next(); } return v; };
  const hdrLen = ecc ? 12 : 4; // encode_data(NULL, 4): 4 bytes, or Golay-coded 12 bytes
  const tmp = new Uint8Array(hdrLen);
  for (let i = 0; i < hdrLen; i++) tmp[i] = retrByte();
  const hd = ogDecodeData(tmp, as, ecc);
  if (!hd.ok || hd.data.length !== 4) return { ok: false, error: hd.error || 'header has wrong length' };
  const seed = hd.data[0] | (hd.data[1] << 8);
  let datalen = hd.data[2] | (hd.data[3] << 8);
  const origlen = datalen;
  if (datalen > nbytes) return { ok: false, seed, length: datalen, error: `declared length ${datalen} exceeds usable ${nbytes} bytes (wrong key, or no OutGuess data)` };
  if (overrun || beyond) return { ok: false, error: 'header ran past the usable bits' };
  iter.as.addRandom([seed & 0xff, (seed >> 8) & 0xff]);
  const enc = new Uint8Array(datalen);
  let n = 0;
  while (datalen > 0) {
    // iterator_adapt with float32 arithmetic, as compiled
    const x = nbits, y = nbits - iter.off, x32 = Math.trunc(x / 32);
    const adj = y > x32 ? 2 : Math.fround(2 - Math.fround(Math.fround(x32 - y) / Math.fround(x32)));
    iter.skipmod = Math.trunc(Math.fround(Math.fround(adj * Math.fround(y)) / Math.fround(8 * datalen))) >>> 0;
    enc[n++] = retrByte();
    datalen--;
  }
  if (overrun || beyond > 16) return { ok: false, seed, length: origlen, error: 'payload ran past the usable bits (wrong key or corrupt)' };
  const body = ogDecodeData(enc, tas, ecc);
  if (!body.ok) return { ok: false, seed, length: origlen, error: body.error };
  const res = { ok: true, seed, length: origlen, data: body.data };
  if (beyond) res.note = `${beyond} bit${beyond === 1 ? ' was' : 's were'} not stored in the file (payload longer than the carrier's usable bits by ${beyond} bit${beyond === 1 ? '' : 's'}); read as 0`;
  return res;
}

function utf8(s) { if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s); const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 0xff; return o; }

/** Decode a JPEG then run a scheme; small wrapper for report ops. */
export function extractFromBytes(bytes, scheme, opts) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error };
  if (scheme === 'jsteg') return jstegClassic(dec);
  if (scheme === 'jsteg_magic') return jstegMagic(dec, opts);
  if (scheme === 'dct_lsb') return { ok: true, data: dctLsb(dec, opts) };
  if (scheme === 'f5') return f5Extract(dec, opts);
  if (scheme === 'outguess') return outguessExtract(dec, opts);
  return { ok: false, error: 'unknown scheme ' + scheme };
}
