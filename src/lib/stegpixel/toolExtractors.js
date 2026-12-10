// Header-aware extractors for the formats written by common image-embedding tools.
// Each decoder follows the published source of the tool (bit order, pixel order,
// header, crypto) so a file produced by that tool is recognised and decoded directly.
//
// Formats: LSBSteg-style sequential plane fill (16-bit text length / 64-bit binary
// length / 16+16-bit image), image LSB with a little-endian size tag sized from
// capacity, "N:" length-prefixed LSB with pixel-sequence generators, red-channel
// length+chars, EXIF ImageDescription zlib+base64, 4-byte length + AES-256-CBC
// (SHA-256 key), "stegv3" header with optional PBKDF2 + Fernet layer, OPENSTEGO
// header (sequential and random LSB, PBE AES/DES, gzip), last-scanline 0x116b
// signature, wbStego-style 3+3 byte header, Camouflage-style appended marker.

import { cbc } from '@noble/ciphers/aes.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { md5 } from '@noble/hashes/legacy.js';
import { pbkdf2, pbkdf2Async } from '@noble/hashes/pbkdf2.js';
import { hmac } from '@noble/hashes/hmac.js';
import CryptoJS from 'crypto-js';
import { colorPlanes, toRGBA, decodeTiff } from './imageDecode.js';
import {
  latin1, utf8Strict, utf8Enc, printableRatio, plausiblePlaintext, languageEvidence, verifyContainer, entropyOf, scoreBytes, u32le, u32be, u16be, pako, concatBytes, base64ToBytes, chunkedAttempts, errMsg,
} from './common.js';
import { trimEndNulOrSpace } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// bit helpers
// ---------------------------------------------------------------------------

/** Pack an iterator of bits (MSB-first into bytes) up to nBytes. */
function packBits(nextBit, nBytes) {
  const out = new Uint8Array(nBytes);
  for (let i = 0; i < nBytes; i++) {
    let v = 0;
    for (let k = 0; k < 8; k++) { const b = nextBit(); if (b < 0) return out.subarray(0, i); v = (v << 1) | b; }
    out[i] = v;
  }
  return out;
}

function rgb8(img) {
  const rgba = toRGBA(img);
  return rgba;
}

// ---------------------------------------------------------------------------
// LSBSteg (sequential, B,G,R order per pixel as loaded by OpenCV, plane 0 then 1..7)
// ---------------------------------------------------------------------------

function lsbStegReader(img) {
  const rgba = rgb8(img);
  const W = img.width, H = img.height;
  let plane = 0, y = 0, x = 0, c = 0;
  const chanMap = [2, 1, 0]; // OpenCV BGR
  return () => {
    if (plane > 7) return -1;
    const v = rgba[(y * W + x) * 4 + chanMap[c]];
    const bit = (v >> plane) & 1;
    if (++c === 3) { c = 0; if (++x === W) { x = 0; if (++y === H) { y = 0; plane++; } } }
    return bit;
  };
}

export function lsbStegDecode(img, variant = 'auto') {
  const cap = img.width * img.height * 3 * 8; // bits incl. higher planes
  const results = [];
  const tryV = (v) => {
    const rd = lsbStegReader(img);
    if (v === 'text') {
      const lb = packBits(rd, 2); const L = (lb[0] << 8) | lb[1];
      if (L === 0 || 16 + L * 8 > cap) return null;
      const data = packBits(rd, L);
      return { variant: 'text (16-bit length)', length: L, data, plausibility: printableRatio(data) };
    }
    if (v === 'binary') {
      const lb = packBits(rd, 8);
      const hi = u32be(lb, 0), lo = u32be(lb, 4);
      if (hi !== 0 || lo === 0 || 64 + lo * 8 > cap) return null;
      const data = packBits(rd, lo);
      return { variant: 'binary (64-bit length)', length: lo, data, plausibility: 0.5 + (hi === 0 ? 0.3 : 0) };
    }
    if (v === 'image') {
      const hb = packBits(rd, 4); const w = u16be(hb, 0), h = u16be(hb, 2);
      if (!w || !h || 32 + w * h * 3 * 8 > cap) return null;
      const px = packBits(rd, w * h * 3);
      return { variant: 'image (16-bit width, 16-bit height, BGR pixels)', length: px.length, width: w, height: h, data: px, plausibility: 0.4 };
    }
    return null;
  };
  for (const v of variant === 'auto' ? ['text', 'binary', 'image'] : [variant]) { const r = tryV(v); if (r) results.push(r); }
  return results;
}

// ---------------------------------------------------------------------------
// stegolsb image mode: all bands, low n bits per sample MSB-first, little-endian size tag
// ---------------------------------------------------------------------------

function bitLength(n) { return n <= 0 ? 0 : Math.floor(Math.log2(n)) + 1; }

export function stegolsbDecode(img, numLsb = 'auto', bandsOverride = null) {
  const out = [];
  const bandOpts = bandsOverride ? [bandsOverride] : (img.format === 'bmp' && img.nChannels === 4 ? [4, 3] : [img.nChannels]);
  for (const bands of bandOpts) {
    let samples = img.samples;
    if (img.bitDepth === 16) continue;
    if (bands !== img.nChannels) { const N = img.width * img.height; const s = new Uint8Array(N * bands); for (let i = 0; i < N; i++) for (let c = 0; c < bands; c++) s[i * bands + c] = img.samples[i * img.nChannels + c]; samples = s; }
    const total = samples.length;
    for (const n of numLsb === 'auto' ? [1, 2, 3, 4, 5, 6, 7, 8] : [+numLsb]) {
      const maxBits = bands * img.width * img.height * n;
      const tagSize = Math.ceil(bitLength(maxBits) / 8);
      let si = 0, field = 0, fb = 0;
      const next = () => { if (fb === 0) { if (si >= total) return -1; field = samples[si++]; fb = n; } fb--; return (field >> fb) & 1; };
      const tag = packBits(next, tagSize);
      let L = 0; for (let i = tagSize - 1; i >= 0; i--) L = L * 256 + tag[i];
      const maxBytes = Math.floor(maxBits / 8) - tagSize;
      if (L === 0 || L > maxBytes) continue;
      const data = packBits(next, L);
      out.push({ variant: `${n} LSB${n > 1 ? 's' : ''}, ${bands} bands, ${tagSize}-byte size tag`, numLsb: n, bands, length: L, data, plausibility: L < maxBytes * 0.98 ? 0.6 : 0.2 });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Stegano generators and LSB/red/EXIF modes
// ---------------------------------------------------------------------------

export const STEGANO_GENERATORS = ['identity', 'triangular_numbers', 'fermat', 'mersenne', 'eratosthenes', 'composite', 'carmichael', 'ackermann', 'fibonacci', 'log_gen', 'LFSR'];

function* primesGen() {
  // incremental sieve (unbounded)
  const d = new Map();
  for (let i = 2; ; i++) {
    if (d.has(i)) { for (const p of d.get(i)) { const nx = i + p; if (!d.has(nx)) d.set(nx, []); d.get(nx).push(p); } d.delete(i); }
    else { d.set(i * i, [i]); yield i; }
  }
}

const LFSR_POLYS = { 2: [2, 1], 3: [3, 1], 4: [4, 1], 5: [5, 2], 6: [6, 1], 7: [7, 1], 8: [8, 4, 3, 2], 9: [9, 4], 10: [10, 3], 11: [11, 2], 12: [12, 6, 4, 1], 13: [13, 4, 3, 1], 14: [14, 8, 6, 1], 15: [15, 1], 16: [16, 12, 3, 1], 17: [17, 3], 18: [18, 7], 19: [19, 5, 2, 1], 20: [20, 3], 21: [21, 2], 22: [22, 1], 23: [23, 5], 24: [24, 7, 2, 1], 25: [25, 3], 26: [26, 6, 2, 1], 27: [27, 5, 2, 1], 28: [28, 3], 29: [29, 2], 30: [30, 23, 2, 1], 31: [31, 3] };

function isCarmichael(n, spf) {
  // Korselt: composite, squarefree, p-1 | n-1 for every prime p | n (equivalent to a^n = a mod n for all a)
  let m = n, factors = 0;
  while (m > 1) {
    const p = spf[m]; m /= p; if (m % p === 0) return false;
    if ((n - 1) % (p - 1) !== 0) return false;
    factors++;
  }
  return factors >= 2;
}

/** Stegano pixel-index generator (values beyond limit end the sequence). */
export function* steganoGenerator(name, arg, limit) {
  switch (name) {
    case 'identity': for (let n = 0; n < limit; n++) yield n; return;
    case 'triangular_numbers': for (let n = 0; ; n++) { const v = (n * (n + 1)) / 2; if (v >= limit) return; yield v; }
    case 'fermat': { let y = 3; while (y < limit) { yield y; y = (y - 1) ** 2 + 1; } return; }
    case 'mersenne': for (const p of primesGen()) { if (p > 52) return; const v = 2 ** p - 1; if (v >= limit) return; yield v; } return;
    case 'eratosthenes': for (const p of primesGen()) { if (p >= limit) return; yield p; } return;
    case 'composite': { let p1 = 3; for (const p2 of primesGen()) { for (let k = p1 + 1; k < p2; k++) { if (k >= limit) return; yield k; } p1 = p2; } return; }
    case 'carmichael': {
      const spf = new Uint32Array(limit + 1);
      for (let i = 2; i <= limit; i++) if (!spf[i]) for (let j = i; j <= limit; j += i) if (!spf[j]) spf[j] = i;
      for (let n = 4; n < limit; n++) if (spf[n] !== n && isCarmichael(n, spf)) yield n;
      return;
    }
    case 'ackermann': {
      const m = arg == null || arg === '' ? 3 : +arg;
      for (let n = 0; ; n++) {
        let v;
        if (m === 0) v = n + 1; else if (m === 1) v = n + 2; else if (m === 2) v = 2 * n + 3; else if (m === 3) v = 2 ** (n + 3) - 3;
        else { if (n > 0) return; v = 13; /* A(4,0) */ }
        if (v >= limit) return; yield v;
      }
    }
    case 'fibonacci': { let a = 1, b = 2; while (a < limit) { yield a; [a, b] = [b, a + b]; } return; }
    case 'log_gen': { let y = 1; while (y < limit) { const adder = Math.max(1, 10 ** Math.floor(Math.log10(y))); yield y; y += adder; } return; }
    case 'LFSR': {
      const m = arg == null || arg === '' ? limit : +arg;
      const n = bitLength(m) - 1;
      const poly = LFSR_POLYS[n];
      if (!poly) throw new Error(`LFSR size ${n} bits has no polynomial (argument must be 4..2^32)`);
      const state = new Array(n).fill(0); state[0] = 1;
      // the register cycles with period 2^n - 1; the tool keeps cycling, so does this generator
      for (;;) {
        let fb = 0; for (const t of poly) fb ^= state[t - 1];
        state.pop(); state.unshift(fb);
        let out = 0; for (let i = 0; i < n; i++) out += state[i] * 2 ** i;
        if (out >= limit) return; // the tool would index outside the image
        yield out;
      }
      return;
    }
    default: throw new Error(`unknown generator "${name}" (one of ${STEGANO_GENERATORS.join(', ')})`);
  }
}

/**
 * Stegano LSB reveal: R,G,B LSBs of generator-selected pixels, "<len>:" prefix.
 * mode 'bytes' (current versions, byte length, UTF-8 or UTF-32LE bytes) or legacy groups of 8/32 bits per char.
 */
export function steganoLsbDecode(img, generator = 'identity', arg = null, shift = 0, mode = 'bytes', maxPrefix = 12) {
  if (img.bitDepth === 16) return { error: 'the tool reads 8-bit RGB images only' };
  if (img.colorType !== 'rgb' && img.colorType !== 'rgba') return { error: `the tool reveals only from RGB/RGBA images (this one is ${img.colorType})` };
  const W = img.width, N = img.width * img.height;
  const rgba = toRGBA(img);
  const gen = steganoGenerator(generator, arg, N);
  for (let s = 0; s < shift; s++) if (gen.next().done) return { error: 'shift exceeds the generator range' };
  const group = mode === 'legacy32' ? 32 : 8;
  let buf = 0, cnt = 0;
  const units = [];
  let limit = null, prefixStr = '';
  for (const n of gen) {
    const col = n % W, row = Math.floor(n / W);
    const o = (row * W + col) * 4;
    for (let c = 0; c < 3; c++) {
      buf = buf * 2 + (rgba[o + c] & 1);
      if (++cnt === group) {
        units.push(buf);
        if (limit === null) {
          if (buf === 0x3a) {
            if (!/^\d+$/.test(prefixStr)) return { error: 'no "N:" length prefix (first bytes are not digits)' };
            limit = parseInt(prefixStr, 10);
            if (limit * group > N * 3) return { error: `length prefix ${limit} exceeds the carrier capacity`, length: limit };
          }
          else { prefixStr += String.fromCharCode(buf); if (prefixStr.length > maxPrefix || !/^\d*$/.test(prefixStr)) return { error: `no "N:" length prefix (read ${JSON.stringify(prefixStr.slice(0, 16))})` }; }
        }
        buf = 0; cnt = 0;
      }
    }
    if (limit !== null && units.length - (String(limit).length + 1) >= limit) break;
  }
  if (limit === null) return { error: 'generator ran out before a length prefix was found' };
  const pre = String(limit).length + 1;
  const body = units.slice(pre, pre + limit);
  if (body.length < limit) return { error: `length prefix ${limit} exceeds the pixels reachable by the generator (${body.length} units read)`, length: limit };
  let text;
  const bytes = group === 8 ? Uint8Array.from(body) : null;
  if (group === 8 && mode === 'bytes') text = utf8Strict(bytes);
  else if (mode === 'utf32le') text = null;
  else text = body.map((u) => String.fromCodePoint(u > 0x10ffff ? 0xfffd : u)).join('');
  return { length: limit, data: bytes || utf8Enc.encode(text), text, generator, shift };
}

/** UTF-32LE variant of the byte mode (current versions encode the message to UTF-32LE bytes). */
export function steganoDecodeUtf32(bytes) {
  if (bytes.length % 4) return null;
  let s = '';
  for (let i = 0; i < bytes.length; i += 4) { const cp = u32le(bytes, i); if (cp > 0x10ffff) return null; s += String.fromCodePoint(cp); }
  return s.replace(/^﻿/, '');
}

export function steganoRedDecode(img) {
  const p = colorPlanes(img);
  if (img.bitDepth === 16) return { error: '16-bit image' };
  const L = p.r[0];
  if (L === 0 || L > 254 || L > img.width * img.height - 1) return { error: `first red value ${L} is not a valid length`, length: L };
  const data = Uint8Array.from(p.r.subarray(1, 1 + L));
  return { length: L, data, text: latin1(data) };
}

/** JPEG/TIFF EXIF ImageDescription -> zlib inflate -> base64 decode (Stegano EXIF mode). */
export function exifImageDescription(bytes) {
  let tiff = null;
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let p = 2;
    while (p + 4 <= bytes.length && bytes[p] === 0xff) {
      const m = bytes[p + 1];
      if (m === 0xd9 || m === 0xda) break;
      const len = (bytes[p + 2] << 8) | bytes[p + 3];
      if (m === 0xe1 && latin1(bytes, p + 4, p + 10) === 'Exif\0\0') { tiff = bytes.subarray(p + 10, p + 2 + len); break; }
      p += 2 + len;
    }
  } else if ((bytes[0] === 0x49 && bytes[1] === 0x49) || (bytes[0] === 0x4d && bytes[1] === 0x4d)) tiff = bytes;
  if (!tiff) return null;
  let t;
  try { t = decodeTiff(tiff); } catch { return null; }
  const e = t.ifds[0] && t.ifds[0].tags[0x010e];
  if (!e) return null;
  return tiff.subarray(e.valueOffset, Math.min(tiff.length, e.valueOffset + e.count));
}

export function steganoExifDecode(bytes) {
  const raw = exifImageDescription(bytes);
  if (!raw) return { error: 'no EXIF ImageDescription tag' };
  let z = raw;
  while (z.length && z[z.length - 1] === 0) z = z.subarray(0, z.length - 1);
  try {
    const b64 = pako.inflate(z);
    const data = base64ToBytes(latin1(b64));
    return { length: data.length, data, text: utf8Strict(data) };
  } catch (e) {
    return { error: 'ImageDescription is not a zlib(base64) payload: ' + errMsg(e), raw };
  }
}

// ---------------------------------------------------------------------------
// cloacked-pixel: RGBA, R,G,B LSB row-major, int32 LE length + IV16 + AES-256-CBC(SHA-256(password))
// ---------------------------------------------------------------------------

function rgbLsbReader(img) {
  const rgba = rgb8(img);
  const N = img.width * img.height;
  let i = 0, c = 0;
  return () => { if (i >= N) return -1; const b = rgba[i * 4 + c] & 1; if (++c === 3) { c = 0; i++; } return b; };
}

export function cloackedExtract(img) {
  const rd = rgbLsbReader(img);
  const hdr = packBits(rd, 4);
  const L = u32le(hdr, 0) | 0;
  const cap = Math.floor((img.width * img.height * 3) / 8) - 4;
  if (L <= 16 || L > cap || (L - 16) % 16) return { error: `length field ${L} is not a plausible IV + AES-CBC blob (capacity ${cap})`, length: L };
  const blob = packBits(rd, L);
  return { length: L, data: blob };
}

export function cloackedDecrypt(blob, password) {
  const key = sha256(utf8Enc.encode(password));
  const iv = blob.subarray(0, 16);
  let pt;
  try { pt = cbc(key, iv, { disablePadding: true }).decrypt(blob.subarray(16)); } catch { return null; }
  const pad = pt[pt.length - 1];
  if (pad < 1 || pad > 32 || pad > pt.length) return null;
  for (let i = pt.length - pad; i < pt.length; i++) if (pt[i] !== pad) return null;
  return pt.subarray(0, pt.length - pad);
}

// ---------------------------------------------------------------------------
// stegpy: flattened RGB samples (GIF: palette indices of all frames), bits field in bits 4-5 of byte 0
// ---------------------------------------------------------------------------

function stegpyCarrier(img) {
  if (img.format === 'gif') return concatBytes(img.frames.map((f) => (f.width === img.width && f.height === img.height ? f.indices : f.indices)));
  const rgba = toRGBA(img);
  const N = img.width * img.height;
  const out = new Uint8Array(N * 3);
  for (let i = 0; i < N; i++) { out[i * 3] = rgba[i * 4]; out[i * 3 + 1] = rgba[i * 4 + 1]; out[i * 3 + 2] = rgba[i * 4 + 2]; }
  return out;
}

export function stegpyRaw(img, maxBytes = Infinity) {
  const host = stegpyCarrier(img);
  if (!host.length) return { error: 'empty carrier' };
  const code = (host[0] & 48) >> 4;
  const bits = 2 ** code;
  if (bits > 4) return { error: `bits field ${bits} is not one of 1, 2, 4`, bits };
  const div = 8 / bits, mask = (1 << bits) - 1;
  const n = Math.min(Math.ceil(host.length / div), maxBytes);
  const msg = new Uint8Array(n);
  for (let i = 0; i < n; i++) { let v = 0; for (let k = 0; k < div; k++) { const j = i * div + k; v |= ((j < host.length ? host[j] : 0) & mask) << (bits * k); } msg[i] = v; }
  return { bits, msg };
}

export function stegpyParse(msg) {
  if (latin1(msg, 0, 6) !== 'stegv3') return null;
  const L = u32be(msg, 6), fl = msg[10];
  const start = 11 + fl;
  if (start + L > msg.length) return { error: `header length ${L} exceeds carrier`, length: L };
  return { length: L, filename: fl ? new TextDecoder().decode(msg.subarray(11, start)) : '', data: msg.slice(start, start + L) };
}

const B64URL = /^[A-Za-z0-9_-]$/;
export function stegpyLooksEncrypted(msg) {
  // 16-byte salt then a Fernet token: base64url text starting with "gAAAAA" (version 0x80)
  return latin1(msg, 16, 22) === 'gAAAAA';
}

function b64urlDecode(s) {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(t + '==='.slice((t.length + 3) % 4));
}

async function pbkdf2Sha256(pass, salt, iter, len) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (subtle) {
    try {
      const k = await subtle.importKey('raw', pass, 'PBKDF2', false, ['deriveBits']);
      return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, len * 8));
    } catch { /* fall back */ }
  }
  return pbkdf2Async(sha256, pass, salt, { c: iter, dkLen: len });
}

/** Fernet token check + decrypt with a 32-byte key (signing 16 | encryption 16). */
export function fernetDecrypt(tokenBytes, key) {
  if (tokenBytes.length < 1 + 8 + 16 + 16 + 32 || tokenBytes[0] !== 0x80) return null;
  const mac = hmac(sha256, key.subarray(0, 16), tokenBytes.subarray(0, tokenBytes.length - 32));
  const tag = tokenBytes.subarray(tokenBytes.length - 32);
  for (let i = 0; i < 32; i++) if (mac[i] !== tag[i]) return null;
  try { return cbc(key.subarray(16, 32), tokenBytes.subarray(9, 25)).decrypt(tokenBytes.subarray(25, tokenBytes.length - 32)); } catch { return null; }
}

export async function stegpyDecrypt(msg, password) {
  const salt = msg.subarray(0, 16);
  let end = 16; while (end < msg.length && (B64URL.test(String.fromCharCode(msg[end])) || msg[end] === 0x3d)) end++;
  let text = latin1(msg, 16, end);
  const key = await pbkdf2Sha256(utf8Enc.encode(password), salt, 100000, 32);
  // candidate token boundaries (multiples of 4, as the tool tries)
  const eq = text.indexOf('=');
  const cands = [];
  if (eq >= 0) { let pe = eq + 1; while (text[pe] === '=') pe++; cands.push(pe); }
  for (let e = text.length - (text.length % 4); e >= 4; e -= 4) cands.push(e);
  for (const e of cands) {
    let tok; try { tok = b64urlDecode(text.slice(0, e)); } catch { continue; }
    const pt = fernetDecrypt(tok, key);
    if (pt) return pt;
  }
  return null;
}

// ---------------------------------------------------------------------------
// OpenStego (LSB and RandomLSB plugins)
// ---------------------------------------------------------------------------

/** java.util.Random with exact 48-bit LCG arithmetic (two 24-bit halves in doubles). */
export class JavaRandom {
  constructor(seed) { this.setSeed(seed); }
  setSeed(seed) {
    const s = (BigInt.asUintN(64, BigInt(seed)) ^ 0x5deece66dn) & ((1n << 48n) - 1n);
    this.hi = Number(s >> 24n); this.lo = Number(s & 0xffffffn);
  }
  next(bits) {
    const ML = 0xece66d, MH = 0x5de;
    const lo = this.lo * ML + 0xb;
    const carry = Math.floor(lo / 16777216);
    const nlo = lo - carry * 16777216;
    const hi = (this.hi * ML + this.lo * MH + carry) % 16777216;
    this.hi = hi; this.lo = nlo;
    const v = Math.floor((hi * 16777216 + nlo) / 2 ** (48 - bits));
    return bits === 32 ? v | 0 : v;
  }
  nextInt(bound) {
    if ((bound & -bound) === bound) return Math.floor((bound * this.next(31)) / 2147483648);
    let bits, val;
    do { bits = this.next(31); val = bits % bound; } while (bits - val + (bound - 1) > 2147483647);
    return val;
  }
}

export function openstegoSeed(password) {
  if (!password) return 98234782n;
  const h = md5(utf8Enc.encode(password));
  let hex = ''; for (const b of h) hex += b.toString(16).padStart(2, '0');
  return BigInt('0x' + hex.slice(0, 15));
}

function argbAt(rgba, W, x, y) { const o = (y * W + x) * 4; return (rgba[o] << 16) | (rgba[o + 1] << 8) | rgba[o + 2]; }

function parseOpenstegoHeader(next) {
  const stamp = packBits(next, 9);
  if (latin1(stamp) !== 'OPENSTEGO') return { error: 'no OPENSTEGO stamp', stamp };
  const ver = packBits(next, 1)[0];
  if (ver !== 2) return { error: `header version ${ver} (2 expected)` };
  const h = packBits(next, 8);
  const dataLength = u32le(h, 0) | 0;
  const channelBits = h[4] << 24 >> 24, nameLen = h[5] << 24 >> 24;
  const algo = trimEndNulOrSpace(latin1(packBits(next, 8)));
  const name = nameLen > 0 ? new TextDecoder().decode(packBits(next, nameLen)) : '';
  return { dataLength, channelBits, compressed: h[6] === 1, encrypted: h[7] === 1, algorithm: algo, fileName: name, headerSize: 26 + Math.max(0, nameLen) };
}

export function openstegoExtract(img, mode = 'lsb', password = '') {
  const rgba = toRGBA(img);
  const W = img.width, H = img.height;
  if (W * H * 3 < 26 * 8) return { error: 'image too small for an OPENSTEGO header' };
  if (mode === 'randlsb') {
    const rnd = new JavaRandom(openstegoSeed(password));
    const used = new Set();
    let cb = 1;
    const next = () => {
      let x, y, ch, bit, key, guard = 0;
      do { x = rnd.nextInt(W); y = rnd.nextInt(H); ch = rnd.nextInt(3); bit = rnd.nextInt(cb); key = ((y * W + x) * 3 + ch) * 8 + bit; if (++guard > 1e5) return -1; } while (used.has(key));
      used.add(key);
      return (argbAt(rgba, W, x, y) >> (ch * 8 + bit)) & 1;
    };
    const hdr = parseOpenstegoHeader(next);
    if (hdr.error) return hdr;
    if (hdr.channelBits < 1 || hdr.channelBits > 8) return { ...hdr, error: `channel bits ${hdr.channelBits} invalid` };
    cb = hdr.channelBits;
    if (hdr.dataLength < 0 || hdr.dataLength * 8 > W * H * 3 * cb) return { ...hdr, error: `data length ${hdr.dataLength} exceeds capacity` };
    const data = packBits(next, hdr.dataLength);
    return { ...hdr, mode, data };
  }
  let x = 0, y = 0, cur = 0, cb = 1;
  const next = () => {
    if (y >= H) return -1;
    const group = Math.floor(cur / cb), gb = cur % cb;
    const bit = ((argbAt(rgba, W, x, y) >> (16 - group * 8)) >> (cb - gb - 1)) & 1;
    if (++cur === 3 * cb) { cur = 0; if (++x === W) { x = 0; y++; } }
    return bit;
  };
  const hdr = parseOpenstegoHeader(next);
  if (hdr.error) return hdr;
  if (cur !== 0) { cur = 0; if (++x === W) { x = 0; y++; } }
  if (hdr.channelBits < 1 || hdr.channelBits > 8) return { ...hdr, error: `channel bits ${hdr.channelBits} invalid` };
  cb = hdr.channelBits;
  if (hdr.dataLength < 0 || hdr.dataLength * 8 > W * H * 3 * cb) return { ...hdr, error: `data length ${hdr.dataLength} exceeds capacity` };
  const data = packBits(next, hdr.dataLength);
  return { ...hdr, mode, data };
}

function findIv(params) {
  for (let i = 0; i + 18 <= params.length; i++) if (params[i] === 0x04 && params[i + 1] === 0x10 && i >= 11 && params[i - 2] === 0x01 && (params[i - 11] === 0x06)) return params.subarray(i + 2, i + 18);
  // fallback: last 16-byte OCTET STRING
  for (let i = params.length - 18; i >= 0; i--) if (params[i] === 0x04 && params[i + 1] === 0x10) return params.subarray(i + 2, i + 18);
  return null;
}

const OS_SALT = new Uint8Array([0x28, 0x5f, 0x71, 0xc9, 0x1e, 0x35, 0x0a, 0x62]);

/** OpenStego PBE decrypt: PBES2 (PBKDF2-HMAC-SHA256, 7 iterations, fixed salt) AES-128/256-CBC, or PBES1 MD5+DES. */
export function openstegoDecrypt(blob, password, algorithm = 'AES128') {
  if (!blob.length) return null;
  const pl = blob[0];
  const params = blob.subarray(1, 1 + pl);
  const ct = blob.subarray(1 + pl);
  const algo = (algorithm || 'AES128').toUpperCase();
  try {
    if (algo === 'DES') {
      // PBES1: D = MD5^7(password || salt); key = D[0:8], iv = D[8:16]
      const pw = Uint8Array.from(Array.from(password, (ch) => ch.charCodeAt(0) & 0xff));
      let d = md5(concatBytes([pw, OS_SALT]));
      for (let i = 1; i < 7; i++) d = md5(d);
      const wa = (u8) => CryptoJS.lib.WordArray.create(Array.from({ length: Math.ceil(u8.length / 4) }, (_, i) => (u8[i * 4] << 24) | ((u8[i * 4 + 1] || 0) << 16) | ((u8[i * 4 + 2] || 0) << 8) | (u8[i * 4 + 3] || 0)), u8.length);
      const dec = CryptoJS.DES.decrypt(CryptoJS.lib.CipherParams.create({ ciphertext: wa(ct) }), wa(d.subarray(0, 8)), { iv: wa(d.subarray(8, 16)), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 });
      if (dec.sigBytes <= 0) return null;
      const out = new Uint8Array(dec.sigBytes);
      for (let i = 0; i < dec.sigBytes; i++) out[i] = (dec.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
      return out;
    }
    const iv = findIv(params);
    if (!iv) return null;
    const key = pbkdf2(sha256, utf8Enc.encode(password), OS_SALT, { c: 7, dkLen: algo === 'AES256' ? 32 : 16 });
    return cbc(key, iv).decrypt(ct);
  } catch { return null; }
}

/** Full OpenStego post-processing: decrypt (if flagged) then gunzip (if flagged). */
export function openstegoFinish(hdr, password) {
  let d = hdr.data;
  if (hdr.encrypted) { d = openstegoDecrypt(d, password, hdr.algorithm); if (!d) return null; }
  if (hdr.compressed) { try { d = pako.ungzip(d); } catch { return null; } }
  return d;
}

// ---------------------------------------------------------------------------
// Signature checks
// ---------------------------------------------------------------------------

/** 0x116b signature in the last bytes of the last scanline: magic(2) bitloss(1) size(4 BE) mime + mime length (1). */
export function steganographyPngCheck(img) {
  if (!img.rows || !img.rows.length) return null;
  const d = img.rows[img.rows.length - 1];
  const tl = d[d.length - 1];
  if (tl > d.length - 8) return null;
  const s = d.length - tl - 8;
  const magic = (d[s] << 8) | d[s + 1];
  const bitloss = d[s + 2];
  if (magic !== 0x116b || bitloss < 1 || bitloss > 8) return null;
  return { magic: '0x116b', bitloss, secretSize: u32be(d, s + 3), mimeType: latin1(d, s + 7, s + 7 + tl) };
}

/** Camouflage-style marker in appended data: 00 00 at 0 and ED CD 01 at 3. */
export function camouflageCheck(data) {
  return data && data.length >= 6 && data[0] === 0 && data[1] === 0 && data[3] === 0xed && data[4] === 0xcd && data[5] === 1;
}

const WB_ENC = [null, 'Blowfish', 'Twofish', 'CAST128', 'Rijndael'];
/** wbStego-style header in a 1-bit LSB stream: 3-byte LE size, 3-byte extension or 4.x header / 2.x-3.x control byte. */
export function wbstegoCheck(data, availBytes) {
  if (!data || data.length < 7) return null;
  const size = data[0] | (data[1] << 8) | (data[2] << 16);
  if (size === 0 || size > availBytes) return null;
  let zeros = 0; for (let i = 3; i < data.length; i++) if (data[i] === 0) zeros++;
  if (zeros > 10 && data.length - 3 - zeros < 4) return null;
  const ext = data.subarray(3, 6);
  if (ext[0] === 0 && ext[1] === 0xff) {
    const hl = ext[2];
    const hdr = data.subarray(6, 6 + hl);
    return { size, version: '4.x', encryption: WB_ENC[hdr[0]] || (hdr.length ? `unknown #${hdr[0]}` : 'none'), headerLength: hl };
  }
  if (ext[0] & 0xc0) return { size, version: '2.x/3.x', mixed: !!(ext[0] & 0x40), encrypted: !!(ext[0] & 0x80) };
  const e = latin1(ext);
  if (/^[\x20-\x7e]{3}$/.test(e) && !/[*?]/.test(e)) return { size, version: 'plain', extension: e };
  return null;
}

// ---------------------------------------------------------------------------
// Detection across all tools (no password)
// ---------------------------------------------------------------------------

function textOrHex(d) { const t = utf8Strict(d); return t != null && printableRatio(d) > 0.9 ? t : null; }

export function detectTools(img, fileBytes = null, opts = {}) {
  const found = [];
  const add = (tool, confidence, details) => found.push({ tool, confidence, ...details });
  // OpenStego sequential
  try {
    const o = openstegoExtract(img, 'lsb');
    if (!o.error) add('OPENSTEGO header (sequential LSB)', 'certain', { header: { ...o, data: undefined }, data: o.data, note: o.encrypted ? `encrypted with ${o.algorithm || 'AES128'}, needs password` : o.compressed ? 'gzip-compressed' : '' });
  } catch { /* ignore */ }
  try {
    const o = openstegoExtract(img, 'randlsb', opts.password || '');
    if (!o.error) add('OPENSTEGO header (random LSB)', 'certain', { header: { ...o, data: undefined }, data: o.data, note: (opts.password ? 'password seed' : 'default seed (no password)') + (o.encrypted ? `, encrypted with ${o.algorithm || 'AES128'}` : '') });
  } catch { /* ignore */ }
  // stegpy
  try {
    const r = stegpyRaw(img, 1 << 20);
    if (r.msg) {
      const p = stegpyParse(r.msg);
      if (p && !p.error) add('stegv3 header', 'certain', { bits: r.bits, filename: p.filename, length: p.length, data: p.data, text: textOrHex(p.data) });
      else if (stegpyLooksEncrypted(r.msg)) add('stegv3 encrypted (salt + Fernet token)', 'likely', { bits: r.bits, note: 'needs password (PBKDF2-SHA256 100000 + Fernet)' });
    }
  } catch { /* ignore */ }
  // Stegano N: prefix, every generator (LFSR with several register sizes, ackermann m = 2 and 3)
  if (img.colorType === 'rgb' || img.colorType === 'rgba') {
    const N = img.width * img.height;
    const variants = [['identity', null]];
    if (opts.allGenerators !== false) {
      for (const g of STEGANO_GENERATORS.slice(1)) if (g !== 'LFSR' && g !== 'ackermann') variants.push([g, null]);
      variants.push(['ackermann', 2], ['ackermann', 3]);
      const seenN = new Set();
      for (const m of [N, ...Array.from({ length: 30 }, (_, k) => 2 ** (k + 2))]) { const n = bitLength(m) - 1; if (n >= 2 && n <= 31 && 2 ** n <= 2 * N && !seenN.has(n)) { seenN.add(n); variants.push(['LFSR', m]); } }
      if (opts.generatorArg) variants.push([opts.generator || 'LFSR', opts.generatorArg]);
    }
    for (const [g, arg] of variants) {
      try {
        const s = steganoLsbDecode(img, g, arg, 0, 'bytes');
        if (s.error || !(s.length > 0)) continue;
        const pl = s.text != null && plausiblePlaintext(s.data).ok && (s.data.length < 4 || /[A-Za-z]/.test(s.text));
        const u32 = s.text == null ? steganoDecodeUtf32(s.data) : null;
        if (pl || (u32 && plausiblePlaintext(utf8Enc.encode(u32)).ok)) add(`"N:" length-prefixed LSB (${g}${arg != null ? ' ' + arg : ''} order)`, 'certain', { length: s.length, data: s.data, text: s.text ?? u32 });
      } catch { /* ignore */ }
    }
  }
  const meaningful = (d) => { if (!d || !d.length) return false; const c = verifyContainer(d, 0); if (c && c.valid) return true; const sc = scoreBytes(d); return sc.score >= 50; };
  // cloacked-pixel: blob must look like ciphertext (high entropy)
  try {
    const c = cloackedExtract(img);
    if (!c.error) { const n = c.data.length, distinct = new Set(c.data).size, expected = 256 * (1 - Math.exp(-n / 256)); if (n >= 48 && distinct >= 0.9 * expected && entropyOf(c.data) > Math.min(7.8, Math.log2(n) - 1.2)) add('4-byte length + AES-256-CBC blob (R,G,B LSB)', 'possible', { length: c.length, data: c.data, note: 'length field fits and the blob looks like ciphertext; decrypt with a password to confirm' }); }
  } catch { /* ignore */ }
  // LSBSteg
  try {
    for (const r of lsbStegDecode(img)) {
      if (r.variant.startsWith('text') && (languageEvidence(latin1(r.data)).isText || (r.data.length <= 64 && meaningful(r.data)) || (plausiblePlaintext(r.data).ok && r.data.length >= 4 && languageEvidence(latin1(r.data) + ' the').hits >= 2))) add('sequential BGR plane fill, 16-bit length (text)', 'likely', { length: r.length, data: r.data, text: latin1(r.data) });
      if (r.variant.startsWith('binary') && meaningful(r.data)) add('sequential BGR plane fill, 64-bit length (binary)', 'likely', { length: r.length, data: r.data });
    }
  } catch { /* ignore */ }
  // stegolsb
  try {
    for (const r of stegolsbDecode(img)) {
      if (meaningful(r.data) || (plausiblePlaintext(r.data).ok && languageEvidence(latin1(r.data)).isText)) add(`LSB with little-endian size tag (${r.variant})`, 'likely', { length: r.length, data: r.data, text: textOrHex(r.data) });
    }
  } catch { /* ignore */ }
  // red channel: characters must read as words
  try { const r = steganoRedDecode(img); if (!r.error && printableRatio(r.data) === 1 && r.length >= 3) { const ev = languageEvidence(r.text); const ev2 = languageEvidence(r.text + ' the and'); if (ev.isText || (r.length < 24 && ev2.hits >= 3 && /\s/.test(r.text))) add('red-channel length + characters', 'likely', { length: r.length, data: r.data, text: r.text }); } } catch { /* ignore */ }
  // SteganographyPNG
  const sp = steganographyPngCheck(img);
  if (sp) add('0x116b signature in last scanline', 'certain', sp);
  // EXIF (JPEG/TIFF input given as file bytes)
  if (fileBytes) { const e = steganoExifDecode(fileBytes); if (!e.error) add('EXIF ImageDescription zlib(base64) payload', 'certain', e); }
  return found;
}

/** Plausibility filter used by detectors for results that are not self-verifying. */
export function looksMeaningful(d) { return d && d.length > 0 && printableRatio(d) > 0.9; }

// ---------------------------------------------------------------------------
// Password attempts (chunked, cancellable)
// ---------------------------------------------------------------------------

/**
 * tool: 'openstego' | 'openstego-random' | 'stegpy' | 'cloacked'
 * Returns { found:[{password, result:{data,...}}], done, total, cancelled }.
 */
export async function toolPasswordAttack(img, tool, words, options = {}) {
  if (tool === 'cloacked') {
    const c = cloackedExtract(img);
    if (c.error) throw new Error(c.error);
    return chunkedAttempts(words, (w) => { const d = cloackedDecrypt(c.data, w); if (!d) return null; const pl = plausiblePlaintext(d); return pl.ok ? { data: d, why: pl.why } : { implausible: true, data: d, why: 'padding valid but ' + pl.why }; }, options);
  }
  if (tool === 'stegpy') {
    const r = stegpyRaw(img, 1 << 20);
    if (r.error) throw new Error(r.error);
    return chunkedAttempts(words, async (w) => { const pt = await stegpyDecrypt(r.msg, w); if (!pt) return null; const p = stegpyParse(pt); return p && !p.error ? { data: p.data, filename: p.filename } : null; }, { chunkSize: 4, ...options });
  }
  if (tool === 'openstego') {
    const h = openstegoExtract(img, 'lsb');
    if (h.error) throw new Error(h.error);
    if (!h.encrypted) return { found: [{ password: '', result: { data: openstegoFinish(h, '') } }], done: 0, total: words.length, cancelled: false, note: 'payload is not encrypted' };
    return chunkedAttempts(words, (w) => { const d = openstegoFinish(h, w); if (!d) return null; if (h.compressed) return { data: d, why: 'gzip CRC verified' }; const pl = plausiblePlaintext(d); return pl.ok ? { data: d, why: pl.why } : { implausible: true, data: d, why: 'padding valid but ' + pl.why }; }, options);
  }
  if (tool === 'openstego-random') {
    return chunkedAttempts(words, (w) => { const h = openstegoExtract(img, 'randlsb', w); if (h.error) return null; const d = openstegoFinish(h, w); if (!d) return null; if (h.compressed || !h.encrypted) return { data: d, header: { ...h, data: undefined } }; const pl = plausiblePlaintext(d); return pl.ok ? { data: d, header: { ...h, data: undefined } } : { implausible: true, data: d, why: 'padding valid but ' + pl.why }; }, { chunkSize: 8, ...options });
  }
  throw new Error(`unknown tool "${tool}"`);
}
