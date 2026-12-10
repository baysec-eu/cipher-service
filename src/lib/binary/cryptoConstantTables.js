/**
 * Generators for well-known cryptographic constant tables, used by the
 * crypto constant scanner (cryptoConstants.js).
 *
 * Wherever the algorithm defines a constant mathematically, it is derived here
 * instead of typed in: AES S-boxes / T-tables / Rcon from GF(2^8) arithmetic,
 * MD5 K from sin(), SHA-1/2 constants from integer square / cube roots of
 * primes, Blowfish P-array / S-boxes from the hexadecimal digits of pi, CRC
 * tables from their polynomials, RC5/RC6 magic constants from e and the golden
 * ratio, deflate tables from RFC 1951 rules, curve parameters from the curve
 * library already bundled in this project.
 *
 * Tables that are arbitrary by design (DES S-boxes and permutations, SM4,
 * Camellia, Serpent S-boxes, Twofish t-tables) are copied from the cipher
 * implementations under src/lib/cipher (where they are exercised by known
 * answer tests) or, for DES, verified by a known-answer DES test in
 * tests/contentScan.test.mjs.
 */

import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';

// ---------------------------------------------------------------------------
// BigInt helpers
// ---------------------------------------------------------------------------
function bitLen(n) { return n.toString(2).length; }
export function isqrt(n) {
  if (n < 2n) return n;
  let x = 1n << BigInt((bitLen(n) >> 1) + 1);
  for (;;) { const y = (x + n / x) >> 1n; if (y >= x) return x; x = y; }
}
export function icbrt(n) {
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.floor(bitLen(n) / 3) + 1);
  for (;;) { const y = (2n * x + n / (x * x)) / 3n; if (y >= x) break; x = y; }
  while (x * x * x > n) x--;
  while ((x + 1n) ** 3n <= n) x++;
  return x;
}
function primes(count) {
  const out = [];
  for (let n = 2; out.length < count; n++) {
    let p = true;
    for (const q of out) { if (q * q > n) break; if (n % q === 0) { p = false; break; } }
    if (p) out.push(n);
  }
  return out;
}

// ---------------------------------------------------------------------------
// AES (Rijndael) - GF(2^8) with polynomial 0x11b
// ---------------------------------------------------------------------------
function gmul(a, b, poly = 0x11b) {
  let r = 0;
  while (b) { if (b & 1) r ^= a; a <<= 1; if (a & 0x100) a ^= poly; b >>= 1; }
  return r & 0xff;
}
export function aesTables() {
  const inv = new Uint8Array(256);
  for (let x = 1; x < 256; x++) for (let y = 1; y < 256; y++) if (gmul(x, y) === 1) { inv[x] = y; break; }
  const rotl8 = (v, n) => ((v << n) | (v >> (8 - n))) & 0xff;
  const sbox = new Uint8Array(256), isbox = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    const b = inv[x];
    const s = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
    sbox[x] = s; isbox[s] = x;
  }
  const word = (a, b, c, d) => ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const ror = (w, n) => ((w >>> n) | (w << (32 - n))) >>> 0;
  const te = [[], [], [], []], td = [[], [], [], []];
  for (let x = 0; x < 256; x++) {
    const s = sbox[x], si = isbox[x];
    const t0 = word(gmul(s, 2), s, s, gmul(s, 3));
    const d0 = word(gmul(si, 14), gmul(si, 9), gmul(si, 13), gmul(si, 11));
    for (let k = 0; k < 4; k++) { te[k].push(ror(t0, 8 * k)); td[k].push(ror(d0, 8 * k)); }
  }
  const rcon = [];
  let r = 1;
  for (let i = 0; i < 10; i++) { rcon.push(r); r = gmul(r, 2); }
  return { sbox, isbox, te, td, rcon };
}

// ---------------------------------------------------------------------------
// Hash constants
// ---------------------------------------------------------------------------
export function md5K() {
  const out = [];
  for (let i = 0; i < 64; i++) out.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
  return out;
}
// 0x67452301 0xefcdab89 0x98badcfe 0x10325476 - the counting nibble pattern 0123..fedc..10
export function md5Init() { return [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]; }
export function sha1Init() { return [...md5Init(), 0xc3d2e1f0]; }
export function sha1K() { return [2n, 3n, 5n, 10n].map((n) => Number(isqrt(n << 60n))); }
export function sha256K() { return primes(64).map((p) => Number(icbrt(BigInt(p) << 96n) & 0xffffffffn)); }
export function sha256Init() { return primes(8).map((p) => Number(isqrt(BigInt(p) << 64n) & 0xffffffffn)); }
export function sha224Init() { return primes(16).slice(8).map((p) => Number(isqrt(BigInt(p) << 128n) & 0xffffffffn)); }
export function sha512K() { return primes(80).map((p) => icbrt(BigInt(p) << 192n) & 0xffffffffffffffffn); }
export function sha512Init() { return primes(8).map((p) => isqrt(BigInt(p) << 128n) & 0xffffffffffffffffn); }
export function sha384Init() { return primes(16).slice(8).map((p) => isqrt(BigInt(p) << 128n) & 0xffffffffffffffffn); }

// ---------------------------------------------------------------------------
// pi hex digits (Machin formula, fixed point) -> Blowfish P-array and S-boxes
// ---------------------------------------------------------------------------
let piCache = null;
function piFractionHex(nDigits) {
  const bits = BigInt(nDigits * 4 + 64);
  const one = 1n << bits;
  const atanInv = (x) => {
    const xx = x * x;
    let term = one / x, sum = term, k = 1n, sign = -1n;
    while (term !== 0n) {
      term /= xx;
      const t = term / (2n * k + 1n);
      sum += sign * t; sign = -sign; k++;
    }
    return sum;
  };
  const pi = 16n * atanInv(5n) - 4n * atanInv(239n);
  const frac = pi - 3n * one;
  return (frac >> 64n).toString(16).padStart(nDigits, '0');
}
export function blowfishTables() {
  if (piCache) return piCache;
  const words = 18 + 1024;
  const hex = piFractionHex(words * 8 + 8);
  const w = [];
  for (let i = 0; i < words; i++) w.push(parseInt(hex.substr(i * 8, 8), 16) >>> 0);
  piCache = { p: w.slice(0, 18), s: [w.slice(18, 274), w.slice(274, 530), w.slice(530, 786), w.slice(786, 1042)] };
  return piCache;
}

// ---------------------------------------------------------------------------
// CRC tables
// ---------------------------------------------------------------------------
export function crcTableReflected(poly, width) {
  const t = [];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? ((c >>> 1) ^ poly) : (c >>> 1);
    t.push(width === 32 ? c >>> 0 : c & 0xffff);
  }
  return t;
}
export function crcTableNormal(poly, width) {
  const top = width === 32 ? 0x80000000 : 0x8000;
  const mask = width === 32 ? 0xffffffff : 0xffff;
  const t = [];
  for (let n = 0; n < 256; n++) {
    let c = (n << (width - 8)) >>> 0;
    for (let k = 0; k < 8; k++) c = (c & top) ? (((c << 1) ^ poly) & mask) : ((c << 1) & mask);
    t.push(c >>> 0);
  }
  return t;
}

// ---------------------------------------------------------------------------
// RC5 / RC6 magic constants: P = Odd((e-2)*2^32), Q = Odd((phi-1)*2^32)
// ---------------------------------------------------------------------------
export function rc5Magic() {
  const bits = 128n;
  const one = 1n << bits;
  let e = 0n, term = one;
  for (let k = 1n; term > 0n; k++) { e += term; term /= k; }
  const odd = (v) => (v % 2n === 0n ? v + 1n : v);
  const P = odd((e - 2n * one) >> (bits - 32n));
  const phiMinus1 = (isqrt(5n << (2n * bits)) - one) / 2n; // (sqrt5 - 1)/2 scaled by 2^bits
  const Q = odd(phiMinus1 >> (bits - 32n));
  return { P: Number(P), Q: Number(Q) };
}

// ---------------------------------------------------------------------------
// DES (FIPS 46-3). IP, FP and E are generated; S, P, PC-1, PC-2 are the
// standard tables, verified by a known-answer test.
// ---------------------------------------------------------------------------
export const DES_S = [
  [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
  [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
  [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
  [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
  [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
  [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
  [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
  [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
];
export const DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
export const DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
export const DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
export const DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
export function desIP() {
  const starts = [58, 60, 62, 64, 57, 59, 61, 63];
  const out = [];
  for (const s of starts) for (let c = 0; c < 8; c++) out.push(s - 8 * c);
  return out;
}
export function desFP() {
  const ip = desIP();
  const fp = new Array(64);
  for (let i = 0; i < 64; i++) fp[ip[i] - 1] = i + 1;
  return fp;
}
export function desE() {
  const out = [];
  for (let g = 0; g < 8; g++) for (let k = 0; k < 6; k++) { let v = 4 * g + k; if (v === 0) v = 32; if (v === 33) v = 1; out.push(v); }
  return out;
}
// S-box indexed directly by the 6-bit input (row = b5 b0, column = b4..b1)
export function desSRawIndexed(box) {
  const out = [];
  for (let x = 0; x < 64; x++) { const row = ((x >> 4) & 2) | (x & 1); const col = (x >> 1) & 15; out.push(DES_S[box][row * 16 + col]); }
  return out;
}
// Combined S-box + P tables ("SP" tables), 64 x 32-bit per S-box, indexed by the raw 6-bit input
export function desSPTables() {
  const permute = (v) => { let o = 0; for (let i = 0; i < 32; i++) if ((v >>> (32 - DES_P[i])) & 1) o |= 1 << (31 - i); return o >>> 0; };
  const out = [];
  for (let b = 0; b < 8; b++) { const raw = desSRawIndexed(b); out.push(raw.map((v) => permute((v << (4 * (7 - b))) >>> 0))); }
  return out;
}

// ---------------------------------------------------------------------------
// Deflate (RFC 1951) tables
// ---------------------------------------------------------------------------
export function deflateTables() {
  const lenExtra = [], lenBase = [];
  let base = 3;
  for (let i = 0; i < 28; i++) { const e = i < 8 ? 0 : (i >> 2) - 1; lenExtra.push(e); lenBase.push(base); base += 1 << e; }
  lenExtra.push(0); lenBase.push(258);
  const distExtra = [], distBase = [];
  base = 1;
  for (let i = 0; i < 30; i++) { const e = i < 4 ? 0 : (i >> 1) - 1; distExtra.push(e); distBase.push(base); base += 1 << e; }
  const clOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
  return { lenBase, lenExtra, distBase, distExtra, clOrder };
}

// ---------------------------------------------------------------------------
// Block ciphers whose tables are copied from src/lib/cipher/blockciphers
// ---------------------------------------------------------------------------
// From src/lib/cipher/blockciphers/sm4.js
export const SM4_SBOX = [
  0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
  0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
  0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
  0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
  0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
  0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
  0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
  0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
  0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
  0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
  0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
  0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
  0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
  0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
  0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
  0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
];
export const SM4_FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
// CK[i] byte j = (4i + j) * 7 mod 256
export function sm4CK() {
  const out = [];
  for (let i = 0; i < 32; i++) { let w = 0; for (let j = 0; j < 4; j++) w = (w << 8) | (((4 * i + j) * 7) & 0xff); out.push(w >>> 0); }
  return out;
}
// From src/lib/cipher/blockciphers/camellia.js (RFC 3713 SBOX1); SBOX2-4 derived
export const CAMELLIA_SBOX1 = [
  112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
  35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
  134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
  166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
  139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
  223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
  20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
  254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
  170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
  16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
  135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
  82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
  233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
  120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
  114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
  64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158
];
export function camelliaTables() {
  const rotl8 = (v, n) => ((v << n) | (v >>> (8 - n))) & 0xff;
  return {
    s1: CAMELLIA_SBOX1,
    s2: CAMELLIA_SBOX1.map((v) => rotl8(v, 1)),
    s3: CAMELLIA_SBOX1.map((v) => rotl8(v, 7)),
    s4: CAMELLIA_SBOX1.map((_, i) => CAMELLIA_SBOX1[rotl8(i, 1)]),
    sigma: [0xa09e667f3bcc908bn, 0xb67ae8584caa73b2n, 0xc6ef372fe94f82ben, 0x54ff53a5f1d36f1cn, 0x10e527fade682d1dn, 0xb05688c2b3e6c1fdn]
  };
}
// From src/lib/cipher/blockciphers/serpent.js
export const SERPENT_SBOX = [
  [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
  [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
  [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
  [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
  [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
  [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
  [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
  [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6]
];
// From src/lib/cipher/blockciphers/twofish.js: q0 / q1 generated from the 4-bit t-tables, MDS columns
const TF_Q0_T = [
  [0x8, 0x1, 0x7, 0xd, 0x6, 0xf, 0x3, 0x2, 0x0, 0xb, 0x5, 0x9, 0xe, 0xc, 0xa, 0x4],
  [0xe, 0xc, 0xb, 0x8, 0x1, 0x2, 0x3, 0x5, 0xf, 0x4, 0xa, 0x6, 0x7, 0x0, 0x9, 0xd],
  [0xb, 0xa, 0x5, 0xe, 0x6, 0xd, 0x9, 0x0, 0xc, 0x8, 0xf, 0x3, 0x2, 0x4, 0x7, 0x1],
  [0xd, 0x7, 0xf, 0x4, 0x1, 0x2, 0x6, 0xe, 0x9, 0xb, 0x3, 0x0, 0x8, 0x5, 0xc, 0xa]
];
const TF_Q1_T = [
  [0x2, 0x8, 0xb, 0xd, 0xf, 0x7, 0x6, 0xe, 0x3, 0x1, 0x9, 0x4, 0x0, 0xa, 0xc, 0x5],
  [0x1, 0xe, 0x2, 0xb, 0x4, 0xc, 0x3, 0x7, 0x6, 0xd, 0xa, 0x5, 0xf, 0x9, 0x0, 0x8],
  [0x4, 0xc, 0x7, 0x5, 0x1, 0x6, 0x9, 0xa, 0x0, 0xe, 0xd, 0x8, 0x2, 0xb, 0x3, 0xf],
  [0xb, 0x9, 0x5, 0x1, 0xc, 0x3, 0xd, 0xe, 0x6, 0x4, 0x7, 0xf, 0x2, 0x0, 0x8, 0xa]
];
export function twofishTables() {
  const ror4 = (x) => ((x >> 1) | (x << 3)) & 0xf;
  const makeQ = (t) => {
    const q = [];
    for (let x = 0; x < 256; x++) {
      const a = x >> 4, b = x & 0xf;
      const a1 = a ^ b, b1 = (a ^ ror4(b) ^ ((a << 3) & 0xf)) & 0xf;
      const a2 = t[0][a1], b2 = t[1][b1];
      const a3 = a2 ^ b2, b3 = (a2 ^ ror4(b2) ^ ((a2 << 3) & 0xf)) & 0xf;
      q.push(((t[3][b3] << 4) | t[2][a3]) & 0xff);
    }
    return q;
  };
  const q0 = makeQ(TF_Q0_T), q1 = makeQ(TF_Q1_T);
  const MDS = [[0x01, 0xef, 0x5b, 0x5b], [0x5b, 0xef, 0xef, 0x01], [0xef, 0x5b, 0x01, 0xef], [0xef, 0x01, 0xef, 0x5b]];
  const mdsCol = [];
  for (let j = 0; j < 4; j++) {
    const col = [];
    for (let v = 0; v < 256; v++) {
      const b = [0, 1, 2, 3].map((i) => gmul(MDS[i][j], v, 0x169));
      col.push((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0);
    }
    mdsCol.push(col);
  }
  return { q0, q1, mdsCol };
}

// ---------------------------------------------------------------------------
// Elliptic curve parameters (from the bundled curve library)
// ---------------------------------------------------------------------------
export function curveParams() {
  const P = p256.Point.CURVE(), K = secp256k1.Point.CURVE(), E = ed25519.Point.CURVE();
  return [
    { name: 'NIST P-256 field prime p', v: P.p }, { name: 'NIST P-256 order n', v: P.n },
    { name: 'NIST P-256 coefficient b', v: P.b }, { name: 'NIST P-256 base point Gx', v: P.Gx }, { name: 'NIST P-256 base point Gy', v: P.Gy },
    { name: 'secp256k1 field prime p', v: K.p }, { name: 'secp256k1 order n', v: K.n },
    { name: 'secp256k1 base point Gx', v: K.Gx }, { name: 'secp256k1 base point Gy', v: K.Gy },
    { name: 'Curve25519 / Ed25519 field prime 2^255-19', v: E.p }, { name: 'Ed25519 group order L', v: E.n },
    { name: 'Ed25519 constant d', v: E.d },
    { name: 'Ed25519 base point x (birationally equivalent to the Curve25519 base point u=9)', v: E.Gx },
    { name: 'Ed25519 base point y = 4/5 (birationally equivalent to the Curve25519 base point u=9)', v: E.Gy }
  ];
}
