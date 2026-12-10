// ARIA block cipher (RFC 5794), pure JavaScript, browser-safe ES module.
//
// 128-bit block. Keys of 128/192/256 bits (12/14/16 rounds).
// Big-endian / byte-array convention exactly as RFC 5794.
//
// Tables:
//   SB1 = AES S-box, SB3 = AES inverse S-box. Both are GENERATED here from
//         GF(2^8) arithmetic (reduction polynomial 0x11b) plus the standard
//         AES affine map, so they are exact by construction.
//   SB2 / SB4 = the second ARIA S-box and its inverse, embedded as the
//         canonical 256-byte tables from the ARIA reference specification.
//   A   = the 16x16 binary involutional diffusion layer per RFC 5794 2.4.3.
//   C1,C2,C3 = the key-schedule constants per RFC 5794 2.2.
//
// Correctness is pinned to the RFC 5794 Appendix A ARIA-128 test vector.

// ---------------------------------------------------------------------------
// GF(2^8) helpers (used only to generate SB1 / SB3 at module load).
// ---------------------------------------------------------------------------

function gfMul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p & 0xff;
}

function gfInv(a) {
  if (a === 0) return 0;
  for (let b = 1; b < 256; b++) {
    if (gfMul(a, b) === 1) return b;
  }
  return 0;
}

function rotl8(x, n) {
  return ((x << n) | (x >> (8 - n))) & 0xff;
}

function buildAesSbox() {
  const sb = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const inv = gfInv(i);
    sb[i] =
      (inv ^
        rotl8(inv, 1) ^
        rotl8(inv, 2) ^
        rotl8(inv, 3) ^
        rotl8(inv, 4) ^
        0x63) &
      0xff;
  }
  return sb;
}

function invertSbox(sb) {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[sb[i]] = i;
  return inv;
}

// SB1 = AES S-box, SB3 = AES inverse S-box.
const SB1 = buildAesSbox();
const SB3 = invertSbox(SB1);

// SB2 = second ARIA S-box (canonical table). SB4 = its inverse.
const SB2 = new Uint8Array([
  0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
  0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
  0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
  0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
  0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
  0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
  0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
  0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
  0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
  0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
  0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
  0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
  0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
  0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
  0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
  0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
]);
const SB4 = invertSbox(SB2);

// ---------------------------------------------------------------------------
// Key-schedule constants (RFC 5794 2.2).
// ---------------------------------------------------------------------------

const C1 = new Uint8Array([
  0x51, 0x7c, 0xc1, 0xb7, 0x27, 0x22, 0x0a, 0x94, 0xfe, 0x13, 0xab, 0xe8, 0xfa, 0x9a, 0x6e, 0xe0,
]);
const C2 = new Uint8Array([
  0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20, 0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0,
]);
const C3 = new Uint8Array([
  0xdb, 0x92, 0x37, 0x1d, 0x21, 0x26, 0xe9, 0x70, 0x03, 0x24, 0x97, 0x75, 0x04, 0xe8, 0xc9, 0x0e,
]);

// ---------------------------------------------------------------------------
// 128-bit block primitives.
// ---------------------------------------------------------------------------

function xor16(a, b) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
  return out;
}

// Substitution layer type 1: SB1,SB2,SB3,SB4 repeating.
function SL1(x) {
  const y = new Uint8Array(16);
  for (let i = 0; i < 16; i += 4) {
    y[i] = SB1[x[i]];
    y[i + 1] = SB2[x[i + 1]];
    y[i + 2] = SB3[x[i + 2]];
    y[i + 3] = SB4[x[i + 3]];
  }
  return y;
}

// Substitution layer type 2: SB3,SB4,SB1,SB2 repeating.
function SL2(x) {
  const y = new Uint8Array(16);
  for (let i = 0; i < 16; i += 4) {
    y[i] = SB3[x[i]];
    y[i + 1] = SB4[x[i + 1]];
    y[i + 2] = SB1[x[i + 2]];
    y[i + 3] = SB2[x[i + 3]];
  }
  return y;
}

// Diffusion layer A (RFC 5794 2.4.3). Involution.
function diffusion(x) {
  const y = new Uint8Array(16);
  y[0] = x[3] ^ x[4] ^ x[6] ^ x[8] ^ x[9] ^ x[13] ^ x[14];
  y[1] = x[2] ^ x[5] ^ x[7] ^ x[8] ^ x[9] ^ x[12] ^ x[15];
  y[2] = x[1] ^ x[4] ^ x[6] ^ x[10] ^ x[11] ^ x[12] ^ x[15];
  y[3] = x[0] ^ x[5] ^ x[7] ^ x[10] ^ x[11] ^ x[13] ^ x[14];
  y[4] = x[0] ^ x[2] ^ x[5] ^ x[8] ^ x[11] ^ x[14] ^ x[15];
  y[5] = x[1] ^ x[3] ^ x[4] ^ x[9] ^ x[10] ^ x[14] ^ x[15];
  y[6] = x[0] ^ x[2] ^ x[7] ^ x[9] ^ x[10] ^ x[12] ^ x[13];
  y[7] = x[1] ^ x[3] ^ x[6] ^ x[8] ^ x[11] ^ x[12] ^ x[13];
  y[8] = x[0] ^ x[1] ^ x[4] ^ x[7] ^ x[10] ^ x[13] ^ x[15];
  y[9] = x[0] ^ x[1] ^ x[5] ^ x[6] ^ x[11] ^ x[12] ^ x[14];
  y[10] = x[2] ^ x[3] ^ x[5] ^ x[6] ^ x[8] ^ x[13] ^ x[15];
  y[11] = x[2] ^ x[3] ^ x[4] ^ x[7] ^ x[9] ^ x[12] ^ x[14];
  y[12] = x[1] ^ x[2] ^ x[6] ^ x[7] ^ x[9] ^ x[11] ^ x[12];
  y[13] = x[0] ^ x[3] ^ x[6] ^ x[7] ^ x[8] ^ x[10] ^ x[13];
  y[14] = x[0] ^ x[3] ^ x[4] ^ x[5] ^ x[9] ^ x[11] ^ x[14];
  y[15] = x[1] ^ x[2] ^ x[4] ^ x[5] ^ x[8] ^ x[10] ^ x[15];
  return y;
}

// Odd / even round functions.
function FO(d, rk) {
  return diffusion(SL1(xor16(d, rk)));
}
function FE(d, rk) {
  return diffusion(SL2(xor16(d, rk)));
}

// 128-bit circular right rotation by n bits (0 <= n < 128), big-endian bytes.
function rotr128(src, n) {
  n = ((n % 128) + 128) % 128;
  const q = n >> 3; // whole-byte shift
  const r = n & 7; // sub-byte shift
  // Byte rotation: out[i] = src[(i - q + 16) % 16]
  const t = new Uint8Array(16);
  for (let i = 0; i < 16; i++) t[i] = src[(i - q + 16) % 16];
  if (r === 0) return t;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = ((t[i] >> r) | (t[(i - 1 + 16) % 16] << (8 - r))) & 0xff;
  }
  return out;
}

function rotl128(src, n) {
  return rotr128(src, 128 - (((n % 128) + 128) % 128));
}

// ---------------------------------------------------------------------------
// Key schedule.
// ---------------------------------------------------------------------------

function expandKey(keyBytes) {
  const len = keyBytes.length;
  let rounds;
  let CK1;
  let CK2;
  let CK3;
  if (len === 16) {
    rounds = 12;
    CK1 = C1;
    CK2 = C2;
    CK3 = C3;
  } else if (len === 24) {
    rounds = 14;
    CK1 = C2;
    CK2 = C3;
    CK3 = C1;
  } else if (len === 32) {
    rounds = 16;
    CK1 = C3;
    CK2 = C1;
    CK3 = C2;
  } else {
    throw new Error('ARIA: key must be 16, 24, or 32 bytes');
  }

  const KL = new Uint8Array(16);
  const KR = new Uint8Array(16);
  for (let i = 0; i < 16; i++) KL[i] = keyBytes[i];
  for (let i = 16; i < len; i++) KR[i - 16] = keyBytes[i];

  const W0 = KL;
  const W1 = xor16(FO(W0, CK1), KR);
  const W2 = xor16(FE(W1, CK2), W0);
  const W3 = xor16(FO(W2, CK3), W1);

  // Encryption round keys ek1..ek17 (index 1-based; ek[0] unused).
  const ek = new Array(18);
  ek[1] = xor16(W0, rotr128(W1, 19));
  ek[2] = xor16(W1, rotr128(W2, 19));
  ek[3] = xor16(W2, rotr128(W3, 19));
  ek[4] = xor16(rotr128(W0, 19), W3);
  ek[5] = xor16(W0, rotr128(W1, 31));
  ek[6] = xor16(W1, rotr128(W2, 31));
  ek[7] = xor16(W2, rotr128(W3, 31));
  ek[8] = xor16(rotr128(W0, 31), W3);
  ek[9] = xor16(W0, rotl128(W1, 61));
  ek[10] = xor16(W1, rotl128(W2, 61));
  ek[11] = xor16(W2, rotl128(W3, 61));
  ek[12] = xor16(rotl128(W0, 61), W3);
  ek[13] = xor16(W0, rotl128(W1, 31));
  ek[14] = xor16(W1, rotl128(W2, 31));
  ek[15] = xor16(W2, rotl128(W3, 31));
  ek[16] = xor16(rotl128(W0, 31), W3);
  ek[17] = xor16(W0, rotl128(W1, 19));

  const n = rounds;
  // We need ek1..ek(n+1).
  const encKeys = new Array(n + 2);
  for (let i = 1; i <= n + 1; i++) encKeys[i] = ek[i];

  // Decryption round keys.
  // dk1 = ek(n+1); dk(i) = A(ek(n+2-i)) for 2<=i<=n; dk(n+1) = ek1.
  const decKeys = new Array(n + 2);
  decKeys[1] = encKeys[n + 1];
  for (let i = 2; i <= n; i++) decKeys[i] = diffusion(encKeys[n + 2 - i]);
  decKeys[n + 1] = encKeys[1];

  return { rounds, ek: encKeys, dk: decKeys };
}

// ---------------------------------------------------------------------------
// Core crypt process: identical for encryption and decryption given the
// appropriate round-key set. n rounds; rounds 1..n-1 alternate odd/even,
// final round n (always even for 12/14/16) is SL2 + final key XOR.
// ---------------------------------------------------------------------------

function cryptBlock(rk, n, block) {
  let s = block;
  for (let i = 1; i <= n - 1; i++) {
    s = i & 1 ? FO(s, rk[i]) : FE(s, rk[i]);
  }
  // Final round: SL2 with no diffusion, then XOR the last key.
  s = xor16(SL2(xor16(s, rk[n])), rk[n + 1]);
  return s;
}

// ---------------------------------------------------------------------------
// Public cipher object.
// ---------------------------------------------------------------------------

export const aria = {
  name: 'ARIA',
  blockSize: 16,
  keySizes: [16],

  createKey(keyBytes) {
    const k = keyBytes instanceof Uint8Array ? keyBytes : Uint8Array.from(keyBytes);
    return expandKey(k);
  },

  encryptBlock(ctx, inBytes, offset = 0) {
    const block = new Uint8Array(16);
    for (let i = 0; i < 16; i++) block[i] = inBytes[offset + i];
    return cryptBlock(ctx.ek, ctx.rounds, block);
  },

  decryptBlock(ctx, inBytes, offset = 0) {
    const block = new Uint8Array(16);
    for (let i = 0; i < 16; i++) block[i] = inBytes[offset + i];
    return cryptBlock(ctx.dk, ctx.rounds, block);
  },
};

export default aria;
