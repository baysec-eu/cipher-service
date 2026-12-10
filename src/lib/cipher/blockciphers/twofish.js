// twofish.js
// Pure-JavaScript, browser-safe (ES module) implementation of the Twofish
// block cipher (Schneier, Kelsey, Whiting, Wagner, Hall, Ferguson).
//
// - 128-bit block (16 bytes).
// - 128-bit key variant (16-byte keys), 16 rounds.
// - Little-endian byte<->word convention per the Twofish specification.
// - No Node APIs, no require/import, no network access.
//
// The fixed q0/q1 byte permutations are generated from the 4-bit t-tables in
// the specification; the MDS and RS matrices are applied with GF(2^8)
// arithmetic (MDS modulo 0x169, RS modulo 0x14D). The result matches the
// official ECB test vectors (ecb_ival.txt / ecb_tbl.txt).

// ---------------------------------------------------------------------------
// GF(2^8) multiplication
// ---------------------------------------------------------------------------

function gfMult(a, b, poly) {
  a &= 0xff;
  b &= 0xff;
  let result = 0;
  while (b) {
    if (b & 1) result ^= a;
    b >>= 1;
    a <<= 1;
    if (a & 0x100) a ^= poly;
    a &= 0x1ff;
  }
  return result & 0xff;
}

const MDS_POLY = 0x169; // x^8 + x^6 + x^5 + x^3 + 1
const RS_POLY = 0x14d;  // x^8 + x^6 + x^3 + x^2 + 1

// MDS matrix (row-major).
const MDS = [
  [0x01, 0xef, 0x5b, 0x5b],
  [0x5b, 0xef, 0xef, 0x01],
  [0xef, 0x5b, 0x01, 0xef],
  [0xef, 0x01, 0xef, 0x5b],
];

// RS matrix (used to derive the key-dependent S-box key material).
const RS = [
  [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
  [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
  [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
  [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

// Precompute, for each matrix column j and scalar v, the 32-bit word that is
// MDS * (column j scaled by v), so g() is a few table lookups and XORs.
const MDS_COL = (() => {
  const cols = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
  for (let j = 0; j < 4; j++) {
    for (let v = 0; v < 256; v++) {
      const b0 = gfMult(MDS[0][j], v, MDS_POLY);
      const b1 = gfMult(MDS[1][j], v, MDS_POLY);
      const b2 = gfMult(MDS[2][j], v, MDS_POLY);
      const b3 = gfMult(MDS[3][j], v, MDS_POLY);
      cols[j][v] = ((b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0);
    }
  }
  return cols;
})();

function mdsMult(y0, y1, y2, y3) {
  return (MDS_COL[0][y0] ^ MDS_COL[1][y1] ^ MDS_COL[2][y2] ^ MDS_COL[3][y3]) >>> 0;
}

// ---------------------------------------------------------------------------
// q0 / q1 byte permutations, generated from the 4-bit t-tables.
// ---------------------------------------------------------------------------

const Q0_T = [
  [0x8, 0x1, 0x7, 0xd, 0x6, 0xf, 0x3, 0x2, 0x0, 0xb, 0x5, 0x9, 0xe, 0xc, 0xa, 0x4],
  [0xe, 0xc, 0xb, 0x8, 0x1, 0x2, 0x3, 0x5, 0xf, 0x4, 0xa, 0x6, 0x7, 0x0, 0x9, 0xd],
  [0xb, 0xa, 0x5, 0xe, 0x6, 0xd, 0x9, 0x0, 0xc, 0x8, 0xf, 0x3, 0x2, 0x4, 0x7, 0x1],
  [0xd, 0x7, 0xf, 0x4, 0x1, 0x2, 0x6, 0xe, 0x9, 0xb, 0x3, 0x0, 0x8, 0x5, 0xc, 0xa],
];

const Q1_T = [
  [0x2, 0x8, 0xb, 0xd, 0xf, 0x7, 0x6, 0xe, 0x3, 0x1, 0x9, 0x4, 0x0, 0xa, 0xc, 0x5],
  [0x1, 0xe, 0x2, 0xb, 0x4, 0xc, 0x3, 0x7, 0x6, 0xd, 0xa, 0x5, 0xf, 0x9, 0x0, 0x8],
  [0x4, 0xc, 0x7, 0x5, 0x1, 0x6, 0x9, 0xa, 0x0, 0xe, 0xd, 0x8, 0x2, 0xb, 0x3, 0xf],
  [0xb, 0x9, 0x5, 0x1, 0xc, 0x3, 0xd, 0xe, 0x6, 0x4, 0x7, 0xf, 0x2, 0x0, 0x8, 0xa],
];

function ror4(x) {
  return ((x >> 1) | (x << 3)) & 0xf;
}

function makeQ(t) {
  const q = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    let a = x >> 4;
    let b = x & 0xf;
    const a1 = a ^ b;
    const b1 = (a ^ ror4(b) ^ ((a << 3) & 0xf)) & 0xf;
    const a2 = t[0][a1];
    const b2 = t[1][b1];
    const a3 = a2 ^ b2;
    const b3 = (a2 ^ ror4(b2) ^ ((a2 << 3) & 0xf)) & 0xf;
    const a4 = t[2][a3];
    const b4 = t[3][b3];
    q[x] = ((b4 << 4) | a4) & 0xff;
  }
  return q;
}

const Q0 = makeQ(Q0_T);
const Q1 = makeQ(Q1_T);

// ---------------------------------------------------------------------------
// 32-bit helpers
// ---------------------------------------------------------------------------

function rol(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function ror(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function bytesToWord(b, o) {
  return ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0);
}

// ---------------------------------------------------------------------------
// h-function (128-bit key, k = 2).
//
// Three q-permutation layers per byte. The innermost q is applied to the input
// byte, then XOR with the bytes of L1, another q, XOR with the bytes of L0,
// then the outermost q (no XOR), then MDS. The per-byte q-sequence
// (inner, middle, outer) is the canonical Twofish assignment:
//   byte0: q0, q0, q1
//   byte1: q1, q0, q0
//   byte2: q0, q1, q1
//   byte3: q1, q1, q0
// ---------------------------------------------------------------------------

function h(X, L0, L1) {
  const x0 = X & 0xff;
  const x1 = (X >>> 8) & 0xff;
  const x2 = (X >>> 16) & 0xff;
  const x3 = (X >>> 24) & 0xff;

  const y0 = Q1[(Q0[(Q0[x0] ^ (L1 & 0xff)) & 0xff] ^ (L0 & 0xff)) & 0xff];
  const y1 = Q0[(Q0[(Q1[x1] ^ ((L1 >>> 8) & 0xff)) & 0xff] ^ ((L0 >>> 8) & 0xff)) & 0xff];
  const y2 = Q1[(Q1[(Q0[x2] ^ ((L1 >>> 16) & 0xff)) & 0xff] ^ ((L0 >>> 16) & 0xff)) & 0xff];
  const y3 = Q0[(Q1[(Q1[x3] ^ ((L1 >>> 24) & 0xff)) & 0xff] ^ ((L0 >>> 24) & 0xff)) & 0xff];

  return mdsMult(y0 & 0xff, y1 & 0xff, y2 & 0xff, y3 & 0xff);
}

function rsWord(key, off) {
  const s = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    let acc = 0;
    for (let j = 0; j < 8; j++) {
      acc ^= gfMult(RS[i][j], key[off + j], RS_POLY);
    }
    s[i] = acc & 0xff;
  }
  return ((s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)) >>> 0);
}

// ---------------------------------------------------------------------------
// Key schedule
// ---------------------------------------------------------------------------

const RHO = 0x01010101;

function createKey(keyBytes) {
  const key = keyBytes instanceof Uint8Array ? keyBytes : Uint8Array.from(keyBytes);
  if (key.length !== 16) {
    throw new Error('Twofish: this implementation supports 128-bit (16-byte) keys only');
  }

  // Key words M0..M3 (little-endian).
  const M0 = bytesToWord(key, 0);
  const M1 = bytesToWord(key, 4);
  const M2 = bytesToWord(key, 8);
  const M3 = bytesToWord(key, 12);

  // Me = (M0, M2), Mo = (M1, M3).
  // S vector from RS: S0 from bytes 0..7, S1 from bytes 8..15.
  const S0 = rsWord(key, 0);
  const S1 = rsWord(key, 8);

  // Round subkeys K[0..39].
  const K = new Uint32Array(40);
  for (let i = 0; i < 20; i++) {
    const A = h((2 * i) * RHO >>> 0, M0, M2);
    let B = h(((2 * i + 1) * RHO) >>> 0, M1, M3);
    B = rol(B, 8);
    K[2 * i] = (A + B) >>> 0;
    K[2 * i + 1] = rol((A + 2 * B) >>> 0, 9);
  }

  // Key-dependent S-boxes (g-function): inner XOR = S0, middle XOR = S1,
  // outermost q has no XOR. Same q-sequence as the h-function.
  const s0b = [S0 & 0xff, (S0 >>> 8) & 0xff, (S0 >>> 16) & 0xff, (S0 >>> 24) & 0xff];
  const s1b = [S1 & 0xff, (S1 >>> 8) & 0xff, (S1 >>> 16) & 0xff, (S1 >>> 24) & 0xff];

  const sbox0 = new Uint8Array(256);
  const sbox1 = new Uint8Array(256);
  const sbox2 = new Uint8Array(256);
  const sbox3 = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    sbox0[x] = Q1[(Q0[(Q0[x] ^ s0b[0]) & 0xff] ^ s1b[0]) & 0xff];
    sbox1[x] = Q0[(Q0[(Q1[x] ^ s0b[1]) & 0xff] ^ s1b[1]) & 0xff];
    sbox2[x] = Q1[(Q1[(Q0[x] ^ s0b[2]) & 0xff] ^ s1b[2]) & 0xff];
    sbox3[x] = Q0[(Q1[(Q1[x] ^ s0b[3]) & 0xff] ^ s1b[3]) & 0xff];
  }

  // Precompute g() as combined S-box + MDS-column lookups.
  const g0 = new Uint32Array(256);
  const g1 = new Uint32Array(256);
  const g2 = new Uint32Array(256);
  const g3 = new Uint32Array(256);
  for (let x = 0; x < 256; x++) {
    g0[x] = MDS_COL[0][sbox0[x]];
    g1[x] = MDS_COL[1][sbox1[x]];
    g2[x] = MDS_COL[2][sbox2[x]];
    g3[x] = MDS_COL[3][sbox3[x]];
  }

  return { K, g0, g1, g2, g3 };
}

function g(ctx, X) {
  return (
    ctx.g0[X & 0xff] ^
    ctx.g1[(X >>> 8) & 0xff] ^
    ctx.g2[(X >>> 16) & 0xff] ^
    ctx.g3[(X >>> 24) & 0xff]
  ) >>> 0;
}

// ---------------------------------------------------------------------------
// Encrypt / decrypt a single 16-byte block
// ---------------------------------------------------------------------------

function wordToBytes(out, o, w) {
  out[o] = w & 0xff;
  out[o + 1] = (w >>> 8) & 0xff;
  out[o + 2] = (w >>> 16) & 0xff;
  out[o + 3] = (w >>> 24) & 0xff;
}

function encryptBlock(ctx, inBytes, offset = 0) {
  const K = ctx.K;

  // Input whitening.
  let x0 = (bytesToWord(inBytes, offset) ^ K[0]) >>> 0;
  let x1 = (bytesToWord(inBytes, offset + 4) ^ K[1]) >>> 0;
  let x2 = (bytesToWord(inBytes, offset + 8) ^ K[2]) >>> 0;
  let x3 = (bytesToWord(inBytes, offset + 12) ^ K[3]) >>> 0;

  for (let r = 0; r < 16; r++) {
    const t0 = g(ctx, x0);
    const t1 = g(ctx, rol(x1, 8));
    const f0 = (t0 + t1 + K[2 * r + 8]) >>> 0;
    const f1 = (t0 + 2 * t1 + K[2 * r + 9]) >>> 0;
    const cp = ror((x2 ^ f0) >>> 0, 1);
    const dp = (rol(x3, 1) ^ f1) >>> 0;
    if (r < 15) {
      // swap halves
      x2 = x0;
      x3 = x1;
      x0 = cp;
      x1 = dp;
    } else {
      x2 = cp;
      x3 = dp;
    }
  }

  // Output whitening.
  const out = new Uint8Array(16);
  wordToBytes(out, 0, (x0 ^ K[4]) >>> 0);
  wordToBytes(out, 4, (x1 ^ K[5]) >>> 0);
  wordToBytes(out, 8, (x2 ^ K[6]) >>> 0);
  wordToBytes(out, 12, (x3 ^ K[7]) >>> 0);
  return out;
}

function decryptBlock(ctx, inBytes, offset = 0) {
  const K = ctx.K;

  // Undo output whitening.
  let x0 = (bytesToWord(inBytes, offset) ^ K[4]) >>> 0;
  let x1 = (bytesToWord(inBytes, offset + 4) ^ K[5]) >>> 0;
  let x2 = (bytesToWord(inBytes, offset + 8) ^ K[6]) >>> 0;
  let x3 = (bytesToWord(inBytes, offset + 12) ^ K[7]) >>> 0;

  for (let r = 15; r >= 0; r--) {
    let a, b, cp, dp;
    if (r === 15) {
      a = x0; b = x1; cp = x2; dp = x3;
    } else {
      cp = x0; dp = x1; a = x2; b = x3;
    }
    const t0 = g(ctx, a);
    const t1 = g(ctx, rol(b, 8));
    const f0 = (t0 + t1 + K[2 * r + 8]) >>> 0;
    const f1 = (t0 + 2 * t1 + K[2 * r + 9]) >>> 0;
    const c = (rol(cp, 1) ^ f0) >>> 0;
    const d = ror((dp ^ f1) >>> 0, 1);
    x0 = a; x1 = b; x2 = c; x3 = d;
  }

  // Undo input whitening.
  const out = new Uint8Array(16);
  wordToBytes(out, 0, (x0 ^ K[0]) >>> 0);
  wordToBytes(out, 4, (x1 ^ K[1]) >>> 0);
  wordToBytes(out, 8, (x2 ^ K[2]) >>> 0);
  wordToBytes(out, 12, (x3 ^ K[3]) >>> 0);
  return out;
}

export const twofish = {
  name: 'Twofish',
  blockSize: 16,
  keySizes: [16],
  createKey,
  encryptBlock,
  decryptBlock,
};

export default twofish;
