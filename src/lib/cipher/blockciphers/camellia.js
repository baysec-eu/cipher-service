// Camellia block cipher (NTT/Mitsubishi), RFC 3713.
// Pure JavaScript, ES module, browser-safe. No Node APIs, no external deps.
//
// 128-bit block. Supports 128-bit keys (18 rounds) and, optionally,
// 192/256-bit keys (24 rounds). Big-endian convention per RFC 3713.
//
// 64-bit and 128-bit quantities are handled with BigInt so results are
// byte-exact without any dependence on native 64-bit integers.

const MASK8 = 0xffn;
const MASK32 = 0xffffffffn;
const MASK64 = 0xffffffffffffffffn;
const MASK128 = (1n << 128n) - 1n;

// --- SBOX1 (256 bytes) exactly per RFC 3713, Appendix A. -------------------
const SBOX1 = [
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

// Derived S-boxes per RFC 3713:
//   SBOX2[x] = SBOX1[x] <<< 1  (8-bit left rotation)
//   SBOX3[x] = SBOX1[x] <<< 7
//   SBOX4[x] = SBOX1[x <<< 1]
const rotl8 = (v, n) => ((v << n) | (v >>> (8 - n))) & 0xff;
const SBOX2 = SBOX1.map((v) => rotl8(v, 1));
const SBOX3 = SBOX1.map((v) => rotl8(v, 7));
const SBOX4 = SBOX1.map((_, i) => SBOX1[rotl8(i, 1)]);

// --- SIGMA constants (64-bit) per RFC 3713. --------------------------------
const SIGMA1 = 0xa09e667f3bcc908bn;
const SIGMA2 = 0xb67ae8584caa73b2n;
const SIGMA3 = 0xc6ef372fe94f82ben;
const SIGMA4 = 0x54ff53a5f1d36f1cn;
const SIGMA5 = 0x10e527fade682d1dn;
const SIGMA6 = 0xb05688c2b3e6c1fdn;

// 128-bit left rotation.
const rotl128 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(128 - n))) & MASK128;

// 32-bit left rotation (used inside FL / FLINV).
const rotl32 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(32 - n))) & MASK32;

// --- F-function per RFC 3713. ----------------------------------------------
function F(fIn, ke) {
  const x = (fIn ^ ke) & MASK64;
  const t1 = SBOX1[Number((x >> 56n) & MASK8)];
  const t2 = SBOX2[Number((x >> 48n) & MASK8)];
  const t3 = SBOX3[Number((x >> 40n) & MASK8)];
  const t4 = SBOX4[Number((x >> 32n) & MASK8)];
  const t5 = SBOX2[Number((x >> 24n) & MASK8)];
  const t6 = SBOX3[Number((x >> 16n) & MASK8)];
  const t7 = SBOX4[Number((x >> 8n) & MASK8)];
  const t8 = SBOX1[Number(x & MASK8)];

  const y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
  const y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
  const y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
  const y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
  const y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
  const y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
  const y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
  const y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;

  return (
    (BigInt(y1) << 56n) |
    (BigInt(y2) << 48n) |
    (BigInt(y3) << 40n) |
    (BigInt(y4) << 32n) |
    (BigInt(y5) << 24n) |
    (BigInt(y6) << 16n) |
    (BigInt(y7) << 8n) |
    BigInt(y8)
  );
}

// --- FL / FLINV per RFC 3713. ----------------------------------------------
function FL(flIn, ke) {
  let x1 = (flIn >> 32n) & MASK32;
  let x2 = flIn & MASK32;
  const k1 = (ke >> 32n) & MASK32;
  const k2 = ke & MASK32;
  x2 ^= rotl32((x1 & k1) & MASK32, 1);
  x1 ^= (x2 | k2) & MASK32;
  return ((x1 & MASK32) << 32n) | (x2 & MASK32);
}

function FLINV(flIn, ke) {
  let y1 = (flIn >> 32n) & MASK32;
  let y2 = flIn & MASK32;
  const k1 = (ke >> 32n) & MASK32;
  const k2 = ke & MASK32;
  y1 ^= (y2 | k2) & MASK32;
  y2 ^= rotl32((y1 & k1) & MASK32, 1);
  return ((y1 & MASK32) << 32n) | (y2 & MASK32);
}

// --- byte <-> BigInt helpers (big-endian). ---------------------------------
function bytesToBig(bytes, offset, len) {
  let v = 0n;
  for (let i = 0; i < len; i++) {
    v = (v << 8n) | BigInt(bytes[offset + i]);
  }
  return v;
}

function bigToBytes(v, len) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & MASK8);
    v >>= 8n;
  }
  return out;
}

// --- Key schedule per RFC 3713. --------------------------------------------
function keySchedule(keyBytes) {
  const keyLen = keyBytes.length;
  let KL, KR;

  if (keyLen === 16) {
    KL = bytesToBig(keyBytes, 0, 16);
    KR = 0n;
  } else if (keyLen === 24) {
    KL = bytesToBig(keyBytes, 0, 16);
    const hi = bytesToBig(keyBytes, 16, 8);
    // KR = KR_hi || ~KR_hi  (per RFC 3713 for 192-bit keys)
    KR = ((hi << 64n) | (hi ^ MASK64)) & MASK128;
  } else if (keyLen === 32) {
    KL = bytesToBig(keyBytes, 0, 16);
    KR = bytesToBig(keyBytes, 16, 16);
  } else {
    throw new Error('Camellia: unsupported key size ' + keyLen);
  }

  // Compute KA and KB.
  let D1 = (KL ^ KR) >> 64n;
  let D2 = (KL ^ KR) & MASK64;
  D2 ^= F(D1, SIGMA1);
  D1 ^= F(D2, SIGMA2);
  D1 ^= KL >> 64n;
  D2 ^= KL & MASK64;
  D2 ^= F(D1, SIGMA3);
  D1 ^= F(D2, SIGMA4);
  const KA = ((D1 & MASK64) << 64n) | (D2 & MASK64);

  let KB = 0n;
  if (keyLen !== 16) {
    D1 = (KA ^ KR) >> 64n;
    D2 = (KA ^ KR) & MASK64;
    D2 ^= F(D1, SIGMA5);
    D1 ^= F(D2, SIGMA6);
    KB = ((D1 & MASK64) << 64n) | (D2 & MASK64);
  }

  const hi64 = (x) => (x >> 64n) & MASK64;
  const lo64 = (x) => x & MASK64;

  if (keyLen === 16) {
    // 18-round schedule.
    const kw = new Array(5);
    const k = new Array(19);
    const ke = new Array(5);

    kw[1] = hi64(rotl128(KL, 0));
    kw[2] = lo64(rotl128(KL, 0));
    k[1] = hi64(rotl128(KA, 0));
    k[2] = lo64(rotl128(KA, 0));
    k[3] = hi64(rotl128(KL, 15));
    k[4] = lo64(rotl128(KL, 15));
    k[5] = hi64(rotl128(KA, 15));
    k[6] = lo64(rotl128(KA, 15));
    ke[1] = hi64(rotl128(KA, 30));
    ke[2] = lo64(rotl128(KA, 30));
    k[7] = hi64(rotl128(KL, 45));
    k[8] = lo64(rotl128(KL, 45));
    k[9] = hi64(rotl128(KA, 45));
    k[10] = lo64(rotl128(KL, 60));
    k[11] = hi64(rotl128(KA, 60));
    k[12] = lo64(rotl128(KA, 60));
    ke[3] = hi64(rotl128(KL, 77));
    ke[4] = lo64(rotl128(KL, 77));
    k[13] = hi64(rotl128(KL, 94));
    k[14] = lo64(rotl128(KL, 94));
    k[15] = hi64(rotl128(KA, 94));
    k[16] = lo64(rotl128(KA, 94));
    k[17] = hi64(rotl128(KL, 111));
    k[18] = lo64(rotl128(KL, 111));
    kw[3] = hi64(rotl128(KA, 111));
    kw[4] = lo64(rotl128(KA, 111));

    return { rounds: 18, kw, k, ke };
  }

  // 24-round schedule (192/256-bit keys).
  const kw = new Array(5);
  const k = new Array(25);
  const ke = new Array(7);

  kw[1] = hi64(rotl128(KL, 0));
  kw[2] = lo64(rotl128(KL, 0));
  k[1] = hi64(rotl128(KB, 0));
  k[2] = lo64(rotl128(KB, 0));
  k[3] = hi64(rotl128(KR, 15));
  k[4] = lo64(rotl128(KR, 15));
  k[5] = hi64(rotl128(KA, 15));
  k[6] = lo64(rotl128(KA, 15));
  ke[1] = hi64(rotl128(KR, 30));
  ke[2] = lo64(rotl128(KR, 30));
  k[7] = hi64(rotl128(KB, 30));
  k[8] = lo64(rotl128(KB, 30));
  k[9] = hi64(rotl128(KL, 45));
  k[10] = lo64(rotl128(KL, 45));
  k[11] = hi64(rotl128(KA, 45));
  k[12] = lo64(rotl128(KA, 45));
  ke[3] = hi64(rotl128(KL, 60));
  ke[4] = lo64(rotl128(KL, 60));
  k[13] = hi64(rotl128(KR, 60));
  k[14] = lo64(rotl128(KR, 60));
  k[15] = hi64(rotl128(KB, 60));
  k[16] = lo64(rotl128(KB, 60));
  k[17] = hi64(rotl128(KL, 77));
  k[18] = lo64(rotl128(KL, 77));
  ke[5] = hi64(rotl128(KA, 77));
  ke[6] = lo64(rotl128(KA, 77));
  k[19] = hi64(rotl128(KR, 94));
  k[20] = lo64(rotl128(KR, 94));
  k[21] = hi64(rotl128(KA, 94));
  k[22] = lo64(rotl128(KA, 94));
  k[23] = hi64(rotl128(KL, 111));
  k[24] = lo64(rotl128(KL, 111));
  kw[3] = hi64(rotl128(KB, 111));
  kw[4] = lo64(rotl128(KB, 111));

  return { rounds: 24, kw, k, ke };
}

// --- core block transform (shared by encrypt/decrypt). ---------------------
// Decryption reuses this exact network: it is the literal inverse of
// encryption once the round keys (k) and the FL keys (ke) are supplied in
// reversed order and the whitening keys are swapped (kw3/kw4 in, kw1/kw2 out).
// Because the final output swap relabels the halves, FL stays on D1 and FLINV
// stays on D2 in both directions.
function cryptBlock(D1in, D2in, kw1, kw2, kw3, kw4, k, ke, rounds) {
  let D1 = D1in ^ kw1; // Prewhitening
  let D2 = D2in ^ kw2;

  const flPositions = rounds === 18 ? [6, 12] : [6, 12, 18];

  for (let r = 1; r <= rounds; r++) {
    if (r & 1) {
      D2 ^= F(D1, k[r]);
    } else {
      D1 ^= F(D2, k[r]);
    }
    // After every 6th round (except the last), apply FL / FLINV.
    if (flPositions.includes(r) && r !== rounds) {
      const idx = flPositions.indexOf(r); // 0,1,2
      D1 = FL(D1, ke[2 * idx + 1]);
      D2 = FLINV(D2, ke[2 * idx + 2]);
    }
  }

  D2 ^= kw3; // Postwhitening
  D1 ^= kw4;

  // Final swap: output is (D2 || D1).
  return { hi: D2 & MASK64, lo: D1 & MASK64 };
}

export const camellia = {
  name: 'Camellia',
  blockSize: 16,
  keySizes: [16],

  createKey(keyBytes) {
    const bytes = keyBytes instanceof Uint8Array ? keyBytes : Uint8Array.from(keyBytes);
    return keySchedule(bytes);
  },

  encryptBlock(ctx, inBytes, offset = 0) {
    const M = bytesToBig(inBytes, offset, 16);
    const D1 = M >> 64n;
    const D2 = M & MASK64;

    // Encryption uses ke in forward order.
    const { hi, lo } = cryptBlock(
      D1,
      D2,
      ctx.kw[1],
      ctx.kw[2],
      ctx.kw[3],
      ctx.kw[4],
      ctx.k,
      ctx.ke,
      ctx.rounds
    );
    const C = (hi << 64n) | lo;
    return bigToBytes(C, 16);
  },

  decryptBlock(ctx, inBytes, offset = 0) {
    const C = bytesToBig(inBytes, offset, 16);
    const D1 = C >> 64n;
    const D2 = C & MASK64;

    // Decryption: reverse round-key order, swap kw1<->kw3 and kw2<->kw4,
    // and fully reverse the ke array (ke(last)..ke1).
    const n = ctx.rounds;
    const kRev = new Array(n + 1);
    for (let i = 1; i <= n; i++) kRev[i] = ctx.k[n + 1 - i];

    const nKe = ctx.rounds === 18 ? 4 : 6;
    const keRev = new Array(nKe + 1);
    for (let i = 1; i <= nKe; i++) keRev[i] = ctx.ke[nKe + 1 - i];

    const { hi, lo } = cryptBlock(
      D1,
      D2,
      ctx.kw[3],
      ctx.kw[4],
      ctx.kw[1],
      ctx.kw[2],
      kRev,
      keRev,
      ctx.rounds
    );
    const P = (hi << 64n) | lo;
    return bigToBytes(P, 16);
  }
};

export default camellia;
