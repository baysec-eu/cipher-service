// Serpent block cipher (Anderson, Biham, Knudsen - AES finalist).
// Pure ES module, browser-safe. No Node APIs, no imports.
//
// 128-bit block, 32 rounds. Key sizes 16/24/32 bytes (128 required).
//
// Byte-ordering convention: this implementation uses the bitslice
// representation operating directly on little-endian 32-bit words, which
// matches the de-facto standard used by Bouncy Castle (SerpentEngine) and
// Crypto++. The 16 input bytes are loaded as 4 little-endian 32-bit words
// (bytes 0..3 -> word 0, etc.); the Initial/Final permutations are absorbed
// into the bitslice representation and are not applied explicitly.
//
// Verified (see cipher-service test) against the Bouncy Castle SerpentTest.java
// known-answer vector #0:
//   key=00000000000000000000000000000000
//   pt =00000000000000000000000000000000
//   ct =3620b17ae6a993d09618b8768266bae9
// Source: https://raw.githubusercontent.com/bcgit/bc-java/main/core/src/test/java/org/bouncycastle/crypto/test/SerpentTest.java

const PHI = 0x9e3779b9;

// The 8 Serpent S-boxes (4-bit, 16 entries each), per the AES submission /
// reference specification.
const SBOX = [
  [ 3,  8, 15,  1, 10,  6,  5, 11, 14, 13,  4,  2,  7,  0,  9, 12], // S0
  [15, 12,  2,  7,  9,  0,  5, 10,  1, 11, 14,  8,  6, 13,  3,  4], // S1
  [ 8,  6,  7,  9,  3, 12, 10, 15, 13,  1, 14,  4,  0, 11,  5,  2], // S2
  [ 0, 15, 11,  8, 12,  9,  6,  3, 13,  1,  2,  4, 10,  7,  5, 14], // S3
  [ 1, 15,  8,  3, 12,  0, 11,  6,  2,  5,  4, 10,  9, 14,  7, 13], // S4
  [15,  5,  2, 11,  4, 10,  9, 12,  0,  3, 14,  8, 13,  6,  7,  1], // S5
  [ 7,  2, 12,  5,  8,  4,  6, 11, 14,  9,  1, 15, 13,  3, 10,  0], // S6
  [ 1, 13, 15,  0, 14,  8,  2, 11,  7,  4, 12, 10,  9,  3,  5,  6], // S7
];

// Inverse S-boxes.
const INV_SBOX = [
  [13,  3, 11,  0, 10,  6,  5, 12,  1, 14,  4,  7, 15,  9,  8,  2], // InvS0
  [ 5,  8,  2, 14, 15,  6, 12,  3, 11,  4,  7,  9,  1, 13, 10,  0], // InvS1
  [12,  9, 15,  4, 11, 14,  1,  2,  0,  3,  6, 13,  5,  8, 10,  7], // InvS2
  [ 0,  9, 10,  7, 11, 14,  6, 13,  3,  5, 12,  2,  4,  8, 15,  1], // InvS3
  [ 5,  0,  8,  3, 10,  9,  7, 14,  2, 12, 11,  6,  4, 15, 13,  1], // InvS4
  [ 8, 15,  2,  9,  4,  1, 13, 14, 11,  6,  5,  3,  7, 12, 10,  0], // InvS5
  [15, 10,  1, 13,  5,  3,  6,  0,  4,  9, 14,  7,  2, 12,  8, 11], // InvS6
  [ 3,  0,  6, 13,  9, 14, 15,  8,  5, 12, 11,  7, 10,  1,  4,  2], // InvS7
];

function rotl(x, n) {
  return (((x << n) | (x >>> (32 - n))) >>> 0);
}
function rotr(x, n) {
  return (((x >>> n) | (x << (32 - n))) >>> 0);
}

// Apply a 4-bit S-box in bitslice form across 4 32-bit words.
// For each bit position i (0..31), nibble = bit i of (x0,x1,x2,x3) with
// x0 the least-significant plane.
function applySBox(box, x0, x1, x2, x3) {
  let o0 = 0, o1 = 0, o2 = 0, o3 = 0;
  for (let i = 0; i < 32; i++) {
    const nib = ((x0 >>> i) & 1)
      | (((x1 >>> i) & 1) << 1)
      | (((x2 >>> i) & 1) << 2)
      | (((x3 >>> i) & 1) << 3);
    const s = box[nib];
    o0 |= (s & 1) << i;
    o1 |= ((s >>> 1) & 1) << i;
    o2 |= ((s >>> 2) & 1) << i;
    o3 |= ((s >>> 3) & 1) << i;
  }
  return [o0 >>> 0, o1 >>> 0, o2 >>> 0, o3 >>> 0];
}

// Linear transformation (bitslice).
function linearTransform(x) {
  let [x0, x1, x2, x3] = x;
  x0 = rotl(x0, 13);
  x2 = rotl(x2, 3);
  x1 = (x1 ^ x0 ^ x2) >>> 0;
  x3 = (x3 ^ x2 ^ ((x0 << 3) >>> 0)) >>> 0;
  x1 = rotl(x1, 1);
  x3 = rotl(x3, 7);
  x0 = (x0 ^ x1 ^ x3) >>> 0;
  x2 = (x2 ^ x3 ^ ((x1 << 7) >>> 0)) >>> 0;
  x0 = rotl(x0, 5);
  x2 = rotl(x2, 22);
  return [x0, x1, x2, x3];
}

// Inverse linear transformation (bitslice).
function invLinearTransform(x) {
  let [x0, x1, x2, x3] = x;
  x2 = rotr(x2, 22);
  x0 = rotr(x0, 5);
  x2 = (x2 ^ x3 ^ ((x1 << 7) >>> 0)) >>> 0;
  x0 = (x0 ^ x1 ^ x3) >>> 0;
  x3 = rotr(x3, 7);
  x1 = rotr(x1, 1);
  x3 = (x3 ^ x2 ^ ((x0 << 3) >>> 0)) >>> 0;
  x1 = (x1 ^ x0 ^ x2) >>> 0;
  x2 = rotr(x2, 3);
  x0 = rotr(x0, 13);
  return [x0, x1, x2, x3];
}

function loadWordsLE(bytes, offset) {
  const w = new Array(4);
  for (let i = 0; i < 4; i++) {
    const b = offset + i * 4;
    w[i] = ((bytes[b]
      | (bytes[b + 1] << 8)
      | (bytes[b + 2] << 16)
      | (bytes[b + 3] << 24)) >>> 0);
  }
  return w;
}

function storeWordsLE(w) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 4; i++) {
    const v = w[i];
    out[i * 4] = v & 0xff;
    out[i * 4 + 1] = (v >>> 8) & 0xff;
    out[i * 4 + 2] = (v >>> 16) & 0xff;
    out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

// Key schedule: produces 33 round subkeys, each 4 words.
function keySchedule(keyBytes) {
  const keyLen = keyBytes.length;
  // Build the 8 padded key words (256-bit), little-endian per 4 bytes.
  // For short keys, append a single '1' bit after the key then zeros.
  const kw = new Array(8).fill(0);
  const fullWords = keyLen >>> 2; // complete 4-byte words available
  for (let i = 0; i < fullWords; i++) {
    const b = i * 4;
    kw[i] = ((keyBytes[b]
      | (keyBytes[b + 1] << 8)
      | (keyBytes[b + 2] << 16)
      | (keyBytes[b + 3] << 24)) >>> 0);
  }
  if (keyLen < 32) {
    // Set the padding '1' bit immediately after the last key bit.
    // keyLen is a multiple of a whole number of bytes here; the bit index of
    // the pad is keyLen*8. The word holding it is at index fullWords (since
    // keyLen is a multiple of 4 for the supported sizes), bit 0.
    const padWord = fullWords;
    const padBit = (keyLen % 4) * 8; // 0 for 16/24/32-byte keys
    kw[padWord] = (kw[padWord] | (1 << padBit)) >>> 0;
  }

  // Prekey expansion. pre[0..7] = padded key words (w[-8..-1]);
  // pre[8..139] = w[0..131].
  const pre = new Array(140);
  for (let i = 0; i < 8; i++) pre[i] = kw[i];
  for (let i = 8; i < 140; i++) {
    const t = (pre[i - 8] ^ pre[i - 5] ^ pre[i - 3] ^ pre[i - 1] ^ PHI ^ (i - 8)) >>> 0;
    pre[i] = rotl(t, 11);
  }

  // Derive 33 subkeys. Group j uses S-box index (35 - j) mod 8
  // (S3, S2, S1, S0, S7, S6, S5, S4, S3, ...).
  const subkeys = new Array(33);
  for (let j = 0; j < 33; j++) {
    const base = 8 + j * 4;
    const sidx = ((35 - j) % 8 + 8) % 8;
    subkeys[j] = applySBox(
      SBOX[sidx],
      pre[base], pre[base + 1], pre[base + 2], pre[base + 3]
    );
  }
  return subkeys;
}

export const serpent = {
  name: 'Serpent',
  blockSize: 16,
  keySizes: [16],

  createKey(keyBytes) {
    const len = keyBytes.length;
    if (len !== 16 && len !== 24 && len !== 32) {
      throw new Error('Serpent: key must be 16, 24, or 32 bytes');
    }
    return { subkeys: keySchedule(keyBytes) };
  },

  encryptBlock(ctx, inBytes, offset = 0) {
    const K = ctx.subkeys;
    let x = loadWordsLE(inBytes, offset);
    for (let r = 0; r < 32; r++) {
      const k = K[r];
      x = [
        (x[0] ^ k[0]) >>> 0,
        (x[1] ^ k[1]) >>> 0,
        (x[2] ^ k[2]) >>> 0,
        (x[3] ^ k[3]) >>> 0,
      ];
      x = applySBox(SBOX[r & 7], x[0], x[1], x[2], x[3]);
      if (r < 31) {
        x = linearTransform(x);
      } else {
        const k32 = K[32];
        x = [
          (x[0] ^ k32[0]) >>> 0,
          (x[1] ^ k32[1]) >>> 0,
          (x[2] ^ k32[2]) >>> 0,
          (x[3] ^ k32[3]) >>> 0,
        ];
      }
    }
    return storeWordsLE(x);
  },

  decryptBlock(ctx, inBytes, offset = 0) {
    const K = ctx.subkeys;
    let x = loadWordsLE(inBytes, offset);
    const k32 = K[32];
    x = [
      (x[0] ^ k32[0]) >>> 0,
      (x[1] ^ k32[1]) >>> 0,
      (x[2] ^ k32[2]) >>> 0,
      (x[3] ^ k32[3]) >>> 0,
    ];
    for (let r = 31; r >= 0; r--) {
      x = applySBox(INV_SBOX[r & 7], x[0], x[1], x[2], x[3]);
      const k = K[r];
      x = [
        (x[0] ^ k[0]) >>> 0,
        (x[1] ^ k[1]) >>> 0,
        (x[2] ^ k[2]) >>> 0,
        (x[3] ^ k[3]) >>> 0,
      ];
      if (r > 0) {
        x = invLinearTransform(x);
      }
    }
    return storeWordsLE(x);
  },
};
