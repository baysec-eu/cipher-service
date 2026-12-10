// Merkle-Damgard hash cores with settable IV / resumable state.
//
// Web Crypto and @noble do not expose the internal compression-function state,
// which is exactly what a hash length-extension attack needs: you must be able
// to seed the state with a known digest and continue hashing from an arbitrary
// prior byte count. These from-scratch cores (FIPS 180-4 for SHA, RFC 1321 for
// MD5) provide that. They are not meant to be fast - length-extension inputs
// are tiny - but they are byte-exact against Web Crypto / @noble (verified in
// tests/attacks.test.mjs).
//
// Everything runs in the browser: plain typed arrays and BigInt only.

// ---- small byte helpers ----

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function hexToBytes(hex) {
  const clean = String(hex).trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length % 2 !== 0) throw new Error('hex string must have an even length');
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error('invalid hex string');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(String(str));
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

// 32-bit rotate-left / rotate-right
const rotl32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
const rotr32 = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

// ============================================================================
// MD-style padding
// ============================================================================
// For a message whose length is `msgLenBytes`, return the padding bytes that
// the algorithm appends: a single 0x80, zero bytes up to the block-boundary
// reservation, then the total bit-length. `big` selects big-endian (SHA) vs
// little-endian (MD5); `lenFieldBytes` is 8 for 32-bit hashes, 16 for SHA-512.
function mdPadding(msgLenBytes, blockBytes, lenFieldBytes, big) {
  const reserve = blockBytes - lenFieldBytes; // e.g. 56 for 64-byte blocks
  let padLen = reserve - (msgLenBytes % blockBytes);
  if (padLen <= 0) padLen += blockBytes;
  const pad = new Uint8Array(padLen + lenFieldBytes);
  pad[0] = 0x80;
  // bit length as BigInt to be safe for >512MB and for the 128-bit SHA-512 field
  const bitLen = BigInt(msgLenBytes) * 8n;
  const lenOff = padLen;
  if (big) {
    for (let i = 0; i < lenFieldBytes; i++) {
      pad[lenOff + lenFieldBytes - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
    }
  } else {
    for (let i = 0; i < lenFieldBytes; i++) {
      pad[lenOff + i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
    }
  }
  return pad;
}

// ============================================================================
// MD5 (RFC 1321)
// ============================================================================
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = (() => {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  return K;
})();

function md5Compress(state, block) {
  // block: 64 bytes; words little-endian
  const M = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    M[i] = (block[i * 4] | (block[i * 4 + 1] << 8) | (block[i * 4 + 2] << 16) | (block[i * 4 + 3] << 24)) >>> 0;
  }
  let [a, b, c, d] = state;
  for (let i = 0; i < 64; i++) {
    let f, g;
    if (i < 16) { f = (b & c) | (~b & d); g = i; }
    else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
    else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
    else { f = c ^ (b | ~d); g = (7 * i) % 16; }
    f = (f + a + MD5_K[i] + M[g]) >>> 0;
    a = d; d = c; c = b;
    b = (b + rotl32(f, MD5_S[i])) >>> 0;
  }
  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
}

function md5StateToDigest(state) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 4; i++) {
    out[i * 4] = state[i] & 0xff;
    out[i * 4 + 1] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (state[i] >>> 24) & 0xff;
  }
  return out;
}

function md5DigestToState(digest) {
  if (digest.length !== 16) throw new Error('MD5 digest must be 16 bytes');
  const state = new Uint32Array(4);
  for (let i = 0; i < 4; i++) {
    state[i] = (digest[i * 4] | (digest[i * 4 + 1] << 8) | (digest[i * 4 + 2] << 16) | (digest[i * 4 + 3] << 24)) >>> 0;
  }
  return state;
}

// ============================================================================
// SHA-1 (FIPS 180-4)
// ============================================================================
function sha1Compress(state, block) {
  const w = new Uint32Array(80);
  for (let i = 0; i < 16; i++) {
    w[i] = ((block[i * 4] << 24) | (block[i * 4 + 1] << 16) | (block[i * 4 + 2] << 8) | block[i * 4 + 3]) >>> 0;
  }
  for (let i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  let [a, b, c, d, e] = state;
  for (let i = 0; i < 80; i++) {
    let f, k;
    if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
    else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
    else { f = b ^ c ^ d; k = 0xca62c1d6; }
    const t = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
    e = d; d = c; c = rotl32(b, 30); b = a; a = t;
  }
  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
}

function sha32StateToDigest(state) {
  const out = new Uint8Array(state.length * 4);
  for (let i = 0; i < state.length; i++) {
    out[i * 4] = (state[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 3] = state[i] & 0xff;
  }
  return out;
}

function sha32DigestToState(digest, words) {
  if (digest.length !== words * 4) throw new Error(`digest must be ${words * 4} bytes`);
  const state = new Uint32Array(words);
  for (let i = 0; i < words; i++) {
    state[i] = ((digest[i * 4] << 24) | (digest[i * 4 + 1] << 16) | (digest[i * 4 + 2] << 8) | digest[i * 4 + 3]) >>> 0;
  }
  return state;
}

// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Compress(state, block) {
  const w = new Uint32Array(64);
  for (let i = 0; i < 16; i++) {
    w[i] = ((block[i * 4] << 24) | (block[i * 4 + 1] << 16) | (block[i * 4 + 2] << 8) | block[i * 4 + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
    const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }
  let [a, b, c, d, e, f, g, h] = state;
  for (let i = 0; i < 64; i++) {
    const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
    const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) >>> 0;
    h = g; g = f; f = e; e = (d + t1) >>> 0;
    d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  const add = [a, b, c, d, e, f, g, h];
  for (let i = 0; i < 8; i++) state[i] = (state[i] + add[i]) >>> 0;
}

// ============================================================================
// SHA-512 (FIPS 180-4) - 64-bit words via BigInt
// ============================================================================
const MASK64 = (1n << 64n) - 1n;
const SHA512_K = [
  '428a2f98d728ae22', '7137449123ef65cd', 'b5c0fbcfec4d3b2f', 'e9b5dba58189dbbc',
  '3956c25bf348b538', '59f111f1b605d019', '923f82a4af194f9b', 'ab1c5ed5da6d8118',
  'd807aa98a3030242', '12835b0145706fbe', '243185be4ee4b28c', '550c7dc3d5ffb4e2',
  '72be5d74f27b896f', '80deb1fe3b1696b1', '9bdc06a725c71235', 'c19bf174cf692694',
  'e49b69c19ef14ad2', 'efbe4786384f25e3', '0fc19dc68b8cd5b5', '240ca1cc77ac9c65',
  '2de92c6f592b0275', '4a7484aa6ea6e483', '5cb0a9dcbd41fbd4', '76f988da831153b5',
  '983e5152ee66dfab', 'a831c66d2db43210', 'b00327c898fb213f', 'bf597fc7beef0ee4',
  'c6e00bf33da88fc2', 'd5a79147930aa725', '06ca6351e003826f', '142929670a0e6e70',
  '27b70a8546d22ffc', '2e1b21385c26c926', '4d2c6dfc5ac42aed', '53380d139d95b3df',
  '650a73548baf63de', '766a0abb3c77b2a8', '81c2c92e47edaee6', '92722c851482353b',
  'a2bfe8a14cf10364', 'a81a664bbc423001', 'c24b8b70d0f89791', 'c76c51a30654be30',
  'd192e819d6ef5218', 'd69906245565a910', 'f40e35855771202a', '106aa07032bbd1b8',
  '19a4c116b8d2d0c8', '1e376c085141ab53', '2748774cdf8eeb99', '34b0bcb5e19b48a8',
  '391c0cb3c5c95a63', '4ed8aa4ae3418acb', '5b9cca4f7763e373', '682e6ff3d6b2b8a3',
  '748f82ee5defb2fc', '78a5636f43172f60', '84c87814a1f0ab72', '8cc702081a6439ec',
  '90befffa23631e28', 'a4506cebde82bde9', 'bef9a3f7b2c67915', 'c67178f2e372532b',
  'ca273eceea26619c', 'd186b8c721c0c207', 'eada7dd6cde0eb1e', 'f57d4f7fee6ed178',
  '06f067aa72176fba', '0a637dc5a2c898a6', '113f9804bef90dae', '1b710b35131c471b',
  '28db77f523047d84', '32caab7b40c72493', '3c9ebe0a15c9bebc', '431d67c49c100d4c',
  '4cc5d4becb3e42b6', '597f299cfc657e2a', '5fcb6fab3ad6faec', '6c44198c4a475817',
].map((h) => BigInt('0x' + h));

const rotr64 = (x, n) => ((x >> n) | (x << (64n - n))) & MASK64;
const shr64 = (x, n) => x >> n;

function sha512Compress(state, block) {
  const w = new Array(80);
  for (let i = 0; i < 16; i++) {
    let v = 0n;
    for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(block[i * 8 + j]);
    w[i] = v;
  }
  for (let i = 16; i < 80; i++) {
    const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ shr64(w[i - 15], 7n);
    const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ shr64(w[i - 2], 6n);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
  }
  let [a, b, c, d, e, f, g, h] = state;
  for (let i = 0; i < 80; i++) {
    const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
    const ch = (e & f) ^ (~e & MASK64 & g);
    const t1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
    const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) & MASK64;
    h = g; g = f; f = e; e = (d + t1) & MASK64;
    d = c; c = b; b = a; a = (t1 + t2) & MASK64;
  }
  const add = [a, b, c, d, e, f, g, h];
  for (let i = 0; i < 8; i++) state[i] = (state[i] + add[i]) & MASK64;
}

function sha512StateToDigest(state) {
  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) {
    for (let j = 0; j < 8; j++) out[i * 8 + j] = Number((state[i] >> BigInt(56 - 8 * j)) & 0xffn);
  }
  return out;
}

function sha512DigestToState(digest) {
  if (digest.length !== 64) throw new Error('SHA-512 digest must be 64 bytes');
  const state = new Array(8);
  for (let i = 0; i < 8; i++) {
    let v = 0n;
    for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(digest[i * 8 + j]);
    state[i] = v;
  }
  return state;
}

// ============================================================================
// Algorithm registry
// ============================================================================
const ALGOS = {
  md5: {
    blockBytes: 64, lenFieldBytes: 8, big: false, outBytes: 16,
    initState: () => Uint32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]),
    compress: md5Compress,
    stateToDigest: md5StateToDigest,
    digestToState: (d) => md5DigestToState(d),
  },
  sha1: {
    blockBytes: 64, lenFieldBytes: 8, big: true, outBytes: 20,
    initState: () => Uint32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]),
    compress: sha1Compress,
    stateToDigest: sha32StateToDigest,
    digestToState: (d) => sha32DigestToState(d, 5),
  },
  sha256: {
    blockBytes: 64, lenFieldBytes: 8, big: true, outBytes: 32,
    initState: () => Uint32Array.from([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]),
    compress: sha256Compress,
    stateToDigest: sha32StateToDigest,
    digestToState: (d) => sha32DigestToState(d, 8),
  },
  sha512: {
    blockBytes: 128, lenFieldBytes: 16, big: true, outBytes: 64,
    initState: () => [
      0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
      0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n],
    compress: sha512Compress,
    stateToDigest: sha512StateToDigest,
    digestToState: (d) => sha512DigestToState(d),
  },
};

export function normalizeAlgo(name) {
  const key = String(name || '').toLowerCase().replace(/[-_\s]/g, '');
  const map = { md5: 'md5', sha1: 'sha1', sha256: 'sha256', sha512: 'sha512' };
  if (!map[key]) throw new Error(`unsupported algorithm: ${name}`);
  return map[key];
}

// Process full blocks of `data` starting at a given state; returns the number
// of bytes consumed (always a multiple of blockBytes). Used internally.
function absorbFullBlocks(algo, state, data) {
  const bb = algo.blockBytes;
  const full = Math.floor(data.length / bb) * bb;
  for (let off = 0; off < full; off += bb) algo.compress(state, data.subarray(off, off + bb));
  return full;
}

// Standard one-shot hash. Returns hex digest.
export function hash(algoName, message) {
  const algo = ALGOS[normalizeAlgo(algoName)];
  const msg = message instanceof Uint8Array ? message : utf8ToBytes(message);
  const state = algo.initState();
  const consumed = absorbFullBlocks(algo, state, msg);
  const tail = msg.subarray(consumed);
  const pad = mdPadding(msg.length, algo.blockBytes, algo.lenFieldBytes, algo.big);
  const last = concatBytes(tail, pad); // guaranteed multiple of blockBytes
  absorbFullBlocks(algo, state, last);
  return bytesToHex(algo.stateToDigest(state));
}

// Glue padding that the algorithm appended after a message of `priorLenBytes`.
export function gluePadding(algoName, priorLenBytes) {
  const algo = ALGOS[normalizeAlgo(algoName)];
  return mdPadding(priorLenBytes, algo.blockBytes, algo.lenFieldBytes, algo.big);
}

// Resume hashing from a known digest. `knownDigestHex` is H(prefix) where the
// prefix had length `priorLenBytes` AND its own padding already applied (i.e.
// priorLenBytes must be a multiple of blockBytes for the counter to line up -
// which is why length-extension uses priorLen + gluePadding.length). Appends
// `appendData`, finalizes, returns hex digest.
export function resumeHash(algoName, knownDigestHex, priorLenBytes, appendData) {
  const algo = ALGOS[normalizeAlgo(algoName)];
  if (priorLenBytes % algo.blockBytes !== 0) {
    throw new Error('resume length must be a multiple of the block size');
  }
  const append = appendData instanceof Uint8Array ? appendData : utf8ToBytes(appendData);
  const state = algo.digestToState(hexToBytes(knownDigestHex));
  const consumed = absorbFullBlocks(algo, state, append);
  const tail = append.subarray(consumed);
  // total length that the resumed hash "believes" it has processed
  const totalLen = priorLenBytes + append.length;
  const pad = mdPadding(totalLen, algo.blockBytes, algo.lenFieldBytes, algo.big);
  absorbFullBlocks(algo, state, concatBytes(tail, pad));
  return bytesToHex(algo.stateToDigest(state));
}

export { concatBytes };
export const SUPPORTED_ALGOS = Object.keys(ALGOS);
export function blockSize(algoName) { return ALGOS[normalizeAlgo(algoName)].blockBytes; }
