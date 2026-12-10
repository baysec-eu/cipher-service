/**
 * GOST cryptographic family (Russian national standards), from scratch with
 * vetted constant tables, each verified against the published RFC/standard
 * test vectors (see the assertVectors export and tests/crc_misc.test.mjs).
 *
 *   - Magma block cipher        GOST 28147-89 / GOST R 34.12-2015 (RFC 8891)
 *   - Kuznyechik block cipher   GOST R 34.12-2015 (RFC 7801)
 *   - Streebog-256 / -512 hash  GOST R 34.11-2012 (RFC 6986)
 *
 * Everything runs in the browser (no Node APIs). Block ciphers take/return hex.
 */

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

function hexToBytes(hex) {
  if (hex instanceof Uint8Array) return hex; // key read per its Key format select
  const clean = String(hex).trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (clean.length % 2 !== 0) throw new Error('hex string must have an even number of digits');
  if (/[^0-9a-fA-F]/.test(clean)) throw new Error('invalid hex digit in input');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function strToBytes(input) {
  if (input instanceof Uint8Array) return input;
  return new TextEncoder().encode(typeof input === 'string' ? input : String(input));
}

// ===========================================================================
// Magma (GOST 28147-89 / GOST R 34.12-2015, RFC 8891)
// ===========================================================================

// id-tc26-gost-28147-param-Z S-box. Row i is applied to nibble i, where nibble
// 0 is the least significant 4 bits of the 32-bit word (RFC 8891 numbering).
const MAGMA_SBOX = [
  [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
  [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
  [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
  [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
  [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
  [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
  [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
  [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2]
];

function magmaT(x) {
  let out = 0;
  for (let i = 0; i < 8; i++) {
    const nib = (x >>> (4 * i)) & 0xf;
    out |= MAGMA_SBOX[i][nib] << (4 * i);
  }
  return out >>> 0;
}

function magmaG(k, a) {
  const sum = (a + k) % 0x100000000;
  const s = magmaT(sum);
  return ((s << 11) | (s >>> 21)) >>> 0;
}

function magmaKeySchedule(keyBytes) {
  if (keyBytes.length !== 32) throw new Error('Magma key must be 32 bytes (256 bits)');
  const sub = [];
  for (let i = 0; i < 8; i++) {
    const o = i * 4;
    sub.push(((keyBytes[o] << 24) | (keyBytes[o + 1] << 16) | (keyBytes[o + 2] << 8) | keyBytes[o + 3]) >>> 0);
  }
  const keys = [];
  for (let i = 0; i < 24; i++) keys.push(sub[i % 8]);
  for (let i = 0; i < 8; i++) keys.push(sub[7 - i]);
  return keys;
}

function beU32(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}
function putU32(bytes, off, v) {
  bytes[off] = (v >>> 24) & 0xff;
  bytes[off + 1] = (v >>> 16) & 0xff;
  bytes[off + 2] = (v >>> 8) & 0xff;
  bytes[off + 3] = v & 0xff;
}

function magmaCryptBlock(block, roundKeys) {
  let a1 = beU32(block, 0); // high
  let a0 = beU32(block, 4); // low
  for (let i = 0; i < 31; i++) {
    const tmp = (a1 ^ magmaG(roundKeys[i], a0)) >>> 0;
    a1 = a0;
    a0 = tmp;
  }
  a1 = (a1 ^ magmaG(roundKeys[31], a0)) >>> 0;
  const out = new Uint8Array(8);
  putU32(out, 0, a1);
  putU32(out, 4, a0);
  return out;
}

function magmaProcess(dataBytes, keyBytes, decrypt) {
  if (dataBytes.length % 8 !== 0) throw new Error('Magma block input must be a multiple of 8 bytes (64-bit blocks)');
  let keys = magmaKeySchedule(keyBytes);
  if (decrypt) keys = keys.slice().reverse();
  const out = new Uint8Array(dataBytes.length);
  for (let off = 0; off < dataBytes.length; off += 8) {
    const block = magmaCryptBlock(dataBytes.subarray(off, off + 8), keys);
    out.set(block, off);
  }
  return out;
}

/**
 * Magma encrypt (ECB, no padding). Input + key are hex; returns hex.
 */
export function gost_magma_encrypt(input, key) {
  const data = hexToBytes(input);
  const keyBytes = hexToBytes(key);
  return bytesToHex(magmaProcess(data, keyBytes, false));
}

/**
 * Magma decrypt (ECB, no padding). Input + key are hex; returns hex.
 */
export function gost_magma_decrypt(input, key) {
  const data = hexToBytes(input);
  const keyBytes = hexToBytes(key);
  return bytesToHex(magmaProcess(data, keyBytes, true));
}

// ===========================================================================
// Kuznyechik (GOST R 34.12-2015, RFC 7801)
// ===========================================================================

// Pi S-box (256 bytes) - id-tc26-gost-3412-2015-Kuznyechik.
const KUZ_PI = [
  252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
  233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
  249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
  5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
  235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
  181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
  21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
  50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
  223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
  224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
  167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
  173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
  7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
  225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
  32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
  89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182
];
const KUZ_PI_INV = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[KUZ_PI[i]] = i;
  return inv;
})();

// Linear-transform coefficients (applied MS-byte first).
const KUZ_LVEC = [148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1];

// GF(2^8) multiply, reduction polynomial x^8+x^7+x^6+x+1 = 0b1_11000011 (0xC3).
function kuzGmul(a, b) {
  let p = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (y & 1) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0xc3;
    y >>= 1;
  }
  return p & 0xff;
}

function kuzL(block) {
  const s = Uint8Array.from(block);
  for (let r = 0; r < 16; r++) {
    let acc = 0;
    for (let i = 0; i < 16; i++) acc ^= kuzGmul(s[i], KUZ_LVEC[i]);
    for (let i = 15; i > 0; i--) s[i] = s[i - 1];
    s[0] = acc;
  }
  return s;
}

function kuzLinv(block) {
  const s = Uint8Array.from(block);
  for (let r = 0; r < 16; r++) {
    const a0 = s[0];
    for (let i = 0; i < 15; i++) s[i] = s[i + 1];
    let acc = a0;
    for (let i = 0; i < 15; i++) acc ^= kuzGmul(s[i], KUZ_LVEC[i]);
    s[15] = acc;
  }
  return s;
}

function kuzXor(a, b) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
  return out;
}
function kuzS(block) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = KUZ_PI[block[i]];
  return out;
}
function kuzSinv(block) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = KUZ_PI_INV[block[i]];
  return out;
}

// Iteration constants C_1..C_32 = L(Vec_128(i)).
const KUZ_C = (() => {
  const C = [];
  for (let i = 1; i <= 32; i++) {
    const v = new Uint8Array(16);
    v[15] = i; // big-endian 128-bit integer i
    C.push(kuzL(v));
  }
  return C;
})();

function kuzF(k1, k2, c) {
  // Feistel step: returns [new a1, new a0] = [L S (a1 ^ C) ^ a0, a1]
  const t = kuzL(kuzS(kuzXor(k1, c)));
  return [kuzXor(t, k2), Uint8Array.from(k1)];
}

function kuzKeySchedule(keyBytes) {
  if (keyBytes.length !== 32) throw new Error('Kuznyechik key must be 32 bytes (256 bits)');
  const keys = [];
  let k1 = keyBytes.slice(0, 16);
  let k2 = keyBytes.slice(16, 32);
  keys.push(Uint8Array.from(k1), Uint8Array.from(k2));
  for (let i = 0; i < 4; i++) {
    for (let j = 0; j < 8; j++) {
      const [n1, n2] = kuzF(k1, k2, KUZ_C[8 * i + j]);
      k1 = n1;
      k2 = n2;
    }
    keys.push(Uint8Array.from(k1), Uint8Array.from(k2));
  }
  return keys; // 10 round keys
}

function kuzEncryptBlock(block, roundKeys) {
  let x = Uint8Array.from(block);
  for (let i = 0; i < 9; i++) x = kuzL(kuzS(kuzXor(x, roundKeys[i])));
  return kuzXor(x, roundKeys[9]);
}
function kuzDecryptBlock(block, roundKeys) {
  let x = kuzXor(block, roundKeys[9]);
  for (let i = 8; i >= 0; i--) x = kuzXor(kuzSinv(kuzLinv(x)), roundKeys[i]);
  return x;
}

function kuzProcess(dataBytes, keyBytes, decrypt) {
  if (dataBytes.length % 16 !== 0) throw new Error('Kuznyechik block input must be a multiple of 16 bytes (128-bit blocks)');
  const keys = kuzKeySchedule(keyBytes);
  const out = new Uint8Array(dataBytes.length);
  for (let off = 0; off < dataBytes.length; off += 16) {
    const block = dataBytes.subarray(off, off + 16);
    const res = decrypt ? kuzDecryptBlock(block, keys) : kuzEncryptBlock(block, keys);
    out.set(res, off);
  }
  return out;
}

/**
 * Kuznyechik encrypt (ECB, no padding). Input + key are hex; returns hex.
 */
export function kuznyechik_encrypt(input, key) {
  return bytesToHex(kuzProcess(hexToBytes(input), hexToBytes(key), false));
}

/**
 * Kuznyechik decrypt (ECB, no padding). Input + key are hex; returns hex.
 */
export function kuznyechik_decrypt(input, key) {
  return bytesToHex(kuzProcess(hexToBytes(input), hexToBytes(key), true));
}

// ===========================================================================
// Streebog (GOST R 34.11-2012, RFC 6986)
// ===========================================================================
// All tables are transcribed verbatim from RFC 6986 and are verified end to
// end against the RFC 6986 informative examples (see assertStreebogVectors and
// tests/crc_misc.test.mjs). Pi is the same nonlinear bijection as Kuznyechik.
//
// Internally a 512-bit vector is a Uint8Array(64) in SUBSCRIPT order: index 0
// is the least significant byte (a_0), index 63 the most significant (a_63).

const STREEBOG_PI = KUZ_PI; // identical substitution (RFC 6986 section 6.2)

// Byte permutation Tau (RFC 6986 section 6.3). out[i] = in[Tau[i]].
const STREEBOG_TAU = [
  0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57,
  2, 10, 18, 26, 34, 42, 50, 58, 3, 11, 19, 27, 35, 43, 51, 59,
  4, 12, 20, 28, 36, 44, 52, 60, 5, 13, 21, 29, 37, 45, 53, 61,
  6, 14, 22, 30, 38, 46, 54, 62, 7, 15, 23, 31, 39, 47, 55, 63
];

// Linear transform matrix A (RFC 6986 section 6.4), 64 rows as 64-bit values.
const STREEBOG_A = [
  '8e20faa72ba0b470', '47107ddd9b505a38', 'ad08b0e0c3282d1c', 'd8045870ef14980e',
  '6c022c38f90a4c07', '3601161cf205268d', '1b8e0b0e798c13c8', '83478b07b2468764',
  'a011d380818e8f40', '5086e740ce47c920', '2843fd2067adea10', '14aff010bdd87508',
  '0ad97808d06cb404', '05e23c0468365a02', '8c711e02341b2d01', '46b60f011a83988e',
  '90dab52a387ae76f', '486dd4151c3dfdb9', '24b86a840e90f0d2', '125c354207487869',
  '092e94218d243cba', '8a174a9ec8121e5d', '4585254f64090fa0', 'accc9ca9328a8950',
  '9d4df05d5f661451', 'c0a878a0a1330aa6', '60543c50de970553', '302a1e286fc58ca7',
  '18150f14b9ec46dd', '0c84890ad27623e0', '0642ca05693b9f70', '0321658cba93c138',
  '86275df09ce8aaa8', '439da0784e745554', 'afc0503c273aa42a', 'd960281e9d1d5215',
  'e230140fc0802984', '71180a8960409a42', 'b60c05ca30204d21', '5b068c651810a89e',
  '456c34887a3805b9', 'ac361a443d1c8cd2', '561b0d22900e4669', '2b838811480723ba',
  '9bcf4486248d9f5d', 'c3e9224312c8c1a0', 'effa11af0964ee50', 'f97d86d98a327728',
  'e4fa2054a80b329c', '727d102a548b194e', '39b008152acb8227', '9258048415eb419d',
  '492c024284fbaec0', 'aa16012142f35760', '550b8e9e21f7a530', 'a48b474f9ef5dc18',
  '70a6a56e2440598e', '3853dc371220a247', '1ca76e95091051ad', '0edd37c48a08a6d8',
  '07e095624504536c', '8d70c431ac02a736', 'c83862965601dd1b', '641c314b2b8ee083'
].map((h) => BigInt('0x' + h));

// Iteration constants C[1..12] (RFC 6986 sections 6.5 / 10), each 64 bytes.
const STREEBOG_C_HEX = [
  'b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507',
  '6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7',
  'f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2',
  'ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e',
  '4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57',
  'ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e',
  'f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493',
  '9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e',
  '378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb',
  'abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced',
  '7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b',
  '378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720'
];

// Convert a big-endian 64-byte buffer to a subscript-order state (reverse).
function beToState(be) {
  const st = new Uint8Array(64);
  for (let i = 0; i < 64; i++) st[i] = be[63 - i];
  return st;
}
function stateToBE(st) {
  const be = new Uint8Array(64);
  for (let i = 0; i < 64; i++) be[i] = st[63 - i];
  return be;
}
function hexToState(hex) {
  return beToState(hexToBytes(hex));
}

const STREEBOG_C = STREEBOG_C_HEX.map(hexToState);

function sbXor(a, b) {
  const out = new Uint8Array(64);
  for (let i = 0; i < 64; i++) out[i] = a[i] ^ b[i];
  return out;
}

function sbS(a) {
  const out = new Uint8Array(64);
  for (let i = 0; i < 64; i++) out[i] = STREEBOG_PI[a[i]];
  return out;
}

function sbP(a) {
  const out = new Uint8Array(64);
  for (let i = 0; i < 64; i++) out[i] = a[STREEBOG_TAU[i]];
  return out;
}

function sbLWord(word) {
  // l(b) = XOR of A[j] for every j where bit (63-j) of b is set.
  let c = 0n;
  for (let j = 0; j < 64; j++) {
    if ((word >> BigInt(63 - j)) & 1n) c ^= STREEBOG_A[j];
  }
  return c;
}

function sbL(a) {
  const out = new Uint8Array(64);
  for (let w = 0; w < 8; w++) {
    const base = w * 8;
    let word = 0n;
    for (let j = 0; j < 8; j++) word |= BigInt(a[base + j]) << BigInt(8 * j);
    const c = sbLWord(word);
    for (let j = 0; j < 8; j++) out[base + j] = Number((c >> BigInt(8 * j)) & 0xffn);
  }
  return out;
}

function sbLPS(a) {
  return sbL(sbP(sbS(a)));
}

function sbE(K, m) {
  let state = m;
  let key = K;
  for (let i = 0; i < 12; i++) {
    state = sbLPS(sbXor(state, key));
    key = sbLPS(sbXor(key, STREEBOG_C[i]));
  }
  return sbXor(state, key);
}

function sbGN(h, m, N) {
  const K = sbLPS(sbXor(h, N));
  const e = sbE(K, m);
  return sbXor(sbXor(e, h), m);
}

// 512-bit little-endian (subscript-order) integer addition: st += value.
function sbAddInt(st, value) {
  const out = Uint8Array.from(st);
  let carry = value;
  for (let i = 0; i < 64 && carry > 0; i++) {
    carry += out[i];
    out[i] = carry & 0xff;
    carry = Math.floor(carry / 256);
  }
  return out;
}

// 512-bit addition of two subscript-order states (mod 2^512).
function sbAddState(a, b) {
  const out = new Uint8Array(64);
  let carry = 0;
  for (let i = 0; i < 64; i++) {
    const s = a[i] + b[i] + carry;
    out[i] = s & 0xff;
    carry = s >> 8;
  }
  return out;
}

/**
 * Core Streebog over raw bytes.
 * @param {Uint8Array} message
 * @param {number} outBits 256 or 512
 * @returns {string} hex digest
 */
export function streebogBytes(message, outBits) {
  const bits = outBits === 256 ? 256 : 512;
  let h = new Uint8Array(64);
  if (bits === 256) h.fill(0x01);
  let N = new Uint8Array(64);
  let Sigma = new Uint8Array(64);

  let pos = message.length;
  // Stage 2: full 64-byte blocks taken from the end of the message.
  while (pos >= 64) {
    const be = message.subarray(pos - 64, pos);
    const m = beToState(be);
    h = sbGN(h, m, N);
    N = sbAddInt(N, 512);
    Sigma = sbAddState(Sigma, m);
    pos -= 64;
  }

  // Stage 3: pad the remaining low bytes: m = 0...0 || 1 || M.
  const be = new Uint8Array(64);
  const remaining = message.subarray(0, pos);
  be.set(remaining, 64 - pos);
  be[64 - pos - 1] = 0x01;
  const m = beToState(be);
  h = sbGN(h, m, N);
  N = sbAddInt(N, pos * 8);
  Sigma = sbAddState(Sigma, m);

  h = sbGN(h, N, new Uint8Array(64));
  h = sbGN(h, Sigma, new Uint8Array(64));

  const be512 = stateToBE(h);
  if (bits === 256) return bytesToHex(be512.subarray(0, 32));
  return bytesToHex(be512);
}

// The GOST R 34.11-2012 standard presents its message as a big-endian bit
// string, but every de-facto tool (openssl gost-engine, pygost, gostcrypto,
// hashcat) maps a byte stream to it little-endian: the first input byte is the
// least significant, and the digest is emitted in the same reversed order. We
// hash the RFC-faithful core over the reversed bytes and reverse the output so
// these ops match those reference tools bit for bit (e.g. the "quick brown fox"
// and empty-string vectors), while the core still matches the RFC examples.
function reverseBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i];
  return out;
}
function reverseHex(hex) {
  let out = '';
  for (let i = hex.length - 2; i >= 0; i -= 2) out += hex.slice(i, i + 2);
  return out;
}

/**
 * Streebog-256 (GOST R 34.11-2012). Hashes the UTF-8 bytes of the input and
 * matches the standard GOST tools (openssl gost-engine / pygost).
 */
export function streebog256(input) {
  return reverseHex(streebogBytes(reverseBytes(strToBytes(input)), 256));
}

/**
 * Streebog-512 (GOST R 34.11-2012). Hashes the UTF-8 bytes of the input and
 * matches the standard GOST tools (openssl gost-engine / pygost).
 */
export function streebog512(input) {
  return reverseHex(streebogBytes(reverseBytes(strToBytes(input)), 512));
}

// ===========================================================================
// Self-verification against published vectors (used by tests)
// ===========================================================================

export function assertStreebogVectors() {
  const M1 = hexToBytes('323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130');
  const h512 = streebogBytes(M1, 512);
  const exp512 = '486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b';
  if (h512 !== exp512) throw new Error(`Streebog-512 M1 mismatch: got ${h512}`);
  const h256 = streebogBytes(M1, 256);
  const exp256 = '00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d';
  if (h256 !== exp256) throw new Error(`Streebog-256 M1 mismatch: got ${h256}`);
  const M2 = hexToBytes('fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1');
  const m2_512 = streebogBytes(M2, 512);
  const expM2_512 = '28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e';
  if (m2_512 !== expM2_512) throw new Error(`Streebog-512 M2 mismatch: got ${m2_512}`);
  const m2_256 = streebogBytes(M2, 256);
  const expM2_256 = '508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d';
  if (m2_256 !== expM2_256) throw new Error(`Streebog-256 M2 mismatch: got ${m2_256}`);

  // De-facto tool vectors (openssl gost-engine / pygost byte order).
  const fox = 'The quick brown fox jumps over the lazy dog';
  if (streebog256(fox) !== '3e7dea7f2384b6c5a3d0e24aaa29c05e89ddd762145030ec22c71a6db8b2c1f4') {
    throw new Error(`Streebog-256 fox mismatch: got ${streebog256(fox)}`);
  }
  if (streebog512(fox) !== 'd2b793a0bb6cb5904828b5b6dcfb443bb8f33efc06ad09368878ae4cdc8245b97e60802469bed1e7c21a64ff0b179a6a1e0bb74d92965450a0adab69162c00fe') {
    throw new Error(`Streebog-512 fox mismatch: got ${streebog512(fox)}`);
  }
  if (streebog256('') !== '3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb') {
    throw new Error(`Streebog-256 empty mismatch: got ${streebog256('')}`);
  }
  return true;
}

export function assertMagmaVector() {
  const ct = gost_magma_encrypt('fedcba9876543210', 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
  if (ct !== '4ee901e5c2d8ca3d') throw new Error(`Magma vector mismatch: got ${ct}`);
  return true;
}

export function assertKuznyechikVector() {
  const ct = kuznyechik_encrypt('1122334455667700ffeeddccbbaa9988', '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef');
  if (ct !== '7f679d90bebc24305a468d42b9d4edcd') throw new Error(`Kuznyechik vector mismatch: got ${ct}`);
  return true;
}

export { hexToBytes as _hexToBytes, bytesToHex as _bytesToHex, strToBytes as _strToBytes };
