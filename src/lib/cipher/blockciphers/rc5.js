// RC5-32/12/16 (word size 32, 12 rounds, 16-byte key) - the common/standard parameterization.
// 64-bit block. Little-endian word loading per Rivest's reference. Pure JS, browser-safe.

const P32 = 0xB7E15163;
const Q32 = 0x9E3779B9;
const ROUNDS = 12;
const T = 2 * (ROUNDS + 1); // 26 round-key words

function rotl32(x, y) {
  y &= 31;
  if (y === 0) return x >>> 0;
  return ((x << y) | (x >>> (32 - y))) >>> 0;
}
function rotr32(x, y) {
  y &= 31;
  if (y === 0) return x >>> 0;
  return ((x >>> y) | (x << (32 - y))) >>> 0;
}
function add32(a, b) { return (a + b) >>> 0; }
function sub32(a, b) { return (a - b) >>> 0; }

function loadWord(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}
function storeWord(b, o, w) {
  b[o] = w & 0xff; b[o + 1] = (w >>> 8) & 0xff;
  b[o + 2] = (w >>> 16) & 0xff; b[o + 3] = (w >>> 24) & 0xff;
}

function expandKey(keyBytes) {
  const u = 4; // bytes per word
  const c = Math.max(1, Math.ceil(keyBytes.length / u));
  const L = new Array(c).fill(0);
  for (let i = keyBytes.length - 1; i >= 0; i--) {
    L[Math.floor(i / u)] = add32((L[Math.floor(i / u)] << 8) >>> 0, keyBytes[i]);
  }
  const S = new Array(T);
  S[0] = P32 >>> 0;
  for (let i = 1; i < T; i++) S[i] = add32(S[i - 1], Q32);

  let a = 0, b = 0, i = 0, j = 0;
  const iters = 3 * Math.max(T, c);
  for (let k = 0; k < iters; k++) {
    a = S[i] = rotl32(add32(add32(S[i], a), b), 3);
    b = L[j] = rotl32(add32(add32(L[j], a), b), add32(a, b));
    i = (i + 1) % T;
    j = (j + 1) % c;
  }
  return S;
}

export const rc5 = {
  name: 'RC5',
  blockSize: 8,
  keySizes: [16],
  createKey(keyBytes) { return expandKey(keyBytes); },
  encryptBlock(S, inBytes, offset = 0) {
    let A = add32(loadWord(inBytes, offset), S[0]);
    let B = add32(loadWord(inBytes, offset + 4), S[1]);
    for (let i = 1; i <= ROUNDS; i++) {
      A = add32(rotl32(A ^ B, B), S[2 * i]);
      B = add32(rotl32(B ^ A, A), S[2 * i + 1]);
    }
    const out = new Uint8Array(8);
    storeWord(out, 0, A); storeWord(out, 4, B);
    return out;
  },
  decryptBlock(S, inBytes, offset = 0) {
    let A = loadWord(inBytes, offset);
    let B = loadWord(inBytes, offset + 4);
    for (let i = ROUNDS; i >= 1; i--) {
      B = rotr32(sub32(B, S[2 * i + 1]), A) ^ A;
      A = rotr32(sub32(A, S[2 * i]), B) ^ B;
    }
    B = sub32(B, S[1]);
    A = sub32(A, S[0]);
    const out = new Uint8Array(8);
    storeWord(out, 0, A); storeWord(out, 4, B);
    return out;
  }
};
