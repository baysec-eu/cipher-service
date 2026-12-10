// RC6-32/20/16 (word size 32, 20 rounds, 16-byte key) - the AES-submission parameterization.
// 128-bit block. Little-endian word loading. Pure JS, browser-safe.

const P32 = 0xB7E15163;
const Q32 = 0x9E3779B9;
const ROUNDS = 20;
const T = 2 * ROUNDS + 4; // 44 round-key words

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
function mul32(a, b) { return Math.imul(a, b) >>> 0; }

function loadWord(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}
function storeWord(b, o, w) {
  b[o] = w & 0xff; b[o + 1] = (w >>> 8) & 0xff;
  b[o + 2] = (w >>> 16) & 0xff; b[o + 3] = (w >>> 24) & 0xff;
}

function expandKey(keyBytes) {
  const u = 4;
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

export const rc6 = {
  name: 'RC6',
  blockSize: 16,
  keySizes: [16],
  createKey(keyBytes) { return expandKey(keyBytes); },
  encryptBlock(S, inBytes, offset = 0) {
    let A = loadWord(inBytes, offset);
    let B = loadWord(inBytes, offset + 4);
    let C = loadWord(inBytes, offset + 8);
    let D = loadWord(inBytes, offset + 12);
    B = add32(B, S[0]);
    D = add32(D, S[1]);
    for (let i = 1; i <= ROUNDS; i++) {
      const t = rotl32(mul32(B, add32(mul32(B, 2), 1)), 5);
      const u = rotl32(mul32(D, add32(mul32(D, 2), 1)), 5);
      A = add32(rotl32(A ^ t, u), S[2 * i]);
      C = add32(rotl32(C ^ u, t), S[2 * i + 1]);
      const tmp = A; A = B; B = C; C = D; D = tmp;
    }
    A = add32(A, S[2 * ROUNDS + 2]);
    C = add32(C, S[2 * ROUNDS + 3]);
    const out = new Uint8Array(16);
    storeWord(out, 0, A); storeWord(out, 4, B);
    storeWord(out, 8, C); storeWord(out, 12, D);
    return out;
  },
  decryptBlock(S, inBytes, offset = 0) {
    let A = loadWord(inBytes, offset);
    let B = loadWord(inBytes, offset + 4);
    let C = loadWord(inBytes, offset + 8);
    let D = loadWord(inBytes, offset + 12);
    C = sub32(C, S[2 * ROUNDS + 3]);
    A = sub32(A, S[2 * ROUNDS + 2]);
    for (let i = ROUNDS; i >= 1; i--) {
      const tmp = D; D = C; C = B; B = A; A = tmp;
      const u = rotl32(mul32(D, add32(mul32(D, 2), 1)), 5);
      const t = rotl32(mul32(B, add32(mul32(B, 2), 1)), 5);
      C = rotr32(sub32(C, S[2 * i + 1]), t) ^ u;
      A = rotr32(sub32(A, S[2 * i]), u) ^ t;
    }
    D = sub32(D, S[1]);
    B = sub32(B, S[0]);
    const out = new Uint8Array(16);
    storeWord(out, 0, A); storeWord(out, 4, B);
    storeWord(out, 8, C); storeWord(out, 12, D);
    return out;
  }
};
