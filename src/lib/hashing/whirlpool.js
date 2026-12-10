// Whirlpool hash (ISO/IEC 10118-3:2004, the final 2003 version), pure JavaScript.
// Verified against the official test vectors (see tests/mac.test.mjs), e.g.
//   Whirlpool("") =
//   19FA61D75522A4669B44E39C1D2E1726C530232130D407F89AFEE0964997F7A7
//   3E83BE698B288FEBCF88E3E03C4F0757EA8964E59B63D93708B138CC42A66EB3
// Browser-safe, no Node-only APIs. 512-bit state as an 8x8 GF(2^8) matrix.

// The S-box is generated from the Whirlpool mini-boxes (E, E^-1, R); this is
// the reference construction and avoids any 256-byte transcription error.
const SBOX = (() => {
  const E = [0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0];
  const R = [0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0];
  const Einv = new Array(16);
  for (let i = 0; i < 16; i++) Einv[E[i]] = i;
  const s = new Uint8Array(256);
  for (let i = 0; i < 16; i++) {
    for (let j = 0; j < 16; j++) {
      const left = E[i];
      const right = Einv[j];
      const t = R[left ^ right];
      s[(i << 4) | j] = (E[left ^ t] << 4) | Einv[right ^ t];
    }
  }
  return s;
})();

// GF(2^8) multiply, Whirlpool reduction polynomial x^8+x^4+x^3+x^2+1 (0x11d).
function gf(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) r ^= a;
    b >>= 1;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1d;
  }
  return r & 0xff;
}

// MixRows circulant first row [1, 1, 4, 1, 8, 5, 2, 9].
const CIR = [1, 1, 4, 1, 8, 5, 2, 9];

function newMatrix() {
  return [
    new Uint8Array(8), new Uint8Array(8), new Uint8Array(8), new Uint8Array(8),
    new Uint8Array(8), new Uint8Array(8), new Uint8Array(8), new Uint8Array(8)
  ];
}

function gamma(st) {
  const o = newMatrix();
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) o[i][j] = SBOX[st[i][j]];
  return o;
}

// ShiftColumns: column j shifted down by j (row i <- row (i-j) mod 8).
function pi(st) {
  const o = newMatrix();
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) o[i][j] = st[((i - j) % 8 + 8) % 8][j];
  return o;
}

// MixRows: row vector times circulant matrix.
function theta(st) {
  const o = newMatrix();
  for (let i = 0; i < 8; i++) {
    for (let j = 0; j < 8; j++) {
      let v = 0;
      for (let k = 0; k < 8; k++) v ^= gf(st[i][k], CIR[((j - k) % 8 + 8) % 8]);
      o[i][j] = v;
    }
  }
  return o;
}

function addKey(st, k) {
  const o = newMatrix();
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) o[i][j] = st[i][j] ^ k[i][j];
  return o;
}

// Round constants RC[0..9], each with row 0 = S[8r + 0..7], other rows 0.
const RC = (() => {
  const arr = [];
  for (let r = 0; r < 10; r++) {
    const m = newMatrix();
    for (let j = 0; j < 8; j++) m[0][j] = SBOX[8 * r + j];
    arr.push(m);
  }
  return arr;
})();

function bytesToMatrix(b, off) {
  const m = newMatrix();
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) m[i][j] = b[off + i * 8 + j];
  return m;
}

// Whirlpool W block cipher + Miyaguchi-Preneel feed-forward.
function processBlock(H, block, off) {
  const m = bytesToMatrix(block, off);
  let K = H.map(r => r.slice());
  let state = addKey(m, K);
  for (let r = 0; r < 10; r++) {
    K = addKey(theta(pi(gamma(K))), RC[r]);
    state = addKey(theta(pi(gamma(state))), K);
  }
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) H[i][j] ^= state[i][j] ^ m[i][j];
}

export function whirlpoolBytes(input) {
  const msg = (input instanceof Uint8Array) ? input
    : new TextEncoder().encode(typeof input === 'string' ? input : String(input));

  const padLen = (64 - ((msg.length + 33) % 64)) % 64;
  const totalLen = msg.length + 1 + padLen + 32;
  const m = new Uint8Array(totalLen);
  m.set(msg);
  m[msg.length] = 0x80;
  // 256-bit big-endian bit length in the final 32 bytes (low 64 bits filled).
  let bl = BigInt(msg.length) * 8n;
  for (let i = 0; i < 8; i++) {
    m[totalLen - 1 - i] = Number(bl & 0xffn);
    bl >>= 8n;
  }

  const H = newMatrix();
  for (let off = 0; off < totalLen; off += 64) processBlock(H, m, off);

  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) out[i * 8 + j] = H[i][j];
  return out;
}

export function hashWhirlpool(input) {
  return Array.from(whirlpoolBytes(input)).map(b => b.toString(16).padStart(2, '0')).join('');
}
