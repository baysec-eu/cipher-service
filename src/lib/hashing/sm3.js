// SM3 cryptographic hash (GM/T 0004-2012), pure JavaScript.
// Reference vector: SM3("abc") = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
// Verified against the standard test vectors in tests/hashing.test.mjs.

function rotl(x, n) {
  n &= 31;
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}
function p0(x) { return (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0; }
function p1(x) { return (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0; }
function ff(x, y, z, j) { return (j < 16 ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z))) >>> 0; }
function gg(x, y, z, j) { return (j < 16 ? (x ^ y ^ z) : ((x & y) | (~x & z))) >>> 0; }

export function sm3Bytes(input) {
  const msg = (input instanceof Uint8Array) ? input
    : new TextEncoder().encode(typeof input === 'string' ? input : String(input));

  // Padding: append 0x80, pad with zeros until length == 56 (mod 64), then 64-bit big-endian bit length.
  const bitLen = msg.length * 8;
  let totalLen = msg.length + 1; // 0x80
  while (totalLen % 64 !== 56) totalLen++;
  totalLen += 8;
  const m = new Uint8Array(totalLen);
  m.set(msg);
  m[msg.length] = 0x80;
  const dv = new DataView(m.buffer);
  // 64-bit big-endian length
  dv.setUint32(totalLen - 4, bitLen >>> 0, false);
  dv.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);

  let V = new Uint32Array([
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
  ]);

  const W = new Uint32Array(68);
  const Wp = new Uint32Array(64);

  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
    for (let j = 16; j < 68; j++) {
      const x = (W[j - 16] ^ W[j - 9] ^ rotl(W[j - 3], 15)) >>> 0;
      W[j] = (p1(x) ^ rotl(W[j - 13], 7) ^ W[j - 6]) >>> 0;
    }
    for (let j = 0; j < 64; j++) Wp[j] = (W[j] ^ W[j + 4]) >>> 0;

    let A = V[0], B = V[1], C = V[2], D = V[3], E = V[4], F = V[5], G = V[6], H = V[7];

    for (let j = 0; j < 64; j++) {
      const Tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
      const SS1 = rotl((rotl(A, 12) + E + rotl(Tj, j)) >>> 0, 7);
      const SS2 = (SS1 ^ rotl(A, 12)) >>> 0;
      const TT1 = (ff(A, B, C, j) + D + SS2 + Wp[j]) >>> 0;
      const TT2 = (gg(E, F, G, j) + H + SS1 + W[j]) >>> 0;
      D = C;
      C = rotl(B, 9);
      B = A;
      A = TT1 >>> 0;
      H = G;
      G = rotl(F, 19);
      F = E;
      E = p0(TT2);
    }

    V[0] = (V[0] ^ A) >>> 0;
    V[1] = (V[1] ^ B) >>> 0;
    V[2] = (V[2] ^ C) >>> 0;
    V[3] = (V[3] ^ D) >>> 0;
    V[4] = (V[4] ^ E) >>> 0;
    V[5] = (V[5] ^ F) >>> 0;
    V[6] = (V[6] ^ G) >>> 0;
    V[7] = (V[7] ^ H) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, V[i], false);
  return out;
}

export function hashSm3(input) {
  return Array.from(sm3Bytes(input)).map(b => b.toString(16).padStart(2, '0')).join('');
}
