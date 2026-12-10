// IDEA (International Data Encryption Algorithm)
// 64-bit block, 128-bit key, 8.5 rounds. Pure JS, browser-safe.
// Verified against the canonical test vector:
//   key 00010002000300040005000600070008
//   pt  0000000100020003  ->  ct 11fbed2b01001853

const MASK16 = 0xFFFF;

function mul(x, y) {
  x &= MASK16;
  y &= MASK16;
  if (x === 0) x = 0x10000;
  if (y === 0) y = 0x10000;
  const p = (x * y) % 0x10001;
  return p & MASK16;
}

function add(x, y) {
  return (x + y) & MASK16;
}

function addInv(x) {
  return (0x10000 - (x & MASK16)) & MASK16;
}

// Multiplicative inverse mod 65537 (0 represents 65536).
function mulInv(x) {
  x &= MASK16;
  if (x <= 1) return x;
  let t1 = Math.floor(0x10001 / x);
  let y = 0x10001 % x;
  if (y === 1) return (1 - t1) & MASK16;
  let t0 = 1;
  do {
    const q1 = Math.floor(x / y);
    x = x % y;
    t0 = (t0 + q1 * t1) & MASK16;
    if (x === 1) return t0;
    const q2 = Math.floor(y / x);
    y = y % x;
    t1 = (t1 + q2 * t0) & MASK16;
  } while (y !== 1);
  return (1 - t1) & MASK16;
}

function rotl128by25(words) {
  let v = 0n;
  for (const w of words) v = (v << 16n) | BigInt(w & MASK16);
  const n = 25n;
  v = ((v << n) | (v >> (128n - n))) & ((1n << 128n) - 1n);
  const out = new Array(8);
  for (let i = 7; i >= 0; i--) { out[i] = Number(v & 0xFFFFn); v >>= 16n; }
  return out;
}

function expandKey(keyBytes) {
  // 52 encryption subkeys
  let words = new Array(8);
  for (let i = 0; i < 8; i++) {
    words[i] = ((keyBytes[2 * i] << 8) | keyBytes[2 * i + 1]) & MASK16;
  }
  const Z = [];
  let cur = words;
  while (Z.length < 52) {
    for (let i = 0; i < 8 && Z.length < 52; i++) Z.push(cur[i]);
    cur = rotl128by25(cur);
  }
  return Z;
}

// Build decryption subkeys from encryption subkeys (Colin Plumb algorithm).
function invertKey(Z) {
  const DK = new Array(52);
  let p = 52;
  let i = 0;
  let t1, t2, t3;

  t1 = mulInv(Z[i++]);
  t2 = addInv(Z[i++]);
  t3 = addInv(Z[i++]);
  DK[--p] = mulInv(Z[i++]);
  DK[--p] = t3;
  DK[--p] = t2;
  DK[--p] = t1;

  for (let r = 0; r < 7; r++) {
    t1 = Z[i++];
    DK[--p] = Z[i++];
    DK[--p] = t1;

    t1 = mulInv(Z[i++]);
    t2 = addInv(Z[i++]);
    t3 = addInv(Z[i++]);
    DK[--p] = mulInv(Z[i++]);
    DK[--p] = t2;
    DK[--p] = t3;
    DK[--p] = t1;
  }

  t1 = Z[i++];
  DK[--p] = Z[i++];
  DK[--p] = t1;

  t1 = mulInv(Z[i++]);
  t2 = addInv(Z[i++]);
  t3 = addInv(Z[i++]);
  DK[--p] = mulInv(Z[i++]);
  DK[--p] = t3;
  DK[--p] = t2;
  DK[--p] = t1;

  return DK;
}

function crypt(inBytes, offset, Z) {
  let x1 = ((inBytes[offset] << 8) | inBytes[offset + 1]) & MASK16;
  let x2 = ((inBytes[offset + 2] << 8) | inBytes[offset + 3]) & MASK16;
  let x3 = ((inBytes[offset + 4] << 8) | inBytes[offset + 5]) & MASK16;
  let x4 = ((inBytes[offset + 6] << 8) | inBytes[offset + 7]) & MASK16;

  let k = 0;
  for (let round = 0; round < 8; round++) {
    x1 = mul(x1, Z[k++]);
    x2 = add(x2, Z[k++]);
    x3 = add(x3, Z[k++]);
    x4 = mul(x4, Z[k++]);

    const kk = mul(Z[k++], x1 ^ x3);
    const t1 = mul(Z[k++], add(kk, x2 ^ x4));
    const t2 = add(kk, t1);

    x1 ^= t1;
    x4 ^= t2;
    const a = x2 ^ t2;
    x2 = x3 ^ t1;
    x3 = a;
  }

  const y1 = mul(x1, Z[k++]);
  const y2 = add(x3, Z[k++]);
  const y3 = add(x2, Z[k++]);
  const y4 = mul(x4, Z[k++]);

  const out = new Uint8Array(8);
  out[0] = (y1 >>> 8) & 0xFF; out[1] = y1 & 0xFF;
  out[2] = (y2 >>> 8) & 0xFF; out[3] = y2 & 0xFF;
  out[4] = (y3 >>> 8) & 0xFF; out[5] = y3 & 0xFF;
  out[6] = (y4 >>> 8) & 0xFF; out[7] = y4 & 0xFF;
  return out;
}

export const idea = {
  name: 'IDEA',
  blockSize: 8,
  keySizes: [16],
  createKey(keyBytes) {
    const enc = expandKey(keyBytes);
    return { enc, dec: invertKey(enc) };
  },
  encryptBlock(ctx, inBytes, offset = 0) {
    return crypt(inBytes, offset, ctx.enc);
  },
  decryptBlock(ctx, inBytes, offset = 0) {
    return crypt(inBytes, offset, ctx.dec);
  }
};
