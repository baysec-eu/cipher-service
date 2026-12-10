// xxHash (XXH32 and XXH64), pure JavaScript, non-cryptographic.
// Reference vectors (seed 0):
//   XXH32("")    = 02cc5d05   XXH32("abc")    = 32d153ff
//   XXH64("")    = ef46db3751d8e999   XXH64("abc") = 44bc2cf5ad770999
// Verified against these vectors in tests/hashing.test.mjs.

function toBytes(input) {
  return (input instanceof Uint8Array) ? input
    : new TextEncoder().encode(typeof input === 'string' ? input : String(input));
}

// ---------- XXH32 ----------
const P32_1 = 2654435761, P32_2 = 2246822519, P32_3 = 3266489917, P32_4 = 668265263, P32_5 = 374761393;
function rotl32(x, r) { return (x << r) | (x >>> (32 - r)); }
function round32(acc, val) {
  acc = (acc + Math.imul(val, P32_2)) | 0;
  acc = rotl32(acc, 13);
  acc = Math.imul(acc, P32_1);
  return acc | 0;
}

export function xxh32(input, seed = 0) {
  const data = toBytes(input);
  const len = data.length;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  seed = seed | 0;
  let h;
  let i = 0;

  if (len >= 16) {
    let v1 = (seed + P32_1 + P32_2) | 0;
    let v2 = (seed + P32_2) | 0;
    let v3 = (seed) | 0;
    let v4 = (seed - P32_1) | 0;
    const limit = len - 16;
    for (; i <= limit; i += 16) {
      v1 = round32(v1, dv.getUint32(i, true));
      v2 = round32(v2, dv.getUint32(i + 4, true));
      v3 = round32(v3, dv.getUint32(i + 8, true));
      v4 = round32(v4, dv.getUint32(i + 12, true));
    }
    h = (rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18)) | 0;
  } else {
    h = (seed + P32_5) | 0;
  }

  h = (h + len) | 0;

  while (i + 4 <= len) {
    h = (h + Math.imul(dv.getUint32(i, true), P32_3)) | 0;
    h = Math.imul(rotl32(h, 17), P32_4);
    i += 4;
  }
  while (i < len) {
    h = (h + Math.imul(data[i], P32_5)) | 0;
    h = Math.imul(rotl32(h, 11), P32_1);
    i++;
  }

  h ^= h >>> 15;
  h = Math.imul(h, P32_2);
  h ^= h >>> 13;
  h = Math.imul(h, P32_3);
  h ^= h >>> 16;

  return (h >>> 0).toString(16).padStart(8, '0');
}

// ---------- XXH64 ----------
const MASK64 = (1n << 64n) - 1n;
const P64_1 = 11400714785074694791n, P64_2 = 14029467366897019727n, P64_3 = 1609587929392839161n,
      P64_4 = 9650029242287828579n, P64_5 = 2870177450012600261n;
const m64 = (x) => x & MASK64;
function rotl64(x, r) { return m64((x << r) | (x >> (64n - r))); }
function round64(acc, val) {
  acc = m64(acc + m64(val * P64_2));
  acc = rotl64(acc, 31n);
  return m64(acc * P64_1);
}
function mergeRound64(acc, val) {
  val = round64(0n, val);
  acc = acc ^ val;
  acc = m64(acc * P64_1);
  return m64(acc + P64_4);
}

export function xxh64(input, seed = 0) {
  const data = toBytes(input);
  const len = data.length;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const seed64 = m64(BigInt(seed >>> 0));
  let h;
  let i = 0;

  if (len >= 32) {
    let v1 = m64(seed64 + P64_1 + P64_2);
    let v2 = m64(seed64 + P64_2);
    let v3 = m64(seed64);
    let v4 = m64(seed64 - P64_1);
    const limit = len - 32;
    for (; i <= limit; i += 32) {
      v1 = round64(v1, dv.getBigUint64(i, true));
      v2 = round64(v2, dv.getBigUint64(i + 8, true));
      v3 = round64(v3, dv.getBigUint64(i + 16, true));
      v4 = round64(v4, dv.getBigUint64(i + 24, true));
    }
    h = m64(rotl64(v1, 1n) + rotl64(v2, 7n) + rotl64(v3, 12n) + rotl64(v4, 18n));
    h = mergeRound64(h, v1);
    h = mergeRound64(h, v2);
    h = mergeRound64(h, v3);
    h = mergeRound64(h, v4);
  } else {
    h = m64(seed64 + P64_5);
  }

  h = m64(h + BigInt(len));

  while (i + 8 <= len) {
    const k1 = round64(0n, dv.getBigUint64(i, true));
    h = m64(h ^ k1);
    h = m64(rotl64(h, 27n) * P64_1 + P64_4);
    i += 8;
  }
  if (i + 4 <= len) {
    h = m64(h ^ m64(BigInt(dv.getUint32(i, true)) * P64_1));
    h = m64(rotl64(h, 23n) * P64_2 + P64_3);
    i += 4;
  }
  while (i < len) {
    h = m64(h ^ m64(BigInt(data[i]) * P64_5));
    h = m64(rotl64(h, 11n) * P64_1);
    i++;
  }

  h = m64(h ^ (h >> 33n));
  h = m64(h * P64_2);
  h = m64(h ^ (h >> 29n));
  h = m64(h * P64_3);
  h = m64(h ^ (h >> 32n));

  return h.toString(16).padStart(16, '0');
}
