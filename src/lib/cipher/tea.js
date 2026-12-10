// TEA / XTEA / XXTEA legacy block ciphers (from scratch).
//
// All three operate on 32-bit words with modular 2^32 arithmetic and the
// golden-ratio delta 0x9E3779B9. Bytes are packed into words using the chosen
// endianness (big-endian is the convention of the Go x/crypto and Crypto++
// reference implementations, so it is the default and matches their vectors).
//
// Verified against published / reference-generated known-answer vectors
// (see tests/malware_formats.test.mjs):
//   TEA  32 cycles, key=0, pt=0                 -> 41ea3a0a94baa940   (Crypto++)
//   XTEA 32 cycles, key=000102..0f, pt=4142..48 -> 497df3d072612cb5   (Go x/crypto)
//   XXTEA reference btea() (Wheeler/Needham)    -> matches reference C
//
// Browser-safe: pure arithmetic, no Node APIs.

const DELTA = 0x9e3779b9;

// ---- byte / word / format helpers -----------------------------------------

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) throw new Error('Hex input must have an even number of digits');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function utf8ToBytes(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(str));
  return new Uint8Array(Array.from(unescape(encodeURIComponent(String(str)))).map(c => c.charCodeAt(0)));
}

function bytesToUtf8(bytes) {
  if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  try { return decodeURIComponent(escape(s)); } catch { return s; }
}

function base64ToBytes(b64) {
  const bin = atob(String(b64 || '').replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function decodeInput(input, format) {
  switch (format) {
    case 'utf8': return utf8ToBytes(input);
    case 'base64': return base64ToBytes(input);
    case 'hex':
    default: return hexToBytes(input);
  }
}

function encodeOutput(bytes, format) {
  switch (format) {
    case 'utf8': return bytesToUtf8(bytes);
    case 'base64': return bytesToBase64(bytes);
    case 'hex':
    default: return bytesToHex(bytes);
  }
}

// Pack bytes into 32-bit words (zero-padding the final partial word).
function bytesToWords(bytes, endian) {
  const n = Math.ceil(bytes.length / 4);
  const words = new Array(n).fill(0);
  for (let i = 0; i < bytes.length; i++) {
    const w = i >>> 2;
    const shift = endian === 'little' ? (i & 3) * 8 : (3 - (i & 3)) * 8;
    words[w] = (words[w] | (bytes[i] << shift)) >>> 0;
  }
  return words;
}

function wordsToBytes(words, endian, length) {
  const total = length != null ? length : words.length * 4;
  const out = new Uint8Array(total);
  for (let i = 0; i < total; i++) {
    const w = words[i >>> 2] >>> 0;
    const shift = endian === 'little' ? (i & 3) * 8 : (3 - (i & 3)) * 8;
    out[i] = (w >>> shift) & 0xff;
  }
  return out;
}

function parseKey(keyHex, endian) {
  // hex text, or bytes already read per the Key format select
  const bytes = keyHex instanceof Uint8Array ? keyHex : hexToBytes(keyHex);
  if (bytes.length !== 16) {
    throw new Error(`TEA key must be exactly 128 bits (32 hex digits), got ${bytes.length} bytes`);
  }
  return bytesToWords(bytes, endian);
}

const add32 = (a, b) => (a + b) >>> 0;

// ---- TEA -------------------------------------------------------------------

function teaEncryptBlock(v0, v1, k, rounds) {
  let sum = 0;
  for (let i = 0; i < rounds; i++) {
    sum = add32(sum, DELTA);
    v0 = add32(v0, (add32((v1 << 4) >>> 0, k[0]) ^ add32(v1, sum) ^ add32(v1 >>> 5, k[1])));
    v1 = add32(v1, (add32((v0 << 4) >>> 0, k[2]) ^ add32(v0, sum) ^ add32(v0 >>> 5, k[3])));
  }
  return [v0, v1];
}

function teaDecryptBlock(v0, v1, k, rounds) {
  let sum = (DELTA * rounds) >>> 0;
  for (let i = 0; i < rounds; i++) {
    v1 = (v1 - (add32((v0 << 4) >>> 0, k[2]) ^ add32(v0, sum) ^ add32(v0 >>> 5, k[3]))) >>> 0;
    v0 = (v0 - (add32((v1 << 4) >>> 0, k[0]) ^ add32(v1, sum) ^ add32(v1 >>> 5, k[1]))) >>> 0;
    sum = (sum - DELTA) >>> 0;
  }
  return [v0, v1];
}

// ---- XTEA ------------------------------------------------------------------

function xteaEncryptBlock(v0, v1, k, rounds) {
  let sum = 0;
  for (let i = 0; i < rounds; i++) {
    v0 = add32(v0, (add32((((v1 << 4) >>> 0) ^ (v1 >>> 5)) >>> 0, v1) ^ add32(sum, k[sum & 3])));
    sum = add32(sum, DELTA);
    v1 = add32(v1, (add32((((v0 << 4) >>> 0) ^ (v0 >>> 5)) >>> 0, v0) ^ add32(sum, k[(sum >>> 11) & 3])));
  }
  return [v0, v1];
}

function xteaDecryptBlock(v0, v1, k, rounds) {
  let sum = (DELTA * rounds) >>> 0;
  for (let i = 0; i < rounds; i++) {
    v1 = (v1 - (add32((((v0 << 4) >>> 0) ^ (v0 >>> 5)) >>> 0, v0) ^ add32(sum, k[(sum >>> 11) & 3]))) >>> 0;
    sum = (sum - DELTA) >>> 0;
    v0 = (v0 - (add32((((v1 << 4) >>> 0) ^ (v1 >>> 5)) >>> 0, v1) ^ add32(sum, k[sum & 3]))) >>> 0;
  }
  return [v0, v1];
}

// ---- XXTEA (Corrected Block TEA, operates on the whole word array) ---------

function xxteaMx(sum, y, z, p, e, k) {
  const left = ((z >>> 5) ^ ((y << 2) >>> 0)) >>> 0;
  const right = ((y >>> 3) ^ ((z << 4) >>> 0)) >>> 0;
  const a = (left + right) >>> 0;
  const b = (((sum ^ y) >>> 0) + ((k[(p & 3) ^ e] ^ z) >>> 0)) >>> 0;
  return (a ^ b) >>> 0;
}

function xxteaEncryptWords(words, k, roundsOverride) {
  const n = words.length;
  if (n < 2) throw new Error('XXTEA needs at least 2 words (8 bytes) of data');
  const rounds = roundsOverride > 0 ? roundsOverride : (6 + Math.floor(52 / n));
  let sum = 0;
  let z = words[n - 1];
  let y;
  for (let q = 0; q < rounds; q++) {
    sum = add32(sum, DELTA);
    const e = (sum >>> 2) & 3;
    let p;
    for (p = 0; p < n - 1; p++) {
      y = words[p + 1];
      z = words[p] = add32(words[p], xxteaMx(sum, y, z, p, e, k));
    }
    y = words[0];
    z = words[n - 1] = add32(words[n - 1], xxteaMx(sum, y, z, n - 1, e, k));
  }
  return words;
}

function xxteaDecryptWords(words, k, roundsOverride) {
  const n = words.length;
  if (n < 2) throw new Error('XXTEA needs at least 2 words (8 bytes) of data');
  const rounds = roundsOverride > 0 ? roundsOverride : (6 + Math.floor(52 / n));
  let sum = (DELTA * rounds) >>> 0;
  let y = words[0];
  let z;
  for (let q = 0; q < rounds; q++) {
    const e = (sum >>> 2) & 3;
    let p;
    for (p = n - 1; p > 0; p--) {
      z = words[p - 1];
      y = words[p] = (words[p] - xxteaMx(sum, y, z, p, e, k)) >>> 0;
    }
    z = words[n - 1];
    y = words[0] = (words[0] - xxteaMx(sum, y, z, 0, e, k)) >>> 0;
    sum = (sum - DELTA) >>> 0;
  }
  return words;
}

// ---- public operations (input=plaintext/ciphertext, key=hex) ---------------
//
// Ciphertext is always hex. Plaintext side uses teaFormat (hex|utf8|base64).
// Plaintext is zero-padded up to the block/word boundary before encryption.

function normRounds(rounds, dflt) {
  const r = parseInt(rounds, 10);
  return Number.isFinite(r) && r > 0 ? r : dflt;
}
function normEndian(endian) {
  return endian === 'little' ? 'little' : 'big';
}
function normFormat(format) {
  return format === 'utf8' || format === 'base64' ? format : 'hex';
}

export function teaEncrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 32);
  const k = parseKey(teaKey, endian);
  const words = bytesToWords(decodeInput(input, normFormat(teaFormat)), endian);
  if (words.length % 2 !== 0) words.push(0);
  const out = [];
  for (let i = 0; i < words.length; i += 2) {
    const [a, b] = teaEncryptBlock(words[i], words[i + 1], k, rounds);
    out.push(a, b);
  }
  return bytesToHex(wordsToBytes(out, endian));
}

export function teaDecrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 32);
  const k = parseKey(teaKey, endian);
  const words = bytesToWords(hexToBytes(input), endian);
  const out = [];
  for (let i = 0; i < words.length; i += 2) {
    const [a, b] = teaDecryptBlock(words[i], words[i + 1] || 0, k, rounds);
    out.push(a, b);
  }
  return encodeOutput(wordsToBytes(out, endian), normFormat(teaFormat));
}

export function xteaEncrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 32);
  const k = parseKey(teaKey, endian);
  const words = bytesToWords(decodeInput(input, normFormat(teaFormat)), endian);
  if (words.length % 2 !== 0) words.push(0);
  const out = [];
  for (let i = 0; i < words.length; i += 2) {
    const [a, b] = xteaEncryptBlock(words[i], words[i + 1], k, rounds);
    out.push(a, b);
  }
  return bytesToHex(wordsToBytes(out, endian));
}

export function xteaDecrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 32);
  const k = parseKey(teaKey, endian);
  const words = bytesToWords(hexToBytes(input), endian);
  const out = [];
  for (let i = 0; i < words.length; i += 2) {
    const [a, b] = xteaDecryptBlock(words[i], words[i + 1] || 0, k, rounds);
    out.push(a, b);
  }
  return encodeOutput(wordsToBytes(out, endian), normFormat(teaFormat));
}

export function xxteaEncrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 0); // 0 = auto (6 + 52/n)
  const k = parseKey(teaKey, endian);
  let words = bytesToWords(decodeInput(input, normFormat(teaFormat)), endian);
  while (words.length < 2) words.push(0);
  words = xxteaEncryptWords(words.slice(), k, rounds);
  return bytesToHex(wordsToBytes(words, endian));
}

export function xxteaDecrypt(input, teaKey, teaRounds, teaEndian, teaFormat) {
  const endian = normEndian(teaEndian);
  const rounds = normRounds(teaRounds, 0);
  const k = parseKey(teaKey, endian);
  let words = bytesToWords(hexToBytes(input), endian);
  while (words.length < 2) words.push(0);
  words = xxteaDecryptWords(words.slice(), k, rounds);
  return encodeOutput(wordsToBytes(words, endian), normFormat(teaFormat));
}
