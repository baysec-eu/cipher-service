// OpenSSL EVP_BytesToKey - the MD5-based KDF that `openssl enc` uses to turn a
// password (+ optional 8-byte salt) into a key and IV.
//
//   D_1 = MD5(password || salt)
//   D_i = MD5(D_{i-1} || password || salt)            (count==1; default)
//   when count > 1 the per-block hash is applied count times
//   key = (D_1 || D_2 || ...)[0:keyLen], iv = next ivLen bytes
//
// Also the `openssl enc -pbkdf2` derivation: key || iv = PBKDF2-HMAC-SHA256(
// password, salt, iter (default 10000), keyLen + ivLen), and EVP_BytesToKey
// with SHA-256 (the -md default since OpenSSL 1.1.0).
// The salt may be an openssl-encrypted blob ("Salted__" + 8-byte salt + ...):
// its salt is used.
//
// From scratch (@noble/hashes MD5 on raw bytes). Browser-safe.
//
// Verified against openssl-generated key/iv (see tests/malware_formats.test.mjs,
// tests/kdfVectors.test.mjs).

import { md5 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { toBytes } from '../crypto/paramBytes.js';

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) throw new Error('Salt hex must have an even number of digits');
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

function concat(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

// Core: returns { key, iv } as Uint8Array.
export function evpBytesToKey(passwordBytes, saltBytes, keyLen, ivLen, count, hashFn = md5) {
  const needed = keyLen + ivLen;
  let d = new Uint8Array(0);
  const chunks = [];
  let total = 0;
  while (total < needed) {
    // D_i = MD5(D_{i-1} || password || salt), hashed `count` times
    let block = hashFn(concat(d, passwordBytes, saltBytes));
    for (let i = 1; i < count; i++) block = hashFn(block);
    d = block;
    chunks.push(block);
    total += block.length;
  }
  const all = concat(...chunks);
  return { key: all.slice(0, keyLen), iv: all.slice(keyLen, keyLen + ivLen) };
}

const SALTED = [0x53, 0x61, 0x6c, 0x74, 0x65, 0x64, 0x5f, 0x5f]; // "Salted__"

/** Salt of an openssl-encrypted blob ("Salted__" + 8 bytes + ...), or null. */
export function saltFromSaltedHeader(bytes) {
  if (!bytes || bytes.length < 16) return null;
  for (let i = 0; i < 8; i++) if (bytes[i] !== SALTED[i]) return null;
  return bytes.slice(8, 16);
}

// Public op. input = password (plain text).
//   evpSaltFormat  hex (default, as before) | text | base64 | file
//   evpKdf         md5 (EVP_BytesToKey MD5, default) | sha256 (EVP_BytesToKey
//                  SHA-256) | pbkdf2 (PBKDF2-HMAC-SHA256, openssl enc -pbkdf2)
//   evpPbkdf2Iter  PBKDF2 iterations (openssl default 10000)
export function deriveEvpKey(input, evpSalt, evpKeyBits, evpIvBits, evpIterations, evpSaltFormat = 'hex', evpKdf = 'md5', evpPbkdf2Iter = 10000) {
  try {
    const password = utf8ToBytes(input == null ? '' : input);
    const sfmt = String(evpSaltFormat || 'hex').toLowerCase();
    let salt = !evpSalt ? new Uint8Array(0) : sfmt === 'hex' ? hexToBytes(evpSalt) : toBytes(evpSalt, sfmt, 'Salt');
    const fromBlob = saltFromSaltedHeader(salt);
    if (fromBlob) salt = fromBlob;
    if (salt.length !== 0 && salt.length !== 8) {
      return `Error: OpenSSL salt must be exactly 8 bytes (16 hex digits) or empty, got ${salt.length} bytes`;
    }
    // Empty -> default; explicit 0 key bits is an error, 0 IV bits means no IV.
    const kb = Number.isNaN(parseInt(evpKeyBits, 10)) ? 256 : parseInt(evpKeyBits, 10);
    const ib = Number.isNaN(parseInt(evpIvBits, 10)) ? 128 : parseInt(evpIvBits, 10);
    if (kb < 8) return `Error: key size must be at least 8 bits, got ${evpKeyBits}`;
    if (ib < 0) return `Error: IV size must not be negative, got ${evpIvBits}`;
    const keyLen = Math.floor(kb / 8);
    const ivLen = Math.floor(ib / 8);
    const kdf = String(evpKdf || 'md5').toLowerCase();
    let key, iv;
    if (kdf === 'pbkdf2') {
      const iter = evpPbkdf2Iter === '' || evpPbkdf2Iter == null ? 10000 : parseInt(evpPbkdf2Iter, 10);
      if (!Number.isInteger(iter) || iter < 1) return `Error: PBKDF2 iterations must be a positive whole number, got ${evpPbkdf2Iter}`;
      const dk = pbkdf2(sha256, password, salt, { c: iter, dkLen: keyLen + ivLen });
      key = dk.slice(0, keyLen); iv = dk.slice(keyLen);
    } else {
      if (kdf !== 'md5' && kdf !== 'sha256') return `Error: unknown KDF "${evpKdf}" (use md5, sha256 or pbkdf2)`;
      let count = parseInt(evpIterations, 10);
      if (!Number.isFinite(count)) count = 1;
      if (count < 1) return `Error: iterations must be at least 1, got ${evpIterations}`;
      ({ key, iv } = evpBytesToKey(password, salt, keyLen, ivLen, count, kdf === 'sha256' ? sha256 : md5));
    }
    const lines = [
      `key=${bytesToHex(key).toUpperCase()}`
    ];
    if (ivLen > 0) lines.push(`iv =${bytesToHex(iv).toUpperCase()}`);
    if (salt.length === 8) lines.push(`salt=${bytesToHex(salt).toUpperCase()}`);
    return lines.join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}
