// `openssl enc` compatible password encryption.
//
//   blob = "Salted__" || salt(8) || ciphertext        (-nosalt data: ciphertext only)
//   key || iv = EVP_BytesToKey(md, password, salt, count 1)      (default)
//             = PBKDF2-HMAC-md(password, salt, iter, keyLen+ivLen)   (-pbkdf2 / -iter)
//   CBC / ECB use PKCS#7 padding, CTR none (128-bit big-endian counter).
// -md default is sha256 (OpenSSL 1.1.0+); -iter default 10000. -a output is
// Base64 in 64-column lines, -a -A one line.
//
// Verified against OpenSSL 3.6 both ways (tests/opensslEnc.test.mjs).

import { cbc, ctr, ecb } from '@noble/ciphers/aes.js';
import { md5 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { evpBytesToKey } from '../kdf/evpBytesToKey.js';
import { hexToBytesStrict, base64ToBytesStrict, dataUrlToBytes } from './paramBytes.js';
import { tripleDes, blowfish } from '../cipher/blockciphers/legacy.js';
import { pkcs7Pad, pkcs7Unpad, cbcEncrypt, cbcDecrypt, ecbEncrypt, ecbDecrypt } from '../cipher/blockciphers/_modes.js';
import { rc4Bytes } from '../cipher/rc4Encrypt.js';

// [key bytes, IV bytes, mode, block cipher (legacy ciphers; AES by default)]
const CIPHERS = {
  'aes-128-cbc': [16, 16, 'cbc'], 'aes-192-cbc': [24, 16, 'cbc'], 'aes-256-cbc': [32, 16, 'cbc'],
  'aes-128-ctr': [16, 16, 'ctr'], 'aes-192-ctr': [24, 16, 'ctr'], 'aes-256-ctr': [32, 16, 'ctr'],
  'aes-128-ecb': [16, 0, 'ecb'], 'aes-192-ecb': [24, 0, 'ecb'], 'aes-256-ecb': [32, 0, 'ecb'],
  // legacy provider ciphers (openssl -provider legacy): 3DES, Blowfish (128-bit key), RC4
  'des-ede3-cbc': [24, 8, 'cbc', tripleDes], 'des-ede3': [24, 0, 'ecb', tripleDes],
  'bf-cbc': [16, 8, 'cbc', blowfish], 'bf-ecb': [16, 0, 'ecb', blowfish],
  'rc4': [16, 0, 'rc4'],
};
const SALTED = new TextEncoder().encode('Salted__');
const utf8 = (s) => new TextEncoder().encode(String(s ?? ''));
const isOn = (v) => v === true || v === 'true' || v === 1 || v === '1';

function cipherSpec(name) {
  const c = CIPHERS[String(name || 'aes-256-cbc').toLowerCase()];
  if (!c) throw new Error(`Unknown cipher "${name}" (use ${Object.keys(CIPHERS).join(', ')})`);
  return c;
}

function deriveKeyIv(password, salt, keyLen, ivLen, digest, usePbkdf2, iter) {
  const md = String(digest || 'sha256').toLowerCase();
  if (md !== 'md5' && md !== 'sha256') throw new Error(`Unknown digest "${digest}" (use md5 or sha256)`);
  const hash = md === 'md5' ? md5 : sha256;
  const pw = utf8(password);
  if (isOn(usePbkdf2)) {
    const n = iter === '' || iter == null ? 10000 : Number(iter);
    if (!Number.isInteger(n) || n < 1) throw new Error(`Iterations must be a positive whole number, got ${iter}`);
    const dk = pbkdf2(hash, pw, salt, { c: n, dkLen: keyLen + ivLen });
    return { key: dk.slice(0, keyLen), iv: dk.slice(keyLen) };
  }
  return evpBytesToKey(pw, salt, keyLen, ivLen, 1, hash);
}

function makeCipher(mode, key, iv, block) {
  if (mode === 'rc4') return { encrypt: (d) => rc4Bytes(key, d), decrypt: (d) => rc4Bytes(key, d) };
  if (block) {
    // 64-bit block ciphers (PKCS#7, as openssl enc)
    const ctx = block.createKey(key);
    const bs = block.blockSize;
    return {
      encrypt: (d) => (mode === 'cbc' ? cbcEncrypt(block, ctx, pkcs7Pad(d, bs), iv) : ecbEncrypt(block, ctx, pkcs7Pad(d, bs))),
      decrypt: (d) => pkcs7Unpad(mode === 'cbc' ? cbcDecrypt(block, ctx, d, iv) : ecbDecrypt(block, ctx, d), bs),
    };
  }
  if (mode === 'cbc') return cbc(key, iv);
  if (mode === 'ctr') return ctr(key, iv);
  return ecb(key);
}

function toB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function inputBytes(input) {
  if (input instanceof Uint8Array) return input;
  // plaintext strings: UTF-8 (the pipeline's Latin-1 bridge encodes back to the original bytes)
  return utf8(input);
}

/** openssl enc -e. Returns Base64 (-a / -a -A), hex, or raw bytes. */
export function opensslEncEncrypt(input, password, cipher = 'aes-256-cbc', digest = 'sha256', usePbkdf2 = false, iter = 10000, saltHex = '', outFormat = 'base64') {
  if (password === undefined || password === null || String(password) === '') throw new Error('Password is required');
  const [keyLen, ivLen, mode, block] = cipherSpec(cipher);
  let salt;
  if (saltHex !== undefined && saltHex !== null && String(saltHex).trim() !== '') {
    salt = hexToBytesStrict(String(saltHex).trim(), 'Salt');
    if (salt.length !== 8) throw new Error(`Salt must be 8 bytes (16 hex digits), got ${salt.length}`);
  } else {
    salt = new Uint8Array(8);
    globalThis.crypto.getRandomValues(salt);
  }
  const { key, iv } = deriveKeyIv(password, salt, keyLen, ivLen, digest, usePbkdf2, iter);
  const ct = makeCipher(mode, key, iv, block).encrypt(inputBytes(input));
  const blob = new Uint8Array(16 + ct.length);
  blob.set(SALTED, 0); blob.set(salt, 8); blob.set(ct, 16);
  switch (String(outFormat || 'base64').toLowerCase()) {
    case 'base64': return (toB64(blob).match(/.{1,64}/g) || ['']).join('\n');
    case 'base64-line': return toB64(blob);
    case 'hex': return toHex(blob);
    case 'raw': return blob;
    default: throw new Error(`Unknown output format "${outFormat}" (use base64, base64-line, hex or raw)`);
  }
}

function readBlob(input, fmt) {
  const f = String(fmt || 'auto').toLowerCase();
  if (input instanceof Uint8Array) {
    if (f === 'raw' || f === 'auto') return input;
    input = new TextDecoder().decode(input);
  }
  const s = String(input ?? '');
  const t = s.trim();
  if (f === 'base64') return base64ToBytesStrict(t, 'Input');
  if (f === 'hex') return hexToBytesStrict(t, 'Input');
  if (f === 'raw') return Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
  if (f !== 'auto') throw new Error(`Unknown input format "${fmt}" (use auto, base64, hex or raw)`);
  if (/^data:[^,]*,/.test(t)) return dataUrlToBytes(t, 'Input');
  if (s.startsWith('Salted__')) return Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
  if (/^[0-9a-fA-F\s]+$/.test(t) && t.replace(/\s+/g, '').length % 2 === 0 && !/^U2FsdGVkX1/.test(t)) return hexToBytesStrict(t, 'Input');
  return base64ToBytesStrict(t, 'Input');
}

/** openssl enc -d. Input: "Salted__" blob (or -nosalt ciphertext) as Base64, hex or bytes. */
export function opensslEncDecrypt(input, password, cipher = 'aes-256-cbc', digest = 'sha256', usePbkdf2 = false, iter = 10000, inFormat = 'auto', plainFormat = 'auto', saltHex = '') {
  if (password === undefined || password === null || String(password) === '') throw new Error('Password is required');
  const [keyLen, ivLen, mode, block] = cipherSpec(cipher);
  const blob = readBlob(input, inFormat);
  if (!blob.length) throw new Error('No ciphertext');
  let salt = new Uint8Array(0);
  let ct = blob;
  if (blob.length >= 16 && SALTED.every((b, i) => blob[i] === b)) { salt = blob.slice(8, 16); ct = blob.slice(16); }
  else if (saltHex !== undefined && saltHex !== null && String(saltHex).trim() !== '') {
    // headerless data (openssl 3 -S writes no Salted__ header)
    salt = hexToBytesStrict(String(saltHex).trim(), 'Salt');
    if (salt.length !== 8) throw new Error(`Salt must be 8 bytes (16 hex digits), got ${salt.length}`);
  }
  const bs = block ? block.blockSize : 16;
  if ((mode === 'cbc' || mode === 'ecb') && (ct.length === 0 || ct.length % bs)) throw new Error(`Ciphertext length ${ct.length} is not a multiple of ${bs} (wrong cipher or truncated data)`);
  const { key, iv } = deriveKeyIv(password, salt, keyLen, ivLen, digest, usePbkdf2, iter);
  let pt;
  try { pt = makeCipher(mode, key, iv, block).decrypt(ct); } catch { throw new Error('bad decrypt: wrong password, cipher, digest or KDF settings'); }
  switch (String(plainFormat || 'auto').toLowerCase()) {
    case 'auto': try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pt); } catch { return pt; }
    case 'text': return new TextDecoder('utf-8', { ignoreBOM: true }).decode(pt);
    case 'hex': return toHex(pt);
    case 'base64': return toB64(pt);
    case 'raw': return pt;
    default: throw new Error(`Unknown output format "${plainFormat}" (use auto, text, hex, base64 or raw)`);
  }
}
