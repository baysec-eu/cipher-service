// DES, Triple-DES and Blowfish as block-cipher objects for _modes.js
// (ECB / CBC / CTR, PKCS#7 or no padding). The DES rounds come from crypto-js
// (vetted), Blowfish from blowfishFixed.js (shared with bcrypt_pbkdf); both
// are checked against openssl in tests/symmetric.test.mjs.

import CryptoJS from 'crypto-js';
import { BlowfishCipher } from '../blowfishFixed.js';

function bytesToWords(u8) {
  const words = [];
  for (let i = 0; i < u8.length; i++) words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
  return CryptoJS.lib.WordArray.create(words, u8.length);
}

// One 8-byte block through a crypto-js cipher object (encryptBlock / decryptBlock work in place on words).
function cryptoJsBlock(cipher, data, off, dir) {
  const w = [
    ((data[off] << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3]) | 0,
    ((data[off + 4] << 24) | (data[off + 5] << 16) | (data[off + 6] << 8) | data[off + 7]) | 0,
  ];
  if (dir === 'enc') cipher.encryptBlock(w, 0); else cipher.decryptBlock(w, 0);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = (w[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  return out;
}

export const des = {
  name: 'DES',
  blockSize: 8,
  keySizes: [8],
  createKey: (key) => CryptoJS.algo.DES.createEncryptor(bytesToWords(key), { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }),
  encryptBlock: (ctx, data, off) => cryptoJsBlock(ctx, data, off, 'enc'),
  decryptBlock: (ctx, data, off) => cryptoJsBlock(ctx, data, off, 'dec'),
};

// 3DES EDE: 24-byte key (K1 K2 K3) or 16-byte two-key form (K3 = K1).
export const tripleDes = {
  name: '3DES',
  blockSize: 8,
  keySizes: [16, 24],
  createKey: (key) => {
    const k = key.length === 16 ? Uint8Array.from([...key, ...key.subarray(0, 8)]) : key;
    return CryptoJS.algo.TripleDES.createEncryptor(bytesToWords(k), { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding });
  },
  encryptBlock: (ctx, data, off) => cryptoJsBlock(ctx, data, off, 'enc'),
  decryptBlock: (ctx, data, off) => cryptoJsBlock(ctx, data, off, 'dec'),
};

function bfBlock(ctx, data, off, dir) {
  const l = (data[off] << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3];
  const r = (data[off + 4] << 24) | (data[off + 5] << 16) | (data[off + 6] << 8) | data[off + 7];
  const [a, b] = dir === 'enc' ? ctx.encryptBlock(l, r) : ctx.decryptBlock(l, r);
  return Uint8Array.of(a >>> 24, (a >>> 16) & 0xff, (a >>> 8) & 0xff, a & 0xff, b >>> 24, (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff);
}

export const blowfish = {
  name: 'Blowfish',
  blockSize: 8,
  keySizes: { min: 1, max: 56 },
  createKey: (key) => new BlowfishCipher(key),
  encryptBlock: (ctx, data, off) => bfBlock(ctx, data, off, 'enc'),
  decryptBlock: (ctx, data, off) => bfBlock(ctx, data, off, 'dec'),
};
