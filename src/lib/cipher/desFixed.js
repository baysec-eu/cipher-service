// DES / Triple-DES implementation.
//
// The block primitive is provided by crypto-js (a vetted, test-vector-verified
// implementation). A previous hand-rolled version truncated 64-bit blocks to
// 32 bits in JavaScript and was not a correct (or even invertible) DES. The
// public API (DESCipher/TripleDESCipher classes and the desEncrypt/desDecrypt/
// tripleDesEncrypt/tripleDesDecrypt functions) is preserved so existing callers
// keep working.

import CryptoJS from 'crypto-js';

function bytesToWordArray(u8) {
  const words = [];
  for (let i = 0; i < u8.length; i++) {
    words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
  }
  return CryptoJS.lib.WordArray.create(words, u8.length);
}

function wordArrayToBytes(wa) {
  const { words, sigBytes } = wa;
  const u8 = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i++) {
    u8[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return u8;
}

function toKeyBytes(key, size) {
  let bytes;
  if (key instanceof Uint8Array) bytes = key;
  else if (typeof key === 'string') bytes = new TextEncoder().encode(key);
  else bytes = new Uint8Array(key);
  // Pad with zeros / truncate to the required key size.
  const out = new Uint8Array(size);
  out.set(bytes.slice(0, size));
  return out;
}

function toDataBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return new Uint8Array(data);
}

function formatBytes(bytes, outputFormat) {
  switch (outputFormat) {
    case 'base64':
      return btoa(Array.from({ length: Math.ceil(bytes.length / 0x8000) }, (_, k) => String.fromCharCode.apply(null, bytes.subarray(k * 0x8000, (k + 1) * 0x8000))).join(''));
    case 'bytes':
      return bytes;
    case 'hex':
    default:
      return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }
}

function parseBytes(data, inputFormat) {
  if (data instanceof Uint8Array) return data;
  switch (inputFormat) {
    case 'base64': {
      const bin = atob(data);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }
    case 'bytes':
      return new Uint8Array(data);
    case 'hex':
    default:
      if (data.length % 2 !== 0) throw new Error('Invalid hex string length');
      return new Uint8Array(data.match(/.{2}/g).map(b => parseInt(b, 16)));
  }
}

// --- block-cipher classes (ECB NoPadding single block via crypto-js) ---
export class DESCipher {
  constructor(key) {
    this.keyWA = bytesToWordArray(toKeyBytes(key, 8));
  }

  encryptBlock(block) {
    const enc = CryptoJS.DES.encrypt(bytesToWordArray(new Uint8Array(block)), this.keyWA, {
      mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding
    });
    return wordArrayToBytes(enc.ciphertext);
  }

  decryptBlock(block) {
    const dec = CryptoJS.DES.decrypt(
      CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWordArray(new Uint8Array(block)) }),
      this.keyWA,
      { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
    );
    return wordArrayToBytes(dec);
  }
}

export class TripleDESCipher {
  constructor(key) {
    // crypto-js TripleDES uses a 24-byte key; expand a 16-byte 2-key form.
    let bytes;
    if (key instanceof Uint8Array) bytes = key;
    else if (typeof key === 'string') bytes = new TextEncoder().encode(key);
    else bytes = new Uint8Array(key);

    const k = new Uint8Array(24);
    if (bytes.length >= 24) {
      k.set(bytes.slice(0, 24));
    } else if (bytes.length >= 16) {
      k.set(bytes.slice(0, 16));
      k.set(bytes.slice(0, 8), 16); // K3 = K1
    } else {
      const base = toKeyBytes(bytes, 8);
      k.set(base, 0); k.set(base, 8); k.set(base, 16);
    }
    this.keyWA = bytesToWordArray(k);
  }

  encryptBlock(block) {
    const enc = CryptoJS.TripleDES.encrypt(bytesToWordArray(new Uint8Array(block)), this.keyWA, {
      mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding
    });
    return wordArrayToBytes(enc.ciphertext);
  }

  decryptBlock(block) {
    const dec = CryptoJS.TripleDES.decrypt(
      CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWordArray(new Uint8Array(block)) }),
      this.keyWA,
      { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
    );
    return wordArrayToBytes(dec);
  }
}

// --- string/byte level functions (ECB + PKCS7) ---
export function desEncrypt(plaintext, key, options = {}) {
  const { outputFormat = 'hex' } = options;
  const keyWA = bytesToWordArray(toKeyBytes(key, 8));
  const enc = CryptoJS.DES.encrypt(bytesToWordArray(toDataBytes(plaintext)), keyWA, {
    mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7
  });
  return formatBytes(wordArrayToBytes(enc.ciphertext), outputFormat);
}

export function desDecrypt(ciphertext, key, options = {}) {
  const { inputFormat = 'hex' } = options;
  const keyWA = bytesToWordArray(toKeyBytes(key, 8));
  const ctBytes = parseBytes(ciphertext, inputFormat);
  const dec = CryptoJS.DES.decrypt(
    CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWordArray(ctBytes) }),
    keyWA,
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 }
  );
  return new TextDecoder().decode(wordArrayToBytes(dec));
}

export function tripleDesEncrypt(plaintext, key, options = {}) {
  const { outputFormat = 'hex' } = options;
  const cipher = new TripleDESCipher(key);
  const enc = CryptoJS.TripleDES.encrypt(bytesToWordArray(toDataBytes(plaintext)), cipher.keyWA, {
    mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7
  });
  return formatBytes(wordArrayToBytes(enc.ciphertext), outputFormat);
}

export function tripleDesDecrypt(ciphertext, key, options = {}) {
  const { inputFormat = 'hex' } = options;
  const cipher = new TripleDESCipher(key);
  const ctBytes = parseBytes(ciphertext, inputFormat);
  const dec = CryptoJS.TripleDES.decrypt(
    CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWordArray(ctBytes) }),
    cipher.keyWA,
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 }
  );
  return new TextDecoder().decode(wordArrayToBytes(dec));
}

// Operation metadata (used by the encoder system UI).
export const desEncryptOperation = {
  id: 'des_encrypt',
  name: 'DES Encrypt',
  type: 'cipher',
  description: 'Encrypt using DES (Data Encryption Standard)',
  params: [
    { name: 'key', type: 'string', default: 'secretke', description: 'Encryption key (8 bytes)' },
    { name: 'outputFormat', type: 'select', options: ['hex', 'base64'], default: 'hex', description: 'Output format' }
  ],
  operation: (input, params) => desEncrypt(input, params.key, params)
};

export const desDecryptOperation = {
  id: 'des_decrypt',
  name: 'DES Decrypt',
  type: 'cipher',
  description: 'Decrypt DES encrypted data',
  params: [
    { name: 'key', type: 'string', default: 'secretke', description: 'Decryption key' },
    { name: 'inputFormat', type: 'select', options: ['hex', 'base64'], default: 'hex', description: 'Input format' }
  ],
  operation: (input, params) => desDecrypt(input, params.key, params)
};

export const tripleDesEncryptOperation = {
  id: 'tripledes_encrypt',
  name: '3DES Encrypt',
  type: 'cipher',
  description: 'Encrypt using Triple DES (3DES)',
  params: [
    { name: 'key', type: 'string', default: 'secretkeysecretkeysecretk', description: 'Encryption key (16 or 24 bytes)' },
    { name: 'outputFormat', type: 'select', options: ['hex', 'base64'], default: 'hex', description: 'Output format' }
  ],
  operation: (input, params) => tripleDesEncrypt(input, params.key, params)
};

export const tripleDesDecryptOperation = {
  id: 'tripledes_decrypt',
  name: '3DES Decrypt',
  type: 'cipher',
  description: 'Decrypt Triple DES encrypted data',
  params: [
    { name: 'key', type: 'string', default: 'secretkeysecretkeysecretk', description: 'Decryption key' },
    { name: 'inputFormat', type: 'select', options: ['hex', 'base64'], default: 'hex', description: 'Input format' }
  ],
  operation: (input, params) => tripleDesDecrypt(input, params.key, params)
};
