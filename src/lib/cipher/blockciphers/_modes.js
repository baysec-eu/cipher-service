// Shared helpers for block ciphers (ECB / CBC with PKCS#7 or no padding, CTR).
// Browser-safe: no Node-only APIs. Each cipher module exposes a uniform shape:
//   { blockSize, keySizes, createKey(keyBytes) -> ctx,
//     encryptBlock(ctx, inBytes, offset) -> Uint8Array(blockSize),
//     decryptBlock(ctx, inBytes, offset) -> Uint8Array(blockSize) }

import { readField, autoReadings } from '../../crypto/paramBytes.js';

export function hexToBytes(hex) {
  if (typeof hex !== 'string') throw new Error('hex input must be a string');
  const clean = hex.replace(/\s+/g, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex string length');
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error('Invalid hex characters');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

// Key / IV bytes through the shared field reader (paramBytes.js readField).
export function parseKeyBytes(value, format, label = 'Key') {
  return readField(value, format || 'text', { label });
}

export function parseCipherText(value, format) {
  switch (format) {
    case 'base64':
      return base64ToBytes(value);
    case 'hex':
    default:
      return hexToBytes(value);
  }
}

export function formatCipherText(bytes, format) {
  switch (format) {
    case 'base64':
      return bytesToBase64(bytes);
    case 'hex':
    default:
      return bytesToHex(bytes);
  }
}

export function pkcs7Pad(data, blockSize) {
  const padLen = blockSize - (data.length % blockSize);
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}

export function pkcs7Unpad(data, blockSize) {
  if (data.length === 0 || data.length % blockSize !== 0) {
    throw new Error('Invalid padded data length');
  }
  const padLen = data[data.length - 1];
  let ok = padLen >= 1 && padLen <= blockSize;
  for (let i = data.length - padLen; ok && i < data.length; i++) if (data[i] !== padLen) ok = false;
  if (!ok) throw new Error('bad padding - wrong key, IV or mode, or the data has no PKCS#7 padding (set Padding to none)');
  return data.slice(0, data.length - padLen);
}

const keySizesOf = (cipher) => cipher.keySizes || null;

// ECB encrypt of already-padded data.
export function ecbEncrypt(cipher, ctx, data) {
  const bs = cipher.blockSize;
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += bs) {
    out.set(cipher.encryptBlock(ctx, data, i), i);
  }
  return out;
}

export function ecbDecrypt(cipher, ctx, data) {
  const bs = cipher.blockSize;
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += bs) {
    out.set(cipher.decryptBlock(ctx, data, i), i);
  }
  return out;
}

export function cbcEncrypt(cipher, ctx, data, iv) {
  const bs = cipher.blockSize;
  const out = new Uint8Array(data.length);
  let prev = iv.slice(0, bs);
  for (let i = 0; i < data.length; i += bs) {
    const block = new Uint8Array(bs);
    for (let j = 0; j < bs; j++) block[j] = data[i + j] ^ prev[j];
    const enc = cipher.encryptBlock(ctx, block, 0);
    out.set(enc, i);
    prev = enc;
  }
  return out;
}

export function cbcDecrypt(cipher, ctx, data, iv) {
  const bs = cipher.blockSize;
  const out = new Uint8Array(data.length);
  let prev = iv.slice(0, bs);
  for (let i = 0; i < data.length; i += bs) {
    const cur = data.slice(i, i + bs);
    const dec = cipher.decryptBlock(ctx, data, i);
    for (let j = 0; j < bs; j++) out[i + j] = dec[j] ^ prev[j];
    prev = cur;
  }
  return out;
}

// CTR: the IV is the initial counter block, incremented big-endian over the
// whole block (as openssl); no padding, output as long as the input.
export function ctrTransform(cipher, ctx, data, iv) {
  const bs = cipher.blockSize;
  const out = new Uint8Array(data.length);
  const ctr = iv.slice(0, bs);
  for (let i = 0; i < data.length; i += bs) {
    const ks = cipher.encryptBlock(ctx, ctr, 0);
    for (let j = 0; j < bs && i + j < data.length; j++) out[i + j] = data[i + j] ^ ks[j];
    for (let k = bs - 1; k >= 0; k--) { ctr[k] = (ctr[k] + 1) & 0xff; if (ctr[k]) break; }
  }
  return out;
}

// Ciphertext readings from text, most plausible first. 'auto': the hex and
// Base64 readings whose length the mode takes (hex first); the caller's
// padding check may pick a later one. No fitting reading is an error naming
// the readings tried.
function readCipherTexts(value, format, fits) {
  if (value instanceof Uint8Array) return [value];
  const f = String(format || 'hex').toLowerCase();
  if (f !== 'auto') return [parseCipherText(String(value), f)];
  const t = String(value).trim();
  if (!t) return [new Uint8Array(0)];
  const rs = autoReadings(t).filter((r) => r.format !== 'text');
  const ok = rs.filter((r) => fits(r.bytes.length));
  if (ok.length) return ok.map((r) => r.bytes);
  if (rs.length) throw new Error(`Ciphertext reads as ${rs.map((r) => `${r.bytes.length} bytes of ${r.format === 'hex' ? 'hex' : 'Base64'}`).join(' or ')} - not whole cipher blocks (wrong Mode or Ciphertext format?)`);
  throw new Error('Ciphertext is neither hex nor Base64 (both readings tried); give it as hex or Base64');
}

// Generic UI transform shared by every block cipher op.
// params: { key, keyFormat, iv, ivFormat, mode, outputFormat, padding, strictIv }
//   mode     ECB | CBC | CTR
//   padding  pkcs7 (default) | none (ECB / CBC; CTR never pads)
//   strictIv a given IV must be exactly one block (else: short = zero-padded,
//            long = truncated, as the original ops did); empty = all-zero
export function blockCipherTransform(cipher, operation, input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    iv,
    ivFormat = 'hex',
    mode = 'CBC',
    outputFormat = 'hex',
    padding = 'pkcs7',
    strictIv = false,
  } = params;
  const name = cipher.name || 'cipher';

  const upperMode = String(mode || 'CBC').toUpperCase();
  if (!['ECB', 'CBC', 'CTR'].includes(upperMode)) {
    throw new Error(`Unsupported mode "${mode}". Use ECB, CBC or CTR.`);
  }
  const pad = String(padding || 'pkcs7').toLowerCase() !== 'none';

  const keyBytes = readField(key, keyFormat, { label: 'Key', alg: name, sizes: keySizesOf(cipher) });
  if (!keyBytes || keyBytes.length === 0) {
    throw new Error('Key is required');
  }
  const ctx = cipher.createKey(keyBytes);

  const bs = cipher.blockSize;
  let ivBytes = new Uint8Array(bs); // all-zero default IV
  if (upperMode !== 'ECB' && iv !== undefined && iv !== null && iv !== '') {
    // IV format: hex (default), text, base64, file (data: URL) or auto
    const read = readField(iv, ivFormat || 'hex', { label: 'IV', alg: `${name}-${upperMode}`, sizes: strictIv || String(ivFormat).toLowerCase() === 'auto' ? [bs] : null });
    if (read.length) {
      ivBytes = new Uint8Array(bs);
      ivBytes.set(read.subarray(0, bs));
    }
  }

  if (operation === 'encrypt') {
    const plain = (input instanceof Uint8Array) ? input : new TextEncoder().encode(String(input ?? ''));
    let enc;
    if (upperMode === 'CTR') enc = ctrTransform(cipher, ctx, plain, ivBytes);
    else {
      if (!pad && plain.length % bs) throw new Error(`Padding is none: the plaintext must be a multiple of ${bs} bytes (it is ${plain.length})`);
      const padded = pad ? pkcs7Pad(plain, bs) : plain;
      enc = upperMode === 'CBC' ? cbcEncrypt(cipher, ctx, padded, ivBytes) : ecbEncrypt(cipher, ctx, padded);
    }
    return formatCipherText(enc, outputFormat);
  }
  const fits = (n) => n > 0 && (upperMode === 'CTR' || n % bs === 0);
  const readings = readCipherTexts(input instanceof Uint8Array ? input : String(input ?? ''), outputFormat, fits);
  // Several fitting readings (text valid as hex and Base64): the first whose
  // PKCS#7 padding checks out wins, else the first (hex).
  let data = readings[0];
  if (readings.length > 1 && pad && upperMode !== 'CTR') {
    const unpads = (d) => { try { pkcs7Unpad(upperMode === 'CBC' ? cbcDecrypt(cipher, ctx, d, ivBytes) : ecbDecrypt(cipher, ctx, d), bs); return true; } catch { return false; } };
    data = readings.find(unpads) || readings[0];
  }
  if (data.length === 0) return '';
  if (upperMode === 'CTR') return new TextDecoder().decode(ctrTransform(cipher, ctx, data, ivBytes));
  if (data.length % bs !== 0) {
    throw new Error(`Ciphertext is ${data.length} bytes - not a multiple of the ${bs}-byte ${name} block (wrong Mode or Ciphertext format?)`);
  }
  const dec = upperMode === 'CBC' ? cbcDecrypt(cipher, ctx, data, ivBytes) : ecbDecrypt(cipher, ctx, data);
  // PKCS#7 checked strictly: an empty result only for one whole block of
  // padding (an encrypted empty message); anything else that fails is an error.
  const plain = pad ? pkcs7Unpad(dec, bs) : dec;
  return new TextDecoder().decode(plain);
}
