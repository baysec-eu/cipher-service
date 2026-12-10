// HKDF (HMAC-based Extract-and-Expand Key Derivation Function)
// Based on RFC 5869

import { toBytes } from '../crypto/paramBytes.js';

const cryptoAPI = globalThis.crypto || (typeof window !== 'undefined' ? window.crypto : null);

export async function hkdf(ikm, salt, info, length, hash = 'SHA-256') {
  if (!cryptoAPI || !cryptoAPI.subtle) {
    throw new Error('Web Crypto API not available');
  }
  
  try {
    // Convert inputs to Uint8Array if needed
    const ikmBytes = typeof ikm === 'string' ? new TextEncoder().encode(ikm) : new Uint8Array(ikm);
    const saltBytes = salt ? (typeof salt === 'string' ? new TextEncoder().encode(salt) : new Uint8Array(salt)) : new Uint8Array(0);
    const infoBytes = info ? (typeof info === 'string' ? new TextEncoder().encode(info) : new Uint8Array(info)) : new Uint8Array(0);
    
    // Import the IKM as a key
    const ikmKey = await cryptoAPI.subtle.importKey(
      'raw',
      ikmBytes,
      { name: 'HKDF' },
      false,
      ['deriveBits']
    );
    
    // Derive bits
    const derivedBits = await cryptoAPI.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: hash,
        salt: saltBytes,
        info: infoBytes
      },
      ikmKey,
      length * 8 // Convert bytes to bits
    );
    
    return new Uint8Array(derivedBits);
  } catch (error) {
    throw new Error(`HKDF derivation failed: ${error.message}`);
  }
}

// Empty -> default; an explicit value below `min` (e.g. 0) is an error, never the default.
const kdfInt = (v, d, label, min = 1) => {
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return d;
  if (n < min) throw new Error(`${label} must be at least ${min} (got ${n})`);
  return n;
};

// Derive via HKDF and return a hex string (for the UI operation).
// saltFormat / infoFormat: text (UTF-8, default) | hex | base64 | file.
export async function hkdfDeriveHex(ikm, salt, info, length, hash = 'SHA-256', saltFormat = 'text', infoFormat = 'text') {
  const saltBytes = toBytes(salt, saltFormat || 'text', 'Salt');
  const infoBytes = toBytes(info, infoFormat || 'text', 'Info');
  const bytes = await hkdf(ikm, saltBytes, infoBytes, kdfInt(length, 32, 'Length'), hash || 'SHA-256');
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// HKDF-Extract function
export async function hkdfExtract(salt, ikm, hash = 'SHA-256') {
  const hashLength = hash === 'SHA-256' ? 32 : hash === 'SHA-512' ? 64 : 20; // SHA-1
  const prk = await hkdf(ikm, salt, '', hashLength, hash);
  return prk;
}

// HKDF-Expand function
export async function hkdfExpand(prk, info, length, hash = 'SHA-256') {
  const hashLength = hash === 'SHA-256' ? 32 : hash === 'SHA-512' ? 64 : 20; // SHA-1
  
  if (length > 255 * hashLength) {
    throw new Error('HKDF: output length too large');
  }
  
  const okm = new Uint8Array(length);
  const infoBytes = info ? (typeof info === 'string' ? new TextEncoder().encode(info) : new Uint8Array(info)) : new Uint8Array(0);
  let t = new Uint8Array(0);
  let offset = 0;
  
  for (let i = 1; offset < length; i++) {
    const input = new Uint8Array(t.length + infoBytes.length + 1);
    input.set(t);
    input.set(infoBytes, t.length);
    input[input.length - 1] = i;
    
    // HMAC(PRK, T || info || i)
    const key = await cryptoAPI.subtle.importKey(
      'raw',
      prk,
      { name: 'HMAC', hash },
      false,
      ['sign']
    );
    
    const signature = await cryptoAPI.subtle.sign('HMAC', key, input);
    t = new Uint8Array(signature);
    
    const copyLength = Math.min(hashLength, length - offset);
    okm.set(t.slice(0, copyLength), offset);
    offset += copyLength;
  }
  
  return okm;
}