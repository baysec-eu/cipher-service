/**
 * ADVANCED CRYPTOGRAPHIC SUITE - Beyond CyberChef Capabilities
 * Enterprise-grade cryptographic functions with scientific precision
 * 
 * Features:
 * - Advanced Key Derivation (HKDF, PBKDF2, scrypt, Argon2)
 * - Post-quantum safe algorithms preparation
 * - Side-channel resistant implementations
 * - Full parameter validation and type conversion
 * - Cryptographic agility support
 */

import { hkdf, pbkdf2 } from './crypto.js';
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { toBytes, sizedFieldBytes, fieldHexBytes } from './crypto/paramBytes.js';
import { boundedInt, splitAead, ctTag, tagFieldBytes } from './crypto/aeadLayout.js';
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

// Binary-capable AEAD parameters: key / nonce default to hex and are read by
// sizedFieldBytes (errors give the decoded length and the sizes needed),
// associated data defaults to UTF-8 text.
const fmtOf = (f, d) => String(f || d).toLowerCase();
function aadBytes(v, fmt) { return v ? toBytes(v, fmtOf(fmt, 'text'), 'Associated data') : undefined; }

// AEAD decrypt input per Layout (aeadLayout.js): hex text (or bytes) split
// into nonce / ciphertext / tag. spec: { alg, layout, nonceSize, tagSize,
// nonceSizes [min, max], tagSizes [min, max], nonceOptional }.
function aeadInput(input, nonce, nonceFormat, tag, tagFormat, spec) {
  const blob = input instanceof Uint8Array ? input : String(input ?? '').trim() === '' ? new Uint8Array(0) : (() => {
    const t = String(input).trim();
    if (!/^[0-9a-fA-F\s]*$/.test(t) || t.replace(/\s+/g, '').length % 2) throw new Error('Ciphertext must be a hex string');
    return fieldHexBytes(t, 'Ciphertext');
  })();
  const N = boundedInt(spec.nonceSize, spec.nonceSizes[0], spec.nonceSizes[0], spec.nonceSizes[1], 'Nonce size');
  const T = boundedInt(spec.tagSize, spec.tagSizes[0], spec.tagSizes[0], spec.tagSizes[1], 'Tag size');
  const filled = (v) => v !== undefined && v !== null && String(v) !== '' && !(v instanceof Uint8Array && !v.length);
  const fieldNonce = filled(nonce) ? sizedFieldBytes(nonce, nonceFormat, 'Nonce', spec.alg, [N]) : null;
  const fieldTag = filled(tag) ? tagFieldBytes(tag, tagFormat, T, spec.alg) : null;
  const layout = spec.layout || spec.defaultLayout;
  return splitAead(blob, layout, { nonceSize: N, tagSize: T, fieldNonce, fieldTag, alg: spec.alg, nonceOptional: !!spec.nonceOptional });
}

// ===== PARAMETER VALIDATION AND CONVERSION =====
export function validateAndConvertParams(params, paramDefinitions) {
  const converted = {};
  
  for (const [key, value] of Object.entries(params)) {
    if (paramDefinitions[key]) {
      const def = paramDefinitions[key];
      
      switch (def.type) {
        case 'integer':
          converted[key] = parseInt(value) || def.default || 0;
          if (def.min !== undefined && converted[key] < def.min) {
            converted[key] = def.min;
          }
          if (def.max !== undefined && converted[key] > def.max) {
            converted[key] = def.max;
          }
          break;
          
        case 'string':
          converted[key] = String(value || def.default || '');
          break;
          
        case 'boolean':
          converted[key] = Boolean(value === true || value === 'true' || def.default);
          break;
          
        case 'hex':
          const hexValue = String(value || def.default || '');
          converted[key] = hexValue.match(/^[0-9a-fA-F]*$/) ? hexValue : def.default || '';
          break;
          
        case 'base64':
          try {
            atob(String(value || ''));
            converted[key] = String(value || def.default || '');
          } catch {
            converted[key] = def.default || '';
          }
          break;
          
        default:
          converted[key] = value;
      }
    } else {
      converted[key] = value;
    }
  }
  
  return converted;
}

// ===== ENHANCED KEY DERIVATION FUNCTIONS =====

// Empty -> default; an explicit value below `min` (e.g. 0) is an error naming
// the field, never silently the default.
function kdfInt(v, d, label, min = 1) {
  if (v === undefined || v === null || String(v).trim() === '') return d;
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return d;
  if (n < min) throw new Error(`${label} must be at least ${min} (got ${n})`);
  return n;
}

/**
 * HKDF (HMAC-based Key Derivation Function) - RFC 5869
 * Cryptographically strong key derivation with expand and extract phases
 */
export async function hkdfDerive(input, salt = '', info = '', length = 32, hash = 'SHA-256') {
  try {
    // Validate and convert parameters
    const keyLength = kdfInt(length, 32, 'Length');
    const hashAlg = String(hash || 'SHA-256');
    const saltStr = String(salt || '');
    const infoStr = String(info || '');
    
    // Import key material
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(String(input)),
      { name: 'HKDF' },
      false,
      ['deriveBits']
    );
    
    // Derive key bits using HKDF
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: hashAlg,
        salt: saltStr ? new TextEncoder().encode(saltStr) : new Uint8Array(0),
        info: infoStr ? new TextEncoder().encode(infoStr) : new Uint8Array(0)
      },
      keyMaterial,
      keyLength * 8 // Web Crypto expects bits, not bytes
    );
    
    // Convert to hex string
    const bytes = new Uint8Array(derivedBits);
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`HKDF derivation failed: ${error.message}`);
  }
}

/**
 * PBKDF2 (Password-Based Key Derivation Function 2) - RFC 2898
 * Industry standard for password-based key derivation
 */
export async function pbkdf2Derive(input, salt = 'salt', iterations = 100000, keyLength = 32, hash = 'SHA-256') {
  try {
    // Validate and convert parameters
    const iterCount = kdfInt(iterations, 100000, 'Iterations');
    const keyLen = kdfInt(keyLength, 32, 'Key length');
    const hashAlg = String(hash || 'SHA-256');
    const saltStr = String(salt || 'salt');
    
    // Import password as key material
    const passwordKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(String(input)),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );
    
    // Derive key bits using PBKDF2
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: new TextEncoder().encode(saltStr),
        iterations: iterCount,
        hash: hashAlg
      },
      passwordKey,
      keyLen * 8 // Web Crypto expects bits, not bytes
    );
    
    // Convert to hex string
    const bytes = new Uint8Array(derivedBits);
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`PBKDF2 derivation failed: ${error.message}`);
  }
}

/**
 * scrypt Key Derivation Function - RFC 7914
 * Real memory-hard implementation via @noble/hashes
 */
export async function scryptDerive(input, salt = 'salt', N = 16384, r = 8, p = 1, keyLength = 32) {
  try {
    const costParam = kdfInt(N, 16384, 'N (cost)', 2);
    const blockSize = kdfInt(r, 8, 'r (block size)');
    const parallel = kdfInt(p, 1, 'p (parallelism)');
    const keyLen = kdfInt(keyLength, 32, 'Key length');
    const saltStr = String(salt || 'salt');

    const passwordBytes = new TextEncoder().encode(String(input));
    const saltBytes = new TextEncoder().encode(saltStr);

    const derived = nobleScrypt(passwordBytes, saltBytes, {
      N: costParam, r: blockSize, p: parallel, dkLen: keyLen
    });

    return Array.from(new Uint8Array(derived)).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`scrypt derivation failed: ${error.message}`);
  }
}

/**
 * Argon2 Key Derivation Function - RFC 9106
 * Real implementation via @noble/hashes (argon2id)
 */
export async function argon2Derive(input, salt = 'salt', iterations = 3, memory = 65536, parallelism = 4, keyLength = 32, variant = 'argon2id') {
  try {
    const iterCount = kdfInt(iterations, 3, 'Iterations');
    const memoryKB = kdfInt(memory, 65536, 'Memory (KiB)', 8);
    const threads = kdfInt(parallelism, 4, 'Parallelism');
    const keyLen = kdfInt(keyLength, 32, 'Key length');
    const saltStr = String(salt || 'salt');

    const passwordBytes = new TextEncoder().encode(String(input));
    const saltBytes = new TextEncoder().encode(saltStr);

    const derived = argon2id(passwordBytes, saltBytes, {
      t: iterCount, m: memoryKB, p: threads, dkLen: keyLen
    });

    return Array.from(new Uint8Array(derived)).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`Argon2 derivation failed: ${error.message}`);
  }
}

// ===== ADVANCED ENCRYPTION ALGORITHMS =====

/**
 * ChaCha20-Poly1305 AEAD - RFC 8439
 * Real implementation via @noble/ciphers
 */
// ChaCha20-Poly1305 encrypt. Positional args (matches applyOperation dispatch);
// also accepts a legacy single options object as the 2nd argument.
export async function chaCha20Poly1305Encrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  const keyHex = String(key || '');
  const nonceHex = String(nonce || '');

  try {
    const keyBytes = keyHex.length > 0 ? sizedFieldBytes(key, keyFormat, 'Key', 'ChaCha20-Poly1305', [32]) : randomBytes(32);

    // ChaCha20-Poly1305 uses a 96-bit (12-byte) nonce.
    let nonceBytes;
    nonceBytes = nonceHex.length > 0 ? sizedFieldBytes(nonce, nonceFormat, 'Nonce', 'ChaCha20-Poly1305', [12]) : randomBytes(12);

    const aad = aadBytes(associatedData, aadFormat);
    const plaintext = new TextEncoder().encode(String(input));

    const cipher = chacha20poly1305(keyBytes, nonceBytes, aad);
    const ciphertext = cipher.encrypt(plaintext);

    const toHex = (b) => Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
    return {
      ciphertext: toHex(ciphertext),
      nonce: toHex(nonceBytes),
      // A user-supplied key is never echoed; a generated one is reported.
      ...(keyHex.length === 0 ? { generated_key: toHex(keyBytes) } : {}),
      algorithm: 'ChaCha20-Poly1305'
    };
  } catch (error) {
    throw new Error(`ChaCha20-Poly1305 encryption failed: ${error.message}`);
  }
}

// ChaCha20-Poly1305 decrypt. Input is the hex ciphertext (incl. Poly1305 tag).
export async function chaCha20Poly1305Decrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text', layout = 'ct_tag', nonceSize = 12, tagSize = 16, tag = '', tagFormat = 'hex') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  try {
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'ChaCha20-Poly1305', [32]);
    // Layout: where nonce / tag sit (default ciphertext|tag, nonce from the Nonce field)
    const p = aeadInput(input, nonce, nonceFormat, tag, tagFormat, { alg: 'ChaCha20-Poly1305', layout, defaultLayout: 'ct_tag', nonceSize, tagSize, nonceSizes: [12, 12], tagSizes: [16, 16] });
    const aad = aadBytes(associatedData, aadFormat);

    const cipher = chacha20poly1305(keyBytes, p.nonce, aad);
    let plaintext;
    try { plaintext = cipher.decrypt(ctTag(p.ct, p.tag)); } catch { throw new Error('authentication failed - wrong key, nonce, associated data or layout'); }
    return new TextDecoder().decode(plaintext);
  } catch (error) {
    throw new Error(`ChaCha20-Poly1305 decryption failed: ${error.message}`);
  }
}

/**
 * XChaCha20-Poly1305 Extended Nonce AEAD
 * Real implementation via @noble/ciphers - 192-bit nonce
 */
export async function xChaCha20Poly1305Encrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  const keyHex = String(key || '');
  const nonceHex = String(nonce || '');

  try {
    const keyBytes = keyHex.length > 0 ? sizedFieldBytes(key, keyFormat, 'Key', 'XChaCha20-Poly1305', [32]) : randomBytes(32);

    // XChaCha20-Poly1305 uses a 192-bit (24-byte) nonce.
    let nonceBytes;
    nonceBytes = nonceHex.length > 0 ? sizedFieldBytes(nonce, nonceFormat, 'Nonce', 'XChaCha20-Poly1305', [24]) : randomBytes(24);

    const aad = aadBytes(associatedData, aadFormat);
    const plaintext = new TextEncoder().encode(String(input));

    const cipher = xchacha20poly1305(keyBytes, nonceBytes, aad);
    const ciphertext = cipher.encrypt(plaintext);

    const toHex = (b) => Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
    return {
      ciphertext: toHex(ciphertext),
      nonce: toHex(nonceBytes),
      // A user-supplied key is never echoed; a generated one is reported.
      ...(keyHex.length === 0 ? { generated_key: toHex(keyBytes) } : {}),
      algorithm: 'XChaCha20-Poly1305'
    };
  } catch (error) {
    throw new Error(`XChaCha20-Poly1305 encryption failed: ${error.message}`);
  }
}

export async function xChaCha20Poly1305Decrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text', layout = 'ct_tag', nonceSize = 24, tagSize = 16, tag = '', tagFormat = 'hex') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  try {
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'XChaCha20-Poly1305', [32]);
    const p = aeadInput(input, nonce, nonceFormat, tag, tagFormat, { alg: 'XChaCha20-Poly1305', layout, defaultLayout: 'ct_tag', nonceSize, tagSize, nonceSizes: [24, 24], tagSizes: [16, 16] });
    const aad = aadBytes(associatedData, aadFormat);

    const cipher = xchacha20poly1305(keyBytes, p.nonce, aad);
    let plaintext;
    try { plaintext = cipher.decrypt(ctTag(p.ct, p.tag)); } catch { throw new Error('authentication failed - wrong key, nonce, associated data or layout'); }
    return new TextDecoder().decode(plaintext);
  } catch (error) {
    throw new Error(`XChaCha20-Poly1305 decryption failed: ${error.message}`);
  }
}

// ===== AES-SIV (RFC 5297), AES-GCM-SIV (RFC 8452), AES Key Wrap (RFC 3394) =====
// Implemented on @noble/ciphers (vetted, test-vector verified).

function hexToU8(hex, label) {
  const h = String(hex || '').trim();
  if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2 !== 0) {
    throw new Error(`${label} must be a hex string`);
  }
  return h.length ? new Uint8Array(h.match(/.{2}/g).map(b => parseInt(b, 16))) : new Uint8Array(0);
}
function u8ToHex(b) {
  return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
}

// AES-SIV: nonceless deterministic AEAD. Key is 32 or 64 bytes (AES-128/256 SIV).
export async function aesSivEncrypt(input, key, associatedData, keyFormat = 'hex', aadFormat = 'text') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, associatedData } = key);
  }
  try {
    const { aessiv } = await import('@noble/ciphers/aes.js');
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'AES-SIV', [32, 48, 64]);
    const aad = associatedData ? [aadBytes(associatedData, aadFormat)] : [];
    const cipher = aessiv(keyBytes, ...aad);
    const ct = cipher.encrypt(new TextEncoder().encode(String(input)));
    return { ciphertext: u8ToHex(ct), algorithm: 'AES-SIV (RFC 5297)' };
  } catch (error) {
    throw new Error(`AES-SIV encryption failed: ${error.message}`);
  }
}

// Input layout default tag|ciphertext (V || C, RFC 5297); a nonce (field or
// in the input) is the last associated-data component (RFC 5297 section 3).
export async function aesSivDecrypt(input, key, associatedData, keyFormat = 'hex', aadFormat = 'text', layout = 'tag_ct', nonceSize = 16, tagSize = 16, tag = '', tagFormat = 'hex', nonce = '', nonceFormat = 'hex') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, associatedData } = key);
  }
  try {
    const { aessiv } = await import('@noble/ciphers/aes.js');
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'AES-SIV', [32, 48, 64]);
    const p = aeadInput(input, nonce, nonceFormat, tag, tagFormat, { alg: 'AES-SIV', layout, defaultLayout: 'tag_ct', nonceSize, tagSize, nonceSizes: [1, 64], tagSizes: [16, 16], nonceOptional: true });
    const ad = [...(associatedData ? [aadBytes(associatedData, aadFormat)] : []), ...(p.nonce ? [p.nonce] : [])];
    const cipher = aessiv(keyBytes, ...ad);
    let plaintext;
    try { plaintext = cipher.decrypt(ctTag(p.tag, p.ct)); } catch { throw new Error('authentication failed - wrong key, associated data, nonce or layout'); }
    return new TextDecoder().decode(plaintext);
  } catch (error) {
    throw new Error(`AES-SIV decryption failed: ${error.message}`);
  }
}

// AES-GCM-SIV: nonce-misuse-resistant AEAD. Key 16/32 bytes, nonce 12 bytes.
export async function aesGcmSivEncrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  try {
    const { gcmsiv } = await import('@noble/ciphers/aes.js');
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'AES-GCM-SIV', [16, 32]);
    const nonceBytes = nonce && String(nonce) !== '' ? sizedFieldBytes(nonce, nonceFormat, 'Nonce', 'AES-GCM-SIV', [12]) : randomBytes(12);
    const aad = aadBytes(associatedData, aadFormat);
    const cipher = gcmsiv(keyBytes, nonceBytes, aad);
    const ct = cipher.encrypt(new TextEncoder().encode(String(input)));
    return { ciphertext: u8ToHex(ct), nonce: u8ToHex(nonceBytes), algorithm: 'AES-GCM-SIV (RFC 8452)' };
  } catch (error) {
    throw new Error(`AES-GCM-SIV encryption failed: ${error.message}`);
  }
}

export async function aesGcmSivDecrypt(input, key, nonce, associatedData, keyFormat = 'hex', nonceFormat = 'hex', aadFormat = 'text') {
  if (key && typeof key === 'object' && !(key instanceof Uint8Array)) {
    ({ key, nonce, associatedData } = key);
  }
  try {
    const { gcmsiv } = await import('@noble/ciphers/aes.js');
    const keyBytes = sizedFieldBytes(key, keyFormat, 'Key', 'AES-GCM-SIV', [16, 32]);
    const nonceBytes = sizedFieldBytes(nonce, nonceFormat, 'Nonce', 'AES-GCM-SIV', [12]);
    const ctBytes = hexToU8(input, 'Ciphertext');
    const aad = aadBytes(associatedData, aadFormat);
    const cipher = gcmsiv(keyBytes, nonceBytes, aad);
    return new TextDecoder().decode(cipher.decrypt(ctBytes));
  } catch (error) {
    throw new Error(`AES-GCM-SIV decryption failed: ${error.message}`);
  }
}

// AES Key Wrap (RFC 3394). KEK 16/24/32 bytes (hex); input is the key material
// to wrap (hex, multiple of 8 bytes, >= 16 bytes).
export async function aesKeyWrap(input, kek, outputFormat) {
  if (kek && typeof kek === 'object' && !(kek instanceof Uint8Array)) {
    ({ kek, outputFormat } = kek);
  }
  try {
    const { aeskw } = await import('@noble/ciphers/aes.js');
    const kekBytes = kek instanceof Uint8Array ? kek : hexToU8(kek, 'KEK');
    if (![16, 24, 32].includes(kekBytes.length)) {
      throw new Error(`AES-KW KEK must be 16, 24 or 32 bytes; got ${kekBytes.length} bytes`);
    }
    const data = hexToU8(input, 'Key material');
    if (data.length < 16 || data.length % 8 !== 0) {
      throw new Error(`AES-KW input must be a multiple of 8 bytes and at least 16 bytes; got ${data.length} bytes`);
    }
    const wrapped = aeskw(kekBytes).encrypt(data);
    const fmt = outputFormat === 'base64' ? 'base64' : 'hex';
    return fmt === 'base64' ? btoa(String.fromCharCode(...wrapped)) : u8ToHex(wrapped);
  } catch (error) {
    throw new Error(`AES Key Wrap failed: ${error.message}`);
  }
}

export async function aesKeyUnwrap(input, kek, outputFormat) {
  if (kek && typeof kek === 'object' && !(kek instanceof Uint8Array)) {
    ({ kek, outputFormat } = kek);
  }
  try {
    const { aeskw } = await import('@noble/ciphers/aes.js');
    const kekBytes = kek instanceof Uint8Array ? kek : hexToU8(kek, 'KEK');
    const s = String(input || '').trim();
    const b64 = () => new Uint8Array(atob(s).split('').map(c => c.charCodeAt(0)));
    let unwrapped;
    if (/^[0-9a-fA-F]*$/.test(s) && s.length % 2 === 0) {
      // Hex first; text that is also Base64 falls back to that reading when
      // the hex one fails the RFC 3394 integrity check.
      try { unwrapped = aeskw(kekBytes).decrypt(hexToU8(s, 'Wrapped key')); } catch (e) {
        let alt = null;
        if (s.length % 4 === 0) { try { alt = aeskw(kekBytes).decrypt(b64()); } catch { /* keep the hex error */ } }
        if (!alt) throw e;
        unwrapped = alt;
      }
    } else {
      unwrapped = aeskw(kekBytes).decrypt(b64());
    }
    const fmt = outputFormat === 'base64' ? 'base64' : 'hex';
    return fmt === 'base64' ? btoa(String.fromCharCode(...unwrapped)) : u8ToHex(unwrapped);
  } catch (error) {
    throw new Error(`AES Key Unwrap failed: ${error.message}`);
  }
}

// ===== ELLIPTIC CURVE CRYPTOGRAPHY =====

// ---- ECDSA private key loading (PKCS#8, SEC1 "EC PRIVATE KEY", DER hex/base64, JWK) ----
const EC_CURVE_OIDS = {
  '2a8648ce3d030107': 'P-256',
  '2b81040022': 'P-384',
  '2b81040023': 'P-521',
  '2b8104000a': 'secp256k1',
};
const EC_OID_BY_CURVE = { 'P-256': '2a8648ce3d030107', 'P-384': '2b81040022', 'P-521': '2b81040023' };

function derRead(b, pos) {
  const tag = b[pos];
  let len = b[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 3) throw new Error('unsupported DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | b[pos + 2 + i];
    hdr = 2 + n;
  }
  if (pos + hdr + len > b.length) throw new Error('truncated DER');
  return { tag, start: pos + hdr, end: pos + hdr + len, next: pos + hdr + len };
}
function derChildren(b, node) {
  const out = [];
  for (let p = node.start; p < node.end;) { const c = derRead(b, p); out.push(c); p = c.next; }
  return out;
}
function derEnc(tag, body) {
  const len = body.length;
  const lenBytes = len < 0x80 ? [len] : len < 0x100 ? [0x81, len] : [0x82, len >> 8, len & 0xff];
  const out = new Uint8Array(1 + lenBytes.length + len);
  out[0] = tag; out.set(lenBytes, 1); out.set(body, 1 + lenBytes.length);
  return out;
}
function catBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function hexBytes(h) { return new Uint8Array(h.match(/../g).map(x => parseInt(x, 16))); }

// Returns { kind: 'pkcs8' | 'jwk', data, curve|null }
function loadEcPrivateKey(value) {
  const text = String(value).trim();
  if (text.startsWith('{')) {
    let jwk;
    try { jwk = JSON.parse(text); } catch (e) { throw new Error(`private key looks like JSON but does not parse: ${e.message}`); }
    if (jwk.kty !== 'EC' || !jwk.d) throw new Error('JWK must be an EC private key (kty "EC" with "d")');
    return { kind: 'jwk', data: jwk, curve: jwk.crv || null };
  }
  if (/-----BEGIN (ENCRYPTED|RSA|OPENSSH|DSA)/.test(text)) {
    throw new Error('this is not an unencrypted EC private key; paste a "PRIVATE KEY" or "EC PRIVATE KEY" PEM');
  }
  if (/-----BEGIN (PUBLIC KEY|CERTIFICATE)/.test(text) && !/-----BEGIN (EC )?PRIVATE KEY/.test(text)) {
    throw new Error('this is a public key; ECDSA signing needs the private key');
  }
  let body = text;
  const pem = text.match(/-----BEGIN ((?:EC )?PRIVATE KEY)-----([\s\S]*?)-----END \1-----/);
  if (pem) body = pem[2];
  body = body.replace(/\s+/g, '');
  let der;
  if (/^[0-9a-fA-F]+$/.test(body) && body.length % 2 === 0) der = hexBytes(body);
  else {
    try { der = Uint8Array.from(atob(body.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
    catch { throw new Error('private key is not PEM, JWK, or DER in hex/base64'); }
  }
  if (der[0] !== 0x30) throw new Error('private key DER does not start with a SEQUENCE');
  const top = derRead(der, 0);
  const kids = derChildren(der, top);
  // PKCS#8: INTEGER 0, SEQUENCE { OID ecPublicKey, OID curve }, OCTET STRING
  if (kids.length >= 3 && kids[0].tag === 0x02 && kids[1].tag === 0x30) {
    const alg = derChildren(der, kids[1]);
    const curveOid = alg[1] && alg[1].tag === 0x06 ? u8ToHex(der.slice(alg[1].start, alg[1].end)) : '';
    return { kind: 'pkcs8', data: der.slice(0, top.end), curve: EC_CURVE_OIDS[curveOid] || null };
  }
  // SEC1 ECPrivateKey: INTEGER 1, OCTET STRING priv, [0] OID curve, [1] BIT STRING pub
  if (kids.length >= 2 && kids[0].tag === 0x02 && kids[1].tag === 0x04) {
    let curve = null;
    let pub = null;
    for (const k of kids.slice(2)) {
      if (k.tag === 0xa0) {
        const oid = derRead(der, k.start);
        curve = EC_CURVE_OIDS[u8ToHex(der.slice(oid.start, oid.end))] || 'unknown';
      } else if (k.tag === 0xa1) pub = der.slice(k.start, k.end);
    }
    return { kind: 'sec1', priv: der.slice(kids[1].start, kids[1].end), pub, curve };
  }
  throw new Error('private key DER is neither PKCS#8 nor SEC1 (EC PRIVATE KEY)');
}

function sec1ToPkcs8(priv, pub, curve) {
  const oid = EC_OID_BY_CURVE[curve];
  if (!oid) throw new Error(`curve ${curve} is not supported for signing (use P-256, P-384 or P-521)`);
  const ecKey = derEnc(0x30, catBytes(
    derEnc(0x02, new Uint8Array([1])),
    derEnc(0x04, priv),
    pub ? derEnc(0xa1, pub) : new Uint8Array(0)
  ));
  const algId = derEnc(0x30, catBytes(derEnc(0x06, hexBytes('2a8648ce3d0201')), derEnc(0x06, hexBytes(oid))));
  return derEnc(0x30, catBytes(derEnc(0x02, new Uint8Array([0])), algId, derEnc(0x04, ecKey)));
}

// IEEE P1363 r||s -> ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
function p1363ToDer(sig) {
  const half = sig.length / 2;
  const int = (x) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i++;
    let v = x.slice(i);
    if (v[0] & 0x80) v = catBytes(new Uint8Array([0]), v);
    return derEnc(0x02, v);
  };
  return derEnc(0x30, catBytes(int(sig.slice(0, half)), int(sig.slice(half))));
}

/**
 * ECDSA signing (WebCrypto). Accepts PKCS#8 and SEC1 PEM, DER as hex/base64
 * and JWK. The curve is taken from the key when it names one. Output is always
 * a string: base64 (default), hex / plain / raw (r||s hex), der (ASN.1 hex),
 * der_base64.
 */
export async function ecdsaSign(input, privateKey, curve, hash, format) {
  if (privateKey && typeof privateKey === 'object') {
    ({ privateKey, curve, hash, format } = privateKey);
  }
  curve = curve || 'P-256';   // P-256, P-384, P-521
  hash = hash || 'SHA-256';
  format = String(format || 'base64').toLowerCase();

  if (!privateKey || !String(privateKey).trim()) {
    throw new Error('ECDSA signing failed: no private key - fill the Private Key field (PEM, DER hex/base64 or JWK)');
  }
  let key;
  try {
    const loaded = loadEcPrivateKey(privateKey);
    if (loaded.curve === 'unknown' || loaded.curve === 'secp256k1') {
      throw new Error(`curve ${loaded.curve === 'unknown' ? 'of this key' : 'secp256k1'} is not supported by WebCrypto ECDSA (use P-256, P-384 or P-521)`);
    }
    if (loaded.curve) curve = loaded.curve;
    let fmt = loaded.kind === 'jwk' ? 'jwk' : 'pkcs8';
    let data = loaded.kind === 'sec1' ? sec1ToPkcs8(loaded.priv, loaded.pub, curve) : loaded.data;
    if (fmt === 'jwk') { data = { ...data }; delete data.key_ops; delete data.use; delete data.alg; }
    try {
      key = await crypto.subtle.importKey(fmt, data, { name: 'ECDSA', namedCurve: curve }, false, ['sign']);
    } catch (e) {
      throw new Error(`the key was rejected for curve ${curve}${e && e.message ? ` (${e.message})` : ''}; check that the Curve matches the key`);
    }
  } catch (error) {
    throw new Error(`ECDSA signing failed: ${error.message || String(error) || 'unknown error'}`);
  }

  let signatureBytes;
  try {
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash }, key, new TextEncoder().encode(input));
    signatureBytes = new Uint8Array(signature);
  } catch (error) {
    throw new Error(`ECDSA signing failed: ${error && error.message ? error.message : `hash ${hash} rejected`}`);
  }

  switch (format) {
    case 'hex':
    case 'plain':
    case 'raw':
    case 'p1363':
      return u8ToHex(signatureBytes);
    case 'der':
    case 'asn1':
      return u8ToHex(p1363ToDer(signatureBytes));
    case 'der_base64':
      return btoa(String.fromCharCode(...p1363ToDer(signatureBytes)));
    case 'base64':
    default:
      return btoa(String.fromCharCode(...signatureBytes));
  }
}

/**
 * Enhanced ECDH key agreement
 */
export async function ecdhKeyAgreement(input, privateKey, publicKey, curve, keyLength, format) {
  if (privateKey && typeof privateKey === 'object') {
    ({ privateKey, publicKey, curve, keyLength, format } = privateKey);
  }
  keyLength = parseInt(keyLength, 10) || 32;
  format = format || 'hex';

  try {
    if (!privateKey || !publicKey) {
      throw new Error('Both privateKey and publicKey are required for ECDH key agreement');
    }
    const { deriveECDHSharedSecret } = await import('./crypto.js');

    const sharedSecret = await deriveECDHSharedSecret(
      privateKey,
      publicKey,
      keyLength
    );

    switch (format) {
      case 'hex':
        return Array.from(sharedSecret).map(b => b.toString(16).padStart(2, '0')).join('');
      case 'base64':
        return btoa(String.fromCharCode(...sharedSecret));
      default:
        return sharedSecret;
    }
  } catch (error) {
    throw new Error(`ECDH key agreement failed: ${error.message}`);
  }
}

// Post-quantum algorithms (Kyber, Dilithium) removed - were returning random bytes.
// Will be implemented when browser-compatible libraries mature.

// ===== SIDE-CHANNEL RESISTANT IMPLEMENTATIONS =====

/**
 * Constant-time base64 encoding
 */
export function constantTimeBase64Encode(data) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let result = '';
  let i = 0;
  
  for (i = 0; i < data.length - 2; i += 3) {
    const a = data[i];
    const b = data[i + 1];
    const c = data[i + 2];
    
    result += chars[a >> 2];
    result += chars[((a & 3) << 4) | (b >> 4)];
    result += chars[((b & 15) << 2) | (c >> 6)];
    result += chars[c & 63];
  }
  
  if (i < data.length) {
    const a = data[i];
    const b = (i + 1 < data.length) ? data[i + 1] : 0;
    
    result += chars[a >> 2];
    result += chars[((a & 3) << 4) | (b >> 4)];
    result += (i + 1 < data.length) ? chars[(b & 15) << 2] : '=';
    result += '=';
  }
  
  return result;
}

/**
 * Timing-safe string comparison
 */
export function timingSafeEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }
  
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  
  return result === 0;
}

// ===== UTILITY FUNCTIONS =====

function extractKeyFromPem(pem) {
  return pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s/g, '');
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// ===== CRYPTOGRAPHIC ANALYSIS TOOLS =====

/**
 * Entropy analysis for cryptographic randomness testing
 */
export function analyzeEntropy(data) {
  const bytes = typeof data === 'string' ? 
    new TextEncoder().encode(data) : 
    new Uint8Array(data);
  
  const counts = new Array(256).fill(0);
  for (const byte of bytes) {
    counts[byte]++;
  }
  
  let entropy = 0;
  const length = bytes.length;
  
  for (const count of counts) {
    if (count > 0) {
      const probability = count / length;
      entropy -= probability * Math.log2(probability);
    }
  }
  
  return {
    entropy: entropy,
    maxEntropy: 8.0,
    quality: entropy / 8.0,
    recommendation: entropy > 7.5 ? 'Excellent' : 
                   entropy > 6.0 ? 'Good' : 
                   entropy > 4.0 ? 'Fair' : 'Poor'
  };
}

/**
 * Key strength analysis
 */
export function analyzeKeyStrength(key) {
  const analysis = {
    length: key.length,
    entropy: analyzeEntropy(key),
    patterns: {
      repeated: /(.)\1{3,}/.test(key),
      sequential: /(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)/.test(key.toLowerCase()),
      dictionary: /(?:password|admin|user|test|key|secret|crypto)/.test(key.toLowerCase())
    },
    strength: 'Unknown'
  };
  
  let score = 0;
  
  // Length scoring
  if (analysis.length >= 32) score += 30;
  else if (analysis.length >= 16) score += 20;
  else if (analysis.length >= 8) score += 10;
  
  // Entropy scoring
  score += Math.floor(analysis.entropy.quality * 40);
  
  // Pattern penalties
  if (analysis.patterns.repeated) score -= 20;
  if (analysis.patterns.sequential) score -= 15;
  if (analysis.patterns.dictionary) score -= 25;
  
  // Determine strength
  if (score >= 80) analysis.strength = 'Very Strong';
  else if (score >= 60) analysis.strength = 'Strong';
  else if (score >= 40) analysis.strength = 'Moderate';
  else if (score >= 20) analysis.strength = 'Weak';
  else analysis.strength = 'Very Weak';
  
  analysis.score = Math.max(0, score);
  
  return analysis;
}

// Export all enhanced cryptographic functions
export const cryptoEnhanced = {
  // Parameter handling
  validateParams: validateAndConvertParams,
  
  // Key derivation
  kdf: {
    hkdf: hkdfDerive,
    pbkdf2: pbkdf2Derive,
    scrypt: scryptDerive,
    argon2: argon2Derive
  },
  
  // Advanced encryption
  aead: {
    chaCha20Poly1305: chaCha20Poly1305Encrypt,
    xChaCha20Poly1305: xChaCha20Poly1305Encrypt
  },
  
  // Elliptic curve cryptography
  ecc: {
    sign: ecdsaSign,
    keyAgreement: ecdhKeyAgreement
  },
  
  // Post-quantum: removed (were placeholders returning random data)
  
  // Side-channel resistance
  sidechannelSafe: {
    base64Encode: constantTimeBase64Encode,
    equals: timingSafeEqual
  },
  
  // Analysis tools
  analysis: {
    entropy: analyzeEntropy,
    keyStrength: analyzeKeyStrength
  }
};