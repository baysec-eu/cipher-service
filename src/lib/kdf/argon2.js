// Real Argon2 implementation using @noble/hashes
// RFC 9106 - memory-hard password hashing

import { argon2id, argon2i, argon2d, argon2idAsync, argon2iAsync, argon2dAsync } from '@noble/hashes/argon2.js';
import { toBytes } from '../crypto/paramBytes.js';

// Upper bounds that keep a browser tab responsive. Argon2 time cost is a pass
// count (typical 1-10), not a PBKDF2-style iteration count.
export const ARGON2_MAX_T = 64;
export const ARGON2_MAX_M_KIB = 1048576; // 1 GiB
export const ARGON2_MAX_P = 64;

/**
 * Validate and normalise Argon2 cost parameters. Throws a clear, field-specific
 * error instead of letting the library hang or fail with a generic message.
 */
export function validateArgon2Params(iterations, memory, parallelism, length, lengthField = 'Key length') {
  const blank = (v) => v === undefined || v === null || v === '';
  const t = blank(iterations) ? 3 : Number(iterations);
  const m = blank(memory) ? 4096 : Number(memory);
  const p = blank(parallelism) ? 1 : Number(parallelism);
  const dkLen = blank(length) ? 32 : Number(length);
  if (!Number.isInteger(t) || t < 1 || t > ARGON2_MAX_T) {
    throw new Error(`Argon2 time cost t=${iterations} is not valid; typical values are 1-10 (max ${ARGON2_MAX_T})`);
  }
  if (!Number.isInteger(p) || p < 1 || p > ARGON2_MAX_P) {
    throw new Error(`Argon2 parallelism p=${parallelism} is not valid; use 1-${ARGON2_MAX_P}`);
  }
  if (!Number.isInteger(m) || m < 8 * p || m > ARGON2_MAX_M_KIB) {
    throw new Error(`Argon2 memory m=${memory} KiB is not valid; use ${8 * p}-${ARGON2_MAX_M_KIB} KiB (typical 4096-65536)`);
  }
  if (!Number.isInteger(dkLen) || dkLen < 4 || dkLen > 1024) {
    throw new Error(`Argon2 ${lengthField.toLowerCase()} ${length} is not valid; use 4-1024 bytes`);
  }
  return { t, m, p, dkLen };
}

/** Salt as bytes; Argon2 needs at least 8 bytes. */
export function argon2SaltBytes(salt) {
  const bytes = typeof salt === 'string' ? new TextEncoder().encode(salt) : new Uint8Array(salt);
  if (bytes.length === 0) throw new Error('Argon2 needs a salt: fill the Salt field (at least 8 bytes)');
  if (bytes.length < 8) throw new Error(`Argon2 salt must be at least 8 bytes; the Salt field has ${bytes.length}${typeof salt === 'string' ? ` ("${salt}")` : ''}`);
  return bytes;
}

export function argon2AsyncFn(variant) {
  return variant === 'argon2i' ? argon2iAsync : variant === 'argon2d' ? argon2dAsync : argon2idAsync;
}

export async function argon2(password, salt, options = {}) {
  const {
    iterations = 3,
    memory = 4096,
    parallelism = 1,
    hashLength = 32,
    type = 'argon2id'
  } = options;

  const passwordBytes = typeof password === 'string' ? new TextEncoder().encode(password) : new Uint8Array(password);
  const saltBytes = salt
    ? (typeof salt === 'string' ? new TextEncoder().encode(salt) : new Uint8Array(salt))
    : crypto.getRandomValues(new Uint8Array(16));

  try {
    const hashFn = type === 'argon2i' ? argon2i : type === 'argon2d' ? argon2d : argon2id;

    const derivedKey = hashFn(passwordBytes, saltBytes, {
      t: iterations,
      m: memory,
      p: parallelism,
      dkLen: hashLength
    });

    const saltB64 = btoa(String.fromCharCode.apply(null, saltBytes)).replace(/=/g, '');
    const hashB64 = btoa(String.fromCharCode.apply(null, derivedKey)).replace(/=/g, '');

    return `$${type}$v=19$m=${memory},t=${iterations},p=${parallelism}$${saltB64}$${hashB64}`;
  } catch (error) {
    throw new Error(`Argon2 derivation failed: ${error.message}`);
  }
}

// Derive an Argon2 key and return it as a hex string. Honours the chosen variant.
// saltFormat: text (UTF-8, default) | hex | base64 | file.
export async function argon2DeriveHex(password, salt, iterations = 3, memory = 4096, parallelism = 1, keyLength = 32, variant = 'argon2id', saltFormat = 'text') {
  const { t, m, p, dkLen } = validateArgon2Params(iterations, memory, parallelism, keyLength);

  const passwordBytes = typeof password === 'string' ? new TextEncoder().encode(password) : new Uint8Array(password);
  if (salt === null || salt === undefined) salt = '';
  const fmt = String(saltFormat || 'text').toLowerCase();
  const saltBytes = argon2SaltBytes(fmt === 'text' ? salt : toBytes(salt, fmt, 'Salt'));

  // Async variant yields to the event loop every few ms so the tab stays responsive.
  const derived = await argon2AsyncFn(variant)(passwordBytes, saltBytes, { t, m, p, dkLen, asyncTick: 10 });
  return Array.from(derived).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function argon2Raw(password, salt, iterations = 3, memory = 4096, parallelism = 1, hashLength = 32) {
  const passwordBytes = typeof password === 'string' ? new TextEncoder().encode(password) : new Uint8Array(password);
  const saltBytes = salt
    ? (typeof salt === 'string' ? new TextEncoder().encode(salt) : new Uint8Array(salt))
    : crypto.getRandomValues(new Uint8Array(16));

  return argon2id(passwordBytes, saltBytes, {
    t: iterations,
    m: memory,
    p: parallelism,
    dkLen: hashLength
  });
}
