// Keyed BLAKE2b / BLAKE2s (MAC mode), BLAKE3 keyed_hash and derive_key.
// @noble/hashes; output is lowercase hex.
// Verified: BLAKE2 KAT keyed vectors (blake2b-kat / blake2s-kat), BLAKE3
// test_vectors.json keyed_hash / derive_key (tests/blakeKeyed.test.mjs).

import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { toBytes } from '../crypto/paramBytes.js';

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const data = (input) => (input instanceof Uint8Array ? input : new TextEncoder().encode(input == null ? '' : String(input)));

function outLen(v, dflt, max, label = 'Output length') {
  const n = v === '' || v == null ? dflt : Number(v);
  if (!Number.isInteger(n) || n < 1 || n > max) throw new Error(`${label} must be 1-${max} bytes, got ${v}`);
  return n;
}

function keyBytes(key, format, max, exact = 0) {
  const k = toBytes(key == null ? '' : key, format || 'text', 'Key');
  if (exact && k.length !== exact) throw new Error(`Key must be exactly ${exact} bytes, got ${k.length}`);
  if (!k.length) throw new Error('Key is required');
  if (k.length > max) throw new Error(`Key must be at most ${max} bytes, got ${k.length}`);
  return k;
}

export function blake2bKeyed(input, key, keyFormat = 'text', length = 64) {
  return toHex(blake2b(data(input), { key: keyBytes(key, keyFormat, 64), dkLen: outLen(length, 64, 64) }));
}

export function blake2sKeyed(input, key, keyFormat = 'text', length = 32) {
  return toHex(blake2s(data(input), { key: keyBytes(key, keyFormat, 32), dkLen: outLen(length, 32, 32) }));
}

export function blake3Keyed(input, key, keyFormat = 'text', length = 32) {
  return toHex(blake3(data(input), { key: keyBytes(key, keyFormat, 32, 32), dkLen: outLen(length, 32, 1024) }));
}

/** BLAKE3 derive_key: input = key material, context = UTF-8 context string. */
export function blake3DeriveKey(input, context, length = 32) {
  const ctx = context == null ? '' : String(context);
  if (!ctx) throw new Error('Context is required');
  return toHex(blake3(data(input), { context: new TextEncoder().encode(ctx), dkLen: outLen(length, 32, 1024) }));
}
