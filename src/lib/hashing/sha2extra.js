// Additional SHA-2 digests via @noble/hashes: SHA-224 and the truncated SHA-512 variants
// SHA-512/224 and SHA-512/256 (distinct IVs per FIPS 180-4).
import { sha224, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';

function enc(input) {
  return new TextEncoder().encode(typeof input === 'string' ? input : String(input));
}
function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function hashSha224(input) { return toHex(sha224(enc(input))); }
export function hashSha512_224(input) { return toHex(sha512_224(enc(input))); }
export function hashSha512_256(input) { return toHex(sha512_256(enc(input))); }
