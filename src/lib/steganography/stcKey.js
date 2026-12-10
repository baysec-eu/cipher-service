/**
 * Keys for the coded techniques: password -> 64-byte key (PBKDF2-HMAC-SHA256, 10,000 iterations,
 * salt = technique label; no password = a fixed public key that anyone with this tool can use),
 * a seeded generator (xoshiro128**) for the embedding path and a ChaCha20 keystream that whitens
 * the embedded bits. Pure, deterministic, Node and worker friendly.
 */
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { chacha20 } from '@noble/ciphers/chacha.js';

export const KDF_ITERATIONS = 10000;
export const PUBLIC_KEY_LABEL = 'cipher-steg-public-key';
const cache = new Map();

/** 64-byte key for (password, technique label). Empty password = the fixed public key. */
export function deriveKey(password, label) {
  const pw = password ? String(password) : PUBLIC_KEY_LABEL;
  const k = `${label}\u0000${pw}`;
  let key = cache.get(k);
  if (!key) {
    key = pbkdf2(sha256, new TextEncoder().encode(pw), new TextEncoder().encode(`cipher-coded-steg/v1/${label}`), { c: KDF_ITERATIONS, dkLen: 64 });
    if (cache.size > 64) cache.clear();
    cache.set(k, key);
  }
  return key;
}

/** xoshiro128** seeded from key bytes [off, off+16). Returns () => uint32. */
export function keyedRng(key, off = 0) {
  let a = (key[off] | (key[off + 1] << 8) | (key[off + 2] << 16) | (key[off + 3] << 24)) >>> 0;
  let b = (key[off + 4] | (key[off + 5] << 8) | (key[off + 6] << 16) | (key[off + 7] << 24)) >>> 0;
  let c = (key[off + 8] | (key[off + 9] << 8) | (key[off + 10] << 16) | (key[off + 11] << 24)) >>> 0;
  let d = (key[off + 12] | (key[off + 13] << 8) | (key[off + 14] << 16) | (key[off + 15] << 24)) >>> 0;
  if (!(a | b | c | d)) a = 1;
  return () => {
    const r = Math.imul(((Math.imul(b, 5) << 7) | (Math.imul(b, 5) >>> 25)), 9) >>> 0;
    const t = b << 9;
    c ^= a; d ^= b; b ^= c; a ^= d; c ^= t; d = (d << 11) | (d >>> 21);
    return r;
  };
}
const below = (rng, n) => Math.floor((rng() / 4294967296) * n); // n <= 2^32; bias < n / 2^32

/** Full keyed permutation of 0..n-1 (forward Fisher-Yates). */
export function keyedPermutation(key, n) {
  const rng = keyedRng(key, 0), p = new Uint32Array(n);
  for (let i = 0; i < n; i++) p[i] = i;
  for (let i = 0; i < n - 1; i++) { const j = i + below(rng, n - i); const t = p[i]; p[i] = p[j]; p[j] = t; }
  return p;
}

/** First k entries of keyedPermutation(key, n), in O(k) time and memory (sparse Fisher-Yates). */
export function keyedPermutationPrefix(key, n, k) {
  const rng = keyedRng(key, 0), sw = new Map(), out = new Uint32Array(Math.min(k, n));
  for (let i = 0; i < out.length; i++) {
    const j = i + (i < n - 1 ? below(rng, n - i) : 0);
    const vi = sw.has(i) ? sw.get(i) : i, vj = sw.has(j) ? sw.get(j) : j;
    out[i] = vj; sw.set(j, vi); sw.delete(i);
  }
  return out;
}

/** ChaCha20 keystream of `len` bytes for a purpose (1 = header, 2 = payload). */
export function keystream(key, purpose, len) {
  const nonce = new Uint8Array(12); nonce[0] = purpose;
  return chacha20(key.subarray(32, 64), nonce, new Uint8Array(len));
}

const CRC16_T = (() => { const t = new Uint16Array(256); for (let n = 0; n < 256; n++) { let c = n << 8; for (let k = 0; k < 8; k++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : (c << 1) & 0xffff; t[n] = c; } return t; })();
/** CRC-16/CCITT-FALSE. */
export function crc16(bytes) { let c = 0xffff; for (let i = 0; i < bytes.length; i++) c = ((c << 8) & 0xffff) ^ CRC16_T[((c >>> 8) ^ bytes[i]) & 0xff]; return c; }
