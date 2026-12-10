// scrypt password hashing (RFC 7914) using the audited @noble/hashes implementation.
// Returns the derived key as a hex string. scrypt is memory-hard; parameters N (power of 2),
// r (block size) and p (parallelism) are honoured exactly.

import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js';

const cryptoAPI = globalThis.crypto || (typeof window !== 'undefined' ? window.crypto : null);

export async function scryptHash(password, salt = null, N = 16384, r = 8, p = 1, dkLen = 32) {
  N = parseInt(N) || 16384;
  r = parseInt(r) || 8;
  p = parseInt(p) || 1;
  dkLen = parseInt(dkLen) || 32;

  if (N < 2 || (N & (N - 1)) !== 0) {
    throw new Error('N must be a power of 2 greater than 1');
  }
  if (r < 1 || p < 1) {
    throw new Error('r and p must be positive integers');
  }

  let saltBytes;
  if (salt === null || salt === undefined) {
    saltBytes = cryptoAPI.getRandomValues(new Uint8Array(16));
  } else if (typeof salt === 'string') {
    saltBytes = new TextEncoder().encode(salt);
  } else {
    saltBytes = new Uint8Array(salt);
  }

  const passwordBytes = typeof password === 'string' ? new TextEncoder().encode(password) : new Uint8Array(password);
  const derived = nobleScrypt(passwordBytes, saltBytes, { N, r, p, dkLen });

  return Array.from(derived).map(b => b.toString(16).padStart(2, '0')).join('');
}
