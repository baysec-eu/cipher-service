// Argon2 password hashing (RFC 9106) using the audited @noble/hashes implementation.
// Produces the standard PHC string: $argon2id$v=19$m=<mem>,t=<iters>,p=<par>$<b64salt>$<b64hash>
// where the salt and hash are standard base64 without padding (the argon2 reference encoding).

import { validateArgon2Params, argon2SaltBytes, argon2AsyncFn } from '../kdf/argon2.js';

const cryptoAPI = globalThis.crypto || (typeof window !== 'undefined' ? window.crypto : null);

function b64NoPad(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/=+$/, '');
}

export async function argon2Hash(password, salt = null, iterations = 3, memory = 4096, parallelism = 1, hashLength = 32, variant = 'argon2id') {
  const { t, m, p, dkLen } = validateArgon2Params(iterations, memory, parallelism, hashLength, 'Hash length');

  let saltBytes;
  if (salt === null || salt === undefined || salt === '') {
    // No salt given: use a random 16-byte salt (it is recorded in the PHC string).
    saltBytes = cryptoAPI.getRandomValues(new Uint8Array(16));
  } else {
    saltBytes = argon2SaltBytes(salt);
  }

  const pwBytes = typeof password === 'string' ? new TextEncoder().encode(password) : new Uint8Array(password);

  const type = (variant === 'argon2i') ? 'argon2i' : (variant === 'argon2d') ? 'argon2d' : 'argon2id';

  const derived = await argon2AsyncFn(type)(pwBytes, saltBytes, { t, m, p, dkLen, asyncTick: 10 });

  return `$${type}$v=19$m=${m},t=${t},p=${p}$${b64NoPad(saltBytes)}$${b64NoPad(derived)}`;
}
