// Apache APR1-MD5 ($apr1$). Delegates to the spec-checked md5-crypt core used
// by Verify Password Hash.
import { md5CryptString } from '../passwordCracking/verifyPasswordHash.js';

const SALT_CHARS = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
function randomSalt(n) {
  const b = new Uint8Array(n); globalThis.crypto.getRandomValues(b);
  return Array.from(b, (x) => SALT_CHARS[x % 64]).join('');
}

// salt: bare salt or "$apr1$salt[$...]"
export function hashApr1Md5(password, salt = null) {
  return md5CryptString(String(password), salt === null || salt === undefined ? randomSalt(8) : salt, '$apr1$');
}

// classic md5-crypt ($1$)
export function hashMd5Crypt(password, salt = null) {
  return md5CryptString(String(password), salt === null || salt === undefined ? randomSalt(8) : salt, '$1$');
}
