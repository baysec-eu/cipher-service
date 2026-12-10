// SHA512-Crypt ($6$), Drepper's specification. Delegates to the
// spec-checked implementation used by Verify Password Hash (the previous
// hand-rolled version did not match the reference vectors).
import { shaCryptString } from '../passwordCracking/verifyPasswordHash.js';

const SALT_CHARS = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
function randomSalt(n) {
  const b = new Uint8Array(n); globalThis.crypto.getRandomValues(b);
  return Array.from(b, (x) => SALT_CHARS[x % 64]).join('');
}

// salt: bare salt, or "$6$[rounds=N$]salt[$...]"; rounds: explicit rounds (5000 = default, not written)
export async function hashSha512Crypt(password, salt = null, rounds = null) {
  const s = salt === null || salt === undefined ? randomSalt(16) : salt;
  return shaCryptString(String(password), s, rounds === 5000 ? null : rounds, 6);
}

export async function hashSha256Crypt(password, salt = null, rounds = null) {
  const s = salt === null || salt === undefined ? randomSalt(16) : salt;
  return shaCryptString(String(password), s, rounds === 5000 ? null : rounds, 5);
}
