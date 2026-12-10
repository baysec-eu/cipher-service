// bcrypt password hashing using the audited bcryptjs library (Blowfish-based, OpenBSD bcrypt).
// Produces a standard Modular Crypt Format string: $2a$<cost>$<22-char-salt><31-char-hash>
// Verifiable with bcryptjs.compareSync / any bcrypt implementation.

import bcryptjs from 'bcryptjs';

/**
 * Generate a bcrypt hash.
 * @param {string} password - the password to hash (bcrypt truncates at 72 bytes)
 * @param {string} [salt] - either a full bcrypt salt/hash (e.g. "$2a$10$....") to reuse,
 *                          or empty/omitted to generate a fresh salt from `rounds`.
 * @param {number} [rounds=10] - cost factor (4-31)
 * @returns {string} bcrypt MCF hash string
 */
export function bcryptHash(password, salt = null, rounds = 10) {
  const cost = Math.max(4, Math.min(31, parseInt(rounds) || 10));
  const pw = String(password);

  // Raw salt bytes (Salt format Hex / Base64 / File): bcrypt salts are 16 bytes.
  if (salt instanceof Uint8Array) {
    if (salt.length !== 16) throw new Error(`bcrypt salt must be exactly 16 bytes; got ${salt.length}`);
    const nn = String(cost).padStart(2, '0');
    return bcryptjs.hashSync(pw, `$2b$${nn}$` + bcryptjs.encodeBase64(salt, 16));
  }

  // Empty / omitted: generate a fresh salt at the requested cost.
  if (salt === null || salt === undefined || (typeof salt === 'string' && salt.trim() === '')) {
    return bcryptjs.hashSync(pw, bcryptjs.genSaltSync(cost));
  }

  if (typeof salt === 'string') {
    const s = salt.trim();
    // Full MCF salt/hash: "$2b$10$<22 chars>" (any extra hash tail is ignored). Its
    // embedded cost is authoritative, so the rounds parameter does not override it.
    const full = /^\$2([abxy])\$(\d{2})\$([./A-Za-z0-9]{22})/.exec(s);
    if (full) return bcryptjs.hashSync(pw, `$2${full[1]}$${full[2]}$${full[3]}`);
    // Bare 22-char salt: combine with the cost parameter to form a full salt.
    if (/^[./A-Za-z0-9]{22}$/.test(s)) {
      const nn = String(cost).padStart(2, '0');
      return bcryptjs.hashSync(pw, `$2b$${nn}$${s}`);
    }
    throw new Error(
      `Invalid bcrypt salt "${salt}". Use a full "$2b$10$<22 chars>" string, or the bare 22-character salt ` +
      `(alphabet ./A-Za-z0-9) with the cost parameter; leave empty for a random salt.`
    );
  }

  throw new Error(`Invalid bcrypt salt type; use a salt string or 16 raw bytes.`);
}

export function bcryptVerify(password, hash) {
  try {
    return bcryptjs.compareSync(String(password), String(hash));
  } catch (error) {
    return false;
  }
}

// Operation metadata (kept for compatibility with existing consumers)
export const bcryptHashOperation = {
  id: 'bcrypt_hash',
  name: 'bcrypt Hash',
  type: 'hash',
  description: 'Generate a bcrypt hash (OpenBSD Blowfish, via bcryptjs)',
  params: [
    { name: 'rounds', type: 'number', default: 10, min: 4, max: 31, description: 'Cost parameter (2^rounds iterations)' }
  ],
  operation: (input, params) => bcryptHash(input, params && params.salt, params && params.rounds)
};

export const bcryptVerifyOperation = {
  id: 'bcrypt_verify',
  name: 'bcrypt Verify',
  type: 'hash',
  description: 'Verify a password against a bcrypt hash',
  params: [
    { name: 'hash', type: 'string', default: '', description: 'bcrypt hash to verify against' }
  ],
  operation: (input, params) => (bcryptVerify(input, params.hash) ? 'Password matches' : 'Password does not match')
};
