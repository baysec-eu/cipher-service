// Standard crypt-style password-hash string formats.
//  - Django PBKDF2-SHA256:  pbkdf2_sha256$<iterations>$<salt>$<base64(hash)>
//  - phpass / WordPress / Drupal portable hash: $P$ / $H$  (Drupal legacy also uses $P$)
//  - PHP password_hash() bcrypt: $2y$<cost>$<salt><hash>
// Each is verifiable: Django against PBKDF2-HMAC-SHA256, phpass against its documented
// MD5-stretching algorithm, PHP bcrypt against bcryptjs.

import { md5 } from '@noble/hashes/legacy.js';
import bcryptjs from 'bcryptjs';
import { pbkdf2 } from '../kdf/pbkdf2.js';

const cryptoAPI = globalThis.crypto || (typeof window !== 'undefined' ? window.crypto : null);

// ---------- Django pbkdf2_sha256 ----------
export async function djangoPbkdf2Sha256(password, salt = null, iterations = 600000) {
  const iters = parseInt(iterations) || 600000;
  if (salt === null || salt === undefined || salt === '') {
    // Django default salt is a random base62 string; use 12 chars.
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const rnd = cryptoAPI.getRandomValues(new Uint8Array(12));
    salt = Array.from(rnd, b => chars[b % chars.length]).join('');
  }
  const derived = await pbkdf2(String(password), String(salt), iters, 32, 'SHA-256'); // Uint8Array
  let bin = '';
  for (let i = 0; i < derived.length; i++) bin += String.fromCharCode(derived[i]);
  const b64 = btoa(bin); // standard base64 WITH padding, as Django emits
  return `pbkdf2_sha256$${iters}$${salt}$${b64}`;
}

// ---------- phpass portable hash ----------
const ITOA64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function phpassEncode64(input, count) {
  let output = '';
  let i = 0;
  do {
    let value = input[i++];
    output += ITOA64[value & 0x3f];
    if (i < count) value |= input[i] << 8;
    output += ITOA64[(value >> 6) & 0x3f];
    if (i++ >= count) break;
    if (i < count) value |= input[i] << 16;
    output += ITOA64[(value >> 12) & 0x3f];
    if (i++ >= count) break;
    output += ITOA64[(value >> 18) & 0x3f];
  } while (i < count);
  return output;
}

// Core: given a full setting ($P$ or $H$ + count char + 8 salt chars), compute the hash string.
function phpassCrypt(password, setting) {
  const id = setting.substring(0, 3);
  if (id !== '$P$' && id !== '$H$') throw new Error('Invalid phpass setting');
  const countLog2 = ITOA64.indexOf(setting[3]);
  if (countLog2 < 7 || countLog2 > 30) throw new Error('Invalid phpass iteration count');
  const count = 1 << countLog2;
  const salt = setting.substring(4, 12);
  if (salt.length !== 8) throw new Error('phpass salt must be 8 characters');

  const pw = new TextEncoder().encode(String(password));
  const saltBytes = new TextEncoder().encode(salt);

  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

  let hash = md5(cat(saltBytes, pw));
  for (let i = 0; i < count; i++) hash = md5(cat(hash, pw));

  return setting.substring(0, 12) + phpassEncode64(hash, 16);
}

export function phpassHash(password, salt = null, iterationCountLog2 = 13) {
  let clog2 = parseInt(iterationCountLog2) || 13;
  if (clog2 < 7) clog2 = 7;
  if (clog2 > 30) clog2 = 30;

  let saltStr;
  if (typeof salt === 'string' && salt.length >= 8) {
    saltStr = salt.substring(0, 8);
  } else {
    const rnd = cryptoAPI.getRandomValues(new Uint8Array(8));
    saltStr = Array.from(rnd, b => ITOA64[b & 0x3f]).join('');
  }
  const setting = '$P$' + ITOA64[clog2] + saltStr;
  return phpassCrypt(password, setting);
}

export function phpassVerify(password, hash) {
  try {
    if (typeof hash !== 'string' || hash.length !== 34) return false;
    return phpassCrypt(password, hash.substring(0, 12)) === hash;
  } catch (e) {
    return false;
  }
}

// ---------- PHP password_hash() bcrypt ($2y$) ----------
export function phpBcrypt(password, rounds = 10, salt = null) {
  const cost = Math.max(4, Math.min(31, parseInt(rounds) || 10));
  let hash;
  if (typeof salt === 'string' && /^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{22}/.test(salt)) {
    hash = bcryptjs.hashSync(String(password), salt.substring(0, 29));
  } else {
    hash = bcryptjs.hashSync(String(password), bcryptjs.genSaltSync(cost));
  }
  // PHP emits the $2y$ identifier; it is cryptographically identical to $2a$/$2b$.
  return hash.replace(/^\$2[abx]\$/, '$2y$');
}

export function phpBcryptVerify(password, hash) {
  try {
    // bcryptjs accepts $2a/$2b/$2y; normalise $2y$ -> $2b$ for maximum compatibility.
    const normalised = String(hash).replace(/^\$2y\$/, '$2b$');
    return bcryptjs.compareSync(String(password), normalised);
  } catch (e) {
    return false;
  }
}
