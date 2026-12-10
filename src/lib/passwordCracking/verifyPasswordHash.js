// verify_password_hash: check a password (the input) against a stored password
// hash string (the parameter). Recognises the common Modular Crypt Format and
// framework encodings, recomputes with the hash's own parameters/salt, and does
// a constant-time comparison. The stored hash is NOT a secret, so it is not
// masked.
//
// Verified against python passlib / bcrypt / argon2-cffi vectors and the
// canonical sha-crypt (Ulrich Drepper) specification test vectors.

import bcryptjs from 'bcryptjs';
import { md5, sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { pbkdf2 as noblePbkdf2 } from '@noble/hashes/pbkdf2.js';
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js';
import { argon2id, argon2i, argon2d } from '@noble/hashes/argon2.js';
import { phpassVerify } from '../hashing/passwordFormats.js';
import { hashNtlm } from '../hashing/hashNtlm.js';

const te = (s) => new TextEncoder().encode(s);
const cat = (...arrs) => { let n = 0; for (const a of arrs) n += a.length; const o = new Uint8Array(n); let i = 0; for (const a of arrs) { o.set(a, i); i += a.length; } return o; };
const toHex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function eqHexCI(a, b) {
  return timingSafeEqual(te(String(a).toLowerCase()), te(String(b).toLowerCase()));
}

// ---- crypt(3) custom base64 ("./0-9A-Za-z"), bit order per sha/md5-crypt ----
const CRYPT64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
function b64From24(b2, b1, b0, n) {
  let w = (b2 << 16) | (b1 << 8) | b0;
  let out = '';
  for (let i = 0; i < n; i++) { out += CRYPT64[w & 0x3f]; w >>= 6; }
  return out;
}

// ---- standard / adapted base64 decoders ----
function b64StdToBytes(s) {
  // standard base64, padding optional
  let str = String(s).replace(/\s+/g, '');
  const pad = str.length % 4;
  if (pad) str += '='.repeat(4 - pad);
  const bin = (globalThis.atob ? globalThis.atob(str) : Buffer.from(str, 'base64').toString('binary'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
// passlib "ab64": base64 with '.' for '+', '/' kept, no padding
function ab64ToBytes(s) {
  return b64StdToBytes(String(s).replace(/\./g, '+'));
}

// ===================== sha-crypt (SHA-256 / SHA-512) =====================
// Ulrich Drepper's specification. digestFn is a sync hash over a Uint8Array.
function shaCrypt(password, salt, rounds, digestFn, outLen) {
  const pw = te(password);
  const sa = te(salt);

  const B = digestFn(cat(pw, sa, pw));                     // (1b)
  // (1a) digest A
  let aParts = [pw, sa];
  let cnt = pw.length;
  while (cnt > outLen) { aParts.push(B); cnt -= outLen; }
  aParts.push(B.slice(0, cnt));
  for (let n = pw.length; n > 0; n >>= 1) aParts.push((n & 1) ? B : pw);
  let A = digestFn(cat(...aParts));

  // DP sequence -> P
  let dpParts = [];
  for (let i = 0; i < pw.length; i++) dpParts.push(pw);
  const DP = digestFn(cat(...dpParts));
  const P = (() => { const o = new Uint8Array(pw.length); let i = 0; while (i + outLen <= pw.length) { o.set(DP, i); i += outLen; } if (i < pw.length) o.set(DP.slice(0, pw.length - i), i); return o; })();

  // DS sequence -> S
  let dsParts = [];
  const times = 16 + A[0];
  for (let i = 0; i < times; i++) dsParts.push(sa);
  const DS = digestFn(cat(...dsParts));
  const S = (() => { const o = new Uint8Array(sa.length); let i = 0; while (i + outLen <= sa.length) { o.set(DS, i); i += outLen; } if (i < sa.length) o.set(DS.slice(0, sa.length - i), i); return o; })();

  // main loop
  let C = A;
  for (let r = 0; r < rounds; r++) {
    const parts = [];
    parts.push((r & 1) ? P : C);
    if (r % 3 !== 0) parts.push(S);
    if (r % 7 !== 0) parts.push(P);
    parts.push((r & 1) ? C : P);
    C = digestFn(cat(...parts));
  }
  return C;
}

// Byte permutations for the final base64 (little tricky, per spec).
const SHA512_PERM = [
  [0, 21, 42], [22, 43, 1], [44, 2, 23], [3, 24, 45], [25, 46, 4], [47, 5, 26],
  [6, 27, 48], [28, 49, 7], [50, 8, 29], [9, 30, 51], [31, 52, 10], [53, 11, 32],
  [12, 33, 54], [34, 55, 13], [56, 14, 35], [15, 36, 57], [37, 58, 16], [59, 17, 38],
  [18, 39, 60], [40, 61, 19], [62, 20, 41],
];
const SHA256_PERM = [
  [0, 10, 20], [21, 1, 11], [12, 22, 2], [3, 13, 23], [24, 4, 14], [15, 25, 5],
  [6, 16, 26], [27, 7, 17], [18, 28, 8], [9, 19, 29],
];
function verifyShaCrypt(password, hash) {
  // $5$[rounds=N$]salt$digest   or  $6$...
  const m = /^\$([56])\$(?:rounds=(\d+)\$)?([^$]{0,16})\$(.+)$/.exec(hash);
  if (!m) return null;
  const is512 = m[1] === '6';
  const rounds = m[2] ? Math.min(999999999, Math.max(1000, parseInt(m[2], 10))) : 5000;
  const salt = m[3];
  const digestFn = is512 ? sha512 : sha256;
  const outLen = is512 ? 64 : 32;
  const C = shaCrypt(password, salt, rounds, digestFn, outLen);
  let encoded;
  if (is512) {
    let out = '';
    for (const [a, b, c] of SHA512_PERM) out += b64From24(C[a], C[b], C[c], 4);
    out += b64From24(0, 0, C[63], 2);
    encoded = out;
  } else {
    let out = '';
    for (const [a, b, c] of SHA256_PERM) out += b64From24(C[a], C[b], C[c], 4);
    out += b64From24(0, C[31], C[30], 3);
    encoded = out;
  }
  const match = timingSafeEqual(te(encoded), te(m[4]));
  return { match, name: is512 ? 'sha512-crypt' : 'sha256-crypt', detail: `rounds=${rounds}` };
}

// ===================== md5-crypt ($1$) and apr1 ($apr1$) =====================
function md5CryptCore(password, salt, magic) {
  const pw = te(password);
  const sa = te(salt);
  const magicB = te(magic);

  const alt = md5(cat(pw, sa, pw));
  let ctxParts = [pw, magicB, sa];
  let pl = pw.length;
  while (pl > 0) { ctxParts.push(alt.slice(0, pl > 16 ? 16 : pl)); pl -= 16; }
  for (let i = pw.length; i > 0; i >>= 1) ctxParts.push((i & 1) ? new Uint8Array([0]) : pw.slice(0, 1));
  let digest = md5(cat(...ctxParts));

  for (let i = 0; i < 1000; i++) {
    const parts = [];
    parts.push((i & 1) ? pw : digest);
    if (i % 3 !== 0) parts.push(sa);
    if (i % 7 !== 0) parts.push(pw);
    parts.push((i & 1) ? digest : pw);
    digest = md5(cat(...parts));
  }
  // final base64 (md5-crypt order)
  const perm = [[0, 6, 12], [1, 7, 13], [2, 8, 14], [3, 9, 15], [4, 10, 5]];
  let out = '';
  for (const [a, b, c] of perm) out += b64From24(digest[a], digest[b], digest[c], 4);
  out += b64From24(0, 0, digest[11], 2);
  return out;
}
function verifyMd5Crypt(password, hash) {
  const m = /^\$(1|apr1)\$([^$]{0,8})\$(.+)$/.exec(hash);
  if (!m) return null;
  const magic = m[1] === 'apr1' ? '$apr1$' : '$1$';
  const encoded = md5CryptCore(password, m[2], magic);
  return { match: timingSafeEqual(te(encoded), te(m[3])), name: m[1] === 'apr1' ? 'apr1-md5' : 'md5-crypt' };
}

// ===================== hash builders (used by the crack fast paths) =====================
// Parse "$6$rounds=N$salt$..." / "$5$salt" / bare "salt" into { salt, rounds, explicitRounds }.
function parseCryptSalt(salt, magic, maxLen) {
  let s = String(salt == null ? '' : salt);
  let rounds = null;
  if (s.startsWith(magic)) s = s.slice(magic.length);
  const r = /^rounds=(\d+)\$/.exec(s);
  if (r) { rounds = parseInt(r[1], 10); s = s.slice(r[0].length); }
  s = s.split('$')[0].slice(0, maxLen);
  return { salt: s, rounds };
}
/** sha512-crypt ($6$) or sha256-crypt ($5$) MCF string, per Drepper's spec. */
export function shaCryptString(password, salt, rounds = null, variant = 6) {
  const magic = `$${variant}$`;
  const ps = parseCryptSalt(salt, magic, 16);
  const want = rounds != null ? rounds : ps.rounds;
  const r = want == null ? 5000 : Math.min(999999999, Math.max(1000, want));
  const is512 = variant === 6;
  const C = shaCrypt(password, ps.salt, r, is512 ? sha512 : sha256, is512 ? 64 : 32);
  let out = '';
  if (is512) { for (const [a, b, c] of SHA512_PERM) out += b64From24(C[a], C[b], C[c], 4); out += b64From24(0, 0, C[63], 2); }
  else { for (const [a, b, c] of SHA256_PERM) out += b64From24(C[a], C[b], C[c], 4); out += b64From24(0, C[31], C[30], 3); }
  return `${magic}${want != null ? `rounds=${r}$` : ''}${ps.salt}$${out}`;
}
/** md5-crypt ($1$) or Apache apr1 ($apr1$) MCF string. */
export function md5CryptString(password, salt, magic = '$1$') {
  const ps = parseCryptSalt(salt, magic, 8);
  return `${magic}${ps.salt}$${md5CryptCore(password, ps.salt, magic)}`;
}

// ===================== main dispatcher =====================
export function verifyPasswordHash(input, storedHash) {
  const password = input == null ? '' : String(input);
  const hash = (storedHash == null ? '' : String(storedHash)).trim();
  if (!hash) return 'Error: no stored hash. Put the hash to check in the parameter field.';

  try {
    // bcrypt $2a/$2b/$2y
    let m = /^\$2[abxy]\$(\d{2})\$[./A-Za-z0-9]{53}$/.exec(hash);
    if (m) {
      const normalised = hash.replace(/^\$2y\$/, '$2b$');
      const ok = bcryptjs.compareSync(password, normalised);
      return result(ok, 'bcrypt', `cost ${parseInt(m[1], 10)}`);
    }

    // Argon2 $argon2id/i/d$v=19$m=..,t=..,p=..$salt$hash
    m = /^\$argon2(id|i|d)\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$/.exec(hash);
    if (m) {
      const variant = 'argon2' + m[1];
      const fn = m[1] === 'i' ? argon2i : m[1] === 'd' ? argon2d : argon2id;
      const salt = b64StdToBytes(m[6]);
      const expected = b64StdToBytes(m[7]);
      const derived = fn(te(password), salt, { t: +m[4], m: +m[3], p: +m[5], dkLen: expected.length });
      return result(timingSafeEqual(derived, expected), variant, `m=${m[3]},t=${m[4]},p=${m[5]}`);
    }

    // scrypt passlib: $scrypt$ln=NN,r=NN,p=NN$salt$hash  (ab64)
    m = /^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]*)\$([^$]+)$/.exec(hash);
    if (m) {
      const salt = ab64ToBytes(m[4]);
      const expected = ab64ToBytes(m[5]);
      const derived = nobleScrypt(te(password), salt, { N: 1 << +m[1], r: +m[2], p: +m[3], dkLen: expected.length });
      return result(timingSafeEqual(derived, expected), 'scrypt', `ln=${m[1]},r=${m[2]},p=${m[3]}`);
    }
    // scrypt $7$ (Tarsnap/MCF): $7$<params><salt>$<hash>
    m = /^\$7\$([A-Za-z0-9./]{11})\$([A-Za-z0-9./]+)$/.exec(hash);
    if (m) {
      try {
        const pbytes = decode7Params(m[1]);
        const salt = ab64ToBytes(m[1].slice(3));
        const expected = ab64ToBytes(m[2]);
        const derived = nobleScrypt(te(password), salt, { N: pbytes.N, r: pbytes.r, p: pbytes.p, dkLen: expected.length });
        return result(timingSafeEqual(derived, expected), 'scrypt', `N=${pbytes.N},r=${pbytes.r},p=${pbytes.p}`);
      } catch (e) { return `unsupported hash type: scrypt ($7$ params could not be parsed)`; }
    }

    // Django pbkdf2_sha256$iters$salt$b64  (also pbkdf2_sha1)
    m = /^pbkdf2_(sha256|sha1|sha512)\$(\d+)\$([^$]+)\$(.+)$/.exec(hash);
    if (m) {
      const algo = m[1].toUpperCase().replace('SHA', 'SHA-');
      const expected = b64StdToBytes(m[4]);
      const derived = noblePbkdf2(nobleHash(m[1]), te(password), te(m[3]), { c: +m[2], dkLen: expected.length });
      return result(timingSafeEqual(derived, expected), `django-pbkdf2-${m[1]}`, `${m[2]} iters`);
    }

    // Werkzeug pbkdf2:sha256:iters$salt$hex   (older) / with digest suffix
    m = /^pbkdf2:(sha1|sha256|sha512)(?::(\d+))?\$([^$]+)\$([0-9a-fA-F]+)$/.exec(hash);
    if (m) {
      const iters = m[2] ? +m[2] : 260000;
      const expected = hexToBytes(m[4]);
      const derived = noblePbkdf2(nobleHash(m[1]), te(password), te(m[3]), { c: iters, dkLen: expected.length });
      return result(timingSafeEqual(derived, expected), `werkzeug-pbkdf2-${m[1]}`, `${iters} iters`);
    }

    // passlib $pbkdf2-sha256$iters$salt_ab64$hash_ab64
    m = /^\$pbkdf2-(sha256|sha1|sha512)\$(\d+)\$([^$]*)\$([^$]+)$/.exec(hash);
    if (m) {
      const salt = ab64ToBytes(m[3]);
      const expected = ab64ToBytes(m[4]);
      const derived = noblePbkdf2(nobleHash(m[1]), te(password), salt, { c: +m[2], dkLen: expected.length });
      return result(timingSafeEqual(derived, expected), `pbkdf2-${m[1]}`, `${m[2]} iters`);
    }

    // phpass / WordPress / phpBB: $P$ or $H$
    if (/^\$[PH]\$[./0-9A-Za-z]{30,}$/.test(hash)) {
      return result(phpassVerify(password, hash), 'phpass');
    }

    // sha256/512-crypt
    if (/^\$[56]\$/.test(hash)) {
      const r = verifyShaCrypt(password, hash);
      if (r) return result(r.match, r.name, r.detail);
    }
    // md5-crypt / apr1
    if (/^\$(1|apr1)\$/.test(hash)) {
      const r = verifyMd5Crypt(password, hash);
      if (r) return result(r.match, r.name);
    }

    // Explicit NTLM prefix
    m = /^ntlm:([0-9a-fA-F]{32})$/i.exec(hash);
    if (m) return result(eqHexCI(hashNtlm(password), m[1]), 'NTLM');
    m = /^(md5|sha1|sha256|sha512):([0-9a-fA-F]+)$/i.exec(hash);
    if (m) {
      const want = m[2];
      const got = rawHex(m[1].toLowerCase(), password);
      if (got.length !== want.length) return `no match (${m[1].toLowerCase()})`;
      return result(eqHexCI(got, want), m[1].toLowerCase());
    }

    // Bare hex: raw digest by length. 32 hex is ambiguous MD5 vs NTLM: try both.
    if (/^[0-9a-fA-F]+$/.test(hash)) {
      const want = hash.toLowerCase();
      switch (hash.length) {
        case 32: {
          const md5hit = eqHexCI(rawHex('md5', password), want);
          const ntlmhit = eqHexCI(hashNtlm(password), want);
          if (md5hit && ntlmhit) return 'match (MD5 and NTLM both match)';
          if (md5hit) return 'match (MD5)';
          if (ntlmhit) return 'match (NTLM)';
          return 'no match (MD5 or NTLM, 32-hex ambiguous)';
        }
        case 40: return result(eqHexCI(rawHex('sha1', password), want), 'SHA-1');
        case 64: return result(eqHexCI(rawHex('sha256', password), want), 'SHA-256');
        case 128: return result(eqHexCI(rawHex('sha512', password), want), 'SHA-512');
        default:
          return `unsupported hash type: ${hash.length}-char hex digest (no known raw digest of this length)`;
      }
    }

    // Recognised-but-unsupported prefixes
    const pref = /^\$([a-z0-9-]+)\$/i.exec(hash);
    if (pref) return `unsupported hash type: ${pref[1]}`;
    return 'unsupported hash type: unrecognised format';
  } catch (e) {
    return `Error verifying hash: ${e.message}`;
  }
}

function result(match, name, detail) {
  const d = detail ? `, ${detail}` : '';
  return match ? `match (${name}${d})` : `no match (${name}${d})`;
}
function nobleHash(name) {
  if (name === 'sha1') return sha1;
  if (name === 'sha512') return sha512;
  return sha256;
}
function rawHex(name, password) {
  if (name === 'md5') return toHex(md5(te(password)));
  if (name === 'sha1') return toHex(sha1(te(password)));
  if (name === 'sha256') return toHex(sha256(te(password)));
  if (name === 'sha512') return toHex(sha512(te(password)));
  return '';
}
function hexToBytes(h) { const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; }

// scrypt $7$ parameter decode (11-char field: 1 logN-ish + 10). Tarsnap format:
// N = 2^params[0]; then r (4 bytes) and p (4 bytes) little-endian in next bytes.
function decode7Params(field) {
  const bytes = ab64ToBytes(field);
  const logN = bytes[0];
  const r = bytes[1] | (bytes[2] << 8) | (bytes[3] << 16) | (bytes[4] << 24);
  const p = bytes[5] | (bytes[6] << 8) | (bytes[7] << 16) | (bytes[8] << 24);
  return { N: 1 << logN, r: r >>> 0, p: p >>> 0 };
}
