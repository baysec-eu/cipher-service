// Signature + RSA scheme variants (category 'signatures').
//
// Browser-safe ESM. Uses WebCrypto for the RSA schemes it natively supports
// (RSA-PSS, RSA-OAEP, RSASSA-PKCS1-v1_5) and @noble/curves for the EdDSA
// prehash/context variants. RSAES-PKCS1-v1_5 ENCRYPTION is not in WebCrypto,
// so it is implemented from scratch with BigInt modular exponentiation on a
// parsed key (non-constant-time; this is a CTF/analysis tool, not a timing-
// hardened library). LMS/HSS verification (RFC 8554) is implemented from
// scratch over SHA-256 (WOTS+ chains + Merkle path). XMSS is intentionally
// not shipped (no RFC 8391 known-answer vector to validate against).
//
// Conventions (mirrors cipher/curves.js):
//   - sign/encrypt: input = message/plaintext (UTF-8 text). Output = base64
//     (RSA) or hex (EdDSA) string.
//   - verify: input = message; the signature is a parameter (base64 or hex).
//     Returns 'valid' / 'invalid' and NEVER throws on bad input.
//   - decrypt: input = ciphertext (base64 or hex). Returns UTF-8 plaintext, or
//     a clear error string; never throws.

import { stepNote } from '../pipeline/stepNotes.js';
import { ed25519ph, ed25519ctx } from '@noble/curves/ed25519.js';
import { ed448ph } from '@noble/curves/ed448.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  loadRsaKey, importRsaWebCrypto, decodeBinary, decodeBinaryCandidates, decodeBinaryFit, encodeBinary, dataUrlToBytes, HASH_FNS
} from '../crypto/keyLoader.js';
import { loadFamilyKey } from '../crypto/keyFamilies.js';

// ---- byte / encoding helpers ----------------------------------------------

// Message decoder for sign/verify inputs: a value that is entirely valid hex
// (even length) is taken as raw bytes, otherwise as UTF-8 text. This lets
// binary messages (and the RFC/Wycheproof hex vectors) be signed/verified
// while keeping sign<->verify round-trips exact (both sides decode the same
// input string identically). RSA encryption plaintext stays UTF-8 only, so
// its decrypt-to-text round-trip is unambiguous.
// Bytes come first: a binary pipeline value (an uploaded file, or the bytes a
// previous step produced) reaches 'signatures' ops as a data: URL, which must
// be signed as its decoded bytes, never as the text of the URL.
function decodeMessage(input) {
  if (input instanceof Uint8Array) return input;
  const s = String(input == null ? '' : input);
  const du = dataUrlToBytes(s);
  if (du) return du;
  if (looksLikeHex(s)) return hexToBytes(s.trim());
  return utf8ToBytes(s);
}

function stripNonHex(s) {
  return String(s == null ? '' : s).replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '');
}

function looksLikeHex(s) {
  const t = String(s == null ? '' : s).trim();
  return t.length >= 2 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t);
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const clean = String(b64 == null ? '' : b64).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToText(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return bytesToHex(bytes);
  }
}

function getRandomBytes(n) {
  const out = new Uint8Array(n);
  (globalThis.crypto || globalThis.window?.crypto).getRandomValues(out);
  return out;
}

const HASHES = { 'SHA-1': 20, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 };

function normalizeHash(h) {
  const v = String(h || '').trim().toUpperCase().replace(/^SHA(\d)/, 'SHA-$1');
  return HASHES[v] ? v : 'SHA-256';
}

// ---- BigInt helpers --------------------------------------------------------

function bytesToBigInt(bytes) {
  let x = 0n;
  for (let i = 0; i < bytes.length; i++) x = (x << 8n) | BigInt(bytes[i]);
  return x;
}

function bigIntToBytes(x, len) {
  const out = new Uint8Array(len);
  let v = x;
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v !== 0n) throw new Error('integer too large for modulus');
  return out;
}

function modPow(base, exp, mod) {
  let result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

// ---- RSA schemes (all keys go through the shared loader) -------------------
//
// Parameters shared by every RSA scheme op:
//   rsaKey         any key form keyLoader.js accepts (PEM / DER / JWK / OpenSSH /
//                  n,e,d / the whole Generate RSA Key Pair output)
//   keyPassphrase  passphrase for an encrypted private key (optional)
//   rsaMsgFormat   how the message / plaintext input is read: auto (hex when the
//                  whole input is hex, else UTF-8 text) | text | hex | base64
//   rsaOutFormat   signature / ciphertext output: base64 | hex | base64url
//   rsaInFormat    how a signature / ciphertext is read: auto | hex | base64
//   rsaPlainFormat decrypted output: text | hex | base64

function readMessage(input, fmt, dflt) {
  const f = String(fmt || dflt || 'auto').toLowerCase();
  const s = String(input == null ? '' : input);
  const du = dataUrlToBytes(s);
  if (du) return du;
  if (f === 'auto') return decodeMessage(s);
  return decodeBinary(s, f).bytes;
}

function readRsaBlob(value, fmt, k, what) {
  const kLen = Math.ceil(k.bits / 8);
  // auto: the hex / base64 reading of exactly kLen bytes (hex first when both
  // would fit, which the key-size length rules out in practice)
  let cands;
  try { cands = decodeBinaryCandidates(value, fmt || 'auto', (b) => b.length === kLen); }
  catch (e) { throw new Error(`${what} could not be read (${e.message}); give it as base64 or hex`); }
  const r = cands[0];
  if (r.bytes.length !== kLen) {
    throw new Error(`${what} is ${r.bytes.length} bytes (read as ${r.as}), but an RSA-${k.bits} key needs exactly ${kLen} bytes - wrong key, or wrong ${what} encoding`);
  }
  return r.bytes;
}

function plainOut(bytes, fmt) {
  const f = String(fmt || 'text').toLowerCase();
  if (f === 'hex') return bytesToHex(bytes);
  if (f === 'base64') return bytesToBase64(bytes);
  return bytesToText(bytes);
}

function outBlob(bytes, fmt) { return encodeBinary(new Uint8Array(bytes), fmt || 'base64'); }

function subtle() {
  const c = globalThis.crypto || globalThis.window?.crypto;
  if (!c || !c.subtle) throw new Error('WebCrypto not available in this environment');
  return c.subtle;
}

// saltLength: '' | 'digest' -> hash length, 'max' -> emLen - hLen - 2,
// 'auto' -> detect when verifying (digest when signing), or a number of bytes.
function resolveSalt(saltLength, hash, k, verifying) {
  const hLen = HASHES[hash];
  const emLen = Math.ceil((k.bits - 1) / 8);
  const v = String(saltLength == null ? '' : saltLength).trim().toLowerCase();
  if (v === '' || v === 'digest' || v === 'hash') return hLen;
  if (v === 'max') return emLen - hLen - 2;
  if (v === 'auto') return verifying ? 'auto' : hLen;
  const n = parseInt(v, 10);
  if (!Number.isFinite(n) || n < 0) throw new Error(`salt length "${saltLength}" is not valid (use digest, max, auto or a number of bytes)`);
  if (n > emLen - hLen - 2) throw new Error(`salt length ${n} is too large for an RSA-${k.bits} key with ${hash} (max ${emLen - hLen - 2})`);
  return n;
}

function mgf1(H, seed, len) {
  const out = new Uint8Array(len);
  let off = 0;
  for (let c = 0; off < len; c++) {
    const h = H(concatBytes(seed, new Uint8Array([(c >>> 24) & 255, (c >>> 16) & 255, (c >>> 8) & 255, c & 255])));
    out.set(h.subarray(0, Math.min(h.length, len - off)), off);
    off += h.length;
  }
  return out;
}
function concatBytes(...a) {
  const out = new Uint8Array(a.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
}

// EMSA-PSS-VERIFY (RFC 8017 9.1.2) with optional salt-length auto-detection,
// which WebCrypto cannot do (it needs the exact salt length).
export function pssVerifyRaw(k, hash, mBytes, sig, salt) {
  const H = HASH_FNS[hash];
  const hLen = HASHES[hash];
  const s = bytesToBigInt(sig);
  if (s >= k.n) return false;
  const emBits = k.bits - 1;
  const emLen = Math.ceil(emBits / 8);
  const m = modPow(s, k.e, k.n);
  let EM;
  try { EM = bigIntToBytes(m, emLen); } catch { return false; }
  if (emLen < hLen + 2 || EM[emLen - 1] !== 0xbc) return false;
  const dbLen = emLen - hLen - 1;
  const maskedDB = EM.subarray(0, dbLen);
  const Hh = EM.subarray(dbLen, dbLen + hLen);
  const topBits = 8 * emLen - emBits;
  if (topBits && (maskedDB[0] >> (8 - topBits)) !== 0) return false;
  const DB = mgf1(H, Hh, dbLen);
  for (let i = 0; i < dbLen; i++) DB[i] ^= maskedDB[i];
  if (topBits) DB[0] &= 0xff >> topBits;
  let sLen;
  if (salt === 'auto') {
    let i = 0;
    while (i < dbLen && DB[i] === 0) i++;
    if (i >= dbLen || DB[i] !== 0x01) return false;
    sLen = dbLen - i - 1;
  } else {
    sLen = salt;
    const sep = dbLen - sLen - 1;
    if (sep < 0) return false;
    for (let i = 0; i < sep; i++) if (DB[i] !== 0) return false;
    if (DB[sep] !== 0x01) return false;
  }
  const saltBytes = DB.subarray(dbLen - sLen);
  const mPrime = concatBytes(new Uint8Array(8), H(mBytes), saltBytes);
  const h2 = H(mPrime);
  let diff = 0;
  for (let i = 0; i < hLen; i++) diff |= h2[i] ^ Hh[i];
  return diff === 0;
}

// ===========================================================================
// RSA-PSS
// ===========================================================================

export async function rsa_pss_sign(input, rsaKey = '', sigHash = 'SHA-256', saltLength, rsaMsgFormat, rsaOutFormat, keyPassphrase) {
  const hash = normalizeHash(sigHash);
  const k = await loadRsaKey(rsaKey, { need: 'private', passphrase: keyPassphrase, opName: 'RSA-PSS Sign' });
  const salt = resolveSalt(saltLength, hash, k, false);
  const key = await importRsaWebCrypto(k, 'RSA-PSS', hash, ['sign']);
  const sig = await subtle().sign({ name: 'RSA-PSS', saltLength: salt }, key, readMessage(input, rsaMsgFormat, 'auto'));
  return outBlob(sig, rsaOutFormat);
}

export async function rsa_pss_verify(input, rsaSignature = '', rsaKey = '', sigHash = 'SHA-256', saltLength, rsaMsgFormat, rsaInFormat) {
  let k;
  try { k = await loadRsaKey(rsaKey, { need: 'public', opName: 'RSA-PSS Verify' }); }
  catch (e) { return 'Error: ' + e.message; }
  try {
    const hash = normalizeHash(sigHash);
    const salt = resolveSalt(saltLength, hash, k, true);
    const sig = readRsaBlob(rsaSignature, rsaInFormat, k, 'signature');
    return pssVerifyRaw(k, hash, readMessage(input, rsaMsgFormat, 'auto'), sig, salt) ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

// ===========================================================================
// RSA-OAEP (WebCrypto; the same hash is used for OAEP and MGF1)
// ===========================================================================

// label: UTF-8 text, or bytes read per the Label format select
function oaepParams(label) {
  const p = { name: 'RSA-OAEP' };
  if (label instanceof Uint8Array) { if (label.length) p.label = label; return p; }
  const l = String(label == null ? '' : label);
  if (l.length) p.label = utf8ToBytes(l);
  return p;
}

export async function rsa_oaep_encrypt(input, rsaKey = '', sigHash = 'SHA-256', oaepLabel = '', rsaMsgFormat, rsaOutFormat) {
  const hash = normalizeHash(sigHash);
  const k = await loadRsaKey(rsaKey, { need: 'public', opName: 'RSA-OAEP Encrypt' });
  const msg = readMessage(input, rsaMsgFormat, 'text');
  const max = Math.ceil(k.bits / 8) - 2 * HASHES[hash] - 2;
  if (msg.length > max) throw new Error(`message is ${msg.length} bytes; RSA-OAEP with an RSA-${k.bits} key and ${hash} fits at most ${max} bytes (encrypt a symmetric key instead)`);
  const key = await importRsaWebCrypto(k, 'RSA-OAEP', hash, ['encrypt']);
  const ct = await subtle().encrypt(oaepParams(oaepLabel), key, msg);
  return outBlob(ct, rsaOutFormat);
}

// oaepFallback (default on): when decryption with SHA-256 fails, SHA-1 (the
// OpenSSL / pkeyutl default) is tried. Only for SHA-256: a recipe that chose
// SHA-1/384/512 is never retried; the op cannot tell a chosen SHA-256 from
// the default, so switching the fallback off is the explicit "SHA-256 only".
// There is no note channel: the plaintext is returned unchanged.
export async function rsa_oaep_decrypt(input, rsaKey = '', sigHash = 'SHA-256', oaepLabel = '', rsaInFormat, rsaPlainFormat, keyPassphrase, oaepFallback = true) {
  try {
    const hash = normalizeHash(sigHash);
    const k = await loadRsaKey(rsaKey, { need: 'private', passphrase: keyPassphrase, opName: 'RSA-OAEP Decrypt' });
    const ct = readRsaBlob(input, rsaInFormat, k, 'ciphertext');
    const tryHash = async (h) => subtle().decrypt(oaepParams(oaepLabel), await importRsaWebCrypto(k, 'RSA-OAEP', h, ['decrypt']), ct);
    let pt;
    try { pt = await tryHash(hash); }
    catch {
      const fb = !(oaepFallback === false || oaepFallback === 'false');
      if (fb && hash === 'SHA-256') { try { pt = await tryHash('SHA-1'); stepNote('OAEP: SHA-256 failed, SHA-1 used'); } catch { /* reported below */ } }
      if (!pt) throw new Error(`decryption failed - check that the key, the hash (${hash}${fb && hash === 'SHA-256' ? ', SHA-1 also tried' : ''}) and the label match the ones used to encrypt`);
    }
    return plainOut(new Uint8Array(pt), rsaPlainFormat);
  } catch (e) {
    return 'Error: RSA-OAEP decryption failed (' + (e && e.message ? e.message : 'bad input or wrong key/label/hash') + ')';
  }
}

// ===========================================================================
// RSASSA-PKCS1-v1_5 (WebCrypto)
// ===========================================================================

export async function rsa_pkcs1v15_sign(input, rsaKey = '', sigHash = 'SHA-256', rsaMsgFormat, rsaOutFormat, keyPassphrase) {
  const hash = normalizeHash(sigHash);
  const k = await loadRsaKey(rsaKey, { need: 'private', passphrase: keyPassphrase, opName: 'RSA PKCS#1 v1.5 Sign' });
  const key = await importRsaWebCrypto(k, 'RSASSA-PKCS1-v1_5', hash, ['sign']);
  const sig = await subtle().sign('RSASSA-PKCS1-v1_5', key, readMessage(input, rsaMsgFormat, 'auto'));
  return outBlob(sig, rsaOutFormat);
}

export async function rsa_pkcs1v15_verify(input, rsaSignature = '', rsaKey = '', sigHash = 'SHA-256', rsaMsgFormat, rsaInFormat) {
  let k;
  try { k = await loadRsaKey(rsaKey, { need: 'public', opName: 'RSA PKCS#1 v1.5 Verify' }); }
  catch (e) { return 'Error: ' + e.message; }
  try {
    const hash = normalizeHash(sigHash);
    const sig = readRsaBlob(rsaSignature, rsaInFormat, k, 'signature');
    const key = await importRsaWebCrypto(k, 'RSASSA-PKCS1-v1_5', hash, ['verify']);
    const ok = await subtle().verify('RSASSA-PKCS1-v1_5', key, sig, readMessage(input, rsaMsgFormat, 'auto'));
    return ok ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

// ===========================================================================
// RSAES-PKCS1-v1_5 ENCRYPTION (from scratch, not in WebCrypto)
// EME-PKCS1-v1_5 padding (RFC 8017 section 7.2) + textbook modpow.
// Non-constant-time: acceptable for an offline analysis tool.
// ===========================================================================

export async function rsa_pkcs1v15_encrypt(input, rsaKey = '', rsaMsgFormat, rsaOutFormat) {
  const k = await loadRsaKey(rsaKey, { need: 'public', opName: 'RSA PKCS#1 v1.5 Encrypt' });
  const kLen = Math.ceil(k.bits / 8);
  const msg = readMessage(input, rsaMsgFormat, 'text');
  if (msg.length > kLen - 11) {
    throw new Error(`message too long for RSAES-PKCS1-v1_5 (max ${kLen - 11} bytes for this ${kLen * 8}-bit key)`);
  }
  // EM = 0x00 || 0x02 || PS (nonzero, >= 8 bytes) || 0x00 || M
  const em = new Uint8Array(kLen);
  em[1] = 0x02;
  const psLen = kLen - msg.length - 3;
  const ps = getRandomBytes(psLen);
  for (let i = 0; i < psLen; i++) {
    let b = ps[i];
    while (b === 0) b = getRandomBytes(1)[0];
    em[2 + i] = b;
  }
  em.set(msg, kLen - msg.length);
  const c = modPow(bytesToBigInt(em), k.e, k.n);
  return outBlob(bigIntToBytes(c, kLen), rsaOutFormat);
}

export async function rsa_pkcs1v15_decrypt(input, rsaKey = '', rsaInFormat, rsaPlainFormat, keyPassphrase) {
  try {
    const k = await loadRsaKey(rsaKey, { need: 'private', passphrase: keyPassphrase, opName: 'RSA PKCS#1 v1.5 Decrypt' });
    const kLen = Math.ceil(k.bits / 8);
    const c = bytesToBigInt(readRsaBlob(input, rsaInFormat, k, 'ciphertext'));
    if (c >= k.n) return 'Error: ciphertext representative out of range';
    const m = modPow(c, k.d, k.n);
    const em = bigIntToBytes(m, kLen);
    if (em[0] !== 0x00 || em[1] !== 0x02) return 'Error: PKCS#1 v1.5 decryption error (bad block type) - wrong key, or the data was not encrypted with PKCS#1 v1.5 padding';
    let i = 2;
    while (i < em.length && em[i] !== 0x00) i++;
    if (i < 10 || i >= em.length) return 'Error: PKCS#1 v1.5 decryption error (malformed padding)';
    return plainOut(em.slice(i + 1), rsaPlainFormat);
  } catch (e) {
    return 'Error: RSAES-PKCS1-v1_5 decryption failed (' + (e && e.message ? e.message : 'bad input') + ')';
  }
}

// ===========================================================================
// EdDSA prehash / context variants (RFC 8032, @noble/curves)
// ===========================================================================

// Keys: keygen output, PEM (PKCS#8 / SPKI), OpenSSH, JWK or hex (shared loader).
async function edKey(value, fam, need, label) {
  if (need === 'private' && (value == null || !String(value).trim())) throw new Error('missing private key');
  return loadFamilyKey(value, { family: fam, need, opName: label });
}
// auto hex / base64, preferring the reading of the scheme's signature length
function edSig(value, len) {
  const s = String(value == null ? '' : value);
  const m = /Signature\s*[:=]\s*([0-9a-fA-F]+)/.exec(s);
  return decodeBinaryFit(m ? m[1] : s.trim(), 'auto', (b) => b.length === len, 'Signature').bytes;
}
const edKeyErr = (e) => (/^this is |needs the public key/.test(e.message) ? 'Error: ' + e.message : 'invalid');

async function edPhSign(scheme, input, privateKeyHex, fam, label, opts) {
  const k = await edKey(privateKeyHex, fam, 'private', label);
  return bytesToHex(scheme.sign(decodeMessage(input), k.sk, opts));
}

async function edPhVerify(scheme, input, signatureHex, publicKeyHex, fam, label, opts) {
  let sig, pk;
  try { pk = (await edKey(publicKeyHex, fam, 'public', label)).pk; } catch (e) { return edKeyErr(e); }
  try { sig = edSig(signatureHex, scheme.lengths.signature); } catch { return 'invalid'; }
  try {
    return scheme.verify(sig, decodeMessage(input), pk, opts) ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

export function ed25519ph_sign(input, edPrivateKey = '') {
  return edPhSign(ed25519ph, input, edPrivateKey, 'ed25519', 'Ed25519ph Sign');
}
export function ed25519ph_verify(input, edSignature = '', edPublicKey = '') {
  return edPhVerify(ed25519ph, input, edSignature, edPublicKey, 'ed25519', 'Ed25519ph Verify');
}

// Ed448ph context (RFC 8032): absent / empty = the empty context.
function ed448Ctx(c) {
  if (c == null || c === '') return undefined;
  const b = c instanceof Uint8Array ? c : utf8ToBytes(String(c));
  if (b.length > 255) throw new Error(`context is ${b.length} bytes; RFC 8032 allows 0-255`);
  return b.length ? { context: b } : undefined;
}
export function ed448ph_sign(input, edPrivateKey = '', edContext = '') {
  const opts = ed448Ctx(edContext);
  return edPhSign(ed448ph, input, edPrivateKey, 'ed448', 'Ed448ph Sign', opts);
}
export function ed448ph_verify(input, edSignature = '', edPublicKey = '', edContext = '') {
  const opts = ed448Ctx(edContext);
  return edPhVerify(ed448ph, input, edSignature, edPublicKey, 'ed448', 'Ed448ph Verify', opts);
}

// context: UTF-8 text, or bytes read per the Context format select
const edContextBytes = (c) => (c instanceof Uint8Array ? c : utf8ToBytes(String(c == null ? '' : c)));

export async function ed25519ctx_sign(input, edPrivateKey = '', edContext = '') {
  const k = await edKey(edPrivateKey, 'ed25519', 'private', 'Ed25519ctx Sign');
  const context = edContextBytes(edContext);
  return bytesToHex(ed25519ctx.sign(decodeMessage(input), k.sk, { context }));
}

export async function ed25519ctx_verify(input, edSignature = '', edPublicKey = '', edContext = '') {
  let sig, pk;
  try { pk = (await edKey(edPublicKey, 'ed25519', 'public', 'Ed25519ctx Verify')).pk; } catch (e) { return edKeyErr(e); }
  try { sig = edSig(edSignature, ed25519ctx.lengths.signature); } catch { return 'invalid'; }
  try {
    const context = edContextBytes(edContext);
    return ed25519ctx.verify(sig, decodeMessage(input), pk, { context }) ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

// ===========================================================================
// LMS / HSS verification (RFC 8554, from scratch over SHA-256)
// Verify-only: signing is stateful and deliberately not provided.
// ===========================================================================

// LM-OTS parameter sets (Table 1). All SHA-256, n = 32.
const LMOTS_PARAMS = {
  1: { n: 32, w: 1, p: 265, ls: 7, name: 'LMOTS_SHA256_N32_W1' },
  2: { n: 32, w: 2, p: 133, ls: 6, name: 'LMOTS_SHA256_N32_W2' },
  3: { n: 32, w: 4, p: 67, ls: 4, name: 'LMOTS_SHA256_N32_W4' },
  4: { n: 32, w: 8, p: 34, ls: 0, name: 'LMOTS_SHA256_N32_W8' }
};
// LMS parameter sets (Table 2). All SHA-256, m = 32.
const LMS_PARAMS = {
  5: { m: 32, h: 5, name: 'LMS_SHA256_M32_H5' },
  6: { m: 32, h: 10, name: 'LMS_SHA256_M32_H10' },
  7: { m: 32, h: 15, name: 'LMS_SHA256_M32_H15' },
  8: { m: 32, h: 20, name: 'LMS_SHA256_M32_H20' },
  9: { m: 32, h: 25, name: 'LMS_SHA256_M32_H25' }
};
const D_PBLC = 0x8080, D_MESG = 0x8181, D_LEAF = 0x8282, D_INTR = 0x8383;

function cat(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let k = 0;
  for (const a of arrays) { out.set(a, k); k += a.length; }
  return out;
}
const H = (...parts) => sha256(cat(...parts));
const u32 = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const u16 = (n) => new Uint8Array([(n >>> 8) & 255, n & 255]);
const u8 = (n) => new Uint8Array([n & 255]);
const r32 = (b, o) => (((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0);
function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// coef(S, i, w): the i-th w-bit value of S (RFC 8554 section 3.1.3).
function coef(S, i, w) {
  return ((2 ** w - 1) & (S[Math.floor((i * w) / 8)] >> (8 - (w * (i % (8 / w)) + w))));
}
// Checksum (Algorithm 2). Returns a 16-bit value (already left-shifted by ls).
function cksm(S, w, ls, n) {
  let sum = 0;
  const total = (n * 8) / w;
  for (let i = 0; i < total; i++) sum += (2 ** w - 1) - coef(S, i, w);
  return (sum << ls) & 0xffff;
}

// Algorithm 4b: compute LM-OTS public key candidate Kc. Returns null on error.
function lmotsCandidate(otsSig, message, pubtype, I, q) {
  const pr = LMOTS_PARAMS[pubtype];
  if (!pr) return null;
  const { n, w, p, ls } = pr;
  if (otsSig.length !== 4 + n * (p + 1)) return null;
  if (r32(otsSig, 0) !== pubtype) return null;
  const C = otsSig.slice(4, 4 + n);
  const y = [];
  for (let i = 0; i < p; i++) y.push(otsSig.slice(4 + n + i * n, 4 + n + (i + 1) * n));
  const Q = H(I, u32(q), u16(D_MESG), C, message);
  const Qc = cat(Q, u16(cksm(Q, w, ls, n)));
  const z = [];
  for (let i = 0; i < p; i++) {
    const a = coef(Qc, i, w);
    let tmp = y[i];
    for (let j = a; j < 2 ** w - 1; j++) tmp = H(I, u32(q), u16(i), u8(j), tmp);
    z.push(tmp);
  }
  return H(I, u32(q), u16(D_PBLC), ...z);
}

// LMS signature byte length starting at offset (for HSS parsing). null on error.
function lmsSigLength(sig, off) {
  if (off + 8 > sig.length) return null;
  const otssigtype = r32(sig, off + 4);
  const op = LMOTS_PARAMS[otssigtype];
  if (!op) return null;
  const { n, p } = op;
  const lmTypeOff = off + 8 + n * (p + 1);
  if (lmTypeOff + 4 > sig.length) return null;
  const lmstype = r32(sig, lmTypeOff);
  const lp = LMS_PARAMS[lmstype];
  if (!lp) return null;
  return 12 + n * (p + 1) + lp.m * lp.h;
}

function lmsPubLength(pub, off) {
  if (off + 8 > pub.length) return null;
  const otstype = r32(pub, off + 4);
  const op = LMOTS_PARAMS[otstype];
  if (!op) return null;
  return 24 + op.n;
}

// Algorithm 6 / 6a: verify one LMS signature against one LMS public key.
function lmsVerify(message, pub, sig) {
  if (pub.length < 8) return false;
  const pubLmsType = r32(pub, 0);
  const pubOtsType = r32(pub, 4);
  const lp = LMS_PARAMS[pubLmsType];
  const op = LMOTS_PARAMS[pubOtsType];
  if (!lp || !op) return false;
  const { h, m } = lp;
  const { n, p } = op;
  if (pub.length !== 24 + m) return false;
  const I = pub.slice(8, 24);
  const K = pub.slice(24, 24 + m);
  if (sig.length < 8) return false;
  const q = r32(sig, 0);
  if (r32(sig, 4) !== pubOtsType) return false;
  const otsLen = 4 + n * (p + 1);
  if (sig.length < 12 + n * (p + 1)) return false;
  const otsSig = sig.slice(4, 4 + otsLen);
  if (r32(sig, 8 + n * (p + 1)) !== pubLmsType) return false;
  if (q >= 2 ** h || sig.length !== 12 + n * (p + 1) + m * h) return false;
  const pathStart = 12 + n * (p + 1);
  const path = [];
  for (let i = 0; i < h; i++) path.push(sig.slice(pathStart + i * m, pathStart + (i + 1) * m));
  const Kc = lmotsCandidate(otsSig, message, pubOtsType, I, q);
  if (!Kc) return false;
  let node = 2 ** h + q;
  let tmp = H(I, u32(node), u16(D_LEAF), Kc);
  let i = 0;
  while (node > 1) {
    const parent = Math.floor(node / 2);
    if (node % 2 === 1) tmp = H(I, u32(parent), u16(D_INTR), path[i], tmp);
    else tmp = H(I, u32(parent), u16(D_INTR), tmp, path[i]);
    node = parent;
    i++;
  }
  return bytesEq(tmp, K);
}

// Describe an HSS public key / signature parameter set for the output string.
function describeHss(hssPub, hssSig) {
  try {
    const L = r32(hssPub, 0);
    const topOtsType = r32(hssPub, 4 + 4);
    const topLmsType = r32(hssPub, 4);
    const lp = LMS_PARAMS[topLmsType];
    const op = LMOTS_PARAMS[topOtsType];
    const parts = [`HSS L=${L}`];
    if (lp && op) parts.push(`${lp.name} / ${op.name}`);
    return parts.join(', ');
  } catch {
    return 'HSS';
  }
}

// RFC 8554 section 6.3: HSS signature verification. Returns boolean.
function hssVerify(message, hssPub, hssSig) {
  if (hssPub.length < 8 || hssSig.length < 4) return false;
  const L = r32(hssPub, 0);
  if (L < 1 || L > 8) return false;
  const Nspk = r32(hssSig, 0);
  if (Nspk + 1 !== L) return false;
  let key = hssPub.slice(4);
  let off = 4;
  for (let i = 0; i < Nspk; i++) {
    const sl = lmsSigLength(hssSig, off);
    if (sl == null || off + sl > hssSig.length) return false;
    const sig = hssSig.slice(off, off + sl);
    off += sl;
    const pl = lmsPubLength(hssSig, off);
    if (pl == null || off + pl > hssSig.length) return false;
    const nextPub = hssSig.slice(off, off + pl);
    off += pl;
    if (!lmsVerify(nextPub, key, sig)) return false;
    key = nextPub;
  }
  const finalSig = hssSig.slice(off);
  return lmsVerify(message, key, finalSig);
}

// Public op: LMS/HSS verify. input = message (UTF-8 text, or hex if all-hex).
export function lms_verify(input, hbsSignature = '', hbsPublicKey = '') {
  try {
    const message = decodeMessage(input);
    const pub = hexToBytes(stripNonHex(hbsPublicKey));
    const sig = hexToBytes(stripNonHex(hbsSignature));
    if (pub.length < 8) return 'invalid (public key too short)';
    const ok = hssVerify(message, pub, sig);
    const desc = describeHss(pub, sig);
    return ok ? `valid (${desc})` : `invalid (${desc})`;
  } catch (e) {
    return 'invalid (' + (e && e.message ? e.message : 'parse error') + ')';
  }
}
