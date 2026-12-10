// Post-quantum cryptography operations via @noble/post-quantum (v0.8)
// FIPS 203 (ML-KEM / Kyber), FIPS 204 (ML-DSA / Dilithium),
// FIPS 205 (SLH-DSA / SPHINCS+), and Falcon.
//
// All primitives run fully in the browser (@noble is pure JS, WebCrypto only
// for randomBytes). Keys/signatures are exchanged as hex strings.
//
// @noble API (confirmed from node_modules/@noble/post-quantum/*.d.ts):
//   ml_kem*.keygen(seed?) -> { publicKey, secretKey }
//   ml_kem*.encapsulate(publicKey, msg?) -> { cipherText, sharedSecret }
//   ml_kem*.decapsulate(cipherText, secretKey) -> Uint8Array
//   ml_dsa* / slh_dsa_* / falcon*: keygen(seed?) -> { publicKey, secretKey }
//     sign(msg, secretKey, opts?) -> sig ; verify(sig, msg, publicKey, opts?) -> bool

import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  slh_dsa_sha2_128f, slh_dsa_sha2_128s,
  slh_dsa_sha2_192f, slh_dsa_sha2_192s,
  slh_dsa_sha2_256f, slh_dsa_sha2_256s,
  slh_dsa_shake_128f, slh_dsa_shake_128s,
  slh_dsa_shake_192f, slh_dsa_shake_192s,
  slh_dsa_shake_256f, slh_dsa_shake_256s
} from '@noble/post-quantum/slh-dsa.js';
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { loadFamilyKey } from '../crypto/keyFamilies.js';
import { dataUrlToBytes, decodeBinaryCandidates } from '../crypto/keyLoader.js';
// A binary file loaded as the input arrives as a data: URL (pipeline default): sign its bytes.
const msgBytes = (input) => dataUrlToBytes(String(input == null ? '' : input)) || utf8ToBytes(String(input == null ? '' : input));

// Keys through the shared loader: keygen output, raw hex/base64/attached file,
// PKCS#8 / SPKI (NIST OIDs, OpenSSL 3.5+ seed / expanded / both forms).
// When the key names its own parameter set, that one is used.
async function pqKey(value, family, need, level, opName) {
  if (value == null || !String(value).trim()) {
    throw new Error(need === 'private'
      ? 'No secret key: fill the Secret Key field (keygen output, PEM or hex); the input is the message'
      : 'No public key given');
  }
  return loadFamilyKey(value, { family, need, level, opName });
}
// auto hex / base64 readings that fit the scheme: the fixed ML-DSA / SLH-DSA
// signature length, or the Falcon header byte (low nibble = logn); hex first.
// The verify tries each (a reading that verifies wins).
function pqSigs(value, sch) {
  const s = String(value == null ? '' : value);
  const m = /Signature\s*[:=]\s*([0-9a-fA-F]+)/.exec(s);
  const len = sch && sch.lengths && sch.lengths.signature;
  const logn = sch && sch.lengths && sch.lengths.publicKey === 897 ? 9 : 10;
  const fits = len ? (b) => b.length === len : (b) => b.length > 1 && (b[0] & 0x0f) === logn;
  return decodeBinaryCandidates(m ? m[1] : s.trim(), 'auto', fits).map((c) => c.bytes);
}
const pqKeyErr = (e) => (/^this is |needs the public key/.test(e.message) ? 'Error: ' + e.message : 'invalid');
async function pqVerify(scheme, family, level, input, signature, publicKey, label, pick) {
  const msg = msgBytes(input);
  let k;
  try { k = await pqKey(publicKey, family, 'public', level, label); } catch (e) { return pqKeyErr(e); }
  const sch = pick ? pick(k.level) : scheme;
  let sigs;
  try { sigs = pqSigs(signature, sch); } catch { return 'invalid'; }
  for (const sig of sigs) {
    try { if (sch.verify(sig, msg, k.pk)) return 'valid'; } catch { /* not this reading */ }
  }
  return 'invalid';
}

// ---- helpers ---------------------------------------------------------------

const MLKEM = { 512: ml_kem512, 768: ml_kem768, 1024: ml_kem1024 };
const MLDSA = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };
const SLHDSA = {
  'sha2-128f': slh_dsa_sha2_128f, 'sha2-128s': slh_dsa_sha2_128s,
  'sha2-192f': slh_dsa_sha2_192f, 'sha2-192s': slh_dsa_sha2_192s,
  'sha2-256f': slh_dsa_sha2_256f, 'sha2-256s': slh_dsa_sha2_256s,
  'shake-128f': slh_dsa_shake_128f, 'shake-128s': slh_dsa_shake_128s,
  'shake-192f': slh_dsa_shake_192f, 'shake-192s': slh_dsa_shake_192s,
  'shake-256f': slh_dsa_shake_256f, 'shake-256s': slh_dsa_shake_256s
};
const FALCON = { 512: falcon512, 1024: falcon1024 };

function pickKem(level) {
  const lvl = parseInt(level, 10);
  const scheme = MLKEM[lvl] || ml_kem768;
  return { scheme, name: `ML-KEM-${MLKEM[lvl] ? lvl : 768}` };
}

function pickDsa(level) {
  const lvl = parseInt(level, 10);
  const scheme = MLDSA[lvl] || ml_dsa65;
  return { scheme, name: `ML-DSA-${MLDSA[lvl] ? lvl : 65}` };
}

function pickSlh(variant) {
  const v = String(variant || '').trim().toLowerCase();
  const scheme = SLHDSA[v] || slh_dsa_sha2_128f;
  const name = SLHDSA[v] ? v : 'sha2-128f';
  return { scheme, name: `SLH-DSA-${name}` };
}

function pickFalcon(variant) {
  const lvl = parseInt(variant, 10);
  const scheme = FALCON[lvl] || falcon512;
  return { scheme, name: `Falcon-${FALCON[lvl] ? lvl : 512}` };
}

// Extract a hex payload from either plain hex or a "Label: <hex>" line.
function extractHex(input, ...labels) {
  const str = String(input == null ? '' : input);
  for (const label of labels) {
    const m = str.match(new RegExp(label + '\\s*[:=]?\\s*([0-9a-fA-F]+)'));
    if (m) return m[1];
  }
  return str.replace(/[^0-9a-fA-F]/g, '');
}

// Secret key for the *_sign ops, with errors that name the field.
function signingKey(secretKey) {
  if (secretKey == null || !String(secretKey).trim()) {
    throw new Error('No secret key: fill the Secret Key field (hex, or the SecretKey line of the keygen output); the input is the message to sign');
  }
  if (!extractHex(secretKey, 'SecretKey')) throw new Error('Secret Key field contains no hex key data');
  return parseHexKey(secretKey, 'SecretKey');
}

function parseHexKey(input, ...labels) {
  const hex = extractHex(input, ...labels);
  if (!hex) throw new Error('No hex data provided');
  if (hex.length % 2 !== 0) throw new Error('Hex input has odd length');
  return hexToBytes(hex);
}

// Use `input` as an optional deterministic seed when it is valid hex of the
// exact seed length for the scheme; otherwise generate random keys.
function keygenWithOptionalSeed(scheme, input) {
  const seedLen = scheme.lengths && scheme.lengths.seed;
  const raw = String(input == null ? '' : input).trim();
  if (seedLen && raw) {
    const hex = raw.replace(/[^0-9a-fA-F]/g, '');
    if (hex.length === seedLen * 2) {
      return scheme.keygen(hexToBytes(hex));
    }
  }
  return scheme.keygen();
}

// ---- ML-KEM (Kyber) key encapsulation --------------------------------------

export function mlkem_keygen(input, level = 768) {
  const { scheme, name } = pickKem(level);
  const { publicKey, secretKey } = keygenWithOptionalSeed(scheme, input);
  return [
    `Algorithm: ${name} (FIPS 203 key encapsulation)`,
    `PublicKey: ${bytesToHex(publicKey)}`,
    `SecretKey: ${bytesToHex(secretKey)}`
  ].join('\n');
}

export async function mlkem_encapsulate(input, level = 768) {
  const k = await pqKey(input, 'mlkem', 'public', level, 'ML-KEM Encapsulate (input = public key)');
  const { scheme, name } = pickKem(k.level || level);
  const { cipherText, sharedSecret } = scheme.encapsulate(k.pk);
  return [
    `Algorithm: ${name} encapsulate`,
    `CipherText: ${bytesToHex(cipherText)}`,
    `SharedSecret: ${bytesToHex(sharedSecret)}`
  ].join('\n');
}

export async function mlkem_decapsulate(input, secretKey = '', level = 768) {
  const k = await pqKey(secretKey, 'mlkem', 'private', level, 'ML-KEM Decapsulate');
  const { scheme } = pickKem(k.level || level);
  const ct = parseHexKey(input, 'CipherText');
  const sharedSecret = scheme.decapsulate(ct, k.sk);
  return bytesToHex(sharedSecret);
}

// ---- ML-DSA (Dilithium) signatures -----------------------------------------

export function mldsa_keygen(input, level = 65) {
  const { scheme, name } = pickDsa(level);
  const { publicKey, secretKey } = keygenWithOptionalSeed(scheme, input);
  return [
    `Algorithm: ${name} (FIPS 204 signature)`,
    `PublicKey: ${bytesToHex(publicKey)}`,
    `SecretKey: ${bytesToHex(secretKey)}`
  ].join('\n');
}

export async function mldsa_sign(input, secretKey = '', level = 65) {
  const k = await pqKey(secretKey, 'mldsa', 'private', level, 'ML-DSA Sign');
  const { scheme } = pickDsa(k.level || level);
  const sk = k.sk;
  const msg = msgBytes(input);
  const sig = scheme.sign(msg, sk);
  return bytesToHex(sig);
}

export function mldsa_verify(input, signature = '', publicKey = '', level = 65) {
  return pqVerify(null, 'mldsa', level, input, signature, publicKey, 'ML-DSA Verify', (l) => pickDsa(l || level).scheme);
}

// ---- SLH-DSA (SPHINCS+) -----------------------------------------------------

export function slhdsa_keygen(input, variant = 'sha2-128f') {
  const { scheme, name } = pickSlh(variant);
  const { publicKey, secretKey } = keygenWithOptionalSeed(scheme, input);
  return [
    `Algorithm: ${name} (FIPS 205 signature)`,
    `PublicKey: ${bytesToHex(publicKey)}`,
    `SecretKey: ${bytesToHex(secretKey)}`
  ].join('\n');
}

export async function slhdsa_sign(input, secretKey = '', variant = 'sha2-128f') {
  const k = await pqKey(secretKey, 'slhdsa', 'private', variant, 'SLH-DSA Sign');
  const { scheme } = pickSlh(k.level || variant);
  const sk = k.sk;
  const msg = msgBytes(input);
  const sig = scheme.sign(msg, sk);
  return bytesToHex(sig);
}

export function slhdsa_verify(input, signature = '', publicKey = '', variant = 'sha2-128f') {
  return pqVerify(null, 'slhdsa', variant, input, signature, publicKey, 'SLH-DSA Verify', (l) => pickSlh(l || variant).scheme);
}

// ---- Falcon -----------------------------------------------------------------

export function falcon_keygen(input, variant = 512) {
  const { scheme, name } = pickFalcon(variant);
  // Falcon keygen is randomized; seed support is not part of its stable surface.
  const { publicKey, secretKey } = scheme.keygen();
  return [
    `Algorithm: ${name} (signature)`,
    `PublicKey: ${bytesToHex(publicKey)}`,
    `SecretKey: ${bytesToHex(secretKey)}`
  ].join('\n');
}

export async function falcon_sign(input, secretKey = '', variant = 512) {
  const { scheme } = pickFalcon(variant);
  const sk = (await pqKey(secretKey, 'falcon', 'private', variant, 'Falcon Sign')).sk;
  const msg = msgBytes(input);
  const sig = scheme.sign(msg, sk);
  return bytesToHex(sig);
}

export function falcon_verify(input, signature = '', publicKey = '', variant = 512) {
  return pqVerify(pickFalcon(variant).scheme, 'falcon', variant, input, signature, publicKey, 'Falcon Verify');
}
