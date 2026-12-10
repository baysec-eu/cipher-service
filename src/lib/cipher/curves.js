// Modern elliptic-curve signatures + key agreement, plus classic finite-field
// Diffie-Hellman. Browser-safe ESM (pure JS + WebCrypto randomBytes only).
//
// @noble/curves API (confirmed from node_modules/@noble/curves/*.d.ts):
//   ed25519 / ed448 (EdDSA):
//     keygen(seed?) -> { secretKey, publicKey }
//     getPublicKey(secretKey) -> Uint8Array
//     sign(message, secretKey) -> Uint8Array
//     verify(sig, message, publicKey) -> boolean   // note arg order: sig first
//   x25519 / x448 (MontgomeryECDH):
//     keygen(seed?) -> { secretKey, publicKey }
//     getPublicKey(secretKey) -> Uint8Array
//     getSharedSecret(secretKeyA, publicKeyB) -> Uint8Array
//
// Keys/signatures/secrets are exchanged as hex strings. Verify ops never throw:
// bad input -> "invalid".

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ed448, x448 } from '@noble/curves/ed448.js';
import { bytesToHex, hexToBytes, utf8ToBytes, randomBytes } from '@noble/hashes/utils.js';
import { loadFamilyKey } from '../crypto/keyFamilies.js';
import { dataUrlToBytes, decodeBinaryFit } from '../crypto/keyLoader.js';
// A binary file loaded as the input arrives as a data: URL (pipeline default): sign its bytes.
const msgBytes = (input) => dataUrlToBytes(String(input == null ? '' : input)) || utf8ToBytes(String(input == null ? '' : input));

// Signatures: hex (what the sign ops output), base64, or an attached .sig file.
// auto hex / base64, preferring the reading of the scheme's signature length
function readSig(value, len) {
  const s = String(value == null ? '' : value);
  const m = /Signature\s*[:=]\s*([0-9a-fA-F]+)/.exec(s);
  return decodeBinaryFit(m ? m[1] : s, 'auto', (b) => b.length === len, 'Signature').bytes;
}
// Key errors that identify a different kind of key are reported; anything
// else (empty, garbage) is simply "invalid" for the verify ops.
const keyErr = (e) => (/^this is |needs the public key/.test(e.message) ? 'Error: ' + e.message : 'invalid');
const FAM = { Ed25519: 'ed25519', Ed448: 'ed448', X25519: 'x25519', X448: 'x448' };

// ---- hex helpers -----------------------------------------------------------

// Extract a hex payload from either plain hex or a "Label: <hex>" line.
function extractHex(input, ...labels) {
  const str = String(input == null ? '' : input);
  for (const label of labels) {
    const m = str.match(new RegExp(label + '\\s*[:=]?\\s*([0-9a-fA-F]+)'));
    if (m) return m[1];
  }
  return str.replace(/[^0-9a-fA-F]/g, '');
}

function parseHexKey(input, ...labels) {
  const hex = extractHex(input, ...labels);
  if (!hex) throw new Error('No hex data provided');
  if (hex.length % 2 !== 0) throw new Error('Hex input has odd length');
  return hexToBytes(hex);
}

function hexToBigInt(input, ...labels) {
  const hex = extractHex(input, ...labels);
  if (!hex) throw new Error('No hex data provided');
  return BigInt('0x' + hex);
}

function bigIntToHex(n) {
  let h = n.toString(16);
  if (h.length % 2 !== 0) h = '0' + h;
  return h;
}

// Use `input` as an optional deterministic seed when it is valid hex of the
// exact seed length; otherwise generate random keys.
function keygenWithOptionalSeed(scheme, input, seedLen) {
  const raw = String(input == null ? '' : input).trim();
  if (seedLen && raw) {
    const hex = raw.replace(/[^0-9a-fA-F]/g, '');
    if (hex.length === seedLen * 2) {
      return scheme.keygen(hexToBytes(hex));
    }
  }
  return scheme.keygen();
}

// ---- EdDSA signatures (Ed25519 / Ed448) ------------------------------------

function edKeygen(scheme, name, spec, input, seedLen) {
  const { secretKey, publicKey } = keygenWithOptionalSeed(scheme, input, seedLen);
  return [
    `Algorithm: ${name} (EdDSA, ${spec})`,
    `PrivateKey: ${bytesToHex(secretKey)}`,
    `PublicKey: ${bytesToHex(publicKey)}`
  ].join('\n');
}

// Ed448 context (RFC 8032): text as UTF-8, or bytes from the Context format
// select; absent / empty = the empty context (plain Ed448).
export function edContextOpt(c) {
  if (c == null || c === '') return undefined;
  const b = c instanceof Uint8Array ? c : utf8ToBytes(String(c));
  if (b.length > 255) throw new Error(`context is ${b.length} bytes; RFC 8032 allows 0-255`);
  return b.length ? { context: b } : undefined;
}

async function edSign(scheme, input, privateKeyHex, label = 'Ed25519', passphrase = '', opts) {
  if (privateKeyHex == null || !String(privateKeyHex).trim()) {
    throw new Error('No private key: fill the Private Key field (keygen output, PEM, OpenSSH, JWK or hex); the input is the message to sign');
  }
  const k = await loadFamilyKey(privateKeyHex, { family: FAM[label], need: 'private', passphrase, opName: `${label} Sign` });
  const msg = msgBytes(input);
  return bytesToHex(scheme.sign(msg, k.sk, opts));
}

async function edVerify(scheme, input, signatureHex, publicKeyHex, label = 'Ed25519', opts) {
  const msg = msgBytes(input);
  let sig, pk;
  try {
    pk = (await loadFamilyKey(publicKeyHex, { family: FAM[label], need: 'public', opName: `${label} Verify` })).pk;
  } catch (e) {
    return keyErr(e);
  }
  try {
    sig = readSig(signatureHex, scheme.lengths.signature);
  } catch {
    return 'invalid';
  }
  let ok;
  try {
    ok = scheme.verify(sig, msg, pk, opts);
  } catch {
    return 'invalid';
  }
  return ok ? 'valid' : 'invalid';
}

export function ed25519_keygen(input) {
  return edKeygen(ed25519, 'Ed25519', 'RFC 8032', input, 32);
}
export function ed25519_sign(input, privateKeyHex = '', keyPassphrase = '') {
  return edSign(ed25519, input, privateKeyHex, 'Ed25519', keyPassphrase);
}
export function ed25519_verify(input, signatureHex = '', publicKeyHex = '') {
  return edVerify(ed25519, input, signatureHex, publicKeyHex, 'Ed25519');
}

export function ed448_keygen(input) {
  return edKeygen(ed448, 'Ed448', 'RFC 8032', input, 57);
}
export function ed448_sign(input, privateKeyHex = '', keyPassphrase = '', edContext = '') {
  const opts = edContextOpt(edContext);
  return edSign(ed448, input, privateKeyHex, 'Ed448', keyPassphrase, opts);
}
export function ed448_verify(input, signatureHex = '', publicKeyHex = '', edContext = '') {
  const opts = edContextOpt(edContext);
  return edVerify(ed448, input, signatureHex, publicKeyHex, 'Ed448', opts);
}

// ---- ECDH key agreement (X25519 / X448) ------------------------------------

function xKeygen(scheme, name, spec, input, seedLen) {
  const { secretKey, publicKey } = keygenWithOptionalSeed(scheme, input, seedLen);
  return [
    `Algorithm: ${name} (ECDH, ${spec})`,
    `PrivateKey: ${bytesToHex(secretKey)}`,
    `PublicKey: ${bytesToHex(publicKey)}`
  ].join('\n');
}

// input = your private key hex; peerPublicKeyHex = the other party's public key.
async function xDerive(scheme, input, peerPublicKeyHex, label, passphrase = '') {
  const priv = (await loadFamilyKey(input, { family: FAM[label], need: 'private', passphrase, opName: `${label} Derive (input = your private key)` })).sk;
  const peer = (await loadFamilyKey(peerPublicKeyHex, { family: FAM[label], need: 'public', opName: `${label} Derive (peer public key)` })).pk;
  return bytesToHex(scheme.getSharedSecret(priv, peer));
}

export function x25519_keygen(input) {
  return xKeygen(x25519, 'X25519', 'RFC 7748', input, 32);
}
export function x25519_derive(input, peerPublicKey = '', keyPassphrase = '') {
  return xDerive(x25519, input, peerPublicKey, 'X25519', keyPassphrase);
}

export function x448_keygen(input) {
  return xKeygen(x448, 'X448', 'RFC 7748', input, 56);
}
export function x448_derive(input, peerPublicKey = '', keyPassphrase = '') {
  return xDerive(x448, input, peerPublicKey, 'X448', keyPassphrase);
}

// ---- Classic finite-field Diffie-Hellman -----------------------------------
// Named safe-prime MODP groups from RFC 3526 (generator g = 2). Primes are
// built-in constants: primes are NEVER generated at runtime.

const MODP_GROUPS = {
  '2048': {
    g: 2n,
    p: BigInt('0x' +
      'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
      '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374' +
      'FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE' +
      '386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598D' +
      'A48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED5' +
      '29077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E7' +
      '72C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497' +
      'CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF')
  },
  '3072': {
    g: 2n,
    p: BigInt('0x' +
      'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
      '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374' +
      'FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE' +
      '386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598D' +
      'A48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED5' +
      '29077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E7' +
      '72C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497' +
      'CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABD' +
      'F1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB09' +
      '33D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A6' +
      '4521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143' +
      'DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF')
  },
  '4096': {
    g: 2n,
    p: BigInt('0x' +
      'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
      '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374' +
      'FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE' +
      '386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598D' +
      'A48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED5' +
      '29077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E7' +
      '72C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497' +
      'CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABD' +
      'F1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB09' +
      '33D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A6' +
      '4521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143' +
      'DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327' +
      '186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141F' +
      'BECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7' +
      'AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4D' +
      'F435C934063199FFFFFFFFFFFFFFFF')
  }
};

// Modular exponentiation (square-and-multiply) with BigInt.
function modExp(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  if (base < 0n) base += mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

// Random private exponent in [2, p-2]. We use a 256-bit exponent which is
// standard and secure for ephemeral DH over these groups (and keeps modexp
// fast); it is reduced into range to guarantee validity.
function randomPrivate(p) {
  const r = BigInt('0x' + bytesToHex(randomBytes(32)));
  return (r % (p - 4n)) + 2n;
}

// dh_generate: input is ignored (randomized). dhGroup selects an RFC 3526 group.
export function dh_generate(input, dhGroup = '2048') {
  const key = String(dhGroup || '2048').trim();
  const group = MODP_GROUPS[key] || MODP_GROUPS['2048'];
  const name = MODP_GROUPS[key] ? key : '2048';
  const priv = randomPrivate(group.p);
  const pub = modExp(group.g, priv, group.p);
  return [
    `Algorithm: Diffie-Hellman (MODP group ${name}-bit, RFC 3526)`,
    `P: ${bigIntToHex(group.p)}`,
    `G: ${bigIntToHex(group.g)}`,
    `PrivateKey: ${bigIntToHex(priv)}`,
    `PublicKey: ${bigIntToHex(pub)}`
  ].join('\n');
}

// dh_derive: input is YOUR private key hex. Params carry the peer public key
// and the domain parameters p, g (hex). Returns shared secret hex.
export async function dh_derive(input, peerPublicKey = '', dhP = '', dhG = '', keyPassphrase = '') {
  // Keys: dh_generate output, PEM (PKCS#8 / SPKI, dhKeyAgreement or X9.42) or hex.
  const mine = await loadFamilyKey(input, { family: 'dh', need: 'private', passphrase: keyPassphrase, opName: 'DH Derive (input = your private key)' });
  const peer = await loadFamilyKey(peerPublicKey, { family: 'dh', need: 'public', opName: 'DH Derive (peer public key)' });
  const priv = mine.x;
  const peerPub = peer.y;
  let p;
  if (String(dhP || '').trim()) p = hexToBigInt(dhP, 'P');
  else if (mine.params) p = mine.params.p;
  else if (peer.params) p = peer.params.p;
  else throw new Error('no modulus p: fill "Prime p" or use keys that carry their parameters (dh_generate output or PEM)');
  // g is accepted for completeness/validation but not needed to derive.
  if (String(dhG || '').trim()) {
    hexToBigInt(dhG, 'G');
  }
  if (p <= 1n) throw new Error('Invalid modulus p');
  if (peerPub <= 1n || peerPub >= p - 1n) throw new Error('peer public value is out of range (1 < y < p-1)');
  const shared = modExp(peerPub, priv, p);
  return bigIntToHex(shared);
}
