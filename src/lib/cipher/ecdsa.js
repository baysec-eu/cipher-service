// ECDSA sign / verify, ECDH and EC key generation on P-256, P-384, P-521 and
// secp256k1 (@noble/curves), with keys through the shared loader (SEC1,
// PKCS#8, SPKI, JWK, OpenSSH, encrypted PEM / OpenSSH, raw scalars and
// compressed / uncompressed points, keygen output).
//
// Signatures: raw r||s (IEEE P1363, what WebCrypto and JOSE use) or DER
// (what OpenSSL uses), as base64 or hex. Verify auto-detects raw vs DER.

import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { loadFamilyKey, EC_CURVES, normCurve } from '../crypto/keyFamilies.js';
import { dataUrlToBytes, decodeBinaryCandidates, bytesToBase64, wrapPem } from '../crypto/keyLoader.js';
// A binary file loaded as the input arrives as a data: URL (pipeline default): sign its bytes.
const msgBytes = (input) => dataUrlToBytes(String(input == null ? '' : input)) || utf8ToBytes(String(input == null ? '' : input));

const HASH = { 'SHA-1': sha1, 'SHA-256': sha256, 'SHA-384': sha384, 'SHA-512': sha512 };
function hashFn(h) {
  const v = String(h || 'SHA-256').toUpperCase().replace(/^SHA(\d)/, 'SHA-$1');
  if (!HASH[v]) throw new Error(`hash ${h} is not supported (SHA-1, SHA-256, SHA-384, SHA-512)`);
  return HASH[v];
}

// --- minimal DER for EC key export -------------------------------------
function derLen(n) { if (n < 128) return [n]; const o = []; while (n) { o.unshift(n & 255); n >>= 8; } return [0x80 | o.length, ...o]; }
const tlv = (tag, body) => Uint8Array.from([tag, ...derLen(body.length), ...body]);
const seq = (...parts) => tlv(0x30, parts.reduce((a, p) => [...a, ...p], []));
function oid(str) {
  const p = str.split('.').map(Number);
  const out = [p[0] * 40 + p[1]];
  for (const n of p.slice(2)) { const b = []; let v = n; do { b.unshift(v & 127); v = Math.floor(v / 128); } while (v); for (let i = 0; i < b.length - 1; i++) b[i] |= 128; out.push(...b); }
  return tlv(0x06, out);
}
const EC_OID = '1.2.840.10045.2.1';
export function ecSpki(curveName, Q) {
  return seq(seq(oid(EC_OID), oid(EC_CURVES[curveName].oid)), tlv(0x03, [0, ...Q]));
}
export function ecPkcs8(curveName, d, Q) {
  const sec1 = seq(tlv(0x02, [1]), tlv(0x04, d), tlv(0xa1, tlv(0x03, [0, ...Q])));
  return seq(tlv(0x02, [0]), seq(oid(EC_OID), oid(EC_CURVES[curveName].oid)), tlv(0x04, sec1));
}

function encodeSig(sigBytes, format) {
  const f = String(format || 'base64').toLowerCase();
  if (f === 'hex' || f === 'plain' || f === 'raw' || f === 'p1363') return bytesToHex(sigBytes.raw);
  if (f === 'der' || f === 'asn1') return bytesToHex(sigBytes.der);
  if (f === 'der_base64') return bytesToBase64(sigBytes.der);
  return bytesToBase64(sigBytes.raw);
}

/** ECDSA sign. input = message (UTF-8). */
export async function ecdsaSign(input, privateKey, curve, hash, format, keyPassphrase) {
  if (!privateKey || !String(privateKey).trim()) {
    throw new Error('ECDSA signing failed: no private key - fill the Private Key field (PEM, OpenSSH, JWK, hex or the EC Keygen output)');
  }
  const k = await loadFamilyKey(privateKey, { family: 'ec', need: 'private', curve, passphrase: keyPassphrase, opName: 'ECDSA Sign' });
  const C = EC_CURVES[k.curve].curve;
  const digest = hashFn(hash)(msgBytes(input));
  const sig = C.sign(digest, k.sk, { prehash: false, lowS: false });
  const S = C.Signature.fromBytes(sig, 'compact');
  return encodeSig({ raw: S.toBytes('compact'), der: S.toBytes('der') }, format);
}

/** ECDSA verify. input = message; signature raw r||s or DER, hex / base64 / attached file. */
export async function ecdsaVerify(input, signature, publicKey, curve, hash) {
  let k;
  try { k = await loadFamilyKey(publicKey, { family: 'ec', need: 'public', curve, opName: 'ECDSA Verify' }); }
  catch (e) { return /^this is |needs the public key/.test(e.message) ? 'Error: ' + e.message : 'invalid'; }
  const C = EC_CURVES[k.curve].curve;
  const parseSig = (b) => (b.length === 2 * EC_CURVES[k.curve].len ? C.Signature.fromBytes(b, 'compact') : C.Signature.fromBytes(b, 'der'));
  const fits = (b) => { try { parseSig(b); return true; } catch { return false; } };
  // auto hex / base64: readings that parse as raw r||s or DER. There is no
  // signature format field, so text valid both ways is verified under each
  // reading (a signature that verifies under the key is not a guess).
  let cands;
  try {
    const s = String(signature == null ? '' : signature);
    const m = /Signature\s*[:=]\s*([0-9a-fA-F]+)/.exec(s);
    cands = decodeBinaryCandidates(m ? m[1] : s.trim(), 'auto', fits);
  } catch { return 'invalid'; }
  const sigs = [];
  for (const c of cands) { try { sigs.push(parseSig(c.bytes)); } catch { /* not a signature */ } }
  if (!sigs.length) return 'invalid';
  let digest;
  try { digest = hashFn(hash)(msgBytes(input)); } catch (e) { return 'Error: ' + e.message; }
  for (const S of sigs) {
    try { if (C.verify(S.toBytes('compact'), digest, k.pk, { prehash: false, lowS: false })) return 'valid'; } catch { /* invalid */ }
  }
  return 'invalid';
}

/** ECDH: shared secret = x-coordinate of d * Q (truncated to keyLength bytes, like WebCrypto deriveBits). */
export async function ecdhKeyAgreement(input, privateKey, publicKey, curve, keyLength, format, keyPassphrase) {
  if (!privateKey || !publicKey || !String(privateKey).trim() || !String(publicKey).trim()) {
    throw new Error('ECDH key agreement failed: both Private key and Public key (the peer\'s) are required');
  }
  const mine = await loadFamilyKey(privateKey, { family: 'ec', need: 'private', curve, passphrase: keyPassphrase, opName: 'ECDH (your private key)' });
  const peer = await loadFamilyKey(publicKey, { family: 'ec', need: 'public', curve: mine.curve, opName: 'ECDH (peer public key)' });
  if (peer.curve !== mine.curve) throw new Error(`ECDH key agreement failed: your key is on ${mine.curve}, the peer key on ${peer.curve}`);
  const C = EC_CURVES[mine.curve];
  const shared = C.curve.getSharedSecret(mine.sk, peer.pk, true).slice(1);
  const len = parseInt(keyLength, 10) || 32;
  if (len > shared.length) throw new Error(`ECDH key agreement failed: key length ${len} is longer than the ${shared.length}-byte ${mine.curve} shared secret`);
  const out = shared.slice(0, len);
  return String(format || 'hex').toLowerCase() === 'base64' ? bytesToBase64(out) : bytesToHex(out);
}

/** EC key pair: hex lines plus PKCS#8 / SPKI PEM (OpenSSL-compatible). */
export function ecKeygen(input, ecCurve = 'P-256') {
  const name = normCurve(ecCurve) || 'P-256';
  const C = EC_CURVES[name].curve;
  const d = C.utils.randomSecretKey();
  const Q = C.getPublicKey(d, false);
  return [
    `Algorithm: ECDSA ${name}`,
    `PrivateKey: ${bytesToHex(d)}`,
    `PublicKey: ${bytesToHex(Q)}`,
    '',
    wrapPem('PRIVATE KEY', ecPkcs8(name, d, Q)),
    wrapPem('PUBLIC KEY', ecSpki(name, Q))
  ].join('\n');
}
