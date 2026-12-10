/**
 * Crypto helpers for the PKI viewers: digest lookup by OID, signature
 * verification (RSA PKCS#1 v1.5 and PSS by modular exponentiation, ECDSA and
 * EdDSA through @noble/curves), password-based decryption for PKCS#5 / PKCS#8 /
 * PKCS#12 (PBKDF1, PBKDF2, PKCS#12 KDF, AES-CBC, DES / 3DES-CBC via crypto-js,
 * RC2-CBC and RC4 implemented here), PKCS#12 MAC check and a tiny DER encoder.
 *
 * authenticode.js keeps its verifier private, so verification is implemented
 * here independently.
 */

import { md5, sha1 } from '@noble/hashes/legacy.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512 } from '@noble/hashes/sha3.js';
import { hmac } from '@noble/hashes/hmac.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { cbc } from '@noble/ciphers/aes.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ed448, x448 } from '@noble/curves/ed448.js';
import CryptoJS from 'crypto-js';
import { readTLV, decodeOID } from '../binary/derReader.js';

export const HASH_BY_NAME = { md5, sha1, sha224, sha256, sha384, sha512, 'sha512-224': sha512_224, 'sha512-256': sha512_256, 'sha3-224': sha3_224, 'sha3-256': sha3_256, 'sha3-384': sha3_384, 'sha3-512': sha3_512 };

export const DIGEST_OID = {
  '1.2.840.113549.2.5': 'md5', '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.4': 'sha224', '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '2.16.840.1.101.3.4.2.5': 'sha512-224', '2.16.840.1.101.3.4.2.6': 'sha512-256',
  '2.16.840.1.101.3.4.2.7': 'sha3-224', '2.16.840.1.101.3.4.2.8': 'sha3-256', '2.16.840.1.101.3.4.2.9': 'sha3-384', '2.16.840.1.101.3.4.2.10': 'sha3-512',
};
export const HMAC_OID = { '1.2.840.113549.2.7': 'sha1', '1.2.840.113549.2.8': 'sha224', '1.2.840.113549.2.9': 'sha256', '1.2.840.113549.2.10': 'sha384', '1.2.840.113549.2.11': 'sha512', '1.2.840.113549.2.12': 'sha512-224', '1.2.840.113549.2.13': 'sha512-256' };

/** Signature algorithm OID -> { kind, hash } */
export const SIG_ALG = {
  '1.2.840.113549.1.1.2': { kind: 'rsa', hash: 'md2' }, '1.2.840.113549.1.1.4': { kind: 'rsa', hash: 'md5' }, '1.2.840.113549.1.1.5': { kind: 'rsa', hash: 'sha1' },
  '1.2.840.113549.1.1.14': { kind: 'rsa', hash: 'sha224' }, '1.2.840.113549.1.1.11': { kind: 'rsa', hash: 'sha256' }, '1.2.840.113549.1.1.12': { kind: 'rsa', hash: 'sha384' },
  '1.2.840.113549.1.1.13': { kind: 'rsa', hash: 'sha512' }, '1.3.14.3.2.29': { kind: 'rsa', hash: 'sha1' }, '1.2.840.113549.1.1.10': { kind: 'pss', hash: null },
  '2.16.840.1.101.3.4.3.13': { kind: 'rsa', hash: 'sha3-224' }, '2.16.840.1.101.3.4.3.14': { kind: 'rsa', hash: 'sha3-256' }, '2.16.840.1.101.3.4.3.15': { kind: 'rsa', hash: 'sha3-384' }, '2.16.840.1.101.3.4.3.16': { kind: 'rsa', hash: 'sha3-512' },
  '1.2.840.10045.4.1': { kind: 'ecdsa', hash: 'sha1' }, '1.2.840.10045.4.3.1': { kind: 'ecdsa', hash: 'sha224' }, '1.2.840.10045.4.3.2': { kind: 'ecdsa', hash: 'sha256' },
  '1.2.840.10045.4.3.3': { kind: 'ecdsa', hash: 'sha384' }, '1.2.840.10045.4.3.4': { kind: 'ecdsa', hash: 'sha512' },
  '2.16.840.1.101.3.4.3.10': { kind: 'ecdsa', hash: 'sha3-256' }, '2.16.840.1.101.3.4.3.11': { kind: 'ecdsa', hash: 'sha3-384' }, '2.16.840.1.101.3.4.3.12': { kind: 'ecdsa', hash: 'sha3-512' },
  '1.3.101.112': { kind: 'ed25519', hash: null }, '1.3.101.113': { kind: 'ed448', hash: null },
  '1.2.840.10040.4.3': { kind: 'dsa', hash: 'sha1' }, '2.16.840.1.101.3.4.3.2': { kind: 'dsa', hash: 'sha256' },
};

export const CURVES = {
  '1.2.840.10045.3.1.7': { name: 'P-256', impl: p256, size: 32 }, '1.3.132.0.34': { name: 'P-384', impl: p384, size: 48 },
  '1.3.132.0.35': { name: 'P-521', impl: p521, size: 66 }, '1.3.132.0.10': { name: 'secp256k1', impl: secp256k1, size: 32 },
  '1.2.840.10045.3.1.1': { name: 'P-192', impl: null, size: 24 }, '1.3.132.0.33': { name: 'P-224', impl: null, size: 28 },
  '1.3.36.3.3.2.8.1.1.7': { name: 'brainpoolP256r1', impl: null, size: 32 }, '1.3.36.3.3.2.8.1.1.11': { name: 'brainpoolP384r1', impl: null, size: 48 },
  '1.3.36.3.3.2.8.1.1.13': { name: 'brainpoolP512r1', impl: null, size: 64 },
};

export function hashBytes(name, data) {
  const h = HASH_BY_NAME[name];
  return h ? h(data) : null;
}

export function concat(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

export function eqBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function bigFrom(b) { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; }
export function bigTo(v, len) { const out = new Uint8Array(len); for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; }
function modPow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; }

function kidsOf(bytes, h) {
  const out = []; let p = h.cs;
  while (p < h.ce) { const t = readTLV(bytes, p, h.ce); if (!t || t.end <= p) break; out.push(t); p = t.end; }
  return out;
}

/** Parse SubjectPublicKeyInfo DER -> { algOid, paramsOid, key (bit string bytes), rsa?: { n, e, bits } } */
export function parseSpkiDer(der) {
  const top = readTLV(der, 0, der.length);
  if (!top) return null;
  const [alg, bits] = kidsOf(der, top);
  if (!alg || !bits) return null;
  const ak = kidsOf(der, alg);
  const algOid = ak[0] && ak[0].num === 6 ? decodeOID(der.subarray(ak[0].cs, ak[0].ce)) : '';
  const paramsOid = ak[1] && ak[1].num === 6 ? decodeOID(der.subarray(ak[1].cs, ak[1].ce)) : '';
  const key = der.subarray(bits.cs + 1, bits.ce);
  const out = { algOid, paramsOid, key, paramsNode: ak[1] || null };
  if (algOid === '1.2.840.113549.1.1.1' || algOid === '1.2.840.113549.1.1.10') {
    const rk = readTLV(key, 0, key.length);
    if (rk) {
      const [n, e] = kidsOf(key, rk);
      if (n && e) {
        let nb = key.subarray(n.cs, n.ce); while (nb.length > 1 && nb[0] === 0) nb = nb.subarray(1);
        out.rsa = { n: bigFrom(nb), e: bigFrom(key.subarray(e.cs, e.ce)), bits: bitLen(nb), nBytes: nb };
      }
    }
  }
  return out;
}

export function bitLen(b) {
  let i = 0; while (i < b.length && b[i] === 0) i++;
  if (i >= b.length) return 0;
  return (b.length - i - 1) * 8 + (32 - Math.clz32(b[i]));
}

/** DER ECDSA signature -> raw r||s with fixed size (null when malformed). */
export function derToRawSig(der, size) {
  const top = readTLV(der, 0, der.length);
  if (!top || top.num !== 16) return null;
  const [r, s] = kidsOf(der, top);
  if (!r || !s || r.num !== 2 || s.num !== 2) return null;
  const strip = (b) => { while (b.length > 1 && b[0] === 0) b = b.subarray(1); return b; };
  const rb = strip(der.subarray(r.cs, r.ce)), sb = strip(der.subarray(s.cs, s.ce));
  const sz = size || Math.max(rb.length, sb.length);
  if (rb.length > sz || sb.length > sz) return null;
  const out = new Uint8Array(sz * 2);
  out.set(rb, sz - rb.length); out.set(sb, sz * 2 - sb.length);
  return out;
}

export function rawToDerSig(raw) {
  const half = raw.length / 2;
  const intEnc = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); if (b[0] & 0x80) b = concat(new Uint8Array([0]), b); return derTLV(0x02, b); };
  return derTLV(0x30, concat(intEnc(raw.subarray(0, half)), intEnc(raw.subarray(half))));
}

export function derLen(n) {
  if (n < 0x80) return new Uint8Array([n]);
  const b = []; while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return new Uint8Array([0x80 | b.length, ...b]);
}
export function derTLV(tag, content) { return concat(new Uint8Array([tag]), derLen(content.length), content); }
export function derInt(v) {
  let hex = v.toString(16); if (hex.length % 2) hex = '0' + hex;
  let b = new Uint8Array(hex.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
  if (b[0] & 0x80) b = concat(new Uint8Array([0]), b);
  return derTLV(0x02, b);
}
export function derOid(oid) {
  const parts = oid.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]; const tmp = [v & 0x7f]; v = Math.floor(v / 128);
    while (v > 0) { tmp.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
    out.push(...tmp);
  }
  return derTLV(0x06, new Uint8Array(out));
}

function mgf1(hashName, seed, len) {
  const out = new Uint8Array(len); let o = 0; let c = 0;
  while (o < len) { const h = hashBytes(hashName, concat(seed, new Uint8Array([c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255]))); out.set(h.subarray(0, Math.min(h.length, len - o)), o); o += h.length; c++; }
  return out;
}

/** RSASSA-PSS params node -> { hash, mgfHash, saltLen } */
export function pssParams(bytes, paramsNode) {
  const p = { hash: 'sha1', mgfHash: 'sha1', saltLen: 20, trailer: 1 };
  if (!paramsNode || paramsNode.num !== 16) return p;
  for (const k of kidsOf(bytes, paramsNode)) {
    const inner = readTLV(bytes, k.cs, k.ce);
    if (!inner) continue;
    if (k.num === 0) { const a = kidsOf(bytes, inner); if (a[0]) p.hash = DIGEST_OID[decodeOID(bytes.subarray(a[0].cs, a[0].ce))] || '?'; }
    if (k.num === 1) { const a = kidsOf(bytes, inner); if (a[1]) { const h = kidsOf(bytes, a[1]); if (h[0]) p.mgfHash = DIGEST_OID[decodeOID(bytes.subarray(h[0].cs, h[0].ce))] || '?'; } }
    if (k.num === 2) p.saltLen = Number(bigFrom(bytes.subarray(inner.cs, inner.ce)));
    if (k.num === 3) p.trailer = Number(bigFrom(bytes.subarray(inner.cs, inner.ce)));
  }
  return p;
}

/**
 * Verify a signature. spki = parseSpkiDer result. sigAlg = { oid, paramsBytes, paramsNode }
 * Returns { ok: true|false|null, detail }
 */
export function verifySignature(sigAlgOid, sigParams, data, sig, spki) {
  const a = SIG_ALG[sigAlgOid];
  if (!a) return { ok: null, detail: 'unsupported signature algorithm ' + sigAlgOid };
  if (!spki) return { ok: null, detail: 'no public key' };
  try {
    if (a.kind === 'rsa' || a.kind === 'pss') {
      if (!spki.rsa) return { ok: null, detail: 'signer key is not RSA' };
      const { n, e, nBytes } = spki.rsa;
      const k = nBytes.length;
      if (sig.length !== k) return { ok: false, detail: 'signature length ' + sig.length + ' does not match modulus length ' + k };
      const em = bigTo(modPow(bigFrom(sig), e, n), k);
      if (a.kind === 'rsa') {
        if (em[0] !== 0 || em[1] !== 1) return { ok: false, detail: 'bad PKCS#1 v1.5 padding' };
        let i = 2; while (i < k && em[i] === 0xff) i++;
        if (em[i] !== 0 || i < 10) return { ok: false, detail: 'bad PKCS#1 v1.5 padding' };
        const di = em.subarray(i + 1);
        const t = readTLV(di, 0, di.length);
        if (!t || t.end !== di.length) return { ok: false, detail: 'DigestInfo is malformed' };
        const [alg, dig] = kidsOf(di, t);
        const ak = alg ? kidsOf(di, alg) : [];
        const hOid = ak[0] ? decodeOID(di.subarray(ak[0].cs, ak[0].ce)) : '';
        const hn = DIGEST_OID[hOid];
        if (!hn) return { ok: null, detail: 'DigestInfo uses unsupported digest ' + hOid };
        if (a.hash && hn !== a.hash) return { ok: false, detail: 'DigestInfo digest ' + hn + ' differs from signature algorithm ' + a.hash };
        const ok = eqBytes(di.subarray(dig.cs, dig.ce), hashBytes(hn, data));
        return { ok, detail: 'RSA PKCS#1 v1.5 ' + hn + (ok ? '' : ': digest mismatch') };
      }
      const pp = pssParams(sigParams.bytes || new Uint8Array(0), sigParams.node);
      if (!HASH_BY_NAME[pp.hash] || !HASH_BY_NAME[pp.mgfHash]) return { ok: null, detail: 'unsupported PSS hash' };
      const mHash = hashBytes(pp.hash, data);
      const hLen = mHash.length;
      const emBits = spki.rsa.bits - 1;
      const emLen = Math.ceil(emBits / 8);
      const EM = em.subarray(k - emLen);
      if (EM[EM.length - 1] !== 0xbc) return { ok: false, detail: 'PSS trailer is not 0xBC' };
      const maskedDB = EM.subarray(0, emLen - hLen - 1);
      const H = EM.subarray(emLen - hLen - 1, emLen - 1);
      const dbMask = mgf1(pp.mgfHash, H, maskedDB.length);
      const DB = maskedDB.map((x, i) => x ^ dbMask[i]);
      DB[0] &= 0xff >> (8 * emLen - emBits);
      const ps = emLen - hLen - pp.saltLen - 2;
      for (let i = 0; i < ps; i++) if (DB[i] !== 0) return { ok: false, detail: 'PSS padding is not zero' };
      if (DB[ps] !== 1) return { ok: false, detail: 'PSS separator byte missing' };
      const salt = DB.subarray(DB.length - pp.saltLen);
      const H2 = hashBytes(pp.hash, concat(new Uint8Array(8), mHash, salt));
      const ok = eqBytes(H, H2);
      return { ok, detail: 'RSA-PSS ' + pp.hash + ' salt ' + pp.saltLen + (ok ? '' : ': hash mismatch') };
    }
    if (a.kind === 'ecdsa') {
      const c = CURVES[spki.paramsOid];
      if (spki.algOid !== '1.2.840.10045.2.1') return { ok: null, detail: 'signer key is not EC' };
      if (!c || !c.impl) return { ok: null, detail: 'curve ' + (c ? c.name : spki.paramsOid) + ' not supported for verification' };
      const raw = derToRawSig(sig, c.size);
      if (!raw) return { ok: false, detail: 'ECDSA signature is not a valid DER SEQUENCE { r, s }' };
      const h = hashBytes(a.hash, data);
      const ok = c.impl.verify(raw, h, spki.key, { prehash: false, lowS: false });
      return { ok, detail: 'ECDSA ' + c.name + ' ' + a.hash };
    }
    if (a.kind === 'ed25519') return { ok: ed25519.verify(sig, data, spki.key), detail: 'Ed25519' };
    if (a.kind === 'ed448') return { ok: ed448.verify(sig, data, spki.key), detail: 'Ed448' };
    return { ok: null, detail: a.kind.toUpperCase() + ' verification not supported' };
  } catch (e) {
    return { ok: false, detail: 'verification error: ' + (e && e.message ? e.message : e) };
  }
}

// ---------------------------------------------------------------------------
// ciphers
// ---------------------------------------------------------------------------
function wa(u8) { const w = []; for (let i = 0; i < u8.length; i++) w[i >>> 2] |= u8[i] << (24 - (i % 4) * 8); return CryptoJS.lib.WordArray.create(w, u8.length); }
function unwa(w) { const out = new Uint8Array(w.sigBytes); for (let i = 0; i < w.sigBytes; i++) out[i] = (w.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff; return out; }

function unpad(b, bs) {
  if (!b.length || b.length % bs) return null;
  const p = b[b.length - 1];
  if (p < 1 || p > bs) return null;
  for (let i = b.length - p; i < b.length; i++) if (b[i] !== p) return null;
  return b.subarray(0, b.length - p);
}

function desCbc(key, iv, ct, triple) {
  if (ct.length % 8) return null;
  const C = triple ? CryptoJS.TripleDES : CryptoJS.DES;
  const out = unwa(C.decrypt(CryptoJS.lib.CipherParams.create({ ciphertext: wa(ct) }), wa(key), { iv: wa(iv), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.NoPadding }));
  return unpad(out, 8);
}

// RC2 (RFC 2268)
const PITABLE = Uint8Array.from([
  0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d, 0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
  0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32, 0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
  0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc, 0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
  0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03, 0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
  0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a, 0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
  0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39, 0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
  0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9, 0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
  0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e, 0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
]);

function rc2Expand(key, effBits) {
  const L = new Uint8Array(128);
  L.set(key);
  const T = key.length;
  for (let i = T; i < 128; i++) L[i] = PITABLE[(L[i - 1] + L[i - T]) & 0xff];
  const T8 = Math.floor((effBits + 7) / 8);
  const TM = 0xff >> (8 * T8 - effBits);
  L[128 - T8] = PITABLE[L[128 - T8] & TM];
  for (let i = 127 - T8; i >= 0; i--) L[i] = PITABLE[L[i + 1] ^ L[i + T8]];
  const K = new Uint16Array(64);
  for (let i = 0; i < 64; i++) K[i] = L[2 * i] | (L[2 * i + 1] << 8);
  return K;
}

function rc2DecryptBlock(K, b) {
  const R = [b[0] | (b[1] << 8), b[2] | (b[3] << 8), b[4] | (b[5] << 8), b[6] | (b[7] << 8)];
  const S = [1, 2, 3, 5];
  const rmix = (j) => {
    for (let i = 3; i >= 0; i--) {
      R[i] = ((R[i] >>> S[i]) | (R[i] << (16 - S[i]))) & 0xffff;
      R[i] = (R[i] - K[j--] - (R[(i + 3) & 3] & R[(i + 2) & 3]) - (~R[(i + 3) & 3] & R[(i + 1) & 3])) & 0xffff;
    }
    return j;
  };
  const rmash = () => { for (let i = 3; i >= 0; i--) R[i] = (R[i] - K[R[(i + 3) & 3] & 63]) & 0xffff; };
  let j = 63;
  for (let r = 0; r < 5; r++) j = rmix(j);
  rmash();
  for (let r = 0; r < 6; r++) j = rmix(j);
  rmash();
  for (let r = 0; r < 5; r++) j = rmix(j);
  return Uint8Array.from([R[0] & 255, R[0] >> 8, R[1] & 255, R[1] >> 8, R[2] & 255, R[2] >> 8, R[3] & 255, R[3] >> 8]);
}

export function rc2CbcDecrypt(key, iv, ct, effBits) {
  if (ct.length % 8) return null;
  const K = rc2Expand(key, effBits || key.length * 8);
  const out = new Uint8Array(ct.length);
  let prev = iv;
  for (let o = 0; o < ct.length; o += 8) {
    const blk = ct.subarray(o, o + 8);
    const d = rc2DecryptBlock(K, blk);
    for (let i = 0; i < 8; i++) out[o + i] = d[i] ^ prev[i];
    prev = blk;
  }
  return unpad(out, 8);
}

export function rc4(key, data) {
  const S = new Uint8Array(256); for (let i = 0; i < 256; i++) S[i] = i;
  for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
  const out = new Uint8Array(data.length);
  for (let k = 0, i = 0, j = 0; k < data.length; k++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; out[k] = data[k] ^ S[(S[i] + S[j]) & 255]; }
  return out;
}

const BLOCK = { md5: 64, sha1: 64, sha224: 64, sha256: 64, sha384: 128, sha512: 128, 'sha512-224': 128, 'sha512-256': 128 };

/** RFC 7292 appendix B key derivation. pw = BMPString bytes incl. terminating 00 00. */
export function p12kdf(hashName, pw, salt, id, iter, n) {
  const H = HASH_BY_NAME[hashName];
  const u = H.outputLen;
  const v = BLOCK[hashName] || 64;
  const D = new Uint8Array(v).fill(id);
  const fill = (src) => { if (!src.length) return new Uint8Array(0); const len = v * Math.ceil(src.length / v); const o = new Uint8Array(len); for (let i = 0; i < len; i++) o[i] = src[i % src.length]; return o; };
  const I = concat(fill(salt), fill(pw));
  const out = new Uint8Array(n);
  let off = 0;
  while (off < n) {
    let A = H(concat(D, I));
    for (let r = 1; r < iter; r++) A = H(A);
    out.set(A.subarray(0, Math.min(u, n - off)), off);
    off += u;
    if (off >= n) break;
    const B = fill(A).subarray(0, v);
    for (let j = 0; j < I.length; j += v) {
      let c = 1;
      for (let k = v - 1; k >= 0; k--) { c += I[j + k] + B[k]; I[j + k] = c & 0xff; c >>= 8; }
    }
  }
  return out;
}

export function bmpPassword(pw) {
  const s = String(pw);
  if (!s.length) return new Uint8Array(2);
  const out = new Uint8Array(s.length * 2 + 2);
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[2 * i] = c >> 8; out[2 * i + 1] = c & 255; }
  return out;
}

const TE = new TextEncoder();

const PBE12 = {
  '1.2.840.113549.1.12.1.1': { cipher: 'rc4', keyLen: 16 }, '1.2.840.113549.1.12.1.2': { cipher: 'rc4', keyLen: 5 },
  '1.2.840.113549.1.12.1.3': { cipher: '3des', keyLen: 24, ivLen: 8 }, '1.2.840.113549.1.12.1.4': { cipher: '3des', keyLen: 16, ivLen: 8 },
  '1.2.840.113549.1.12.1.5': { cipher: 'rc2', keyLen: 16, ivLen: 8 }, '1.2.840.113549.1.12.1.6': { cipher: 'rc2', keyLen: 5, ivLen: 8 },
};
const PBES1 = {
  '1.2.840.113549.1.5.3': { hash: 'md5', cipher: 'des' }, '1.2.840.113549.1.5.10': { hash: 'sha1', cipher: 'des' },
  '1.2.840.113549.1.5.6': { hash: 'md5', cipher: 'rc2' }, '1.2.840.113549.1.5.11': { hash: 'sha1', cipher: 'rc2' },
};
const AES_CBC = { '2.16.840.1.101.3.4.1.2': 16, '2.16.840.1.101.3.4.1.22': 24, '2.16.840.1.101.3.4.1.42': 32 };

function intOfNode(bytes, h) { return h ? Number(bigFrom(bytes.subarray(h.cs, h.ce))) : null; }

/**
 * Describe a password-based encryption AlgorithmIdentifier.
 * algNode = derReader TLV of the AlgorithmIdentifier SEQUENCE.
 * Returns { scheme, kdf, prf, iterations, salt, cipher, keyLen, iv, supported, describe }
 */
export function describePbe(bytes, algNode) {
  const ak = kidsOf(bytes, algNode);
  const oid = ak[0] ? decodeOID(bytes.subarray(ak[0].cs, ak[0].ce)) : '';
  const params = ak[1];
  const d = { oid, supported: false };
  if (PBE12[oid] && params) {
    const [salt, it] = kidsOf(bytes, params);
    Object.assign(d, { scheme: 'PKCS#12 PBE', kdf: 'PKCS#12 KDF (SHA-1)', iterations: intOfNode(bytes, it), salt: salt ? bytes.subarray(salt.cs, salt.ce) : new Uint8Array(0), cipher: PBE12[oid].cipher, keyLen: PBE12[oid].keyLen, supported: true });
  } else if (PBES1[oid] && params) {
    const [salt, it] = kidsOf(bytes, params);
    Object.assign(d, { scheme: 'PBES1', kdf: 'PBKDF1 (' + PBES1[oid].hash + ')', iterations: intOfNode(bytes, it), salt: salt ? bytes.subarray(salt.cs, salt.ce) : new Uint8Array(0), cipher: PBES1[oid].cipher, keyLen: 8, supported: true });
  } else if (oid === '1.2.840.113549.1.5.13' && params) {
    const [kdf, enc] = kidsOf(bytes, params);
    d.scheme = 'PBES2';
    const kk = kdf ? kidsOf(bytes, kdf) : [];
    const kdfOid = kk[0] ? decodeOID(bytes.subarray(kk[0].cs, kk[0].ce)) : '';
    if (kdfOid === '1.2.840.113549.1.5.12' && kk[1]) {
      const pk = kidsOf(bytes, kk[1]);
      d.kdf = 'PBKDF2';
      d.salt = pk[0] ? bytes.subarray(pk[0].cs, pk[0].ce) : new Uint8Array(0);
      d.iterations = intOfNode(bytes, pk[1]);
      let idx = 2;
      if (pk[idx] && pk[idx].num === 2) { d.kdfKeyLen = intOfNode(bytes, pk[idx]); idx++; }
      d.prf = 'sha1';
      if (pk[idx] && pk[idx].num === 16) { const pr = kidsOf(bytes, pk[idx]); const po = pr[0] ? decodeOID(bytes.subarray(pr[0].cs, pr[0].ce)) : ''; d.prf = HMAC_OID[po] || po; }
    } else if (kdfOid === '1.3.6.1.4.1.11591.4.11' && kk[1]) {
      const pk = kidsOf(bytes, kk[1]);
      d.kdf = 'scrypt';
      d.salt = pk[0] ? bytes.subarray(pk[0].cs, pk[0].ce) : new Uint8Array(0);
      d.scryptN = intOfNode(bytes, pk[1]); d.scryptR = intOfNode(bytes, pk[2]); d.scryptP = intOfNode(bytes, pk[3]);
    } else d.kdf = kdfOid || 'unknown';
    const ek = enc ? kidsOf(bytes, enc) : [];
    const encOid = ek[0] ? decodeOID(bytes.subarray(ek[0].cs, ek[0].ce)) : '';
    d.encOid = encOid;
    if (AES_CBC[encOid]) { d.cipher = 'aes-cbc'; d.keyLen = AES_CBC[encOid]; d.iv = ek[1] ? bytes.subarray(ek[1].cs, ek[1].ce) : null; }
    else if (encOid === '1.2.840.113549.3.7') { d.cipher = '3des'; d.keyLen = 24; d.iv = ek[1] ? bytes.subarray(ek[1].cs, ek[1].ce) : null; }
    else if (encOid === '1.3.14.3.2.7') { d.cipher = 'des'; d.keyLen = 8; d.iv = ek[1] ? bytes.subarray(ek[1].cs, ek[1].ce) : null; }
    else if (encOid === '1.2.840.113549.3.2' && ek[1]) {
      const rp = kidsOf(bytes, ek[1]);
      let ver = 32, ivn = rp[0];
      if (rp.length === 2) { ver = intOfNode(bytes, rp[0]); ivn = rp[1]; }
      d.cipher = 'rc2'; d.rc2Bits = ver === 160 ? 40 : ver === 120 ? 64 : ver === 58 ? 128 : ver; d.keyLen = d.kdfKeyLen || Math.ceil(d.rc2Bits / 8);
      d.iv = ivn ? bytes.subarray(ivn.cs, ivn.ce) : null;
    } else d.cipher = encOid || 'unknown';
    if (d.kdfKeyLen) d.keyLen = d.kdfKeyLen;
    d.supported = d.kdf === 'PBKDF2' && HASH_BY_NAME[d.prf] && ['aes-cbc', '3des', 'des', 'rc2'].includes(d.cipher) && !!d.iv;
  }
  return d;
}

/** Decrypt with a described PBE. Returns Uint8Array or null (wrong password / padding). */
export function pbeDecrypt(d, password, ct) {
  if (!d.supported) return null;
  if (d.scheme === 'PKCS#12 PBE') {
    const pw = bmpPassword(password);
    const key = p12kdf('sha1', pw, d.salt, 1, d.iterations, d.keyLen);
    if (d.cipher === 'rc4') return rc4(key, ct);
    const iv = p12kdf('sha1', pw, d.salt, 2, d.iterations, 8);
    if (d.cipher === '3des') return desCbc(d.keyLen === 16 ? concat(key, key.subarray(0, 8)) : key, iv, ct, true);
    if (d.cipher === 'rc2') return rc2CbcDecrypt(key, iv, ct, d.keyLen * 8);
    return null;
  }
  if (d.scheme === 'PBES1') {
    let t = concat(TE.encode(password), d.salt);
    for (let i = 0; i < d.iterations; i++) t = hashBytes(d.kdf.includes('md5') ? 'md5' : 'sha1', t);
    const key = t.subarray(0, 8), iv = t.subarray(8, 16);
    return d.cipher === 'des' ? desCbc(key, iv, ct, false) : rc2CbcDecrypt(key, iv, ct, 64);
  }
  if (d.scheme === 'PBES2') {
    const key = pbkdf2(HASH_BY_NAME[d.prf], TE.encode(password), d.salt, { c: d.iterations, dkLen: d.keyLen });
    if (d.cipher === 'aes-cbc') { try { return cbc(key, d.iv).decrypt(ct); } catch { return null; } }
    if (d.cipher === '3des') return desCbc(key, d.iv, ct, true);
    if (d.cipher === 'des') return desCbc(key, d.iv, ct, false);
    if (d.cipher === 'rc2') return rc2CbcDecrypt(key, d.iv, ct, d.rc2Bits);
  }
  return null;
}

/** OpenSSL traditional PEM (DEK-Info) decryption. */
export function dekInfoDecrypt(cipherName, ivHex, password, ct, evpBytesToKey) {
  const iv = new Uint8Array(ivHex.match(/../g).map((h) => parseInt(h, 16)));
  const pw = TE.encode(password);
  const c = cipherName.toUpperCase();
  const keyLen = { 'AES-128-CBC': 16, 'AES-192-CBC': 24, 'AES-256-CBC': 32, 'DES-EDE3-CBC': 24, 'DES-CBC': 8 }[c];
  if (!keyLen) return { error: 'unsupported DEK-Info cipher ' + cipherName };
  const { key } = evpBytesToKey(pw, iv.subarray(0, 8), keyLen, 0, 1);
  let out;
  if (c.startsWith('AES')) { try { out = cbc(key, iv).decrypt(ct); } catch { out = null; } }
  else out = desCbc(key, iv, ct, c !== 'DES-CBC');
  return out ? { bytes: out } : { error: 'decryption failed (wrong password or corrupt data)' };
}

/** PKCS#12 MAC check. Returns { ok, detail } */
export function p12MacCheck(macAlgOid, salt, iterations, expected, data, password) {
  const hn = DIGEST_OID[macAlgOid];
  if (!hn || !BLOCK[hn]) return { ok: null, detail: 'unsupported MAC digest ' + macAlgOid };
  const H = HASH_BY_NAME[hn];
  const tries = [bmpPassword(password)];
  if (password === '') tries.push(new Uint8Array(0));
  for (const pw of tries) {
    const key = p12kdf(hn, pw, salt, 3, iterations, H.outputLen);
    if (eqBytes(hmac(H, key, data), expected)) return { ok: true, detail: 'HMAC-' + hn + ' verified' + (pw.length === 0 ? ' (empty password without terminator)' : '') };
  }
  return { ok: false, detail: 'HMAC-' + hn + ' mismatch (wrong password or modified file)' };
}

export function pbmac1Check(bytes, paramsNode, expected, data, password) {
  const [kdf, mac] = kidsOf(bytes, paramsNode);
  const kk = kdf ? kidsOf(bytes, kdf) : [];
  const pk = kk[1] ? kidsOf(bytes, kk[1]) : [];
  if (!pk.length) return { ok: null, detail: 'PBMAC1 parameters not understood' };
  const salt = bytes.subarray(pk[0].cs, pk[0].ce);
  const iter = intOfNode(bytes, pk[1]);
  let i = 2; let keyLen = 32;
  if (pk[i] && pk[i].num === 2) { keyLen = intOfNode(bytes, pk[i]); i++; }
  let prf = 'sha1';
  if (pk[i] && pk[i].num === 16) { const pr = kidsOf(bytes, pk[i]); prf = HMAC_OID[decodeOID(bytes.subarray(pr[0].cs, pr[0].ce))] || '?'; }
  const mk = mac ? kidsOf(bytes, mac) : [];
  const macH = mk[0] ? HMAC_OID[decodeOID(bytes.subarray(mk[0].cs, mk[0].ce))] : null;
  if (!HASH_BY_NAME[prf] || !HASH_BY_NAME[macH]) return { ok: null, detail: 'PBMAC1 with unsupported hash' };
  const key = pbkdf2(HASH_BY_NAME[prf], TE.encode(password), salt, { c: iter, dkLen: keyLen });
  const ok = eqBytes(hmac(HASH_BY_NAME[macH], key, data), expected);
  return { ok, detail: 'PBMAC1 PBKDF2-' + prf + ' / HMAC-' + macH + ', ' + iter + ' iterations' + (ok ? ' verified' : ' mismatch') };
}

/** Derive a public key (raw) from a private key where the algorithm allows it. */
export function publicFromPrivate(kind, priv, curveOid) {
  try {
    if (kind === 'ed25519') return ed25519.getPublicKey(priv);
    if (kind === 'x25519') return x25519.getPublicKey(priv);
    if (kind === 'ed448') return ed448.getPublicKey(priv);
    if (kind === 'x448') return x448.getPublicKey(priv);
    if (kind === 'ec') { const c = CURVES[curveOid]; if (!c || !c.impl) return null; let p = priv; if (p.length < c.size) p = concat(new Uint8Array(c.size - p.length), p); return c.impl.getPublicKey(p, false); }
  } catch { return null; }
  return null;
}

/** Single RC2 block decryption (exposed for test vectors). */
export function rc2DecryptBlockRaw(key, effBits, block) {
  return rc2DecryptBlock(rc2Expand(key, effBits), block);
}
