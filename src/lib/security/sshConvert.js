// OpenSSH <-> PEM key conversion and OKP (Ed25519 / Ed448 / X25519 / X448)
// PEM <-> JWK. Keys are read by the shared loaders (crypto/keyLoader.js,
// crypto/keyFamilies.js), so every form they accept works as input.
//   toPem:   private -> PKCS#8 "PRIVATE KEY", public -> SPKI "PUBLIC KEY"
//            (= ssh-keygen -e -m PKCS8 for a public key)
//   toSsh:   public -> "ssh-ed25519 AAAA... comment" line (= ssh-keygen -i -m PKCS8),
//            private -> unencrypted "OPENSSH PRIVATE KEY" (openssh-key-v1)
// Worker-safe: no DOM, randomness from globalThis.crypto.

import { parseKeys, loadRsaKey, rsaToPem, bigIntToBytes, bytesToBase64, base64ToBytes, wrapPem } from '../crypto/keyLoader.js';
import { loadFamilyKey } from '../crypto/keyFamilies.js';

const OKP_OID = { ed25519: [0x2b, 0x65, 0x70], x25519: [0x2b, 0x65, 0x6e], ed448: [0x2b, 0x65, 0x71], x448: [0x2b, 0x65, 0x6f] };
const OKP_CRV = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448' };
const OKP_LEN = { ed25519: 32, ed448: 57, x25519: 32, x448: 56 };
const CRV_FAM = { Ed25519: 'ed25519', Ed448: 'ed448', X25519: 'x25519', X448: 'x448' };
const EC_OID = { 'P-256': [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 'P-384': [0x2b, 0x81, 0x04, 0x00, 0x22], 'P-521': [0x2b, 0x81, 0x04, 0x00, 0x23], secp256k1: [0x2b, 0x81, 0x04, 0x00, 0x0a] };
const EC_PUBKEY_OID = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const SSH_EC = { 'P-256': 'nistp256', 'P-384': 'nistp384', 'P-521': 'nistp521' };

// ---- DER ----
function len(n) {
  if (n < 0x80) return [n];
  const b = []; let v = n;
  while (v > 0) { b.unshift(v & 0xff); v = Math.floor(v / 256); }
  return [0x80 | b.length, ...b];
}
function cat(...a) { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; }
function tlv(tag, c) { return cat(new Uint8Array([tag, ...len(c.length)]), c); }
const seq = (...a) => tlv(0x30, cat(...a));
const oid = (b) => tlv(0x06, new Uint8Array(b));
const oct = (b) => tlv(0x04, b);
const bit = (b) => tlv(0x03, cat(new Uint8Array([0]), b));
const int0 = new Uint8Array([0x02, 0x01, 0x00]);
const int1 = new Uint8Array([0x02, 0x01, 0x01]);

function okpSpki(fam, pk) { return seq(seq(oid(OKP_OID[fam])), bit(pk)); }
function okpPkcs8(fam, sk) { return seq(int0, seq(oid(OKP_OID[fam])), oct(oct(sk))); }
function ecSpki(curve, pk) { return seq(seq(oid(EC_PUBKEY_OID), oid(EC_OID[curve])), bit(pk)); }
function ecPkcs8(curve, sk, pk) {
  const ecpk = seq(int1, oct(sk), tlv(0xa1, bit(pk)));
  return seq(int0, seq(oid(EC_PUBKEY_OID), oid(EC_OID[curve])), oct(ecpk));
}

// ---- key detection ----
function familyOf(value) {
  const { keys, errors } = parseKeys(value);
  if (!keys.length) throw new Error('could not read the key' + (errors.length ? ': ' + errors[0] : ''));
  const rec = keys.find((k) => k.isPrivate && k.kind !== 'encrypted') || keys[0];
  if (rec.kind === 'encrypted') throw new Error(`this is an encrypted key (${rec.format}); decrypt it first (only unencrypted keys are converted)`);
  if (rec.kind === 'RSA') return { fam: 'rsa', isPrivate: !!rec.isPrivate };
  const f = String(rec.family || '');
  if (CRV_FAM[f]) return { fam: CRV_FAM[f], isPrivate: !!rec.isPrivate };
  if (f === 'EC') return { fam: 'ec', isPrivate: !!rec.isPrivate };
  throw new Error(`${f || rec.kind || 'this key type'} keys are not supported here (RSA, EC, Ed25519, Ed448, X25519, X448)`);
}

async function loadAny(value) {
  const { fam, isPrivate } = familyOf(value);
  const need = isPrivate ? 'private' : 'public';
  if (fam === 'rsa') return { fam, isPrivate, k: await loadRsaKey(value, { need, opName: 'Key conversion' }) };
  return { fam, isPrivate, k: await loadFamilyKey(value, { family: fam, need, opName: 'Key conversion' }) };
}

// An uploaded key file reaches these ops as Base64 (pipeline): a text key
// inside (PEM, OpenSSH, JWK) is unwrapped; binary DER stays Base64 for the loader.
export function keyText(input) {
  const s = String(input == null ? '' : input).trim();
  if (!s || /-----BEGIN |^(ssh-|ecdsa-sha2-)|^[{]/.test(s)) return s;
  const c = s.replace(/\s+/g, '');
  if (c.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(c)) {
    try {
      const t = new TextDecoder('utf-8', { fatal: true }).decode(base64ToBytes(c)).trim();
      if (/-----BEGIN |^(ssh-|ecdsa-sha2-)|^[{]/.test(t)) return t;
    } catch { /* binary DER */ }
  }
  return s;
}

// ---- any -> PEM ----
async function toPemObj(value, publicOnly) {
  const { fam, isPrivate, k } = await loadAny(value);
  const priv = isPrivate && !publicOnly;
  if (fam === 'rsa') {
    const kk = priv ? k : { ...k, isPrivate: false };
    return rsaToPem(kk);
  }
  if (fam === 'ec') return priv ? wrapPem('PRIVATE KEY', ecPkcs8(k.curve, k.sk, k.pk)) : wrapPem('PUBLIC KEY', ecSpki(k.curve, k.pk));
  return priv ? wrapPem('PRIVATE KEY', okpPkcs8(fam, k.sk)) : wrapPem('PUBLIC KEY', okpSpki(fam, k.pk));
}

/** OpenSSH public line / openssh-key-v1 private (or any key) -> SPKI / PKCS#8 PEM. */
export async function sshToPem(input, sshPemPart = 'auto') {
  const s = keyText(input);
  if (!s) throw new Error('no key given; paste an OpenSSH public key line or an OPENSSH PRIVATE KEY block');
  return toPemObj(s, String(sshPemPart) === 'public');
}

// ---- SSH wire encoding ----
function u32(n) { return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]); }
function sstr(b) { const x = typeof b === 'string' ? new TextEncoder().encode(b) : b; return cat(u32(x.length), x); }
function mpint(v) {
  if (v === 0n) return u32(0);
  let b = bigIntToBytes(v);
  if (b[0] & 0x80) b = cat(new Uint8Array([0]), b);
  return sstr(b);
}

function sshTypeAndBlob(fam, k) {
  if (fam === 'rsa') return { type: 'ssh-rsa', blob: cat(sstr('ssh-rsa'), mpint(k.e), mpint(k.n)) };
  if (fam === 'ed25519') return { type: 'ssh-ed25519', blob: cat(sstr('ssh-ed25519'), sstr(k.pk)) };
  if (fam === 'ec') {
    const c = SSH_EC[k.curve];
    if (!c) throw new Error(`OpenSSH has no key type for ${k.curve} (P-256, P-384, P-521 only)`);
    const type = 'ecdsa-sha2-' + c;
    return { type, blob: cat(sstr(type), sstr(c), sstr(k.pk)) };
  }
  throw new Error(`OpenSSH has no key type for ${OKP_CRV[fam] || fam} keys (RSA, ECDSA P-256/384/521, Ed25519)`);
}

function sshPrivatePart(fam, k) {
  if (fam === 'rsa') return cat(sstr('ssh-rsa'), mpint(k.n), mpint(k.e), mpint(k.d), mpint(k.qi), mpint(k.p), mpint(k.q));
  if (fam === 'ed25519') return cat(sstr('ssh-ed25519'), sstr(k.pk), sstr(cat(k.sk, k.pk)));
  const { type } = sshTypeAndBlob(fam, k);
  return cat(sstr(type), sstr(SSH_EC[k.curve]), sstr(k.pk), mpint(BigInt('0x' + Array.from(k.sk, (x) => x.toString(16).padStart(2, '0')).join(''))));
}

/** Any key -> OpenSSH: public line, or unencrypted openssh-key-v1 private key. */
export async function pemToSsh(input, sshComment = '', sshPemPart = 'auto') {
  const s = keyText(input);
  if (!s) throw new Error('no key given; paste a PEM key (SPKI, PKCS#8, PKCS#1, SEC1), JWK or OpenSSH key');
  const { fam, isPrivate, k } = await loadAny(s);
  const comment = String(sshComment == null ? '' : sshComment);
  const { type, blob } = sshTypeAndBlob(fam, k);
  if (!isPrivate || String(sshPemPart) === 'public') return `${type} ${bytesToBase64(blob)}${comment ? ' ' + comment : ''}\n`;
  const check = new Uint8Array(4);
  globalThis.crypto.getRandomValues(check);
  let priv = cat(check, check, sshPrivatePart(fam, k), sstr(comment));
  const pad = [];
  for (let i = 1; (priv.length + pad.length) % 8; i++) pad.push(i);
  priv = cat(priv, new Uint8Array(pad));
  const body = cat(new TextEncoder().encode('openssh-key-v1\0'), sstr('none'), sstr('none'), sstr(new Uint8Array(0)), u32(1), sstr(blob), sstr(priv));
  const b64 = bytesToBase64(body).replace(/(.{70})/g, '$1\n').replace(/\n$/, '');
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

// ---- OKP JWK ----
const b64u = (b) => bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** OKP JWK (RFC 8037) -> PEM, or null when the JWK is not OKP. */
export function okpJwkToPem(jwk) {
  if (!jwk || jwk.kty !== 'OKP') return null;
  const fam = CRV_FAM[jwk.crv];
  if (!fam) throw new Error(`unsupported OKP curve "${jwk.crv}" (Ed25519, Ed448, X25519, X448)`);
  const want = OKP_LEN[fam];
  const get = (m) => {
    const b = base64ToBytes(jwk[m]);
    if (b.length !== want) throw new Error(`${jwk.crv} "${m}" must be ${want} bytes, got ${b.length}`);
    return b;
  };
  if (jwk.d !== undefined) return wrapPem('PRIVATE KEY', okpPkcs8(fam, get('d')));
  if (jwk.x === undefined) throw new Error('OKP JWK has neither "x" nor "d"');
  return wrapPem('PUBLIC KEY', okpSpki(fam, get('x')));
}

/** Key text -> OKP JWK object (with d for a private key), or null when not OKP. */
export async function okpKeyToJwk(value) {
  let fi;
  try { fi = familyOf(value); } catch { return null; }
  if (!OKP_CRV[fi.fam]) return null;
  const k = await loadFamilyKey(value, { family: fi.fam, need: fi.isPrivate ? 'private' : 'public', opName: 'PEM to JWK' });
  const jwk = { kty: 'OKP', crv: OKP_CRV[fi.fam], x: b64u(k.pk) };
  if (fi.isPrivate) jwk.d = b64u(k.sk);
  return jwk;
}

