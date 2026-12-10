// Token layout helpers: split and explain a compact JWS, resolve the key the
// user supplies and verify or sign. No crypto is implemented here: keys are
// read by the catalogue's shared key loader (src/lib/crypto/keyLoader.js),
// RSA goes through Web Crypto, HMAC / ECDSA / EdDSA through @noble.
// Signing uses the exact header and payload text the user wrote.

import { parseKeys, decryptKeyRecord, describeKey, importRsaWebCrypto } from '../../lib/crypto/keyLoader.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { trimEndSet } from '../../lib/util/trimEnd.js';

export const SIGN_ALGS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA', 'none'];
const VERIFY_ALGS = new Set([...SIGN_ALGS, 'Ed25519', 'Ed448']);
const HS = { HS256: sha256, HS384: sha384, HS512: sha512 };
const SHA = { 256: 'SHA-256', 384: 'SHA-384', 512: 'SHA-512' };
const ES = { ES256: { curve: 'P-256', impl: p256, size: 32 }, ES384: { curve: 'P-384', impl: p384, size: 48 }, ES512: { curve: 'P-521', impl: p521, size: 66 } };
const ED = { Ed25519: { impl: ed25519, sig: 64, key: 32 }, Ed448: { impl: ed448, sig: 114, key: 57 } };

// --- base64url --------------------------------------------------------------

export function b64urlDecode(s) {
  let t = String(s).replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*=*$/.test(t)) return null;
  t = trimEndSet(t, '=');
  if (t.length % 4 === 1) return null;
  t += '='.repeat((4 - (t.length % 4)) % 4);
  try {
    const bin = atob(t);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

export function b64urlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const utf8 = (b) => { try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return null; } };

// --- token split --------------------------------------------------------------

export function looksLikeJws(text) {
  return typeof text === 'string' && /^\s*[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\s*$/.test(text);
}

export function splitToken(text) {
  const token = String(text || '').trim();
  const parts = token.split('.');
  const seg = (s) => {
    const b = b64urlDecode(s || '');
    if (!b) return { error: 'not valid base64url' };
    const t = utf8(b);
    if (t == null) return { error: 'not UTF-8 text', bytes: b };
    try { return { json: JSON.parse(t), text: t, bytes: b }; } catch { return { error: 'not valid JSON', text: t, bytes: b }; }
  };
  const header = seg(parts[0]);
  const payload = parts.length > 1 ? seg(parts[1]) : { error: 'missing' };
  const sig = parts.length > 2 && parts[2] ? b64urlDecode(parts[2]) : null;
  return { token, parts, header, payload, sig };
}

// --- claims -------------------------------------------------------------------

export const CLAIMS = {
  iss: ['Issuer', 'Who created and signed the token.'],
  sub: ['Subject', 'The user or entity the token is about.'],
  aud: ['Audience', 'The service(s) meant to accept the token. A service must reject tokens not addressed to it.'],
  exp: ['Expires', 'After this time the token must be rejected.'],
  nbf: ['Not before', 'Before this time the token must be rejected.'],
  iat: ['Issued at', 'When the token was created.'],
  jti: ['Token ID', 'Unique identifier, used to detect replay or to revoke the token.'],
  azp: ['Authorized party', 'The client the token was issued to (OpenID Connect).'],
  scope: ['Scopes', 'Permissions granted to the client.'],
  scp: ['Scopes', 'Permissions granted to the client (Microsoft / Okta form).'],
  roles: ['Roles', 'Application roles assigned to the subject.'],
  groups: ['Groups', 'Group memberships of the subject.'],
  email: ['Email', 'Email address of the subject.'],
  email_verified: ['Email verified', 'Whether the identity provider verified the email address.'],
  name: ['Name', 'Display name of the subject.'],
  preferred_username: ['Username', 'The name the user signs in with.'],
  upn: ['User principal name', 'Microsoft sign-in name.'],
  nonce: ['Nonce', 'Value from the sign-in request, binds the ID token to that request.'],
  auth_time: ['Authenticated at', 'When the user last authenticated.'],
  acr: ['Auth context', 'Authentication strength class.'],
  amr: ['Auth methods', 'Methods used to authenticate (pwd, mfa, otp ...).'],
  sid: ['Session ID', 'Identity provider session.'],
  tid: ['Tenant ID', 'Microsoft Entra tenant.'],
  oid: ['Object ID', 'Microsoft Entra object ID of the subject.'],
  client_id: ['Client ID', 'OAuth client the token was issued to.'],
  cnf: ['Confirmation', 'Key the token is bound to (proof of possession).'],
  at_hash: ['Access token hash', 'Binds the ID token to an access token.'],
  c_hash: ['Code hash', 'Binds the ID token to an authorization code.'],
  typ: ['Type', 'Token type set by the issuer.'],
  ver: ['Version', 'Token format version.'],
  act: ['Actor', 'Party acting on behalf of the subject (token exchange).'],
  may_act: ['May act', 'Who may act on behalf of the subject.'],
};

export const HEADER_FIELDS = {
  alg: ['Algorithm', 'Signature algorithm. "none" means unsigned.'],
  typ: ['Type', 'Media type of the token, usually JWT.'],
  cty: ['Content type', 'Type of the payload; "JWT" means a nested token.'],
  kid: ['Key ID', 'Which key signed the token; used to pick the key from a JWKS.'],
  jku: ['JWKS URL', 'URL of the key set. A verifier must not fetch keys from an untrusted URL.'],
  jwk: ['Embedded key', 'Public key carried in the token. Never trust it without pinning.'],
  x5u: ['Certificate URL', 'URL of the signing certificate chain.'],
  x5c: ['Certificate chain', 'Signing certificate chain, leaf first.'],
  x5t: ['Certificate SHA-1', 'Thumbprint of the signing certificate.'],
  'x5t#S256': ['Certificate SHA-256', 'Thumbprint of the signing certificate.'],
  crit: ['Critical', 'Header fields the verifier must understand or reject the token.'],
  b64: ['Payload encoding', 'false means the payload is not base64url encoded (RFC 7797).'],
  enc: ['Encryption', 'Content encryption algorithm (JWE).'],
  zip: ['Compression', 'Payload compression.'],
};

const TIME_CLAIMS = new Set(['exp', 'nbf', 'iat', 'auth_time', 'updated_at']);
export const isTimeClaim = (k, v) => TIME_CLAIMS.has(k) && typeof v === 'number';

export function relTime(sec, now = Date.now() / 1000) {
  const d = sec - now;
  const a = Math.abs(d);
  const unit = a < 90 ? [Math.round(a), 's'] : a < 5400 ? [Math.round(a / 60), 'min'] : a < 129600 ? [Math.round(a / 3600), 'h'] : a < 86400 * 60 ? [Math.round(a / 86400), 'days'] : a < 86400 * 730 ? [Math.round(a / (86400 * 30.4)), 'months'] : [Math.round(a / (86400 * 365.25)), 'years'];
  const txt = `${unit[0]} ${unit[1]}`;
  return d >= 0 ? `in ${txt}` : `${txt} ago`;
}

export function utc(sec) {
  const d = new Date(sec * 1000);
  return isNaN(d.getTime()) ? 'invalid date' : d.toISOString().replace('T', ' ').replace(/\.000Z$/, ' UTC').replace(/Z$/, ' UTC');
}

export function timeNote(k, v, now = Date.now() / 1000) {
  if (k === 'exp') return v < now ? `expired ${relTime(v, now)}` : `expires ${relTime(v, now)}`;
  if (k === 'nbf') return v > now ? `valid ${relTime(v, now)}` : `valid since ${relTime(v, now)}`;
  if (k === 'iat') return v > now + 60 ? `issued in the future (${relTime(v, now)})` : `issued ${relTime(v, now)}`;
  return relTime(v, now);
}

// --- DER helpers (structure only) --------------------------------------------

function tlv(b, p) {
  if (p + 2 > b.length) throw new Error('truncated DER');
  const tag = b[p];
  let len = b[p + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (!n || n > 4) throw new Error('bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + 2 + i];
    hdr += n;
  }
  if (p + hdr + len > b.length) throw new Error('truncated DER');
  return { tag, start: p, cs: p + hdr, end: p + hdr + len };
}

function kids(b, node) {
  const out = [];
  for (let p = node.cs; p < node.end;) { const k = tlv(b, p); out.push(k); p = k.end; }
  return out;
}

/** True when bytes are a DER ECDSA-Sig-Value SEQUENCE { INTEGER r, INTEGER s }. */
function isDerEcdsa(b) {
  try {
    const t = tlv(b, 0);
    if (t.tag !== 0x30 || t.end !== b.length) return false;
    const k = kids(b, t);
    return k.length === 2 && k[0].tag === 0x02 && k[1].tag === 0x02;
  } catch { return false; }
}

const unpad = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; return b.subarray(i); };
const leftPad = (b, n) => { const u = unpad(b); if (u.length > n) return null; const o = new Uint8Array(n); o.set(u, n - u.length); return o; };

// PKCS#8 privateKey OCTET STRING contents -> raw private scalar / seed
function ecScalarFromPkcs8(octet) {
  const t = tlv(octet, 0); // ECPrivateKey SEQUENCE { INTEGER 1, OCTET STRING d, ... }
  const k = kids(octet, t);
  return octet.slice(k[1].cs, k[1].end);
}
function edSeedFromPkcs8(octet) {
  if (octet[0] === 0x04) { const t = tlv(octet, 0); return octet.slice(t.cs, t.end); }
  return octet;
}

// --- key resolution -------------------------------------------------------------

function secretBytes(raw, encoding) {
  if (encoding === 'base64') return b64urlDecode(raw.trim()) || null;
  if (encoding === 'hex') {
    const h = raw.replace(/^0x/i, '').replace(/[\s:]/g, '');
    if (!/^([0-9a-f]{2})*$/i.test(h)) return null;
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  return new TextEncoder().encode(raw);
}

/**
 * Turn one key-loader record into the form the signers use:
 * { kind: 'rsa'|'ec'|'okp'|'other', curve?, private, pub?, d?, rec?, label }
 */
function fromRecord(rec, extra = {}) {
  const label = describeKey(rec).replace(/^an? /, '');
  if (rec.kind === 'RSA') return { kind: 'rsa', private: !!rec.isPrivate, rec, bits: rec.bits, label, ...extra };
  if (rec.kind === 'encrypted') return { kind: 'encrypted', private: true, rec, label, ...extra };
  const fam = rec.family;
  try {
    if (fam === 'EC') {
      const curve = rec.curve;
      let d = rec.ecPriv || rec.jwkD || null;
      if (!d && rec.privOctet) d = ecScalarFromPkcs8(rec.privOctet);
      let pub = rec.pub || null;
      if (!pub && rec.jwkX && rec.jwkY) { pub = new Uint8Array(1 + rec.jwkX.length + rec.jwkY.length); pub[0] = 4; pub.set(rec.jwkX, 1); pub.set(rec.jwkY, 1 + rec.jwkX.length); }
      const impl = { 'P-256': p256, 'P-384': p384, 'P-521': p521 }[curve];
      if (d && impl) {
        const size = { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[curve];
        d = leftPad(d, size);
        if (!pub) pub = impl.getPublicKey(d, false);
      }
      return { kind: 'ec', curve, private: !!d, d, pub, label, ...extra };
    }
    if (fam === 'Ed25519' || fam === 'Ed448') {
      let d = rec.seed || rec.jwkD || (rec.privOctet ? edSeedFromPkcs8(rec.privOctet) : null);
      let pub = rec.pub || rec.jwkX || null;
      if (d && !pub) pub = ED[fam].impl.getPublicKey(d);
      return { kind: 'okp', curve: fam, private: !!d, d, pub, label, ...extra };
    }
  } catch (e) {
    return { kind: 'other', family: fam, private: !!rec.isPrivate, label, error: e.message, ...extra };
  }
  return { kind: 'other', family: fam, private: !!rec.isPrivate, label, ...extra };
}

/**
 * Normalise the user's key material into candidate keys. JSON (JWK / JWKS) is
 * split here so every key in a set stays selectable by kid; everything else
 * goes through the shared key loader. Encrypted keys are opened with
 * opts.passphrase.
 */
export async function resolveKeys(material, encoding = 'text', passphrase = '') {
  const raw = String(material || '');
  const t = raw.trim();
  if (!t) return { keys: [], error: 'No key given' };
  const looksKey = /^[{[]/.test(t) || /-----BEGIN /.test(t) || /^(ssh-|ecdsa-sha2-)/.test(t) || /^data:/.test(t) || /(^|\n)\s*(n|modulus)\s*[:=]/i.test(t);
  if (!looksKey || encoding !== 'text') {
    const bytes = secretBytes(raw, encoding);
    if (!bytes) return { keys: [], error: `Secret is not valid ${encoding}` };
    return { keys: [{ kind: 'secret', bytes, private: true, label: `shared secret, ${bytes.length} bytes` }], label: `shared secret, ${bytes.length} bytes` };
  }
  const keys = [];
  const notes = [];
  let set = false;
  if (/^[{[]/.test(t)) {
    let j;
    try { j = JSON.parse(t); } catch (e) { return { keys: [], error: `Key JSON does not parse: ${e.message}` }; }
    const list = Array.isArray(j) ? j : Array.isArray(j.keys) ? j.keys : [j];
    set = Array.isArray(j) || Array.isArray(j.keys);
    for (const k of list) {
      if (!k || typeof k !== 'object') continue;
      const extra = { kid: k.kid, jwkAlg: k.alg, use: k.use };
      if (k.kty === 'oct') {
        const b = k.k ? b64urlDecode(k.k) : null;
        keys.push({ kind: 'secret', bytes: b, private: true, label: 'shared secret (JWK oct)', ...extra });
        continue;
      }
      const r = parseKeys(JSON.stringify(k));
      if (r.keys[0]) keys.push(fromRecord(r.keys[0], extra));
      else notes.push(r.errors[0] || `JWK ${k.kid || ''} not readable`);
    }
  } else {
    const r = parseKeys(raw);
    for (const rec of r.keys) keys.push(fromRecord(rec));
    notes.push(...r.errors);
  }
  // open encrypted keys
  for (let i = 0; i < keys.length; i++) {
    if (keys[i].kind !== 'encrypted') continue;
    if (!passphrase) continue;
    try { keys[i] = fromRecord(await decryptKeyRecord(keys[i].rec, passphrase), { kid: keys[i].kid }); } catch (e) { keys[i].error = e.message; }
  }
  const label = set ? `JWKS with ${keys.length} key${keys.length === 1 ? '' : 's'}` : keys.map((k) => k.label).join(' + ');
  return { keys, set, label, notes, error: keys.length ? undefined : notes.join('; ') || 'No key found', encrypted: keys.some((k) => k.kind === 'encrypted') };
}

/** Keys of an x5c header as candidates (leaf first). */
export async function keysFromX5c(x5c) {
  const pem = (Array.isArray(x5c) ? x5c : []).map((c) => `-----BEGIN CERTIFICATE-----\n${c}\n-----END CERTIFICATE-----`).join('\n');
  return resolveKeys(pem);
}

function algNeeds(alg) {
  if (HS[alg]) return 'a shared secret';
  if (/^(RS|PS)/.test(alg)) return 'an RSA key';
  if (ES[alg]) return `an EC ${ES[alg].curve} key`;
  if (alg === 'EdDSA') return 'an Ed25519 or Ed448 key';
  if (ED[alg]) return `an ${alg} key`;
  return 'a supported key';
}

function keyFits(alg, k, purpose = 'verify') {
  const need = algNeeds(alg);
  if (k.kind === 'encrypted') return { ok: false, why: `The key is encrypted (${k.label}): enter its passphrase.` };
  if (HS[alg]) {
    if (k.kind === 'secret') return { ok: true };
    return { ok: false, why: `Algorithm mismatch: the token says ${alg} (shared secret) but the key is ${k.label}. A verifier that accepts this is open to algorithm confusion.` };
  }
  if (k.kind === 'secret') return { ok: false, why: `Wrong key type: ${alg} needs ${need}; got a shared secret.` };
  if (k.kind === 'other') {
    const agree = /^X(25519|448)$|^DH$|ML-KEM/.test(k.family || '');
    return { ok: false, why: `Wrong key type: ${alg} needs ${need}; got ${k.label}${agree ? ' (a key-agreement key, it cannot sign)' : ''}.` };
  }
  if (/^(RS|PS)/.test(alg) && k.kind !== 'rsa') return { ok: false, why: `Wrong key type: ${alg} needs an RSA key; got ${k.label}.` };
  if (ES[alg]) {
    if (k.kind !== 'ec') return { ok: false, why: `Wrong key type: ${alg} needs ${need}; got ${k.label}.` };
    if (k.curve !== ES[alg].curve) return { ok: false, why: `Curve mismatch: ${alg} needs ${ES[alg].curve}; the key is on ${k.curve}.` };
  }
  if (alg === 'EdDSA' || ED[alg]) {
    if (k.kind !== 'okp') return { ok: false, why: `Wrong key type: ${alg} needs ${need}; got ${k.label}.` };
    if (ED[alg] && k.curve !== alg) return { ok: false, why: `Curve mismatch: ${alg} needs ${alg}; the key is ${k.curve}.` };
  }
  if (k.jwkAlg && k.jwkAlg !== alg) return { ok: false, why: `Algorithm mismatch: the key is declared for ${k.jwkAlg} ("alg" in the JWK) but the token uses ${alg}.` };
  if (k.use && k.use !== 'sig') return { ok: false, why: `Key use is "${k.use}", not "sig".` };
  if (purpose === 'sign' && !k.private) return { ok: false, why: `${alg} signing needs a private key; got ${k.label}.` };
  if (purpose === 'verify' && (k.kind === 'ec' || k.kind === 'okp') && !k.pub) return { ok: false, why: `The ${k.label} carries no public key to verify with.` };
  return { ok: true };
}

const hashOf = (alg) => SHA[alg.slice(2)];

/** Signature format problems that make verification pointless. */
function sigShape(alg, sig, k) {
  if (ES[alg]) {
    const want = ES[alg].size * 2;
    if (sig.length !== want) {
      if (isDerEcdsa(sig)) return `Signature is DER-encoded (${sig.length} bytes); JWS requires raw r||s (${want} bytes for ${alg}).`;
      return `Signature is ${sig.length} bytes; ${alg} requires ${want} (raw r||s).`;
    }
  }
  if (alg === 'EdDSA' || ED[alg]) {
    const want = k && k.curve === 'Ed448' ? 114 : k && k.curve === 'Ed25519' ? 64 : null;
    if (want && sig.length !== want) return `Signature is ${sig.length} bytes; ${k.curve} signatures are ${want}.`;
  }
  if (/^(RS|PS)/.test(alg) && k && k.bits && sig.length !== Math.ceil(k.bits / 8)) return `Signature is ${sig.length} bytes; an RSA-${k.bits} signature is ${Math.ceil(k.bits / 8)}.`;
  return '';
}

async function rsaVerify(alg, k, sig, data) {
  const pub = k.rec.isPrivate ? { kind: 'RSA', n: k.rec.n, e: k.rec.e, bits: k.rec.bits, isPrivate: false } : k.rec;
  const ps = alg.startsWith('PS');
  const key = await importRsaWebCrypto(pub, ps ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5', hashOf(alg), ['verify']);
  return crypto.subtle.verify(ps ? { name: 'RSA-PSS', saltLength: Number(alg.slice(2)) / 8 } : { name: 'RSASSA-PKCS1-v1_5' }, key, sig, data);
}

async function rsaSign(alg, k, data) {
  const ps = alg.startsWith('PS');
  const key = await importRsaWebCrypto(k.rec, ps ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5', hashOf(alg), ['sign']);
  return new Uint8Array(await crypto.subtle.sign(ps ? { name: 'RSA-PSS', saltLength: Number(alg.slice(2)) / 8 } : { name: 'RSASSA-PKCS1-v1_5' }, key, data));
}

function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i];
  return x === 0;
}

async function verifyWith(alg, k, sig, data) {
  if (HS[alg]) return ctEqual(hmac(HS[alg], k.bytes, data), sig);
  if (/^(RS|PS)/.test(alg)) return rsaVerify(alg, k, sig, data);
  if (ES[alg]) return ES[alg].impl.verify(sig, data, k.pub, { lowS: false });
  if (alg === 'EdDSA' || ED[alg]) return ED[k.curve].impl.verify(sig, data, k.pub);
  throw new Error(`no verifier for ${alg}`);
}

async function signWith(alg, k, data) {
  if (HS[alg]) return hmac(HS[alg], k.bytes, data);
  if (/^(RS|PS)/.test(alg)) return rsaSign(alg, k, data);
  if (ES[alg]) return ES[alg].impl.sign(data, k.d);
  if (alg === 'EdDSA' || ED[alg]) return ED[k.curve].impl.sign(data, k.d);
  throw new Error(`no signer for ${alg}`);
}

// --- time claims ----------------------------------------------------------------

const MAX_SANE = 253402300799; // 9999-12-31

/** State of exp / nbf / iat: { state: 'ok'|'expired'|'notyet'|'bad'|'none', problems: [] } */
export function timeState(p, now = Date.now() / 1000) {
  const problems = [];
  let state = 'none';
  if (!p || typeof p !== 'object') return { state, problems };
  for (const k of ['exp', 'nbf', 'iat']) {
    if (!(k in p)) continue;
    const v = p[k];
    if (typeof v !== 'number') problems.push(`${k} is ${typeof v === 'string' ? `a string ("${String(v).slice(0, 24)}")` : typeof v}, not a NumericDate`);
    else if (!Number.isFinite(v)) problems.push(`${k} is not a finite number`);
    else if (v > MAX_SANE) problems.push(v > 1e11 && v / 1000 <= MAX_SANE ? `${k} looks like milliseconds (${v})` : `${k} is beyond year 9999 (${v})`);
    else if (v < 0) problems.push(`${k} is negative (${v})`);
  }
  if (problems.length) return { state: 'bad', problems };
  if (typeof p.nbf === 'number' && p.nbf > now) state = 'notyet';
  else if (typeof p.exp === 'number' && p.exp <= now) state = 'expired';
  else if ('exp' in p || 'nbf' in p) state = 'ok';
  if (typeof p.iat === 'number' && p.iat > now + 60) problems.push(`iat is in the future (${utc(p.iat)})`);
  if (typeof p.exp === 'number' && typeof p.nbf === 'number' && p.nbf > p.exp) problems.push('nbf is after exp: the token is never valid');
  if (typeof p.exp === 'number' && typeof p.iat === 'number' && p.iat > p.exp) problems.push('iat is after exp');
  if (problems.length && state === 'ok') state = 'bad';
  return { state, problems };
}

// --- verify -------------------------------------------------------------------

/**
 * Verify a compact JWS. Returns { verdict, checks: [{ ok: true|false|null, text }], key? }
 * verdict: 'valid' | 'expired' | 'notyet' | 'badtime' | 'invalid' | 'unsigned' | 'error'
 */
export async function verifyToken(token, material, { encoding = 'text', x5c = null, passphrase = '' } = {}) {
  const sp = splitToken(token);
  const checks = [];
  const add = (ok, text) => checks.push({ ok, text });
  if (sp.header.error) { add(false, `Header is ${sp.header.error}`); return { verdict: 'error', checks }; }
  const alg = String(sp.header.json.alg ?? '');
  const now = Date.now() / 1000;
  const ts = timeState(sp.payload.json, now);
  const claims = () => {
    const p = sp.payload.json;
    if (!p || typeof p !== 'object') return;
    for (const pr of ts.problems) add(false, `Time claims: ${pr}`);
    if (ts.state === 'bad' && ts.problems.length) return;
    if (typeof p.exp === 'number') add(p.exp > now, p.exp > now ? `Not expired: exp ${utc(p.exp)} (${relTime(p.exp, now)})` : `Expired: exp ${utc(p.exp)} (${relTime(p.exp, now)})`);
    if (typeof p.nbf === 'number') add(p.nbf <= now, p.nbf <= now ? `Active: nbf ${utc(p.nbf)}` : `Not yet valid: nbf ${utc(p.nbf)} (${relTime(p.nbf, now)})`);
  };
  const finish = (sigOk, extra) => {
    claims();
    let verdict;
    if (!sigOk) verdict = extra || 'invalid';
    else if (ts.state === 'notyet') verdict = 'notyet';
    else if (ts.state === 'expired') verdict = 'expired';
    else if (ts.state === 'bad') verdict = 'badtime';
    else verdict = 'valid';
    return verdict;
  };
  if (/^none$/i.test(alg)) {
    add(false, 'alg is "none": the token carries no signature and must be rejected.');
    return { verdict: finish(false, 'unsigned'), checks };
  }
  if (!VERIFY_ALGS.has(alg)) {
    add(null, `Algorithm "${alg}" is not supported here (supported: ${[...VERIFY_ALGS].filter((a) => a !== 'none').join(', ')}).`);
    return { verdict: finish(false, 'error'), checks };
  }
  if (!sp.sig || !sp.sig.length) { add(false, 'Signature segment is empty.'); return { verdict: finish(false), checks }; }

  const res = x5c ? await keysFromX5c(x5c) : await resolveKeys(material, encoding, passphrase);
  if (!res.keys.length) { add(false, res.error || 'No usable key'); return { verdict: finish(false, 'error'), checks }; }
  let cands = x5c ? res.keys.slice(0, 1) : res.keys;
  const kid = sp.header.json.kid;
  if (res.set) {
    if (kid !== undefined) {
      const byKid = cands.filter((k) => k.kid === kid);
      if (!byKid.length) { add(false, `No key with kid "${kid}" in the JWKS (kids: ${cands.map((k) => k.kid).filter(Boolean).join(', ') || 'none'}).`); return { verdict: finish(false), checks }; }
      add(true, `Key picked by kid "${kid}".`);
      cands = byKid;
    } else add(null, 'Token has no kid: trying every key in the set.');
  }
  const fits = cands.map((k) => ({ k, f: keyFits(alg, k) }));
  const usable = fits.filter((x) => x.f.ok).map((x) => x.k);
  if (!usable.length) { for (const x of fits.slice(0, 3)) add(false, x.f.why); return { verdict: finish(false), checks }; }
  add(true, `Algorithm ${alg} matches the key type.`);
  const shape = sigShape(alg, sp.sig, usable[0]);
  if (shape) { add(false, shape); return { verdict: finish(false), checks }; }

  const data = new TextEncoder().encode(`${sp.parts[0]}.${sp.parts[1]}`);
  let verified = null;
  let lastErr = '';
  for (const k of usable) {
    try {
      if (await verifyWith(alg, k, sp.sig, data)) { verified = k; break; }
    } catch (e) { lastErr = e.message; }
  }
  if (verified) add(true, `Signature verified with ${verified.label}${verified.kid ? ` (kid ${verified.kid})` : ''}.`);
  else add(false, lastErr ? `Signature check failed: ${lastErr}` : `Bad signature: the token was not signed by ${usable.length > 1 ? 'any of these keys' : 'this key'}, or it was modified.`);
  return { verdict: finish(!!verified), checks, key: verified ? verified.label : undefined };
}

// --- sign ---------------------------------------------------------------------

/** Strip whitespace outside strings; every lexeme stays exactly as written. */
export function compactJson(text) {
  let out = '';
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) { out += c; if (c === '\\') { out += text[++i] || ''; } else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === ' ' || c === '\n' || c === '\r' || c === '\t') continue;
    out += c;
  }
  return out;
}

/** Indent JSON text without re-serialising any value (lexemes kept). */
export function prettyJson(text) {
  const t = compactJson(text);
  let out = '';
  let depth = 0;
  let inStr = false;
  const nl = () => `\n${'  '.repeat(depth)}`;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (inStr) { out += c; if (c === '\\') out += t[++i] || ''; else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === '{' || c === '[') {
      const close = c === '{' ? '}' : ']';
      if (t[i + 1] === close) { out += c + close; i++; continue; }
      depth++; out += c + nl();
    } else if (c === '}' || c === ']') { depth--; out += nl() + c; }
    else if (c === ',') out += c + nl();
    else if (c === ':') out += ': ';
    else out += c;
  }
  return out;
}

/** Replace (or insert) "alg" in header text, leaving every other byte alone. */
export function setHeaderAlg(text, alg) {
  const re = /("alg"\s*:\s*)("(?:[^"\\]|\\.)*"|null|true|false|-?\d[\d.eE+-]*)/;
  if (re.test(text)) return text.replace(re, `$1${JSON.stringify(alg)}`);
  const i = text.indexOf('{');
  if (i < 0) return text;
  const rest = text.slice(i + 1);
  const empty = /^\s*}/.test(rest);
  return `${text.slice(0, i + 1)}"alg":${JSON.stringify(alg)}${empty ? '' : ','}${rest}`;
}

/**
 * Sign the exact header and payload text (after validating it as JSON).
 * Returns { token, headerBytes, payloadBytes, signingInput }.
 */
export async function signToken(headerText, payloadText, material, { encoding = 'text', passphrase = '' } = {}) {
  let header;
  try { header = JSON.parse(headerText); } catch (e) { throw new Error(`Header JSON: ${e.message}`); }
  try { JSON.parse(payloadText); } catch (e) { throw new Error(`Payload JSON: ${e.message}`); }
  if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('Header must be a JSON object');
  const alg = String(header.alg ?? '');
  if (!alg) throw new Error('Header has no "alg"');
  const te = new TextEncoder();
  const headerBytes = te.encode(headerText);
  const payloadBytes = te.encode(payloadText);
  const signingInput = `${b64urlEncode(headerBytes)}.${b64urlEncode(payloadBytes)}`;
  if (/^none$/i.test(alg)) return { token: `${signingInput}.`, headerBytes, payloadBytes, signingInput };
  if (!SIGN_ALGS.includes(alg) && !ED[alg]) throw new Error(`Algorithm "${alg}" cannot be signed here (supported: ${SIGN_ALGS.join(', ')})`);
  const res = await resolveKeys(material, encoding, passphrase);
  if (!res.keys.length) throw new Error(res.error || 'No usable key');
  let pool = res.keys;
  if (res.set && header.kid !== undefined) pool = pool.filter((k) => k.kid === header.kid).concat(pool.filter((k) => k.kid !== header.kid));
  const fits = pool.map((k) => ({ k, f: keyFits(alg, k, 'sign') }));
  const pick = fits.find((x) => x.f.ok);
  if (!pick) throw new Error(fits[0].f.why);
  const sig = await signWith(alg, pick.k, te.encode(signingInput));
  return { token: `${signingInput}.${b64urlEncode(sig)}`, headerBytes, payloadBytes, signingInput, key: pick.k.label };
}
