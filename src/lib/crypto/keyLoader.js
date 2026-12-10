// Shared asymmetric key loader.
//
// One entry point for every operation that takes an RSA key, plus enough
// recognition of other key families (EC, Ed25519/Ed448, X25519/X448, DSA,
// certificates) to give a precise error when the wrong kind of key is pasted.
//
// Accepted RSA forms (auto-detected, in any combination inside one field):
//   - PEM: PRIVATE KEY (PKCS#8), RSA PRIVATE KEY (PKCS#1, optionally with
//     Proc-Type/DEK-Info encryption), PUBLIC KEY (SPKI), RSA PUBLIC KEY
//     (PKCS#1), ENCRYPTED PRIVATE KEY (PKCS#8 PBES2), CERTIFICATE (public key
//     taken from the certificate), OPENSSH PRIVATE KEY (unencrypted)
//   - several PEM blocks in one value, e.g. the whole output of Generate RSA
//     Key Pair: the operation picks the half it needs
//   - PEM with its line breaks lost (pasted into a single-line field)
//   - DER as hex or base64 (any of the structures above), or a data: URL
//     (binary key file attached to the parameter)
//   - JWK JSON, or a JWKS ({"keys":[...]}) - the first RSA key is used
//   - OpenSSH public key line (ssh-rsa AAAA... comment)
//   - raw components: lines like "n = ...", "e = ...", "d = ...", "p = ...",
//     "q = ..." (also modulus / publicExponent / privateExponent / prime1 /
//     prime2), values in decimal, 0x-hex or colon-hex. n,e,d alone is enough:
//     p and q are recovered.
//
// Everything is plain BigInt / byte work, browser-safe. Decryption of
// encrypted private keys uses WebCrypto (PBKDF2 + AES-CBC) and @noble MD5.

import { sha1, md5 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import CryptoJS from 'crypto-js';

// ---------------------------------------------------------------------------
// bytes / encodings
// ---------------------------------------------------------------------------

export function bytesToHex(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}
export function hexToBytes(h) {
  const c = String(h).replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (c.length % 2) throw new Error('odd number of hex digits');
  const out = new Uint8Array(c.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
  return out;
}
export function bytesToBase64(b) {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function base64ToBytes(s) {
  let c = String(s).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (c.length % 4) c += '=';
  const bin = atob(c);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function utf8(s) { return new TextEncoder().encode(String(s)); }

export function isHexString(s) {
  const c = String(s).replace(/[\s:]/g, '').replace(/^0x/i, '');
  return c.length >= 2 && c.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(c);
}
export function isBase64String(s) {
  const c = String(s).replace(/\s+/g, '');
  return c.length >= 4 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(c);
}

// data:[mime][;name=x][;base64],payload -> bytes (or null when not a data URL)
export function dataUrlToBytes(s) {
  const m = /^data:([^,]*?),(.*)$/s.exec(String(s).trim());
  if (!m) return null;
  if (/;base64$/i.test(m[1])) return base64ToBytes(m[2]);
  return utf8(decodeURIComponent(m[2]));
}

/**
 * Decode a binary value given as text (signature, ciphertext, raw message).
 * fmt: 'auto' | 'hex' | 'base64' | 'text'. Returns { bytes, as } where `as`
 * names the encoding that was used, so callers can mention it in errors.
 */
export function decodeBinary(value, fmt = 'auto') {
  const s = String(value == null ? '' : value);
  const f = String(fmt || 'auto').toLowerCase();
  const du = dataUrlToBytes(s);
  if (du) return { bytes: du, as: 'data URL' };
  if (f === 'text' || f === 'utf8' || f === 'utf-8') return { bytes: utf8(s), as: 'UTF-8 text' };
  if (f === 'hex') return { bytes: hexToBytes(s.trim()), as: 'hex' };
  if (f === 'base64' || f === 'base64url') return { bytes: base64ToBytes(s), as: 'base64' };
  const t = s.trim();
  if (!t) throw new Error('empty value');
  if (isHexString(t)) return { bytes: hexToBytes(t), as: 'hex' };
  if (isBase64String(t)) return { bytes: base64ToBytes(t), as: 'base64' };
  throw new Error('value is neither hex nor base64');
}

/**
 * 'auto' readings of `value` that satisfy `fits(bytes)` (the op's length /
 * structure rule), as [{ bytes, as }]. Only text valid as both hex and base64
 * can give two; with none fitting, the plain decodeBinary pick is returned so
 * the caller's own error still applies. Explicit formats are not touched.
 */
export function decodeBinaryCandidates(value, fmt, fits) {
  const f = String(fmt || 'auto').toLowerCase();
  const t = String(value == null ? '' : value).trim();
  if (f === 'auto' && isHexString(t) && isBase64String(t) && !dataUrlToBytes(t)) {
    const all = [{ bytes: hexToBytes(t), as: 'hex' }];
    try { all.push({ bytes: base64ToBytes(t), as: 'base64' }); } catch { /* not base64 after all */ }
    const ok = all.filter((c) => fits(c.bytes));
    if (ok.length) return ok;
  }
  return [decodeBinary(value, fmt)];
}

/**
 * decodeBinary with the plausible Auto pick: in 'auto', text valid as hex and
 * base64 uses the reading that satisfies `fits`; when both fit, hex (the order
 * of decodeBinaryCandidates); when none fits, the plain decodeBinary pick so
 * the caller's own length error applies (a 4th label argument is ignored).
 */
export function decodeBinaryFit(value, fmt, fits) {
  return decodeBinaryCandidates(value, fmt, fits)[0];
}

export function encodeBinary(bytes, fmt = 'base64') {
  const f = String(fmt || 'base64').toLowerCase();
  if (f === 'hex') return bytesToHex(bytes);
  if (f === 'base64url') return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return bytesToBase64(bytes);
}

// ---------------------------------------------------------------------------
// BigInt helpers
// ---------------------------------------------------------------------------

export function bytesToBigInt(b) {
  let x = 0n;
  for (let i = 0; i < b.length; i++) x = (x << 8n) | BigInt(b[i]);
  return x;
}
export function bigIntToBytes(x, len) {
  let h = x.toString(16);
  if (h.length % 2) h = '0' + h;
  const raw = hexToBytes(h);
  if (len == null) return raw;
  if (raw.length > len) throw new Error('integer too large for modulus');
  const out = new Uint8Array(len);
  out.set(raw, len - raw.length);
  return out;
}
export function modPow(base, exp, mod) {
  let r = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return r;
}
function egcd(a, b) {
  let [x0, x1, y0, y1] = [1n, 0n, 0n, 1n];
  while (b !== 0n) {
    const q = a / b;
    [a, b] = [b, a % b];
    [x0, x1] = [x1, x0 - q * x1];
    [y0, y1] = [y1, y0 - q * y1];
  }
  return [a, x0, y0];
}
export function modInv(a, m) {
  const [g, x] = egcd(((a % m) + m) % m, m);
  if (g !== 1n) throw new Error('value is not invertible');
  return ((x % m) + m) % m;
}
function gcd(a, b) { while (b) [a, b] = [b, a % b]; return a < 0n ? -a : a; }
export function bitLength(x) { return x === 0n ? 0 : x.toString(2).length; }

// Recover p, q from n, e, d (RFC 8017 / NIST SP 800-56B Appendix C).
function factorFromNED(n, e, d) {
  const k = d * e - 1n;
  let t = k, s = 0n;
  while ((t & 1n) === 0n) { t >>= 1n; s++; }
  for (let g = 2n; g < 200n; g++) {
    let x = modPow(g, t, n);
    if (x === 1n || x === n - 1n) continue;
    for (let i = 0n; i < s; i++) {
      const y = (x * x) % n;
      if (y === 1n) {
        const p = gcd(x - 1n, n);
        if (p > 1n && p < n) return [p, n / p];
      }
      if (y === n - 1n) break;
      x = y;
    }
  }
  throw new Error('could not recover p and q from n, e, d - they do not belong to one key');
}

// ---------------------------------------------------------------------------
// DER reader / writer
// ---------------------------------------------------------------------------

function tlv(b, o) {
  if (o + 2 > b.length) throw new Error('DER truncated');
  const tag = b[o];
  let p = o + 1;
  let len = b[p++];
  if (len & 0x80) {
    const nb = len & 0x7f;
    if (nb === 0 || nb > 4) throw new Error('bad DER length');
    len = 0;
    for (let i = 0; i < nb; i++) len = len * 256 + b[p++];
  }
  if (p + len > b.length) throw new Error('DER length beyond end of data');
  return { tag, start: o, vStart: p, vEnd: p + len, end: p + len };
}
function kids(b, node) {
  const out = [];
  let p = node.vStart;
  while (p < node.vEnd) { const c = tlv(b, p); out.push(c); p = c.end; }
  return out;
}
function intOf(b, node) {
  if (node.tag !== 0x02) throw new Error('expected INTEGER');
  return bytesToBigInt(b.subarray(node.vStart, node.vEnd));
}
function oidOf(b, node) {
  if (node.tag !== 0x06) throw new Error('expected OID');
  const v = b.subarray(node.vStart, node.vEnd);
  const parts = [Math.floor(v[0] / 40), v[0] % 40];
  let acc = 0;
  for (let i = 1; i < v.length; i++) {
    acc = acc * 128 + (v[i] & 0x7f);
    if (!(v[i] & 0x80)) { parts.push(acc); acc = 0; }
  }
  return parts.join('.');
}

function derLen(n) {
  if (n < 0x80) return [n];
  const out = [];
  while (n > 0) { out.unshift(n & 0xff); n = Math.floor(n / 256); }
  return [0x80 | out.length, ...out];
}
function der(tag, content) {
  const l = derLen(content.length);
  const out = new Uint8Array(1 + l.length + content.length);
  out[0] = tag; out.set(l, 1); out.set(content, 1 + l.length);
  return out;
}
function cat(...a) {
  const out = new Uint8Array(a.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
}
function derInt(x) {
  let b = bigIntToBytes(x);
  if (b[0] & 0x80) b = cat(new Uint8Array([0]), b);
  return der(0x02, b);
}
const RSA_ALGID = new Uint8Array([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);

export function pkcs1PublicDer(k) { return der(0x30, cat(derInt(k.n), derInt(k.e))); }
export function spkiDer(k) { return der(0x30, cat(RSA_ALGID, der(0x03, cat(new Uint8Array([0]), pkcs1PublicDer(k))))); }
export function pkcs1PrivateDer(k) {
  return der(0x30, cat(derInt(0n), derInt(k.n), derInt(k.e), derInt(k.d), derInt(k.p), derInt(k.q), derInt(k.dp), derInt(k.dq), derInt(k.qi)));
}
export function pkcs8Der(k) { return der(0x30, cat(derInt(0n), RSA_ALGID, der(0x04, pkcs1PrivateDer(k)))); }

export function wrapPem(label, bytes) {
  const lines = bytesToBase64(bytes).match(/.{1,64}/g) || [''];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

// ---------------------------------------------------------------------------
// OIDs of the families we recognise
// ---------------------------------------------------------------------------

const OID = {
  rsa: '1.2.840.113549.1.1.1',
  rsaPss: '1.2.840.113549.1.1.10',
  ec: '1.2.840.10045.2.1',
  dsa: '1.2.840.10040.4.1',
  ed25519: '1.3.101.112',
  ed448: '1.3.101.113',
  x25519: '1.3.101.110',
  x448: '1.3.101.111',
  pbes2: '1.2.840.113549.1.5.13',
  pbkdf2: '1.2.840.113549.1.5.12',
  dh: '1.2.840.113549.1.3.1',
  dhx: '1.2.840.10046.2.1'
};
const CURVES = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1' };
const FAMILY = {
  [OID.ec]: 'EC', [OID.dsa]: 'DSA', [OID.ed25519]: 'Ed25519', [OID.ed448]: 'Ed448',
  [OID.x25519]: 'X25519', [OID.x448]: 'X448', [OID.rsa]: 'RSA', [OID.rsaPss]: 'RSA',
  [OID.dh]: 'DH', [OID.dhx]: 'DH'
};
// NIST CSOR OIDs (FIPS 203/204/205): ML-KEM 4.4.1-3, ML-DSA 4.3.17-19, SLH-DSA 4.3.20-31
const PQ_OIDS = {
  '2.16.840.1.101.3.4.4.1': 'ML-KEM-512', '2.16.840.1.101.3.4.4.2': 'ML-KEM-768', '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s', '2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f',
  '2.16.840.1.101.3.4.3.22': 'SLH-DSA-SHA2-192s', '2.16.840.1.101.3.4.3.23': 'SLH-DSA-SHA2-192f',
  '2.16.840.1.101.3.4.3.24': 'SLH-DSA-SHA2-256s', '2.16.840.1.101.3.4.3.25': 'SLH-DSA-SHA2-256f',
  '2.16.840.1.101.3.4.3.26': 'SLH-DSA-SHAKE-128s', '2.16.840.1.101.3.4.3.27': 'SLH-DSA-SHAKE-128f',
  '2.16.840.1.101.3.4.3.28': 'SLH-DSA-SHAKE-192s', '2.16.840.1.101.3.4.3.29': 'SLH-DSA-SHAKE-192f',
  '2.16.840.1.101.3.4.3.30': 'SLH-DSA-SHAKE-256s', '2.16.840.1.101.3.4.3.31': 'SLH-DSA-SHAKE-256f'
};
function familyOf(oid) {
  if (FAMILY[oid]) return FAMILY[oid];
  if (PQ_OIDS[oid]) return PQ_OIDS[oid];
  if (oid.startsWith('2.16.840.1.101.3.4.4.')) return 'ML-KEM';
  if (oid.startsWith('2.16.840.1.101.3.4.3.')) return 'ML-DSA / SLH-DSA';
  return `algorithm ${oid}`;
}
export const ALG_OIDS = { ...OID };
export { PQ_OIDS, CURVES as CURVE_OIDS };
const bytesOf = (b, node) => b.slice(node.vStart, node.vEnd);
// DH domain parameters SEQUENCE { p, g, [q | privateValueLength] ... }
function dhParams(b, node) {
  if (!node || node.tag !== 0x30) return null;
  const k = kids(b, node);
  if (k.length < 2 || k[0].tag !== 0x02 || k[1].tag !== 0x02) return null;
  return { p: intOf(b, k[0]), g: intOf(b, k[1]) };
}

// ---------------------------------------------------------------------------
// structure recognition
// ---------------------------------------------------------------------------

function rsaFromComponents(n, e, d, p, q, extra = {}) {
  const k = { kind: 'RSA', n, e, isPrivate: d != null, ...extra };
  if (d != null) {
    if (p == null || q == null) [p, q] = factorFromNED(n, e, d);
    if (p < q) [p, q] = [q, p];
    k.d = d; k.p = p; k.q = q;
    k.dp = d % (p - 1n); k.dq = d % (q - 1n); k.qi = modInv(q, p);
  }
  k.bits = bitLength(n);
  return k;
}

function parsePkcs1Private(b, node) {
  const c = kids(b, node);
  if (c.length < 9 || !c.every((x) => x.tag === 0x02)) throw new Error('not a PKCS#1 RSAPrivateKey');
  const v = c.map((x) => intOf(b, x));
  return rsaFromComponents(v[1], v[2], v[3], v[4], v[5]);
}

// Recognise one DER structure. Returns a key record:
//   { kind:'RSA', n, e, d?, ..., isPrivate, format } or
//   { kind:'encrypted', ... } or { kind:'foreign', family, isPrivate, format, curve? }
// EC curve from the AlgorithmIdentifier parameters: a named-curve OID, or
// explicit ECParameters (LibreSSL / macOS ssh-keygen -e -m PKCS8) matched by the field prime.
const EC_PRIMES = {
  'P-256': 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  'P-384': (1n << 384n) - (1n << 128n) - (1n << 96n) + (1n << 32n) - 1n,
  'P-521': (1n << 521n) - 1n,
  secp256k1: (1n << 256n) - (1n << 32n) - 977n,
};
function ecCurveOf(b, node) {
  if (!node) return undefined;
  if (node.tag === 0x06) return CURVES[oidOf(b, node)] || oidOf(b, node);
  if (node.tag !== 0x30) return undefined;
  try {
    const fid = kids(b, kids(b, node)[1]);
    const p = intOf(b, fid[1]);
    return Object.keys(EC_PRIMES).find((n) => EC_PRIMES[n] === p);
  } catch { return undefined; }
}

export function parseDer(b, hint = '') {
  const top = tlv(b, 0);
  if (top.tag !== 0x30) throw new Error('not a DER SEQUENCE');
  const c = kids(b, top);

  // SPKI: SEQ { SEQ{OID,..}, BIT STRING }
  if (c.length === 2 && c[0].tag === 0x30 && c[1].tag === 0x03) {
    const alg = kids(b, c[0]);
    const oid = oidOf(b, alg[0]);
    const fam = familyOf(oid);
    if (fam !== 'RSA') {
      const curve = fam === 'EC' ? ecCurveOf(b, alg[1]) : undefined;
      const pub = b.slice(c[1].vStart + 1, c[1].vEnd); // BIT STRING without the unused-bits byte
      return { kind: 'foreign', family: fam, curve, isPrivate: false, format: 'SPKI', algOid: oid, pub, params: fam === 'DH' ? dhParams(b, alg[1]) : null };
    }
    const inner = tlv(b, c[1].vStart + 1);
    const ic = kids(b, inner);
    return { ...rsaFromComponents(intOf(b, ic[0]), intOf(b, ic[1])), format: 'SPKI' };
  }
  // Encrypted PKCS#8: SEQ { SEQ{OID pbes2, params}, OCTET STRING }
  if (c.length === 2 && c[0].tag === 0x30 && c[1].tag === 0x04) {
    const alg = kids(b, c[0]);
    return { kind: 'encrypted', format: 'encrypted PKCS#8', isPrivate: true, algOid: oidOf(b, alg[0]), der: b };
  }
  // PKCS#1 public: SEQ { INT n, INT e }
  if (c.length === 2 && c[0].tag === 0x02 && c[1].tag === 0x02) {
    return { ...rsaFromComponents(intOf(b, c[0]), intOf(b, c[1])), format: 'PKCS#1 public' };
  }
  // PKCS#8: SEQ { INT 0|1, SEQ{OID..}, OCTET STRING, ... }
  if (c.length >= 3 && c[0].tag === 0x02 && c[1].tag === 0x30 && c[2].tag === 0x04) {
    const alg = kids(b, c[1]);
    const oid = oidOf(b, alg[0]);
    const fam = familyOf(oid);
    if (fam !== 'RSA') {
      const curve = fam === 'EC' ? ecCurveOf(b, alg[1]) : undefined;
      // OneAsymmetricKey v2 may carry the public key as [1] IMPLICIT BIT STRING
      const pubNode = c.find((x, i) => i >= 3 && x.tag === 0x81);
      return {
        kind: 'foreign', family: fam, curve, isPrivate: true, format: 'PKCS#8', algOid: oid,
        privOctet: bytesOf(b, c[2]), pub: pubNode ? b.slice(pubNode.vStart + 1, pubNode.vEnd) : null,
        params: fam === 'DH' ? dhParams(b, alg[1]) : null
      };
    }
    const inner = tlv(b, c[2].vStart);
    return { ...parsePkcs1Private(b, inner), format: 'PKCS#8' };
  }
  // PKCS#1 private: SEQ { INT 0, INT n, INT e, INT d, ... }
  if (c.length >= 9 && c.every((x) => x.tag === 0x02)) {
    return { ...parsePkcs1Private(b, top), format: 'PKCS#1 private' };
  }
  // SEC1 EC private: SEQ { INT 1, OCTET STRING, [0] curve?, [1] pub? }
  if (c.length >= 2 && c[0].tag === 0x02 && c[1].tag === 0x04) {
    let curve;
    const p0 = c.find((x) => x.tag === 0xa0);
    if (p0) { try { curve = ecCurveOf(b, tlv(b, p0.vStart)); } catch { /* none */ } }
    let pub = null;
    const p1 = c.find((x) => x.tag === 0xa1);
    if (p1) { try { const bs = tlv(b, p1.vStart); pub = b.slice(bs.vStart + 1, bs.vEnd); } catch { /* none */ } }
    return { kind: 'foreign', family: 'EC', curve, isPrivate: true, format: 'SEC1', ecPriv: bytesOf(b, c[1]), pub };
  }
  // X.509 certificate: SEQ { tbs SEQ, sigAlg SEQ, BIT STRING }
  if (c.length === 3 && c[0].tag === 0x30 && c[1].tag === 0x30 && c[2].tag === 0x03) {
    const tbs = kids(b, c[0]);
    const off = tbs[0].tag === 0xa0 ? 1 : 0;
    // tbs: [version] serial sigAlg issuer validity subject spki
    const spki = tbs[off + 5];
    if (spki && spki.tag === 0x30) {
      const sub = b.subarray(spki.start, spki.end);
      const rec = parseDer(sub);
      return { ...rec, format: `public key from X.509 certificate (${rec.format})`, fromCert: true };
    }
    // PKCS#10 CSR: SEQ { info SEQ { INT, subject, spki, [0] }, ... }
    const spki2 = tbs[2];
    if (spki2 && spki2.tag === 0x30) {
      const rec = parseDer(b.subarray(spki2.start, spki2.end));
      return { ...rec, format: `public key from CSR (${rec.format})` };
    }
  }
  throw new Error(`unrecognised key structure${hint ? ` (${hint})` : ''}`);
}

// ---------------------------------------------------------------------------
// OpenSSH formats
// ---------------------------------------------------------------------------

function sshReader(b) {
  let o = 0;
  const u32 = () => { const v = ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; o += 4; return v; };
  const str = () => { const l = u32(); if (o + l > b.length) throw new Error('OpenSSH data truncated'); const v = b.subarray(o, o + l); o += l; return v; };
  return { u32, str, mpint: () => bytesToBigInt(str()), text: () => new TextDecoder().decode(str()), get off() { return o; }, set off(v) { o = v; } };
}

function parseSshPublicBlob(blob) {
  const r = sshReader(blob);
  const type = r.text();
  if (type === 'ssh-rsa') {
    const e = r.mpint(); const n = r.mpint();
    return { ...rsaFromComponents(n, e), format: 'OpenSSH public key' };
  }
  const fam = { 'ssh-ed25519': 'Ed25519', 'ssh-dss': 'DSA' }[type] || (type.startsWith('ecdsa-sha2-') ? 'EC' : type);
  let pub = null;
  try {
    if (type === 'ssh-ed25519') pub = r.str().slice();
    else if (type.startsWith('ecdsa-sha2-')) { r.text(); pub = r.str().slice(); }
  } catch { pub = null; }
  return { kind: 'foreign', family: fam, curve: type.startsWith('ecdsa-sha2-nistp') ? 'P-' + type.slice(16) : undefined, isPrivate: false, format: 'OpenSSH public key', pub, sshType: type };
}

function parseOpenSshPrivate(b) {
  const magic = 'openssh-key-v1\0';
  for (let i = 0; i < magic.length; i++) if (b[i] !== magic.charCodeAt(i)) throw new Error('not an openssh-key-v1 container');
  const r = sshReader(b);
  r.off = magic.length;
  const cipher = r.text(); const kdf = r.text(); const kdfOpts = r.str().slice(); // cipher, kdf, kdfoptions
  const count = r.u32();
  if (count < 1) throw new Error('OpenSSH key file holds no keys');
  const pub = r.str();
  if (cipher !== 'none') {
    const inner = parseSshPublicBlob(pub);
    const rest = b.slice(r.off); // string(encrypted section) [+ AEAD tag]
    return { kind: 'encrypted', format: `encrypted OpenSSH private key (${cipher})`, isPrivate: true, sshCipher: cipher, sshKdf: kdf, sshKdfOpts: kdfOpts, sshRest: rest, publicPart: inner };
  }
  return parseOpenSshPrivateSection(r.str());
}

// The (decrypted) private section of an openssh-key-v1 file.
export function parseOpenSshPrivateSection(section) {
  const priv = sshReader(section);
  const c1 = priv.u32(); const c2 = priv.u32();
  if (c1 !== c2) throw new Error('OpenSSH private key check bytes do not match');
  const type = priv.text();
  if (type === 'ssh-ed25519') {
    const pk = priv.str().slice(); const sk = priv.str().slice(); // sk = seed || pk
    return { kind: 'foreign', family: 'Ed25519', isPrivate: true, format: 'OpenSSH private key', seed: sk.slice(0, 32), pub: pk };
  }
  if (type.startsWith('ecdsa-sha2-')) {
    const cname = priv.text(); const Q = priv.str().slice(); const d = priv.str().slice();
    return { kind: 'foreign', family: 'EC', curve: cname.startsWith('nistp') ? 'P-' + cname.slice(5) : cname, isPrivate: true, format: 'OpenSSH private key', ecPriv: d[0] === 0 ? d.slice(1) : d, pub: Q };
  }
  if (type !== 'ssh-rsa') return { kind: 'foreign', family: type, isPrivate: true, format: 'OpenSSH private key' };
  const n = priv.mpint(); const e = priv.mpint(); const d = priv.mpint();
  priv.mpint(); // iqmp
  const p = priv.mpint(); const q = priv.mpint();
  return { ...rsaFromComponents(n, e, d, p, q), format: 'OpenSSH private key' };
}

// ---------------------------------------------------------------------------
// JWK and raw components
// ---------------------------------------------------------------------------

function b64uInt(s) { return bytesToBigInt(base64ToBytes(s)); }

function parseJwk(obj) {
  let jwk = obj;
  if (Array.isArray(obj.keys)) {
    jwk = obj.keys.find((k) => k && k.kty === 'RSA') || obj.keys[0];
    if (!jwk) throw new Error('JWKS has no keys');
  }
  if (jwk.kty !== 'RSA') {
    const fam = jwk.kty === 'EC' ? 'EC' : jwk.kty === 'OKP' ? (jwk.crv || 'OKP') : (jwk.kty || 'unknown');
    const u = (v) => (v ? base64ToBytes(v) : null);
    return {
      kind: 'foreign', family: fam, curve: jwk.kty === 'EC' ? jwk.crv : undefined, isPrivate: jwk.d != null, format: Array.isArray(obj.keys) ? 'JWKS' : 'JWK',
      jwkD: u(jwk.d), jwkX: u(jwk.x), jwkY: u(jwk.y)
    };
  }
  if (!jwk.n || !jwk.e) throw new Error('RSA JWK is missing "n" or "e"');
  const n = b64uInt(jwk.n), e = b64uInt(jwk.e);
  const d = jwk.d ? b64uInt(jwk.d) : null;
  const p = jwk.p ? b64uInt(jwk.p) : null, q = jwk.q ? b64uInt(jwk.q) : null;
  return { ...rsaFromComponents(n, e, d, p, q), format: Array.isArray(obj.keys) ? 'JWKS' : 'JWK' };
}

const COMPONENT_NAMES = {
  n: 'n', modulus: 'n', e: 'e', publicexponent: 'e', exponent: 'e',
  d: 'd', privateexponent: 'd', p: 'p', prime1: 'p', q: 'q', prime2: 'q'
};
// One component value. Prefixed (0x), colon-separated bytes and openssl's
// "65537 (0x10001)" are unambiguous; bare digits are ambiguous and are read in
// `bareBase` (decided once for the whole key, see parseComponents).
function parseNumber(v, name = '', bareBase = 'decimal') {
  const t = v.trim();
  const what = name ? `component ${name}` : 'number';
  if (!t) throw new Error(`${what} is empty`);
  if (/^0x[0-9a-f\s:]+$/i.test(t)) return { v: BigInt('0x' + t.slice(2).replace(/[\s:]/g, '')), as: 'hex' };
  if (/^[0-9a-f]{2}(:[0-9a-f]{2})+:?$/i.test(t.replace(/\s/g, ''))) return { v: BigInt('0x' + t.replace(/[\s:]/g, '')), as: 'hex' };
  // openssl -text prints "65537 (0x10001)"
  const paren = /^(\d+)\s*\(0x[0-9a-f]+\)$/i.exec(t);
  if (paren) return { v: BigInt(paren[1]), as: 'decimal' };
  const compact = t.replace(/\s/g, '');
  if (/^\d+$/.test(compact)) return bareBase === 'hex' ? { v: BigInt('0x' + compact), as: 'hex (assumed)' } : { v: BigInt(compact), as: 'decimal' };
  if (/^[0-9a-f]+$/i.test(compact)) return { v: BigInt('0x' + compact), as: 'hex (assumed)' };
  // never echo the value: it may be a private exponent
  throw new Error(`cannot read ${what}: expected decimal, hex (0x... or bare hex digits) or aa:bb:cc bytes`);
}
// "name = value", "name: value", "name:value" (value may continue on the
// following indented lines, as in `openssl rsa -text`).
// A bare "name:" (no space) only for known names, so hex continuation lines
// such as "    c3:a1:..." are never taken for a new component.
const CNAME = '(?:[A-Za-z][A-Za-z0-9]*[ \\t]*(?:=|:(?=\\s))|(?:n|e|d|p|q|modulus|publicexponent|privateexponent|exponent|prime1|prime2|exponent1|exponent2|coefficient)[ \\t]*:)';
const COMPONENT_RE = new RegExp(`(?:^|\\n)[ \\t]*(${CNAME})[ \\t]*([\\s\\S]*?)(?=\\n[ \\t]*${CNAME}|$)`, 'gi');
function parseComponents(text) {
  text = String(text).replace(/[,;]\s*(?=[A-Za-z][A-Za-z0-9]*\s*[:=])/g, '\n');
  const raw = {};
  let m;
  COMPONENT_RE.lastIndex = 0;
  while ((m = COMPONENT_RE.exec(text))) {
    const key = COMPONENT_NAMES[m[1].replace(/[\s:=]/g, '').toLowerCase()];
    if (!key || raw[key] != null) continue;
    raw[key] = m[2];
  }
  if (raw.n == null || raw.e == null) return null;
  // Bare digit runs are hex when any other bare component of the key holds the
  // digits a-f (e.g. n = c3a1..., e = 10001): one base for the whole key.
  const bare = Object.values(raw).map((s) => s.trim()).filter((s) => !/^0x/i.test(s) && !/:/.test(s) && !/\(0x/i.test(s));
  const bareBase = bare.some((s) => /^[0-9a-f\s]+$/i.test(s) && /[a-f]/i.test(s)) ? 'hex' : 'decimal';
  const found = {};
  const notes = new Set();
  for (const [key, s] of Object.entries(raw)) {
    const { v, as } = parseNumber(s, key, bareBase);
    found[key] = v; notes.add(as);
  }
  const how = [...notes].join(' + ');
  let k;
  try {
    k = rsaFromComponents(found.n, found.e, found.d ?? null, found.p ?? null, found.q ?? null);
  } catch (e) {
    throw new Error(`${e.message}; numbers read as ${how}${bareBase === 'decimal' && bare.length ? ' - prefix hex values with 0x' : ''}`);
  }
  return { ...k, format: `raw components (${how})` };
}

// ---------------------------------------------------------------------------
// PEM
// ---------------------------------------------------------------------------

const PEM_RE = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

function parsePemBlock(label, body) {
  let enc = null;
  let b = body;
  if (/Proc-Type:\s*4,ENCRYPTED/i.test(b)) {
    const m = /DEK-Info:\s*([A-Z0-9-]+),\s*/i.exec(b);
    if (!m) throw new Error('encrypted PEM without DEK-Info header');
    const cipher = m[1].toUpperCase();
    const ivLen = cipher.startsWith('AES') ? 32 : 16;
    const after = b.slice(m.index + m[0].length);
    const iv = after.slice(0, ivLen);
    enc = { cipher, iv };
    b = after.slice(ivLen);
  }
  b = b.replace(/[A-Za-z-]+:[^\n]*\n/g, '').replace(/\s+/g, '');
  if (!b) throw new Error(`PEM block "${label}" is empty`);
  const bytes = base64ToBytes(b);
  const L = label.toUpperCase();
  if (enc) return { kind: 'encrypted', format: `encrypted PEM (${L}, ${enc.cipher})`, isPrivate: true, legacy: enc, der: bytes, label: L };
  if (L === 'OPENSSH PRIVATE KEY') return parseOpenSshPrivate(bytes);
  if (L === 'DH PARAMETERS' || L === 'X9.42 DH PARAMETERS') {
    const t = tlv(bytes, 0);
    const prm = dhParams(bytes, t);
    if (!prm) throw new Error('DH PARAMETERS block is not SEQUENCE { p, g }');
    return { kind: 'foreign', family: 'DH', isPrivate: false, format: 'DH PARAMETERS PEM', params: prm, paramsOnly: true };
  }
  if (L === 'ENCRYPTED PRIVATE KEY') return parseDer(bytes, L);
  const rec = parseDer(bytes, `PEM label "${L}"`);
  const fmtByLabel = {
    'PRIVATE KEY': 'PKCS#8 PEM', 'RSA PRIVATE KEY': 'PKCS#1 PEM', 'PUBLIC KEY': 'SPKI PEM',
    'RSA PUBLIC KEY': 'PKCS#1 public PEM'
  };
  if (fmtByLabel[L] && rec.kind === 'RSA') rec.format = fmtByLabel[L];
  else if (rec.kind !== 'RSA' || rec.fromCert) rec.format = rec.format + ' PEM';
  return rec;
}

// ---------------------------------------------------------------------------
// top-level parse: every key found in a value
// ---------------------------------------------------------------------------

/**
 * Parse every key in a value (sync, no decryption). Returns
 * { keys: [record...], errors: [string...] } in the order they appear.
 */
export function parseKeys(value) {
  const text = String(value == null ? '' : value);
  const keys = [];
  const errors = [];
  const trimmed = text.trim();
  if (!trimmed) return { keys, errors };

  // PEM blocks (also works when line breaks were stripped)
  let m;
  PEM_RE.lastIndex = 0;
  let sawPem = false;
  while ((m = PEM_RE.exec(text))) {
    sawPem = true;
    try { keys.push(parsePemBlock(m[1], m[2])); }
    catch (e) { errors.push(`PEM "${m[1]}": ${e.message}`); }
  }
  if (sawPem) return { keys, errors };
  if (/-----BEGIN /.test(text)) {
    errors.push('found a -----BEGIN line without a matching -----END line');
    return { keys, errors };
  }

  // data: URL (attached binary key file)
  const du = dataUrlToBytes(trimmed);
  if (du) {
    const inner = new TextDecoder('utf-8', { fatal: false }).decode(du);
    if (/-----BEGIN /.test(inner) || /^\s*[{]/.test(inner) || /^ssh-/.test(inner)) return parseKeys(inner);
    try { keys.push(parseBinaryKey(du)); } catch (e) { errors.push(`attached file: ${e.message}`); }
    return { keys, errors };
  }

  // JSON (JWK / JWKS)
  if (/^[{[]/.test(trimmed)) {
    try { keys.push(parseJwk(JSON.parse(trimmed))); }
    catch (e) { errors.push(`JSON: ${e.message}`); }
    return { keys, errors };
  }

  // OpenSSH public key lines
  const sshLines = trimmed.split(/\n/).filter((l) => /^(ssh-|ecdsa-sha2-)/.test(l.trim()));
  if (sshLines.length) {
    for (const l of sshLines) {
      try { keys.push(parseSshPublicBlob(base64ToBytes(l.trim().split(/\s+/)[1] || ''))); }
      catch (e) { errors.push(`OpenSSH line: ${e.message}`); }
    }
    return { keys, errors };
  }

  // raw components n/e/d...
  if (/(^|\n|[,;])\s*(n|modulus)\s*[:=]/i.test(trimmed)) {
    try {
      const k = parseComponents(trimmed);
      if (k) { keys.push(k); return { keys, errors }; }
      errors.push('raw components: need at least n and e');
    } catch (e) { errors.push(`raw components: ${e.message}`); }
    return { keys, errors };
  }

  // bare DER as hex or base64
  const compact = trimmed.replace(/\s+/g, '');
  let bytes = null, as = '';
  if (isHexString(compact)) { bytes = hexToBytes(compact); as = 'hex'; }
  else if (isBase64String(compact)) { try { bytes = base64ToBytes(compact); as = 'base64'; } catch { bytes = null; } }
  if (bytes) {
    try { const k = parseBinaryKey(bytes); k.format = `${k.format} (DER as ${as})`; keys.push(k); }
    catch (e) { errors.push(`${as} data is not a key: ${e.message}`); }
    return { keys, errors };
  }
  errors.push('no key found (expected PEM, DER as hex/base64, JWK, an OpenSSH key, or n/e/d components)');
  return { keys, errors };
}

function parseBinaryKey(bytes) {
  if (bytes.length > 11 && bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 0 && bytes[4] === 0x73 && bytes[5] === 0x73 && bytes[6] === 0x68) {
    return parseSshPublicBlob(bytes);
  }
  if (bytes.length > 15 && new TextDecoder().decode(bytes.subarray(0, 14)) === 'openssh-key-v1') return parseOpenSshPrivate(bytes);
  return parseDer(bytes);
}

// ---------------------------------------------------------------------------
// decryption of encrypted private keys
// ---------------------------------------------------------------------------

function subtle() {
  const c = globalThis.crypto || globalThis.window?.crypto;
  if (!c || !c.subtle) throw new Error('WebCrypto not available in this environment');
  return c.subtle;
}

const AES_CBC = {
  '2.16.840.1.101.3.4.1.2': 16, '2.16.840.1.101.3.4.1.22': 24, '2.16.840.1.101.3.4.1.42': 32
};
const PRF = {
  '1.2.840.113549.2.7': 'SHA-1', '1.2.840.113549.2.9': 'SHA-256', '1.2.840.113549.2.10': 'SHA-384', '1.2.840.113549.2.11': 'SHA-512'
};

async function aesCbcDecrypt(key, iv, data) {
  const k = await subtle().importKey('raw', key, { name: 'AES-CBC' }, false, ['decrypt']);
  return new Uint8Array(await subtle().decrypt({ name: 'AES-CBC', iv }, k, data));
}

// 3DES-CBC (EDE3) via crypto-js; returns unpadded plaintext bytes.
function u8ToWords(u8) {
  const words = [];
  for (let i = 0; i < u8.length; i++) words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
  return CryptoJS.lib.WordArray.create(words, u8.length);
}
function wordsToU8(wa) {
  const out = new Uint8Array(wa.sigBytes);
  for (let i = 0; i < wa.sigBytes; i++) out[i] = (wa.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  return out;
}
function des3CbcDecrypt(key, iv, data) {
  const res = CryptoJS.TripleDES.decrypt({ ciphertext: u8ToWords(data) }, u8ToWords(key), { iv: u8ToWords(iv), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 });
  if (res.sigBytes <= 0) throw new Error('3DES decryption failed');
  return wordsToU8(res);
}
const SCRYPT_OID = '1.3.6.1.4.1.11591.4.11';
const DES3_OID = '1.2.840.113549.3.7';

// encrypted OpenSSH private key: bcrypt_pbkdf + aes-ctr / aes-cbc / aes-gcm / chacha20-poly1305
const SSH_CIPHERS = {
  'aes128-ctr': { key: 16, iv: 16, mode: 'ctr' }, 'aes192-ctr': { key: 24, iv: 16, mode: 'ctr' }, 'aes256-ctr': { key: 32, iv: 16, mode: 'ctr' },
  'aes128-cbc': { key: 16, iv: 16, mode: 'cbc' }, 'aes192-cbc': { key: 24, iv: 16, mode: 'cbc' }, 'aes256-cbc': { key: 32, iv: 16, mode: 'cbc' },
  'aes128-gcm@openssh.com': { key: 16, iv: 12, mode: 'gcm', tag: 16 }, 'aes256-gcm@openssh.com': { key: 32, iv: 12, mode: 'gcm', tag: 16 },
  'chacha20-poly1305@openssh.com': { key: 64, iv: 0, mode: 'chacha', tag: 16 }
};
async function decryptOpenSsh(rec, passphrase) {
  const spec = SSH_CIPHERS[rec.sshCipher];
  if (!spec) throw new Error(`OpenSSH cipher ${rec.sshCipher} is not supported; change it with: ssh-keygen -p -Z aes256-ctr -f key`);
  if (rec.sshKdf !== 'bcrypt') throw new Error(`OpenSSH KDF ${rec.sshKdf} is not supported (bcrypt is)`);
  const ko = rec.sshKdfOpts;
  const sl = ((ko[0] << 24) | (ko[1] << 16) | (ko[2] << 8) | ko[3]) >>> 0;
  const salt = ko.slice(4, 4 + sl);
  const rounds = ((ko[4 + sl] << 24) | (ko[5 + sl] << 16) | (ko[6 + sl] << 8) | ko[7 + sl]) >>> 0;
  const { bcryptPbkdf } = await import('../kdf/bcryptPbkdf.js');
  const km = bcryptPbkdf(passphrase, salt, spec.key + spec.iv, rounds);
  const key = km.slice(0, spec.key), iv = km.slice(spec.key);
  const r = rec.sshRest;
  const len = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
  const enc = r.slice(4, 4 + len);
  const tag = spec.tag ? r.slice(4 + len, 4 + len + spec.tag) : null;
  const { ctr, cbc, gcm } = await import('@noble/ciphers/aes.js');
  let plain;
  if (spec.mode === 'ctr') plain = ctr(key, iv).decrypt(enc);
  else if (spec.mode === 'cbc') plain = cbc(key, iv, { disablePadding: true }).decrypt(enc);
  else if (spec.mode === 'gcm') plain = gcm(key, iv).decrypt(cat(enc, tag));
  else {
    const { chacha20orig } = await import('@noble/ciphers/chacha.js');
    const { poly1305 } = await import('@noble/ciphers/_poly1305.js');
    const main = key.slice(0, 32);
    const nonce = new Uint8Array(8); // sequence number 0
    const polyKey = chacha20orig(main, nonce, new Uint8Array(32), undefined, 0);
    const want = poly1305(enc, polyKey);
    let diff = 0; for (let i = 0; i < 16; i++) diff |= want[i] ^ tag[i];
    if (diff) throw new Error('wrong passphrase');
    plain = chacha20orig(main, nonce, enc, undefined, 1);
  }
  return plain;
}

async function decryptRecord(rec, passphrase) {
  if (!passphrase) throw new Error(`this is an ${rec.format}; enter its passphrase in "Key passphrase"${rec.sshCipher ? ' (or remove it: ssh-keygen -p -N "" -f key)' : ' or decrypt it first with: openssl pkey -in key.pem -out plain.pem'}`);
  if (rec.sshCipher) {
    let plain;
    try { plain = await decryptOpenSsh(rec, passphrase); }
    catch (e) { if (/not supported/.test(e.message)) throw e; throw new Error('wrong passphrase, or the encrypted key is damaged'); }
    let out;
    try { out = parseOpenSshPrivateSection(plain); }
    catch { throw new Error('wrong passphrase (check bytes do not match)'); }
    out.format = `${out.format} (decrypted from ${rec.format})`;
    return out;
  }
  let plain;
  try {
    if (rec.legacy) {
      const { cipher, iv } = rec.legacy;
      const ivb = hexToBytes(iv);
      const salt = ivb.subarray(0, 8);
      const pw = utf8(passphrase);
      const evp = (keyLen) => { let key = new Uint8Array(0), prev = new Uint8Array(0); while (key.length < keyLen) { prev = md5(cat(prev, pw, salt)); key = cat(key, prev); } return key.subarray(0, keyLen); };
      const m = /^AES-(128|192|256)-CBC$/.exec(cipher);
      if (m) plain = await aesCbcDecrypt(evp(Number(m[1]) / 8), ivb, rec.der);
      else if (cipher === 'DES-EDE3-CBC') plain = des3CbcDecrypt(evp(24), ivb, rec.der);
      else throw new Error(`legacy PEM cipher ${cipher} is not supported (AES-CBC and DES-EDE3-CBC are); re-encrypt with: openssl pkcs8 -topk8 -in key.pem -out key8.pem`);
    } else {
      const b = rec.der;
      const top = tlv(b, 0);
      const [algSeq, data] = kids(b, top);
      const alg = kids(b, algSeq);
      if (oidOf(b, alg[0]) !== OID.pbes2) throw new Error(`encryption scheme ${oidOf(b, alg[0])} is not supported (PBES2 is); re-encrypt with: openssl pkcs8 -topk8 -v2 aes-256-cbc -in key.pem`);
      const [kdf, encs] = kids(b, alg[1]);
      const kdfc = kids(b, kdf);
      const ec = kids(b, encs);
      const encOid = oidOf(b, ec[0]);
      const keyLen = AES_CBC[encOid] || (encOid === DES3_OID ? 24 : 0);
      if (!keyLen) throw new Error(`cipher ${({ '1.3.14.3.2.7': 'DES-CBC' })[encOid] || encOid} is not supported (AES-CBC and DES-EDE3-CBC are); re-encrypt with: openssl pkcs8 -topk8 -v2 aes-256-cbc -in key.pem`);
      const iv = b.slice(ec[1].vStart, ec[1].vEnd);
      let dk;
      const kdfOid = oidOf(b, kdfc[0]);
      const kp = kids(b, kdfc[1]);
      const salt = b.slice(kp[0].vStart, kp[0].vEnd);
      if (kdfOid === OID.pbkdf2) {
        const iter = Number(intOf(b, kp[1]));
        let prf = 'SHA-1';
        const prfNode = kp.find((x, i) => i >= 2 && x.tag === 0x30);
        if (prfNode) prf = PRF[oidOf(b, kids(b, prfNode)[0])] || 'SHA-1';
        const base = await subtle().importKey('raw', utf8(passphrase), 'PBKDF2', false, ['deriveBits']);
        dk = new Uint8Array(await subtle().deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: prf }, base, keyLen * 8));
      } else if (kdfOid === SCRYPT_OID) {
        const { scrypt } = await import('@noble/hashes/scrypt.js');
        const N = Number(intOf(b, kp[1])), r = Number(intOf(b, kp[2])), p = Number(intOf(b, kp[3]));
        if (N > 2 ** 20) throw new Error('scrypt N above 2^20 is refused (memory)');
        dk = scrypt(utf8(passphrase), salt, { N, r, p, dkLen: keyLen });
      } else throw new Error(`key derivation ${kdfOid} is not supported (PBKDF2 and scrypt are)`);
      const ct = b.slice(data.vStart, data.vEnd);
      plain = encOid === DES3_OID ? des3CbcDecrypt(dk, iv, ct) : await aesCbcDecrypt(dk, iv, ct);
    }
  } catch (e) {
    if (/not supported|refused/.test(e.message)) throw e;
    throw new Error('wrong passphrase, or the encrypted key is damaged');
  }
  let out;
  try { out = parseDer(plain); } catch { throw new Error('wrong passphrase (decrypted data is not a key)'); }
  out.format = `${out.format} (decrypted from ${rec.format})`;
  return out;
}

/** Decrypt an encrypted key record (PKCS#8, legacy PEM, OpenSSH) of any family. */
export async function decryptKeyRecord(rec, passphrase, opName = '') {
  return decryptRecord(rec, passphrase, opName);
}

// ---------------------------------------------------------------------------
// descriptions, fingerprints
// ---------------------------------------------------------------------------

export function fingerprint(k) {
  if (k.kind !== 'RSA') return '';
  return bytesToHex(sha256(spkiDer(k)));
}

export function describeKey(k) {
  if (!k) return 'nothing';
  if (k.kind === 'RSA') return `an RSA-${k.bits} ${k.isPrivate ? 'private' : 'public'} key (${k.format})`;
  if (k.kind === 'encrypted') return `an ${k.format}`;
  const fam = k.family + (k.curve ? ` ${k.curve}` : '');
  return `${/^[AEIOUX]/i.test(fam) ? 'an' : 'a'} ${fam} ${k.isPrivate ? 'private' : 'public'} key (${k.format})`;
}

// ---------------------------------------------------------------------------
// secret detection (sync, never throws): used to mask key fields and to keep
// private keys out of badges and silent saves
// ---------------------------------------------------------------------------

const PRIVATE_MARK = /PRIVATE KEY-----|PGP PRIVATE KEY BLOCK|PuTTY-User-Key-File|(^|\n)[ \t]*(PrivateKey|SecretKey|Private key|Secret key|privateExponent|prime1|d|p|q|x)[ \t]*[:=]|"(d|k)"\s*:/i;
const PUBLIC_MARK = /PUBLIC KEY-----|PGP PUBLIC KEY BLOCK|CERTIFICATE-----|^(ssh-|ecdsa-sha2-)|(^|\n)[ \t]*PublicKey[ \t]*:/i;

/** True when the value carries a private (secret) key half. */
export function keyHasPrivate(value) {
  const s = String(value == null ? '' : value);
  if (!s.trim()) return false;
  if (PRIVATE_MARK.test(s)) return true;
  try { return parseKeys(s).keys.some((k) => k.isPrivate); } catch { return false; }
}

/** True when the value is recognisably only public key material. */
export function keyIsPublicOnly(value) {
  const s = String(value == null ? '' : value).trim();
  if (!s || keyHasPrivate(s)) return false;
  if (PUBLIC_MARK.test(s)) return true;
  try { const { keys } = parseKeys(s); return keys.length > 0 && keys.every((k) => !k.isPrivate && k.kind !== 'encrypted'); } catch { return false; }
}

/**
 * Short UI summary for a key field (sync; never throws).
 * need: 'private' | 'public' | 'any'
 */
export function summarizeKeyField(value, need = 'any') {
  const s = String(value == null ? '' : value);
  if (!s.trim()) return null;
  let parsed;
  try { parsed = parseKeys(s); } catch (e) { return { ok: false, text: e.message }; }
  const { keys, errors } = parsed;
  if (!keys.length) return { ok: false, text: errors[0] || 'no key found' };
  const parts = keys.map((k) => {
    if (k.kind === 'RSA') return `RSA-${k.bits} ${k.isPrivate ? 'private' : 'public'} (${k.format}), e=${k.e}`;
    if (k.kind === 'encrypted') return `${k.format}, needs passphrase`;
    return `${k.family}${k.curve ? ' ' + k.curve : ''} ${k.isPrivate ? 'private' : 'public'} (${k.format})`;
  });
  let chosen = null, warn = '';
  try { chosen = pickKey(keys, need, ''); } catch (e) { warn = e.message; }
  const fp = chosen && chosen.kind === 'RSA' ? fingerprint(chosen) : '';
  let uses = '';
  if (chosen && keys.length > 1) uses = `uses the ${chosen.isPrivate ? 'private' : 'public'} key`;
  else if (chosen && need === 'public' && chosen.isPrivate) uses = 'public key derived from the private key';
  return { ok: !warn, text: parts.join(' + '), uses, warn, fingerprint: fp, keys: keys.length };
}

// ---------------------------------------------------------------------------
// choosing the key an operation needs
// ---------------------------------------------------------------------------

function pickKey(keys, need, opName) {
  const rsa = keys.filter((k) => k.kind === 'RSA');
  const enc = keys.filter((k) => k.kind === 'encrypted');
  const who = opName ? `${opName} needs` : 'this operation needs';
  if (need === 'private') {
    const priv = rsa.find((k) => k.isPrivate);
    if (priv) return priv;
    if (enc.length) return enc[0];
    if (rsa.length) throw new Error(`this is ${describeKey(rsa[0])}; ${who} an RSA private key`);
  } else if (need === 'public') {
    const pub = rsa.find((k) => !k.isPrivate) || rsa.find((k) => k.isPrivate);
    if (pub) return pub;
    if (enc.length) return enc[0];
  } else {
    if (rsa.length) return rsa.find((k) => k.isPrivate) || rsa[0];
    if (enc.length) return enc[0];
  }
  const other = keys[0];
  if (other) throw new Error(`this is ${describeKey(other)}; ${who} an RSA ${need === 'any' ? '' : need + ' '}key`);
  throw new Error('no key found');
}

/**
 * Load the RSA key an operation needs.
 *   need: 'private' (sign, decrypt) | 'public' (verify, encrypt; derived from
 *         a private key when only that is given) | 'any'
 * Returns the RSA record { n, e, d?, p?, q?, dp?, dq?, qi?, bits, isPrivate, format }.
 * When need === 'public' the record is reduced to its public half.
 */
export async function loadRsaKey(value, { need = 'any', passphrase = '', opName = '' } = {}) {
  const s = String(value == null ? '' : value);
  if (!s.trim()) throw new Error(`no key given; paste, attach or generate an RSA ${need === 'any' ? '' : need + ' '}key`);
  const { keys, errors } = parseKeys(s);
  if (!keys.length) throw new Error(`could not read the key: ${errors.join('; ')}`);
  let k = pickKey(keys, need, opName);
  if (k.kind === 'encrypted') {
    if (need === 'public' && k.publicPart && k.publicPart.kind === 'RSA') k = k.publicPart;
    else if (need === 'public' && !passphrase) throw new Error(`this is an ${k.format}; ${opName || 'this operation'} needs the public key - paste the public key (or the unencrypted private key) instead`);
    else k = await decryptRecord(k, passphrase);
    if (k.kind !== 'RSA') throw new Error(`this is ${describeKey(k)}; ${opName || 'this operation'} needs an RSA key`);
    if (need === 'private' && !k.isPrivate) throw new Error(`this is ${describeKey(k)}; ${opName || 'this operation'} needs an RSA private key`);
  }
  if (need === 'public' && k.isPrivate) {
    return { kind: 'RSA', n: k.n, e: k.e, bits: k.bits, isPrivate: false, format: `${k.format}, public half`, derived: true };
  }
  return k;
}

export function rsaToJwk(k) {
  const u = (x) => encodeBinary(bigIntToBytes(x), 'base64url');
  const jwk = { kty: 'RSA', n: u(k.n), e: u(k.e), ext: true };
  if (k.isPrivate) Object.assign(jwk, { d: u(k.d), p: u(k.p), q: u(k.q), dp: u(k.dp), dq: u(k.dq), qi: u(k.qi) });
  return jwk;
}

export function rsaToPem(k, form = 'default') {
  if (k.isPrivate) return form === 'pkcs1' ? wrapPem('RSA PRIVATE KEY', pkcs1PrivateDer(k)) : wrapPem('PRIVATE KEY', pkcs8Der(k));
  return form === 'pkcs1' ? wrapPem('RSA PUBLIC KEY', pkcs1PublicDer(k)) : wrapPem('PUBLIC KEY', spkiDer(k));
}

/** Import into WebCrypto. usages e.g. ['sign'] / ['verify'] / ['encrypt'] / ['decrypt']. */
export async function importRsaWebCrypto(k, name, hash, usages) {
  const jwk = rsaToJwk(k);
  delete jwk.ext;
  return subtle().importKey('jwk', jwk, { name, hash }, false, usages);
}

export const HASH_FNS = { 'SHA-1': sha1, 'SHA-256': sha256, 'SHA-384': sha384, 'SHA-512': sha512 };
export function normalizeHash(h, fallback = 'SHA-256') {
  const v = String(h || '').trim().toUpperCase().replace(/^SHA(\d)/, 'SHA-$1');
  return HASH_FNS[v] ? v : fallback;
}
