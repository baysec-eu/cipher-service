/**
 * KEY AND CERTIFICATE FORMAT TOOLING
 *
 * Browser-safe ESM. No Node-only APIs. Uses Web Crypto (globalThis.crypto.subtle)
 * for JWK <-> PEM conversion and a small hand-written BER/DER (TLV) reader for
 * X.509 / PKCS#10 / key parsing.
 *
 * Operations:
 *   pemToDer     - PEM -> DER (hex or base64)
 *   derToPem     - DER (hex or base64) -> PEM with a chosen label
 *   jwkToPem     - JWK -> PEM (RSA, EC P-256/384/521), public (SPKI) or private (PKCS#8)
 *   pemToJwk     - PEM -> JWK (SPKI / PKCS#8, plus RSA PKCS#1 public)
 *   x509Parse    - human-readable breakdown of an X.509 certificate
 *   csrParse     - human-readable breakdown of a PKCS#10 CSR
 *   rsaKeyParse  - modulus bits + exponent of a PKCS#1/PKCS#8/SPKI RSA key
 *   ecKeyParse   - curve + public point of an EC key (SEC1/PKCS#8/SPKI)
 */

// ===== byte / text helpers =====

function textToBytes(str) {
  return new TextEncoder().encode(String(str == null ? '' : str));
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/[\s:]/g, '');
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0) throw new Error('hex string has an odd number of digits');
  if (!/^[0-9a-fA-F]+$/.test(clean)) throw new Error('hex string contains non-hex characters');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesToBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const clean = String(b64).replace(/[\s]/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function looksLikeHex(str) {
  const clean = String(str).replace(/[\s:]/g, '');
  return clean.length > 0 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean);
}

// Accept DER input as hex or base64 (or a PEM block) and return bytes.
function anyToDerBytes(input) {
  const str = String(input == null ? '' : input).trim();
  if (str.includes('-----BEGIN')) {
    return parsePem(str).der;
  }
  if (looksLikeHex(str)) return hexToBytes(str);
  return base64ToBytes(str);
}

import { okpJwkToPem, okpKeyToJwk, keyText } from './sshConvert.js';
import { parseKeys, describeKey, fingerprint, rsaToJwk } from '../crypto/keyLoader.js';

// ===== PEM framing =====

function parsePem(input) {
  const str = String(input == null ? '' : input);
  const m = str.match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/);
  if (!m) throw new Error('no PEM block found (expected -----BEGIN ...----- / -----END ...-----)');
  const label = m[1].trim();
  const body = m[2].replace(/[\s]/g, '');
  if (!body) throw new Error('PEM block is empty');
  return { label, der: base64ToBytes(body) };
}

function wrapPem(label, derBytes) {
  const b64 = bytesToBase64(derBytes);
  const lines = b64.match(/.{1,64}/g) || [''];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

// ===== minimal DER (TLV) reader =====

function parseTLV(bytes, pos) {
  if (pos + 1 > bytes.length) throw new Error('truncated TLV header');
  const tag = bytes[pos];
  const tagClass = tag >> 6;        // 0 universal, 1 application, 2 context, 3 private
  const constructed = (tag & 0x20) !== 0;
  const tagNumber = tag & 0x1f;
  let p = pos + 1;
  if (p >= bytes.length) throw new Error('truncated length');
  let len = bytes[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0) throw new Error('indefinite length not allowed in DER');
    if (n > 4) throw new Error('length too large');
    len = 0;
    for (let i = 0; i < n; i++) {
      if (p >= bytes.length) throw new Error('truncated long length');
      len = len * 256 + bytes[p++];
    }
  }
  const contentStart = p;
  const contentEnd = p + len;
  if (contentEnd > bytes.length) throw new Error('TLV content runs past end of buffer');
  return {
    tag, tagClass, constructed, tagNumber, len,
    contentStart, contentEnd,
    content: bytes.subarray(contentStart, contentEnd),
    next: contentEnd,
  };
}

function parseChildren(bytes, start, end) {
  const out = [];
  let p = start;
  while (p < end) {
    const t = parseTLV(bytes, p);
    out.push(t);
    p = t.next;
  }
  return out;
}

function seqChildren(node) {
  return parseChildren(node.content, 0, node.content.length);
}

// ===== OID handling =====

function decodeOid(bytes) {
  if (bytes.length === 0) return '';
  const parts = [];
  const first = bytes[0];
  parts.push(Math.floor(first / 40));
  parts.push(first % 40);
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    value = value * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

const OID_NAMES = {
  // public key / signature algorithms
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.8': 'id-mgf1',
  '1.2.840.10045.2.1': 'id-ecPublicKey',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.3.101.110': 'X25519',
  '1.3.101.111': 'X448',
  // curves
  '1.2.840.10045.3.1.7': 'prime256v1 (P-256)',
  '1.3.132.0.34': 'secp384r1 (P-384)',
  '1.3.132.0.35': 'secp521r1 (P-521)',
  '1.3.132.0.10': 'secp256k1',
  '1.2.840.10045.3.1.1': 'prime192v1 (P-192)',
  '1.3.132.0.33': 'secp224r1 (P-224)',
  // hash
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
  // DN attribute types
  '2.5.4.3': 'CN',
  '2.5.4.4': 'SN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.9': 'street',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.12': 'title',
  '2.5.4.15': 'businessCategory',
  '2.5.4.17': 'postalCode',
  '2.5.4.42': 'GN',
  '0.9.2342.19200300.100.1.25': 'DC',
  '0.9.2342.19200300.100.1.1': 'UID',
  '1.2.840.113549.1.9.1': 'emailAddress',
  // extensions
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.18': 'issuerAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.31': 'cRLDistributionPoints',
  '2.5.29.32': 'certificatePolicies',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage',
  '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  // CSR attributes
  '1.2.840.113549.1.9.14': 'extensionRequest',
  '1.2.840.113549.1.9.7': 'challengePassword',
};

const CURVE_BY_OID = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
};
const CURVE_BITS = { 'P-256': 256, 'P-384': 384, 'P-521': 521, 'secp256k1': 256 };

function oidName(oid) {
  return OID_NAMES[oid] ? `${OID_NAMES[oid]} (${oid})` : oid;
}

// ===== value decoders =====

function decodeString(node) {
  // printable/UTF8/IA5/etc. text strings
  return new TextDecoder().decode(node.content);
}

function decodeTime(node) {
  const s = new TextDecoder().decode(node.content);
  // UTCTime: YYMMDDHHMMSSZ  GeneralizedTime: YYYYMMDDHHMMSSZ
  let m;
  if (node.tagNumber === 0x17) { // UTCTime
    m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?/);
    if (!m) return s;
    let yy = parseInt(m[1], 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${year}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
  }
  if (node.tagNumber === 0x18) { // GeneralizedTime
    m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/);
    if (!m) return s;
    return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
  }
  return s;
}

function intBits(content) {
  let i = 0;
  while (i < content.length && content[i] === 0) i++;
  if (i >= content.length) return 0;
  return (content.length - i - 1) * 8 + (32 - Math.clz32(content[i]));
}

function intToDecimalString(content) {
  // small/medium integers via BigInt
  let v = 0n;
  for (let i = 0; i < content.length; i++) v = (v << 8n) + BigInt(content[i]);
  return v.toString(10);
}

// Name ::= SEQUENCE OF RelativeDistinguishedName (SET OF AttributeTypeAndValue)
function parseName(nameNode) {
  const rdns = seqChildren(nameNode);
  const parts = [];
  for (const rdn of rdns) {
    const atavs = seqChildren(rdn); // SET OF
    for (const atav of atavs) {
      const kids = seqChildren(atav);
      if (kids.length < 2) continue;
      const oid = decodeOid(kids[0].content);
      const name = OID_NAMES[oid] || oid;
      const value = decodeString(kids[1]);
      parts.push(`${name}=${value}`);
    }
  }
  return parts.join(', ');
}

function formatIp(bytes) {
  if (bytes.length === 4) return Array.from(bytes).join('.');
  if (bytes.length === 16) {
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
    }
    return groups.join(':');
  }
  return bytesToHex(bytes);
}

// GeneralNames ::= SEQUENCE OF GeneralName (context-specific tags)
function parseGeneralNames(seqNode) {
  const out = [];
  for (const gn of seqChildren(seqNode)) {
    if (gn.tagClass !== 2) continue; // context-specific
    switch (gn.tagNumber) {
      case 1: out.push(`email:${new TextDecoder().decode(gn.content)}`); break;
      case 2: out.push(`DNS:${new TextDecoder().decode(gn.content)}`); break;
      case 6: out.push(`URI:${new TextDecoder().decode(gn.content)}`); break;
      case 7: out.push(`IP:${formatIp(gn.content)}`); break;
      case 0: out.push('otherName:<...>'); break;
      case 4: out.push('dirName:<...>'); break;
      default: out.push(`[${gn.tagNumber}]:<...>`); break;
    }
  }
  return out;
}

// Parse AlgorithmIdentifier SEQUENCE { OID, params? }
function parseAlgId(algNode) {
  const kids = seqChildren(algNode);
  const oid = kids.length ? decodeOid(kids[0].content) : '';
  let curve = null;
  if (kids.length > 1 && kids[1].tag === 0x06) {
    curve = decodeOid(kids[1].content);
  }
  return { oid, name: OID_NAMES[oid] || oid, curveOid: curve };
}

// Parse SubjectPublicKeyInfo -> readable description + raw bits
function parseSpki(spkiNode) {
  const kids = seqChildren(spkiNode);
  const alg = parseAlgId(kids[0]);
  const bitStr = kids[1]; // BIT STRING
  // BIT STRING: first content byte = number of unused bits
  const keyBytes = bitStr.content.subarray(1);
  const info = { algorithm: alg.name, oid: alg.oid };
  if (alg.oid === '1.2.840.113549.1.1.1') { // RSA
    const rsa = parseChildren(keyBytes, 0, keyBytes.length)[0]; // RSAPublicKey SEQ
    const seq = seqChildren(rsa);
    info.type = 'RSA';
    info.keySizeBits = intBits(seq[0].content);
    info.exponent = intToDecimalString(seq[1].content);
  } else if (alg.oid === '1.2.840.10045.2.1') { // EC
    const curveName = alg.curveOid ? (CURVE_BY_OID[alg.curveOid] || OID_NAMES[alg.curveOid] || alg.curveOid) : 'unknown';
    info.type = 'EC';
    info.curve = curveName;
    info.keySizeBits = CURVE_BITS[curveName] || null;
    info.point = bytesToHex(keyBytes);
  } else if (['1.3.101.112', '1.3.101.113', '1.3.101.110', '1.3.101.111'].includes(alg.oid)) {
    info.type = alg.name;
    info.keySizeBits = keyBytes.length * 8;
    info.point = bytesToHex(keyBytes);
  } else {
    info.type = alg.name;
    info.raw = bytesToHex(keyBytes);
  }
  return info;
}

function describeSpki(info) {
  const lines = [];
  lines.push(`  Algorithm: ${info.algorithm}`);
  if (info.type === 'RSA') {
    lines.push(`  Key type: RSA`);
    lines.push(`  Modulus size: ${info.keySizeBits} bits`);
    lines.push(`  Public exponent: ${info.exponent}`);
  } else if (info.type === 'EC') {
    lines.push(`  Key type: EC`);
    lines.push(`  Curve: ${info.curve}`);
    if (info.keySizeBits) lines.push(`  Field size: ${info.keySizeBits} bits`);
    lines.push(`  Public point: ${info.point}`);
  } else {
    lines.push(`  Key type: ${info.type}`);
    if (info.keySizeBits) lines.push(`  Key size: ${info.keySizeBits} bits`);
    if (info.point) lines.push(`  Public key: ${info.point}`);
    if (info.raw) lines.push(`  Public key (raw): ${info.raw}`);
  }
  return lines.join('\n');
}

// Parse extensions SEQUENCE OF Extension -> list of {oid, name, critical, value}
function parseExtensions(extSeqNode) {
  const result = [];
  for (const ext of seqChildren(extSeqNode)) {
    const kids = seqChildren(ext);
    if (!kids.length) continue;
    const oid = decodeOid(kids[0].content);
    let critical = false;
    let valueNode = kids[1];
    if (kids.length >= 3 && kids[1].tag === 0x01) {
      critical = kids[1].content.length > 0 && kids[1].content[0] !== 0;
      valueNode = kids[2];
    }
    result.push({ oid, name: OID_NAMES[oid] || oid, critical, octets: valueNode.content });
  }
  return result;
}

function describeExtensions(exts) {
  const lines = [];
  for (const ext of exts) {
    let detail = '';
    try {
      if (ext.oid === '2.5.29.17') { // SAN
        const inner = parseTLV(ext.octets, 0);
        detail = ' = ' + parseGeneralNames(inner).join(', ');
      } else if (ext.oid === '2.5.29.19') { // basicConstraints
        const inner = parseTLV(ext.octets, 0);
        const bc = seqChildren(inner);
        let ca = false;
        if (bc.length && bc[0].tag === 0x01) ca = bc[0].content.length > 0 && bc[0].content[0] !== 0;
        detail = ` = CA:${ca ? 'TRUE' : 'FALSE'}`;
      }
    } catch (e) {
      detail = ' = <unparsed>';
    }
    lines.push(`  ${ext.name}${ext.critical ? ' [critical]' : ''}${detail}`);
  }
  return lines.join('\n');
}

// ===== public operations =====

export function pemToDer(input, outputFormat) {
  try {
    const { label, der } = parsePem(input);
    const fmt = (outputFormat || 'hex').toLowerCase();
    const body = fmt === 'base64' ? bytesToBase64(der) : bytesToHex(der);
    return `Label: ${label}\nLength: ${der.length} bytes\nDER (${fmt === 'base64' ? 'base64' : 'hex'}):\n${body}`;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// PEM label from the ASN.1 shape of a DER blob (the labels openssl writes);
// '' when the structure is not one of these.
const TIME_TAGS = [0x17, 0x18]; // UTCTime, GeneralizedTime
export function detectDerLabel(der) {
  let top, k;
  try {
    top = parseTLV(der, 0);
    if (top.tag !== 0x30 || top.next !== der.length) return '';
    k = seqChildren(top);
  } catch { return ''; }
  const tags = k.map((x) => x.tag);
  const is = (i, tag) => k[i] && k[i].tag === tag;
  const intVal = (n) => (n && n.tag === 0x02 && n.content.length === 1 ? n.content[0] : -1);
  const kidsOf = (n) => { try { return seqChildren(n); } catch { return null; } };
  const algId = (n) => { if (!n || n.tag !== 0x30) return false; const c = kidsOf(n); return !!(c && c[0] && c[0].tag === 0x06); };
  // PKCS#7 / CMS ContentInfo: SEQUENCE { OID 1.2.840.113549.1.7.x, [0] ... }
  if (is(0, 0x06) && (k.length === 1 || (k.length === 2 && is(1, 0xa0)))) {
    return decodeOid(k[0].content).startsWith('1.2.840.113549.1.7.') ? 'PKCS7' : '';
  }
  // signed structures: SEQUENCE { tbs SEQUENCE, AlgorithmIdentifier, BIT STRING }
  if (k.length === 3 && is(0, 0x30) && algId(k[1]) && is(2, 0x03)) {
    const t = kidsOf(k[0]);
    if (!t) return '';
    const tt = t.map((x) => x.tag);
    const v = tt[0] === 0xa0 ? 1 : 0;
    if (tt[v] === 0x02 && algId(t[v + 1]) && tt[v + 2] === 0x30 && tt[v + 3] === 0x30) {
      const validity = kidsOf(t[v + 3]);
      if (validity && validity.length === 2 && validity.every((x) => TIME_TAGS.includes(x.tag))) return 'CERTIFICATE';
    }
    if (tt[0] === 0x02 && tt[1] === 0x30 && tt[2] === 0x30 && (tt.length === 3 || tt[3] === 0xa0)) {
      const spki = kidsOf(t[2]);
      if (spki && spki.length === 2 && algId(spki[0]) && spki[1].tag === 0x03) return 'CERTIFICATE REQUEST';
    }
    const c = tt[0] === 0x02 ? 1 : 0;
    if (algId(t[c]) && tt[c + 1] === 0x30 && TIME_TAGS.includes(tt[c + 2])) return 'X509 CRL';
    return '';
  }
  if (k.length === 2 && algId(k[0]) && is(1, 0x03)) return 'PUBLIC KEY';
  if (k.length === 2 && algId(k[0]) && is(1, 0x04)) return 'ENCRYPTED PRIVATE KEY';
  // PKCS#8 / OneAsymmetricKey: { INTEGER 0|1, AlgorithmIdentifier, OCTET STRING, ... }
  if (k.length >= 3 && [0, 1].includes(intVal(k[0])) && algId(k[1]) && is(2, 0x04)) return 'PRIVATE KEY';
  // SEC1: { INTEGER 1, OCTET STRING, [0] params?, [1] public key? }
  if (k.length >= 2 && k.length <= 4 && intVal(k[0]) === 1 && is(1, 0x04)
    && tags.slice(2).every((x, i, a) => (x === 0xa0 || x === 0xa1) && (i === 0 || a[i - 1] < x))) return 'EC PRIVATE KEY';
  const allInts = tags.every((x) => x === 0x02);
  if (allInts && k.length === 9 && intVal(k[0]) === 0) return 'RSA PRIVATE KEY';
  if (allInts && k.length === 6 && intVal(k[0]) === 0) return 'DSA PRIVATE KEY';
  // PKCS#1 RSAPublicKey { n, e }: a modulus of 512+ bits and a shorter exponent
  // (keeps an ECDSA / DSA signature { r, s } out)
  if (allInts && k.length === 2 && k[0].content.length >= 64 && k[1].content.length < k[0].content.length / 4) return 'RSA PUBLIC KEY';
  return '';
}

export function derToPem(input, label) {
  try {
    let src = String(input == null ? '' : input);
    // Accept the PEM to DER report ("Label: ...\nLength: ...\nDER (hex|base64):\n<body>")
    // so the two operations chain; the report's label is used unless another
    // label than the default is chosen.
    let reportLabel = '';
    const rep = src.match(/DER \((hex|base64)\):\s*\n([\s\S]+)$/);
    if (rep && !src.includes('-----BEGIN')) {
      const lm = src.match(/^Label:\s*(.+)$/m);
      if (lm) reportLabel = lm[1].trim();
      src = rep[2].trim();
    }
    const der = anyToDerBytes(src);
    if (der.length === 0) throw new Error('no DER bytes provided');
    let chosen = label && String(label).trim();
    if (chosen && chosen.toLowerCase() === 'auto') chosen = '';
    // An explicit label wins (CERTIFICATE still yields to a report's label, as
    // before); otherwise the report's label, else the detected structure.
    const lbl = (chosen && !(reportLabel && chosen === 'CERTIFICATE')) ? chosen : (reportLabel || detectDerLabel(der));
    if (!lbl) throw new Error('not a recognised DER structure - choose the PEM label');
    return wrapPem(lbl, der);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

function curveFromCrv(crv) {
  if (crv === 'P-256' || crv === 'P-384' || crv === 'P-521') return crv;
  return null;
}

export async function jwkToPem(input) {
  try {
    input = keyText(input);
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error('Web Crypto subtle is not available');
    let jwk;
    try { jwk = JSON.parse(String(input)); } catch { throw new Error('input is not valid JWK JSON'); }
    if (!jwk || !jwk.kty) throw new Error('JWK is missing "kty"');
    const okp = okpJwkToPem(jwk);
    if (okp) return okp;

    const isPrivate = jwk.d !== undefined;
    let algorithm, usages;
    if (jwk.kty === 'RSA') {
      algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      usages = isPrivate ? ['sign'] : ['verify'];
    } else if (jwk.kty === 'EC') {
      const curve = curveFromCrv(jwk.crv);
      if (!curve) throw new Error(`unsupported EC curve "${jwk.crv}" (supported: P-256, P-384, P-521)`);
      algorithm = { name: 'ECDSA', namedCurve: curve };
      usages = isPrivate ? ['sign'] : ['verify'];
    } else {
      throw new Error(`unsupported JWK key type "${jwk.kty}" (supported: RSA, EC, OKP)`);
    }

    const key = await subtle.importKey('jwk', jwk, algorithm, true, usages);
    const exported = new Uint8Array(await subtle.exportKey(isPrivate ? 'pkcs8' : 'spki', key));
    const label = isPrivate ? 'PRIVATE KEY' : 'PUBLIC KEY';
    return wrapPem(label, exported);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// rsaEncryption AlgorithmIdentifier bytes (SEQUENCE { OID, NULL })
function rsaAlgIdDer() {
  return new Uint8Array([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
}
function derLenBytes(n) {
  if (n < 0x80) return [n];
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return [0x80 | bytes.length, ...bytes];
}
function derTlv(tag, content) {
  return new Uint8Array([tag, ...derLenBytes(content.length), ...content]);
}
function concatBytes(...arrs) {
  const total = arrs.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
// Wrap a PKCS#1 RSAPublicKey DER into a SubjectPublicKeyInfo DER.
function wrapRsaPkcs1ToSpki(pkcs1) {
  const bitStr = derTlv(0x03, concatBytes(new Uint8Array([0x00]), pkcs1));
  return derTlv(0x30, concatBytes(rsaAlgIdDer(), bitStr));
}

export async function pemToJwk(input) {
  input = keyText(input); // an uploaded key file arrives as Base64
  // Ed25519 / Ed448 / X25519 / X448 (RFC 8037 OKP, d for a private key)
  try { const okp = await okpKeyToJwk(input); if (okp) return JSON.stringify(okp, null, 2); } catch (e) { return `Error: ${e.message}`; }
  const res = await pemToJwkWebCrypto(input);
  if (!String(res).startsWith('Error:')) return res;
  // Fallback for RSA forms WebCrypto cannot import (PKCS#1 private, OpenSSH,
  // DER, n/e/d ...): build the JWK from the components.
  try {
    const { keys } = parseKeys(input);
    const k = keys.find((x) => x.kind === 'RSA');
    if (!k) return res;
    const jwk = rsaToJwk(k);
    delete jwk.ext;
    return JSON.stringify(jwk, null, 2);
  } catch {
    return res;
  }
}

async function pemToJwkWebCrypto(input) {
  try {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error('Web Crypto subtle is not available');
    const { label, der } = parsePem(input);

    let format, der2 = der, isPrivate;
    if (label === 'PUBLIC KEY') { format = 'spki'; isPrivate = false; }
    else if (label === 'PRIVATE KEY') { format = 'pkcs8'; isPrivate = true; }
    else if (label === 'RSA PUBLIC KEY') { format = 'spki'; isPrivate = false; der2 = wrapRsaPkcs1ToSpki(der); }
    else if (label === 'RSA PRIVATE KEY') {
      throw new Error('PKCS#1 "RSA PRIVATE KEY" is not importable by Web Crypto; convert to PKCS#8 ("PRIVATE KEY") first');
    } else if (label === 'EC PRIVATE KEY') {
      throw new Error('SEC1 "EC PRIVATE KEY" is not importable by Web Crypto; convert to PKCS#8 ("PRIVATE KEY") first');
    } else if (label === 'CERTIFICATE' || label === 'CERTIFICATE REQUEST') {
      throw new Error(`"${label}" is not a bare key; extract the public key first (use X.509 parser)`);
    } else {
      throw new Error(`unsupported PEM label "${label}" for JWK conversion`);
    }

    // determine algorithm from the SPKI/PKCS8 AlgorithmIdentifier
    const top = parseTLV(der2, 0);
    const kids = seqChildren(top);
    let algNode;
    if (format === 'spki') algNode = kids[0];
    else algNode = kids[1]; // pkcs8: [version, algId, privateKey]
    const alg = parseAlgId(algNode);

    let algorithm, usages = isPrivate ? ['sign'] : ['verify'];
    if (alg.oid === '1.2.840.113549.1.1.1') {
      algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
    } else if (alg.oid === '1.2.840.10045.2.1') {
      const curve = alg.curveOid ? CURVE_BY_OID[alg.curveOid] : null;
      if (!curve) throw new Error(`unsupported EC curve OID ${alg.curveOid || '(none)'} (supported: P-256, P-384, P-521)`);
      algorithm = { name: 'ECDSA', namedCurve: curve };
    } else {
      throw new Error(`unsupported key algorithm ${oidName(alg.oid)} for JWK conversion`);
    }

    const key = await subtle.importKey(format, der2, algorithm, true, usages);
    const jwk = await subtle.exportKey('jwk', key);
    return JSON.stringify(jwk, null, 2);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// Strict Base64 (standard or URL-safe, padding optional): bytes or null.
function base64Strict(s) {
  const c = String(s).replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!c || c.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(c)) return null;
  try { return base64ToBytes(c); } catch { return null; }
}

// PEM / DER hex / Base64 DER to bytes, or null when the text is none of them.
function derOrNull(input) {
  const str = String(input == null ? '' : input).trim();
  if (!str) return null;
  if (str.includes('-----BEGIN')) {
    const m = str.match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/);
    return m ? base64Strict(m[2]) : null;
  }
  if (looksLikeHex(str)) return hexToBytes(str);
  return base64Strict(str);
}

// Top ASN.1 shape: 'cert' (SEQ { tbsCertificate, algId, BIT STRING }),
// 'csr' (SEQ { certificationRequestInfo, algId, BIT STRING }) or null.
function signedShape(der) {
  try {
    const top = parseTLV(der, 0);
    if (top.tag !== 0x30) return null;
    const k = seqChildren(top);
    if (k.length !== 3 || k[0].tag !== 0x30 || k[1].tag !== 0x30 || k[2].tag !== 0x03) return null;
    const t = seqChildren(k[0]);
    const i = t[0] && t[0].tag === 0xa0 ? 1 : 0;
    if (t.length >= i + 6 && t[i].tag === 0x02 && t.slice(i + 1, i + 6).every((n) => n.tag === 0x30)) return 'cert';
    if (t.length >= 3 && t.length <= 4 && t[0].tag === 0x02 && t[1].tag === 0x30 && t[2].tag === 0x30 && (!t[3] || t[3].tag === 0xa0)) return 'csr';
  } catch { /* not DER */ }
  return null;
}

// DER bytes of the wanted type, or an "Error: not a ..." message.
function signedDerOr(input, want) {
  const what = want === 'cert' ? 'certificate' : 'CSR';
  const der = derOrNull(input);
  const shape = der ? signedShape(der) : null;
  if (shape === want) return { der };
  if (shape) return { error: want === 'cert' ? 'Error: not a certificate: this is a PKCS#10 CSR (use the CSR parser)' : 'Error: not a CSR: this is an X.509 certificate (use the certificate parser)' };
  return { error: `Error: not a ${what}: expected PEM, DER or Base64 DER` };
}

export function x509Parse(input) {
  const out = [];
  const errors = [];
  const chk = signedDerOr(input, 'cert');
  if (chk.error) return chk.error;
  try {
    const der = chk.der;
    const cert = parseTLV(der, 0);
    const top = seqChildren(cert); // [tbsCertificate, signatureAlgorithm, signatureValue]
    const tbs = top[0];
    const tbsKids = seqChildren(tbs);

    let idx = 0;
    // optional [0] EXPLICIT version
    let version = 1;
    if (tbsKids[0] && tbsKids[0].tagClass === 2 && tbsKids[0].tagNumber === 0) {
      try {
        const vInt = parseTLV(tbsKids[0].content, 0);
        version = (vInt.content.length ? vInt.content[vInt.content.length - 1] : 0) + 1;
      } catch (e) { errors.push('version: ' + e.message); }
      idx = 1;
    }
    out.push(`Version: v${version}`);

    try {
      out.push(`Serial Number: ${bytesToHex(tbsKids[idx].content)}`);
    } catch (e) { errors.push('serial: ' + e.message); }
    idx++;

    try {
      const sigAlg = parseAlgId(tbsKids[idx]);
      out.push(`Signature Algorithm: ${oidName(sigAlg.oid)}`);
    } catch (e) { errors.push('signatureAlgorithm: ' + e.message); }
    idx++;

    try { out.push(`Issuer: ${parseName(tbsKids[idx])}`); } catch (e) { errors.push('issuer: ' + e.message); }
    idx++;

    try {
      const validity = seqChildren(tbsKids[idx]);
      out.push(`Not Before: ${decodeTime(validity[0])}`);
      out.push(`Not After:  ${decodeTime(validity[1])}`);
    } catch (e) { errors.push('validity: ' + e.message); }
    idx++;

    try { out.push(`Subject: ${parseName(tbsKids[idx])}`); } catch (e) { errors.push('subject: ' + e.message); }
    idx++;

    try {
      const spki = parseSpki(tbsKids[idx]);
      out.push('Subject Public Key Info:');
      out.push(describeSpki(spki));
    } catch (e) { errors.push('subjectPublicKeyInfo: ' + e.message); }
    idx++;

    // remaining: optional [1] issuerUID, [2] subjectUID, [3] EXPLICIT extensions
    for (let j = idx; j < tbsKids.length; j++) {
      const node = tbsKids[j];
      if (node.tagClass === 2 && node.tagNumber === 3) {
        try {
          const extSeq = parseTLV(node.content, 0);
          const exts = parseExtensions(extSeq);
          out.push('Extensions:');
          out.push(describeExtensions(exts));
        } catch (e) { errors.push('extensions: ' + e.message); }
      }
    }

    try {
      const sigAlgOuter = parseAlgId(top[1]);
      out.push(`Certificate Signature Algorithm: ${oidName(sigAlgOuter.oid)}`);
    } catch (e) { errors.push('outer signatureAlgorithm: ' + e.message); }
  } catch (e) {
    errors.push('fatal: ' + e.message);
  }
  if (out.length === 0) return `Error: could not parse certificate (${errors.join('; ') || 'unknown structure'})`;
  if (errors.length) out.push('\nParse warnings:\n  ' + errors.join('\n  '));
  return out.join('\n');
}

export function csrParse(input) {
  const out = [];
  const errors = [];
  const chk = signedDerOr(input, 'csr');
  if (chk.error) return chk.error;
  try {
    const der = chk.der;
    const csr = parseTLV(der, 0);
    const top = seqChildren(csr); // [certificationRequestInfo, signatureAlgorithm, signature]
    const cri = seqChildren(top[0]); // [version, subject, subjectPKInfo, [0] attributes]

    try {
      const v = cri[0].content.length ? cri[0].content[cri[0].content.length - 1] : 0;
      out.push(`Version: ${v} (PKCS#10 v${v + 1})`);
    } catch (e) { errors.push('version: ' + e.message); }

    try { out.push(`Subject: ${parseName(cri[1])}`); } catch (e) { errors.push('subject: ' + e.message); }

    try {
      const spki = parseSpki(cri[2]);
      out.push('Subject Public Key Info:');
      out.push(describeSpki(spki));
    } catch (e) { errors.push('subjectPublicKeyInfo: ' + e.message); }

    // attributes [0] IMPLICIT SET OF Attribute
    for (let j = 3; j < cri.length; j++) {
      const node = cri[j];
      if (node.tagClass === 2 && node.tagNumber === 0) {
        try {
          const attrs = parseChildren(node.content, 0, node.content.length);
          for (const attr of attrs) {
            const kids = seqChildren(attr); // SEQ { OID, SET OF value }
            const oid = decodeOid(kids[0].content);
            if (oid === '1.2.840.113549.1.9.14') { // extensionRequest
              const setChildren = seqChildren(kids[1]); // SET -> SEQUENCE OF Extension
              const extSeq = setChildren[0];
              const exts = parseExtensions(extSeq);
              out.push('Requested Extensions:');
              out.push(describeExtensions(exts));
            } else if (oid === '1.2.840.113549.1.9.7') {
              out.push('Attribute: challengePassword');
            } else {
              out.push(`Attribute: ${OID_NAMES[oid] || oid}`);
            }
          }
        } catch (e) { errors.push('attributes: ' + e.message); }
      }
    }

    try {
      const sigAlg = parseAlgId(top[1]);
      out.push(`Signature Algorithm: ${oidName(sigAlg.oid)}`);
    } catch (e) { errors.push('signatureAlgorithm: ' + e.message); }
  } catch (e) {
    errors.push('fatal: ' + e.message);
  }
  if (out.length === 0) return `Error: could not parse CSR (${errors.join('; ') || 'unknown structure'})`;
  if (errors.length) out.push('\nParse warnings:\n  ' + errors.join('\n  '));
  return out.join('\n');
}

// RSA Key Parser: every key form the shared loader accepts (PEM PKCS#1 /
// PKCS#8 / SPKI / encrypted, certificates, DER hex/base64, JWK, OpenSSH, n/e/d
// components, several keys in one value such as the Generate RSA Key Pair output).
function rsaFormatLine(k) {
  const f = k.format || '';
  if (/^SPKI/.test(f)) return 'Format: SubjectPublicKeyInfo (SPKI) - RSA public key' + (/DER as/.test(f) ? ` [${f.replace(/^SPKI ?/, '')}]` : '');
  if (/^PKCS#8/.test(f)) return 'Format: PKCS#8 - RSA private key' + (/DER as|decrypted/.test(f) ? ` [${f.replace(/^PKCS#8( PEM)? ?/, '')}]` : '');
  if (/^PKCS#1 public/.test(f)) return 'Format: PKCS#1 RSAPublicKey';
  if (/^PKCS#1/.test(f)) return 'Format: PKCS#1 RSAPrivateKey' + (/DER as/.test(f) ? ` [${f.replace(/^PKCS#1 private ?/, '')}]` : '');
  return `Format: ${f} - RSA ${k.isPrivate ? 'private' : 'public'} key`;
}

export function rsaKeyParse(input) {
  try {
    const { keys, errors } = parseKeys(input);
    if (!keys.length) throw new Error(errors[0] || 'no key found');
    const blocks = keys.map((k) => {
      if (k.kind === 'encrypted') {
        return `Format: ${k.format}\nThe key is encrypted. RSA operations accept it with "Key passphrase"; or decrypt it: openssl pkey -in key.pem -out plain.pem`;
      }
      if (k.kind !== 'RSA') return `Not an RSA key: ${describeKey(k)}${k.family === 'EC' ? ' - use EC Key Parser' : ''}`;
      const out = [rsaFormatLine(k)];
      out.push(`Modulus size: ${k.bits} bits`);
      out.push(`Public exponent: ${k.e.toString()}`);
      out.push(`Key type: ${k.isPrivate ? 'private (contains the public key)' : 'public'}`);
      out.push(`Fingerprint (SHA-256 of SPKI DER): ${fingerprint(k)}`);
      out.push(`Modulus n (hex): ${k.n.toString(16)}`);
      return out.join('\n');
    });
    let text = blocks.join('\n\n');
    if (errors.length) text += '\n\nSkipped: ' + errors.join('; ');
    return text;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

export function ecKeyParse(input) {
  try {
    let der, label = null;
    const str = String(input == null ? '' : input).trim();
    if (str.includes('-----BEGIN')) { const p = parsePem(str); der = p.der; label = p.label; }
    else der = anyToDerBytes(str);

    const top = parseTLV(der, 0);
    const kids = seqChildren(top);
    const out = [];

    // SPKI: SEQ { AlgId(ecPublicKey, curve), BITSTRING point }
    if (kids.length === 2 && kids[0].tag === 0x30 && kids[1].tag === 0x03) {
      const alg = parseAlgId(kids[0]);
      if (alg.oid !== '1.2.840.10045.2.1') throw new Error(`not an EC key (algorithm ${oidName(alg.oid)})`);
      const curve = alg.curveOid ? (CURVE_BY_OID[alg.curveOid] || OID_NAMES[alg.curveOid] || alg.curveOid) : 'unknown';
      const point = kids[1].content.subarray(1);
      out.push('Format: SubjectPublicKeyInfo (SPKI) - EC public key');
      out.push(`Curve: ${curve}`);
      out.push(`Public point: ${bytesToHex(point)}`);
      appendEcCoords(out, point);
      return out.join('\n');
    }

    // SEC1 EC PRIVATE KEY: SEQ { INT version, OCTETSTRING priv, [0] curve, [1] BITSTRING pub }
    if (kids.length >= 2 && kids[0].tag === 0x02 && kids[1].tag === 0x04) {
      out.push('Format: SEC1 ECPrivateKey');
      let curve = 'unknown';
      let point = null;
      for (let j = 2; j < kids.length; j++) {
        if (kids[j].tagClass === 2 && kids[j].tagNumber === 0) {
          const oidNode = parseTLV(kids[j].content, 0);
          const coid = decodeOid(oidNode.content);
          curve = CURVE_BY_OID[coid] || OID_NAMES[coid] || coid;
        } else if (kids[j].tagClass === 2 && kids[j].tagNumber === 1) {
          const bit = parseTLV(kids[j].content, 0);
          point = bit.content.subarray(1);
        }
      }
      out.push(`Curve: ${curve}`);
      out.push(`Private scalar: ${bytesToHex(kids[1].content)}`);
      if (point) { out.push(`Public point: ${bytesToHex(point)}`); appendEcCoords(out, point); }
      return out.join('\n');
    }

    // PKCS#8 EC: SEQ { INT version, AlgId(ecPublicKey,curve), OCTETSTRING { ECPrivateKey } }
    if (kids.length >= 3 && kids[0].tag === 0x02 && kids[1].tag === 0x30 && kids[2].tag === 0x04) {
      const alg = parseAlgId(kids[1]);
      if (alg.oid !== '1.2.840.10045.2.1') throw new Error(`not an EC key (algorithm ${oidName(alg.oid)})`);
      const curve = alg.curveOid ? (CURVE_BY_OID[alg.curveOid] || OID_NAMES[alg.curveOid] || alg.curveOid) : 'unknown';
      out.push('Format: PKCS#8 - EC private key');
      out.push(`Curve: ${curve}`);
      const inner = parseTLV(kids[2].content, 0);
      const innerKids = seqChildren(inner);
      if (innerKids[1] && innerKids[1].tag === 0x04) out.push(`Private scalar: ${bytesToHex(innerKids[1].content)}`);
      for (const k of innerKids) {
        if (k.tagClass === 2 && k.tagNumber === 1) {
          const bit = parseTLV(k.content, 0);
          const point = bit.content.subarray(1);
          out.push(`Public point: ${bytesToHex(point)}`);
          appendEcCoords(out, point);
        }
      }
      return out.join('\n');
    }

    throw new Error('unrecognised EC key structure' + (label ? ` (PEM label "${label}")` : ''));
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

function appendEcCoords(out, point) {
  if (point.length >= 1 && point[0] === 0x04 && (point.length - 1) % 2 === 0) {
    const half = (point.length - 1) / 2;
    out.push(`  X: ${bytesToHex(point.subarray(1, 1 + half))}`);
    out.push(`  Y: ${bytesToHex(point.subarray(1 + half))}`);
  } else if (point.length >= 1 && (point[0] === 0x02 || point[0] === 0x03)) {
    out.push('  (compressed point)');
  }
}
