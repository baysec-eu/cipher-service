/**
 * OpenPGP packet dump (RFC 4880 + RFC 9580, LibrePGP v5 where it differs).
 *
 * Armored (with CRC24 check, armor headers, cleartext signed messages) and
 * binary input; old and new packet headers, partial body lengths; key packets
 * with algorithms, sizes, curves, v4 / v5 / v6 fingerprints and key ids;
 * signatures with every subpacket decoded (embedded signatures nested);
 * PKESK / SKESK with S2K specifiers; SED / SEIPD v1 / v2 / AEAD; literal and
 * compressed data (ZIP / ZLIB decompressed and dumped recursively).
 *
 * Exports: VIEWERS, OPS, parseArmor(text), dumpPackets(bytes, opts), crc24(bytes)
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { sha1, md5 } from '@noble/hashes/legacy.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { toHex, fromB64, latin1, utf8, isMostlyText, isoFromUnix, inflateLimited, budgetOf } from './common.js';

const TE = new TextEncoder();

export const TAGS = {
  0: 'Reserved', 1: 'Public-Key Encrypted Session Key', 2: 'Signature', 3: 'Symmetric-Key Encrypted Session Key', 4: 'One-Pass Signature',
  5: 'Secret Key', 6: 'Public Key', 7: 'Secret Subkey', 8: 'Compressed Data', 9: 'Symmetrically Encrypted Data (no integrity)', 10: 'Marker',
  11: 'Literal Data', 12: 'Trust', 13: 'User ID', 14: 'Public Subkey', 17: 'User Attribute', 18: 'Symmetrically Encrypted Integrity Protected Data',
  19: 'Modification Detection Code', 20: 'AEAD Encrypted Data (LibrePGP)', 21: 'Padding', 60: 'Private / experimental', 61: 'Private / experimental',
  62: 'Private / experimental', 63: 'Private / experimental',
};
export const PUB_ALGS = {
  1: 'RSA (encrypt or sign)', 2: 'RSA encrypt-only', 3: 'RSA sign-only', 16: 'Elgamal (encrypt-only)', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA',
  20: 'Elgamal (encrypt or sign, forbidden)', 21: 'Diffie-Hellman (X9.42, reserved)', 22: 'EdDSALegacy', 23: 'AEDH (reserved)', 24: 'AEDSA (reserved)',
  25: 'X25519', 26: 'X448', 27: 'Ed25519', 28: 'Ed448',
};
export const SYM_ALGS = {
  0: 'plaintext', 1: 'IDEA', 2: 'TripleDES', 3: 'CAST5', 4: 'Blowfish', 7: 'AES-128', 8: 'AES-192', 9: 'AES-256', 10: 'Twofish',
  11: 'Camellia-128', 12: 'Camellia-192', 13: 'Camellia-256',
};
export const HASH_ALGS = { 1: 'MD5', 2: 'SHA-1', 3: 'RIPEMD-160', 8: 'SHA-256', 9: 'SHA-384', 10: 'SHA-512', 11: 'SHA-224', 12: 'SHA3-256', 14: 'SHA3-512' };
export const COMP_ALGS = { 0: 'uncompressed', 1: 'ZIP (raw DEFLATE)', 2: 'ZLIB', 3: 'BZip2' };
export const AEAD_ALGS = { 1: 'EAX', 2: 'OCB', 3: 'GCM' };
const AEAD_IV = { 1: 16, 2: 15, 3: 12 };
const CURVE_OIDS = {
  '2a8648ce3d030107': 'NIST P-256', '2b81040022': 'NIST P-384', '2b81040023': 'NIST P-521', '2b8104000a': 'secp256k1',
  '2b2403030208010107': 'brainpoolP256r1', '2b240303020801010b': 'brainpoolP384r1', '2b240303020801010d': 'brainpoolP512r1',
  '2b06010401da470f01': 'Ed25519 (legacy OID)', '2b060104019755010501': 'Curve25519 (legacy OID)', '2b656f': 'X448', '2b6571': 'Ed448',
};
const CURVE_BITS = { 'NIST P-256': 256, 'NIST P-384': 384, 'NIST P-521': 521, secp256k1: 256, brainpoolP256r1: 256, brainpoolP384r1: 384, brainpoolP512r1: 512, 'Ed25519 (legacy OID)': 255, 'Curve25519 (legacy OID)': 255, X448: 448, Ed448: 448 };
const SIG_TYPES = {
  0x00: 'binary document', 0x01: 'canonical text document', 0x02: 'standalone', 0x10: 'generic certification', 0x11: 'persona certification',
  0x12: 'casual certification', 0x13: 'positive certification', 0x18: 'subkey binding', 0x19: 'primary key binding', 0x1f: 'direct key',
  0x20: 'key revocation', 0x28: 'subkey revocation', 0x30: 'certification revocation', 0x40: 'timestamp', 0x50: 'third-party confirmation',
};
const SUBPACKETS = {
  2: 'Signature Creation Time', 3: 'Signature Expiration Time', 4: 'Exportable Certification', 5: 'Trust Signature', 6: 'Regular Expression',
  7: 'Revocable', 9: 'Key Expiration Time', 10: 'Placeholder (backward compatibility)', 11: 'Preferred Symmetric Ciphers (v1 SEIPD)', 12: 'Revocation Key (deprecated)',
  16: 'Issuer Key ID', 20: 'Notation Data', 21: 'Preferred Hash Algorithms', 22: 'Preferred Compression Algorithms', 23: 'Key Server Preferences',
  24: 'Preferred Key Server', 25: 'Primary User ID', 26: 'Policy URI', 27: 'Key Flags', 28: "Signer's User ID", 29: 'Reason for Revocation',
  30: 'Features', 31: 'Signature Target', 32: 'Embedded Signature', 33: 'Issuer Fingerprint', 34: 'Preferred AEAD Algorithms (LibrePGP)',
  35: 'Intended Recipient Fingerprint', 37: 'Attested Certifications', 38: 'Key Block', 39: 'Preferred AEAD Ciphersuites',
};
const REVOCATION = { 0: 'no reason specified', 1: 'key is superseded', 2: 'key material has been compromised', 3: 'key is retired and no longer used', 32: 'user ID information is no longer valid' };
const KEY_FLAGS = [[0x01, 'certify'], [0x02, 'sign'], [0x04, 'encrypt communications'], [0x08, 'encrypt storage'], [0x10, 'split key'], [0x20, 'authentication'], [0x80, 'shared (group) key']];
const KEY_FLAGS2 = [[0x04, 'ADSK (additional decryption subkey)'], [0x08, 'timestamping']];
const FEATURES = [[0x01, 'SEIPD v1 (MDC)'], [0x02, 'AEAD (LibrePGP)'], [0x04, 'v5 keys (LibrePGP)'], [0x08, 'SEIPD v2']];

// ---------------------------------------------------------------------------
// CRC24 and armor
// ---------------------------------------------------------------------------
export function crc24(bytes) {
  let crc = 0xb704ce;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 16;
    for (let j = 0; j < 8; j++) { crc <<= 1; if (crc & 0x1000000) crc ^= 0x1864cfb; }
  }
  return crc & 0xffffff;
}

/** Parse every armored block. Returns [{ type, headers, bytes, crcGiven, crcOk, start, end, cleartext? }] */
export function parseArmor(text) {
  const out = [];
  const re = /-----BEGIN PGP ([A-Z0-9 ,/]+)-----\r?\n/g;
  let m;
  while ((m = re.exec(text))) {
    const type = m[1];
    const start = m.index;
    if (type === 'SIGNED MESSAGE') {
      const rest = text.slice(re.lastIndex);
      const hb = /^((?:[A-Za-z-]+: [^\n]*\r?\n)*)\r?\n/.exec(rest);
      const headers = {};
      let bodyStart = re.lastIndex;
      if (hb) { for (const l of hb[1].split(/\r?\n/)) { const i = l.indexOf(': '); if (i > 0) headers[l.slice(0, i)] = (headers[l.slice(0, i)] ? headers[l.slice(0, i)] + ', ' : '') + l.slice(i + 2); } bodyStart += hb[0].length; }
      const sigAt = text.indexOf('-----BEGIN PGP SIGNATURE-----', bodyStart);
      const signed = text.slice(bodyStart, sigAt < 0 ? text.length : sigAt).replace(/\r?\n$/, '');
      out.push({ type, headers, cleartext: signed.split(/\r?\n/).map((l) => (l.startsWith('- ') ? l.slice(2) : l)).join('\n'), dashEscaped: /^- /m.test(signed), start, end: sigAt < 0 ? text.length : sigAt, bodyStart });
      if (sigAt >= 0) re.lastIndex = sigAt;
      continue;
    }
    const endMarker = '-----END PGP ' + type + '-----';
    const endAt = text.indexOf(endMarker, re.lastIndex);
    const body = text.slice(re.lastIndex, endAt < 0 ? text.length : endAt);
    const lines = body.split(/\r?\n/);
    const headers = {};
    let k = 0;
    if (lines.some((l) => l.trim() === '')) {
      while (k < lines.length && lines[k].trim() !== '') {
        const i = lines[k].indexOf(':');
        if (i > 0) headers[lines[k].slice(0, i)] = (headers[lines[k].slice(0, i)] ? headers[lines[k].slice(0, i)] + ', ' : '') + lines[k].slice(i + 1).trim();
        else break;
        k++;
      }
      if (k < lines.length && lines[k].trim() === '') k++;
      else k = 0;
    }
    let b64 = '';
    let crcGiven = null;
    for (; k < lines.length; k++) {
      const l = lines[k].trim();
      if (!l) continue;
      if (/^=[A-Za-z0-9+/]{4}$/.test(l)) { const c = fromB64(l.slice(1)); crcGiven = (c[0] << 16) | (c[1] << 8) | c[2]; continue; }
      b64 += l;
    }
    let bytes = null;
    try { bytes = fromB64(b64.replace(/[^A-Za-z0-9+/=]/g, '')); } catch { bytes = null; }
    const crcCalc = bytes ? crc24(bytes) : null;
    out.push({ type, headers, bytes, crcGiven, crcCalc, crcOk: crcGiven === null ? null : crcGiven === crcCalc, start, end: endAt < 0 ? text.length : endAt + endMarker.length, closed: endAt >= 0 });
    re.lastIndex = endAt < 0 ? text.length : endAt + endMarker.length;
  }
  return out;
}

// ---------------------------------------------------------------------------
// byte reader
// ---------------------------------------------------------------------------
class R {
  constructor(b, p = 0, end = b.length) { this.b = b; this.p = p; this.end = end; }
  left() { return this.end - this.p; }
  need(n, what) { if (n < 0 || this.p + n > this.end) { const e = new Error('truncated ' + what + ' at offset ' + this.p + ' (needs ' + n + ' bytes, ' + Math.max(0, this.end - this.p) + ' left)'); throw e; } }
  u8(w = 'byte') { this.need(1, w); return this.b[this.p++]; }
  u16(w = 'uint16') { this.need(2, w); const v = (this.b[this.p] << 8) | this.b[this.p + 1]; this.p += 2; return v; }
  u32(w = 'uint32') { this.need(4, w); const v = ((this.b[this.p] << 24) >>> 0) + (this.b[this.p + 1] << 16) + (this.b[this.p + 2] << 8) + this.b[this.p + 3]; this.p += 4; return v; }
  bytes(n, w = 'bytes') { this.need(n, w); const s = this.b.subarray(this.p, this.p + n); this.p += n; return s; }
  mpi(w = 'MPI') { const s = this.p; const bits = this.u16(w + ' bit count'); const data = this.bytes((bits + 7) >> 3, w); return { bits, data, start: s, len: this.p - s }; }
}

function bitsOf(b) { let i = 0; while (i < b.length && b[i] === 0) i++; return i === b.length ? 0 : (b.length - i - 1) * 8 + (32 - Math.clz32(b[i])); }
function flagsText(v, table) { const out = table.filter(([b]) => v & b).map(([, n]) => n); return out.length ? out.join(', ') : 'none'; }
function list(bytes, table) { return Array.from(bytes).map((x) => table[x] || 'unknown (' + x + ')').join(', '); }
function time(t) { return t ? isoFromUnix(t) : '0 (not set)'; }

/** S2K specifier -> { node, iterations?, type } */
function readS2K(r, map, base) {
  const s = r.p;
  const type = r.u8('S2K type');
  const kids = [];
  const name = { 0: 'simple', 1: 'salted', 3: 'iterated and salted', 4: 'Argon2', 100: 'private', 101: 'GNU extension' }[type] || 'unknown (' + type + ')';
  let note = name;
  const info = { type };
  if (type === 0 || type === 1 || type === 3) {
    const h = r.u8('S2K hash');
    kids.push(node('hash', 'algorithm', String(h), { note: HASH_ALGS[h] || 'unknown' }));
    if (type >= 1) { const salt = r.bytes(8, 'S2K salt'); kids.push(node('salt', 'bytes', toHex(salt))); }
    if (type === 3) {
      const c = r.u8('S2K count');
      const count = (16 + (c & 15)) << ((c >> 4) + 6);
      info.iterations = count;
      kids.push(node('count', 'coded', String(c), { note: count + ' bytes hashed' }));
      note += ', ' + HASH_ALGS[h] + ', ' + count + ' bytes hashed';
    } else note += ', ' + (HASH_ALGS[h] || 'unknown hash');
  } else if (type === 4) {
    const salt = r.bytes(16, 'Argon2 salt');
    const t = r.u8('Argon2 passes'), p = r.u8('Argon2 parallelism'), m = r.u8('Argon2 memory');
    kids.push(node('salt', 'bytes', toHex(salt)), node('passes (t)', 'uint8', String(t)), node('parallelism (p)', 'uint8', String(p)), node('memory exponent (m)', 'uint8', String(m), { note: Math.pow(2, m) + ' KiB' }));
    note += ', t=' + t + ', p=' + p + ', m=2^' + m + ' KiB';
    info.argon2 = { t, p, m };
  } else if (type === 101) {
    const h = r.u8('hash');
    const magic = latin1(r.bytes(3, 'GNU magic'));
    const mode = r.u8('GNU mode');
    note += ' (' + magic + ' ' + (mode === 1 ? 'gnu-dummy: secret key not present' : mode === 2 ? 'divert-to-card' : 'mode ' + mode) + ')';
    kids.push(node('hash', 'algorithm', String(h)), node('mode', 'uint8', String(mode)));
    if (mode === 2 && r.left()) { const n = r.u8('serial length'); kids.push(node('card serial', 'bytes', toHex(r.bytes(Math.min(n, r.left()), 'serial')))); }
    info.gnu = mode;
  }
  return { node: node('S2K', 'specifier', String(type), { raw: map(base + s, r.p - s), note, children: kids }), info };
}

// ---------------------------------------------------------------------------
// key material
// ---------------------------------------------------------------------------
function readOid(r) { const n = r.u8('OID length'); return toHex(r.bytes(n, 'curve OID')); }

/** Read algorithm-specific public key material. Returns { nodes, bits, curve, end } */
function readPubMaterial(r, algo, map, base) {
  const nodes = [];
  const mp = (name) => { const m = r.mpi(name); nodes.push(node(name, 'MPI', toHex(m.data), { raw: map(base + m.start, m.len), note: m.bits + ' bits' })); return m; };
  let bits = 0, curve = '';
  if (algo === 1 || algo === 2 || algo === 3) { const n = mp('n'); mp('e'); bits = bitsOf(n.data); }
  else if (algo === 16 || algo === 20) { const p = mp('p'); mp('g'); mp('y'); bits = bitsOf(p.data); }
  else if (algo === 17) { const p = mp('p'); mp('q'); mp('g'); mp('y'); bits = bitsOf(p.data); }
  else if (algo === 18 || algo === 19 || algo === 22) {
    const s = r.p;
    const oid = readOid(r);
    curve = CURVE_OIDS[oid] || 'unknown curve OID ' + oid;
    nodes.push(node('curve', 'OID', oid, { raw: map(base + s, r.p - s), note: curve }));
    mp('public point');
    bits = CURVE_BITS[curve] || 0;
    if (algo === 18) {
      const ks = r.p;
      const n = r.u8('KDF length');
      const kdf = r.bytes(n, 'KDF parameters');
      nodes.push(node('KDF parameters', 'bytes', toHex(kdf), { raw: map(base + ks, n + 1), note: kdf.length >= 3 ? 'hash ' + (HASH_ALGS[kdf[1]] || kdf[1]) + ', key wrap ' + (SYM_ALGS[kdf[2]] || kdf[2]) : '' }));
    }
  } else if (algo === 25 || algo === 26 || algo === 27 || algo === 28) {
    const len = { 25: 32, 26: 56, 27: 32, 28: 57 }[algo];
    const s = r.p;
    const k = r.bytes(len, 'native public key');
    nodes.push(node('public key', 'bytes', toHex(k), { raw: map(base + s, len) }));
    bits = { 25: 255, 26: 448, 27: 255, 28: 448 }[algo];
    curve = { 25: 'Curve25519', 26: 'Curve448', 27: 'Ed25519', 28: 'Ed448' }[algo];
  } else {
    throw new Error('unknown public-key algorithm ' + algo);
  }
  return { nodes, bits, curve };
}

function keyPacket(body, tag, map, base, ctx, res, kids) {
  const r = new R(body);
  const version = r.u8('key version');
  kids.push(node('version', 'uint8', String(version), { raw: map(base, 1), flag: version === 3 ? 'medium' : undefined, note: version === 3 ? 'deprecated v3 key' : version === 5 ? 'LibrePGP v5 key' : undefined }));
  const created = r.u32('creation time');
  kids.push(node('created', 'time', String(created), { raw: map(base + 1, 4), note: time(created) }));
  let days = 0;
  if (version === 3) { days = r.u16('validity days'); kids.push(node('validity', 'days', String(days), { note: days ? days + ' days' : 'never expires' })); }
  const algo = r.u8('public-key algorithm');
  kids.push(node('algorithm', 'uint8', String(algo), { raw: map(base + r.p - 1, 1), note: PUB_ALGS[algo] || 'unknown' }));
  let matLen = null;
  if (version === 5 || version === 6) { matLen = r.u32('key material length'); kids.push(node('key material length', 'uint32', String(matLen))); }
  const ms = r.p;
  const mat = readPubMaterial(r, algo, map, base);
  if (matLen !== null && r.p - ms !== matLen) res.warnings.push('Key material length field says ' + matLen + ' bytes, parsed ' + (r.p - ms) + '.');
  kids.push(node('key material', PUB_ALGS[algo] || 'material', undefined, { children: mat.nodes, note: (mat.bits ? mat.bits + ' bits' : '') + (mat.curve ? ' ' + mat.curve : '') }));
  const pubEnd = r.p;
  const pubBody = body.subarray(0, pubEnd);
  let fp, keyid;
  if (version === 4) {
    const h = new Uint8Array(3 + pubBody.length); h[0] = 0x99; h[1] = pubBody.length >> 8; h[2] = pubBody.length & 255; h.set(pubBody, 3);
    fp = toHex(sha1(h)).toUpperCase(); keyid = fp.slice(-16);
  } else if (version === 5 || version === 6) {
    const h = new Uint8Array(5 + pubBody.length); h[0] = version === 6 ? 0x9b : 0x9a; h[1] = pubBody.length >>> 24; h[2] = (pubBody.length >> 16) & 255; h[3] = (pubBody.length >> 8) & 255; h[4] = pubBody.length & 255; h.set(pubBody, 5);
    fp = toHex(sha256(h)).toUpperCase(); keyid = fp.slice(0, 16);
  } else if (version === 3 && (algo === 1 || algo === 2 || algo === 3)) {
    const n = mat.nodes[0].value, e = mat.nodes[1].value;
    const nb = Uint8Array.from(n.match(/../g).map((x) => parseInt(x, 16)));
    const eb = Uint8Array.from(e.match(/../g).map((x) => parseInt(x, 16)));
    const cat = new Uint8Array(nb.length + eb.length); cat.set(nb); cat.set(eb, nb.length);
    fp = toHex(md5(cat)).toUpperCase(); keyid = n.slice(-16).toUpperCase();
  }
  if (fp) {
    kids.push(node('fingerprint', 'derived', fp, { note: version === 4 ? 'v4 (SHA-1)' : version === 3 ? 'v3 (MD5)' : 'v' + version + ' (SHA-256)', help: version === 4 ? 'SHA-1 over 0x99 || length || key' : version === 3 ? 'MD5 of n || e' : 'SHA-256 over 0x' + (version === 6 ? '9B' : '9A') + ' || length || key' }));
    kids.push(node('key id', 'derived', keyid));
  }
  const isPrimary = tag === 5 || tag === 6;
  const key = { version, algo, bits: mat.bits, curve: mat.curve, created, fp, keyid, primary: isPrimary, secret: tag === 5 || tag === 7, uids: [], parent: isPrimary ? null : ctx.primary };
  if (isPrimary) ctx.primary = key;
  ctx.lastKey = key;
  ctx.keys.push(key);
  // weak parameters
  const label = (isPrimary ? 'primary key ' : 'subkey ') + (keyid || '');
  if ((algo === 1 || algo === 2 || algo === 3) && mat.bits < 2048) finding(res, mat.bits < 1024 ? 'high' : 'medium', 'Short RSA ' + (isPrimary ? 'primary key' : 'subkey'), mat.bits + ' bits (' + label + ').');
  if (algo === 17) finding(res, 'medium', 'DSA key', label + ' uses DSA (' + mat.bits + ' bits); deprecated in RFC 9580.');
  if (algo === 16 || algo === 20) finding(res, algo === 20 ? 'high' : 'low', 'Elgamal key', label + (algo === 20 ? ' uses sign-capable Elgamal (forbidden).' : ' uses Elgamal; deprecated in RFC 9580.'));
  if (version === 3) finding(res, 'medium', 'v3 key', label + ': v3 keys use MD5 fingerprints and are obsolete.');
  // secret part
  if (tag === 5 || tag === 7) {
    const ss = r.p;
    const usage = r.u8('S2K usage');
    const sk = [];
    let usageNote = { 0: 'not encrypted', 253: 'AEAD protected', 254: 'CFB, SHA-1 checksum', 255: 'CFB, two-octet checksum (malleable)' }[usage] || 'legacy: usage octet is the cipher (' + (SYM_ALGS[usage] || usage) + '), simple MD5 S2K';
    sk.push(node('S2K usage', 'uint8', String(usage), { raw: map(base + ss, 1), note: usageNote }));
    if (version === 6 && usage !== 0) { const c = r.u8('parameter count'); sk.push(node('parameter octet count', 'uint8', String(c))); }
    if (usage === 253 || usage === 254 || usage === 255) {
      const cipher = r.u8('cipher');
      sk.push(node('cipher', 'algorithm', String(cipher), { note: SYM_ALGS[cipher] || 'unknown' }));
      let aead = null;
      if (usage === 253) { aead = r.u8('AEAD mode'); sk.push(node('AEAD mode', 'algorithm', String(aead), { note: AEAD_ALGS[aead] || 'unknown' })); }
      if (version === 6) { const c = r.u8('S2K length'); sk.push(node('S2K length', 'uint8', String(c))); }
      const s2k = readS2K(r, map, base);
      sk.push(s2k.node);
      if (!(s2k.info.type === 101)) {
        const ivLen = usage === 253 ? (AEAD_IV[aead] || 16) : ({ 1: 8, 2: 8, 3: 8, 4: 8 }[cipher] || 16);
        if (r.left() >= ivLen) { const iv = r.bytes(ivLen, 'IV'); sk.push(node(usage === 253 ? 'nonce' : 'IV', 'bytes', toHex(iv))); }
      }
      if (s2k.info.type === 0 || s2k.info.type === 1) finding(res, 'medium', 'Weak S2K protecting ' + label, (s2k.info.type === 0 ? 'simple' : 'salted') + ' S2K without iteration.');
      if (s2k.info.iterations && s2k.info.iterations < 65536 * 16) finding(res, 'low', 'Low S2K iteration count on ' + label, s2k.info.iterations + ' bytes hashed.');
      if (usage === 255) finding(res, 'low', 'Secret key uses the malleable two-octet checksum', label + ' (S2K usage 255).');
      if ([1, 2, 3, 4].includes(cipher)) finding(res, 'low', 'Legacy cipher protecting ' + label, SYM_ALGS[cipher]);
      if (s2k.info.gnu === 1) sk.push(node('note', 'info', 'secret key material is not present (stub)'));
    } else if (usage !== 0) {
      const iv = r.bytes(Math.min(8, r.left()), 'IV');
      sk.push(node('IV', 'bytes', toHex(iv)));
      finding(res, 'medium', 'Legacy secret key protection on ' + label, 'S2K usage octet is a cipher id: key derived with simple MD5.');
    }
    const rest = r.left();
    sk.push(node(usage === 0 ? 'secret key material' : 'encrypted secret material', 'bytes', '(' + rest + ' bytes, not shown)', { raw: map(base + r.p, rest) }));
    if (usage === 0) {
      finding(res, 'high', 'Unencrypted secret key', label + ' is stored without a passphrase.');
    }
    r.p = r.end;
    kids.push(node('secret part', 'secret key', undefined, { raw: map(base + ss, body.length - ss), children: sk }));
  }
  return key;
}

// ---------------------------------------------------------------------------
// signatures
// ---------------------------------------------------------------------------
function readSubpackets(body, start, end, map, base, ctx, res, hashed, sigInfo) {
  const kids = [];
  let p = start;
  while (p < end) {
    const s = p;
    let len;
    const o = body[p];
    if (o < 192) { len = o; p += 1; }
    else if (o < 255) { if (p + 1 >= end) { res.warnings.push('Truncated subpacket length at offset ' + (base + p)); break; } len = ((o - 192) << 8) + body[p + 1] + 192; p += 2; }
    else { if (p + 4 >= end) { res.warnings.push('Truncated subpacket length at offset ' + (base + p)); break; } len = ((body[p + 1] << 24) >>> 0) + (body[p + 2] << 16) + (body[p + 3] << 8) + body[p + 4]; p += 5; }
    if (len < 1 || p + len > end) { res.warnings.push('Subpacket at offset ' + (base + s) + ' overruns its area (length ' + len + ').'); break; }
    const typeByte = body[p];
    const critical = !!(typeByte & 0x80);
    const type = typeByte & 0x7f;
    const d = body.subarray(p + 1, p + len);
    const u32 = (x = 0) => ((d[x] << 24) >>> 0) + (d[x + 1] << 16) + (d[x + 2] << 8) + d[x + 3];
    let value = toHex(d);
    let note = '';
    const children = [];
    try {
      switch (type) {
        case 2: value = String(u32()); note = time(u32()); sigInfo.created = u32(); break;
        case 3: value = String(u32()); note = u32() ? 'expires ' + Math.round(u32() / 86400 * 10) / 10 + ' days after creation' : 'never'; sigInfo.sigExpires = u32(); break;
        case 9: value = String(u32()); note = u32() ? 'key expires ' + Math.round(u32() / 86400 * 10) / 10 + ' days after key creation' : 'never'; sigInfo.keyExpires = u32(); break;
        case 4: case 7: case 25: value = d[0] ? 'yes' : 'no'; break;
        case 5: value = 'level ' + d[0] + ', amount ' + d[1]; break;
        case 6: case 24: case 26: case 28: value = utf8(d.subarray(0, type === 6 && d[d.length - 1] === 0 ? d.length - 1 : d.length)); break;
        case 11: value = list(d, SYM_ALGS); break;
        case 21: value = list(d, HASH_ALGS); break;
        case 22: value = list(d, COMP_ALGS); break;
        case 34: value = list(d, AEAD_ALGS); break;
        case 39: value = Array.from({ length: d.length >> 1 }, (_, i) => (SYM_ALGS[d[2 * i]] || d[2 * i]) + '/' + (AEAD_ALGS[d[2 * i + 1]] || d[2 * i + 1])).join(', '); break;
        case 23: value = '0x' + value; note = d[0] & 0x80 ? 'no-modify' : ''; break;
        case 27: value = '0x' + value; note = flagsText(d[0] || 0, KEY_FLAGS) + (d[1] ? ', ' + flagsText(d[1], KEY_FLAGS2) : ''); sigInfo.keyFlags = note; break;
        case 30: value = '0x' + value; note = flagsText(d[0] || 0, FEATURES); break;
        case 16: value = toHex(d).toUpperCase(); sigInfo.issuer = value; break;
        case 33: case 35: value = toHex(d.subarray(1)).toUpperCase(); note = 'v' + d[0] + ' key'; if (type === 33) sigInfo.issuerFp = value; break;
        case 12: value = 'class 0x' + d[0].toString(16) + ', ' + (PUB_ALGS[d[1]] || d[1]) + ', ' + toHex(d.subarray(2)).toUpperCase(); break;
        case 29: value = d[0] + ': ' + (REVOCATION[d[0]] || 'unknown'); if (d.length > 1) children.push(node('reason text', 'string', utf8(d.subarray(1)))); sigInfo.revReason = REVOCATION[d[0]] || String(d[0]); break;
        case 20: {
          const flags = u32();
          const nl = (d[4] << 8) | d[5], vl = (d[6] << 8) | d[7];
          const name = utf8(d.subarray(8, 8 + nl));
          const val = d.subarray(8 + nl, 8 + nl + vl);
          value = name + ' = ' + (flags & 0x80000000 ? utf8(val) : toHex(val));
          note = flags & 0x80000000 ? 'human-readable' : 'binary value';
          break;
        }
        case 31: value = (PUB_ALGS[d[0]] || d[0]) + ', ' + (HASH_ALGS[d[1]] || d[1]) + ', ' + toHex(d.subarray(2)); break;
        case 32: {
          const sub = [];
          parseSignature(d, (o2, l2) => map(base + p + 1 + o2, l2), 0, ctx, res, sub, true);
          value = undefined;
          note = 'nested signature (' + d.length + ' bytes)';
          children.push(...sub);
          break;
        }
        case 37: value = Math.floor(d.length / 32) + ' digests'; break;
        case 38: value = d.length + ' bytes (key block, first octet ' + d[0] + ')'; break;
        default: break;
      }
    } catch (e) { note = 'malformed: ' + e.message; }
    const label = (SUBPACKETS[type] || 'Unknown subpacket ' + type);
    const nd = node(label, 'subpacket ' + type, value, { raw: map(base + s, p + len - s), note: [note, critical ? 'critical' : ''].filter(Boolean).join('; ') || undefined, children: children.length ? children : undefined });
    if (critical && !SUBPACKETS[type]) { nd.flag = 'medium'; finding(res, 'medium', 'Unknown critical subpacket ' + type, 'Implementations must reject the signature.'); }
    if (!hashed && [2, 3, 9, 27, 25, 11, 21, 22].includes(type)) { nd.flag = 'medium'; finding(res, 'medium', label + ' in the unhashed area', 'Not covered by the signature; can be altered by anyone.'); }
    kids.push(nd);
    p += len;
  }
  return kids;
}

function readSigMaterial(r, algo, map, base, sigVersion) {
  const nodes = [];
  const mp = (name) => { const m = r.mpi(name); nodes.push(node(name, 'MPI', toHex(m.data), { raw: map(base + m.start, m.len), note: m.bits + ' bits' })); };
  if (algo === 1 || algo === 3 || algo === 2) mp('RSA signature');
  else if (algo === 17 || algo === 19 || algo === 22) { mp('r'); mp('s'); }
  else if (algo === 27 || algo === 28) { const n = algo === 27 ? 64 : 114; const s = r.p; nodes.push(node('signature', 'bytes', toHex(r.bytes(n, 'native signature')), { raw: map(base + s, n) })); }
  else if (algo === 16 || algo === 20) { mp('r'); mp('s'); }
  else if (r.left()) nodes.push(node('signature material', 'bytes', toHex(r.bytes(r.left(), 'signature'))));
  return nodes;
}

function parseSignature(body, map, base, ctx, res, kids, nested) {
  const r = new R(body);
  const version = r.u8('signature version');
  kids.push(node('version', 'uint8', String(version), { raw: map(base, 1) }));
  const info = { version };
  if (version === 3 || version === 2) {
    r.u8('hashed length (5)');
    info.type = r.u8('signature type');
    info.created = r.u32('creation time');
    info.issuer = toHex(r.bytes(8, 'issuer key id')).toUpperCase();
    info.pub = r.u8('public-key algorithm');
    info.hash = r.u8('hash algorithm');
    kids.push(node('type', 'uint8', '0x' + info.type.toString(16).padStart(2, '0'), { note: SIG_TYPES[info.type] || 'unknown' }));
    kids.push(node('created', 'time', String(info.created), { note: time(info.created) }));
    kids.push(node('issuer key id', 'key id', info.issuer));
    kids.push(node('public-key algorithm', 'uint8', String(info.pub), { note: PUB_ALGS[info.pub] }));
    kids.push(node('hash algorithm', 'uint8', String(info.hash), { note: HASH_ALGS[info.hash] }));
    finding(res, 'low', 'v3 signature', 'Obsolete signature format.');
  } else if (version === 4 || version === 5 || version === 6) {
    info.type = r.u8('signature type');
    info.pub = r.u8('public-key algorithm');
    info.hash = r.u8('hash algorithm');
    kids.push(node('type', 'uint8', '0x' + info.type.toString(16).padStart(2, '0'), { raw: map(base + 1, 1), note: SIG_TYPES[info.type] || 'unknown' }));
    kids.push(node('public-key algorithm', 'uint8', String(info.pub), { raw: map(base + 2, 1), note: PUB_ALGS[info.pub] || 'unknown' }));
    kids.push(node('hash algorithm', 'uint8', String(info.hash), { raw: map(base + 3, 1), note: HASH_ALGS[info.hash] || 'unknown' }));
    const hl = version === 6 ? r.u32('hashed area length') : r.u16('hashed area length');
    const hs = r.p;
    r.need(hl, 'hashed subpacket area');
    const hk = readSubpackets(body, hs, hs + hl, map, base, ctx, res, true, info);
    kids.push(node('hashed subpackets', 'area', undefined, { raw: map(base + hs, hl), note: hk.length + ' subpackets, ' + hl + ' bytes', children: hk }));
    r.p = hs + hl;
    const ul = version === 6 ? r.u32('unhashed area length') : r.u16('unhashed area length');
    const us = r.p;
    r.need(ul, 'unhashed subpacket area');
    const uk = readSubpackets(body, us, us + ul, map, base, ctx, res, false, info);
    kids.push(node('unhashed subpackets', 'area', undefined, { raw: map(base + us, ul), note: uk.length + ' subpackets, ' + ul + ' bytes', children: uk }));
    r.p = us + ul;
  } else {
    kids.push(node('body', 'bytes', toHex(body.subarray(1)), { note: 'unknown signature version' }));
    return info;
  }
  const l16 = r.u16('hash left 16 bits');
  kids.push(node('hash left 16 bits', 'bytes', l16.toString(16).padStart(4, '0'), { raw: map(base + r.p - 2, 2) }));
  if (version === 6) {
    const sl = r.u8('salt length');
    const salt = r.bytes(sl, 'salt');
    kids.push(node('salt', 'bytes', toHex(salt), { raw: map(base + r.p - sl, sl), note: sl + ' bytes' }));
  }
  const mat = readSigMaterial(r, info.pub, map, base, version);
  kids.push(node('signature material', PUB_ALGS[info.pub] || 'material', undefined, { children: mat }));
  if (r.left() > 0) res.warnings.push(r.left() + ' trailing bytes in a signature packet.');
  // findings
  if (!nested) {
    if (info.hash === 1) finding(res, 'high', 'MD5 signature', (SIG_TYPES[info.type] || 'signature') + ' by ' + (info.issuerFp || info.issuer || '?') + '.');
    else if (info.hash === 2 && info.type >= 0x10 && info.type <= 0x13) finding(res, 'medium', 'SHA-1 certification', 'User ID certification by ' + (info.issuerFp || info.issuer || '?') + ' uses SHA-1 (collision-prone).');
    else if (info.hash === 2) finding(res, 'low', 'SHA-1 signature', (SIG_TYPES[info.type] || 'signature') + ' uses SHA-1.');
    if (info.type === 0x20 || info.type === 0x28 || info.type === 0x30) finding(res, info.type === 0x20 ? 'high' : 'medium', SIG_TYPES[info.type] + ' present', 'Reason: ' + (info.revReason || 'not given') + '; created ' + time(info.created) + '.');
    if (info.sigExpires && info.created && info.created + info.sigExpires < ctx.now) finding(res, 'low', 'Expired signature', (SIG_TYPES[info.type] || 'signature') + ' expired ' + time(info.created + info.sigExpires) + '.');
    if (info.keyExpires && ctx.lastKey && [0x13, 0x10, 0x11, 0x12, 0x18, 0x1f].includes(info.type)) {
      const k = info.type === 0x18 ? ctx.lastKey : ctx.primary || ctx.lastKey;
      const exp = k.created + info.keyExpires;
      k.expires = exp;
      if (exp < ctx.now) finding(res, 'medium', 'Key expired', (k.primary ? 'Primary key ' : 'Subkey ') + k.keyid + ' expired ' + time(exp) + '.');
    }
  }
  if (info.type === 0x18 && ctx.lastKey && info.keyFlags) ctx.lastKey.flags = info.keyFlags;
  if ((info.type >= 0x10 && info.type <= 0x13 || info.type === 0x1f) && ctx.primary && info.keyFlags && !ctx.primary.flags) ctx.primary.flags = info.keyFlags;
  ctx.sigs.push(info);
  return info;
}

// ---------------------------------------------------------------------------
// packet loop
// ---------------------------------------------------------------------------
function readHeader(b, p, end) {
  const h = { start: p };
  const c = b[p];
  if (!(c & 0x80)) return { error: 'byte 0x' + c.toString(16).padStart(2, '0') + ' at offset ' + p + ' is not a packet header (bit 7 clear)' };
  if (c & 0x40) {
    h.format = 'new';
    h.tag = c & 0x3f;
    let q = p + 1;
    const chunks = [];
    for (;;) {
      if (q >= end) return { error: 'truncated length at offset ' + q };
      const o = b[q];
      if (o < 192) { chunks.push([q + 1, o]); q += 1 + o; break; }
      if (o < 224) { if (q + 1 >= end) return { error: 'truncated length at offset ' + q }; const l = ((o - 192) << 8) + b[q + 1] + 192; chunks.push([q + 2, l]); q += 2 + l; break; }
      if (o === 255) { if (q + 4 >= end) return { error: 'truncated length at offset ' + q }; const l = ((b[q + 1] << 24) >>> 0) + (b[q + 2] << 16) + (b[q + 3] << 8) + b[q + 4]; chunks.push([q + 5, l]); q += 5 + l; break; }
      const l = 1 << (o & 0x1f);
      chunks.push([q + 1, l]);
      h.partial = (h.partial || 0) + 1;
      q += 1 + l;
    }
    h.chunks = chunks;
    h.end = q;
    h.hlen = chunks[0][0] - p;
  } else {
    h.format = 'old';
    h.tag = (c >> 2) & 0x0f;
    const lt = c & 3;
    if (lt === 3) { h.chunks = [[p + 1, end - p - 1]]; h.end = end; h.hlen = 1; h.indeterminate = true; }
    else {
      const n = [1, 2, 4][lt];
      if (p + n >= end + 0 && p + n > end - 1) return { error: 'truncated length at offset ' + (p + 1) };
      let l = 0;
      for (let i = 0; i < n; i++) l = l * 256 + b[p + 1 + i];
      h.chunks = [[p + 1 + n, l]];
      h.end = p + 1 + n + l;
      h.hlen = 1 + n;
    }
  }
  h.len = h.chunks.reduce((a, c) => a + c[1], 0);
  if (h.end > end) { h.truncated = h.end - end; }
  return h;
}

function bodyOf(b, h, end) {
  if (h.chunks.length === 1) { const [s, l] = h.chunks[0]; return b.subarray(s, Math.min(end, s + l)); }
  const out = new Uint8Array(h.len);
  let o = 0;
  for (const [s, l] of h.chunks) { const part = b.subarray(Math.min(s, end), Math.min(end, s + l)); out.set(part, o); o += part.length; }
  return out.subarray(0, o);
}

/**
 * Dump a packet sequence. opts: { base (offset of bytes in the input, or null when not
 * addressable), depth, ctx, maxDecompress }
 * Returns array of nodes.
 */
export function dumpPackets(bytes, res, opts = {}) {
  const ctx = opts.ctx || { keys: [], sigs: [], primary: null, lastKey: null, now: opts.now || Math.floor(Date.now() / 1000), counts: {}, literal: [], budget: budgetOf(opts) };
  const addressable = opts.base !== null && opts.base !== undefined;
  const base0 = addressable ? opts.base : 0;
  const depth = opts.depth || 0;
  const out = [];
  let p = 0;
  const end = bytes.length;
  let idx = 0;
  while (p < end) {
    const h = readHeader(bytes, p, end);
    if (h.error) { res.warnings.push('Packet ' + idx + ': ' + h.error + '; dump stops here.'); out.push(node('unparsed tail', 'bytes', (end - p) + ' bytes', { raw: addressable ? rng(base0 + p, end - p) : undefined, flag: 'medium' })); break; }
    const body = bodyOf(bytes, h, end);
    const contiguous = h.chunks.length === 1;
    const bodyStart = h.chunks[0][0];
    // raw ranges inside the body are only exact for single-chunk bodies
    const map = addressable && contiguous ? (o, l) => rng(base0 + o, l) : () => undefined;
    const bmap = contiguous ? bodyStart : 0;
    const name = TAGS[h.tag] || 'Unknown tag ' + h.tag;
    ctx.counts[h.tag] = (ctx.counts[h.tag] || 0) + 1;
    (ctx.seq = ctx.seq || []).push(h.tag);
    const kids = [];
    kids.push(node('header', h.format + ' format', '0x' + bytes[p].toString(16).padStart(2, '0'), { raw: addressable ? rng(base0 + p, h.hlen) : undefined, note: 'tag ' + h.tag + ', ' + (h.indeterminate ? 'indeterminate length' : h.len + ' bytes body') + (h.partial ? ', ' + (h.partial + 1) + ' partial chunks' : '') }));
    let note = '';
    try {
      if (h.truncated) res.warnings.push(name + ' packet at offset ' + (base0 + p) + ' is truncated: ' + h.truncated + ' bytes missing.');
      switch (h.tag) {
        case 5: case 6: case 7: case 14: {
          const k = keyPacket(body, h.tag, map, bmap, ctx, res, kids);
          note = (PUB_ALGS[k.algo] || 'algo ' + k.algo) + (k.bits ? ' ' + k.bits + ' bits' : '') + (k.curve ? ' ' + k.curve : '') + ', v' + k.version + (k.keyid ? ', key id ' + k.keyid : '') + ', created ' + time(k.created);
          break;
        }
        case 2: {
          const info = parseSignature(body, map, bmap, ctx, res, kids, false);
          note = 'v' + info.version + ' ' + (SIG_TYPES[info.type] || 'type ' + info.type) + ', ' + (PUB_ALGS[info.pub] || info.pub) + '/' + (HASH_ALGS[info.hash] || info.hash) + (info.issuerFp ? ', issuer ' + info.issuerFp : info.issuer ? ', issuer ' + info.issuer : '') + (info.created ? ', ' + time(info.created) : '');
          break;
        }
        case 13: {
          const u = utf8(body);
          kids.push(node('user id', 'string', u, { raw: map(bmap, body.length), note: ctx.primary && ctx.primary.keyid ? 'of key ' + ctx.primary.keyid : undefined }));
          if (ctx.primary) ctx.primary.uids.push(u); else (ctx.orphanUids = ctx.orphanUids || []).push(u);
          note = '"' + u + '"';
          break;
        }
        case 17: {
          const r = new R(body);
          while (r.left() > 0) {
            const s = r.p;
            const o = r.u8('length');
            const len = o < 192 ? o : o < 255 ? ((o - 192) << 8) + r.u8() + 192 : r.u32();
            const t = r.u8('attribute type');
            const d = r.bytes(len - 1, 'attribute');
            if (t === 1 && d.length > 16) {
              const img = d.subarray(16);
              kids.push(node('image attribute', 'JPEG', img.length + ' bytes', { raw: map(bmap + s, r.p - s), note: 'encoding ' + d[3] }));
              res.embedded.push({ label: 'user attribute image', bytes: img, hint: 'auto' });
            } else kids.push(node('attribute ' + t, 'bytes', toHex(d), { raw: map(bmap + s, r.p - s) }));
          }
          note = 'photo / attribute';
          break;
        }
        case 1: {
          const r = new R(body);
          const v = r.u8('version');
          kids.push(node('version', 'uint8', String(v), { raw: map(bmap, 1) }));
          let target = '';
          if (v === 3) { target = toHex(r.bytes(8, 'key id')).toUpperCase(); kids.push(node('recipient key id', 'key id', target, { note: /^0+$/.test(target) ? 'wildcard (anonymous recipient)' : undefined })); }
          else if (v === 6) { const n = r.u8('key info length'); if (n) { const kv = r.u8('key version'); target = toHex(r.bytes(n - 1, 'fingerprint')).toUpperCase(); kids.push(node('recipient fingerprint', 'v' + kv, target)); } else kids.push(node('recipient', 'anonymous', 'wildcard')); }
          const a = r.u8('algorithm');
          kids.push(node('algorithm', 'uint8', String(a), { note: PUB_ALGS[a] || 'unknown' }));
          kids.push(node('encrypted session key', 'bytes', r.left() + ' bytes', { raw: map(bmap + r.p, r.left()) }));
          r.p = r.end;
          note = 'v' + v + ' to ' + (target || 'anonymous') + ' (' + (PUB_ALGS[a] || a) + ')';
          break;
        }
        case 3: {
          const r = new R(body);
          const v = r.u8('version');
          kids.push(node('version', 'uint8', String(v)));
          if (v === 6) kids.push(node('field count', 'uint8', String(r.u8())));
          const c = r.u8('cipher');
          kids.push(node('cipher', 'algorithm', String(c), { note: SYM_ALGS[c] || 'unknown' }));
          let aead = null;
          if (v === 5 || v === 6) { aead = r.u8('AEAD'); kids.push(node('AEAD mode', 'algorithm', String(aead), { note: AEAD_ALGS[aead] || 'unknown' })); }
          if (v === 6) kids.push(node('S2K length', 'uint8', String(r.u8())));
          const s2k = readS2K(r, map, bmap);
          kids.push(s2k.node);
          if (aead) { const n = AEAD_IV[aead] || 16; kids.push(node('nonce', 'bytes', toHex(r.bytes(n, 'nonce')))); }
          if (r.left()) kids.push(node(aead ? 'encrypted session key + tag' : 'encrypted session key', 'bytes', toHex(r.bytes(r.left(), 'key'))));
          else kids.push(node('session key', 'derived', 'S2K output is the session key'));
          note = 'v' + v + ', ' + (SYM_ALGS[c] || c) + ', ' + s2k.node.note;
          if (s2k.info.type === 0 || s2k.info.type === 1) finding(res, 'medium', 'Weak S2K in password-encrypted message', s2k.node.note);
          break;
        }
        case 4: {
          const r = new R(body);
          const v = r.u8('version');
          const t = r.u8('type'), hsh = r.u8('hash'), pa = r.u8('pubalgo');
          kids.push(node('version', 'uint8', String(v)), node('type', 'uint8', '0x' + t.toString(16).padStart(2, '0'), { note: SIG_TYPES[t] }), node('hash', 'uint8', String(hsh), { note: HASH_ALGS[hsh] }), node('public-key algorithm', 'uint8', String(pa), { note: PUB_ALGS[pa] }));
          let who = '';
          if (v === 3) { who = toHex(r.bytes(8, 'key id')).toUpperCase(); kids.push(node('key id', 'key id', who)); }
          else if (v === 6) { const sl = r.u8('salt length'); kids.push(node('salt', 'bytes', toHex(r.bytes(sl, 'salt')))); who = toHex(r.bytes(32, 'fingerprint')).toUpperCase(); kids.push(node('fingerprint', 'v6', who)); }
          const nested = r.u8('nested');
          kids.push(node('nested', 'uint8', String(nested), { note: nested ? 'last one-pass signature' : 'another one-pass signature follows' }));
          note = (SIG_TYPES[t] || t) + ' by ' + who;
          break;
        }
        case 8: {
          const algo = body[0];
          kids.push(node('algorithm', 'uint8', String(algo), { raw: map(bmap, 1), note: COMP_ALGS[algo] || 'unknown' }));
          const data = body.subarray(1);
          let inner = null;
          let err = '';
          let capped = false;
          if (algo === 0) inner = data;
          else if (algo === 1 || algo === 2) {
            const r = inflateLimited(data, algo === 1 ? 'deflate' : 'zlib', ctx.budget, 'OpenPGP compressed packet (' + COMP_ALGS[algo] + ')');
            if (r.bytes.length) inner = r.bytes;
            capped = r.limited;
            if (r.error && !r.limited) { if (inner) res.warnings.push('Compressed packet: stream ended early (' + r.error + '); showing the ' + inner.length + ' bytes decoded.'); else err = 'decompression failed: ' + r.error; }
          } else err = algo === 3 ? 'BZip2 is not decompressed by this viewer' : 'unknown algorithm';
          note = COMP_ALGS[algo] + ', ' + data.length + ' bytes' + (inner ? ' -> ' + inner.length + ' bytes' + (capped ? ' (stopped at limit)' : '') : '');
          if (inner && depth < 16) {
            const sub = dumpPackets(inner, res, { base: null, depth: depth + 1, ctx });
            kids.push(node('decompressed packets', 'packets', undefined, { note: inner.length + ' bytes decompressed', help: 'Byte offsets inside refer to the decompressed data.', children: sub }));
          } else if (err) { kids.push(node('compressed data', 'bytes', data.length + ' bytes', { note: err, raw: map(bmap + 1, data.length) })); res.warnings.push(err + '.'); res.embedded.push({ label: 'compressed data (' + COMP_ALGS[algo] + ')', bytes: data, hint: 'auto' }); }
          break;
        }
        case 9:
          kids.push(node('ciphertext', 'bytes', body.length + ' bytes', { raw: map(bmap, body.length) }));
          finding(res, 'high', 'Encrypted data without integrity protection', 'Symmetrically Encrypted Data packet (tag 9) is malleable (EFAIL-style attacks).');
          note = body.length + ' bytes';
          break;
        case 18: {
          const v = body[0];
          kids.push(node('version', 'uint8', String(v), { raw: map(bmap, 1), note: v === 1 ? 'CFB with MDC' : v === 2 ? 'AEAD chunks' : 'unknown' }));
          if (v === 2 && body.length >= 36) {
            const c = body[1], a = body[2], cs = body[3];
            kids.push(node('cipher', 'algorithm', String(c), { note: SYM_ALGS[c] }), node('AEAD mode', 'algorithm', String(a), { note: AEAD_ALGS[a] }), node('chunk size', 'coded', String(cs), { note: Math.pow(2, cs + 6) + ' bytes' }), node('salt', 'bytes', toHex(body.subarray(4, 36))));
            kids.push(node('encrypted chunks', 'bytes', (body.length - 36) + ' bytes', { raw: map(bmap + 36, body.length - 36) }));
            note = 'v2, ' + SYM_ALGS[c] + '/' + AEAD_ALGS[a] + ', ' + (body.length - 36) + ' bytes';
          } else {
            kids.push(node('ciphertext', 'bytes', (body.length - 1) + ' bytes', { raw: map(bmap + 1, body.length - 1) }));
            note = 'v' + v + ', ' + (body.length - 1) + ' bytes';
          }
          break;
        }
        case 20: {
          const v = body[0], c = body[1], a = body[2], cs = body[3];
          const ivn = AEAD_IV[a] || 16;
          kids.push(node('version', 'uint8', String(v)), node('cipher', 'algorithm', String(c), { note: SYM_ALGS[c] }), node('AEAD mode', 'algorithm', String(a), { note: AEAD_ALGS[a] }), node('chunk size', 'coded', String(cs), { note: Math.pow(2, cs + 6) + ' bytes' }), node('IV', 'bytes', toHex(body.subarray(4, 4 + ivn))));
          kids.push(node('encrypted chunks', 'bytes', Math.max(0, body.length - 4 - ivn) + ' bytes'));
          note = SYM_ALGS[c] + '/' + AEAD_ALGS[a];
          break;
        }
        case 11: {
          const r = new R(body);
          const fmt = r.u8('format');
          const fl = r.u8('filename length');
          const fname = utf8(r.bytes(fl, 'filename'));
          const date = r.u32('date');
          const data = body.subarray(r.p);
          const fmtName = { 0x62: 'binary', 0x74: 'text', 0x75: 'UTF-8 text', 0x6d: 'MIME (LibrePGP)', 0x6c: 'local (obsolete)', 0x31: 'local (obsolete)' }[fmt] || 'unknown';
          kids.push(node('format', 'char', String.fromCharCode(fmt), { raw: map(bmap, 1), note: fmtName }), node('filename', 'string', fname || '(none)', { note: fname === '_CONSOLE' ? 'for your eyes only' : undefined }), node('date', 'time', String(date), { note: time(date) }));
          const text = data.length <= 1048576 && isMostlyText(data) ? utf8(data) : null;
          kids.push(node('data', text != null ? 'text' : 'bytes', text != null ? text : data.length + ' bytes', { raw: map(bmap + r.p, data.length), note: data.length + ' bytes' }));
          res.embedded.push({ label: 'literal data' + (fname ? ' ' + fname : ''), bytes: data, hint: 'auto' });
          ctx.literal.push({ fname, size: data.length });
          note = fmtName + (fname ? ', "' + fname + '"' : '') + ', ' + data.length + ' bytes';
          break;
        }
        case 10: { const t = latin1(body); kids.push(node('marker', 'string', t, { note: t === 'PGP' ? 'valid marker' : 'unexpected content' })); note = t; break; }
        case 19: kids.push(node('SHA-1 hash', 'bytes', toHex(body), { raw: map(bmap, body.length) })); break;
        case 12: kids.push(node('trust data', 'bytes', toHex(body))); break;
        case 21: kids.push(node('padding', 'bytes', body.length + ' bytes')); note = body.length + ' bytes'; break;
        default: kids.push(node('body', 'bytes', toHex(body), { raw: map(bmap, body.length) }));
      }
    } catch (e) {
      res.warnings.push(name + ' packet at offset ' + (base0 + p) + ': ' + e.message + ' (partial decode shown).');
      kids.push(node('error', 'parse error', e.message, { flag: 'medium' }));
    }
    out.push(node('[' + idx + '] ' + name, 'tag ' + h.tag, undefined, { raw: addressable ? rng(base0 + p, Math.min(h.end, end) - p) : undefined, note: note || undefined, children: kids }));
    idx++;
    if (h.end <= p) break;
    p = h.end;
  }
  if (!opts.ctx) out.ctx = ctx;
  return out;
}

function describeMessage(res, ctx) {
  const c = ctx.counts;
  let kind = 'OpenPGP data';
  if (c[5]) kind = 'OpenPGP secret key';
  else if (c[6]) kind = 'OpenPGP public key';
  else if (c[1] || c[3]) kind = 'OpenPGP encrypted message';
  else if (c[4] || (c[2] && c[11])) kind = 'OpenPGP signed message';
  else if (c[2] && !c[11]) kind = 'OpenPGP signature';
  else if (c[8] || c[11]) kind = 'OpenPGP message';
  if (!res.format || res.format === 'OpenPGP') res.format = kind;
  // packet sequence in stream order, consecutive repeats folded ("Signature x2")
  const runs = [];
  for (const t of ctx.seq || []) { const last = runs[runs.length - 1]; if (last && last.t === t) last.n++; else runs.push({ t, n: 1 }); }
  sum(res, 'Packets', runs.map((r) => (TAGS[r.t] || 'tag ' + r.t) + (r.n > 1 ? ' x' + r.n : '')).join(', '));
  const prims = ctx.keys.filter((k) => k.primary);
  const keyLine = (pk) => (PUB_ALGS[pk.algo] || pk.algo) + (pk.bits ? ' ' + pk.bits + ' bits' : '') + (pk.curve ? ' ' + pk.curve : '') + ', v' + pk.version;
  const subLine = (k) => k.keyid + ' ' + (PUB_ALGS[k.algo] || k.algo) + (k.bits ? ' ' + k.bits : '') + (k.flags ? ' [' + k.flags + ']' : '');
  if (prims.length === 1) {
    const pk = prims[0];
    sum(res, 'Primary key', keyLine(pk));
    sum(res, 'Fingerprint', pk.fp);
    sum(res, 'Key id', pk.keyid);
    sum(res, 'Created', time(pk.created));
    if (pk.expires) sum(res, 'Expires', time(pk.expires) + (pk.expires < ctx.now ? ' (expired)' : ''));
    if (pk.flags) sum(res, 'Usage', pk.flags);
    const subs = ctx.keys.filter((k) => !k.primary);
    if (subs.length) sum(res, 'Subkeys', subs.map(subLine).join('; '));
    if (pk.uids.length) sum(res, 'User IDs', pk.uids.join('; '));
  } else if (prims.length > 1) {
    sum(res, 'Primary keys', String(prims.length));
    prims.forEach((pk, i) => {
      const subs = ctx.keys.filter((k) => !k.primary && k.parent === pk);
      sum(res, 'Key ' + (i + 1), pk.fp + ' (' + keyLine(pk) + ')' + (pk.uids.length ? ' ' + pk.uids.join('; ') : '') + (subs.length ? ', subkeys ' + subs.map((k) => k.keyid).join(', ') : ''));
    });
  } else {
    const subs = ctx.keys.filter((k) => !k.primary);
    if (subs.length) sum(res, 'Subkeys', subs.map(subLine).join('; '));
  }
  if (ctx.orphanUids && ctx.orphanUids.length) sum(res, 'User IDs', ctx.orphanUids.join('; '));
  const docSigs = ctx.sigs.filter((s) => s.type === 0 || s.type === 1 || s.type === 2);
  if (docSigs.length) sum(res, 'Signed by', docSigs.map((s) => (s.issuerFp || s.issuer || '?') + ' (' + (HASH_ALGS[s.hash] || s.hash) + ', ' + time(s.created) + ')').join('; '));
}

function parseInput(bytes, text, opts) {
  const res = result('OpenPGP');
  const ctx = { keys: [], sigs: [], primary: null, lastKey: null, now: opts.now !== undefined ? opts.now : Math.floor(Date.now() / 1000), counts: {}, literal: [], budget: budgetOf(opts) };
  if (text != null && /-----BEGIN PGP /.test(text)) {
    const blocks = parseArmor(text);
    const off = /^[\x00-\x7f]*$/.test(text) ? (i) => i : (() => { const enc = (i) => TE.encode(text.slice(0, i)).length; return enc; })();
    blocks.forEach((b, i) => {
      const label = blocks.length > 1 ? 'armor block ' + (i + 1) : 'armor';
      if (b.type === 'SIGNED MESSAGE') {
        res.format = 'OpenPGP cleartext signed message';
        res.tree.children.push(node(label, 'cleartext signed message', undefined, { raw: rng(off(b.start), off(b.end) - off(b.start)), children: [
          node('Hash header', 'header', b.headers.Hash || '(absent: MD5 implied by RFC 4880)'),
          node('signed text', 'text', b.cleartext, { raw: rng(off(b.bodyStart), off(b.end) - off(b.bodyStart)), note: b.dashEscaped ? 'dash-escaped lines removed' : undefined }),
        ] }));
        res.embedded.push({ label: 'signed text', text: b.cleartext, hint: 'auto' });
        return;
      }
      const kids = [];
      for (const [k, v] of Object.entries(b.headers)) {
        kids.push(node(k, 'armor header', v));
        if (/^(Version|Comment)$/.test(k)) finding(res, 'info', 'Armor ' + k + ' header', v);
      }
      const crcNote = b.crcGiven === null ? 'absent (optional in RFC 9580)' : b.crcOk ? 'valid' : 'MISMATCH: given ' + b.crcGiven.toString(16).padStart(6, '0') + ', computed ' + b.crcCalc.toString(16).padStart(6, '0');
      kids.push(node('CRC24', 'checksum', b.crcGiven === null ? '(none)' : b.crcGiven.toString(16).padStart(6, '0'), { note: crcNote, flag: b.crcOk === false ? 'high' : undefined }));
      if (b.crcOk === false) finding(res, 'high', 'Armor checksum mismatch', 'The armored data was altered or damaged (' + crcNote + ').');
      if (!b.closed) res.warnings.push('Armor block "' + b.type + '" has no END line.');
      if (!b.bytes) { res.warnings.push('Armor body is not valid base64.'); return; }
      sum(res, 'Armor', 'PGP ' + b.type + ', CRC24 ' + crcNote);
      const pk = dumpPackets(b.bytes, res, { base: null, ctx });
      kids.push(node('packets', 'packets', undefined, { note: b.bytes.length + ' bytes decoded', help: 'Byte offsets inside refer to the base64-decoded data.', children: pk }));
      res.tree.children.push(node(label, 'PGP ' + b.type, undefined, { raw: rng(off(b.start), off(b.end) - off(b.start)), children: kids }));
      res.embedded.push({ label: 'binary of ' + label, bytes: b.bytes, hint: 'openpgp' });
    });
    if (!blocks.length) res.warnings.push('No complete PGP armor block found.');
  } else {
    const pk = dumpPackets(bytes, res, { base: 0, ctx });
    res.tree.children.push(...pk);
  }
  describeMessage(res, ctx);
  res.ok = Object.keys(ctx.counts).length > 0;
  return res;
}

// Body sanity per packet tag (first body byte): version numbers, algorithm ids, formats.
function plausibleBody(b, h) {
  const p = h.chunks[0][0];
  if (h.len < 1 || p >= b.length) return false;
  const v = b[p];
  switch (h.tag) {
    case 1: return v === 3 || v === 6;                         // PKESK version
    case 2: {                                                  // signature: version, type, algorithms
      if (!(v >= 3 && v <= 6) || h.len < 10) return false;
      const o = v === 3 ? p + 2 : p + 1;
      if (v === 3 && h.len < 19) return false;
      return SIG_TYPES[b[o]] !== undefined && PUB_ALGS[b[o + (v === 3 ? 13 : 1)]] !== undefined && HASH_ALGS[b[o + (v === 3 ? 14 : 2)]] !== undefined;
    }
    case 3: return (v === 4 || v === 5 || v === 6) && h.len >= 4; // SKESK version
    case 4: return v === 3 || v === 6;                         // one-pass signature
    case 5: case 6: case 7: case 14:                           // key packets: version, creation time, algorithm
      if (!(v >= 2 && v <= 6) || h.len < 12) return false;
      return PUB_ALGS[b[p + (v === 3 || v === 2 ? 7 : 5)]] !== undefined;
    case 8: return v <= 3;                                     // compression algorithm
    case 9: return h.len >= 16;
    case 10: return h.len === 3 && b[p] === 0x50 && b[p + 1] === 0x47 && b[p + 2] === 0x50; // "PGP" marker
    case 11: return [0x62, 0x74, 0x75, 0x6c, 0x31, 0x6d].includes(v) && h.len >= 6 && 2 + b[p + 1] + 4 <= h.len; // format, name length fits
    case 12: return true;
    case 13: return h.len > 0;
    case 17: return h.len > 1;
    case 18: return v === 1 || v === 2;                        // SEIPD version
    case 19: return h.len === 20 || h.len === 32;
    case 20: return v === 1;
    default: return false;
  }
}

function looksBinaryPgp(b) {
  if (!b || b.length < 3 || !(b[0] & 0x80)) return 0;
  // walk the whole packet chain: every header valid, every body plausible, exact end
  let p = 0;
  let n = 0;
  const first = b[0] & 0x40 ? b[0] & 0x3f : (b[0] >> 2) & 15;
  if (![1, 2, 3, 4, 5, 6, 8, 10, 11, 18].includes(first)) return 0;
  while (p < b.length) {
    const h = readHeader(b, p, b.length);
    if (h.error || h.truncated) return n >= 2 ? 0.3 : 0;
    if (h.tag === 0 || !plausibleBody(b, h)) return 0;
    if (h.indeterminate && h.tag !== 8 && h.tag !== 11 && h.tag !== 9 && h.tag !== 18) return 0;
    n++;
    if (h.end <= p) return 0;
    p = h.end;
    if (n > 100000) break;
  }
  if (n >= 2) return 0.9;
  // a single packet: only key, signature and literal packets are likely alone, and short
  // blobs (hashes, UUIDs) are not claimed
  if (b.length < 24) return 0.2;
  if (first === 8) {
    // compressed packet alone (normal for signed/encrypted gpg output): the inflated
    // start must itself be a packet header
    const h = readHeader(b, 0, b.length);
    const p = h.chunks[0][0];
    const algo = b[p];
    if (algo === 0) return b[p + 1] & 0x80 ? 0.6 : 0.2;
    if (algo === 1 || algo === 2) {
      const probe = { limits: { maxLayerBytes: 4096, maxTotalBytes: 4096, maxRatio: 1e9, ratioFloor: 1e9 }, events: [], inflated: 0 };
      const r = inflateLimited(b.subarray(p + 1, Math.min(b.length, p + 1 + 4096)), algo === 1 ? 'deflate' : 'zlib', probe, 'probe');
      return r.bytes.length && (r.bytes[0] & 0x80) ? 0.6 : 0.2;
    }
    return 0.3;
  }
  return [2, 5, 6, 11].includes(first) ? 0.6 : 0.4;
}

const pgpViewer = {
  id: 'openpgp',
  label: 'OpenPGP packets',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null && /-----BEGIN PGP (PUBLIC KEY BLOCK|PRIVATE KEY BLOCK|MESSAGE|SIGNATURE|SIGNED MESSAGE)/.test(text)) return 0.99;
    if (text != null && /-----BEGIN PGP /.test(text)) return 0.9;
    return looksBinaryPgp(bytes);
  },
  parse: safeParse('OpenPGP', (bytes, text, opts) => parseInput(bytes, text, opts)),
};

export const VIEWERS = [pgpViewer];

export const OPS = [
  { id: 'pgp_packet_dump', name: 'PGP Packet Dump', category: 'pgp', func: viewerOp(pgpViewer, 'PGP Packet Dump'), params: [] },
];
