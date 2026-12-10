// Post-quantum / traditional HYBRID key exchange (RFC 10024), CNSA 2.0 checks,
// and PQC-related TLS format decoders.
//
// RFC 10024 "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms
// for TLS 1.3" (Standards Track, Aug 2026) defines three groups:
//
//   X25519MLKEM768     (codepoint 0x11EC): ML-KEM-768  + X25519,   ML-KEM FIRST
//   SecP256r1MLKEM768  (codepoint 0x11EB): ML-KEM-768  + secp256r1, ECDH  FIRST
//   SecP384r1MLKEM1024 (codepoint 0x11ED): ML-KEM-1024 + secp384r1, ECDH  FIRST
//
// Wire layout (verified against the RFC text, sections 4.1-4.3):
//   X25519MLKEM768:     client share 1216 = ek(1184) || X25519(32)
//                       server share 1120 = ct(1088) || X25519(32)
//                       shared secret 64  = ML-KEM ss(32) || X25519 ss(32)
//   SecP256r1MLKEM768:  client share 1249 = secp256r1(65) || ek(1184)
//                       server share 1153 = secp256r1(65) || ct(1088)
//                       shared secret 64  = ECDHE ss(32) || ML-KEM ss(32)
//   SecP384r1MLKEM1024: client share 1665 = secp384r1(97) || ek(1568)
//                       server share 1665 = secp384r1(97) || ct(1568)
//                       shared secret 80  = ECDHE ss(48) || ML-KEM ss(32)
//
// The ECDHE public key is the uncompressed point (0x04 || X || Y). The ECDHE
// shared secret is the X-coordinate only. The combiner is plain concatenation
// (the KDF lives in the TLS key schedule, not here).
//
// All primitives run in the browser (@noble is pure JS, WebCrypto only for
// randomBytes). Keys/ciphertexts/secrets are exchanged as hex strings.

import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

// ---- byte helpers ----------------------------------------------------------

import { loadFamilyKey } from '../crypto/keyFamilies.js';

function concatBytes(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== 0) return false;
  return true;
}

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

// ---- ECDH abstractions -----------------------------------------------------
// Each exposes: pubLen, skLen, ssLen, keygen(), and derive(sk, peerPub) -> ss.

const X25519_ECDH = {
  name: 'X25519',
  pubLen: 32,
  skLen: 32,
  ssLen: 32,
  keygen() {
    const sk = x25519.utils.randomSecretKey();
    return { sk, pub: x25519.getPublicKey(sk) };
  },
  derive(sk, peerPub) {
    const ss = x25519.getSharedSecret(sk, peerPub);
    // RFC 9846 sec 7.4.2 / RFC 10024: reject the all-zero result (low-order point).
    if (isAllZero(ss)) {
      throw new Error('X25519 produced an all-zero shared secret (low-order point rejected)');
    }
    return ss;
  }
};

function makeWeierstrassEcdh(name, curve, fieldLen) {
  return {
    name,
    pubLen: 1 + 2 * fieldLen, // uncompressed: 0x04 || X || Y
    skLen: curve.lengths.secretKey,
    ssLen: fieldLen, // X-coordinate only
    keygen() {
      const sk = curve.utils.randomSecretKey();
      return { sk, pub: curve.getPublicKey(sk, false) };
    },
    derive(sk, peerPub) {
      // getSharedSecret returns the full EC point; false => uncompressed
      // 0x04 || X || Y. The RFC shared secret is the X-coordinate.
      const full = curve.getSharedSecret(sk, peerPub, false);
      return full.subarray(1, 1 + fieldLen);
    }
  };
}

const P256_ECDH = makeWeierstrassEcdh('secp256r1', p256, 32);
const P384_ECDH = makeWeierstrassEcdh('secp384r1', p384, 48);

// ---- suite table -----------------------------------------------------------

const SUITES = {
  x25519mlkem768:    { name: 'X25519MLKEM768',     codepoint: 0x11EC, kem: ml_kem768,  ecdh: X25519_ECDH, pqFirst: true },
  secp256r1mlkem768: { name: 'SecP256r1MLKEM768',  codepoint: 0x11EB, kem: ml_kem768,  ecdh: P256_ECDH,   pqFirst: false },
  secp384r1mlkem1024:{ name: 'SecP384r1MLKEM1024', codepoint: 0x11ED, kem: ml_kem1024, ecdh: P384_ECDH,   pqFirst: false }
};

function pickSuite(hybridSuite) {
  const key = String(hybridSuite == null ? '' : hybridSuite).trim().toLowerCase();
  return SUITES[key] || SUITES['x25519mlkem768'];
}

function clientShareLen(s) {
  return s.kem.lengths.publicKey + s.ecdh.pubLen;
}
function serverShareLen(s) {
  return s.kem.lengths.cipherText + s.ecdh.pubLen;
}
function secretKeyLen(s) {
  return s.kem.lengths.secretKey + s.ecdh.skLen;
}

// Split a buffer into [ecdhPart, kemPart] honoring the suite ordering.
function splitShare(bytes, s, kemLen) {
  if (s.pqFirst) {
    return { kem: bytes.subarray(0, kemLen), ecdh: bytes.subarray(kemLen) };
  }
  return { ecdh: bytes.subarray(0, s.ecdh.pubLen), kem: bytes.subarray(s.ecdh.pubLen) };
}

// Concatenate ecdh/kem components honoring the suite ordering.
function joinShare(kemPart, ecdhPart, s) {
  return s.pqFirst ? concatBytes(kemPart, ecdhPart) : concatBytes(ecdhPart, kemPart);
}
function joinSecret(kemSs, ecdhSs, s) {
  return s.pqFirst ? concatBytes(kemSs, ecdhSs) : concatBytes(ecdhSs, kemSs);
}

// ---- hybrid KEM operations -------------------------------------------------

export function hybrid_kem_keygen(input, hybridSuite = 'X25519MLKEM768') {
  const s = pickSuite(hybridSuite);
  const kemKp = s.kem.keygen();           // { publicKey: ek, secretKey: dk }
  const ecKp = s.ecdh.keygen();           // { sk, pub }
  const pub = joinShare(kemKp.publicKey, ecKp.pub, s);
  // Secret key is a local artifact (not on the wire); keep the same ordering.
  const sec = s.pqFirst
    ? concatBytes(kemKp.secretKey, ecKp.sk)
    : concatBytes(ecKp.sk, kemKp.secretKey);
  return [
    `Algorithm: ${s.name} (RFC 10024 hybrid KEM, codepoint 0x${s.codepoint.toString(16).toUpperCase()})`,
    `PublicKey: ${bytesToHex(pub)}`,
    `SecretKey: ${bytesToHex(sec)}`
  ].join('\n');
}

export async function hybrid_kem_encapsulate(input, hybridSuite = 'X25519MLKEM768') {
  const s = pickSuite(hybridSuite);
  const pk = (await loadFamilyKey(input, { family: 'hybrid', need: 'public', opName: `${s.name} Encapsulate (input = public key)` })).pk;
  const want = clientShareLen(s);
  if (pk.length !== want) {
    throw new Error(`${s.name} public key (client share) must be ${want} bytes, got ${pk.length}`);
  }
  const { kem: kemEk, ecdh: ecPub } = splitShare(pk, s, s.kem.lengths.publicKey);
  // ML-KEM encapsulation against the recipient encapsulation key.
  const { cipherText: kemCt, sharedSecret: kemSs } = s.kem.encapsulate(kemEk);
  // Ephemeral ECDHE against the recipient ECDH public key.
  const eph = s.ecdh.keygen();
  const ecSs = s.ecdh.derive(eph.sk, ecPub);
  const ct = joinShare(kemCt, eph.pub, s);
  const ss = joinSecret(kemSs, ecSs, s);
  return [
    `Algorithm: ${s.name} encapsulate`,
    `CipherText: ${bytesToHex(ct)}`,
    `SharedSecret: ${bytesToHex(ss)}`
  ].join('\n');
}

export async function hybrid_kem_decapsulate(input, secretKey = '', hybridSuite = 'X25519MLKEM768') {
  const s = pickSuite(hybridSuite);
  const ct = parseHexKey(input, 'CipherText');
  const sk = (await loadFamilyKey(secretKey, { family: 'hybrid', need: 'private', opName: `${s.name} Decapsulate` })).sk;
  const wantSk = secretKeyLen(s);
  if (sk.length !== wantSk) {
    throw new Error(`${s.name} secret key must be ${wantSk} bytes, got ${sk.length}`);
  }
  const wantCt = serverShareLen(s);
  if (ct.length !== wantCt) {
    throw new Error(`${s.name} ciphertext (server share) must be ${wantCt} bytes, got ${ct.length}`);
  }
  // Split the secret key (same ordering as keygen).
  let kemDk, ecSk;
  if (s.pqFirst) {
    kemDk = sk.subarray(0, s.kem.lengths.secretKey);
    ecSk = sk.subarray(s.kem.lengths.secretKey);
  } else {
    ecSk = sk.subarray(0, s.ecdh.skLen);
    kemDk = sk.subarray(s.ecdh.skLen);
  }
  const { kem: kemCt, ecdh: ecPub } = splitShare(ct, s, s.kem.lengths.cipherText);
  const kemSs = s.kem.decapsulate(kemCt, kemDk);
  const ecSs = s.ecdh.derive(ecSk, ecPub);
  const ss = joinSecret(kemSs, ecSs, s);
  return bytesToHex(ss);
}

// ---- TLS supported_groups / key_share parser -------------------------------

// Named-group registry (TLS SupportedGroups), PQ hybrids plus common classical.
const TLS_GROUPS = {
  0x0017: { name: 'secp256r1 (P-256)', kind: 'classical' },
  0x0018: { name: 'secp384r1 (P-384)', kind: 'classical' },
  0x0019: { name: 'secp521r1 (P-521)', kind: 'classical' },
  0x001d: { name: 'x25519', kind: 'classical' },
  0x001e: { name: 'x448', kind: 'classical' },
  0x0100: { name: 'ffdhe2048', kind: 'classical' },
  0x0101: { name: 'ffdhe3072', kind: 'classical' },
  0x0102: { name: 'ffdhe4096', kind: 'classical' },
  0x11EB: { name: 'SecP256r1MLKEM768', kind: 'pq-hybrid' },
  0x11EC: { name: 'X25519MLKEM768', kind: 'pq-hybrid' },
  0x11ED: { name: 'SecP384r1MLKEM1024', kind: 'pq-hybrid' },
  0x6399: { name: 'X25519Kyber768Draft00 (legacy draft)', kind: 'pq-hybrid' },
  0x639A: { name: 'SecP256r1Kyber768Draft00 (legacy draft)', kind: 'pq-hybrid' }
};

function labelGroup(code) {
  if (TLS_GROUPS[code]) return TLS_GROUPS[code];
  // GREASE values follow the 0x?A?A pattern.
  if ((code & 0x0f0f) === 0x0a0a && ((code >> 8) & 0x0f) === (code & 0x0f)) {
    return { name: 'GREASE (reserved, ignored)', kind: 'grease' };
  }
  return { name: 'unknown group', kind: 'unknown' };
}

// Try to parse a ClientHello key_share extension_data: uint16 total, then
// entries { uint16 group, uint16 len, data[len] }. Returns [{code, keLen}] or null.
function tryParseKeyShare(bytes) {
  if (bytes.length < 4) return null;
  const total = (bytes[0] << 8) | bytes[1];
  if (total !== bytes.length - 2) return null;
  const out = [];
  let i = 2;
  while (i + 4 <= bytes.length) {
    const code = (bytes[i] << 8) | bytes[i + 1];
    const keLen = (bytes[i + 2] << 8) | bytes[i + 3];
    i += 4 + keLen;
    if (i > bytes.length) return null;
    out.push({ code, keLen });
  }
  if (i !== bytes.length || out.length === 0) return null;
  return out;
}

// Parse a supported_groups list (optionally length-prefixed) or a raw list of
// uint16 codepoints. Returns [{code}].
function parseGroupList(bytes) {
  let body = bytes;
  if (bytes.length >= 2) {
    const declared = (bytes[0] << 8) | bytes[1];
    if (declared === bytes.length - 2 && declared % 2 === 0) {
      body = bytes.subarray(2);
    }
  }
  if (body.length % 2 !== 0) return null;
  const out = [];
  for (let i = 0; i + 2 <= body.length; i += 2) {
    out.push({ code: (body[i] << 8) | body[i + 1] });
  }
  return out.length ? out : null;
}

export function tls_group_parse(input) {
  try {
    const hex = String(input == null ? '' : input).replace(/[^0-9a-fA-F]/g, '');
    if (!hex) return 'No hex input. Paste a ClientHello supported_groups list or key_share.';
    if (hex.length % 2 !== 0) return 'Hex input has an odd number of nibbles; cannot parse.';
    const bytes = hexToBytes(hex);

    let mode = 'supported_groups';
    let entries = tryParseKeyShare(bytes);
    if (entries) {
      mode = 'key_share';
    } else {
      entries = parseGroupList(bytes);
    }
    if (!entries || !entries.length) return 'Could not parse any TLS named groups from the input.';

    const lines = [`TLS ${mode} - ${entries.length} group(s):`];
    let hasPq = false;
    for (const e of entries) {
      const info = labelGroup(e.code);
      if (info.kind === 'pq-hybrid') hasPq = true;
      const hexCode = '0x' + e.code.toString(16).toUpperCase().padStart(4, '0');
      const tag = info.kind === 'pq-hybrid' ? ' [PQ hybrid]'
        : info.kind === 'classical' ? ' [classical]'
        : info.kind === 'grease' ? ' [GREASE]'
        : ' [unknown]';
      const sizePart = (mode === 'key_share' && e.keLen != null) ? ` (key_exchange ${e.keLen} bytes)` : '';
      lines.push(`  ${hexCode}  ${info.name}${tag}${sizePart}`);
    }
    lines.push('');
    lines.push(hasPq ? 'Verdict: PQ hybrid present' : 'Verdict: classical only (no PQ hybrid offered)');
    return lines.join('\n');
  } catch (e) {
    return 'Parse error: ' + e.message;
  }
}

// ---- CNSA 2.0 compliance checker -------------------------------------------

// Classify a single algorithm / group token against the NSA CNSA 2.0 suite.
// CNSA 2.0 approved: ML-KEM-1024, ML-DSA-87, LMS/HSS and XMSS/XMSS-MT
// (SP 800-208) for software/firmware signing, AES-256, SHA-384, SHA-512.
function classifyCnsa(raw) {
  const t = String(raw).trim();
  const n = t.toLowerCase().replace(/[\s_]/g, '');

  // --- hybrid TLS groups first (their names embed ML-KEM-xxx substrings) ---
  if (/secp384r1mlkem1024/.test(n)) return { s: 'no', r: 'SecP384r1MLKEM1024 hybrid: uses ML-KEM-1024 but is paired with P-384 ECDH; not pure CNSA 2.0 (it is the closest TLS hybrid group)' };
  if (/x25519mlkem768/.test(n)) return { s: 'no', r: 'X25519MLKEM768 hybrid: uses ML-KEM-768, not CNSA 2.0 (requires ML-KEM-1024)' };
  if (/secp256r1mlkem768/.test(n)) return { s: 'no', r: 'SecP256r1MLKEM768 hybrid: ML-KEM-768 + P-256, not CNSA 2.0' };

  // --- CNSA 2.0 compliant ---
  if (/ml-?kem-?1024|mlkem1024/.test(n)) return { s: 'ok', r: 'ML-KEM-1024 (CNSA 2.0 key establishment)' };
  if (/ml-?dsa-?87|mldsa87/.test(n)) return { s: 'ok', r: 'ML-DSA-87 (CNSA 2.0 digital signature)' };
  if (/\bhss\b|^hss|lms/.test(n)) return { s: 'ok', r: 'LMS/HSS (SP 800-208, CNSA 2.0 firmware/software signing)' };
  if (/xmss/.test(n)) return { s: 'ok', r: 'XMSS/XMSS-MT (SP 800-208, CNSA 2.0 firmware/software signing)' };
  if (/aes-?256/.test(n)) return { s: 'ok', r: 'AES-256 (CNSA 2.0 symmetric)' };
  if (/sha-?384|sha2-?384|sha2384/.test(n)) return { s: 'ok', r: 'SHA-384 (CNSA 2.0 hash)' };
  if (/sha-?512|sha2-?512|sha2512/.test(n)) return { s: 'ok', r: 'SHA-512 (CNSA 2.0 hash)' };

  // --- wrong PQ parameter sets ---
  if (/ml-?kem-?(512|768)|mlkem(512|768)/.test(n)) return { s: 'no', r: 'ML-KEM-512/768: wrong parameter set, CNSA 2.0 requires ML-KEM-1024' };
  if (/ml-?dsa-?(44|65)|mldsa(44|65)/.test(n)) return { s: 'no', r: 'ML-DSA-44/65: wrong parameter set, CNSA 2.0 requires ML-DSA-87' };

  // --- recognized but not CNSA 2.0 ---
  if (/slh-?dsa|sphincs/.test(n)) return { s: 'no', r: 'SLH-DSA (FIPS 205): not part of the CNSA 2.0 suite' };
  if (/falcon|fn-?dsa/.test(n)) return { s: 'no', r: 'Falcon/FN-DSA: not part of the CNSA 2.0 suite' };
  if (/\brsa\b|rsa-?(oaep|pss|2048|3072|4096)|pkcs1/.test(n)) return { s: 'no', r: 'RSA: traditional, not quantum-resistant, not CNSA 2.0' };
  if (/p-?256|secp256r1|prime256v1|nistp256/.test(n)) return { s: 'no', r: 'P-256 / secp256r1: not CNSA 2.0 (also below CNSA 1.0)' };
  if (/p-?384|secp384r1|nistp384/.test(n)) return { s: 'no', r: 'P-384 / secp384r1: CNSA 1.0 only, not quantum-resistant, not CNSA 2.0' };
  if (/p-?521|secp521r1|nistp521/.test(n)) return { s: 'no', r: 'P-521 / secp521r1: not CNSA 2.0' };
  if (/ed25519|ed448|x25519|x448|curve25519/.test(n)) return { s: 'no', r: 'Edwards/Montgomery curve: traditional, not CNSA 2.0' };
  if (/ecdsa|ecdh/.test(n)) return { s: 'no', r: 'ECDSA/ECDH: traditional elliptic curve, not quantum-resistant, not CNSA 2.0' };
  if (/sha-?256|sha2-?256|sha-?224|sha-?1\b|\bsha1\b|\bmd5\b/.test(n)) return { s: 'no', r: 'SHA-256/SHA-1/MD5: hash not approved for CNSA 2.0 (use SHA-384 or SHA-512)' };
  if (/3des|tripledes|\bdes\b|rc4|blowfish|\bidea\b/.test(n)) return { s: 'no', r: 'Legacy cipher: not approved' };
  if (/aes-?(128|192)|chacha20|salsa20/.test(n)) return { s: 'no', r: 'Symmetric below AES-256: not CNSA 2.0' };

  return { s: 'unknown', r: 'not recognized as a cryptographic algorithm or TLS group' };
}

export function cnsa_check(input) {
  const raw = String(input == null ? '' : input);
  const tokens = raw.split(/[,;\n\r\t]+|\s{2,}/).map(t => t.trim()).filter(Boolean);
  if (!tokens.length) {
    return 'No algorithms to check. Provide a comma- or newline-separated list of algorithm names or TLS groups.';
  }
  const lines = ['CNSA 2.0 Compliance Check', '========================='];
  let ok = 0, no = 0, unk = 0;
  for (const tok of tokens) {
    const c = classifyCnsa(tok);
    if (c.s === 'ok') { ok++; lines.push(`[COMPLIANT]     ${tok} -> ${c.r}`); }
    else if (c.s === 'no') { no++; lines.push(`[NOT COMPLIANT] ${tok} -> ${c.r}`); }
    else { unk++; lines.push(`[UNRECOGNIZED]  ${tok} -> ${c.r}`); }
  }
  lines.push('');
  lines.push(`Summary: ${ok} compliant, ${no} not compliant, ${unk} unrecognized`);
  lines.push('CNSA 2.0 approved set: ML-KEM-1024, ML-DSA-87, LMS/HSS and XMSS/XMSS-MT (SP 800-208), AES-256, SHA-384, SHA-512.');
  return lines.join('\n');
}
