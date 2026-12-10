/**
 * PE Authenticode parser and Authentihash calculator (browser-safe, pure JS).
 *
 * parseAuthenticode(bytes, opts?) -> Promise<result>  (never rejects)
 *   - walks every WIN_CERTIFICATE entry of the security data directory
 *     (directory 4, whose VirtualAddress is a FILE OFFSET),
 *   - parses the PKCS#7 SignedData (SpcIndirectDataContent, certificates,
 *     signer infos, SpcSpOpusInfo, PKCS#9 counter-signatures, RFC 3161
 *     timestamp tokens, nested signatures),
 *   - recomputes the Authentihash exactly as the Authenticode PE specification
 *     defines it and compares it with the digest embedded in every signature,
 *   - checks the messageDigest signed attribute against the signed content,
 *   - verifies RSA PKCS#1 v1.5 and ECDSA signatures with WebCrypto (signer
 *     infos, counter-signers and certificate-to-issuer links inside the file).
 * It does NOT establish trust: no root store, no revocation (CRL / OCSP), no
 * policy evaluation. The structured result says so in `checks`.
 *
 * computeAuthentihash(bytes) -> synchronous { md5, sha1, sha256, ranges, ... }
 *
 * Reports: peAuthenticode(input), peAuthentihash(input). OPS for the catalogue.
 */

import { md5, sha1 } from '@noble/hashes/legacy.js';
import { sha224, sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { toBytes, bytesToHex, Reader } from './binUtils.js';
import {
  parseDER, childrenOf, content, raw, decodeOID, oidName, decodeInteger, decodeTime,
  decodeString, decodeName, algName, decodeBitString, hexOf
} from './derReader.js';

const HASHES = { md5, sha1, sha224, sha256, sha384, sha512 };
const HASH_BY_OID = {
  '1.2.840.113549.2.5': 'md5', '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.4': 'sha224',
  '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512'
};
// signature algorithm OID -> { key, hash }
const SIG_ALGS = {
  '1.2.840.113549.1.1.1': { key: 'rsa', hash: null },
  '1.2.840.113549.1.1.4': { key: 'rsa', hash: 'md5' },
  '1.2.840.113549.1.1.5': { key: 'rsa', hash: 'sha1' },
  '1.2.840.113549.1.1.11': { key: 'rsa', hash: 'sha256' },
  '1.2.840.113549.1.1.12': { key: 'rsa', hash: 'sha384' },
  '1.2.840.113549.1.1.13': { key: 'rsa', hash: 'sha512' },
  '1.2.840.113549.1.1.14': { key: 'rsa', hash: 'sha224' },
  '1.2.840.113549.1.1.10': { key: 'rsa-pss', hash: null },
  '1.3.14.3.2.29': { key: 'rsa', hash: 'sha1' },
  '1.2.840.10045.2.1': { key: 'ec', hash: null },
  '1.2.840.10045.4.1': { key: 'ec', hash: 'sha1' },
  '1.2.840.10045.4.3.2': { key: 'ec', hash: 'sha256' },
  '1.2.840.10045.4.3.3': { key: 'ec', hash: 'sha384' },
  '1.2.840.10045.4.3.4': { key: 'ec', hash: 'sha512' },
  '1.2.840.10040.4.3': { key: 'dsa', hash: 'sha1' }
};
const WEBCRYPTO_HASH = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
const CURVES = {
  '1.2.840.10045.3.1.7': { name: 'P-256', bits: 256 },
  '1.3.132.0.34': { name: 'P-384', bits: 384 },
  '1.3.132.0.35': { name: 'P-521', bits: 521 }
};
const CERT_TYPES = { 1: 'WIN_CERT_TYPE_X509', 2: 'WIN_CERT_TYPE_PKCS_SIGNED_DATA', 3: 'WIN_CERT_TYPE_RESERVED_1', 4: 'WIN_CERT_TYPE_TS_STACK_SIGNED' };
const CERT_REVS = { 0x0100: 'WIN_CERT_REVISION_1_0', 0x0200: 'WIN_CERT_REVISION_2_0' };

const OID = {
  signedData: '1.2.840.113549.1.7.2',
  spcIndirect: '1.3.6.1.4.1.311.2.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingTime: '1.2.840.113549.1.9.5',
  counterSignature: '1.2.840.113549.1.9.6',
  opus: '1.3.6.1.4.1.311.2.1.12',
  statementType: '1.3.6.1.4.1.311.2.1.11',
  nested: '1.3.6.1.4.1.311.2.4.1',
  msTimestamp: '1.3.6.1.4.1.311.3.3.1',
  tsToken: '1.2.840.113549.1.9.16.2.14',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  sealing: '1.3.6.1.4.1.311.10.3.28'
};

const MAX_NEST = 4;

function eqBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function hashOf(name, data) {
  const h = HASHES[name];
  return h ? h(data) : null;
}

function getSubtle() {
  try {
    const c = (typeof globalThis !== 'undefined' && globalThis.crypto) || null;
    return c && c.subtle ? c.subtle : null;
  } catch { return null; }
}

// ===========================================================================
// PE header layout for the Authentihash
// ===========================================================================
function peLayout(bytes) {
  const r = new Reader(bytes, true);
  if (bytes.length < 64 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return { error: 'Not a PE: missing MZ signature.' };
  const lfa = r.u32(0x3c);
  if (lfa <= 0 || lfa + 24 > bytes.length || r.u32(lfa) !== 0x4550) return { error: 'Not a PE: invalid e_lfanew or missing "PE\\0\\0" signature.' };
  const coff = lfa + 4;
  const numSections = r.u16(coff + 2);
  const sizeOfOpt = r.u16(coff + 16);
  const opt = coff + 20;
  const magic = r.u16(opt);
  let dirCountOff, dirStart;
  if (magic === 0x20b) { dirCountOff = opt + 108; dirStart = opt + 112; }
  else if (magic === 0x10b) { dirCountOff = opt + 92; dirStart = opt + 96; }
  else return { error: 'Unknown optional header magic 0x' + magic.toString(16) + '.' };
  const warnings = [];
  const checksumOff = opt + 64;
  const sizeOfHeaders = r.u32(opt + 60);
  const numDirs = r.u32(dirCountOff);
  const secEntryOff = numDirs > 4 ? dirStart + 4 * 8 : -1;
  const certOff = secEntryOff >= 0 ? r.u32(secEntryOff) : 0;
  const certSize = secEntryOff >= 0 ? r.u32(secEntryOff + 4) : 0;
  const clrVa = numDirs > 14 ? r.u32(dirStart + 14 * 8) : 0;
  const secTable = opt + sizeOfOpt;
  const sections = [];
  if (numSections > 96) warnings.push('NumberOfSections is ' + numSections + ' (more than the 96 the loader accepts); all entries inside the file are still hashed.');
  for (let i = 0; i < numSections; i++) {
    const so = secTable + i * 40;
    if (so + 40 > bytes.length) { warnings.push('Section table truncated at entry ' + i + '.'); break; }
    sections.push({ name: r.fixedStr(so, 8), rawSize: r.u32(so + 16), rawPointer: r.u32(so + 20) });
  }
  return { lfa, magic, checksumOff, sizeOfHeaders, numDirs, secEntryOff, certOff, certSize, sections, warnings, isDotNet: !!clrVa, checksum: r.u32(checksumOff) };
}

/**
 * Authentihash per the Authenticode PE specification:
 *  1. headers from 0 to SizeOfHeaders, skipping the CheckSum field (4 bytes)
 *     and the Certificate Table data-directory entry (8 bytes),
 *  2. every section with SizeOfRawData > 0, in ascending PointerToRawData order,
 *  3. any remaining data after the last section up to the end of the file,
 *     excluding the certificate table itself. Data appended after the
 *     certificate table is hashed (so it causes a digest mismatch, as on
 *     Windows) and is also reported separately (`appendedAfterCertTable`).
 */
export function computeAuthentihash(bytes, algs = ['md5', 'sha1', 'sha256']) {
  const L = peLayout(bytes);
  if (L.error) return { error: L.error };
  const warnings = [...L.warnings];
  const len = bytes.length;
  const ranges = [];
  const add = (s, e, what) => {
    s = Math.max(0, Math.min(s, len)); e = Math.max(0, Math.min(e, len));
    if (e > s) ranges.push({ start: s, end: e, what });
  };
  let hdrEnd = L.sizeOfHeaders;
  if (hdrEnd > len) { warnings.push('SizeOfHeaders (' + hdrEnd + ') exceeds the file size; headers hashed up to the end of the file.'); hdrEnd = len; }
  if (hdrEnd < L.checksumOff + 4) { warnings.push('SizeOfHeaders (' + hdrEnd + ') ends before the optional header fields; using the end of the section table instead.'); hdrEnd = Math.min(len, L.checksumOff + 4); }
  add(0, L.checksumOff, 'headers up to CheckSum');
  if (L.secEntryOff >= 0 && L.secEntryOff + 8 <= hdrEnd) {
    add(L.checksumOff + 4, L.secEntryOff, 'headers up to the Certificate Table entry');
    add(L.secEntryOff + 8, hdrEnd, 'rest of the headers');
  } else {
    add(L.checksumOff + 4, hdrEnd, 'rest of the headers');
  }
  const secs = L.sections.filter(s => s.rawSize > 0).slice().sort((a, b) => a.rawPointer - b.rawPointer);
  let sumEnd = hdrEnd;
  for (const s of secs) {
    if (s.rawPointer >= len) { warnings.push('Section ' + JSON.stringify(s.name) + ' raw data starts beyond the end of the file; skipped.'); continue; }
    if (s.rawPointer + s.rawSize > len) warnings.push('Section ' + JSON.stringify(s.name) + ' raw data is truncated by the end of the file.');
    add(s.rawPointer, s.rawPointer + s.rawSize, 'section ' + s.name);
    sumEnd = Math.max(sumEnd, Math.min(len, s.rawPointer + s.rawSize));
  }
  const hasCert = L.certOff > 0 && L.certSize > 0;
  let certValid = hasCert && L.certOff < len && L.certOff + L.certSize <= len;
  if (hasCert && !certValid) warnings.push('Certificate table (offset ' + L.certOff + ', size ' + L.certSize + ') does not fit inside the file.');
  let trailEnd = len;
  let appendedAfterCertTable = null;
  if (certValid) {
    if (L.certOff >= sumEnd) {
      trailEnd = L.certOff;
      const after = L.certOff + L.certSize;
      if (after < len) appendedAfterCertTable = { offset: after, size: len - after };
    } else {
      warnings.push('Certificate table starts inside the headers or section data (offset ' + L.certOff + '); the hash excludes only that range.');
      trailEnd = len;
    }
  }
  const trailing = trailEnd > sumEnd ? { start: sumEnd, end: trailEnd } : null;
  if (trailing) add(trailing.start, trailing.end, 'data after the last section');
  // Data appended after the certificate table is hashed too (Windows does, so
  // appending bytes without growing the security directory breaks the digest).
  if (appendedAfterCertTable) add(appendedAfterCertTable.offset, len, 'data appended after the certificate table');
  // excluded certificate range when it overlaps hashed data (malformed files)
  let finalRanges = ranges;
  if (certValid && L.certOff < sumEnd) {
    const cs = L.certOff, ce = L.certOff + L.certSize;
    finalRanges = [];
    for (const rg of ranges) {
      if (rg.end <= cs || rg.start >= ce) finalRanges.push(rg);
      else {
        if (rg.start < cs) finalRanges.push({ start: rg.start, end: cs, what: rg.what });
        if (rg.end > ce) finalRanges.push({ start: ce, end: rg.end, what: rg.what });
      }
    }
  }
  const out = { ranges: finalRanges, trailing, appendedAfterCertTable, sizeOfHeaders: L.sizeOfHeaders, checksumOffset: L.checksumOff, checksum: L.checksum, securityEntryOffset: L.secEntryOff, certTable: hasCert ? { offset: L.certOff, size: L.certSize, valid: certValid } : null, bytesHashed: 0, warnings, isDotNet: L.isDotNet };
  for (const r of finalRanges) out.bytesHashed += r.end - r.start;
  for (const a of algs) {
    const H = HASHES[a];
    if (!H) continue;
    const h = H.create();
    for (const r of finalRanges) h.update(bytes.subarray(r.start, r.end));
    out[a] = bytesToHex(h.digest());
  }
  return out;
}

// ===========================================================================
// X.509 certificate
// ===========================================================================
function parseCertificate(bytes, node, index) {
  const c = { index, warnings: [] };
  const der = raw(bytes, node);
  c.der = der;
  c.sha1 = bytesToHex(sha1(der));
  c.sha256 = bytesToHex(sha256(der));
  const top = childrenOf(node);
  if (top.length < 3 || top[0].num !== 16) { c.warnings.push('Not an X.509 certificate structure.'); return c; }
  const tbs = top[0];
  c.tbsRaw = raw(bytes, tbs);
  const sigAlg = algName(top[1], bytes);
  c.signatureAlgorithm = sigAlg.name;
  c.signatureAlgorithmOid = sigAlg.oid;
  c.signatureValue = decodeBitString(content(bytes, top[2])).bytes;
  const t = childrenOf(tbs);
  let i = 0;
  c.version = 1;
  if (t[i] && t[i].cls === 2 && t[i].num === 0) {
    const v = childrenOf(t[i])[0];
    if (v) c.version = (decodeInteger(content(bytes, v)).value || 0) + 1;
    i++;
  }
  const serial = t[i++];
  if (serial) c.serial = decodeInteger(content(bytes, serial)).hex;
  i++; // inner signature algorithm
  const issuer = t[i++];
  const validity = t[i++];
  const subject = t[i++];
  const spki = t[i++];
  if (issuer) { c.issuerRaw = raw(bytes, issuer); c.issuer = decodeName(issuer, bytes).text; }
  if (subject) { c.subjectRaw = raw(bytes, subject); const nm = decodeName(subject, bytes); c.subject = nm.text; c.subjectRdns = nm.rdns; }
  if (validity) {
    const vk = childrenOf(validity);
    if (vk[0]) { const d = decodeTime(vk[0], bytes); c.notBefore = d.iso; c.notBeforeDate = d.date; }
    if (vk[1]) { const d = decodeTime(vk[1], bytes); c.notAfter = d.iso; c.notAfterDate = d.date; }
  }
  if (spki) {
    c.spkiRaw = raw(bytes, spki);
    const sk = childrenOf(spki);
    const ka = sk[0] ? algName(sk[0], bytes) : { oid: '', name: '?' };
    c.publicKeyAlgorithm = ka.name;
    c.publicKeyAlgorithmOid = ka.oid;
    const keyBits = sk[1] ? decodeBitString(content(bytes, sk[1])).bytes : new Uint8Array(0);
    if (ka.oid === '1.2.840.113549.1.1.1' || ka.oid === '1.2.840.113549.1.1.10') {
      c.publicKeyType = 'RSA';
      const k = parseDER(keyBits);
      const kk = childrenOf(k.root);
      if (kk[0]) {
        const n = content(keyBits, kk[0]);
        let s = 0;
        while (s < n.length && n[s] === 0) s++;
        c.publicKeySize = n.length - s > 0 ? (n.length - s - 1) * 8 + (32 - Math.clz32(n[s])) : 0;
      }
      if (kk[1]) c.publicExponent = decodeInteger(content(keyBits, kk[1])).value;
      if (kk[0] && kk[1]) { c.rsaN = bytesToBig(content(keyBits, kk[0])); c.rsaE = bytesToBig(content(keyBits, kk[1])); }
    } else if (ka.oid === '1.2.840.10045.2.1') {
      c.publicKeyType = 'EC';
      const curveOid = ka.params && ka.params.num === 6 ? decodeOID(content(bytes, ka.params)) : '';
      c.curveOid = curveOid;
      c.curve = (CURVES[curveOid] && CURVES[curveOid].name) || oidName(curveOid) || '(explicit parameters)';
      c.publicKeySize = CURVES[curveOid] ? CURVES[curveOid].bits : ((keyBits.length - 1) / 2) * 8;
    } else if (ka.oid === '1.2.840.10040.4.1') {
      c.publicKeyType = 'DSA';
      const pk = ka.params ? childrenOf(ka.params)[0] : null;
      if (pk) { const p = content(bytes, pk); let s = 0; while (s < p.length && p[s] === 0) s++; c.publicKeySize = (p.length - s) * 8; }
    } else if (ka.oid === '1.3.101.112') { c.publicKeyType = 'Ed25519'; c.publicKeySize = 256; }
    else { c.publicKeyType = ka.name; c.publicKeySize = keyBits.length * 8; }
  }
  // extensions
  c.extensions = [];
  c.isCA = null;
  c.pathLen = null;
  c.extKeyUsage = [];
  for (; i < t.length; i++) {
    const n = t[i];
    if (!(n.cls === 2 && n.num === 3)) continue;
    const seq = childrenOf(n)[0];
    for (const ext of childrenOf(seq)) {
      const ek = childrenOf(ext);
      if (!ek[0] || ek[0].num !== 6) continue;
      const oid = decodeOID(content(bytes, ek[0]));
      let critical = false;
      let valNode = ek[1];
      if (valNode && valNode.num === 1) { critical = content(bytes, valNode)[0] !== 0; valNode = ek[2]; }
      const val = valNode ? content(bytes, valNode) : new Uint8Array(0);
      c.extensions.push({ oid, name: oidName(oid), critical });
      const p = parseDER(val);
      if (!p.root) continue;
      if (oid === '2.5.29.19') {
        const bk = childrenOf(p.root);
        c.isCA = false;
        for (const b of bk) {
          if (b.num === 1) c.isCA = content(val, b)[0] !== 0;
          else if (b.num === 2) c.pathLen = decodeInteger(content(val, b)).value;
        }
      } else if (oid === '2.5.29.37') {
        for (const o of childrenOf(p.root)) if (o.num === 6) { const x = decodeOID(content(val, o)); c.extKeyUsage.push(oidName(x)); }
      } else if (oid === '2.5.29.14') {
        c.subjectKeyId = hexOf(content(val, p.root));
      } else if (oid === '2.5.29.35') {
        const k0 = childrenOf(p.root).find(x => x.cls === 2 && x.num === 0);
        if (k0) c.authorityKeyId = hexOf(content(val, k0));
      } else if (oid === '2.5.29.15') {
        const bs = decodeBitString(content(val, p.root)).bytes;
        const names = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];
        c.keyUsage = names.filter((_, b) => (bs[b >> 3] || 0) & (0x80 >> (b & 7)));
      }
    }
  }
  c.selfIssued = !!(c.subjectRaw && c.issuerRaw && eqBytes(c.subjectRaw, c.issuerRaw));
  c.selfSigned = c.selfIssued; // refined after the signature check
  c.cn = ((c.subjectRdns || []).find(r => r.oid === '2.5.4.3') || {}).value || c.subject;
  return c;
}

// ===========================================================================
// WebCrypto signature verification
// ===========================================================================
function derEcdsaToRaw(sig, size) {
  const p = parseDER(sig);
  const k = childrenOf(p.root);
  if (k.length !== 2) return null;
  const out = new Uint8Array(size * 2);
  [k[0], k[1]].forEach((n, j) => {
    let v = content(sig, n);
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    if (v.length > size) return;
    out.set(v, j * size + (size - v.length));
  });
  return out;
}

function bytesToBig(b) {
  let h = '';
  for (let i = 0; i < b.length; i++) h += b[i].toString(16).padStart(2, '0');
  return h ? BigInt('0x' + h) : 0n;
}

function modPow(base, exp, mod) {
  let r = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return r;
}

/**
 * RSA PKCS#1 v1.5 verification with BigInt (public-key operation only).
 * Accepts the standard DigestInfo encoding and the legacy bare-hash encoding
 * some older timestamp authorities produced (Windows accepts both).
 */
function rsaVerify(cert, hash, data, signature) {
  if (!cert.rsaN || !cert.rsaE) return { valid: null, reason: 'RSA public key could not be decoded' };
  if (!HASHES[hash]) return { valid: null, reason: 'unsupported digest ' + hash };
  const n = cert.rsaN, e = cert.rsaE;
  const k = Math.ceil(cert.publicKeySize / 8);
  const s = bytesToBig(signature);
  if (signature.length > k + 1 || s >= n) return { valid: false, reason: 'signature value out of range for the key' };
  const m = modPow(s, e, n);
  let hex = m.toString(16);
  hex = hex.padStart(k * 2, '0');
  const em = new Uint8Array(k);
  for (let i = 0; i < k; i++) em[i] = parseInt(hex.substr(i * 2, 2), 16);
  if (em[0] !== 0 || em[1] !== 1) return { valid: false, reason: 'RSA signature does not verify (bad PKCS#1 padding)' };
  let i = 2;
  while (i < k && em[i] === 0xff) i++;
  if (i < 10 || em[i] !== 0) return { valid: false, reason: 'RSA signature does not verify (bad PKCS#1 padding)' };
  const t = em.subarray(i + 1);
  const digest = hashOf(hash, data);
  const p = parseDER(t);
  const kids = childrenOf(p.root);
  if (p.root && p.root.end === t.length && kids.length === 2 && kids[1].num === 4) {
    const alg = algName(kids[0], t);
    const hn = HASH_BY_OID[alg.oid] || alg.name;
    const d = content(t, kids[1]);
    if (hn !== hash) {
      const d2 = hashOf(hn, data);
      if (d2 && eqBytes(d2, d)) return { valid: true, reason: 'RSA PKCS#1 v1.5 / ' + hn.toUpperCase() + ' (DigestInfo names ' + hn + ', signer info names ' + hash + ')' };
      return { valid: false, reason: 'RSA signature does not verify (DigestInfo algorithm ' + hn + ', expected ' + hash + ')' };
    }
    if (eqBytes(d, digest)) return { valid: true, reason: 'RSA PKCS#1 v1.5 / ' + hash.toUpperCase() };
    return { valid: false, reason: 'RSA signature does not verify (digest differs)' };
  }
  if (eqBytes(t, digest)) return { valid: true, reason: 'RSA PKCS#1 v1.5 / ' + hash.toUpperCase() + ', bare hash without DigestInfo (legacy encoding)' };
  return { valid: false, reason: 'RSA signature does not verify (digest differs)' };
}

/** Returns { valid: true|false|null, reason } (null = could not be checked). */
async function verifySignature(cert, sigAlgOid, digestName, data, signature) {
  if (!cert || !cert.spkiRaw) return { valid: null, reason: 'signing certificate not found in the file' };
  const sa = SIG_ALGS[sigAlgOid] || null;
  const hash = (sa && sa.hash) || digestName;
  const keyType = cert.publicKeyType;
  if (sa && sa.key === 'rsa-pss') return { valid: null, reason: 'RSASSA-PSS signatures are not verified' };
  if (keyType === 'RSA') {
    try { return rsaVerify(cert, hash, data, signature); } catch (e) { return { valid: null, reason: 'RSA verification failed: ' + (e && e.message ? e.message : String(e)) }; }
  }
  const subtle = getSubtle();
  if (!subtle) return { valid: null, reason: 'WebCrypto is not available in this environment' };
  if (!WEBCRYPTO_HASH[hash]) return { valid: null, reason: (hash || 'unknown') + ' signatures cannot be verified with WebCrypto' };
  try {
    if (keyType === 'EC') {
      const cv = CURVES[cert.curveOid];
      if (!cv) return { valid: null, reason: 'unsupported EC curve' };
      const size = Math.ceil(cv.bits / 8);
      const rawSig = derEcdsaToRaw(signature, size);
      if (!rawSig) return { valid: false, reason: 'malformed ECDSA signature' };
      const key = await subtle.importKey('spki', cert.spkiRaw, { name: 'ECDSA', namedCurve: cv.name }, false, ['verify']);
      const ok = await subtle.verify({ name: 'ECDSA', hash: WEBCRYPTO_HASH[hash] }, key, rawSig, data);
      return { valid: !!ok, reason: ok ? 'ECDSA ' + cv.name + ' / ' + hash.toUpperCase() : 'ECDSA signature does not verify' };
    }
    return { valid: null, reason: (keyType || 'unknown') + ' keys are not verified' };
  } catch (e) {
    return { valid: null, reason: 'key import / verification failed: ' + (e && e.message ? e.message : String(e)) };
  }
}

// ===========================================================================
// CMS SignedData / SignerInfo
// ===========================================================================
function parseAttributes(bytes, node) {
  const attrs = [];
  for (const a of childrenOf(node)) {
    const ak = childrenOf(a);
    if (!ak[0] || ak[0].num !== 6) continue;
    const oid = decodeOID(content(bytes, ak[0]));
    attrs.push({ oid, name: oidName(oid), values: childrenOf(ak[1]) });
  }
  return attrs;
}

function parseSpcString(bytes, n) {
  // SpcString ::= CHOICE { unicode [0] IMPLICIT BMPString, ascii [1] IMPLICIT IA5String }
  if (!n) return null;
  const c = content(bytes, n);
  if (n.num === 0) { let s = ''; for (let i = 0; i + 1 < c.length; i += 2) s += String.fromCharCode((c[i] << 8) | c[i + 1]); return s; }
  let s = ''; for (let i = 0; i < c.length; i++) s += String.fromCharCode(c[i]); return s;
}

function parseOpus(bytes, seq) {
  const out = { programName: null, moreInfo: null };
  for (const k of childrenOf(seq)) {
    if (k.cls !== 2) continue;
    const inner = childrenOf(k)[0];
    if (k.num === 0) out.programName = parseSpcString(bytes, inner);
    else if (k.num === 1 && inner) {
      // SpcLink ::= CHOICE { url [0] IMPLICIT IA5String, moniker [1], file [2] EXPLICIT SpcString }
      if (inner.num === 0) { const c = content(bytes, inner); let s = ''; for (let i = 0; i < c.length; i++) s += String.fromCharCode(c[i]); out.moreInfo = s; }
      else if (inner.num === 2) out.moreInfo = parseSpcString(bytes, childrenOf(inner)[0]);
      else out.moreInfo = '(serialized object)';
    }
  }
  return out;
}

function findCert(certs, sid) {
  if (!sid) return null;
  if (sid.ski) return certs.find(c => c.subjectKeyId === sid.ski) || null;
  return certs.find(c => c.serial === sid.serial && c.issuerRaw && eqBytes(c.issuerRaw, sid.issuerRaw)) || null;
}

function attrValueDigest(bytes, attrs, oid) {
  const a = attrs.find(x => x.oid === oid);
  return a && a.values[0] ? content(bytes, a.values[0]) : null;
}

/**
 * Parse one SignerInfo. `signedContent` is the byte string the messageDigest
 * attribute must cover; `certs` the certificate bag to resolve the signer in.
 */
async function parseSignerInfo(bytes, node, signedContent, certs, ctx, depth) {
  const s = { warnings: [] };
  const k = childrenOf(node);
  let i = 0;
  s.version = k[i] ? decodeInteger(content(bytes, k[i++])).value : null;
  const sidNode = k[i++];
  if (sidNode && sidNode.num === 16) {
    const sk = childrenOf(sidNode);
    s.sid = { issuerRaw: sk[0] ? raw(bytes, sk[0]) : null, issuer: sk[0] ? decodeName(sk[0], bytes).text : '', serial: sk[1] ? decodeInteger(content(bytes, sk[1])).hex : '' };
  } else if (sidNode && sidNode.cls === 2 && sidNode.num === 0) {
    s.sid = { ski: hexOf(content(bytes, sidNode)) };
  }
  const dAlg = k[i] ? algName(k[i++], bytes) : { oid: '', name: '?' };
  s.digestAlgorithm = HASH_BY_OID[dAlg.oid] || dAlg.name;
  let authNode = null;
  if (k[i] && k[i].cls === 2 && k[i].num === 0) authNode = k[i++];
  const sAlg = k[i] ? algName(k[i++], bytes) : { oid: '', name: '?' };
  s.signatureAlgorithm = sAlg.name;
  s.signatureAlgorithmOid = sAlg.oid;
  const sigNode = k[i++];
  s.encryptedDigest = sigNode ? content(bytes, sigNode) : new Uint8Array(0);
  let unauthNode = null;
  if (k[i] && k[i].cls === 2 && k[i].num === 1) unauthNode = k[i++];

  const cert = findCert(certs, s.sid);
  s.certIndex = cert ? cert.index : null;
  s.signerSubject = cert ? cert.subject : null;
  s.signerName = cert ? cert.cn : null;
  if (!cert) s.warnings.push('Signer certificate (' + (s.sid ? (s.sid.ski ? 'key id ' + s.sid.ski : 'serial ' + s.sid.serial + ', issuer ' + s.sid.issuer) : '?') + ') is not present in the certificate bag.');

  s.authAttrs = [];
  s.messageDigest = null;
  s.messageDigestMatches = null;
  s.signingTime = null;
  s.opus = null;
  s.statementTypes = [];
  if (authNode) {
    const attrs = parseAttributes(bytes, authNode);
    s.authAttrs = attrs.map(a => a.name);
    const md = attrValueDigest(bytes, attrs, OID.messageDigest);
    if (md) {
      s.messageDigest = hexOf(md);
      if (signedContent && HASHES[s.digestAlgorithm]) s.messageDigestMatches = eqBytes(hashOf(s.digestAlgorithm, signedContent), md);
    }
    const ct = attrs.find(a => a.oid === OID.contentType);
    if (ct && ct.values[0]) s.contentType = oidName(decodeOID(content(bytes, ct.values[0])));
    const st = attrs.find(a => a.oid === OID.signingTime);
    if (st && st.values[0]) s.signingTime = decodeTime(st.values[0], bytes).iso;
    const op = attrs.find(a => a.oid === OID.opus);
    if (op && op.values[0]) s.opus = parseOpus(bytes, op.values[0]);
    const stt = attrs.find(a => a.oid === OID.statementType);
    if (stt && stt.values[0]) for (const o of childrenOf(stt.values[0])) if (o.num === 6) s.statementTypes.push(oidName(decodeOID(content(bytes, o))));
    // signature covers the DER of the attributes with the [0] tag replaced by SET (0x31)
    const der = raw(bytes, authNode).slice();
    der[0] = 0x31;
    s.signatureCheck = await verifySignature(cert, sAlg.oid, s.digestAlgorithm, der, s.encryptedDigest);
  } else {
    // no signed attributes: signature is over the content itself
    s.warnings.push('SignerInfo has no authenticated attributes.');
    s.signatureCheck = signedContent ? await verifySignature(cert, sAlg.oid, s.digestAlgorithm, signedContent, s.encryptedDigest) : { valid: null, reason: 'no content' };
  }

  // unauthenticated attributes: counter-signatures, timestamps, nested signatures
  s.counterSignatures = [];
  s.nested = [];
  s.unauthAttrs = [];
  if (unauthNode) {
    const attrs = parseAttributes(bytes, unauthNode);
    s.unauthAttrs = attrs.map(a => a.name);
    for (const a of attrs) {
      for (const v of a.values) {
        if (a.oid === OID.counterSignature) {
          const cs = await parseSignerInfo(bytes, v, s.encryptedDigest, certs, ctx, depth + 1);
          s.counterSignatures.push({
            kind: 'PKCS#9 counter-signature', time: cs.signingTime, signerName: cs.signerName, signerSubject: cs.signerSubject,
            certIndex: cs.certIndex, digestAlgorithm: cs.digestAlgorithm, signatureAlgorithm: cs.signatureAlgorithm,
            imprintMatches: cs.messageDigestMatches, signatureCheck: cs.signatureCheck, certificates: null, warnings: cs.warnings
          });
        } else if (a.oid === OID.msTimestamp || a.oid === OID.tsToken) {
          const ts = await parseTimestampToken(bytes, v, s.encryptedDigest, ctx, depth + 1);
          s.counterSignatures.push(ts);
        } else if (a.oid === OID.nested) {
          if (depth >= MAX_NEST) { s.warnings.push('Nested signature depth limit (' + MAX_NEST + ') reached; deeper signatures not parsed.'); continue; }
          const ns = await parseContentInfo(bytes, v, ctx, depth + 1);
          s.nested.push(ns);
        }
      }
    }
  }
  return s;
}

function certChoiceText(c) {
  const names = { 0: 'extended certificate [0]', 1: 'attribute certificate v1 [1]', 2: 'attribute certificate v2 [2]', 3: 'other certificate format [3]' };
  return (c.cls === 2 && names[c.num] ? names[c.num] : 'unknown certificate choice (tag 0x' + c.tag.toString(16) + ')') + ' of ' + (c.end - c.start) + ' bytes';
}

async function parseTimestampToken(bytes, node, imprintOver, ctx, depth) {
  const out = { kind: 'RFC 3161 timestamp', time: null, signerName: null, signerSubject: null, certIndex: null, imprintMatches: null, signatureCheck: null, certificates: [], warnings: [] };
  const k = childrenOf(node);
  if (!k[0] || decodeOID(content(bytes, k[0])) !== OID.signedData || !k[1]) { out.warnings.push('Timestamp token is not a CMS SignedData.'); return out; }
  const sd = childrenOf(childrenOf(k[1])[0]);
  let i = 1; // version
  i++; // digestAlgorithms
  const encap = sd[i++];
  let tstDer = null;
  if (encap) {
    const ek = childrenOf(encap);
    const eType = ek[0] ? decodeOID(content(bytes, ek[0])) : '';
    if (eType !== OID.tstInfo) out.warnings.push('Timestamp eContentType is ' + oidName(eType) + ', expected id-ct-TSTInfo.');
    if (ek[1]) { const oct = childrenOf(ek[1])[0]; if (oct) tstDer = content(bytes, oct); }
  }
  if (sd[i] && sd[i].cls === 2 && sd[i].num === 0) {
    for (const c of childrenOf(sd[i])) {
      if (c.cls === 0 && c.num === 16) out.certificates.push(parseCertificate(bytes, c, out.certificates.length));
      else out.warnings.push(certChoiceText(c) + ' in the timestamp certificate bag (listed, not parsed as X.509).');
    }
    i++;
  }
  if (sd[i] && sd[i].cls === 2 && sd[i].num === 1) i++;
  if (tstDer) {
    const p = parseDER(tstDer);
    const tk = childrenOf(p.root);
    // TSTInfo ::= SEQ { version, policy, messageImprint, serialNumber, genTime, accuracy?, ordering?, nonce?, tsa [0]?, extensions [1]? }
    if (tk[1] && tk[1].num === 6) out.policy = decodeOID(content(tstDer, tk[1]));
    if (tk[2]) {
      const mi = childrenOf(tk[2]);
      const alg = mi[0] ? algName(mi[0], tstDer) : { oid: '' };
      out.imprintAlgorithm = HASH_BY_OID[alg.oid] || alg.name;
      const imp = mi[1] ? content(tstDer, mi[1]) : null;
      if (imp && HASHES[out.imprintAlgorithm]) out.imprintMatches = eqBytes(hashOf(out.imprintAlgorithm, imprintOver), imp);
    }
    if (tk[3]) out.serial = decodeInteger(content(tstDer, tk[3])).hex;
    if (tk[4]) out.time = decodeTime(tk[4], tstDer).iso;
    const tsa = tk.find(x => x.cls === 2 && x.num === 0);
    if (tsa) {
      const gn = childrenOf(tsa)[0];
      if (gn && gn.cls === 2 && gn.num === 4) out.tsaName = decodeName(childrenOf(gn)[0], tstDer).text;
    }
  }
  const signers = sd[i] ? childrenOf(sd[i]) : [];
  if (signers[0]) {
    const si = await parseSignerInfo(bytes, signers[0], tstDer, out.certificates, ctx, depth + 1);
    out.signerName = si.signerName;
    out.signerSubject = si.signerSubject;
    out.certIndex = si.certIndex;
    out.digestAlgorithm = si.digestAlgorithm;
    out.signatureAlgorithm = si.signatureAlgorithm;
    out.tokenDigestMatches = si.messageDigestMatches;
    out.signatureCheck = si.signatureCheck;
    out.warnings.push(...si.warnings);
  }
  await checkCertLinks(out.certificates);
  return out;
}

async function checkCertLinks(certs) {
  for (const c of certs) {
    if (!c.issuerRaw) continue;
    let issuers = certs.filter(x => x.subjectRaw && eqBytes(x.subjectRaw, c.issuerRaw));
    if (c.authorityKeyId) {
      const byKey = issuers.filter(x => x.subjectKeyId === c.authorityKeyId);
      if (byKey.length) issuers = byKey;
    }
    c.issuerIndex = null;
    c.issuerSignatureCheck = { valid: null, reason: 'issuer certificate not present in the file' };
    for (const is of issuers) {
      const res = await verifySignature(is, c.signatureAlgorithmOid, null, c.tbsRaw, c.signatureValue);
      if (res.valid === true || issuers.length === 1) { c.issuerIndex = is.index; c.issuerSignatureCheck = res; if (res.valid) break; }
    }
    c.selfSigned = c.selfIssued && c.issuerIndex === c.index && c.issuerSignatureCheck.valid !== false;
  }
}

function buildChain(certs, leafIndex) {
  const chain = [];
  const seen = new Set();
  let cur = certs.find(c => c.index === leafIndex);
  while (cur && !seen.has(cur.index)) {
    seen.add(cur.index);
    chain.push(cur.index);
    if (cur.issuerIndex == null || cur.issuerIndex === cur.index) break;
    cur = certs.find(c => c.index === cur.issuerIndex);
  }
  return chain;
}

async function parseContentInfo(bytes, node, ctx, depth) {
  const sig = { warnings: [], certificates: [], signers: [], digestAlgorithms: [], depth };
  const k = childrenOf(node);
  const ct = k[0] && k[0].num === 6 ? decodeOID(content(bytes, k[0])) : '';
  sig.contentType = oidName(ct);
  if (ct !== OID.signedData || !k[1]) { sig.warnings.push('ContentInfo is not PKCS#7 SignedData (' + (ct || 'no OID') + ').'); return sig; }
  const sdNode = childrenOf(k[1])[0];
  const sd = childrenOf(sdNode);
  let i = 0;
  sig.version = sd[i] ? decodeInteger(content(bytes, sd[i++])).value : null;
  const algs = sd[i++];
  for (const a of childrenOf(algs)) { const x = algName(a, bytes); sig.digestAlgorithms.push(HASH_BY_OID[x.oid] || x.name); }
  const encap = sd[i++];
  let signedContent = null;
  if (encap) {
    const ek = childrenOf(encap);
    const eType = ek[0] ? decodeOID(content(bytes, ek[0])) : '';
    sig.encapContentType = oidName(eType);
    if (eType !== OID.spcIndirect) sig.warnings.push('Encapsulated content is ' + oidName(eType) + ', not SpcIndirectDataContent.');
    const spc = ek[1] ? childrenOf(ek[1])[0] : null;
    if (spc) {
      // Authenticode quirk: the messageDigest covers the SpcIndirectDataContent
      // contents without its outer SEQUENCE tag and length.
      signedContent = bytes.subarray(spc.cs, spc.ce);
      const sk = childrenOf(spc);
      const dataNode = sk[0];
      const dk = childrenOf(dataNode);
      sig.indirectDataType = dk[0] && dk[0].num === 6 ? oidName(decodeOID(content(bytes, dk[0]))) : null;
      const di = childrenOf(sk[1]);
      const alg = di[0] ? algName(di[0], bytes) : { oid: '' };
      sig.fileDigestAlgorithm = HASH_BY_OID[alg.oid] || alg.name;
      sig.fileDigest = di[1] ? hexOf(content(bytes, di[1])) : null;
    }
  }
  if (sd[i] && sd[i].cls === 2 && sd[i].num === 0) {
    for (const c of childrenOf(sd[i])) {
      if (c.cls === 0 && c.num === 16) sig.certificates.push(parseCertificate(bytes, c, sig.certificates.length));
      else sig.warnings.push(certChoiceText(c) + ' in the certificate bag (listed, not parsed as X.509).');
    }
    i++;
  }
  if (sd[i] && sd[i].cls === 2 && sd[i].num === 1) { sig.crlCount = childrenOf(sd[i]).length; i++; }
  await checkCertLinks(sig.certificates);
  // file digest vs Authentihash
  if (sig.fileDigestAlgorithm && sig.fileDigest) {
    const name = sig.fileDigestAlgorithm;
    if (HASHES[name]) {
      if (!ctx.hashes[name]) {
        const h = computeAuthentihash(ctx.bytes, [name]);
        ctx.hashes[name] = h.error ? null : h[name];
      }
      sig.computedDigest = ctx.hashes[name];
      sig.fileDigestMatches = sig.computedDigest ? sig.computedDigest === sig.fileDigest : null;
    } else sig.fileDigestMatches = null;
  }
  const signerSet = sd[i];
  for (const sNode of childrenOf(signerSet)) {
    const s = await parseSignerInfo(bytes, sNode, signedContent, sig.certificates, ctx, depth);
    s.chain = s.certIndex != null ? buildChain(sig.certificates, s.certIndex) : [];
    sig.signers.push(s);
  }
  if (!sig.signers.length) sig.warnings.push('SignedData has no SignerInfo.');
  return sig;
}

// ===========================================================================
// main entry
// ===========================================================================
export async function parseAuthenticode(bytes, opts = {}) {
  const now = opts.now ? new Date(opts.now) : new Date();
  const result = {
    isPE: false, signed: false, warnings: [], entries: [], signatures: [], findings: [],
    checks: {
      structure: 'not parsed',
      fileDigest: 'not applicable',
      signedAttributesDigest: 'not applicable',
      signatureMath: 'not applicable',
      chainSignatures: 'not applicable',
      trust: 'not verified',
      revocation: 'not verified',
      timestampTrust: 'not verified'
    }
  };
  try {
    if (!bytes || !bytes.length) { result.error = 'No input bytes.'; return result; }
    const ah = computeAuthentihash(bytes, ['md5', 'sha1', 'sha256']);
    if (ah.error) { result.error = ah.error; return result; }
    result.isPE = true;
    result.authentihash = { md5: ah.md5, sha1: ah.sha1, sha256: ah.sha256, ranges: ah.ranges, trailing: ah.trailing, bytesHashed: ah.bytesHashed };
    result.certTable = ah.certTable;
    result.appendedAfterCertTable = ah.appendedAfterCertTable;
    result.checksum = ah.checksum;
    result.warnings.push(...ah.warnings);
    const ctx = { bytes, hashes: { md5: ah.md5, sha1: ah.sha1, sha256: ah.sha256 } };
    if (!ah.certTable) {
      result.checks.structure = 'no certificate table';
      result.findings.push({ severity: 'info', message: 'File is not Authenticode-signed (security data directory is empty).' });
      return result;
    }
    if (!ah.certTable.valid) {
      result.checks.structure = 'certificate table out of range';
      result.findings.push({ severity: 'high', message: 'Security directory points outside the file (offset ' + ah.certTable.offset + ', size ' + ah.certTable.size + ').' });
      return result;
    }
    if (ah.certTable.offset % 8) result.warnings.push('Certificate table offset ' + ah.certTable.offset + ' is not 8-byte aligned.');
    const r = new Reader(bytes, true);
    let off = ah.certTable.offset;
    const end = ah.certTable.offset + ah.certTable.size;
    let guard = 0;
    while (off + 8 <= end && guard++ < 10000) {
      const length = r.u32(off);
      const revision = r.u16(off + 4);
      const type = r.u16(off + 6);
      const entry = { offset: off, length, revision, revisionName: CERT_REVS[revision] || 'unknown', type, typeName: CERT_TYPES[type] || 'unknown', signatureIndex: null };
      result.entries.push(entry);
      if (length < 8 || off + length > end) {
        result.warnings.push('WIN_CERTIFICATE at offset ' + off + ' has invalid length ' + length + '.');
        break;
      }
      if (type === 2) {
        const blob = bytes.subarray(off + 8, off + length);
        entry.blobOffset = off + 8;
        entry.blobLength = length - 8;
        const p = parseDER(blob);
        if (!p.root) result.warnings.push('WIN_CERTIFICATE at offset ' + off + ': PKCS#7 blob is not valid DER/BER.');
        else {
          if (p.warnings.length) result.warnings.push(...p.warnings.map(w => 'WIN_CERTIFICATE at ' + off + ': ' + w));
          const pkcsTrailer = blob.length - p.root.end;
          if (pkcsTrailer > 7) entry.trailingBytes = pkcsTrailer;
          const sig = await parseContentInfo(blob, p.root, ctx, 0);
          entry.signatureIndex = result.signatures.length;
          sig.source = 'WIN_CERTIFICATE #' + (result.entries.length - 1);
          result.signatures.push(sig);
        }
      }
      off += (length + 7) & ~7;
    }
    if (off < end && guard < 10000 && result.entries.length && off + 8 > end && end - off > 0) {
      const tail = bytes.subarray(off, end);
      if (tail.some(b => b !== 0)) result.warnings.push((end - off) + ' non-zero byte(s) after the last WIN_CERTIFICATE inside the certificate table.');
    }
    result.signed = result.signatures.length > 0;
    result.checks.structure = result.signed ? 'parsed' : 'no PKCS#7 signature found';
    evaluate(result, now);
  } catch (e) {
    result.warnings.push('Internal parser error: ' + (e && e.message ? e.message : String(e)));
  }
  cleanResult(result);
  return result;
}

// Drop internal byte buffers / BigInts so the result is a plain, JSON-friendly object.
const INTERNAL_KEYS = new Set(['der', 'tbsRaw', 'spkiRaw', 'signatureValue', 'issuerRaw', 'subjectRaw', 'rsaN', 'rsaE', 'notBeforeDate', 'notAfterDate']);
function cleanResult(obj, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 40) return;
  if (Array.isArray(obj)) { for (const x of obj) cleanResult(x, depth + 1); return; }
  for (const k of Object.keys(obj)) {
    const v = obj[k];
    if (INTERNAL_KEYS.has(k)) delete obj[k];
    else if (v instanceof Uint8Array) obj[k] = bytesToHex(v);
    else if (v && typeof v === 'object') cleanResult(v, depth + 1);
  }
}

/** Flatten top-level and nested signatures: [{ sig, path }] */
export function allSignatures(result) {
  const out = [];
  const walk = (sig, path) => {
    out.push({ sig, path });
    sig.signers.forEach((s, si) => s.nested.forEach((n, ni) => walk(n, path + ' > nested #' + ni + (sig.signers.length > 1 ? ' (signer ' + si + ')' : ''))));
  };
  result.signatures.forEach((s) => walk(s, s.source));
  return out;
}

function tsTime(signer) {
  for (const cs of signer.counterSignatures) if (cs.time) return { time: cs.time, kind: cs.kind };
  return null;
}

function evaluate(result, now) {
  const F = result.findings;
  const sigs = allSignatures(result);
  let digOk = 0, digBad = 0, digUnk = 0, mdOk = 0, mdBad = 0, mathOk = 0, mathBad = 0, mathUnk = 0, chOk = 0, chBad = 0, chUnk = 0;
  const signerNames = [];
  for (const { sig, path } of sigs) {
    if (sig.fileDigestMatches === true) digOk++;
    else if (sig.fileDigestMatches === false) {
      digBad++;
      F.push({ severity: 'high', message: path + ': embedded ' + (sig.fileDigestAlgorithm || '').toUpperCase() + ' file digest does NOT match the recomputed Authentihash - the file was modified after signing (or the signature was transplanted from another file).' });
    } else digUnk++;
    if (sig.fileDigestAlgorithm === 'md5' || sig.fileDigestAlgorithm === 'sha1') F.push({ severity: 'low', message: path + ': uses the weak ' + sig.fileDigestAlgorithm.toUpperCase() + ' file digest.' });
    for (const c of sig.certificates) {
      if (c.issuerSignatureCheck && c.issuerSignatureCheck.valid === true) chOk++;
      else if (c.issuerSignatureCheck && c.issuerSignatureCheck.valid === false) { chBad++; F.push({ severity: 'high', message: path + ': certificate "' + c.cn + '" signature does not verify against its issuer in the file.' }); }
      else chUnk++;
    }
    for (const s of sig.signers) {
      if (s.signerName) signerNames.push(s.signerName);
      if (s.messageDigestMatches === true) mdOk++;
      else if (s.messageDigestMatches === false) { mdBad++; F.push({ severity: 'high', message: path + ': messageDigest signed attribute does not match the signed content.' }); }
      if (s.signatureCheck && s.signatureCheck.valid === true) mathOk++;
      else if (s.signatureCheck && s.signatureCheck.valid === false) { mathBad++; F.push({ severity: 'high', message: path + ': signer signature is mathematically INVALID (' + s.signatureCheck.reason + ').' }); }
      else mathUnk++;
      for (const cs of s.counterSignatures) {
        if (cs.imprintMatches === false) F.push({ severity: 'high', message: path + ': ' + cs.kind + ' does not cover this signature (imprint mismatch).' });
        if (cs.signatureCheck && cs.signatureCheck.valid === false) F.push({ severity: 'high', message: path + ': ' + cs.kind + ' signature is mathematically invalid.' });
      }
      const leaf = sig.certificates.find(c => c.index === s.certIndex);
      if (!leaf) continue;
      if (leaf.selfSigned) F.push({ severity: 'medium', message: path + ': signer certificate "' + leaf.cn + '" is self-signed.' });
      if (leaf.extKeyUsage.length && !leaf.extKeyUsage.includes('codeSigning') && !leaf.extKeyUsage.includes('anyExtendedKeyUsage')) F.push({ severity: 'low', message: path + ': signer certificate has no codeSigning extended key usage (' + leaf.extKeyUsage.join(', ') + ').' });
      const ts = tsTime(s);
      const nb = leaf.notBeforeDate, na = leaf.notAfterDate;
      if (ts) {
        const t = new Date(ts.time);
        s.signedAt = ts.time;
        if ((nb && t < nb) || (na && t > na)) F.push({ severity: 'high', message: path + ': signer certificate was NOT valid at the timestamped signing time ' + ts.time + ' (valid ' + leaf.notBefore + ' - ' + leaf.notAfter + ').' });
        else if (na && now > na) F.push({ severity: 'info', message: path + ': signer certificate has expired (' + leaf.notAfter + '), but the timestamp (' + ts.time + ') places signing inside its validity, so the signature remains time-valid.' });
      } else {
        if (na && now > na) F.push({ severity: 'medium', message: path + ': signer certificate expired on ' + leaf.notAfter + ' and there is no timestamp - the signature is no longer time-valid.' });
        else F.push({ severity: 'low', message: path + ': signature has no timestamp; it stops being time-valid when the certificate expires (' + (leaf.notAfter || '?') + ').' });
      }
    }
  }
  const nestedCount = sigs.length - result.signatures.length;
  if (result.signatures.length > 1) F.push({ severity: 'medium', message: 'File carries ' + result.signatures.length + ' separate WIN_CERTIFICATE signatures (Windows only evaluates the first one).' });
  if (nestedCount > 0) F.push({ severity: 'info', message: 'File carries ' + nestedCount + ' nested signature(s) (dual signing, e.g. SHA-1 + SHA-256).' });
  if (result.appendedAfterCertTable) F.push({ severity: 'high', message: result.appendedAfterCertTable.size + ' byte(s) appended after the certificate table at offset ' + result.appendedAfterCertTable.offset + ' - data added after signing, outside the security directory (it is part of the Authentihash, so the file digest no longer matches).' });
  for (const e of result.entries) if (e.trailingBytes) F.push({ severity: 'medium', message: 'WIN_CERTIFICATE at offset ' + e.offset + ' has ' + e.trailingBytes + ' byte(s) after the PKCS#7 structure (unsigned data hidden inside the signature).' });
  const uniqNames = [...new Set(signerNames)];
  if (uniqNames.length) F.push({ severity: 'info', message: 'Signer(s): ' + uniqNames.join('; ') });
  const sum = (ok, bad, unk, okTxt, badTxt) => bad ? badTxt : (ok && !unk ? okTxt : (ok ? okTxt + ' (' + unk + ' not checkable)' : 'not checked'));
  result.checks.fileDigest = sum(digOk, digBad, digUnk, 'match', 'MISMATCH');
  result.checks.signedAttributesDigest = sum(mdOk, mdBad, 0, 'match', 'MISMATCH');
  result.checks.signatureMath = sum(mathOk, mathBad, mathUnk, 'valid', 'INVALID');
  result.checks.chainSignatures = sum(chOk, chBad, chUnk, 'valid', 'INVALID');
}

// ===========================================================================
// Reports
// ===========================================================================
function sevOrder(s) { return { high: 0, medium: 1, low: 2, info: 3 }[s] ?? 4; }

function checkText(c) {
  if (!c) return 'not checked';
  if (c.valid === true) return 'mathematically valid (' + c.reason + ')';
  if (c.valid === false) return 'INVALID (' + c.reason + ')';
  return 'not checked (' + c.reason + ')';
}

function yn(v) { return v === true ? 'MATCH' : v === false ? 'MISMATCH' : 'not checked'; }

function certLines(L, c, pad) {
  L.push(pad + '[' + c.index + '] ' + (c.subject || '(no subject)'));
  L.push(pad + '    Issuer:          ' + (c.issuer || ''));
  L.push(pad + '    Serial (hex):    ' + (c.serial || ''));
  L.push(pad + '    Valid:           ' + (c.notBefore || '?') + '  ->  ' + (c.notAfter || '?'));
  L.push(pad + '    Signature alg:   ' + (c.signatureAlgorithm || '?'));
  L.push(pad + '    Public key:      ' + (c.publicKeyType || '?') + (c.publicKeySize ? ' ' + c.publicKeySize + ' bit' : '') + (c.curve ? ' (' + c.curve + ')' : ''));
  L.push(pad + '    SHA-1 thumb:     ' + c.sha1);
  L.push(pad + '    SHA-256 thumb:   ' + c.sha256);
  L.push(pad + '    Self-signed:     ' + (c.selfSigned ? 'yes' : 'no'));
  L.push(pad + '    CA:              ' + (c.isCA === null ? '(no basicConstraints)' : c.isCA ? 'yes' + (c.pathLen != null ? ' (pathLen ' + c.pathLen + ')' : '') : 'no'));
  L.push(pad + '    Extended usage:  ' + (c.extKeyUsage.length ? c.extKeyUsage.join(', ') : '(none)'));
  if (c.keyUsage) L.push(pad + '    Key usage:       ' + c.keyUsage.join(', '));
  L.push(pad + '    Issued by:       ' + (c.issuerIndex != null ? '[' + c.issuerIndex + ']' : '(issuer not in file)') + '  link signature: ' + checkText(c.issuerSignatureCheck));
}

function sigLines(L, sig, path, hash) {
  L.push('');
  L.push('Signature: ' + path);
  L.push('-'.repeat(60));
  L.push('Content type:        ' + (sig.contentType || '?') + (sig.version != null ? ' v' + sig.version : '') + ' / ' + (sig.encapContentType || '?'));
  L.push('Digest algorithms:   ' + (sig.digestAlgorithms.join(', ') || '(none)'));
  L.push('Indirect data:       ' + (sig.indirectDataType || '?'));
  L.push('File digest (' + (sig.fileDigestAlgorithm || '?') + '): ' + (sig.fileDigest || '(none)'));
  L.push('Authentihash:        ' + (sig.computedDigest || '(not computed)'));
  L.push('File digest check:   ' + (sig.fileDigestMatches === true ? 'MATCH - file unchanged since signing' : sig.fileDigestMatches === false ? 'MISMATCH - file modified after signing' : 'not checked'));
  if (sig.crlCount) L.push('Embedded CRLs:       ' + sig.crlCount);
  for (const w of sig.warnings) L.push('Warning:             ' + w);
  sig.signers.forEach((s, si) => {
    L.push('');
    L.push('  Signer ' + si + ': ' + (s.signerSubject || '(certificate not found)'));
    L.push('    Signer cert:       ' + (s.certIndex != null ? '[' + s.certIndex + ']' : '(not in bag)') + (s.sid && s.sid.serial ? '  serial ' + s.sid.serial : ''));
    L.push('    Digest algorithm:  ' + s.digestAlgorithm);
    L.push('    Signature alg:     ' + s.signatureAlgorithm);
    if (s.opus) {
      L.push('    Program name:      ' + (s.opus.programName ?? '(none)'));
      L.push('    More info URL:     ' + (s.opus.moreInfo ?? '(none)'));
    }
    if (s.statementTypes.length) L.push('    Statement type:    ' + s.statementTypes.join(', '));
    if (s.signingTime) L.push('    signingTime attr:  ' + s.signingTime + ' (signer-asserted, not a trusted timestamp)');
    L.push('    Signed attributes: ' + (s.authAttrs.join(', ') || '(none)'));
    L.push('    messageDigest:     ' + yn(s.messageDigestMatches) + ' (signed attributes cover the SpcIndirectDataContent)');
    L.push('    Signature:         ' + checkText(s.signatureCheck));
    if (s.chain.length) L.push('    Chain in file:     ' + s.chain.map(i => '[' + i + '] ' + (sig.certificates[i] ? sig.certificates[i].cn : '?')).join('  <-  '));
    if (s.unauthAttrs.length) L.push('    Unsigned attrs:    ' + s.unauthAttrs.join(', '));
    for (const w of s.warnings) L.push('    Warning:           ' + w);
    if (!s.counterSignatures.length) L.push('    Timestamp:         (none)');
    for (const cs of s.counterSignatures) {
      L.push('    ' + cs.kind + ':');
      L.push('      Time:            ' + (cs.time || '(none)'));
      L.push('      Signer:          ' + (cs.signerSubject || '(certificate not found)'));
      if (cs.tsaName) L.push('      TSA name:        ' + cs.tsaName);
      if (cs.imprintAlgorithm) L.push('      Imprint alg:     ' + cs.imprintAlgorithm);
      L.push('      Covers signature:' + ' ' + yn(cs.imprintMatches));
      if (cs.tokenDigestMatches !== undefined) L.push('      Token digest:    ' + yn(cs.tokenDigestMatches));
      L.push('      Signature:       ' + checkText(cs.signatureCheck));
      for (const w of cs.warnings || []) L.push('      Warning:         ' + w);
      if (cs.certificates && cs.certificates.length) {
        L.push('      Timestamp certificates (' + cs.certificates.length + '):');
        for (const c of cs.certificates) certLines(L, c, '      ');
      }
    }
  });
  L.push('');
  L.push('  Certificates (' + sig.certificates.length + '):');
  for (const c of sig.certificates) certLines(L, c, '  ');
}

function scopeLines(L, res) {
  L.push('');
  L.push('What was checked');
  L.push('-'.repeat(60));
  L.push('Structure parsed:                 ' + res.checks.structure);
  L.push('File digest vs Authentihash:      ' + res.checks.fileDigest);
  L.push('Signed attributes digest:         ' + res.checks.signedAttributesDigest);
  L.push('Signer signature (math only):     ' + res.checks.signatureMath);
  L.push('Certificate links inside file:    ' + res.checks.chainSignatures);
  L.push('Trust (root store / policy):      NOT verified');
  L.push('Revocation (CRL / OCSP):          NOT verified');
  L.push('Timestamp authority trust:        NOT verified');
  L.push('"Mathematically valid" means the signature verifies with the public key in the');
  L.push('embedded certificate. It does not mean the certificate is trusted or unrevoked.');
}

export async function peAuthenticode(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  const res = await parseAuthenticode(bytes);
  if (res.error) return 'Error: ' + res.error;
  const L = [];
  L.push('PE Authenticode signature');
  L.push('='.repeat(60));
  L.push('Signed:              ' + (res.signed ? 'YES (' + res.signatures.length + ' WIN_CERTIFICATE signature(s), ' + allSignatures(res).length + ' including nested)' : 'no'));
  L.push('Authentihash MD5:    ' + res.authentihash.md5);
  L.push('Authentihash SHA-1:  ' + res.authentihash.sha1);
  L.push('Authentihash SHA-256:' + ' ' + res.authentihash.sha256);
  if (res.certTable) L.push('Certificate table:   offset 0x' + res.certTable.offset.toString(16) + ', size ' + res.certTable.size + ' bytes');
  if (res.appendedAfterCertTable) L.push('Appended data:       ' + res.appendedAfterCertTable.size + ' byte(s) after the certificate table');
  L.push('');
  L.push('Findings');
  L.push('-'.repeat(60));
  const fs = res.findings.slice().sort((a, b) => sevOrder(a.severity) - sevOrder(b.severity));
  if (!fs.length) L.push('(none)');
  for (const f of fs) L.push('[' + f.severity.toUpperCase() + '] ' + f.message);
  scopeLines(L, res);
  if (res.entries.length) {
    L.push('');
    L.push('WIN_CERTIFICATE entries');
    L.push('-'.repeat(60));
    res.entries.forEach((e, i) => L.push('#' + i + '  offset 0x' + e.offset.toString(16) + '  length ' + e.length + '  ' + e.revisionName + ' (0x' + e.revision.toString(16) + ')  ' + e.typeName + ' (' + e.type + ')'));
  }
  for (const { sig, path } of allSignatures(res)) sigLines(L, sig, path);
  if (res.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of res.warnings) L.push(w);
  }
  return L.join('\n');
}

export async function peAuthentihash(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  const res = await parseAuthenticode(bytes);
  if (res.error) return 'Error: ' + res.error;
  const ah = res.authentihash;
  const L = [];
  L.push('PE Authentihash');
  L.push('='.repeat(60));
  L.push('MD5:      ' + ah.md5);
  L.push('SHA-1:    ' + ah.sha1);
  L.push('SHA-256:  ' + ah.sha256);
  L.push('Bytes hashed: ' + ah.bytesHashed + ' of ' + bytes.length);
  L.push('');
  L.push('Hashed ranges (CheckSum field, Certificate Table entry and certificate table excluded)');
  L.push('-'.repeat(60));
  for (const r of ah.ranges) L.push('0x' + r.start.toString(16).padStart(8, '0') + ' - 0x' + r.end.toString(16).padStart(8, '0') + '  ' + String(r.end - r.start).padStart(10) + '  ' + r.what);
  if (res.certTable) L.push('Excluded certificate table: 0x' + res.certTable.offset.toString(16) + ' (+' + res.certTable.size + ')');
  if (res.appendedAfterCertTable) L.push('Note: ' + res.appendedAfterCertTable.size + ' byte(s) were appended after the certificate table (hashed, see the last range)');
  L.push('');
  L.push('Embedded file digests');
  L.push('-'.repeat(60));
  const sigs = allSignatures(res);
  if (!sigs.length) L.push('(file is not signed)');
  for (const { sig, path } of sigs) L.push(path + ': ' + (sig.fileDigestAlgorithm || '?') + ' ' + (sig.fileDigest || '(none)') + '  ->  ' + yn(sig.fileDigestMatches));
  for (const w of res.warnings) L.push('Warning: ' + w);
  return L.join('\n');
}

export const OPS = [
  { id: 'pe_authenticode', name: 'PE Authenticode Signature', category: 'binary_analysis', func: peAuthenticode, params: [] },
  { id: 'pe_authentihash', name: 'PE Authentihash', category: 'binary_analysis', func: peAuthentihash, params: [] }
];
