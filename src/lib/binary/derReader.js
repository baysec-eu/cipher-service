/**
 * Minimal ASN.1 DER / BER reader (browser-safe, pure JS, never throws).
 *
 * Shared by the PE Authenticode parser and the Mach-O code-signature parser.
 *
 * API
 * ---
 *   readTLV(bytes, offset, end?)      -> node | null   one TLV header, no children
 *   parseDER(bytes, offset?, end?, opts?) -> { root, warnings }
 *                                       full tree; constructed nodes get `children`
 *   childrenOf(node)                  -> array (empty for primitive nodes)
 *   content(bytes, node)              -> Uint8Array view of the content octets
 *                                       (for BER constructed strings: the
 *                                       concatenation of the primitive segments)
 *   raw(bytes, node)                  -> Uint8Array view of the whole TLV
 *   decodeOID(bytes|Uint8Array)       -> dotted string ("1.2.840.113549.1.7.2")
 *   oidName(oid)                      -> friendly name from OID_NAMES or the oid itself
 *   decodeInteger(content)            -> { hex, value }  value is a Number when it fits
 *                                       in 2^53 (else null), hex is big-endian unsigned
 *   decodeTime(node, bytes)           -> { iso, date, raw } for UTCTime / GeneralizedTime
 *   decodeString(node, bytes)         -> string for UTF8 / Printable / IA5 / T61 / BMP /
 *                                       Universal / Visible / Numeric / General strings
 *   decodeBitString(content)          -> { unused, bytes }
 *   decodeName(node, bytes)           -> { rdns: [{ oid, name, short, value }], text }
 *   algName(algIdNode, bytes)         -> { oid, name, params } for an AlgorithmIdentifier
 *
 * Node shape
 * ----------
 *   { cls, constructed, num, tag, start, headerLen, len, cs, ce, end, indefinite, children? }
 *   cls: 0 universal, 1 application, 2 context, 3 private; num: tag number;
 *   tag: first identifier octet; start: offset of the identifier octet; cs/ce:
 *   content start/end (ce excludes the end-of-contents octets of an indefinite
 *   length); end: offset just after the TLV (including EOC). len = ce - cs.
 *
 * Malformed input never raises: readTLV returns null and parseDER records a
 * warning, keeping everything parsed up to that point. Depth and node counts
 * are bounded (opts.maxDepth default 64, opts.maxNodes default 200000).
 */

export const CLASS_NAMES = ['universal', 'application', 'context', 'private'];

export const UNIVERSAL = {
  0: 'EOC', 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL',
  6: 'OBJECT IDENTIFIER', 7: 'ObjectDescriptor', 8: 'EXTERNAL', 9: 'REAL', 10: 'ENUMERATED',
  12: 'UTF8String', 16: 'SEQUENCE', 17: 'SET', 18: 'NumericString', 19: 'PrintableString',
  20: 'T61String', 21: 'VideotexString', 22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime',
  25: 'GraphicString', 26: 'VisibleString', 27: 'GeneralString', 28: 'UniversalString',
  30: 'BMPString'
};

// OIDs met in Authenticode, X.509, CMS, RFC 3161 and Apple code signatures.
export const OID_NAMES = {
  // CMS / PKCS#7 / PKCS#9
  '1.2.840.113549.1.7.1': 'data',
  '1.2.840.113549.1.7.2': 'signedData',
  '1.2.840.113549.1.9.3': 'contentType',
  '1.2.840.113549.1.9.4': 'messageDigest',
  '1.2.840.113549.1.9.5': 'signingTime',
  '1.2.840.113549.1.9.6': 'counterSignature',
  '1.2.840.113549.1.9.15': 'smimeCapabilities',
  '1.2.840.113549.1.9.16.1.4': 'id-ct-TSTInfo',
  '1.2.840.113549.1.9.16.2.12': 'signingCertificate',
  '1.2.840.113549.1.9.16.2.14': 'timeStampToken',
  '1.2.840.113549.1.9.16.2.47': 'signingCertificateV2',
  '1.2.840.113549.1.9.52': 'cmsAlgorithmProtection',
  // digest algorithms
  '1.2.840.113549.2.5': 'md5',
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
  '2.16.840.1.101.3.4.2.4': 'sha224',
  // signature / key algorithms
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'rsassa-pss',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.10040.4.1': 'dsa',
  '1.2.840.10040.4.3': 'dsaWithSha1',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.2.840.10045.4.1': 'ecdsaWithSHA1',
  '1.2.840.10045.4.3.2': 'ecdsaWithSHA256',
  '1.2.840.10045.4.3.3': 'ecdsaWithSHA384',
  '1.2.840.10045.4.3.4': 'ecdsaWithSHA512',
  '1.2.840.10045.3.1.7': 'prime256v1 (P-256)',
  '1.3.132.0.34': 'secp384r1 (P-384)',
  '1.3.132.0.35': 'secp521r1 (P-521)',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  // X.500 attribute types
  '2.5.4.3': 'commonName', '2.5.4.4': 'surname', '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'countryName', '2.5.4.7': 'localityName', '2.5.4.8': 'stateOrProvinceName',
  '2.5.4.9': 'streetAddress', '2.5.4.10': 'organizationName', '2.5.4.11': 'organizationalUnitName',
  '2.5.4.12': 'title', '2.5.4.15': 'businessCategory', '2.5.4.17': 'postalCode',
  '2.5.4.42': 'givenName', '2.5.4.97': 'organizationIdentifier',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'domainComponent',
  '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionLocality',
  '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionStateOrProvince',
  '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionCountry',
  // X.509 extensions
  '2.5.29.14': 'subjectKeyIdentifier', '2.5.29.15': 'keyUsage', '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints', '2.5.29.31': 'cRLDistributionPoints',
  '2.5.29.32': 'certificatePolicies', '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage', '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  '1.3.6.1.4.1.311.21.10': 'msApplicationPolicies',
  '1.3.6.1.4.1.311.21.7': 'msCertificateTemplate',
  '1.3.6.1.4.1.311.21.1': 'msCaVersion',
  '1.3.6.1.4.1.311.10.3.6': 'msWindowsSystemComponentVerification',
  // extended key usages
  '1.3.6.1.5.5.7.3.1': 'serverAuth', '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning', '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping', '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
  '2.5.29.37.0': 'anyExtendedKeyUsage',
  '1.3.6.1.4.1.311.10.3.13': 'msLifetimeSigning',
  '1.3.6.1.4.1.311.2.1.21': 'msIndividualCodeSigning',
  '1.3.6.1.4.1.311.2.1.22': 'msCommercialCodeSigning',
  '1.3.6.1.4.1.311.61.1.1': 'msKernelModeCodeSigning',
  '1.3.6.1.4.1.311.76.8.1': 'msPublisher',
  // Authenticode
  '1.3.6.1.4.1.311.2.1.4': 'SpcIndirectDataContent',
  '1.3.6.1.4.1.311.2.1.10': 'SpcAgencyInfo',
  '1.3.6.1.4.1.311.2.1.11': 'SpcStatementType',
  '1.3.6.1.4.1.311.2.1.12': 'SpcSpOpusInfo',
  '1.3.6.1.4.1.311.2.1.15': 'SpcPeImageData',
  '1.3.6.1.4.1.311.2.1.25': 'SpcCabImageData',
  '1.3.6.1.4.1.311.2.1.30': 'SpcSipInfo',
  '1.3.6.1.4.1.311.2.4.1': 'msNestedSignature',
  '1.3.6.1.4.1.311.3.3.1': 'msRfc3161Timestamp',
  '1.3.6.1.4.1.311.10.3.28': 'msSealingTimestamp',
  '1.3.6.1.4.1.311.2.6.1': 'msSpcRelaxedPeMarkerCheck',
  '1.3.6.1.4.1.311.10.1': 'msCertTrustList',
  // Apple
  '1.2.840.113635.100.6.1.13': 'appleDeveloperIdApplication',
  '1.2.840.113635.100.6.2.6': 'appleDeveloperIdCA',
  '1.2.840.113635.100.6.1.12': 'appleMacAppSigningDev',
  '1.2.840.113635.100.9.1': 'appleCodeDirectoryHashes',
  '1.2.840.113635.100.9.2': 'appleCodeDirectoryHashesV2',
  '1.2.840.113635.100.6.1.3': 'appleIosDevelopment',
  '1.2.840.113635.100.6.1.4': 'appleIosDistribution'
};

const SHORT_NAMES = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'STREET',
  '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '2.5.4.17': 'postalCode',
  '2.5.4.15': 'businessCategory', '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC', '2.5.4.4': 'SN', '2.5.4.42': 'GN', '2.5.4.12': 'title',
  '2.5.4.97': 'organizationIdentifier',
  '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL',
  '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST',
  '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC'
};

export function oidName(oid) {
  return OID_NAMES[oid] || oid;
}

/**
 * Read one TLV header at `offset`. Returns null when the header is malformed
 * or does not fit before `end`. For an indefinite length the end-of-contents
 * position is found by walking the nested TLVs (bounded by `end`).
 */
export function readTLV(bytes, offset, end = bytes.length, _depth = 0) {
  if (!bytes || offset < 0 || offset + 2 > end || end > bytes.length) return null;
  const start = offset;
  const tag = bytes[offset++];
  const cls = tag >> 6;
  const constructed = (tag & 0x20) !== 0;
  let num = tag & 0x1f;
  if (num === 0x1f) {
    num = 0;
    let n = 0;
    for (;;) {
      if (offset >= end || n++ > 4) return null;
      const b = bytes[offset++];
      num = num * 128 + (b & 0x7f);
      if (!(b & 0x80)) break;
    }
  }
  if (offset >= end) return null;
  const lb = bytes[offset++];
  let len;
  let indefinite = false;
  if (lb < 0x80) len = lb;
  else if (lb === 0x80) {
    if (!constructed) return null;
    indefinite = true;
  } else {
    const n = lb & 0x7f;
    if (n > 6 || offset + n > end) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[offset++];
  }
  const cs = offset;
  if (!indefinite) {
    if (cs + len > end) return null;
    return { cls, constructed, num, tag, start, headerLen: cs - start, len, cs, ce: cs + len, end: cs + len, indefinite: false };
  }
  // indefinite: walk children until EOC (00 00)
  if (_depth > 64) return null;
  let p = cs;
  let guard = 0;
  while (p + 2 <= end) {
    if (bytes[p] === 0 && bytes[p + 1] === 0) {
      return { cls, constructed, num, tag, start, headerLen: cs - start, len: p - cs, cs, ce: p, end: p + 2, indefinite: true };
    }
    const c = readTLV(bytes, p, end, _depth + 1);
    if (!c || c.end <= p || ++guard > 1000000) return null;
    p = c.end;
  }
  return null;
}

/** Parse a whole TLV tree. Never throws; malformed children produce warnings. */
export function parseDER(bytes, offset = 0, end = bytes ? bytes.length : 0, opts = {}) {
  const warnings = [];
  const maxDepth = opts.maxDepth || 64;
  const maxNodes = opts.maxNodes || 200000;
  let count = 0;
  function build(node, depth) {
    if (++count > maxNodes) { if (count === maxNodes + 1) warnings.push('ASN.1 node limit reached (' + maxNodes + '); remaining structure not expanded.'); return node; }
    if (!node.constructed) return node;
    node.children = [];
    if (depth >= maxDepth) { warnings.push('ASN.1 nesting deeper than ' + maxDepth + ' at offset ' + node.start + '; not expanded.'); return node; }
    let p = node.cs;
    while (p < node.ce) {
      const c = readTLV(bytes, p, node.ce);
      if (!c) { warnings.push('Malformed ASN.1 element at offset ' + p + ' (inside element at ' + node.start + ').'); break; }
      node.children.push(build(c, depth + 1));
      if (c.end <= p) break;
      p = c.end;
    }
    return node;
  }
  const root = readTLV(bytes, offset, end);
  if (!root) return { root: null, warnings: ['No valid ASN.1 element at offset ' + offset + '.'] };
  build(root, 0);
  return { root, warnings };
}

export function childrenOf(node) {
  return (node && node.children) || [];
}

export function raw(bytes, node) {
  return bytes.subarray(node.start, node.end);
}

/** Content octets; concatenates BER constructed string segments. */
export function content(bytes, node) {
  if (!node) return new Uint8Array(0);
  if (!node.constructed || !node.children || node.cls !== 0 || ![3, 4, 12, 19, 20, 22, 26, 30].includes(node.num)) {
    return bytes.subarray(node.cs, node.ce);
  }
  const parts = [];
  let total = 0;
  (function walk(n) {
    for (const c of childrenOf(n)) {
      if (c.constructed) walk(c);
      else { parts.push(bytes.subarray(c.cs, c.ce)); total += c.ce - c.cs; }
    }
  })(node);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function decodeOID(c) {
  if (!c || c.length === 0) return '';
  const parts = [];
  let v = 0;
  let first = true;
  for (let i = 0; i < c.length; i++) {
    v = v * 128 + (c[i] & 0x7f);
    if (!(c[i] & 0x80)) {
      if (first) {
        if (v < 40) parts.push(0, v);
        else if (v < 80) parts.push(1, v - 40);
        else parts.push(2, v - 80);
        first = false;
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

export function decodeInteger(c) {
  let hex = '';
  for (let i = 0; i < c.length; i++) hex += c[i].toString(16).padStart(2, '0');
  let value = null;
  if (c.length <= 6) {
    value = 0;
    for (let i = 0; i < c.length; i++) value = value * 256 + c[i];
    if (c.length && (c[0] & 0x80)) value -= Math.pow(256, c.length);
  }
  return { hex, value };
}

export function decodeBitString(c) {
  if (!c || c.length === 0) return { unused: 0, bytes: new Uint8Array(0) };
  return { unused: c[0], bytes: c.subarray(1) };
}

function latin1(c) {
  let s = '';
  for (let i = 0; i < c.length; i++) s += String.fromCharCode(c[i]);
  return s;
}

function utf8(c) {
  try { return new TextDecoder('utf-8', { fatal: false }).decode(c); } catch { return latin1(c); }
}

export function decodeString(node, bytes) {
  if (!node) return '';
  const c = content(bytes, node);
  const num = node.cls === 0 ? node.num : -1;
  if (num === 30) { // BMPString (UTF-16BE)
    let s = '';
    for (let i = 0; i + 1 < c.length; i += 2) s += String.fromCharCode((c[i] << 8) | c[i + 1]);
    return s;
  }
  if (num === 28) { // UniversalString (UTF-32BE)
    let s = '';
    for (let i = 0; i + 3 < c.length; i += 4) {
      const cp = ((c[i] << 24) | (c[i + 1] << 16) | (c[i + 2] << 8) | c[i + 3]) >>> 0;
      try { s += String.fromCodePoint(cp); } catch { s += '?'; }
    }
    return s;
  }
  if (num === 12) return utf8(c);
  if (num === 20) return latin1(c); // T61: treat as Latin-1 (common practice)
  return utf8(c);
}

/** UTCTime / GeneralizedTime -> { iso, date, raw } (date is a Date or null). */
export function decodeTime(node, bytes) {
  const rawText = latin1(content(bytes, node));
  let m;
  let date = null;
  if (node.num === 23) {
    m = rawText.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/);
    if (m) {
      let y = +m[1];
      y += y >= 50 ? 1900 : 2000;
      date = mkDate(y, m[2], m[3], m[4], m[5], m[6] || '0', '', m[7]);
    }
  } else {
    m = rawText.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})?(\d{2})?([.,]\d+)?(Z|[+-]\d{4})?$/);
    if (m) date = mkDate(+m[1], m[2], m[3], m[4], m[5] || '0', m[6] || '0', m[7] || '', m[8] || 'Z');
  }
  const ok = date && !isNaN(date.getTime());
  return { iso: ok ? date.toISOString().replace('.000Z', 'Z') : rawText, date: ok ? date : null, raw: rawText };
}

function mkDate(y, mo, d, h, mi, s, frac, tz) {
  let ms = 0;
  if (frac) ms = Math.round(parseFloat('0' + frac.replace(',', '.')) * 1000);
  let t = Date.UTC(y, +mo - 1, +d, +h, +mi, +s, ms);
  if (tz && tz !== 'Z') {
    const sign = tz[0] === '-' ? -1 : 1;
    t -= sign * ((+tz.slice(1, 3)) * 60 + (+tz.slice(3, 5))) * 60000;
  }
  return new Date(t);
}

/** X.501 Name (SEQUENCE OF SET OF AttributeTypeAndValue). */
export function decodeName(node, bytes) {
  const rdns = [];
  for (const set of childrenOf(node)) {
    for (const atv of childrenOf(set)) {
      const kids = childrenOf(atv);
      if (kids.length < 2 || kids[0].num !== 6) continue;
      const oid = decodeOID(content(bytes, kids[0]));
      const v = kids[1];
      const isStr = v.cls === 0 && [12, 18, 19, 20, 22, 26, 27, 28, 30].includes(v.num);
      const value = isStr ? decodeString(v, bytes) : '#' + hexOf(raw(bytes, v));
      rdns.push({ oid, name: oidName(oid), short: SHORT_NAMES[oid] || oidName(oid), value });
    }
  }
  return { rdns, text: rdns.map(r => r.short + '=' + r.value).join(', ') };
}

/** AlgorithmIdentifier SEQUENCE { OID, params } */
export function algName(node, bytes) {
  const kids = childrenOf(node);
  if (!kids.length || kids[0].num !== 6) return { oid: '', name: '(unknown)', params: null };
  const oid = decodeOID(content(bytes, kids[0]));
  return { oid, name: oidName(oid), params: kids[1] || null };
}

export function hexOf(c) {
  let s = '';
  for (let i = 0; i < c.length; i++) s += c[i].toString(16).padStart(2, '0');
  return s;
}

/** Human description of a node's tag, e.g. "SEQUENCE", "[0] constructed". */
export function tagName(node) {
  if (node.cls === 0) return UNIVERSAL[node.num] || ('universal ' + node.num);
  return '[' + (node.cls === 2 ? '' : CLASS_NAMES[node.cls] + ' ') + node.num + ']' + (node.constructed ? ' constructed' : '');
}
