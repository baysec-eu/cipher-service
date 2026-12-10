/**
 * PKI viewers: X.509 certificate (deep), certificate chain / bundle, PKCS#7 /
 * CMS, PKCS#10 CSR, CRL, OCSP request / response, PKCS#12, PKCS#8 and
 * traditional (encrypted) PEM private keys; converters to extract a public key
 * and to convert ECDSA signatures between DER, raw r||s and JOSE.
 *
 * Exports: VIEWERS, OPS, PARAMS, parseCertificate(bytes, tlv, opts), certInfo...
 */

import { readTLV, decodeOID, decodeTime, decodeString, hexOf } from '../binary/derReader.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { allPemBlocks, toB64, b64urlToBytes, bytesToB64url, encodeOut, OUTPUT_OPTIONS, readInput } from './common.js';
import { oidLabel } from './oids.js';
import { asn1Element, asn1Nodes, bigIntOf, diagnoseTLV } from './asn1View.js';
import {
  hashBytes, parseSpkiDer, verifySignature, CURVES, SIG_ALG, eqBytes, concat, describePbe, pbeDecrypt, dekInfoDecrypt,
  p12MacCheck, pbmac1Check, DIGEST_OID, derToRawSig, rawToDerSig, derTLV, derInt, derOid, publicFromPrivate, bigFrom, bitLen,
} from './pkiCrypto.js';
import { evpBytesToKey } from '../kdf/evpBytesToKey.js';

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
const R = (h) => rng(h.start, h.end - h.start);
function kids(bytes, h) {
  const out = [];
  if (!h || !h.constructed) return out;
  let p = h.cs;
  while (p < h.ce) {
    const t = readTLV(bytes, p, h.ce);
    if (!t || t.end <= p) { out.bad = diagnoseTLV(bytes, p, h.ce).msg; break; }
    out.push(t); p = t.end;
  }
  return out;
}
const C = (bytes, h) => bytes.subarray(h.cs, h.ce);
const oidOf = (bytes, h) => (h && h.cls === 0 && h.num === 6 ? decodeOID(C(bytes, h)) : '');
const colonHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0').toUpperCase()).join(':');
function timeOf(bytes, h) { const t = decodeTime(h, bytes); return { iso: t.iso, date: t.date, raw: t.raw }; }
function strOf(bytes, h) { return decodeString(h, bytes); }
function intStr(bytes, h) { return bigIntOf(C(bytes, h)).toString(); }
function intNum(bytes, h) { return Number(bigIntOf(C(bytes, h))); }
function generic(bytes, h, key) { const n = asn1Element(bytes, h, 0, { warnings: [], count: 0, maxNodes: 200000 }); if (key) n.key = key; return n; }
function algNode(bytes, h, key) {
  const k = kids(bytes, h);
  const oid = oidOf(bytes, k[0]);
  const n = node(key, 'AlgorithmIdentifier', oidLabel(oid), { raw: R(h), note: oid });
  if (k[1] && !(k[1].num === 5 && k[1].cls === 0)) n.children = [generic(bytes, k[1], 'parameters')];
  return { node: n, oid, params: k[1] || null };
}
const SHORT = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'STREET', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '2.5.4.17': 'postalCode', '2.5.4.4': 'SN', '2.5.4.42': 'GN', '2.5.4.12': 'title', '2.5.4.97': 'organizationIdentifier', '1.2.840.113549.1.9.1': 'emailAddress', '0.9.2342.19200300.100.1.25': 'DC', '0.9.2342.19200300.100.1.1': 'UID', '2.5.4.15': 'businessCategory', '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC', '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST', '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL' };
const STR_TAGS = [12, 18, 19, 20, 22, 26, 27, 28, 30];
/** X.501 Name from a readTLV node -> { text, rdns: [{ oid, name, short, value, h }] } */
export function nameOf(bytes, h) {
  const rdns = [];
  for (const set of kids(bytes, h)) {
    for (const atv of kids(bytes, set)) {
      const [t, v] = kids(bytes, atv);
      if (!t || !v || t.num !== 6) continue;
      const oid = oidOf(bytes, t);
      const value = v.cls === 0 && STR_TAGS.includes(v.num) ? strOf(bytes, v) : '#' + hexOf(bytes.subarray(v.start, v.end));
      rdns.push({ oid, name: oidLabel(oid), short: SHORT[oid] || oidLabel(oid), value, h: atv });
    }
  }
  return { rdns, text: rdns.map((r) => r.short + '=' + r.value).join(', ') };
}
function nameNode(bytes, h, key) {
  const nm = nameOf(bytes, h);
  const n = node(key, 'Name', nm.text, { raw: R(h), children: nm.rdns.map((r) => node(r.name, 'attribute', r.value, { raw: R(r.h), note: r.oid })) });
  return { node: n, text: nm.text, rdns: nm.rdns };
}
function ipText(b) {
  if (b.length === 4) return Array.from(b).join('.');
  if (b.length === 16) { const p = []; for (let i = 0; i < 16; i += 2) p.push(((b[i] << 8) | b[i + 1]).toString(16)); return p.join(':').replace(/(^|:)0(:0)+(:|$)/, '::'); }
  if (b.length === 8) return ipText(b.subarray(0, 4)) + '/' + ipText(b.subarray(4));
  if (b.length === 32) return ipText(b.subarray(0, 16)) + '/' + ipText(b.subarray(16));
  return hexOf(b);
}
const GN_TYPES = ['otherName', 'rfc822Name', 'dNSName', 'x400Address', 'directoryName', 'ediPartyName', 'uniformResourceIdentifier', 'iPAddress', 'registeredID'];

/** One GeneralName -> { type, value, node } */
export function generalName(bytes, h) {
  const type = h.cls === 2 ? GN_TYPES[h.num] || '[' + h.num + ']' : 'unexpected tag';
  let value = '';
  const n = node(type, 'GeneralName', '', { raw: R(h) });
  try {
    if (h.num === 1 || h.num === 2 || h.num === 6) value = new TextDecoder().decode(C(bytes, h));
    else if (h.num === 7) value = ipText(C(bytes, h));
    else if (h.num === 8) { value = decodeOID(C(bytes, h)); n.note = oidLabel(value); }
    else if (h.num === 4) { const inner = readTLV(bytes, h.cs, h.ce); if (inner) { const nm = nameNode(bytes, inner, 'name'); value = nm.text; n.children = nm.node.children; } }
    else if (h.num === 0) {
      const [t, v] = kids(bytes, h);
      const oid = oidOf(bytes, t);
      const inner = v ? readTLV(bytes, v.cs, v.ce) : null;
      let val = inner ? ([12, 19, 22, 26, 30].includes(inner.num) ? strOf(bytes, inner) : hexOf(C(bytes, inner))) : '';
      if (oid === '1.3.6.1.5.2.2' && inner) { // KRB5PrincipalName
        const pk = kids(bytes, inner);
        const realm = pk[0] ? strOf(bytes, readTLV(bytes, pk[0].cs, pk[0].ce)) : '';
        const nameSeq = pk[1] ? readTLV(bytes, pk[1].cs, pk[1].ce) : null;
        const pn = nameSeq ? kids(bytes, nameSeq) : [];
        const parts = pn[1] ? kids(bytes, readTLV(bytes, pn[1].cs, pn[1].ce)).map((x) => strOf(bytes, x)) : [];
        val = parts.join('/') + '@' + realm;
      }
      value = val;
      n.note = oidLabel(oid) + (oidLabel(oid) !== oid ? ' (' + oid + ')' : '');
    } else value = hexOf(C(bytes, h));
  } catch { value = hexOf(C(bytes, h)); }
  n.value = value;
  return { type, value, node: n };
}
function generalNames(bytes, h, key) {
  const n = node(key, 'GeneralNames', undefined, { raw: R(h), children: [] });
  const list = [];
  for (const k of kids(bytes, h)) { const g = generalName(bytes, k); n.children.push(g.node); list.push(g); }
  return { node: n, list };
}

// ---------------------------------------------------------------------------
// extensions
// ---------------------------------------------------------------------------
const KU_BITS = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];
const NS_BITS = ['SSL client', 'SSL server', 'S/MIME', 'Object signing', 'Reserved', 'SSL CA', 'S/MIME CA', 'Object signing CA'];
const REASONS = ['unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation', 'certificateHold', '(unused 7)', 'removeFromCRL', 'privilegeWithdrawn', 'aACompromise'];
const REASON_BITS = ['unused', 'keyCompromise', 'cACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation', 'certificateHold', 'privilegeWithdrawn', 'aACompromise'];
function bitNames(c, names) {
  const unused = c[0] || 0; const out = [];
  for (let i = 0; i < (c.length - 1) * 8 - unused; i++) if (c[1 + (i >> 3)] & (0x80 >> (i & 7))) out.push(names[i] || 'bit ' + i);
  return out;
}

function distPoints(bytes, h, key) {
  const n = node(key, 'DistributionPoints', undefined, { raw: R(h), children: [] });
  const urls = [];
  kids(bytes, h).forEach((dp, i) => {
    const d = node('distributionPoint ' + (i + 1), 'DistributionPoint', undefined, { raw: R(dp), children: [] });
    for (const k of kids(bytes, dp)) {
      if (k.num === 0) {
        const inner = readTLV(bytes, k.cs, k.ce);
        if (inner && inner.num === 0) { const g = generalNames(bytes, inner, 'fullName'); d.children.push(g.node); for (const x of g.list) if (x.type === 'uniformResourceIdentifier') urls.push(x.value); }
        else if (inner) d.children.push(generic(bytes, inner, 'nameRelativeToCRLIssuer'));
      } else if (k.num === 1) d.children.push(node('reasons', 'BIT STRING', bitNames(C(bytes, k), REASON_BITS).join(', '), { raw: R(k) }));
      else if (k.num === 2) d.children.push(generalNames(bytes, k, 'cRLIssuer').node);
    }
    n.children.push(d);
  });
  return { node: n, value: urls.join(', ') };
}

function policies(bytes, h, key) {
  const n = node(key, 'CertificatePolicies', undefined, { raw: R(h), children: [] });
  const names = [];
  for (const pi of kids(bytes, h)) {
    const [po, quals] = kids(bytes, pi);
    const oid = oidOf(bytes, po);
    names.push(oidLabel(oid));
    const p = node(oidLabel(oid), 'policy', oid, { raw: R(pi), children: [] });
    for (const q of kids(bytes, quals)) {
      const [qo, qv] = kids(bytes, q);
      const qid = oidOf(bytes, qo);
      if (qid === '1.3.6.1.5.5.7.2.1' && qv) p.children.push(node('CPS', 'qualifier', strOf(bytes, qv), { raw: R(q) }));
      else if (qid === '1.3.6.1.5.5.7.2.2' && qv) {
        const un = node('userNotice', 'qualifier', undefined, { raw: R(q), children: [] });
        for (const u of kids(bytes, qv)) {
          if (u.num === 16) {
            const [org, nums] = kids(bytes, u);
            if (org) un.children.push(node('organization', 'string', strOf(bytes, org)));
            if (nums) un.children.push(node('noticeNumbers', 'integers', kids(bytes, nums).map((x) => intStr(bytes, x)).join(', ')));
          } else un.children.push(node('explicitText', 'string', strOf(bytes, u)));
        }
        p.children.push(un);
      } else if (qv) p.children.push(generic(bytes, qv, oidLabel(qid)));
    }
    n.children.push(p);
  }
  return { node: n, value: names.join(', ') };
}

function scts(bytes, h, key, res) {
  // extnValue content is an OCTET STRING holding the TLS-encoded SignedCertificateTimestampList
  const inner = readTLV(bytes, h.cs, h.ce);
  const n = node(key, 'SignedCertificateTimestampList', undefined, { raw: R(h), children: [] });
  if (!inner || inner.num !== 4) { n.value = hexOf(C(bytes, h)); return { node: n, value: 'unparsed' }; }
  const b = C(bytes, inner);
  const base = inner.cs;
  const total = (b[0] << 8) | b[1];
  if (total + 2 !== b.length) res.warnings.push('SCT list length ' + total + ' does not match the extension size ' + (b.length - 2) + '.');
  let p = 2; let i = 0;
  const HASH = { 0: 'none', 1: 'md5', 2: 'sha1', 3: 'sha224', 4: 'sha256', 5: 'sha384', 6: 'sha512' };
  const SIG = { 0: 'anonymous', 1: 'rsa', 2: 'dsa', 3: 'ecdsa' };
  while (p + 2 <= b.length) {
    const len = (b[p] << 8) | b[p + 1];
    const s = p + 2; const e = s + len;
    if (e > b.length || len < 47) { res.warnings.push('SCT ' + (i + 1) + ' at offset ' + (base + p) + ' is truncated.'); break; }
    const ver = b[s];
    const logId = b.subarray(s + 1, s + 33);
    let ts = 0n; for (let k = 0; k < 8; k++) ts = (ts << 8n) | BigInt(b[s + 33 + k]);
    const extLen = (b[s + 41] << 8) | b[s + 42];
    const q = s + 43 + extLen;
    const ha = b[q], sa = b[q + 1];
    const sigLen = (b[q + 2] << 8) | b[q + 3];
    const ms = Number(ts);
    n.children.push(node('SCT ' + (++i), 'SignedCertificateTimestamp', undefined, { raw: rng(base + p, len + 2), children: [
      node('version', 'uint8', 'v' + (ver + 1), { note: String(ver) }),
      node('logID', 'bytes', toB64(logId), { note: colonHex(logId) }),
      node('timestamp', 'uint64', String(ts), { note: new Date(ms).toISOString() }),
      node('extensions', 'bytes', extLen ? hexOf(b.subarray(s + 43, q)) : 'none'),
      node('signature', 'digitally-signed', hexOf(b.subarray(q + 4, q + 4 + sigLen)), { note: (SIG[sa] ? (sa === 3 ? 'ecdsa' : SIG[sa]) : 'sig ' + sa) + '-with-' + (HASH[ha] || 'hash ' + ha) }),
    ] }));
    p = e;
  }
  return { node: n, value: i + ' SCT' + (i === 1 ? '' : 's') };
}

/**
 * Decode one Extension SEQUENCE. Returns { oid, critical, node, value, decoded: {...} }
 */
export function decodeExtension(bytes, h, res) {
  const k = kids(bytes, h);
  const oid = oidOf(bytes, k[0]);
  let critical = false; let vi = 1;
  if (k[1] && k[1].num === 1 && k[1].cls === 0) { critical = C(bytes, k[1])[0] !== 0; vi = 2; }
  const ov = k[vi];
  const name = oidLabel(oid);
  const out = { oid, critical, name, decoded: {} };
  const n = node(name, 'extension', undefined, { raw: R(h), note: oid + (critical ? ', critical' : ''), children: [] });
  out.node = n;
  if (!ov) { n.flag = 'medium'; res.warnings.push('Extension ' + name + ' has no value.'); return out; }
  const v = readTLV(bytes, ov.cs, ov.ce);
  const d = out.decoded;
  try {
    if (!v || v.end !== ov.ce) {
      // some private extensions carry raw bytes instead of DER
      n.value = hexOf(C(bytes, ov));
      n.note += '; raw value (not DER)';
      out.value = n.value;
      return out;
    }
    switch (oid) {
      case '2.5.29.17': case '2.5.29.18': case '2.5.29.29': {
        const g = generalNames(bytes, v, 'names'); n.children = g.node.children; d.names = g.list;
        n.value = g.list.map((x) => x.type.replace('uniformResourceIdentifier', 'URI').replace('iPAddress', 'IP').replace('dNSName', 'DNS').replace('rfc822Name', 'email') + ':' + x.value).join(', ');
        break;
      }
      case '2.5.29.15': { const names = bitNames(C(bytes, v), KU_BITS); d.ku = names; n.value = names.join(', '); break; }
      case '2.16.840.1.113730.1.1': { n.value = bitNames(C(bytes, v), NS_BITS).join(', '); break; }
      case '2.5.29.37': { const list = kids(bytes, v).map((x) => oidOf(bytes, x)); d.eku = list; n.value = list.map(oidLabel).join(', '); n.children = kids(bytes, v).map((x) => node(oidLabel(oidOf(bytes, x)), 'KeyPurposeId', oidOf(bytes, x), { raw: R(x) })); break; }
      case '2.5.29.19': {
        const bk = kids(bytes, v); d.ca = false;
        for (const x of bk) { if (x.num === 1) d.ca = C(bytes, x)[0] !== 0; if (x.num === 2) d.pathLen = intNum(bytes, x); }
        n.value = 'CA:' + (d.ca ? 'TRUE' : 'FALSE') + (d.pathLen !== undefined ? ', pathlen:' + d.pathLen : '');
        break;
      }
      case '2.5.29.14': d.ski = C(bytes, v); n.value = colonHex(d.ski); break;
      case '2.5.29.35': {
        const parts = [];
        for (const x of kids(bytes, v)) {
          if (x.num === 0) { d.akiKeyId = C(bytes, x); parts.push('keyid:' + colonHex(d.akiKeyId)); n.children.push(node('keyIdentifier', 'bytes', colonHex(d.akiKeyId), { raw: R(x) })); }
          else if (x.num === 1) { const g = generalNames(bytes, x, 'authorityCertIssuer'); n.children.push(g.node); parts.push('issuer:' + g.list.map((y) => y.value).join(';')); }
          else if (x.num === 2) { d.akiSerial = hexOf(C(bytes, x)); n.children.push(node('authorityCertSerialNumber', 'INTEGER', colonHex(C(bytes, x)), { raw: R(x) })); parts.push('serial:' + colonHex(C(bytes, x))); }
        }
        n.value = parts.join(', ');
        break;
      }
      case '1.3.6.1.5.5.7.1.1': case '1.3.6.1.5.5.7.1.11': {
        const vals = [];
        for (const ad of kids(bytes, v)) {
          const [m, loc] = kids(bytes, ad);
          const g = loc ? generalName(bytes, loc) : { value: '', node: node('location', 'GeneralName', '') };
          const mo = oidOf(bytes, m);
          vals.push(oidLabel(mo) + ' - ' + g.value);
          n.children.push(node(oidLabel(mo), 'AccessDescription', g.value, { raw: R(ad), note: mo }));
          if (mo === '1.3.6.1.5.5.7.48.1') (d.ocsp = d.ocsp || []).push(g.value);
          if (mo === '1.3.6.1.5.5.7.48.2') (d.caIssuers = d.caIssuers || []).push(g.value);
        }
        n.value = vals.join(', ');
        break;
      }
      case '2.5.29.31': case '2.5.29.46': { const dp = distPoints(bytes, v, 'points'); n.children = dp.node.children; n.value = dp.value; d.urls = dp.value; break; }
      case '2.5.29.32': case '1.3.6.1.4.1.311.21.10': { const p = policies(bytes, v, 'policies'); n.children = p.node.children; n.value = p.value; d.policies = p.node.children.map((x) => x.value); break; }
      case '2.5.29.30': {
        for (const sub of kids(bytes, v)) {
          const label = sub.num === 0 ? 'permittedSubtrees' : 'excludedSubtrees';
          const sn = node(label, 'GeneralSubtrees', undefined, { raw: R(sub), children: [] });
          for (const st of kids(bytes, sub)) {
            const [base, ...mm] = kids(bytes, st);
            const g = generalName(bytes, base);
            const extra = mm.map((x) => (x.num === 0 ? 'min ' : 'max ') + intStr(bytes, x)).join(', ');
            g.node.note = [g.node.note, extra].filter(Boolean).join('; ');
            sn.children.push(g.node);
          }
          n.children.push(sn);
        }
        n.value = n.children.map((x) => x.key.replace('Subtrees', '') + ': ' + x.children.map((y) => y.key.replace('dNSName', 'DNS').replace('iPAddress', 'IP').replace('rfc822Name', 'email') + ':' + y.value).join(', ')).join('; ');
        break;
      }
      case '2.5.29.36': {
        n.value = kids(bytes, v).map((x) => (x.num === 0 ? 'requireExplicitPolicy:' : 'inhibitPolicyMapping:') + intStr(bytes, x)).join(', ');
        break;
      }
      case '2.5.29.54': case '2.5.29.20': case '2.5.29.27': case '1.3.6.1.4.1.311.21.1': {
        n.value = intStr(bytes, v);
        if (oid === '1.3.6.1.4.1.311.21.1') { const x = intNum(bytes, v); n.note += '; cert index ' + (x & 0xffff) + ', key index ' + (x >>> 16); }
        if (oid === '2.5.29.20') d.crlNumber = n.value;
        break;
      }
      case '2.5.29.33': n.value = kids(bytes, v).map((m) => kids(bytes, m).map((x) => oidLabel(oidOf(bytes, x))).join(' -> ')).join(', '); break;
      case '1.3.6.1.4.1.11129.2.4.2': { const s = scts(bytes, ov, 'scts', res); n.children = s.node.children; n.value = s.value; d.sctCount = s.node.children.length; break; }
      case '1.3.6.1.4.1.11129.2.4.3': n.value = 'present (this is a precertificate)'; d.poison = true; break;
      case '1.3.6.1.5.5.7.1.24': { const FEAT = { 5: 'status_request', 17: 'status_request_v2' }; n.value = kids(bytes, v).map((x) => FEAT[intNum(bytes, x)] || intStr(bytes, x)).join(', '); break; }
      case '1.3.6.1.4.1.311.21.7': { const [t, maj, min] = kids(bytes, v); n.value = oidOf(bytes, t) + (maj ? ' v' + intStr(bytes, maj) + (min ? '.' + intStr(bytes, min) : '') : ''); break; }
      case '1.3.6.1.4.1.311.20.2': case '2.16.840.1.113730.1.13': n.value = strOf(bytes, v); break;
      case '1.3.6.1.4.1.311.21.2': n.value = colonHex(C(bytes, v)); break;
      case '2.5.29.21': { const r = intNum(bytes, v); n.value = REASONS[r] || String(r); d.reason = n.value; break; }
      case '2.5.29.24': { const t = timeOf(bytes, v); n.value = t.iso; break; }
      case '2.5.29.28': {
        const parts = [];
        for (const x of kids(bytes, v)) {
          if (x.num === 0) { const inner = readTLV(bytes, x.cs, x.ce); if (inner && inner.num === 0) { const g = generalNames(bytes, inner, 'fullName'); n.children.push(g.node); parts.push('fullName: ' + g.list.map((y) => y.value).join(', ')); } }
          else parts.push(['', 'onlyContainsUserCerts', 'onlyContainsCACerts', 'onlySomeReasons', 'indirectCRL', 'onlyContainsAttributeCerts'][x.num] || '[' + x.num + ']');
        }
        n.value = parts.join('; ');
        break;
      }
      case '1.3.6.1.5.5.7.48.1.2': n.value = hexOf(C(bytes, v)); break;
      case '1.3.6.1.4.1.311.25.2': {
        // SEQUENCE { [0] { OID objectSid, [0] OCTET STRING sid } }
        const t = /S-1-[0-9-]+/.exec(new TextDecoder().decode(C(bytes, ov)));
        n.value = t ? t[0] : hexOf(C(bytes, v));
        break;
      }
      default: n.children = [generic(bytes, v, 'value')]; n.value = undefined;
    }
  } catch (e) {
    n.flag = 'medium';
    n.children = [node('raw', 'bytes', hexOf(C(bytes, ov)))];
    res.warnings.push('Extension ' + name + ' could not be decoded: ' + e.message + '.');
  }
  out.value = n.value;
  return out;
}

// ---------------------------------------------------------------------------
// public key info
// ---------------------------------------------------------------------------
export function spkiInfo(bytes, h) {
  const raw = bytes.subarray(h.start, h.end);
  const sp = parseSpkiDer(raw);
  const info = { raw, sp, type: '?', bits: 0, desc: '' };
  const n = node('subjectPublicKeyInfo', 'SubjectPublicKeyInfo', undefined, { raw: R(h), children: [] });
  const [alg, bits] = kids(bytes, h);
  if (alg) n.children.push(algNode(bytes, alg, 'algorithm').node);
  if (!sp) { n.flag = 'medium'; return { node: n, info }; }
  const a = sp.algOid;
  if (sp.rsa) {
    info.type = a === '1.2.840.113549.1.1.10' ? 'RSA-PSS' : 'RSA'; info.bits = sp.rsa.bits; info.e = sp.rsa.e;
    info.desc = info.type + ' ' + info.bits + ' bits, e=' + sp.rsa.e;
    n.children.push(node('modulus', 'INTEGER', hexOf(sp.rsa.nBytes), { note: sp.rsa.bits + ' bits' }), node('publicExponent', 'INTEGER', sp.rsa.e.toString()));
  } else if (a === '1.2.840.10045.2.1') {
    const c = CURVES[sp.paramsOid];
    info.type = 'EC'; info.curve = c ? c.name : oidLabel(sp.paramsOid); info.bits = c ? (c.name === 'P-521' ? 521 : c.size * 8) : (sp.key.length - 1) * 4;
    info.desc = 'EC ' + info.curve + ' (' + info.bits + ' bits)';
    n.children.push(node('curve', 'OID', sp.paramsOid || '(explicit parameters)', { note: info.curve }), node('point', 'BIT STRING', hexOf(sp.key), { note: sp.key[0] === 4 ? 'uncompressed' : sp.key[0] === 2 || sp.key[0] === 3 ? 'compressed' : 'unknown form' }));
  } else if (['1.3.101.112', '1.3.101.113', '1.3.101.110', '1.3.101.111'].includes(a)) {
    info.type = oidLabel(a); info.bits = { '1.3.101.112': 256, '1.3.101.113': 456, '1.3.101.110': 256, '1.3.101.111': 448 }[a];
    info.desc = info.type;
    n.children.push(node('publicKey', 'BIT STRING', hexOf(sp.key)));
  } else if (a === '1.2.840.10040.4.1') {
    const pk = sp.paramsNode ? kids(raw, sp.paramsNode) : [];
    const p = pk[0] ? C(raw, pk[0]) : new Uint8Array(0);
    info.type = 'DSA'; info.bits = bitLen(p); info.desc = 'DSA ' + info.bits + ' bits';
    n.children.push(node('publicKey', 'BIT STRING', hexOf(sp.key)));
  } else {
    info.type = oidLabel(a); info.desc = oidLabel(a) + ' (' + sp.key.length + ' byte key)';
    n.children.push(node('publicKey', 'BIT STRING', hexOf(sp.key)));
  }
  info.pin = toB64(hashBytes('sha256', raw));
  n.value = info.desc;
  n.children.push(node('SPKI SHA-256 pin', 'derived', info.pin, { note: 'SPKI SHA-256 pin', help: 'base64 of SHA-256 over the DER SubjectPublicKeyInfo (HPKP / pinning format)' }));
  return { node: n, info };
}

// ---------------------------------------------------------------------------
// certificate
// ---------------------------------------------------------------------------
function looksLikeCert(bytes, h) {
  if (!h || h.num !== 16 || !h.constructed) return false;
  const k = kids(bytes, h);
  if (k.length !== 3 || k[0].num !== 16 || k[1].num !== 16 || k[2].num !== 3) return false;
  const t = kids(bytes, k[0]);
  const i = t[0] && t[0].cls === 2 && t[0].num === 0 ? 1 : 0;
  return t.length >= 6 + i && t[i].num === 2 && t[i + 1].num === 16 && t[i + 2].num === 16 && t[i + 3].num === 16;
}

/**
 * Parse a Certificate TLV. Returns { node, info } where info holds the facts the
 * chain / finding logic needs.
 */
export function parseCertificate(bytes, h, res, opts = {}) {
  const info = { exts: {}, extList: [] };
  const top = node(opts.key || 'certificate', 'Certificate', undefined, { raw: R(h), children: [] });
  const [tbs, sigAlg, sigVal] = kids(bytes, h);
  if (!tbs) { top.flag = 'high'; res.warnings.push('Certificate has no tbsCertificate.'); return { node: top, info }; }
  info.der = bytes.subarray(h.start, h.end);
  info.tbsRaw = bytes.subarray(tbs.start, tbs.end);
  info.sha1 = colonHex(hashBytes('sha1', info.der));
  info.sha256 = colonHex(hashBytes('sha256', info.der));
  const tn = node('tbsCertificate', 'TBSCertificate', undefined, { raw: R(tbs), children: [] });
  top.children.push(tn);
  const t = kids(bytes, tbs);
  if (t.bad) res.warnings.push('tbsCertificate: ' + t.bad + '.');
  let i = 0;
  info.version = 1;
  if (t[0] && t[0].cls === 2 && t[0].num === 0) { const v = readTLV(bytes, t[0].cs, t[0].ce); info.version = v ? intNum(bytes, v) + 1 : 1; tn.children.push(node('version', 'INTEGER', 'v' + info.version, { raw: R(t[0]) })); i = 1; }
  else tn.children.push(node('version', 'default', 'v1'));
  const ser = t[i++];
  if (ser) {
    const sb = C(bytes, ser);
    info.serialHex = hexOf(sb); info.serialBytes = sb;
    tn.children.push(node('serialNumber', 'INTEGER', colonHex(sb), { raw: R(ser), note: bigIntOf(sb).toString() + ' (' + sb.length + ' bytes)' }));
  }
  const ia = t[i++];
  if (ia) { const a = algNode(bytes, ia, 'signature'); tn.children.push(a.node); info.tbsSigOid = a.oid; }
  const iss = t[i++];
  if (iss) { const nm = nameNode(bytes, iss, 'issuer'); tn.children.push(nm.node); info.issuer = nm.text; info.issuerRaw = bytes.subarray(iss.start, iss.end); }
  const val = t[i++];
  if (val) {
    const [nb, na] = kids(bytes, val);
    const vn = node('validity', 'Validity', undefined, { raw: R(val), children: [] });
    if (nb) { const x = timeOf(bytes, nb); info.notBefore = x.date; vn.children.push(node('notBefore', nb.num === 23 ? 'UTCTime' : 'GeneralizedTime', x.raw, { raw: R(nb), note: x.iso })); }
    if (na) { const x = timeOf(bytes, na); info.notAfter = x.date; vn.children.push(node('notAfter', na.num === 23 ? 'UTCTime' : 'GeneralizedTime', x.raw, { raw: R(na), note: x.iso })); }
    if (info.notBefore && info.notAfter) vn.note = Math.round((info.notAfter - info.notBefore) / 86400000) + ' days';
    tn.children.push(vn);
  }
  const sub = t[i++];
  if (sub) { const nm = nameNode(bytes, sub, 'subject'); tn.children.push(nm.node); info.subject = nm.text; info.subjectRaw = bytes.subarray(sub.start, sub.end); info.subjectRdns = nm.rdns; }
  const spk = t[i++];
  if (spk) { const s = spkiInfo(bytes, spk); tn.children.push(s.node); info.key = s.info; }
  for (; i < t.length; i++) {
    const x = t[i];
    if (x.cls === 2 && (x.num === 1 || x.num === 2)) tn.children.push(node(x.num === 1 ? 'issuerUniqueID' : 'subjectUniqueID', 'BIT STRING', hexOf(C(bytes, x).subarray(1)), { raw: R(x) }));
    else if (x.cls === 2 && x.num === 3) {
      const seq = readTLV(bytes, x.cs, x.ce);
      const en = node('extensions', 'Extensions', undefined, { raw: R(x), children: [] });
      const seen = new Set();
      for (const e of kids(bytes, seq)) {
        const d = decodeExtension(bytes, e, res);
        if (seen.has(d.oid)) finding(res, 'medium', 'Duplicate extension ' + d.name, 'RFC 5280 forbids repeating an extension.', 'extensions');
        seen.add(d.oid);
        info.exts[d.oid] = d; info.extList.push(d);
        en.children.push(d.node);
      }
      en.note = en.children.length + ' extensions';
      tn.children.push(en);
    } else tn.children.push(generic(bytes, x, 'unexpected element'));
  }
  if (sigAlg) { const a = algNode(bytes, sigAlg, 'signatureAlgorithm'); top.children.push(a.node); info.sigOid = a.oid; info.sigParams = { node: a.params, bytes }; }
  if (sigVal) { info.sig = C(bytes, sigVal).subarray(1); top.children.push(node('signatureValue', 'BIT STRING', hexOf(info.sig), { raw: R(sigVal), note: info.sig.length + ' bytes' })); }
  top.children.push(node('fingerprints', 'derived', undefined, { children: [node('SHA-1', 'digest', info.sha1), node('SHA-256', 'digest', info.sha256)] }));
  info.selfIssued = !!(info.issuerRaw && info.subjectRaw && eqBytes(info.issuerRaw, info.subjectRaw));
  const bc = info.exts['2.5.29.19'];
  info.isCA = !!(bc && bc.decoded.ca);
  info.ski = info.exts['2.5.29.14'] && info.exts['2.5.29.14'].decoded.ski;
  info.akiKeyId = info.exts['2.5.29.35'] && info.exts['2.5.29.35'].decoded.akiKeyId;
  info.cn = (info.subjectRdns || []).filter((r) => r.oid === '2.5.4.3').map((r) => r.value).pop();
  top.value = info.subject;
  if (info.selfIssued && info.key) info.selfSig = verifySignature(info.sigOid, info.sigParams, info.tbsRaw, info.sig || new Uint8Array(0), info.key.sp);
  return { node: top, info };
}

const SHORT_LEAF_DATE = Date.UTC(2020, 8, 1);

export function certFindings(res, info, now, path = '') {
  const p = (s) => (path ? path + '.' : '') + s;
  const sa = SIG_ALG[info.sigOid];
  if (info.tbsSigOid && info.sigOid && info.tbsSigOid !== info.sigOid) finding(res, 'high', 'Signature algorithm mismatch', 'tbsCertificate says ' + oidLabel(info.tbsSigOid) + ', outer says ' + oidLabel(info.sigOid) + '.', p('signatureAlgorithm'));
  const root = info.selfIssued;
  if (sa && (sa.hash === 'md5' || sa.hash === 'md2')) finding(res, 'high', oidLabel(info.sigOid) + ' signature', 'MD5 / MD2 signatures are forgeable (collision attacks).' + (root ? ' Self-signed: the signature is not relied upon for trust, but the certificate should be replaced.' : ''), p('signatureAlgorithm'));
  else if (sa && sa.hash === 'sha1') finding(res, 'medium', 'SHA-1 signature', 'SHA-1 certificate signatures are deprecated (chosen-prefix collisions are practical).' + (root ? ' Self-signed: the signature is not relied upon for trust.' : ''), p('signatureAlgorithm'));
  const k = info.key || {};
  if (k.type === 'RSA' || k.type === 'RSA-PSS') {
    if (k.bits < 1024) finding(res, 'high', 'RSA key of ' + k.bits + ' bits', 'Factorable with modest resources.', p('subjectPublicKeyInfo'));
    else if (k.bits < 2048) finding(res, 'high', 'RSA key of ' + k.bits + ' bits', 'Below the 2048-bit minimum.', p('subjectPublicKeyInfo'));
    if (k.e === 3n) finding(res, 'low', 'RSA public exponent 3', 'Legal but fragile with poor padding implementations.', p('subjectPublicKeyInfo'));
    else if (k.e !== undefined && (k.e < 3n || k.e % 2n === 0n)) finding(res, 'high', 'Invalid RSA public exponent ' + k.e, '', p('subjectPublicKeyInfo'));
  }
  if (k.type === 'EC' && k.bits && k.bits < 224) finding(res, 'medium', 'EC key on ' + k.curve, 'Curve below 224 bits.', p('subjectPublicKeyInfo'));
  if (k.type === 'DSA') finding(res, 'medium', 'DSA key', 'DSA is deprecated' + (k.bits < 2048 ? ' and this key is below 2048 bits' : '') + '.', p('subjectPublicKeyInfo'));
  if (info.notAfter && info.notAfter.getTime() < now) finding(res, 'medium', 'Certificate expired', 'notAfter ' + info.notAfter.toISOString() + ' (' + Math.round((now - info.notAfter.getTime()) / 86400000) + ' days ago).', p('validity.notAfter'));
  if (info.notBefore && info.notBefore.getTime() > now) finding(res, 'medium', 'Certificate not yet valid', 'notBefore ' + info.notBefore.toISOString() + '.', p('validity.notBefore'));
  if (info.selfIssued) {
    const ok = info.selfSig && info.selfSig.ok;
    finding(res, 'info', ok ? 'Self-signed certificate' : 'Self-issued certificate (issuer = subject)', ok ? 'Signature verifies with its own key (' + info.selfSig.detail + ').' : 'Signature ' + (info.selfSig ? (info.selfSig.ok === false ? 'does NOT verify with its own key: ' : 'not checked: ') + info.selfSig.detail : 'not checked') + '.', p('issuer'));
  }
  const eku = info.exts['2.5.29.37'] ? info.exts['2.5.29.37'].decoded.eku : null;
  const tlsLeaf = !info.isCA && (eku ? eku.includes('1.3.6.1.5.5.7.3.1') : !info.selfIssued && info.version === 3 && !!info.exts['2.5.29.17']);
  if (tlsLeaf && info.notBefore && info.notAfter && info.notBefore.getTime() >= SHORT_LEAF_DATE) {
    const days = (info.notAfter - info.notBefore) / 86400000;
    if (days > 398) finding(res, 'low', 'TLS leaf validity of ' + Math.round(days) + ' days', 'Publicly trusted TLS certificates issued after 2020-09-01 may not exceed 398 days.', p('validity'));
  }
  if (eku && eku.includes('1.3.6.1.5.5.7.3.1') && !info.isCA && !info.exts['2.5.29.17']) finding(res, 'medium', 'TLS server certificate without subjectAltName', 'Browsers ignore the CN; the certificate matches no host name.', p('extensions'));
  if (eku && eku.includes('2.5.29.37.0')) finding(res, 'low', 'anyExtendedKeyUsage', 'The certificate is valid for every purpose.', p('extensions.extKeyUsage'));
  const san = info.exts['2.5.29.17'];
  if (san) for (const g of san.decoded.names || []) if (g.type === 'dNSName' && /^\*\./.test(g.value)) { finding(res, 'info', 'Wildcard name ' + g.value, '', p('extensions.subjectAltName')); }
  if (info.isCA) {
    const ku = info.exts['2.5.29.15'];
    if (ku && !ku.decoded.ku.includes('keyCertSign')) finding(res, 'medium', 'CA certificate without keyCertSign', 'basicConstraints CA:TRUE but key usage does not allow signing certificates.', p('extensions.keyUsage'));
    if (info.exts['2.5.29.19'] && !info.exts['2.5.29.19'].critical) finding(res, 'low', 'basicConstraints not critical on a CA', 'RFC 5280 requires it to be critical for CA certificates.', p('extensions.basicConstraints'));
  } else if (info.exts['2.5.29.15'] && info.exts['2.5.29.15'].decoded.ku.includes('keyCertSign')) finding(res, 'medium', 'keyCertSign without CA:TRUE', 'Key usage allows certificate signing but basicConstraints is not CA.', p('extensions.keyUsage'));
  if (info.version < 3 && !info.selfIssued) finding(res, 'low', 'X.509 v' + info.version + ' certificate', 'No extensions; cannot express constraints.', p('version'));
  if (info.serialBytes) {
    if (info.serialBytes.length > 20) finding(res, 'low', 'Serial number longer than 20 bytes', info.serialBytes.length + ' bytes.', p('serialNumber'));
    if (info.serialBytes[0] & 0x80) finding(res, 'low', 'Negative serial number', '', p('serialNumber'));
    if (info.serialBytes.every((b) => b === 0)) finding(res, 'low', 'Zero serial number', '', p('serialNumber'));
  }
  for (const e of info.extList) {
    if (e.critical && /^\d/.test(e.name)) finding(res, 'medium', 'Unknown critical extension ' + e.oid, 'Verifiers that do not understand it must reject the certificate.', p('extensions'));
  }
  if (info.exts['1.3.6.1.4.1.11129.2.4.3']) finding(res, 'info', 'Precertificate', 'Contains the CT poison extension; not usable as a certificate.', p('extensions'));
  if (info.exts['2.5.29.30']) finding(res, 'info', 'Name constraints present', info.exts['2.5.29.30'].value, p('extensions.nameConstraints'));
}

function certSummary(res, info) {
  sum(res, 'Subject', info.subject);
  sum(res, 'Issuer', info.issuer + (info.selfIssued ? ' (self-issued)' : ''));
  sum(res, 'Serial', info.serialHex);
  if (info.notBefore && info.notAfter) sum(res, 'Validity', info.notBefore.toISOString().slice(0, 10) + ' to ' + info.notAfter.toISOString().slice(0, 10));
  sum(res, 'Key', info.key && info.key.desc);
  sum(res, 'Signature', oidLabel(info.sigOid || ''));
  const san = info.exts['2.5.29.17'];
  if (san) sum(res, 'Names', san.value);
  sum(res, 'SHA-256', info.sha256);
  if (info.key) sum(res, 'SPKI pin', info.key.pin);
}

// ---------------------------------------------------------------------------
// input helpers
// ---------------------------------------------------------------------------
const PEM_LABEL = /-----BEGIN ([A-Z0-9 ]+)-----/;
function pemOrBytes(bytes, text, labels) {
  if (text != null && text.includes('-----BEGIN ')) {
    const blocks = allPemBlocks(text).filter((b) => !labels || labels.test(b.label));
    if (blocks.length && blocks[0].bytes) return { bytes: blocks[0].bytes, label: blocks[0].label, headers: blocks[0].headers, blocks, fromPem: true };
  }
  return { bytes, label: null, headers: {}, blocks: [], fromPem: false };
}
function topTlv(res, bytes) {
  const h = readTLV(bytes, 0, bytes.length);
  if (!h) { res.warnings.push('Not DER: ' + diagnoseTLV(bytes, 0, bytes.length).msg + '.'); return null; }
  if (h.end !== bytes.length) res.warnings.push((bytes.length - h.end) + ' trailing bytes after the structure (offset ' + h.end + ').');
  return h;
}
function partial(res, bytes) {
  // fall back to the generic ASN.1 tree so malformed input still shows what could be decoded
  const a = asn1Nodes(bytes, 0, bytes.length, { listing: false });
  for (const w of a.warnings) if (!res.warnings.includes(w)) res.warnings.push(w);
  if (a.nodes.length === 1 && a.nodes[0].type === 'error' && !(a.nodes[0].children && a.nodes[0].children.length)) return [];
  return a.nodes;
}
function nowOf(opts) { return opts && opts.now !== undefined ? Number(opts.now) : Date.now(); }

function x509Detect(bytes, text) {
  if (text != null) {
    const m = PEM_LABEL.exec(text);
    // PEM text: the decoded block (an unwrap candidate) is parsed instead, so byte ranges stay valid
    return 0;
  }
  const h = readTLV(bytes, 0, bytes.length);
  return looksLikeCert(bytes, h) ? 0.92 : 0;
}

const x509Viewer = {
  id: 'x509', label: 'X.509 certificate', group: 'PKI and keys',
  detect: x509Detect,
  parse: safeParse('X.509 certificate', (bytes0, text, opts) => {
    const res = result('X.509 certificate');
    const src = pemOrBytes(bytes0, text, /CERTIFICATE/);
    const bytes = src.bytes;
    if (src.blocks.length > 1) res.warnings.push(src.blocks.length + ' certificates in the input; showing the first (use the chain viewer for all).');
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    if (!looksLikeCert(bytes, h)) {
      res.warnings.push('Structure is not SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }; showing the generic ASN.1 tree.');
      res.tree.children = [generic(bytes, h)];
      return res;
    }
    const c = parseCertificate(bytes, h, res);
    res.ok = true;
    res.tree = c.node;
    res.format = 'X.509 v' + c.info.version + ' certificate' + (c.info.exts['1.3.6.1.4.1.11129.2.4.3'] ? ' (precertificate)' : '');
    certSummary(res, c.info);
    certFindings(res, c.info, nowOf(opts));
    if (src.fromPem) res.layers = ['PEM ' + src.label];
    return res;
  }),
};

// ---------------------------------------------------------------------------
// PKCS#7 / CMS
// ---------------------------------------------------------------------------
const CT_SIGNED = '1.2.840.113549.1.7.2';
function issuerSerial(bytes, h) {
  const [nm, ser] = kids(bytes, h);
  return { issuer: nm ? nameOf(bytes, nm).text : '', serial: ser ? hexOf(C(bytes, ser)) : '' };
}

// rsaEncryption / ecPublicKey in SignerInfo.signatureAlgorithm combine with the digest algorithm
const RSA_WITH = { md5: '1.2.840.113549.1.1.4', sha1: '1.2.840.113549.1.1.5', sha224: '1.2.840.113549.1.1.14', sha256: '1.2.840.113549.1.1.11', sha384: '1.2.840.113549.1.1.12', sha512: '1.2.840.113549.1.1.13' };
const ECDSA_WITH = { sha1: '1.2.840.10045.4.1', sha224: '1.2.840.10045.4.3.1', sha256: '1.2.840.10045.4.3.2', sha384: '1.2.840.10045.4.3.3', sha512: '1.2.840.10045.4.3.4' };

function stripZeros(h) { return String(h || '').toLowerCase().replace(/^(00)+(?=..)/, ''); }

/** Verify one SignerInfo against the certificates in the same SignedData (where primitives exist). */
function verifySigner(res, sv, out) {
  const kids0 = sv.node.children;
  const cert = out.certs.find((c) => (sv.serial && stripZeros(c.info.serialHex) === stripZeros(sv.serial)) || (sv.ski && c.info.ski && eqBytes(c.info.ski, sv.ski)));
  const dname = DIGEST_OID[sv.digestOid];
  if (sv.messageDigest && out.content && dname) {
    const ok = eqBytes(hashBytes(dname, out.content), sv.messageDigest);
    kids0.push(node('messageDigest check', 'check', ok ? 'match' : 'MISMATCH', { flag: ok ? undefined : 'high', note: dname + ' of the content' }));
    if (!ok) finding(res, 'high', 'Signed content digest mismatch', sv.node.key + ': the messageDigest attribute does not match the encapsulated content.', sv.node.key);
  }
  if (!cert) { kids0.push(node('verification', 'check', 'not checked', { note: 'signer certificate not included' })); return; }
  let oid = sv.sigOid;
  if (oid === '1.2.840.113549.1.1.1' && dname) oid = RSA_WITH[dname] || oid;
  else if (oid === '1.2.840.10045.2.1' && dname) oid = ECDSA_WITH[dname] || oid;
  const data = sv.signedAttrs || out.content;
  if (!data || !sv.sig) { kids0.push(node('verification', 'check', 'not checked', { note: 'detached content', help: 'Detached content without signed attributes: the signed data is not in the file.' })); return; }
  const v = verifySignature(oid, sv.sigParams || {}, data, sv.sig, cert.info.key && cert.info.key.sp);
  kids0.push(node('verification', 'check', v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked', { note: 'signer: ' + (cert.info.subject || 'certificate'), help: v.detail, flag: v.ok === false ? 'high' : undefined }));
  sv.verified = v.ok;
  if (v.ok === false) finding(res, 'high', 'Signer signature does not verify', sv.node.key + ': ' + v.detail, sv.node.key);
}

/** Parse ContentInfo; returns { node, certs: [{der, info, node}], crls: [...], contentType } */
export function parsePkcs7(bytes, h, res, opts = {}) {
  const [ct, content] = kids(bytes, h);
  const ctype = oidOf(bytes, ct);
  const top = node('contentInfo', 'ContentInfo', oidLabel(ctype), { raw: R(h), note: ctype, children: [node('contentType', 'OID', ctype, { raw: R(ct), note: oidLabel(ctype) })] });
  const out = { node: top, certs: [], crls: [], contentType: ctype, signers: [] };
  if (!content) return out;
  const inner = readTLV(bytes, content.cs, content.ce);
  if (!inner) { res.warnings.push('ContentInfo content: ' + diagnoseTLV(bytes, content.cs, content.ce).msg + '.'); return out; }
  if (ctype === CT_SIGNED) {
    const sd = node('signedData', 'SignedData', undefined, { raw: R(inner), children: [] });
    top.children.push(sd);
    const k = kids(bytes, inner);
    let i = 0;
    if (k[i] && k[i].num === 2) sd.children.push(node('version', 'INTEGER', intStr(bytes, k[i++])));
    if (k[i] && k[i].num === 17) { sd.children.push(node('digestAlgorithms', 'SET', kids(bytes, k[i]).map((a) => oidLabel(oidOf(bytes, kids(bytes, a)[0]))).join(', '), { raw: R(k[i]) })); i++; }
    if (k[i] && k[i].num === 16) {
      const ek = kids(bytes, k[i]);
      const eoid = oidOf(bytes, ek[0]);
      const en = node('encapContentInfo', 'EncapsulatedContentInfo', oidLabel(eoid), { raw: R(k[i]), note: eoid + (ek[1] ? '' : ', detached / certs-only') });
      if (ek[1]) {
        const oc = readTLV(bytes, ek[1].cs, ek[1].ce);
        if (oc) { const data = oc.num === 4 ? (oc.constructed ? concatOcts(bytes, oc) : C(bytes, oc)) : bytes.subarray(oc.start, oc.end); out.content = data; en.children = [node('content', 'bytes', hexOf(data), { raw: R(oc), note: data.length + ' bytes' })]; res.embedded.push({ label: 'encapsulated content (' + oidLabel(eoid) + ')', bytes: data, hint: 'auto' }); }
      }
      sd.children.push(en); i++;
    }
    for (; i < k.length; i++) {
      const x = k[i];
      if (x.cls === 2 && x.num === 0) {
        const cn = node('certificates', 'CertificateSet', undefined, { raw: R(x), children: [] });
        kids(bytes, x).forEach((c, j) => {
          if (looksLikeCert(bytes, c)) {
            const pc = parseCertificate(bytes, c, res, { key: 'certificate ' + (j + 1) });
            cn.children.push(pc.node);
            out.certs.push({ der: pc.info.der, info: pc.info, node: pc.node });
            res.embedded.push({ label: 'certificate ' + (j + 1) + ': ' + (pc.info.subject || ''), bytes: pc.info.der, hint: 'x509' });
          } else cn.children.push(generic(bytes, c, 'other certificate format'));
        });
        cn.note = cn.children.length + ' certificates';
        sd.children.push(cn);
      } else if (x.cls === 2 && x.num === 1) {
        const cn = node('crls', 'RevocationInfoChoices', undefined, { raw: R(x), children: [] });
        kids(bytes, x).forEach((c, j) => { cn.children.push(node('crl ' + (j + 1), 'CertificateList', '', { raw: R(c) })); out.crls.push(bytes.subarray(c.start, c.end)); res.embedded.push({ label: 'CRL ' + (j + 1), bytes: bytes.subarray(c.start, c.end), hint: 'crl' }); });
        sd.children.push(cn);
      } else if (x.num === 17) {
        const sn = node('signerInfos', 'SignerInfos', undefined, { raw: R(x), children: [] });
        kids(bytes, x).forEach((si, j) => {
          const sk = kids(bytes, si);
          const s = node('signer ' + (j + 1), 'SignerInfo', undefined, { raw: R(si), children: [] });
          const sv = { node: s };
          out.signerInfos = out.signerInfos || [];
          out.signerInfos.push(sv);
          let q = 0;
          if (sk[q] && sk[q].num === 2) s.children.push(node('version', 'INTEGER', intStr(bytes, sk[q++])));
          const sid = sk[q++];
          if (sid) {
            if (sid.num === 16) { const is = issuerSerial(bytes, sid); s.children.push(node('sid', 'IssuerAndSerialNumber', is.issuer + ' / ' + is.serial, { raw: R(sid) })); out.signers.push(is); sv.serial = is.serial; }
            else { s.children.push(node('sid', 'SubjectKeyIdentifier', colonHex(C(bytes, sid)), { raw: R(sid) })); sv.ski = C(bytes, sid); out.signers.push({ issuer: '', serial: '' }); }
          }
          if (sk[q]) { sv.digestOid = oidOf(bytes, kids(bytes, sk[q])[0]); s.children.push(algNode(bytes, sk[q++], 'digestAlgorithm').node); }
          if (sk[q] && sk[q].cls === 2 && sk[q].num === 0) {
            const an = node('signedAttrs', 'SignedAttributes', undefined, { raw: R(sk[q]), children: [] });
            // signature input: the attributes re-tagged as SET OF (0x31)
            const sa0 = bytes.slice(sk[q].start, sk[q].end); sa0[0] = 0x31; sv.signedAttrs = sa0;
            for (const at of kids(bytes, sk[q])) {
              const [ao, av] = kids(bytes, at);
              const aoid = oidOf(bytes, ao);
              const v1 = av ? kids(bytes, av)[0] : null;
              if (aoid === '1.2.840.113549.1.9.4' && v1 && v1.num === 4) sv.messageDigest = C(bytes, v1);
              let val = '';
              if (v1) val = v1.num === 6 ? oidLabel(oidOf(bytes, v1)) : v1.num === 4 ? hexOf(C(bytes, v1)) : (v1.num === 23 || v1.num === 24) ? timeOf(bytes, v1).iso : '';
              const a = node(oidLabel(aoid), 'attribute', val || undefined, { raw: R(at), note: aoid });
              if (!val && v1) a.children = [generic(bytes, v1, 'value')];
              an.children.push(a);
            }
            s.children.push(an); q++;
          }
          if (sk[q]) { const ak = kids(bytes, sk[q]); sv.sigOid = oidOf(bytes, ak[0]); sv.sigParams = { bytes, node: ak[1] || null }; s.children.push(algNode(bytes, sk[q++], 'signatureAlgorithm').node); }
          if (sk[q] && sk[q].num === 4) { sv.sig = C(bytes, sk[q]); s.children.push(node('signature', 'OCTET STRING', hexOf(C(bytes, sk[q])), { raw: R(sk[q]), note: (sk[q].ce - sk[q].cs) + ' bytes' })); q++; }
          if (sk[q] && sk[q].cls === 2 && sk[q].num === 1) s.children.push(node('unsignedAttrs', 'UnsignedAttributes', kids(bytes, sk[q]).map((at) => oidLabel(oidOf(bytes, kids(bytes, at)[0]))).join(', '), { raw: R(sk[q]) }));
          sn.children.push(s);
        });
        sd.children.push(sn);
      }
    }
    for (const sv of out.signerInfos || []) verifySigner(res, sv, out);
  } else if (ctype === '1.2.840.113549.1.7.3') {
    const en = node('envelopedData', 'EnvelopedData', undefined, { raw: R(inner), children: [] });
    for (const x of kids(bytes, inner)) {
      if (x.num === 17) {
        const rn = node('recipientInfos', 'RecipientInfos', undefined, { raw: R(x), children: [] });
        kids(bytes, x).forEach((ri, j) => {
          const rk = kids(bytes, ri);
          const r = node('recipient ' + (j + 1), ri.cls === 2 ? 'RecipientInfo [' + ri.num + ']' : 'KeyTransRecipientInfo', undefined, { raw: R(ri), children: [] });
          for (const y of rk) {
            if (y.num === 16 && kids(bytes, y)[0] && kids(bytes, y)[0].num === 16) { const is = issuerSerial(bytes, y); r.children.push(node('rid', 'IssuerAndSerialNumber', is.issuer + ' / ' + is.serial)); }
            else if (y.num === 16) r.children.push(algNode(bytes, y, 'keyEncryptionAlgorithm').node);
            else if (y.num === 4) r.children.push(node('encryptedKey', 'OCTET STRING', hexOf(C(bytes, y)), { note: (y.ce - y.cs) + ' bytes' }));
          }
          rn.children.push(r);
        });
        en.children.push(rn);
      } else if (x.num === 16) {
        const ek = kids(bytes, x);
        en.children.push(node('encryptedContentInfo', 'EncryptedContentInfo', oidLabel(oidOf(bytes, ek[0])), { raw: R(x), children: [ek[1] ? algNode(bytes, ek[1], 'contentEncryptionAlgorithm').node : node('contentEncryptionAlgorithm', 'missing', '')] }));
      }
    }
    top.children.push(en);
  } else top.children.push(generic(bytes, inner, 'content'));
  return out;
}

function pkcs7Detect(bytes, text) {
  if (text != null) return 0;
  const h = readTLV(bytes, 0, bytes.length);
  if (!h || h.num !== 16) return 0;
  const k = kids(bytes, h);
  const o = oidOf(bytes, k[0]);
  return /^1\.2\.840\.113549\.1\.7\.[1-6]$/.test(o) && k[1] && k[1].cls === 2 ? 0.88 : 0;
}

const pkcs7Viewer = {
  id: 'pkcs7', label: 'PKCS#7 / CMS', group: 'PKI and keys', detect: pkcs7Detect,
  parse: safeParse('PKCS#7', (bytes0, text, opts) => {
    const res = result('PKCS#7 / CMS');
    const src = pemOrBytes(bytes0, text, /PKCS7|CMS/);
    const bytes = src.bytes;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    const p = parsePkcs7(bytes, h, res, opts);
    res.ok = !!p.contentType && h.num === 16 && h.constructed;
    res.tree = p.node;
    res.format = 'PKCS#7 ' + oidLabel(p.contentType) + (p.contentType === CT_SIGNED && !p.signers.length && p.certs.length ? ' (certificates only)' : '');
    sum(res, 'Content type', oidLabel(p.contentType));
    sum(res, 'Certificates', p.certs.length || '');
    sum(res, 'CRLs', p.crls.length || '');
    sum(res, 'Signers', p.signers.length || '');
    const vs = (p.signerInfos || []).map((x) => x.verified);
    if (vs.length) sum(res, 'Signature', vs.map((x) => (x === true ? 'valid' : x === false ? 'INVALID' : 'not checked')).join(', '));
    if (p.certs.length > 1) res.tree.children.push(analyseChain(res, p.certs, nowOf(opts)));
    for (const c of p.certs) certFindings(res, c.info, nowOf(opts), c.node.key);
    return res;
  }),
};

// ---------------------------------------------------------------------------
// chain / bundle
// ---------------------------------------------------------------------------
/** Top-level DER certificates back to back covering the whole buffer -> [tlv] or null. */
function concatenatedCerts(bytes) {
  if (!bytes || bytes.length < 64 || bytes[0] !== 0x30) return null;
  const out = [];
  let p = 0;
  while (p < bytes.length) {
    const h = readTLV(bytes, p, bytes.length);
    if (!h || h.end <= p) return null;
    out.push(h);
    p = h.end;
    if (out.length > 10000) return null;
  }
  return out.length > 1 ? out : null;
}

function chainDetect(bytes, text) {
  if (text == null) {
    const tl = concatenatedCerts(bytes);
    if (tl && tl.every((h) => h.num === 16)) return 0.97;
  }
  if (text != null) {
    const n = (text.match(/-----BEGIN (X509 |TRUSTED )?CERTIFICATE-----/g) || []).length;
    if (n > 1) return 0.9;
    if (n === 1) return 0.4;
    const m = PEM_LABEL.exec(text);
    return m && /^(PKCS7|CMS)$/.test(m[1]) ? 0.7 : 0;
  }
  return pkcs7Detect(bytes, null) ? 0.75 : 0;
}

export function analyseChain(res, certs, now) {
  // certs: [{ info, node, der }]
  const n = certs.length;
  const links = node('linkage', 'analysis', undefined, { children: [] });
  const issuerIdx = [];
  for (let i = 0; i < n; i++) {
    const a = certs[i].info;
    let found = -1; let detail = '';
    for (let j = 0; j < n; j++) {
      const b = certs[j].info;
      if (!a.issuerRaw || !b.subjectRaw || !eqBytes(a.issuerRaw, b.subjectRaw)) continue;
      if (a.akiKeyId && b.ski && !eqBytes(a.akiKeyId, b.ski)) { detail = 'name matches cert ' + (j + 1) + ' but AKI/SKI differ'; continue; }
      found = j; break;
    }
    issuerIdx.push(found);
    const ln = node('cert ' + (i + 1), 'link', a.subject || '', { children: [] });
    if (found >= 0) {
      const v = verifySignature(a.sigOid, a.sigParams, a.tbsRaw, a.sig || new Uint8Array(0), certs[found].info.key && certs[found].info.key.sp);
      ln.children.push(node('issued by', 'cert', found === i ? 'itself (self-signed)' : 'cert ' + (found + 1) + ': ' + certs[found].info.subject));
      ln.children.push(node('AKI / SKI', 'check', a.akiKeyId && certs[found].info.ski ? 'match' : 'not available'));
      ln.children.push(node('signature', 'check', v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked', { note: v.detail, flag: v.ok === false ? 'high' : undefined }));
      if (v.ok === false) finding(res, 'high', 'Signature of cert ' + (i + 1) + ' does not verify with the key of cert ' + (found + 1), v.detail);
      if (found !== i && !certs[found].info.isCA) finding(res, 'medium', 'Issuer cert ' + (found + 1) + ' is not a CA', 'basicConstraints CA:TRUE missing on the issuing certificate.');
      if (found !== i && certs[found].info.notAfter && a.notAfter && a.notAfter > certs[found].info.notAfter) finding(res, 'low', 'Cert ' + (i + 1) + ' outlives its issuer', 'notAfter is after the issuer notAfter.');
    } else {
      ln.children.push(node('issued by', 'cert', 'not in the bundle' + (detail ? ' (' + detail + ')' : ''), { note: a.issuer }));
    }
    links.children.push(ln);
  }
  // order: leaf first, each next cert issues the previous one
  let ordered = true;
  for (let i = 0; i + 1 < n; i++) if (issuerIdx[i] !== i + 1) { ordered = false; break; }
  const issuersUsed = new Set(issuerIdx.filter((x, i) => x >= 0 && x !== i));
  const leaves = certs.map((c, i) => i).filter((i) => !issuersUsed.has(i));
  if (n > 1 && !ordered) finding(res, 'low', 'Bundle is not in leaf-to-root order', 'TLS servers must send the leaf first followed by each issuer in turn.');
  if (leaves.length > 1) finding(res, 'low', 'More than one end of chain', 'Certificates ' + leaves.map((x) => x + 1).join(', ') + ' do not issue any other bundle member (unrelated certificates or several chains).');
  const top = issuerIdx[n - 1];
  sum(res, 'Order', n < 2 ? 'single certificate' : ordered ? 'leaf first, each issuer follows' : 'not leaf-to-root');
  sum(res, 'Chain end', top === n - 1 ? 'self-signed root included' : top >= 0 ? 'ends at cert ' + (top + 1) : 'issuer of the last certificate not included');
  for (let i = 0; i < n; i++) certFindings(res, certs[i].info, now, 'cert ' + (i + 1));
  return links;
}

const chainViewer = {
  id: 'x509-chain', label: 'Certificate chain / bundle', group: 'PKI and keys', detect: chainDetect,
  parse: safeParse('Certificate chain', (bytes0, text, opts) => {
    const res = result('Certificate chain / bundle');
    const certs = [];
    const cat = text == null ? concatenatedCerts(bytes0) : null;
    if (cat) {
      // DER certificates back to back (e.g. a PEM bundle unwrapped by the viewer): ranges are
      // offsets into this concatenated buffer
      cat.forEach((h, i) => {
        if (!looksLikeCert(bytes0, h)) { res.warnings.push('Element ' + (i + 1) + ' at offset ' + h.start + ' is not a certificate.'); return; }
        const pc = parseCertificate(bytes0, h, res, { key: 'cert ' + (certs.length + 1) });
        pc.node.note = 'block ' + (i + 1) + ', offset ' + h.start;
        certs.push(pc);
      });
      res.format = 'Certificate bundle (' + cat.length + ' DER blocks)';
    } else if (text != null && /-----BEGIN (X509 |TRUSTED )?CERTIFICATE-----/.test(text)) {
      allPemBlocks(text).forEach((b, i) => {
        if (!/CERTIFICATE$/.test(b.label) || !b.bytes) { res.warnings.push('PEM block ' + (i + 1) + ' (' + b.label + ') skipped.'); return; }
        const h = readTLV(b.bytes, 0, b.bytes.length);
        if (!looksLikeCert(b.bytes, h)) { res.warnings.push('PEM block ' + (i + 1) + ' is not a certificate.'); return; }
        const pc = parseCertificate(b.bytes, h, res, { key: 'cert ' + (certs.length + 1) });
        // byte ranges refer to each PEM block's own DER
        pc.node.note = 'PEM block ' + (i + 1);
        stripRaw(pc.node);
        certs.push(pc);
      });
      res.format = 'PEM certificate bundle';
    } else {
      const src = pemOrBytes(bytes0, text, /PKCS7|CMS/);
      const h = topTlv(res, src.bytes);
      if (!h) { res.tree.children = partial(res, src.bytes); return res; }
      const p = parsePkcs7(src.bytes, h, res);
      p.certs.forEach((c) => certs.push({ node: c.node, info: c.info }));
      res.format = 'PKCS#7 certificate bundle';
      res.embedded.length = 0;
    }
    if (!certs.length) { res.warnings.push('No certificates found.'); return res; }
    res.ok = true;
    sum(res, 'Certificates', certs.length);
    const linkNode = analyseChain(res, certs, nowOf(opts));
    res.tree.children = [linkNode, ...certs.map((c) => c.node)];
    certs.forEach((c, i) => res.embedded.push({ label: 'cert ' + (i + 1) + ': ' + (c.info.subject || ''), bytes: c.info.der, hint: 'x509' }));
    return res;
  }),
};

// ---------------------------------------------------------------------------
// CSR
// ---------------------------------------------------------------------------
function csrDetect(bytes, text) {
  if (text != null) return 0;
  const h = readTLV(bytes, 0, bytes.length);
  if (!h || h.num !== 16) return 0;
  const k = kids(bytes, h);
  if (k.length !== 3 || k[0].num !== 16 || k[2].num !== 3) return 0;
  const c = kids(bytes, k[0]);
  return c.length >= 3 && c[0].num === 2 && c[1].num === 16 && c[2].num === 16 && (!c[3] || (c[3].cls === 2 && c[3].num === 0)) && intNum(bytes, c[0]) === 0 ? 0.85 : 0;
}

const csrViewer = {
  id: 'csr', label: 'PKCS#10 certificate request', group: 'PKI and keys', detect: csrDetect,
  parse: safeParse('CSR', (bytes0, text, opts) => {
    const res = result('PKCS#10 certificate request');
    const src = pemOrBytes(bytes0, text, /REQUEST/);
    const bytes = src.bytes;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    if (!csrDetect(bytes, null)) {
      res.warnings.push('Structure is not SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature }; showing the generic ASN.1 tree.');
      res.tree.children = [generic(bytes, h)];
      return res;
    }
    const [cri, sigAlg, sigVal] = kids(bytes, h);
    const top = node('certificationRequest', 'CertificationRequest', undefined, { raw: R(h), children: [] });
    if (!cri) { res.warnings.push('Missing certificationRequestInfo.'); res.tree = top; return res; }
    const cn = node('certificationRequestInfo', 'CertificationRequestInfo', undefined, { raw: R(cri), children: [] });
    top.children.push(cn);
    const k = kids(bytes, cri);
    if (k[0]) cn.children.push(node('version', 'INTEGER', 'v' + (intNum(bytes, k[0]) + 1), { raw: R(k[0]) }));
    let subj = '', key = null;
    if (k[1]) { const nm = nameNode(bytes, k[1], 'subject'); cn.children.push(nm.node); subj = nm.text; }
    if (k[2]) { const s = spkiInfo(bytes, k[2]); cn.children.push(s.node); key = s.info; }
    const exts = {};
    if (k[3] && k[3].cls === 2 && k[3].num === 0) {
      const an = node('attributes', 'Attributes', undefined, { raw: R(k[3]), children: [] });
      for (const at of kids(bytes, k[3])) {
        const [ao, av] = kids(bytes, at);
        const aoid = oidOf(bytes, ao);
        const vals = av ? kids(bytes, av) : [];
        const a = node(oidLabel(aoid), 'attribute', undefined, { raw: R(at), note: aoid, children: [] });
        if (aoid === '1.2.840.113549.1.9.14' && vals[0]) {
          for (const e of kids(bytes, vals[0])) { const d = decodeExtension(bytes, e, res); exts[d.oid] = d; a.children.push(d.node); }
        } else if (aoid === '1.2.840.113549.1.9.7' && vals[0]) {
          a.value = strOf(bytes, vals[0]); a.flag = 'medium';
          finding(res, 'medium', 'challengePassword attribute', 'Sent in clear inside the request: "' + a.value + '".', 'attributes.challengePassword');
        } else if (aoid === '1.3.6.1.4.1.311.13.2.3' && vals[0]) a.value = strOf(bytes, vals[0]);
        else if (aoid === '1.3.6.1.4.1.311.21.20' && vals[0]) {
          const ck = kids(bytes, vals[0]);
          a.value = ck.filter((x) => x.num !== 2).map((x) => strOf(bytes, x)).join(' | ');
        } else if (vals.length === 1 && [12, 19, 22, 30].includes(vals[0].num)) a.value = strOf(bytes, vals[0]);
        else a.children = vals.map((v) => generic(bytes, v, 'value'));
        an.children.push(a);
      }
      cn.children.push(an);
    }
    let sigOid = '', sig = null, sigParams = null;
    if (sigAlg) { const a = algNode(bytes, sigAlg, 'signatureAlgorithm'); top.children.push(a.node); sigOid = a.oid; sigParams = { node: a.params, bytes }; }
    if (sigVal) { sig = C(bytes, sigVal).subarray(1); top.children.push(node('signature', 'BIT STRING', hexOf(sig), { raw: R(sigVal), note: sig.length + ' bytes' })); }
    const v = verifySignature(sigOid, sigParams, bytes.subarray(cri.start, cri.end), sig || new Uint8Array(0), key && key.sp);
    top.children.push(node('self-signature', 'check', v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked', { note: v.detail, flag: v.ok === false ? 'high' : undefined }));
    if (v.ok === false) finding(res, 'high', 'CSR self-signature does not verify', v.detail + ' (the request was modified or the key does not match).');
    res.tree = top;
    res.ok = true;
    sum(res, 'Subject', subj);
    sum(res, 'Key', key && key.desc);
    if (exts['2.5.29.17']) sum(res, 'Requested names', exts['2.5.29.17'].value);
    sum(res, 'Signature', oidLabel(sigOid) + ' (' + (v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked') + ')');
    if (key && (key.type === 'RSA') && key.bits < 2048) finding(res, 'high', 'RSA key of ' + key.bits + ' bits', 'Below the 2048-bit minimum.', 'subjectPublicKeyInfo');
    const sa = SIG_ALG[sigOid];
    if (sa && ['md5', 'md2', 'sha1'].includes(sa.hash)) finding(res, 'medium', oidLabel(sigOid) + ' request signature', 'Weak digest.', 'signatureAlgorithm');
    if (key) sum(res, 'SPKI pin', key.pin);
    return res;
  }),
};

// ---------------------------------------------------------------------------
// CRL
// ---------------------------------------------------------------------------
function crlDetect(bytes, text) {
  if (text != null) return 0;
  const h = readTLV(bytes, 0, bytes.length);
  if (!h || h.num !== 16) return 0;
  const k = kids(bytes, h);
  if (k.length !== 3 || k[0].num !== 16 || k[1].num !== 16 || k[2].num !== 3) return 0;
  const t = kids(bytes, k[0]);
  const i = t[0] && t[0].num === 2 ? 1 : 0;
  return t[i] && t[i].num === 16 && t[i + 1] && t[i + 1].num === 16 && t[i + 2] && (t[i + 2].num === 23 || t[i + 2].num === 24) ? 0.88 : 0;
}

const crlViewer = {
  id: 'crl', label: 'X.509 CRL', group: 'PKI and keys', detect: crlDetect,
  parse: safeParse('CRL', (bytes0, text, opts) => {
    const res = result('X.509 CRL');
    const src = pemOrBytes(bytes0, text, /CRL/);
    const bytes = src.bytes;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    if (!crlDetect(bytes, null)) {
      res.warnings.push('Structure is not SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }; showing the generic ASN.1 tree.');
      res.tree.children = [generic(bytes, h)];
      return res;
    }
    const [tbs, sigAlg, sigVal] = kids(bytes, h);
    const top = node('certificateList', 'CertificateList', undefined, { raw: R(h), children: [] });
    const tn = node('tbsCertList', 'TBSCertList', undefined, { raw: R(tbs), children: [] });
    top.children.push(tn);
    const t = kids(bytes, tbs);
    if (t.bad) res.warnings.push('tbsCertList: ' + t.bad + '.');
    let i = 0;
    if (t[0] && t[0].num === 2) { tn.children.push(node('version', 'INTEGER', 'v' + (intNum(bytes, t[0]) + 1))); i = 1; }
    if (t[i]) tn.children.push(algNode(bytes, t[i++], 'signature').node);
    let issuer = '';
    if (t[i]) { const nm = nameNode(bytes, t[i++], 'issuer'); tn.children.push(nm.node); issuer = nm.text; }
    let thisUpdate = null, nextUpdate = null;
    if (t[i]) { const x = timeOf(bytes, t[i]); thisUpdate = x.date; tn.children.push(node('thisUpdate', 'Time', x.raw, { raw: R(t[i]), note: x.iso })); i++; }
    if (t[i] && (t[i].num === 23 || t[i].num === 24) && t[i].cls === 0) { const x = timeOf(bytes, t[i]); nextUpdate = x.date; tn.children.push(node('nextUpdate', 'Time', x.raw, { raw: R(t[i]), note: x.iso })); i++; }
    let count = 0;
    const reasons = {};
    if (t[i] && t[i].num === 16 && t[i].cls === 0) {
      const rl = node('revokedCertificates', 'SEQUENCE', undefined, { raw: R(t[i]), children: [] });
      const entries = kids(bytes, t[i]);
      if (entries.bad) res.warnings.push('revokedCertificates: ' + entries.bad + '.');
      for (const e of entries) {
        const [s, d, ex] = kids(bytes, e);
        const en = node(s ? colonHex(C(bytes, s)) : '?', 'revoked', undefined, { raw: R(e), children: [] });
        if (d) { const x = timeOf(bytes, d); en.value = x.iso; }
        let reason = '';
        if (ex) for (const x of kids(bytes, ex)) { const de = decodeExtension(bytes, x, res); en.children.push(de.node); if (de.decoded.reason) reason = de.decoded.reason; }
        if (reason) en.note = reason;
        reasons[reason || '(no reason)'] = (reasons[reason || '(no reason)'] || 0) + 1;
        rl.children.push(en);
        count++;
      }
      rl.note = count + ' entries';
      tn.children.push(rl); i++;
    }
    let crlNumber = '';
    if (t[i] && t[i].cls === 2 && t[i].num === 0) {
      const en = node('crlExtensions', 'Extensions', undefined, { raw: R(t[i]), children: [] });
      for (const x of kids(bytes, readTLV(bytes, t[i].cs, t[i].ce))) { const de = decodeExtension(bytes, x, res); en.children.push(de.node); if (de.decoded.crlNumber) crlNumber = de.decoded.crlNumber; if (de.oid === '2.5.29.27') res.format = 'X.509 delta CRL'; }
      tn.children.push(en);
    }
    if (sigAlg) top.children.push(algNode(bytes, sigAlg, 'signatureAlgorithm').node);
    if (sigVal) top.children.push(node('signatureValue', 'BIT STRING', hexOf(C(bytes, sigVal).subarray(1)), { raw: R(sigVal) }));
    // optional verification against a supplied issuer certificate
    if (opts.issuer) {
      const v = verifyWithIssuer(opts.issuer, sigAlg ? oidOf(bytes, kids(bytes, sigAlg)[0]) : '', { node: sigAlg ? kids(bytes, sigAlg)[1] : null, bytes }, bytes.subarray(tbs.start, tbs.end), sigVal ? C(bytes, sigVal).subarray(1) : new Uint8Array(0));
      top.children.push(node('signature check', 'check', v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked', { note: v.detail, flag: v.ok === false ? 'high' : undefined }));
      if (v.ok === false) finding(res, 'high', 'CRL signature does not verify with the supplied issuer', v.detail);
    }
    res.tree = top;
    res.ok = true;
    sum(res, 'Issuer', issuer);
    sum(res, 'This update', thisUpdate && thisUpdate.toISOString());
    sum(res, 'Next update', nextUpdate ? nextUpdate.toISOString() : 'none');
    sum(res, 'CRL number', crlNumber);
    sum(res, 'Revoked', count + (count ? ' (' + Object.entries(reasons).map(([k, v]) => k + ' ' + v).join(', ') + ')' : ''));
    const now = nowOf(opts);
    if (nextUpdate && nextUpdate.getTime() < now) finding(res, 'medium', 'CRL is stale', 'nextUpdate ' + nextUpdate.toISOString() + ' has passed.', 'tbsCertList.nextUpdate');
    if (!nextUpdate) finding(res, 'low', 'No nextUpdate', 'RFC 5280 requires nextUpdate.', 'tbsCertList');
    if (reasons.keyCompromise) finding(res, 'info', reasons.keyCompromise + ' certificate(s) revoked for key compromise', '', 'tbsCertList.revokedCertificates');
    return res;
  }),
};

function verifyWithIssuer(issuerText, sigOid, sigParams, data, sig) {
  const blocks = allPemBlocks(String(issuerText)).filter((b) => /CERTIFICATE/.test(b.label));
  let der = blocks[0] && blocks[0].bytes;
  if (!der) { const b = b64urlToBytes(String(issuerText).replace(/\s+/g, '')); der = b; }
  if (!der) return { ok: null, detail: 'issuer certificate not readable' };
  const h = readTLV(der, 0, der.length);
  if (!looksLikeCert(der, h)) return { ok: null, detail: 'issuer input is not a certificate' };
  const dummy = result('x');
  const pc = parseCertificate(der, h, dummy);
  return verifySignature(sigOid, sigParams, data, sig, pc.info.key && pc.info.key.sp);
}

// ---------------------------------------------------------------------------
// OCSP
// ---------------------------------------------------------------------------
function certIdNode(bytes, h) {
  const [alg, nameHash, keyHash, serial] = kids(bytes, h);
  const n = node('certID', 'CertID', serial ? colonHex(C(bytes, serial)) : '', { raw: R(h), children: [] });
  if (alg) n.children.push(algNode(bytes, alg, 'hashAlgorithm').node);
  if (nameHash) n.children.push(node('issuerNameHash', 'OCTET STRING', hexOf(C(bytes, nameHash)).toUpperCase(), { raw: R(nameHash) }));
  if (keyHash) n.children.push(node('issuerKeyHash', 'OCTET STRING', hexOf(C(bytes, keyHash)).toUpperCase(), { raw: R(keyHash) }));
  if (serial) n.children.push(node('serialNumber', 'INTEGER', hexOf(C(bytes, serial)).toUpperCase(), { raw: R(serial) }));
  return n;
}

function ocspExts(bytes, h, res, key) {
  const inner = readTLV(bytes, h.cs, h.ce);
  const n = node(key, 'Extensions', undefined, { raw: R(h), children: [] });
  let nonce = '';
  for (const x of kids(bytes, inner)) {
    const de = decodeExtension(bytes, x, res);
    if (de.oid === '1.3.6.1.5.5.7.48.1.2') { nonce = de.value || hexOf(C(bytes, kids(bytes, x).slice(-1)[0])); de.node.value = nonce.toUpperCase(); }
    n.children.push(de.node);
  }
  return { node: n, nonce };
}

const ocspReqViewer = {
  id: 'ocsp-request', label: 'OCSP request', group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null) return 0;
    const h = readTLV(bytes, 0, bytes.length);
    if (!h || h.num !== 16) return 0;
    const [tbs] = kids(bytes, h);
    if (!tbs || tbs.num !== 16) return 0;
    const tk = kids(bytes, tbs).filter((x) => x.cls === 0);
    const rl = tk[0];
    if (!rl || rl.num !== 16) return 0;
    const r0 = kids(bytes, rl)[0];
    const cid = r0 ? kids(bytes, r0)[0] : null;
    const ck = cid ? kids(bytes, cid) : [];
    return ck.length === 4 && ck[1].num === 4 && ck[2].num === 4 && ck[3].num === 2 ? 0.85 : 0;
  },
  parse: safeParse('OCSP request', (bytes0, text) => {
    const res = result('OCSP request');
    const src = pemOrBytes(bytes0, text, /OCSP/);
    const bytes = src.bytes;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    const [tbs, optSig] = kids(bytes, h);
    const top = node('ocspRequest', 'OCSPRequest', undefined, { raw: R(h), children: [] });
    const tn = node('tbsRequest', 'TBSRequest', undefined, { raw: R(tbs), children: [] });
    top.children.push(tn);
    let n = 0, nonce = '';
    for (const x of kids(bytes, tbs)) {
      if (x.cls === 2 && x.num === 0) tn.children.push(node('version', 'INTEGER', 'v' + (intNum(bytes, readTLV(bytes, x.cs, x.ce)) + 1)));
      else if (x.cls === 2 && x.num === 1) { const g = generalName(bytes, readTLV(bytes, x.cs, x.ce)); g.node.key = 'requestorName'; tn.children.push(g.node); }
      else if (x.num === 16) {
        const rl = node('requestList', 'SEQUENCE', undefined, { raw: R(x), children: [] });
        for (const r of kids(bytes, x)) {
          const [cid, se] = kids(bytes, r);
          const rn = node('request ' + (++n), 'Request', undefined, { raw: R(r), children: [certIdNode(bytes, cid)] });
          if (se) rn.children.push(ocspExts(bytes, se, res, 'singleRequestExtensions').node);
          rl.children.push(rn);
        }
        tn.children.push(rl);
      } else if (x.cls === 2 && x.num === 2) { const e = ocspExts(bytes, x, res, 'requestExtensions'); nonce = e.nonce; tn.children.push(e.node); }
    }
    if (optSig) top.children.push(generic(bytes, optSig, 'optionalSignature'));
    res.tree = top; res.ok = true;
    sum(res, 'Requests', n);
    sum(res, 'Nonce', nonce ? nonce.toUpperCase() : 'none');
    sum(res, 'Signed', optSig ? 'yes' : 'no');
    if (!nonce) finding(res, 'low', 'No nonce', 'Responses to this request can be replayed.');
    return res;
  }),
};

const RESP_STATUS = ['successful', 'malformedRequest', 'internalError', 'tryLater', '(4 unused)', 'sigRequired', 'unauthorized'];

const ocspRespViewer = {
  id: 'ocsp-response', label: 'OCSP response', group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null) return 0;
    const h = readTLV(bytes, 0, bytes.length);
    if (!h || h.num !== 16) return 0;
    const k = kids(bytes, h);
    return k[0] && k[0].num === 10 && k[0].len === 1 && (!k[1] || (k[1].cls === 2 && k[1].num === 0)) && k.length <= 2 ? 0.88 : 0;
  },
  parse: safeParse('OCSP response', (bytes0, text, opts) => {
    const res = result('OCSP response');
    const src = pemOrBytes(bytes0, text, /OCSP/);
    const bytes = src.bytes;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    const [st, rb] = kids(bytes, h);
    const top = node('ocspResponse', 'OCSPResponse', undefined, { raw: R(h), children: [] });
    const status = st ? intNum(bytes, st) : -1;
    top.children.push(node('responseStatus', 'ENUMERATED', String(status), { raw: st ? R(st) : undefined, note: RESP_STATUS[status] }));
    res.tree = top; res.ok = true;
    sum(res, 'Status', RESP_STATUS[status] || String(status));
    if (status !== 0) finding(res, 'info', 'Unsuccessful response: ' + (RESP_STATUS[status] || status), '');
    if (!rb) return res;
    const rbs = readTLV(bytes, rb.cs, rb.ce);
    const [rt, roct] = kids(bytes, rbs);
    const rtype = oidOf(bytes, rt);
    const rbn = node('responseBytes', 'ResponseBytes', oidLabel(rtype), { raw: R(rbs), children: [] });
    top.children.push(rbn);
    if (rtype !== '1.3.6.1.5.5.7.48.1.1' || !roct) { rbn.children.push(generic(bytes, roct || rbs, 'response')); return res; }
    const basic = readTLV(bytes, roct.cs, roct.ce);
    const [trd, sa, sv, certsW] = kids(bytes, basic);
    const bn = node('basicOCSPResponse', 'BasicOCSPResponse', undefined, { raw: R(basic), children: [] });
    rbn.children.push(bn);
    const tn = node('tbsResponseData', 'ResponseData', undefined, { raw: R(trd), children: [] });
    bn.children.push(tn);
    let nonce = '', producedAt = null, responder = '', responderKeyHash = null;
    const statuses = [];
    const now = nowOf(opts);
    let afterProduced = false;
    for (const x of kids(bytes, trd)) {
      if (x.num === 24 && x.cls === 0) afterProduced = true;
      if (x.cls === 2 && x.num === 0) tn.children.push(node('version', 'INTEGER', 'v' + (intNum(bytes, readTLV(bytes, x.cs, x.ce)) + 1)));
      else if (x.cls === 2 && x.num === 1 && !afterProduced) { const nm = nameNode(bytes, readTLV(bytes, x.cs, x.ce), 'responderID (byName)'); tn.children.push(nm.node); responder = nm.text; }
      else if (x.cls === 2 && x.num === 2 && !afterProduced) { const o = readTLV(bytes, x.cs, x.ce); responderKeyHash = C(bytes, o); responder = 'key hash ' + hexOf(responderKeyHash).toUpperCase(); tn.children.push(node('responderID (byKey)', 'OCTET STRING', hexOf(responderKeyHash).toUpperCase(), { raw: R(x) })); }
      else if (x.num === 24 && x.cls === 0) { const t = timeOf(bytes, x); producedAt = t.date; tn.children.push(node('producedAt', 'GeneralizedTime', t.raw, { raw: R(x), note: t.iso })); }
      else if (x.num === 16 && x.cls === 0) {
        const rl = node('responses', 'SEQUENCE', undefined, { raw: R(x), children: [] });
        kids(bytes, x).forEach((sr, j) => {
          const sk = kids(bytes, sr);
          const sn = node('response ' + (j + 1), 'SingleResponse', undefined, { raw: R(sr), children: [certIdNode(bytes, sk[0])] });
          const cs = sk[1];
          let stName = '?';
          if (cs) {
            if (cs.num === 0) { stName = 'good'; sn.children.push(node('certStatus', 'good', 'good', { raw: R(cs) })); }
            else if (cs.num === 1) {
              stName = 'revoked';
              const rk = kids(bytes, cs);
              const rt2 = rk[0] ? timeOf(bytes, rk[0]) : null;
              let reason = '';
              if (rk[1]) { const e = readTLV(bytes, rk[1].cs, rk[1].ce); reason = e ? REASONS[intNum(bytes, e)] || '' : ''; }
              sn.children.push(node('certStatus', 'revoked', rt2 ? rt2.iso : '', { raw: R(cs), note: reason ? 'reason ' + reason : '', flag: 'high' }));
              finding(res, 'high', 'Certificate revoked', 'Serial ' + (sk[0] ? certIdNode(bytes, sk[0]).value : '') + ' revoked ' + (rt2 ? rt2.iso : '') + (reason ? ', reason ' + reason : '') + '.', 'responses[' + j + ']');
            } else { stName = 'unknown'; sn.children.push(node('certStatus', 'unknown', 'unknown', { raw: R(cs), flag: 'medium' })); }
          }
          statuses.push(stName);
          for (const y of sk.slice(2)) {
            if (y.num === 24 && y.cls === 0) { const t = timeOf(bytes, y); sn.children.push(node('thisUpdate', 'GeneralizedTime', t.raw, { raw: R(y), note: t.iso })); }
            else if (y.cls === 2 && y.num === 0) { const t = timeOf(bytes, readTLV(bytes, y.cs, y.ce)); sn.children.push(node('nextUpdate', 'GeneralizedTime', t.raw, { raw: R(y), note: t.iso })); if (t.date && t.date.getTime() < now) finding(res, 'medium', 'OCSP response is stale', 'nextUpdate ' + t.iso + ' has passed.', 'responses[' + j + ']'); }
            else if (y.cls === 2 && y.num === 1) sn.children.push(ocspExts(bytes, y, res, 'singleExtensions').node);
          }
          rl.children.push(sn);
        });
        tn.children.push(rl);
      } else if (x.cls === 2) { const e = ocspExts(bytes, x, res, 'responseExtensions'); nonce = e.nonce; tn.children.push(e.node); }
    }
    let sigOid = '', sigParams = null;
    if (sa) { const a = algNode(bytes, sa, 'signatureAlgorithm'); bn.children.push(a.node); sigOid = a.oid; sigParams = { node: a.params, bytes }; }
    const sig = sv ? C(bytes, sv).subarray(1) : new Uint8Array(0);
    if (sv) bn.children.push(node('signature', 'BIT STRING', hexOf(sig), { raw: R(sv) }));
    const certs = [];
    if (certsW) {
      const cn = node('certs', 'SEQUENCE', undefined, { raw: R(certsW), children: [] });
      for (const c of kids(bytes, readTLV(bytes, certsW.cs, certsW.ce))) {
        if (!looksLikeCert(bytes, c)) continue;
        const pc = parseCertificate(bytes, c, res, { key: 'certificate ' + (certs.length + 1) });
        certs.push(pc); cn.children.push(pc.node);
        res.embedded.push({ label: 'responder certificate ' + certs.length + ': ' + pc.info.subject, bytes: pc.info.der, hint: 'x509' });
      }
      bn.children.push(cn);
    }
    // signature: responder certificate embedded, or a supplied issuer
    let v = null;
    const signer = certs.find((c) => (responderKeyHash && c.info.key && eqBytes(hashBytes('sha1', c.info.key.sp.key), responderKeyHash)) || (!responderKeyHash && c.info.subject === responder)) || certs[0];
    if (signer) v = verifySignature(sigOid, sigParams, bytes.subarray(trd.start, trd.end), sig, signer.info.key && signer.info.key.sp);
    else if (opts.issuer) v = verifyWithIssuer(opts.issuer, sigOid, sigParams, bytes.subarray(trd.start, trd.end), sig);
    bn.children.push(node('signature check', 'check', v ? (v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked') : 'not checked', { note: v ? (signer ? 'with ' + signer.info.subject : 'with supplied issuer') : 'no responder certificate', help: v ? v.detail : 'No responder certificate embedded; supply the issuer certificate to check the signature.', flag: v && v.ok === false ? 'high' : undefined }));
    if (v && v.ok === false) finding(res, 'high', 'OCSP response signature does not verify', v.detail);
    sum(res, 'Responder', responder);
    sum(res, 'Produced at', producedAt && producedAt.toISOString());
    sum(res, 'Cert statuses', statuses.join(', '));
    sum(res, 'Nonce', nonce ? nonce.toUpperCase() : 'none');
    sum(res, 'Signature', oidLabel(sigOid) + (v ? ' (' + (v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked') + ')' : ''));
    return res;
  }),
};

// ---------------------------------------------------------------------------
// private keys: PKCS#8, encrypted PKCS#8, PKCS#1, SEC1, traditional PEM
// ---------------------------------------------------------------------------
const PRIV_ALG = { '1.2.840.113549.1.1.1': 'rsa', '1.2.840.113549.1.1.10': 'rsa', '1.2.840.10045.2.1': 'ec', '1.3.101.112': 'ed25519', '1.3.101.113': 'ed448', '1.3.101.110': 'x25519', '1.3.101.111': 'x448', '1.2.840.10040.4.1': 'dsa', '1.2.840.113549.1.3.1': 'dh' };
const RSA_FIELDS = ['version', 'modulus', 'publicExponent', 'privateExponent', 'prime1', 'prime2', 'exponent1', 'exponent2', 'coefficient'];

function wrapPem(label, der) {
  const b = toB64(der);
  return '-----BEGIN ' + label + '-----\n' + b.replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n-----END ' + label + '-----\n';
}

/** RSAPrivateKey (PKCS#1) -> { node, n, e, bits } */
function rsaPrivate(bytes, h, prefix = 'RSAPrivateKey') {
  const k = kids(bytes, h);
  const n = node(prefix, 'RSAPrivateKey', undefined, { raw: R(h), children: [] });
  const out = { node: n };
  k.forEach((x, i) => {
    const name = RSA_FIELDS[i] || 'otherPrimeInfos';
    const c = C(bytes, x);
    let s = c; while (s.length > 1 && s[0] === 0) s = s.subarray(1);
    if (i === 0) n.children.push(node(name, 'INTEGER', intStr(bytes, x), { raw: R(x), note: intNum(bytes, x) === 1 ? 'multi-prime' : 'two-prime' }));
    else if (i === 1) { out.nBytes = s; out.bits = bitLen(s); n.children.push(node(name, 'INTEGER', hexOf(s), { raw: R(x), note: out.bits + ' bits' })); }
    else if (i === 2) { out.e = bigFrom(s); n.children.push(node(name, 'INTEGER', out.e.toString(), { raw: R(x) })); }
    else n.children.push(node(name, 'INTEGER', '(private value, ' + bitLen(s) + ' bits, not displayed)', { raw: R(x), flag: 'info' }));
  });
  n.value = 'RSA ' + (out.bits || '?') + ' bits';
  return out;
}

/** ECPrivateKey (SEC1) */
function ecPrivate(bytes, h, curveOidOuter) {
  const k = kids(bytes, h);
  const n = node('ECPrivateKey', 'ECPrivateKey', undefined, { raw: R(h), children: [] });
  const out = { node: n, curveOid: curveOidOuter };
  for (const x of k) {
    if (x.num === 2 && x.cls === 0) n.children.push(node('version', 'INTEGER', intStr(bytes, x)));
    else if (x.num === 4 && x.cls === 0) { out.priv = C(bytes, x); n.children.push(node('privateKey', 'OCTET STRING', '(private scalar, ' + out.priv.length + ' bytes, not displayed)', { raw: R(x) })); }
    else if (x.cls === 2 && x.num === 0) { const o = readTLV(bytes, x.cs, x.ce); out.curveOid = oidOf(bytes, o); n.children.push(node('parameters', 'OID', out.curveOid, { raw: R(x), note: oidLabel(out.curveOid) })); }
    else if (x.cls === 2 && x.num === 1) { const b = readTLV(bytes, x.cs, x.ce); out.pub = C(bytes, b).subarray(1); n.children.push(node('publicKey', 'BIT STRING', hexOf(out.pub), { raw: R(x) })); }
  }
  const c = CURVES[out.curveOid];
  n.value = 'EC ' + (c ? c.name : oidLabel(out.curveOid || '?'));
  return out;
}

function spkiFor(kind, info) {
  const nul = new Uint8Array([5, 0]);
  if (kind === 'rsa') return derTLV(0x30, concat(derTLV(0x30, concat(derOid('1.2.840.113549.1.1.1'), nul)), derTLV(0x03, concat(new Uint8Array([0]), derTLV(0x30, concat(derInt(bigFrom(info.nBytes)), derInt(info.e)))))));
  if (kind === 'ec') {
    const pub = info.pub || publicFromPrivate('ec', info.priv, info.curveOid);
    if (!pub || !info.curveOid) return null;
    return derTLV(0x30, concat(derTLV(0x30, concat(derOid('1.2.840.10045.2.1'), derOid(info.curveOid))), derTLV(0x03, concat(new Uint8Array([0]), pub))));
  }
  const oid = { ed25519: '1.3.101.112', ed448: '1.3.101.113', x25519: '1.3.101.110', x448: '1.3.101.111' }[kind];
  if (oid) {
    const pub = info.pub || publicFromPrivate(kind, info.priv);
    if (!pub) return null;
    return derTLV(0x30, concat(derTLV(0x30, derOid(oid)), derTLV(0x03, concat(new Uint8Array([0]), pub))));
  }
  return null;
}

/**
 * PrivateKeyInfo (PKCS#8, RFC 5958) -> { node, kind, desc, spki }
 */
export function parsePrivateKeyInfo(bytes, h, res) {
  const k = kids(bytes, h);
  const n = node('privateKeyInfo', 'PrivateKeyInfo', undefined, { raw: R(h), children: [] });
  const out = { node: n, kind: '?', desc: '' };
  if (k[0]) n.children.push(node('version', 'INTEGER', intStr(bytes, k[0]), { raw: R(k[0]), note: intNum(bytes, k[0]) === 1 ? 'OneAsymmetricKey (v2)' : 'v1' }));
  let curveOid = '';
  if (k[1]) { const a = algNode(bytes, k[1], 'privateKeyAlgorithm'); n.children.push(a.node); out.kind = PRIV_ALG[a.oid] || oidLabel(a.oid); if (a.params && a.params.num === 6) curveOid = oidOf(bytes, a.params); }
  if (k[2]) {
    const inner = readTLV(bytes, k[2].cs, k[2].ce);
    let info = {};
    if (out.kind === 'rsa' && inner) { const r = rsaPrivate(bytes, inner); n.children.push(r.node); info = r; out.desc = 'RSA ' + r.bits + ' bits'; out.bits = r.bits; }
    else if (out.kind === 'ec' && inner) { const e = ecPrivate(bytes, inner, curveOid); n.children.push(e.node); info = e; out.desc = e.node.value; }
    else if (['ed25519', 'ed448', 'x25519', 'x448'].includes(out.kind) && inner && inner.num === 4) { info = { priv: C(bytes, inner) }; n.children.push(node('privateKey', 'CurvePrivateKey', '(' + info.priv.length + ' byte seed, not displayed)', { raw: R(k[2]) })); out.desc = oidLabel({ ed25519: '1.3.101.112', ed448: '1.3.101.113', x25519: '1.3.101.110', x448: '1.3.101.111' }[out.kind]); }
    else { n.children.push(node('privateKey', 'OCTET STRING', '(' + (k[2].ce - k[2].cs) + ' bytes, not displayed)', { raw: R(k[2]) })); out.desc = out.kind; }
    for (const x of k.slice(3)) {
      if (x.cls === 2 && x.num === 0) n.children.push(node('attributes', 'Attributes', kids(bytes, x).map((at) => oidLabel(oidOf(bytes, kids(bytes, at)[0]))).join(', '), { raw: R(x) }));
      if (x.cls === 2 && x.num === 1) { info.pub = C(bytes, x).subarray(1); n.children.push(node('publicKey', 'BIT STRING', hexOf(info.pub), { raw: R(x) })); }
    }
    out.spki = spkiFor(out.kind, info);
  }
  n.value = out.desc;
  return out;
}

function encryptedPkiNode(bytes, h, res, password) {
  const [alg, data] = kids(bytes, h);
  const n = node('encryptedPrivateKeyInfo', 'EncryptedPrivateKeyInfo', undefined, { raw: R(h), children: [] });
  const d = alg ? describePbe(bytes, alg) : { supported: false };
  n.children.push(pbeNode(bytes, alg, d));
  const ct = data ? C(bytes, data) : new Uint8Array(0);
  n.children.push(node('encryptedData', 'OCTET STRING', '(' + ct.length + ' bytes)', { raw: data ? R(data) : undefined }));
  const out = { node: n, pbe: d };
  pbeFindings(res, d, 'encryptedPrivateKeyInfo');
  if (password != null && password !== '') {
    if (!d.supported) { res.warnings.push('Decryption with ' + (d.scheme || oidLabel(d.oid)) + ' / ' + (d.cipher || '?') + ' is not supported.'); return out; }
    const pt = pbeDecrypt(d, password, ct);
    const ih = pt ? readTLV(pt, 0, pt.length) : null;
    if (!ih || ih.num !== 16) { n.children.push(node('decryption', 'result', 'failed (wrong password or corrupt data)', { flag: 'medium' })); out.failed = true; return out; }
    const pk = parsePrivateKeyInfo(pt, ih, res);
    stripRaw(pk.node);
    pk.node.note = 'decrypted (byte ranges omitted: they refer to the plaintext)';
    n.children.push(pk.node);
    out.key = pk; out.plain = pt.subarray(0, ih.end);
  }
  return out;
}

function stripRaw(n) { delete n.raw; for (const c of n.children || []) stripRaw(c); }

function pbeNode(bytes, alg, d) {
  const n = node('encryptionAlgorithm', 'AlgorithmIdentifier', oidLabel(d.oid || ''), { raw: alg ? R(alg) : undefined, note: d.oid, children: [] });
  if (d.scheme) n.children.push(node('scheme', 'derived', d.scheme));
  if (d.kdf) n.children.push(node('kdf', 'derived', d.kdf + (d.prf ? ' with HMAC-' + d.prf : '')));
  if (d.iterations != null) n.children.push(node('iterations', 'INTEGER', String(d.iterations), { flag: d.iterations < 10000 ? 'low' : undefined }));
  if (d.scryptN) n.children.push(node('scrypt N / r / p', 'derived', d.scryptN + ' / ' + d.scryptR + ' / ' + d.scryptP));
  if (d.salt) n.children.push(node('salt', 'OCTET STRING', hexOf(d.salt), { note: d.salt.length + ' bytes' }));
  if (d.cipher) n.children.push(node('cipher', 'derived', d.cipher + (d.keyLen ? ' (' + d.keyLen * 8 + '-bit key' + (d.rc2Bits ? ', RC2 effective ' + d.rc2Bits + ' bits' : '') + ')' : '') + (d.encOid ? '' : '')));
  if (d.iv) n.children.push(node('iv', 'OCTET STRING', hexOf(d.iv)));
  n.value = [d.scheme, d.kdf, d.cipher].filter(Boolean).join(', ');
  return n;
}

function pbeFindings(res, d, path) {
  if (!d || !d.oid) return;
  if (d.cipher === 'rc4' || d.cipher === 'des' || (d.cipher === 'rc2' && (d.keyLen || 0) * 8 <= 64)) finding(res, 'high', 'Weak encryption: ' + oidLabel(d.oid), 'Cipher ' + d.cipher + (d.keyLen ? ' with a ' + d.keyLen * 8 + '-bit key' : '') + ' is breakable.', path);
  else if (d.scheme === 'PKCS#12 PBE' || d.scheme === 'PBES1' || d.cipher === '3des') finding(res, 'low', 'Legacy encryption: ' + (d.scheme === 'PBES2' ? 'PBES2 ' + d.cipher : oidLabel(d.oid)), 'Prefer PBES2 with PBKDF2 and AES.', path);
  if (d.iterations != null && d.iterations < 10000) finding(res, d.iterations < 2048 ? 'medium' : 'low', 'Low iteration count (' + d.iterations + ')', 'Cheap to brute-force offline.', path);
  if (d.prf === 'sha1' && d.scheme === 'PBES2') finding(res, 'info', 'PBKDF2 with HMAC-SHA1', 'Acceptable but SHA-256 is the current default.', path);
}

function pkcs8Detect(bytes, text) {
  if (text != null) {
    const m = PEM_LABEL.exec(text);
    if (!m) return 0;
    // only encrypted traditional PEM needs the text (Proc-Type / DEK-Info headers); otherwise the decoded block is parsed
    if (/PRIVATE KEY$/.test(m[1]) && /Proc-Type:\s*4,ENCRYPTED/.test(text)) return 0.97;
    return 0;
  }
  const h = readTLV(bytes, 0, bytes.length);
  if (!h || h.num !== 16 || h.end !== bytes.length) return 0;
  const k = kids(bytes, h);
  if (k.length >= 3 && k[0].num === 2 && k[1].num === 16 && k[2].num === 4 && intNum(bytes, k[0]) <= 1) return 0.85;
  if (k.length === 2 && k[0].num === 16 && k[1].num === 4) { const o = oidOf(bytes, kids(bytes, k[0])[0]); if (/^1\.2\.840\.113549\.1\.(5|12\.1)\./.test(o)) return 0.85; }
  if (k.length === 9 && k.every((x) => x.num === 2)) return 0.85;
  // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier SEQUENCE { OID ... }, BIT STRING }
  if (k.length === 2 && k[0].num === 16 && k[0].cls === 0 && k[1].num === 3 && k[1].cls === 0) {
    const a = kids(bytes, k[0]);
    if (a[0] && a[0].num === 6 && a[0].cls === 0) return 0.88;
  }
  // PKCS#1 RSAPublicKey: SEQUENCE { modulus INTEGER (>= 512 bits), publicExponent INTEGER }
  if (k.length === 2 && k[0].num === 2 && k[1].num === 2 && k[0].cls === 0 && k[1].cls === 0 && k[0].len >= 64 && k[1].len <= 8) return 0.88;
  if (k.length >= 2 && k[0].num === 2 && k[1].num === 4 && intNum(bytes, k[0]) === 1) return k.slice(2).every((x) => x.cls === 2 && x.num <= 1) ? 0.85 : 0.6;
  return 0;
}

/** Shared by the viewer and the extract op. Returns { res, spki, kind, desc } */
function parseKeyInput(bytes0, text, opts) {
  const res = result('Private key');
  const password = opts.password != null ? String(opts.password) : '';
  let bytes = bytes0, label = null, headers = {};
  if (text != null && text.includes('-----BEGIN ')) {
    const b = allPemBlocks(text).find((x) => /KEY/.test(x.label)) || allPemBlocks(text)[0];
    if (b) { bytes = b.bytes || new Uint8Array(0); label = b.label; headers = b.headers || {}; res.layers = ['PEM ' + label]; }
  }
  const out = { res, spki: null, kind: null, desc: '' };
  if (headers['Proc-Type'] && /ENCRYPTED/.test(headers['Proc-Type'])) {
    const di = (headers['DEK-Info'] || '').split(',');
    res.format = 'Traditional encrypted PEM (' + label + ')';
    const en = node('encrypted PEM', 'OpenSSL traditional encryption', di[0], { children: [
      node('Proc-Type', 'header', headers['Proc-Type']), node('DEK-Info', 'header', headers['DEK-Info'] || ''),
      node('kdf', 'derived', 'EVP_BytesToKey (MD5, 1 iteration, salt = first 8 bytes of the IV)', { flag: 'medium' }),
      node('ciphertext', 'bytes', '(' + bytes.length + ' bytes)'),
    ] });
    res.tree.children.push(en);
    sum(res, 'Cipher', di[0]);
    sum(res, 'KDF', 'EVP_BytesToKey MD5, 1 iteration');
    finding(res, 'medium', 'Weak key derivation (traditional PEM encryption)', 'A single MD5 pass makes password guessing very fast; convert to PKCS#8 with PBKDF2 or scrypt.', 'DEK-Info');
    if (/^DES-CBC$/i.test(di[0])) finding(res, 'high', 'Single DES encryption', '56-bit key.', 'DEK-Info');
    res.ok = true;
    if (!password) { res.warnings.push('Supply the password to decrypt.'); return out; }
    if (!di[1] || !/^[0-9a-fA-F]+$/.test(di[1])) { res.warnings.push('DEK-Info has no hex IV.'); return out; }
    const d = dekInfoDecrypt(di[0], di[1], password, bytes, evpBytesToKey);
    if (d.error) { en.children.push(node('decryption', 'result', d.error, { flag: 'medium' })); res.warnings.push('Decryption: ' + d.error + '.'); return out; }
    bytes = d.bytes;
    en.children.push(node('decryption', 'result', 'ok'));
  }
  const h = readTLV(bytes, 0, bytes.length);
  if (!h) { res.warnings.push('Not DER: ' + diagnoseTLV(bytes, 0, bytes.length).msg + '.'); return out; }
  const k = kids(bytes, h);
  const decrypted = !!(headers['Proc-Type']);
  let keyNode = null;
  if (label === 'ENCRYPTED PRIVATE KEY' || (k.length === 2 && k[0].num === 16 && k[1].num === 4)) {
    res.format = 'PKCS#8 encrypted private key';
    const e = encryptedPkiNode(bytes, h, res, password);
    keyNode = e.node;
    sum(res, 'Encryption', [e.pbe.scheme, e.pbe.kdf + (e.pbe.prf ? '-' + e.pbe.prf : ''), e.pbe.cipher].filter(Boolean).join(', '));
    sum(res, 'Iterations', e.pbe.iterations);
    if (e.key) { out.spki = e.key.spki; out.kind = e.key.kind; out.desc = e.key.desc; sum(res, 'Key', e.key.desc); }
    else if (!password) res.warnings.push('Supply the password to decrypt.');
    else if (e.failed) { finding(res, 'info', 'Decryption failed', 'Wrong password or corrupt data.'); res.warnings.push('Decryption failed (wrong password or corrupt data).'); }
  } else if (label === 'RSA PUBLIC KEY' || (k.length === 2 && k[0].num === 2 && k[1].num === 2)) {
    res.format = 'PKCS#1 RSA public key';
    const [nn, ee] = k;
    let nb = C(bytes, nn); while (nb.length > 1 && nb[0] === 0) nb = nb.subarray(1);
    keyNode = node('RSAPublicKey', 'RSAPublicKey', 'RSA ' + bitLen(nb) + ' bits', { raw: R(h), children: [node('modulus', 'INTEGER', hexOf(nb), { raw: R(nn) }), node('publicExponent', 'INTEGER', intStr(bytes, ee), { raw: R(ee) })] });
    out.kind = 'rsa'; out.desc = 'RSA ' + bitLen(nb) + ' bits'; out.spki = spkiFor('rsa', { nBytes: nb, e: bigFrom(C(bytes, ee)) });
  } else if (label === 'PUBLIC KEY' || (k.length === 2 && k[0].num === 16 && k[1].num === 3)) {
    res.format = 'SubjectPublicKeyInfo';
    const s = spkiInfo(bytes, h);
    keyNode = s.node; out.spki = bytes.subarray(h.start, h.end); out.desc = s.info.desc; out.kind = s.info.type;
  } else if (label === 'RSA PRIVATE KEY' || (k.length === 9 && k.every((x) => x.num === 2))) {
    res.format = 'PKCS#1 RSA private key';
    const r = rsaPrivate(bytes, h);
    keyNode = r.node; out.kind = 'rsa'; out.desc = 'RSA ' + r.bits + ' bits'; out.spki = spkiFor('rsa', r);
  } else if (label === 'EC PRIVATE KEY' || (k[0] && k[0].num === 2 && k[1] && k[1].num === 4 && intNum(bytes, k[0]) === 1)) {
    res.format = 'SEC1 EC private key';
    const e = ecPrivate(bytes, h, '');
    keyNode = e.node; out.kind = 'ec'; out.desc = e.node.value; out.spki = spkiFor('ec', e);
  } else if (k.length >= 3 && k[0].num === 2 && k[1].num === 16 && k[2].num === 4) {
    res.format = 'PKCS#8 private key';
    const p = parsePrivateKeyInfo(bytes, h, res);
    keyNode = p.node; out.kind = p.kind; out.desc = p.desc; out.spki = p.spki;
    if (label === null || label === 'PRIVATE KEY') finding(res, 'info', 'Unencrypted private key', 'Anyone with this file can use the key.', 'privateKeyInfo');
  } else {
    res.warnings.push('Unrecognised key structure; showing the generic ASN.1 tree.');
    keyNode = generic(bytes, h);
  }
  if (decrypted || label !== null) stripRaw(keyNode);
  if (decrypted) res.format = 'Encrypted PEM (' + label + '), decrypted: ' + res.format;
  res.tree.children.push(keyNode);
  res.ok = true;
  if (/PRIVATE/.test(res.format) && !/encrypted/i.test(res.format) && !decrypted && label !== null && label !== 'PRIVATE KEY') finding(res, 'info', 'Unencrypted private key', 'Anyone with this file can use the key.');
  if (!res.summary.some((x) => x.label === 'Key') && out.desc) sum(res, 'Key', out.desc);
  if (out.kind === 'rsa' && /RSA (\d+)/.test(out.desc) && +/RSA (\d+)/.exec(out.desc)[1] < 2048) finding(res, 'high', out.desc + ' key', 'Below the 2048-bit minimum.');
  if (out.spki) {
    const pin = toB64(hashBytes('sha256', out.spki));
    sum(res, 'SPKI pin', pin);
    res.embedded.push({ label: 'public key (SubjectPublicKeyInfo)', text: wrapPem('PUBLIC KEY', out.spki), hint: 'pkcs8' });
  }
  return out;
}

const pkcs8Viewer = {
  id: 'pkcs8', label: 'Key (PKCS#8, PKCS#1, SEC1, SPKI)', group: 'PKI and keys', detect: pkcs8Detect,
  parse: safeParse('Private key', (bytes, text, opts) => parseKeyInput(bytes, text, opts).res),
};

// ---------------------------------------------------------------------------
// PKCS#12
// ---------------------------------------------------------------------------
function p12Detect(bytes, text) {
  if (text != null) return 0;
  const h = readTLV(bytes, 0, bytes.length);
  if (!h || h.num !== 16) return 0;
  const k = kids(bytes, h);
  if (k.length < 2 || k[0].num !== 2 || intNum(bytes, k[0]) !== 3 || k[1].num !== 16) return 0;
  const o = oidOf(bytes, kids(bytes, k[1])[0]);
  return o === '1.2.840.113549.1.7.1' || o === CT_SIGNED ? 0.95 : 0;
}

function attrsNode(bytes, h) {
  const n = node('bagAttributes', 'SET', undefined, { raw: R(h), children: [] });
  const out = {};
  for (const at of kids(bytes, h)) {
    const [ao, av] = kids(bytes, at);
    const aoid = oidOf(bytes, ao);
    const v = av ? kids(bytes, av)[0] : null;
    let val = v ? (v.num === 30 || v.num === 12 ? strOf(bytes, v) : hexOf(C(bytes, v))) : '';
    if (aoid === '1.2.840.113549.1.9.20') out.friendlyName = val;
    if (aoid === '1.2.840.113549.1.9.21') out.localKeyId = val;
    if (v && v.num === 6) val = oidLabel(oidOf(bytes, v));
    n.children.push(node(oidLabel(aoid), 'attribute', val, { raw: R(at), note: aoid }));
  }
  return { node: n, ...out };
}

function safeBags(bytes, h, res, ctx, decrypted) {
  // SafeContents ::= SEQUENCE OF SafeBag
  const list = node('safeContents', 'SafeContents', undefined, { raw: R(h), children: [] });
  for (const bag of kids(bytes, h)) {
    const [bo, bv, ba] = kids(bytes, bag);
    const boid = oidOf(bytes, bo);
    const bn = node(oidLabel(boid), 'SafeBag', undefined, { raw: R(bag), note: boid, children: [] });
    const val = bv ? readTLV(bytes, bv.cs, bv.ce) : null;
    let attrs = {};
    if (ba) { const a = attrsNode(bytes, ba); attrs = a; bn.children.push(a.node); }
    const label = (attrs.friendlyName ? '"' + attrs.friendlyName + '" ' : '') + (attrs.localKeyId ? 'keyId ' + attrs.localKeyId : '');
    ctx.bags[oidLabel(boid)] = (ctx.bags[oidLabel(boid)] || 0) + 1;
    if (!val) { list.children.push(bn); continue; }
    if (boid === '1.2.840.113549.1.12.10.1.3') {
      const [ct, cv] = kids(bytes, val);
      const ctype = oidOf(bytes, ct);
      const inner = cv ? readTLV(bytes, cv.cs, cv.ce) : null;
      if (ctype === '1.2.840.113549.1.9.22.1' && inner && inner.num === 4) {
        const der = C(bytes, inner);
        const h2 = readTLV(der, 0, der.length);
        if (looksLikeCert(der, h2)) {
          const pc = parseCertificate(der, h2, res, { key: 'certificate' });
          stripRaw(pc.node);
          bn.children.push(pc.node);
          bn.value = pc.info.subject;
          pc.der = der.slice(); pc.bag = attrs;
          ctx.certs.push(pc);
          res.embedded.push({ label: 'certificate ' + label + ': ' + pc.info.subject, bytes: der.slice(), hint: 'x509' });
        }
      } else bn.children.push(node('certType', 'OID', ctype, { note: oidLabel(ctype) }));
    } else if (boid === '1.2.840.113549.1.12.10.1.2') {
      const e = encryptedPkiNode(bytes, val, res, ctx.password);
      bn.children.push(e.node);
      ctx.encs.push(e.pbe);
      if (e.key) { bn.value = e.key.desc; ctx.keys.push({ ...e.key, pkcs8: e.plain, bag: attrs }); res.embedded.push({ label: 'private key ' + label + ' (PKCS#8, decrypted)', text: wrapPem('PRIVATE KEY', e.plain), hint: 'pkcs8' }); }
      else if (e.failed) ctx.failed = true;
    } else if (boid === '1.2.840.113549.1.12.10.1.1') {
      const p = parsePrivateKeyInfo(bytes, val, res);
      if (decrypted) stripRaw(p.node);
      bn.children.push(p.node); bn.value = p.desc; ctx.keys.push({ ...p, pkcs8: bytes.slice(val.start, val.end), bag: attrs });
      ctx.plainKey = true;
      res.embedded.push({ label: 'private key ' + label + ' (PKCS#8)', text: wrapPem('PRIVATE KEY', bytes.subarray(val.start, val.end)), hint: 'pkcs8' });
    } else if (boid === '1.2.840.113549.1.12.10.1.6') {
      bn.children.push(safeBags(bytes, val, res, ctx, decrypted));
    } else bn.children.push(generic(bytes, val, 'bagValue'));
    if (label) bn.note += '; ' + label;
    list.children.push(bn);
  }
  if (decrypted) stripRaw(list);
  return list;
}

const p12Viewer = {
  id: 'pkcs12', label: 'PKCS#12 / PFX', group: 'PKI and keys', detect: p12Detect,
  parse: safeParse('PKCS#12', (bytes0, text, opts) => {
    const res = result('PKCS#12 / PFX');
    const src = pemOrBytes(bytes0, text, /PKCS12/);
    const bytes = src.bytes;
    const password = opts.password != null ? String(opts.password) : null;
    const h = topTlv(res, bytes);
    if (!h) { res.tree.children = partial(res, bytes); return res; }
    const [ver, auth, mac] = kids(bytes, h);
    const top = node('PFX', 'PFX', undefined, { raw: R(h), children: [node('version', 'INTEGER', ver ? intStr(bytes, ver) : '?', { raw: ver ? R(ver) : undefined })] });
    res.tree = top; res.ok = true;
    const ctx = { password, certs: [], keys: [], bags: {}, encs: [], failed: false };
    let authContent = null;
    if (auth) {
      const [ct, cw] = kids(bytes, auth);
      const ctype = oidOf(bytes, ct);
      const an = node('authSafe', 'ContentInfo', oidLabel(ctype), { raw: R(auth), children: [] });
      top.children.push(an);
      if (ctype === '1.2.840.113549.1.7.1' && cw) {
        const oct = readTLV(bytes, cw.cs, cw.ce);
        authContent = oct ? (oct.constructed ? concatOcts(bytes, oct) : C(bytes, oct)) : null;
        const seq = oct && !oct.constructed ? readTLV(bytes, oct.cs, oct.ce) : null;
        if (seq) {
          kids(bytes, seq).forEach((ci, i) => {
            const [cto, cco] = kids(bytes, ci);
            const cty = oidOf(bytes, cto);
            const cn = node('contentInfo ' + (i + 1), 'ContentInfo', oidLabel(cty), { raw: R(ci), children: [] });
            if (cty === '1.2.840.113549.1.7.1' && cco) {
              const o2 = readTLV(bytes, cco.cs, cco.ce);
              const sc = o2 ? readTLV(bytes, o2.cs, o2.ce) : null;
              if (sc) cn.children.push(safeBags(bytes, sc, res, ctx, false));
            } else if (cty === '1.2.840.113549.1.7.6' && cco) {
              const ed = readTLV(bytes, cco.cs, cco.ce);
              const ek = kids(bytes, ed);
              const eci = ek[1];
              const ec = eci ? kids(bytes, eci) : [];
              const d = ec[1] ? describePbe(bytes, ec[1]) : { supported: false };
              ctx.encs.push(d);
              cn.children.push(pbeNode(bytes, ec[1], d));
              pbeFindings(res, d, 'authSafe.contentInfo ' + (i + 1));
              const ctNode = ec[2];
              const ctb = ctNode ? (ctNode.constructed ? concatOcts(bytes, ctNode) : C(bytes, ctNode)) : new Uint8Array(0);
              cn.children.push(node('encryptedContent', 'bytes', '(' + ctb.length + ' bytes)', { raw: ctNode ? R(ctNode) : undefined }));
              if (password != null) {
                const pt = d.supported ? pbeDecrypt(d, password, ctb) : null;
                const sc = pt ? readTLV(pt, 0, pt.length) : null;
                if (!d.supported) res.warnings.push('Cannot decrypt ' + oidLabel(d.oid) + ' (' + (d.cipher || '?') + ').');
                else if (!sc || sc.num !== 16) { cn.children.push(node('decryption', 'result', 'failed (wrong password or corrupt data)', { flag: 'medium' })); ctx.failed = true; }
                else { const b = safeBags(pt, sc, res, ctx, true); b.note = 'decrypted'; cn.children.push(b); }
              }
            } else if (cty === '1.2.840.113549.1.7.3') cn.children.push(node('envelopedData', 'public-key encrypted', '(not decrypted)'));
            an.children.push(cn);
          });
        }
      } else if (ctype === CT_SIGNED) an.children.push(node('signedData', 'public-key integrity mode', '(not expanded)'));
    }
    if (mac) {
      const [dinfo, salt, iters] = kids(bytes, mac);
      const dk = kids(bytes, dinfo);
      const mk = kids(bytes, dk[0]);
      const macOid = oidOf(bytes, mk[0]);
      const expected = dk[1] ? C(bytes, dk[1]) : new Uint8Array(0);
      const it = iters ? intNum(bytes, iters) : 1;
      const saltB = salt ? C(bytes, salt) : new Uint8Array(0);
      const mn = node('macData', 'MacData', oidLabel(macOid), { raw: R(mac), children: [
        node('algorithm', 'OID', macOid, { note: oidLabel(macOid) }), node('digest', 'OCTET STRING', hexOf(expected)), node('salt', 'OCTET STRING', hexOf(saltB), { note: saltB.length + ' bytes' }),
        node('iterations', 'INTEGER', String(it), { flag: it < 2048 ? 'low' : undefined }),
      ] });
      top.children.push(mn);
      sum(res, 'MAC', (macOid === '1.2.840.113549.1.5.14' ? 'PBMAC1' : 'HMAC-' + (DIGEST_OID[macOid] || oidLabel(macOid))) + ', ' + it + ' iterations, ' + saltB.length + '-byte salt');
      if (it < 2048) finding(res, it <= 1 ? 'medium' : 'low', 'Low MAC iteration count (' + it + ')', 'The MAC can be used to test passwords quickly.', 'macData');
      if (DIGEST_OID[macOid] === 'sha1' || DIGEST_OID[macOid] === 'md5') finding(res, 'low', 'MAC uses ' + DIGEST_OID[macOid], 'Legacy PKCS#12 MAC.', 'macData');
      if (authContent && password == null && macOid !== '1.2.840.113549.1.5.14') {
        const v0 = p12MacCheck(macOid, saltB, it, expected, authContent, '');
        if (v0.ok) { mn.children.push(node('verification', 'result', 'valid with an empty password', { note: v0.detail, flag: 'medium' })); sum(res, 'Password check', 'MAC verifies with an EMPTY password'); finding(res, 'medium', 'Empty password', 'The MAC verifies with an empty password.', 'macData'); }
      }
      if (password != null && authContent) {
        const v = macOid === '1.2.840.113549.1.5.14' ? pbmac1Check(bytes, mk[1], expected, authContent, password) : p12MacCheck(macOid, saltB, it, expected, authContent, password);
        mn.children.push(node('verification', 'result', v.ok === true ? 'valid' : v.ok === false ? 'INVALID' : 'not checked', { note: v.detail, flag: v.ok === false ? 'medium' : undefined }));
        ctx.macOk = v.ok;
        sum(res, 'Password check', v.ok === true ? 'MAC verified (password correct)' : v.ok === false ? 'MAC mismatch (wrong password or modified file)' : v.detail);
      }
    } else finding(res, 'medium', 'No MAC', 'Integrity of the file is not protected.', 'PFX');
    sum(res, 'Bags', Object.entries(ctx.bags).map(([k, v]) => k + ' ' + v).join(', '));
    const encDesc = ctx.encs.map((d) => [d.scheme, d.kdf ? d.kdf + (d.prf ? '-' + d.prf : '') : '', d.cipher, d.iterations != null ? d.iterations + ' it.' : ''].filter(Boolean).join(' ')).join('; ');
    sum(res, 'Encryption', encDesc || 'none');
    if (!ctx.encs.length && ctx.plainKey) finding(res, 'high', 'Unencrypted private key in PKCS#12', 'The key bag is not encrypted.', 'authSafe');
    if (ctx.certs.length) sum(res, 'Certificates', ctx.certs.map((c) => c.info.subject).join(' | '));
    if (ctx.keys.length) sum(res, 'Keys', ctx.keys.map((k) => k.desc).join(' | '));
    if (password == null && (ctx.encs.length || mac)) res.warnings.push(ctx.encs.length ? 'Supply the password to verify the MAC and decrypt the bags.' : 'Supply the password to verify the MAC.');
    if (!ctx.encs.length && !mac) finding(res, 'medium', 'No password protection', 'Neither a MAC nor encryption: contents are readable and modifiable by anyone.', 'PFX');
    if (ctx.failed) finding(res, 'info', 'Some bags could not be decrypted', 'Wrong password or corrupt data.');
    for (const c of ctx.certs) certFindings(res, c.info, nowOf(opts), 'certificate ' + c.info.subject);
    Object.defineProperty(res, 'p12', { value: ctx, enumerable: false }); // for the extract ops
    return res;
  }),
};

function concatOcts(bytes, h) {
  const parts = [];
  (function walk(x) { for (const k of kids(bytes, x)) { if (k.constructed) walk(k); else parts.push(C(bytes, k)); } })(h);
  return concat(...parts);
}

// ---------------------------------------------------------------------------
// converters
// ---------------------------------------------------------------------------

/** Extract the public key from a certificate, CSR, SPKI or private key. */
export async function extractPublicKey(input, format = 'pem', password = '') {
  try {
    const s = input == null ? '' : String(input).trim();
    if (!s) return 'Error: empty input; expected a certificate, CSR, public key or private key (PEM, DER as hex or base64).';
    let spki = null; let what = '';
    const isPem = s.includes('-----BEGIN ');
    if (!isPem && p12Bytes(s)) {
      // PKCS#12: the key's public half, else the first certificate's key
      const o = await p12Open(s, password);
      const key = o.ctx && o.ctx.keys.find((k) => k.spki);
      const cert = o.ctx && o.ctx.certs.find((c) => c.info.key && c.info.key.raw);
      if (key) { spki = key.spki; what = 'PKCS#12 private key (' + key.desc + ')'; }
      else if (cert) { spki = cert.info.key.raw; what = 'PKCS#12 certificate ' + cert.info.subject; }
      else return 'Error: ' + (o.error || 'the PKCS#12 holds no key or certificate') + '.';
    }
    const ri = spki ? null : readInput(s, { unwrap: false });
    const bytes = spki ? null : isPem ? (allPemBlocks(s)[0] || {}).bytes || new Uint8Array(0) : ri.bytes;
    const h = spki ? null : readTLV(bytes, 0, bytes.length);
    if (!spki && !h && !isPem) return 'Error: input is not DER (' + diagnoseTLV(bytes, 0, bytes.length).msg + ').';
    const label = isPem ? allPemBlocks(s)[0].label : '';
    if (spki) { /* from the PKCS#12 */ } else if (h && looksLikeCert(bytes, h)) {
      const pc = parseCertificate(bytes, h, result('x'));
      spki = pc.info.key && pc.info.key.raw; what = 'certificate ' + pc.info.subject;
    } else if (h && (/REQUEST/.test(label) || csrDetect(bytes, null))) {
      const cri = kids(bytes, h)[0];
      const sp = kids(bytes, cri)[2];
      spki = sp ? bytes.subarray(sp.start, sp.end) : null; what = 'certificate request';
    } else {
      const k = parseKeyInput(bytes, isPem ? s : null, { password });
      if (!k.spki) return 'Error: no public key could be derived' + (k.res.warnings.length ? ' (' + k.res.warnings.join('; ') + ')' : '') + '; expected a certificate, CSR, SPKI, PKCS#1, SEC1 or PKCS#8 key (encrypted keys need the password).';
      spki = k.spki; what = k.res.format;
    }
    if (!spki) return 'Error: no SubjectPublicKeyInfo found.';
    if (format === 'pem' || !format) return wrapPem('PUBLIC KEY', spki);
    if (format === 'info') {
      const sp = spkiInfo(spki, readTLV(spki, 0, spki.length));
      return 'Public key from ' + what + '\n' + '='.repeat(60) + '\nKey:       ' + sp.info.desc + '\nSPKI pin:  ' + sp.info.pin + '\nSHA-256:   ' + colonHex(hashBytes('sha256', spki)) + '\n\n' + wrapPem('PUBLIC KEY', spki);
    }
    return encodeOut(spki, format, 'application/pkix-spki');
  } catch (e) {
    return 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').';
  }
}

// ---------------------------------------------------------------------------
// PKCS#12 extraction (openssl pkcs12 -nodes -nocerts / -nokeys)
// ---------------------------------------------------------------------------
function p12Bytes(input) {
  if (input instanceof Uint8Array) return input;
  const s = input == null ? '' : String(input).trim();
  if (!s) return null;
  const ri = readInput(s, { unwrap: false });
  return ri.bytes && p12Detect(ri.bytes, null) ? ri.bytes : null;
}

/** Parse a .p12 with `password`; returns { ctx, res } or { error }. */
async function p12Open(input, password) {
  const bytes = p12Bytes(input);
  if (!bytes) return { error: 'input is not a PKCS#12 / PFX file (attach the .p12 / .pfx, or give it as Base64 or hex)' };
  const pwd = password == null ? '' : String(password);
  const res = await p12Viewer.parse(bytes, null, { password: pwd });
  const ctx = res && res.p12;
  if (!ctx) return { error: 'could not parse the PKCS#12 structure' + (res && res.warnings && res.warnings.length ? ' (' + res.warnings.join('; ') + ')' : '') };
  if (ctx.macOk === false) return { error: pwd ? 'wrong password (the MAC does not verify)' : 'this PKCS#12 is password protected; enter the password' };
  const unsupported = res.warnings.find((w) => /^Cannot decrypt/.test(w));
  if (unsupported) return { error: unsupported.replace(/\.$/, '') + ' - this encryption is not supported', ctx, res };
  if (ctx.failed) return { error: pwd ? 'wrong password (a bag does not decrypt)' : 'this PKCS#12 is password protected; enter the password', ctx, res };
  return { ctx, res };
}

function bagHeader(bag, extra) {
  const L = [];
  if (bag && (bag.friendlyName || bag.localKeyId)) {
    L.push('Bag Attributes');
    if (bag.friendlyName) L.push('    friendlyName: ' + bag.friendlyName);
    if (bag.localKeyId) L.push('    localKeyID: ' + String(bag.localKeyId).replace(/[^0-9a-fA-F]/g, '').toUpperCase().replace(/(..)/g, '$1 ').trim());
  }
  return L.concat(extra || []);
}

/** Private key(s) of a PKCS#12 as PKCS#8 PEM (like openssl pkcs12 -nodes -nocerts). */
export async function pkcs12ExtractKey(input, password = '', withAttrs = false) {
  try {
    const o = await p12Open(input, password);
    if (o.error && !(o.ctx && o.ctx.keys.length)) return 'Error: ' + o.error + '.';
    const keys = o.ctx.keys.filter((k) => k.pkcs8);
    if (!keys.length) return 'Error: the PKCS#12 holds no private key' + (o.ctx.encs.length ? '' : ' bag') + '.';
    return keys.map((k) => (withAttrs ? bagHeader(k.bag).map((l) => l + '\n').join('') : '') + wrapPem('PRIVATE KEY', k.pkcs8)).join('');
  } catch (e) {
    return 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').';
  }
}

/** Certificates of a PKCS#12 as PEM (like openssl pkcs12 -nokeys). */
export async function pkcs12ExtractCerts(input, password = '', withAttrs = false) {
  try {
    const o = await p12Open(input, password);
    if (o.error && !(o.ctx && o.ctx.certs.length)) return 'Error: ' + o.error + '.';
    const certs = o.ctx.certs;
    if (!certs.length) return 'Error: the PKCS#12 holds no certificate.';
    return certs.map((c) => (withAttrs ? bagHeader(c.bag, ['subject=' + c.info.subject, 'issuer=' + c.info.issuer]).map((l) => l + '\n').join('') : '') + wrapPem('CERTIFICATE', c.der)).join('');
  } catch (e) {
    return 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').';
  }
}

/** Convert an ECDSA signature between DER, raw r||s (hex / base64) and JOSE base64url. */
export function ecSignatureConvert(input, curveBytes = 'auto') {
  try {
    const s = input == null ? '' : String(input).trim();
    if (!s) return 'Error: empty input; expected an ECDSA signature as DER (hex / base64) or raw r||s (hex, base64 or JOSE base64url).';
    let raw = null, der = null, from = '';
    const size = curveBytes === 'auto' || !curveBytes ? 0 : Number(curveBytes);
    const candidates = [];
    const hexC = s.replace(/[\s:]/g, '');
    if (/^[0-9a-fA-F]+$/.test(hexC) && hexC.length % 2 === 0) candidates.push(['hex', Uint8Array.from(hexC.match(/../g).map((x) => parseInt(x, 16)))]);
    if (/^[A-Za-z0-9+/=_-]+$/.test(s.replace(/\s+/g, ''))) { const b = b64urlToBytes(s.replace(/\s+/g, '')); if (b) candidates.push([/[-_]/.test(s) || !/=/.test(s) ? 'base64url' : 'base64', b]); }
    for (const [enc, b] of candidates) {
      const h = readTLV(b, 0, b.length);
      if (h && h.end === b.length && h.num === 16) {
        const r = derToRawSig(b, size || undefined);
        if (r) { der = b; raw = size ? r : derToRawSig(b, guessSize(b)); from = 'DER (' + enc + ')'; break; }
      }
    }
    if (!raw) {
      for (const [enc, b] of candidates) {
        if (b.length % 2 === 0 && b.length >= 32 && (!size || b.length === size * 2)) { raw = b; der = rawToDerSig(b); from = 'raw r||s (' + enc + ')'; break; }
      }
    }
    if (!raw) return 'Error: input is neither a DER SEQUENCE { r, s } nor an even-length raw r||s value' + (size ? ' of ' + size * 2 + ' bytes' : '') + '.';
    const half = raw.length / 2;
    const L = ['ECDSA Signature Conversion', '='.repeat(60),
      'Input form:              ' + from,
      'Component size:          ' + half + ' bytes (' + ({ 32: 'P-256 / secp256k1 / ES256', 48: 'P-384 / ES384', 66: 'P-521 / ES512' }[half] || 'custom') + ')',
      'r:                       ' + hexOf(raw.subarray(0, half)),
      's:                       ' + hexOf(raw.subarray(half)),
      '', 'DER (hex):               ' + hexOf(der), 'DER (base64):            ' + toB64(der),
      'Raw r||s (hex):          ' + hexOf(raw), 'Raw r||s (base64):       ' + toB64(raw), 'JOSE (base64url):        ' + bytesToB64url(raw)];
    return L.join('\n');
  } catch (e) {
    return 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').';
  }
}
function guessSize(der) {
  const r = derToRawSig(der);
  const half = r ? r.length / 2 : 32;
  for (const s of [32, 48, 66]) if (half <= s) return s;
  return half;
}

// ---------------------------------------------------------------------------
export const VIEWERS = [x509Viewer, chainViewer, pkcs7Viewer, csrViewer, crlViewer, ocspReqViewer, ocspRespViewer, p12Viewer, pkcs8Viewer];

export const PARAMS = {
  viewersPkiPassword: { type: 'string', label: 'Password', description: 'Password for PKCS#12, encrypted PKCS#8 or encrypted PEM; empty shows structure only', default: '' },
  viewersPkiIssuer: { type: 'text', label: 'Issuer certificate (optional)', description: 'PEM issuer certificate used to verify a CRL or an OCSP response', default: '' },
  viewersPkiKeyFormat: { type: 'select', label: 'Output format', description: 'Encoding of the extracted SubjectPublicKeyInfo', default: 'pem', options: [{ value: 'pem', label: 'PEM' }, { value: 'info', label: 'PEM with key details' }, ...OUTPUT_OPTIONS.filter((o) => o.value !== 'text')] },
  viewersEcCurveBytes: { type: 'select', label: 'Component size', description: 'Size of r and s; auto infers it from the signature', default: 'auto', options: [{ value: 'auto', label: 'Auto' }, { value: '32', label: '32 bytes (P-256, ES256)' }, { value: '48', label: '48 bytes (P-384, ES384)' }, { value: '66', label: '66 bytes (P-521, ES512)' }] },
};

const pw = (p) => ({ password: p === undefined || p === null || p === '' ? null : String(p) });

export const OPS = [
  { id: 'x509_inspect', name: 'X.509 Certificate Inspector', category: 'key_format', func: viewerOp(x509Viewer, 'X.509 Certificate Inspector', undefined, 'certificate'), params: [] },
  { id: 'x509_chain_inspect', name: 'Certificate Chain Inspector', category: 'key_format', func: viewerOp(chainViewer, 'Certificate Chain Inspector'), params: [] },
  { id: 'pkcs7_inspect', name: 'PKCS#7 / CMS Inspector', category: 'key_format', func: viewerOp(pkcs7Viewer, 'PKCS#7 / CMS Inspector', undefined, 'PKCS#7'), params: [] },
  { id: 'csr_inspect', name: 'CSR Inspector (PKCS#10)', category: 'key_format', func: viewerOp(csrViewer, 'CSR Inspector (PKCS#10)', undefined, 'CSR'), params: [] },
  { id: 'crl_inspect', name: 'CRL Inspector', category: 'key_format', func: viewerOp(crlViewer, 'CRL Inspector', (issuer) => ({ issuer: issuer || '' }), 'CRL'), params: ['viewersPkiIssuer'] },
  { id: 'ocsp_request_inspect', name: 'OCSP Request Inspector', category: 'key_format', func: viewerOp(ocspReqViewer, 'OCSP Request Inspector'), params: [] },
  { id: 'ocsp_response_inspect', name: 'OCSP Response Inspector', category: 'key_format', func: viewerOp(ocspRespViewer, 'OCSP Response Inspector', (issuer) => ({ issuer: issuer || '' })), params: ['viewersPkiIssuer'] },
  { id: 'pkcs12_inspect', name: 'PKCS#12 / PFX Inspector', category: 'key_format', func: viewerOp(p12Viewer, 'PKCS#12 / PFX Inspector', pw), params: ['viewersPkiPassword'] },
  { id: 'private_key_inspect', name: 'Key File Inspector (PKCS#8 / PKCS#1 / SEC1)', category: 'key_format', func: viewerOp(pkcs8Viewer, 'Key File Inspector', (p) => ({ password: p || '' })), params: ['viewersPkiPassword'] },
  { id: 'extract_public_key', name: 'Extract Public Key', category: 'key_format', func: (input, fmt, p) => extractPublicKey(input, fmt || 'pem', p || ''), params: ['viewersPkiKeyFormat', 'viewersPkiPassword'] },
  { id: 'pkcs12_extract_key', name: 'PKCS#12 Extract Key', category: 'key_format', func: (input, p, attrs) => pkcs12ExtractKey(input, p || '', attrs === true || attrs === 'true'), params: ['p12Password', 'p12BagAttrs'] },
  { id: 'pkcs12_extract_certs', name: 'PKCS#12 Extract Certificates', category: 'key_format', func: (input, p, attrs) => pkcs12ExtractCerts(input, p || '', attrs === true || attrs === 'true'), params: ['p12Password', 'p12BagAttrs'] },
  { id: 'ecdsa_signature_convert', name: 'ECDSA Signature Convert (DER / raw / JOSE)', category: 'key_format', func: (input, size) => ecSignatureConvert(input, size || 'auto'), params: ['viewersEcCurveBytes'] },
];

export { colonHex, looksLikeCert };
