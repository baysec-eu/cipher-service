/**
 * SAML viewer: HTTP-Redirect binding (URL-encoded, base64 + raw DEFLATE, with
 * RelayState / SigAlg / Signature) and HTTP-POST binding (base64 XML) or raw
 * XML. Shows pretty XML, an issuer / subject / conditions / audience /
 * authentication / attribute table with validity state, every XML signature
 * with what its Reference covers, algorithms, transforms and embedded
 * certificates (-> embedded, hint 'x509'), plus passive findings.
 * Signatures are described, not cryptographically verified.
 *
 * Exports: VIEWERS, OPS, parseSaml(bytes, text, opts)
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { utf8, utf8Strict, b64urlToBytes, inflateRaw, toHex } from './common.js';
import { parseXmlText, xmlPretty, xmlToNode, xmlFind, xmlAttr, xmlText, localName } from './textFormats.js';
import { base64ToBytes } from '../binary/binUtils.js';
import { trimEndSet } from '../util/trimEnd.js';

const TE = new TextEncoder();

function offsetMap(s) {
  if (/^[\x00-\x7f]*$/.test(s)) return (i) => i;
  const map = new Uint32Array(s.length + 1);
  let b = 0;
  for (let i = 0; i < s.length; i++) {
    map[i] = b;
    const c = s.charCodeAt(i);
    if (c < 0x80) b += 1; else if (c < 0x800) b += 2; else if (c >= 0xd800 && c < 0xdc00) { b += 4; map[i + 1] = b; i++; continue; } else b += 3;
  }
  map[s.length] = b;
  return (i) => map[Math.min(i, s.length)];
}

const ALG_NAMES = {
  'http://www.w3.org/2000/09/xmldsig#rsa-sha1': 'RSA-SHA1',
  'http://www.w3.org/2000/09/xmldsig#dsa-sha1': 'DSA-SHA1',
  'http://www.w3.org/2000/09/xmldsig#hmac-sha1': 'HMAC-SHA1',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256': 'RSA-SHA256',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384': 'RSA-SHA384',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': 'RSA-SHA512',
  'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1': 'RSA-PSS-SHA256',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1': 'ECDSA-SHA1',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': 'ECDSA-SHA256',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384': 'ECDSA-SHA384',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512': 'ECDSA-SHA512',
  'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256': 'HMAC-SHA256',
  'http://www.w3.org/2000/09/xmldsig#sha1': 'SHA-1',
  'http://www.w3.org/2001/04/xmlenc#sha256': 'SHA-256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'SHA-384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'SHA-512',
  'http://www.w3.org/2001/04/xmldsig-more#md5': 'MD5',
  'http://www.w3.org/2000/09/xmldsig#enveloped-signature': 'enveloped-signature',
  'http://www.w3.org/2001/10/xml-exc-c14n#': 'exclusive c14n',
  'http://www.w3.org/2001/10/xml-exc-c14n#WithComments': 'exclusive c14n with comments',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315': 'c14n 1.0',
  'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments': 'c14n 1.0 with comments',
  'http://www.w3.org/2006/12/xml-c14n11': 'c14n 1.1',
  'http://www.w3.org/2006/12/xml-c14n11#WithComments': 'c14n 1.1 with comments',
  'http://www.w3.org/TR/1999/REC-xslt-19991116': 'XSLT',
  'http://www.w3.org/TR/1999/REC-xpath-19991116': 'XPath',
  'http://www.w3.org/2002/06/xmldsig-filter2': 'XPath Filter 2.0',
  'http://www.w3.org/2000/09/xmldsig#base64': 'base64',
  'http://www.w3.org/2001/04/xmlenc#aes128-cbc': 'AES-128-CBC',
  'http://www.w3.org/2001/04/xmlenc#aes192-cbc': 'AES-192-CBC',
  'http://www.w3.org/2001/04/xmlenc#aes256-cbc': 'AES-256-CBC',
  'http://www.w3.org/2009/xmlenc11#aes128-gcm': 'AES-128-GCM',
  'http://www.w3.org/2009/xmlenc11#aes192-gcm': 'AES-192-GCM',
  'http://www.w3.org/2009/xmlenc11#aes256-gcm': 'AES-256-GCM',
  'http://www.w3.org/2001/04/xmlenc#tripledes-cbc': '3DES-CBC',
  'http://www.w3.org/2001/04/xmlenc#rsa-1_5': 'RSA PKCS#1 v1.5',
  'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p': 'RSA-OAEP (MGF1-SHA1)',
  'http://www.w3.org/2009/xmlenc11#rsa-oaep': 'RSA-OAEP',
  'http://www.w3.org/2001/04/xmlenc#kw-aes128': 'AES-128 key wrap',
  'http://www.w3.org/2001/04/xmlenc#kw-aes256': 'AES-256 key wrap',
};
const SAFE_TRANSFORMS = /enveloped-signature|xml-exc-c14n|xml-c14n|REC-xml-c14n/;

function algNote(a) { return ALG_NAMES[a] || ''; }
const WEAK_ALG = /sha1|md5|rsa-1_5|tripledes/i;

function timeState(v, kind, now) {
  const t = Date.parse(v);
  if (!isFinite(t)) return { note: 'not a valid time', bad: true };
  const d = (t - now) / 1000;
  const rel = (s) => { s = Math.abs(s); return s < 120 ? Math.round(s) + ' seconds' : s < 7200 ? Math.round(s / 60) + ' minutes' : s < 172800 ? Math.round(s / 3600) + ' hours' : Math.round(s / 86400) + ' days'; };
  if (kind === 'end') return d < 0 ? { note: 'expired ' + rel(d) + ' ago', bad: true } : { note: 'valid for another ' + rel(d) };
  if (kind === 'start') return d > 0 ? { note: 'not valid for another ' + rel(d), bad: true } : { note: 'started ' + rel(d) + ' ago' };
  return { note: d > 60 ? 'in the future (' + rel(d) + ')' : rel(d) + ' ago' };
}

function isAncestor(a, el) {
  for (let p = el; p; p = p.parent) if (p === a) return true;
  return false;
}

function pathOf(el) {
  const p = [];
  for (let e = el; e && e.name && e.name !== '#document'; e = e.parent) p.unshift(localName(e.name));
  return '/' + p.join('/');
}

function stripRaw(n) { delete n.raw; for (const c of n.children || []) stripRaw(c); return n; }

function decodeSamlParam(v, budget) {
  // v is still URL-encoded. '+' means space only in form encoding; base64 '+' is normally sent as %2B.
  let s = v;
  try { s = decodeURIComponent(/%2B|%2F|%3D/i.test(v) ? v.replace(/\+/g, ' ') : v); } catch { /* keep */ }
  s = s.replace(/\s+/g, '');
  let b = null;
  const p = trimEndSet(s, '=');
  if (p.length % 4 === 1) return { error: 'parameter value is not base64 (bad length)' };
  try { b = base64ToBytes(p + '='.repeat((4 - (p.length % 4)) % 4)); } catch { b = b64urlToBytes(p); }
  if (!b) return { error: 'parameter value is not base64' };
  const inf = inflateRaw(b, budget);
  if (inf && utf8Strict(inf) && /</.test(utf8(inf))) return { xml: utf8(inf), deflated: true, size: b.length };
  const t = utf8Strict(b);
  if (t && /</.test(t)) return { xml: t, deflated: false, size: b.length };
  return { error: 'decoded value is neither DEFLATE-compressed XML nor XML (' + b.length + ' bytes)' };
}

function analyseXml(res, xml, now, keepRaw) {
  const x = parseXmlText(xml);
  res.warnings.push(...x.warnings);
  if (!x.root) { res.warnings.push('No XML element found in the SAML message.'); return; }
  res.ok = true;
  const off = offsetMap(xml);
  const root = x.root;
  const rootName = localName(root.name);
  const v1 = /SAML:1\.[01]/.test(xml) && !/SAML:2\.0/.test(xml);
  res.format = 'SAML ' + (v1 ? '1.x ' : '2.0 ') + rootName;
  sum(res, 'Message', rootName + (v1 ? ' (SAML 1.x)' : ''));
  const all = x.all;
  // IDs
  const ids = new Map();
  for (const el of all) {
    for (const an of ['ID', 'AssertionID', 'ResponseID', 'RequestID']) {
      const v = el.attrs.find((a) => a.name === an);
      if (v) {
        if (ids.has(v.value)) finding(res, 'high', 'Duplicate ID "' + v.value + '"', pathOf(ids.get(v.value)) + ' and ' + pathOf(el) + ' (signature wrapping indicator).', pathOf(el));
        else ids.set(v.value, el);
      }
    }
  }
  const summary = node('SAML summary', 'table', undefined, { children: [] });
  const S = summary.children;
  const add = (k, v, extra) => { if (v !== undefined && v !== null && v !== '') S.push(node(k, 'field', v, extra)); };
  add('Message type', rootName);
  add('ID', xmlAttr(root, 'ID') || xmlAttr(root, 'ResponseID') || xmlAttr(root, 'RequestID'));
  const ii = xmlAttr(root, 'IssueInstant');
  if (ii) { const ts = timeState(ii, 'instant', now); add('IssueInstant', ii, { note: ts.note }); sum(res, 'Issued', ii); }
  add('Destination', xmlAttr(root, 'Destination'));
  add('InResponseTo', xmlAttr(root, 'InResponseTo'));
  add('AssertionConsumerServiceURL', xmlAttr(root, 'AssertionConsumerServiceURL'));
  add('ProtocolBinding', xmlAttr(root, 'ProtocolBinding'));
  for (const f of ['ForceAuthn', 'IsPassive']) add(f, xmlAttr(root, f));
  const issuers = xmlFind(x.doc, 'Issuer');
  const issuerTop = issuers.find((e) => e.parent === root) || issuers[0];
  if (issuerTop) { add('Issuer', xmlText(issuerTop).trim()); sum(res, 'Issuer', xmlText(issuerTop).trim()); }
  const status = xmlFind(root, 'StatusCode')[0];
  if (status) {
    const sv = xmlAttr(status, 'Value') || '';
    const inner = xmlFind(status, 'StatusCode')[0];
    add('Status', sv.replace(/^urn:oasis:names:tc:SAML:2\.0:status:/, '') + (inner ? ' / ' + (xmlAttr(inner, 'Value') || '').replace(/^urn:oasis:names:tc:SAML:2\.0:status:/, '') : ''));
    sum(res, 'Status', sv.replace(/^.*:/, ''));
    if (sv && !/:Success$/.test(sv)) finding(res, 'info', 'Status is not Success', sv);
  }
  const nip = xmlFind(root, 'NameIDPolicy')[0];
  if (nip) add('NameIDPolicy', [xmlAttr(nip, 'Format'), xmlAttr(nip, 'AllowCreate') ? 'AllowCreate=' + xmlAttr(nip, 'AllowCreate') : ''].filter(Boolean).join(' '));

  const assertions = all.filter((e) => localName(e.name) === 'Assertion');
  const encAssertions = all.filter((e) => localName(e.name) === 'EncryptedAssertion');
  sum(res, 'Assertions', assertions.length + (encAssertions.length ? ' + ' + encAssertions.length + ' encrypted' : ''));
  if (assertions.length > 1) finding(res, 'high', 'Multiple assertions (' + assertions.length + ')', 'Service providers must process exactly the assertion whose signature they verified; several assertions are a signature-wrapping indicator.', 'Assertion');
  for (const a of assertions) {
    for (let p = a.parent; p && p.name; p = p.parent) {
      const ln = localName(p.name);
      if (['Extensions', 'Object', 'Signature', 'SignedInfo', 'Advice', 'Assertion', 'KeyInfo', 'Status'].includes(ln)) {
        finding(res, ln === 'Advice' ? 'medium' : 'high', 'Assertion nested inside ' + ln, pathOf(a) + ' (signature-wrapping position).', pathOf(a));
        break;
      }
    }
  }

  // signatures
  const sigs = all.filter((e) => localName(e.name) === 'Signature' && (e.children || []).some((c) => c.name && localName(c.name) === 'SignedInfo'));
  const sigNode = node('Signatures', 'list', undefined, { children: [], note: sigs.length + ' found' });
  const coveredEls = [];
  sigs.forEach((sg, i) => {
    const kids = [];
    const parentName = sg.parent && sg.parent.name ? localName(sg.parent.name) : 'document';
    const si = xmlFind(sg, 'SignedInfo')[0];
    const c14n = si && xmlFind(si, 'CanonicalizationMethod')[0];
    const sm = si && xmlFind(si, 'SignatureMethod')[0];
    if (c14n) { const a = xmlAttr(c14n, 'Algorithm'); kids.push(node('CanonicalizationMethod', 'algorithm', a, { note: algNote(a) })); }
    if (sm) {
      const a = xmlAttr(sm, 'Algorithm');
      const n = node('SignatureMethod', 'algorithm', a, { note: algNote(a) });
      if (WEAK_ALG.test(a || '')) { n.flag = 'medium'; finding(res, 'medium', 'Weak signature algorithm', (algNote(a) || a) + ' on signature ' + (i + 1) + '.', pathOf(sg)); }
      if (/hmac/i.test(a || '')) finding(res, 'medium', 'HMAC signature method', 'Symmetric XML signature; key-confusion risk if the verifier accepts it with a public key.', pathOf(sg));
      kids.push(n);
    }
    const refs = si ? xmlFind(si, 'Reference') : [];
    if (refs.length !== 1) finding(res, refs.length ? 'medium' : 'high', refs.length ? 'Signature with ' + refs.length + ' references' : 'Signature without a Reference', 'SAML signatures must have exactly one Reference.', pathOf(sg));
    for (const r of refs) {
      const uri = xmlAttr(r, 'URI');
      const rk = [];
      let target = null;
      if (uri === '' || uri === undefined) target = x.root;
      else if (uri && uri[0] === '#') target = ids.get(uri.slice(1)) || null;
      const tn = target ? localName(target.name) : null;
      rk.push(node('covers', 'element', target ? pathOf(target) : '(no element with that ID)', { flag: target ? undefined : 'high', note: target ? (target === sg.parent ? 'enveloped (parent of the signature)' : 'not the parent of the signature') : '' }));
      if (!target) finding(res, 'high', 'Reference URI points to no element', String(uri) + ' (signature ' + (i + 1) + ').', pathOf(sg));
      else {
        coveredEls.push(target);
        if (target !== sg.parent) finding(res, 'high', 'Signature does not envelope the element it references', 'Signature in ' + parentName + ' covers ' + pathOf(target) + ' (signature-wrapping indicator).', pathOf(sg));
      }
      const trs = xmlFind(r, 'Transform').map((t) => xmlAttr(t, 'Algorithm') || '');
      const tn2 = node('Transforms', 'list', undefined, { children: trs.map((t, k) => node(String(k), 'algorithm', t, { note: algNote(t), flag: SAFE_TRANSFORMS.test(t) ? undefined : 'high' })) });
      rk.push(tn2);
      for (const t of trs) if (!SAFE_TRANSFORMS.test(t)) finding(res, 'high', 'Unexpected transform ' + (algNote(t) || t), 'Only enveloped-signature and canonicalisation transforms are expected in SAML.', pathOf(sg));
      if (trs.some((t) => /WithComments/.test(t))) finding(res, 'medium', 'Canonicalisation with comments', 'Comments are kept in the signed form; mismatched NameID text handling can be abused.', pathOf(sg));
      const dm = xmlFind(r, 'DigestMethod')[0];
      if (dm) {
        const a = xmlAttr(dm, 'Algorithm');
        const n = node('DigestMethod', 'algorithm', a, { note: algNote(a) });
        if (WEAK_ALG.test(a || '')) { n.flag = 'medium'; finding(res, 'medium', 'Weak digest algorithm', (algNote(a) || a) + ' on signature ' + (i + 1) + '.', pathOf(sg)); }
        rk.push(n);
      }
      const dv = xmlFind(r, 'DigestValue')[0];
      if (dv) { const v = xmlText(dv).replace(/\s+/g, ''); let len = ''; try { len = base64ToBytes(v).length + ' bytes'; } catch { len = 'not base64'; } rk.push(node('DigestValue', 'base64', v, { note: len })); }
      kids.push(node('Reference', 'reference', uri === undefined ? '(no URI: whole document)' : uri, { note: tn ? 'covers ' + tn : '', children: rk }));
    }
    const sv = xmlFind(sg, 'SignatureValue')[0];
    if (sv) { const v = xmlText(sv).replace(/\s+/g, ''); let len = 0; try { len = base64ToBytes(v).length; } catch { len = 0; } kids.push(node('SignatureValue', 'base64', v, { note: len + ' bytes' + (len ? ' (' + len * 8 + '-bit key if RSA)' : '') })); }
    const certs = xmlFind(sg, 'X509Certificate');
    certs.forEach((c, k) => {
      const v = xmlText(c).replace(/\s+/g, '');
      let der = null;
      try { der = base64ToBytes(v); } catch { der = null; }
      kids.push(node('X509Certificate', 'certificate', v, { note: der ? 'DER, ' + der.length + ' bytes' : 'not base64' }));
      if (der) res.embedded.push({ label: 'signature ' + (i + 1) + ' certificate' + (certs.length > 1 ? ' ' + (k + 1) : ''), bytes: der, hint: 'x509' });
    });
    if (!certs.length && xmlFind(sg, 'KeyValue').length) kids.push(node('KeyValue', 'key', 'raw public key in KeyInfo', { note: 'a verifier must not trust a key supplied by the message' }));
    sigNode.children.push(node('Signature ' + (i + 1), 'signature', 'in ' + parentName, { raw: keepRaw ? rng(off(sg.start), off(sg.end) - off(sg.start)) : undefined, children: kids }));
  });
  const responseSigned = coveredEls.includes(root) || coveredEls.some((e) => localName(e.name) === 'Response' && isAncestor(e, root));
  const assertionSigned = (a) => coveredEls.includes(a);
  if (sigs.length) sum(res, 'Signatures', sigs.length + ' (' + sigs.map((sg) => 'in ' + (sg.parent && sg.parent.name ? localName(sg.parent.name) : 'document')).join(', ') + '); not verified');
  else sum(res, 'Signatures', 'none');
  if (rootName === 'Response' || rootName === 'Assertion') {
    if (!sigs.length && assertions.length) finding(res, 'high', 'Unsigned SAML ' + rootName.toLowerCase(), 'Neither the response nor any assertion carries an XML signature.', pathOf(root));
    else {
      for (const a of assertions) {
        if (!assertionSigned(a) && responseSigned) finding(res, 'low', 'Assertion not signed itself', 'Only the Response signature protects it; the SP must verify the Response signature.', pathOf(a));
        else if (!assertionSigned(a) && !responseSigned) finding(res, 'high', 'Unsigned assertion', pathOf(a) + ' is not covered by any signature.', pathOf(a));
      }
      if (assertions.length && assertions.every(assertionSigned) && !responseSigned && rootName === 'Response') finding(res, 'info', 'Response not signed', 'Only the assertion is signed (common; the Response envelope is not integrity-protected).', pathOf(root));
    }
  } else if (/Request$/.test(rootName) && !sigs.length) res.warnings.push('No embedded signature (a redirect-binding request is signed through the SigAlg / Signature parameters).');

  // assertion details
  assertions.forEach((a, ai) => {
    const pfx = assertions.length > 1 ? 'Assertion ' + (ai + 1) + ' ' : 'Assertion ';
    const ai2 = xmlAttr(a, 'IssueInstant');
    if (assertions.length > 1) add(pfx + 'ID', xmlAttr(a, 'ID'));
    const iss = (a.children || []).find((c) => c.name && localName(c.name) === 'Issuer');
    if (iss) add(pfx + 'Issuer', xmlText(iss).trim());
    if (ai2) add(pfx + 'IssueInstant', ai2, { note: timeState(ai2, 'instant', now).note });
    const nameId = xmlFind(a, 'NameID')[0] || xmlFind(a, 'NameIdentifier')[0];
    if (nameId) {
      const v = xmlText(nameId).trim();
      const fmt = xmlAttr(nameId, 'Format');
      add(pfx + 'Subject NameID', v, { note: fmt ? fmt.replace(/^urn:oasis:names:tc:SAML:[\d.]+:nameid-format:/, 'format ') : '' });
      if (ai === 0) sum(res, 'Subject', v);
      if ((nameId.children || []).some((c) => c.comment !== undefined)) finding(res, 'high', 'Comment inside NameID', 'Text before and after the comment differ in what parsers return (comment-truncation attack): "' + v + '".', pathOf(nameId));
      if ((nameId.children || []).filter((c) => c.text !== undefined || c.cdata !== undefined).length > 1) finding(res, 'medium', 'NameID split into several text nodes', v, pathOf(nameId));
    }
    for (const sc of xmlFind(a, 'SubjectConfirmation')) {
      add(pfx + 'SubjectConfirmation', (xmlAttr(sc, 'Method') || '').replace(/^urn:oasis:names:tc:SAML:2\.0:cm:/, ''));
      const scd = xmlFind(sc, 'SubjectConfirmationData')[0];
      if (scd) {
        add(pfx + '  Recipient', xmlAttr(scd, 'Recipient'));
        add(pfx + '  InResponseTo', xmlAttr(scd, 'InResponseTo'));
        const na = xmlAttr(scd, 'NotOnOrAfter');
        if (na) { const ts = timeState(na, 'end', now); add(pfx + '  NotOnOrAfter', na, { note: ts.note, flag: ts.bad ? 'medium' : undefined }); if (ts.bad) finding(res, 'medium', 'Subject confirmation expired', na, pathOf(scd)); }
      }
    }
    const cond = xmlFind(a, 'Conditions')[0];
    if (cond) {
      const nb = xmlAttr(cond, 'NotBefore'), na = xmlAttr(cond, 'NotOnOrAfter');
      if (nb) { const ts = timeState(nb, 'start', now); add(pfx + 'Conditions NotBefore', nb, { note: ts.note, flag: ts.bad ? 'medium' : undefined }); if (ts.bad) finding(res, 'medium', 'Assertion not yet valid', nb, pathOf(cond)); }
      if (na) { const ts = timeState(na, 'end', now); add(pfx + 'Conditions NotOnOrAfter', na, { note: ts.note, flag: ts.bad ? 'medium' : undefined }); if (ts.bad) finding(res, 'medium', 'Assertion expired', na, pathOf(cond)); if (ai === 0) sum(res, 'Valid until', na + ' (' + ts.note + ')'); }
      else finding(res, 'low', 'No NotOnOrAfter in Conditions', 'The assertion has no expiry of its own.', pathOf(cond));
      if (nb && na && Date.parse(na) - Date.parse(nb) > 86400000) finding(res, 'low', 'Long assertion validity', Math.round((Date.parse(na) - Date.parse(nb)) / 3600000) + ' hours.', pathOf(cond));
      const auds = xmlFind(cond, 'Audience').map((e) => xmlText(e).trim());
      if (auds.length) { add(pfx + 'Audience', auds.join(', ')); if (ai === 0) sum(res, 'Audience', auds.join(', ')); }
      else finding(res, 'medium', 'No audience restriction', 'Any service provider trusting this IdP would accept the assertion.', pathOf(cond));
      if (xmlFind(cond, 'OneTimeUse').length) add(pfx + 'OneTimeUse', 'yes');
    } else finding(res, 'medium', 'Assertion without Conditions', 'No validity window and no audience restriction.', pathOf(a));
    for (const as of xmlFind(a, 'AuthnStatement')) {
      add(pfx + 'AuthnInstant', xmlAttr(as, 'AuthnInstant'));
      add(pfx + 'SessionIndex', xmlAttr(as, 'SessionIndex'));
      const sn = xmlAttr(as, 'SessionNotOnOrAfter');
      if (sn) add(pfx + 'SessionNotOnOrAfter', sn, { note: timeState(sn, 'end', now).note });
      const cr = xmlFind(as, 'AuthnContextClassRef')[0];
      if (cr) add(pfx + 'AuthnContextClassRef', xmlText(cr).trim().replace(/^urn:oasis:names:tc:SAML:2\.0:ac:classes:/, ''));
    }
    const attrs = xmlFind(a, 'Attribute');
    if (attrs.length) {
      const an = node(pfx + 'Attributes', 'table', undefined, { children: [], note: attrs.length + ' attributes' });
      for (const at of attrs) {
        const vals = xmlFind(at, 'AttributeValue').map((v) => xmlText(v).trim());
        const name = xmlAttr(at, 'Name') || xmlAttr(at, 'AttributeName') || '?';
        const fr = xmlAttr(at, 'FriendlyName');
        an.children.push(node(name, 'attribute', vals.join(' | '), { note: [fr, vals.length > 1 ? vals.length + ' values' : ''].filter(Boolean).join('; ') }));
      }
      S.push(an);
    }
  });
  for (const ea of encAssertions) {
    const ems = xmlFind(ea, 'EncryptionMethod').map((e) => xmlAttr(e, 'Algorithm') || '');
    add('EncryptedAssertion', ems.map((a) => algNote(a) || a).join(' / '), { note: 'content is encrypted to the service provider' });
    finding(res, 'info', 'Encrypted assertion present', 'Algorithms: ' + (ems.map((a) => algNote(a) || a).join(', ') || 'not stated') + '.', pathOf(ea));
    for (const a of ems) if (/rsa-1_5|cbc/i.test(a)) finding(res, 'medium', 'Weak XML encryption algorithm ' + (algNote(a) || a), /cbc/i.test(a) ? 'CBC mode in XML Encryption is open to padding-oracle attacks.' : 'PKCS#1 v1.5 key transport (Bleichenbacher).', pathOf(ea));
  }
  if (rootName === 'EntityDescriptor' || rootName === 'EntitiesDescriptor') {
    add('entityID', xmlAttr(root, 'entityID'));
    for (const c of xmlFind(root, 'X509Certificate')) { try { res.embedded.push({ label: 'metadata certificate (' + (xmlAttr(c.parent && c.parent.parent && c.parent.parent.parent || root, 'use') || 'key') + ')', bytes: base64ToBytes(xmlText(c).replace(/\s+/g, '')), hint: 'x509' }); } catch { /* skip */ } }
  }
  if (x.doctype) finding(res, 'high', 'DOCTYPE in a SAML message', 'SAML messages must not carry a DTD (XXE / entity expansion).', '#doctype');
  res.tree.children.push(summary);
  if (sigs.length) res.tree.children.push(sigNode);
  const docNode = xmlToNode(x.doc, off, null);
  docNode.key = 'XML';
  res.tree.children.push(keepRaw ? docNode : stripRaw(docNode));
  res.text = xmlPretty(x.doc);
}

export function parseSaml(bytes, text, opts = {}) {
  const res = result('SAML');
  const now = opts.now !== undefined ? opts.now : Date.now();
  const s = (text != null ? text : utf8(bytes)).trim();
  if (/(^|[?&])(SAMLRequest|SAMLResponse|SAMLart)=/.test(s)) {
    const q = s.includes('?') && /^[a-z]+:\/\//i.test(s) ? s.slice(s.indexOf('?') + 1).split('#')[0] : s.replace(/^\?/, '');
    const params = [];
    let pos = s.indexOf(q);
    for (const part of q.split('&')) { const st = pos; pos += part.length + 1; const e = part.indexOf('='); params.push({ k: e < 0 ? part : part.slice(0, e), v: e < 0 ? '' : part.slice(e + 1), start: st, len: part.length }); }
    const bind = node('HTTP binding parameters', 'query', undefined, { children: [] });
    let msg = null;
    for (const p of params) {
      const n = node(p.k, 'parameter', p.v, { raw: rng(p.start, p.len) });
      if (/^SAML(Request|Response)$/.test(p.k)) {
        const d = decodeSamlParam(p.v, opts.budget);
        if (d.error) { n.flag = 'medium'; n.note = d.error; res.warnings.push(p.k + ': ' + d.error + '.'); }
        else { n.note = (d.deflated ? 'base64 + DEFLATE (HTTP-Redirect binding)' : 'base64 (HTTP-POST binding)') + ', ' + d.xml.length + ' chars of XML'; msg = d; res.embedded.push({ label: p.k + ' XML', text: d.xml, hint: 'saml' }); }
        n.value = p.v.length + ' chars';
      } else if (p.k === 'SAMLart') n.note = 'artifact (resolved back-channel; no message content)';
      else {
        let v = p.v;
        try { v = decodeURIComponent(p.v.replace(/\+/g, ' ')); } catch { /* keep */ }
        n.value = v;
        if (p.k === 'SigAlg') { n.note = algNote(v); if (WEAK_ALG.test(v)) { n.flag = 'medium'; finding(res, 'medium', 'Weak redirect-binding signature algorithm', algNote(v) || v); } }
        if (p.k === 'Signature') { const b = b64urlToBytes(v.replace(/\s+/g, '+')); n.note = b ? b.length + ' bytes (detached redirect-binding signature over SAMLRequest/SAMLResponse, RelayState and SigAlg)' : 'not base64'; }
        if (p.k === 'RelayState') { n.note = 'opaque state returned to the SP'; if (/^https?:\/\//i.test(v)) finding(res, 'low', 'RelayState is a URL', v + ' (open-redirect risk if the SP follows it unchecked).'); }
      }
      bind.children.push(n);
    }
    res.tree.children.push(bind);
    const hasSig = params.some((p) => p.k === 'Signature');
    sum(res, 'Binding', msg ? (msg.deflated ? 'HTTP-Redirect' : 'HTTP-POST style') : 'unknown');
    if (msg && msg.deflated) sum(res, 'Redirect signature', hasSig ? 'present (SigAlg ' + (algNote(decodeURIComponent((params.find((p) => p.k === 'SigAlg') || { v: '' }).v)) || 'not stated') + ')' : 'none');
    if (msg) analyseXml(res, msg.xml, now, false);
    else if (params.some((p) => p.k === 'SAMLart')) { res.ok = true; res.format = 'SAML artifact binding'; }
    if (msg && msg.deflated && !hasSig && /Response/.test(res.format)) finding(res, 'medium', 'Unsigned redirect-binding response', 'No Signature parameter and the response travels in the URL.');
    return res;
  }
  analyseXml(res, s, now, text != null);
  return res;
}

const samlViewer = {
  id: 'saml',
  label: 'SAML message',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (/(^|[?&])(SAMLRequest|SAMLResponse)=[A-Za-z0-9%+/=_-]{16,}/.test(t)) return 0.98;
    if (/^</.test(t) && /urn:oasis:names:tc:SAML:(2\.0|1\.[01]):(protocol|assertion|metadata)/.test(t)) return 0.97;
    return 0;
  },
  parse: safeParse('SAML', (bytes, text, opts) => parseSaml(bytes, text, opts)),
};

export const VIEWERS = [samlViewer];

export const OPS = [
  { id: 'saml_inspect', name: 'SAML Message Inspector', category: 'security', func: viewerOp(samlViewer, 'SAML Message Inspector'), params: [] },
];

export const _test = { decodeSamlParam, toHex, TE };
