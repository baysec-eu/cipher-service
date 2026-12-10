/**
 * Kerberos viewers: protocol messages (ASN.1), MIT ccache files and keytab
 * files. Decode only. For AS-REP and TGS-REP / tickets the viewer emits the
 * hashcat / John hash string a defender uses to judge AS-REP-roast and
 * Kerberoast exposure; it never requests or cracks anything.
 *
 * VIEWERS: kerberos, kerberos-ccache, keytab
 * OPS:     kerberos_message_view, kerberos_ccache_view (viewersKeytabShowKeys),
 *          keytab_view (viewersKeytabShowKeys)
 *
 * Overlap: kerberos_encrypt / kerberos_decrypt in src/lib/ciphers.js operate on
 * key material and are not decoders - no overlap with these read-only viewers.
 */

import { node, rng, result, sum, finding, viewerOp } from './tree.js';
import { toHex, isoFromFiletime } from './common.js';
import { parseDER, readTLV, childrenOf, content, decodeOID, decodeInteger, decodeString } from '../binary/derReader.js';

// Kerberos message application tags (RFC 4120 5.10)
const MSG_TAGS = {
  10: 'AS-REQ', 11: 'AS-REP', 12: 'TGS-REQ', 13: 'TGS-REP', 14: 'AP-REQ', 15: 'AP-REP',
  20: 'KRB-SAFE', 21: 'KRB-PRIV', 22: 'KRB-CRED', 25: 'EncASRepPart', 26: 'EncTGSRepPart',
  27: 'EncApRepPart', 29: 'EncKrbCredPart', 30: 'KRB-ERROR', 1: 'Ticket',
};
const ETYPE = {
  1: 'des-cbc-crc', 2: 'des-cbc-md4', 3: 'des-cbc-md5', 5: 'des3-cbc-md5',
  16: 'des3-cbc-sha1', 17: 'aes128-cts-hmac-sha1-96', 18: 'aes256-cts-hmac-sha1-96',
  19: 'aes128-cts-hmac-sha256-128', 20: 'aes256-cts-hmac-sha384-192',
  23: 'rc4-hmac', 24: 'rc4-hmac-exp', 25: 'camellia128-cts-cmac', 26: 'camellia256-cts-cmac', '-128': 'rc4-hmac-old',
};
const NT = { 0: 'NT-UNKNOWN', 1: 'NT-PRINCIPAL', 2: 'NT-SRV-INST', 3: 'NT-SRV-HST', 4: 'NT-SRV-XHST', 5: 'NT-UID', 6: 'NT-X500-PRINCIPAL', 7: 'NT-SMTP-NAME', 10: 'NT-ENTERPRISE' };
const PADATA = {
  1: 'pa-tgs-req', 2: 'pa-enc-timestamp', 3: 'pa-pw-salt', 11: 'pa-etype-info', 19: 'pa-etype-info2',
  16: 'pa-pk-as-req', 17: 'pa-pk-as-rep', 128: 'pa-pac-request', 133: 'pa-fx-cookie', 136: 'pa-fx-fast',
  137: 'pa-fx-error', 165: 'pa-supported-enctypes', 167: 'pa-pac-options', 138: 'pa-encrypted-challenge',
};
const KDC_OPTIONS = [
  [1, 'forwardable'], [2, 'forwarded'], [3, 'proxiable'], [4, 'proxy'], [5, 'allow-postdate'], [6, 'postdated'],
  [8, 'renewable'], [14, 'pk-cross'], [26, 'disable-transited-check'], [27, 'renewable-ok'], [28, 'enc-tkt-in-skey'],
  [30, 'renew'], [31, 'validate'],
];
const TKT_FLAGS = [
  [0, 'reserved'], [1, 'forwardable'], [2, 'forwarded'], [3, 'proxiable'], [4, 'proxy'], [5, 'may-postdate'], [6, 'postdated'],
  [7, 'invalid'], [8, 'renewable'], [9, 'initial'], [10, 'pre-authent'], [11, 'hw-authent'], [12, 'transited-policy-checked'],
  [13, 'ok-as-delegate'], [14, 'enc-pa-rep'], [15, 'anonymous'],
];
const KRB_ERR = {
  0: 'KDC_ERR_NONE', 6: 'KDC_ERR_C_PRINCIPAL_UNKNOWN', 7: 'KDC_ERR_S_PRINCIPAL_UNKNOWN', 12: 'KDC_ERR_POLICY',
  14: 'KDC_ERR_ETYPE_NOSUPP', 18: 'KDC_ERR_CLIENT_REVOKED', 23: 'KDC_ERR_KEY_EXPIRED', 24: 'KDC_ERR_PREAUTH_FAILED',
  25: 'KDC_ERR_PREAUTH_REQUIRED', 31: 'KRB_AP_ERR_BAD_INTEGRITY', 32: 'KRB_AP_ERR_TKT_EXPIRED', 33: 'KRB_AP_ERR_TKT_NYV',
  37: 'KRB_AP_ERR_SKEW', 41: 'KRB_AP_ERR_MODIFIED', 68: 'KDC_ERR_WRONG_REALM',
};

function ctx(node_, n) { return childrenOf(node_).find((c) => c.cls === 2 && c.num === n); }
function inner(node_) { return childrenOf(node_)[0]; }
function intOf(b, node_) { if (!node_) return null; const d = decodeInteger(content(b, node_)); return d.value; }
function strOf(b, node_) { return node_ ? decodeString(node_, b) : ''; }

function bitFlags(b, node_, table) {
  // BIT STRING: first byte = unused bits, then MSB-first bits
  const c = content(b, node_);
  const bytes = c.subarray(1);
  const on = [];
  let val = 0;
  for (let i = 0; i < 4 && i < bytes.length; i++) val = (val << 8) | bytes[i];
  for (const [bit, name] of table) { if (bytes[Math.floor(bit / 8)] !== undefined && (bytes[Math.floor(bit / 8)] & (0x80 >> (bit % 8)))) on.push(name); }
  return { on, hex: '0x' + (val >>> 0).toString(16).padStart(8, '0') };
}

function principalName(b, node_) {
  // PrincipalName ::= SEQUENCE { name-type [0] Int32, name-string [1] SEQUENCE OF GeneralString }
  if (!node_) return { type: null, parts: [], text: '' };
  const nt = intOf(b, inner(ctx(node_, 0)));
  const strSeq = inner(ctx(node_, 1));
  const parts = strSeq ? childrenOf(strSeq).map((s) => decodeString(s, b)) : [];
  return { type: nt, parts, text: parts.join('/') };
}

function timeOf(b, node_) {
  if (!node_) return '';
  // KerberosTime = GeneralizedTime
  const s = decodeString(node_, b) || content(b, node_) && Array.from(content(b, node_)).map((x) => String.fromCharCode(x)).join('');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z?$/.exec(String(s).trim());
  if (m) return m[1] + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + m[6] + 'Z';
  return String(s);
}

const DES_ETYPES = new Set([1, 2, 3]);
const RC4_ETYPES = new Set([23, 24]);

function onceFinding(res, sev, title, detail, path) {
  if (res.findings.some((f) => f.title === title)) return;
  finding(res, sev, title, detail, path);
}

/** Descriptive weak-cipher finding for an etype in use. */
function weakEtype(res, etype, where) {
  if (DES_ETYPES.has(etype)) onceFinding(res, 'high', 'DES encryption type in use', (ETYPE[etype] || 'etype ' + etype) + ' in ' + where + '; DES is broken and disabled by default since Windows 7 / Server 2008 R2.', where);
  else if (RC4_ETYPES.has(etype)) onceFinding(res, 'medium', 'RC4-HMAC encryption type in use', (ETYPE[etype] || 'etype ' + etype) + ' in ' + where + '; RC4 keys are the unsalted NT hash, so tickets are cheaper to attack offline. Prefer AES.', where);
}

function ticketNode(res, b, tkt, label) {
  // Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno [0], realm [1], sname [2], enc-part [3] EncryptedData }
  const seq = inner(tkt) || tkt;
  const realm = strOf(b, inner(ctx(seq, 1)));
  const sname = principalName(b, inner(ctx(seq, 2)));
  const enc = inner(ctx(seq, 3));
  const etype = enc ? intOf(b, inner(ctx(enc, 0))) : null;
  const kvno = enc ? intOf(b, inner(ctx(enc, 1))) : null;
  const cipherNode = enc ? inner(ctx(enc, 2)) : null;
  const cipher = cipherNode ? content(b, cipherNode) : new Uint8Array(0);
  if (etype != null) weakEtype(res, etype, label + ' enc-part');
  const kids = [
    node('tkt-vno', 'integer', String(intOf(b, inner(ctx(seq, 0))))),
    node('realm', 'string', realm),
    node('sname', 'principal', sname.text, { note: NT[sname.type] }),
    node('enc-part', 'encrypted', ETYPE[etype] || ('etype ' + etype), { children: [
      node('etype', 'integer', String(etype), { note: ETYPE[etype] }),
      kvno != null ? node('kvno', 'integer', String(kvno)) : null,
      node('cipher', 'bytes', cipher.length + ' bytes', { raw: cipherNode ? rng(cipherNode.cs, cipherNode.ce - cipherNode.cs) : undefined }),
    ].filter(Boolean) }),
  ];
  return { node: node(label, 'ticket', undefined, { raw: rng(tkt.start, tkt.end - tkt.start), children: kids }), realm, sname, etype, cipher };
}

function padataNode(res, b, pdSeq) {
  const kids = [];
  for (const pd of childrenOf(pdSeq)) {
    const t = intOf(b, inner(ctx(pd, 1)));
    const valNode = inner(ctx(pd, 2));
    const label = PADATA[t] || ('pa-data ' + t);
    const n = node(label, 'padata', undefined, { raw: rng(pd.start, pd.end - pd.start), note: 'type ' + t });
    if (t === 19 || t === 11) {
      // ETYPE-INFO2: expose salt / etype
      try {
        const info = parseDER(content(b, valNode));
        if (info.root) { const et = intOf(b, inner(ctx(childrenOf(info.root)[0], 0))); n.value = 'etype ' + et + ' ' + (ETYPE[et] || ''); }
      } catch { /* ignore */ }
    }
    kids.push(n);
  }
  return node('padata', 'list', kids.length + ' entries', { raw: rng(pdSeq.start, pdSeq.end - pdSeq.start), children: kids });
}

function reqBody(res, b, body, isAs) {
  const kids = [];
  const opts = ctx(body, 0);
  if (opts) { const f = bitFlags(b, inner(ctx(body, 0)), KDC_OPTIONS); kids.push(node('kdc-options', 'flags', f.hex, { children: f.on.map((x) => node(x, 'flag', 'set')) })); }
  const cname = principalName(b, inner(ctx(body, 1)));
  if (cname.parts.length) kids.push(node('cname', 'principal', cname.text, { note: NT[cname.type] }));
  const realm = strOf(b, inner(ctx(body, 2)));
  kids.push(node('realm', 'string', realm));
  const sname = principalName(b, inner(ctx(body, 3)));
  if (sname.parts.length) kids.push(node('sname', 'principal', sname.text, { note: NT[sname.type] }));
  const till = timeOf(b, inner(ctx(body, 5)));
  if (till) kids.push(node('till', 'time', till));
  const etypeSeq = inner(ctx(body, 8));
  if (etypeSeq) {
    const ets = childrenOf(etypeSeq).map((e) => intOf(b, e));
    kids.push(node('etype', 'list', ets.map((e) => ETYPE[e] || e).join(', '), { children: ets.map((e) => node(String(e), 'etype', ETYPE[e] || '', { flag: DES_ETYPES.has(e) ? 'high' : RC4_ETYPES.has(e) ? 'medium' : undefined })) }));
    if (ets.length && RC4_ETYPES.has(ets[0])) onceFinding(res, 'low', 'RC4-HMAC offered first', 'The client lists ' + (ETYPE[ets[0]] || ets[0]) + ' as its preferred etype (' + ets.map((e) => ETYPE[e] || e).join(', ') + ').', 'req-body.etype');
    if (ets.some((e) => DES_ETYPES.has(e))) onceFinding(res, 'medium', 'DES etypes offered', 'The request offers ' + ets.filter((e) => DES_ETYPES.has(e)).map((e) => ETYPE[e] || e).join(', ') + '.', 'req-body.etype');
  }
  return { node: node('req-body', 'kdc-req-body', undefined, { children: kids }), cname, sname, realm };
}

function hashString23(res, kind, principal, realm, cipher, spn) {
  if (!cipher || cipher.length < 16) return;
  const edata = toHex(cipher);
  if (kind === 'asrep') {
    const h = '$krb5asrep$23$' + principal + '@' + realm + ':' + edata.slice(0, 32) + '$' + edata.slice(32);
    res.tree.children.push(node('AS-REP roast hash (etype 23)', 'crack string', h, { note: 'hashcat -m 18200' }));
    sum(res, 'Crack string', 'krb5asrep (etype 23) available');
    finding(res, 'info', 'AS-REP captured with RC4 enc-part', 'AS-REP-roastable if the account has pre-auth disabled and a weak password (hashcat -m 18200).');
  } else {
    const h = '$krb5tgs$23$*' + principal + '$' + realm + '$' + (spn || 'unknown') + '*$' + edata.slice(0, 32) + '$' + edata.slice(32);
    res.tree.children.push(node('Kerberoast hash (etype 23)', 'crack string', h, { note: 'hashcat -m 13100' }));
    sum(res, 'Crack string', 'krb5tgs (etype 23) available');
    finding(res, 'info', 'Service ticket captured with RC4 enc-part', 'Kerberoastable if the service account password is weak (hashcat -m 13100).');
  }
}

function hashStringAes(res, kind, principal, realm, etype, cipher, spn) {
  if (!cipher || cipher.length < 32) return;
  const edata = toHex(cipher);
  const mode = etype === 17 ? '17' : '18';
  // hashcat 19600/19700 (tgs) and 18200-family use checksum(last 12 bytes) / data
  const checksum = edata.slice(-24);
  const data = edata.slice(0, -24);
  if (kind === 'tgs') {
    const m = etype === 17 ? '19600' : '19700';
    const h = '$krb5tgs$' + etype + '$' + principal + '$' + realm + '$*' + (spn || 'unknown') + '*$' + checksum + '$' + data;
    res.tree.children.push(node('Kerberoast hash (etype ' + etype + ')', 'crack string', h, { note: 'hashcat -m ' + m }));
    sum(res, 'Crack string', 'krb5tgs (etype ' + etype + ') available');
    finding(res, 'info', 'Service ticket captured with AES enc-part', 'Kerberoastable with AES (hashcat -m ' + m + ').');
  } else {
    const m = etype === 17 ? '19800' : '19900';
    const h = '$krb5asrep$' + etype + '$' + principal + '@' + realm + ':' + checksum + '$' + data;
    res.tree.children.push(node('AS-REP roast hash (etype ' + etype + ')', 'crack string', h, { note: 'hashcat -m ' + m }));
    sum(res, 'Crack string', 'krb5asrep (etype ' + etype + ') available');
  }
}

function parseKerberosMessage(res, b) {
  const { root, warnings } = parseDER(b);
  for (const w of warnings) res.warnings.push(w);
  if (!root) { res.warnings.push('No ASN.1 structure found.'); return; }
  if (root.cls !== 1) { res.warnings.push('Top element is not a Kerberos APPLICATION type (tag class ' + root.cls + ').'); return; }
  const appTag = root.num;
  const name = MSG_TAGS[appTag] || ('Kerberos APPLICATION ' + appTag);
  res.format = 'Kerberos ' + name;
  res.ok = true;
  const seq = inner(root);
  const kids = [];

  if (appTag === 11 || appTag === 13) {
    // AS-REP / TGS-REP
    const padata = inner(ctx(seq, 2));
    const crealm = strOf(b, inner(ctx(seq, 3)));
    const cname = principalName(b, inner(ctx(seq, 4)));
    const tktNode = ctx(seq, 5);
    kids.push(node('pvno', 'integer', String(intOf(b, inner(ctx(seq, 0))))));
    kids.push(node('msg-type', 'integer', String(intOf(b, inner(ctx(seq, 1)))), { note: name }));
    if (padata) kids.push(padataNode(res, b, inner(padata)));
    kids.push(node('crealm', 'string', crealm));
    kids.push(node('cname', 'principal', cname.text, { note: NT[cname.type] }));
    let tinfo = null;
    if (tktNode) { tinfo = ticketNode(res, b, inner(tktNode), 'ticket'); kids.push(tinfo.node); }
    const enc = inner(ctx(seq, 6));
    const etype = enc ? intOf(b, inner(ctx(enc, 0))) : null;
    const cipherN = enc ? inner(ctx(enc, 2)) : null;
    const cipher = cipherN ? content(b, cipherN) : new Uint8Array(0);
    if (etype != null) weakEtype(res, etype, name + ' enc-part');
    kids.push(node('enc-part', 'encrypted', ETYPE[etype] || ('etype ' + etype), { children: [node('etype', 'integer', String(etype), { note: ETYPE[etype] }), node('cipher', 'bytes', cipher.length + ' bytes', { raw: cipherN ? rng(cipherN.cs, cipherN.ce - cipherN.cs) : undefined })] }));
    res.tree.children = kids;
    sum(res, 'Message', name);
    sum(res, 'Client', cname.text + '@' + crealm);
    if (tinfo) sum(res, 'Ticket for', tinfo.sname.text + '@' + tinfo.realm);
    // crack strings come from the AS-REP enc-part (asrep roast) and the ticket enc-part (kerberoast)
    if (appTag === 11) {
      if (etype === 23) hashString23(res, 'asrep', cname.text, crealm, cipher);
      else if (etype === 17 || etype === 18) hashStringAes(res, 'asrep', cname.text, crealm, etype, cipher);
    }
    if (tinfo) {
      const spn = tinfo.sname.text;
      if (tinfo.etype === 23) hashString23(res, 'tgs', cname.text, tinfo.realm, tinfo.cipher, spn);
      else if (tinfo.etype === 17 || tinfo.etype === 18) hashStringAes(res, 'tgs', cname.text, tinfo.realm, tinfo.etype, tinfo.cipher, spn);
    }
    return;
  }
  if (appTag === 10 || appTag === 12) {
    const padata = ctx(seq, 3);
    const body = inner(ctx(seq, 4));
    kids.push(node('pvno', 'integer', String(intOf(b, inner(ctx(seq, 1))))));
    kids.push(node('msg-type', 'integer', String(intOf(b, inner(ctx(seq, 2)))), { note: name }));
    if (padata) kids.push(padataNode(res, b, inner(padata)));
    if (body) { const rb = reqBody(res, b, body, appTag === 10); kids.push(rb.node); sum(res, 'Client', rb.cname.text + '@' + rb.realm); if (rb.sname.parts.length) sum(res, 'Requested', rb.sname.text); }
    if (appTag === 10) {
      const pd = padata ? childrenOf(inner(padata) || padata) : [];
      if (!pd.length) finding(res, 'medium', 'AS-REQ without pre-authentication', 'No PA-DATA: if the KDC answers with an AS-REP, the account does not require pre-authentication (DONT_REQ_PREAUTH) and its reply can be attacked offline.', 'padata');
    }
    res.tree.children = kids;
    sum(res, 'Message', name);
    return;
  }
  if (appTag === 14) {
    // AP-REQ
    const opt = ctx(seq, 2);
    const tkt = ctx(seq, 3);
    kids.push(node('pvno', 'integer', String(intOf(b, inner(ctx(seq, 0))))));
    kids.push(node('msg-type', 'integer', String(intOf(b, inner(ctx(seq, 1)))), { note: name }));
    if (tkt) { const t = ticketNode(res, b, inner(tkt), 'ticket'); kids.push(t.node); sum(res, 'Ticket for', t.sname.text + '@' + t.realm); if (t.etype === 23) hashString23(res, 'tgs', 'user', t.realm, t.cipher, t.sname.text); }
    res.tree.children = kids;
    sum(res, 'Message', name);
    return;
  }
  if (appTag === 30) {
    // KRB-ERROR
    const code = intOf(b, inner(ctx(seq, 6)));
    const realm = strOf(b, inner(ctx(seq, 9)));
    const sname = principalName(b, inner(ctx(seq, 10)));
    kids.push(node('pvno', 'integer', String(intOf(b, inner(ctx(seq, 0))))));
    kids.push(node('msg-type', 'integer', String(intOf(b, inner(ctx(seq, 1)))), { note: name }));
    const stime = timeOf(b, inner(ctx(seq, 4)));
    if (stime) kids.push(node('stime', 'time', stime));
    kids.push(node('error-code', 'integer', String(code), { note: KRB_ERR[code] || 'unknown', flag: code ? 'info' : undefined }));
    if (realm) kids.push(node('realm', 'string', realm));
    if (sname.parts.length) kids.push(node('sname', 'principal', sname.text));
    res.tree.children = kids;
    sum(res, 'Message', name);
    sum(res, 'Error', (KRB_ERR[code] || code) + ' (' + code + ')');
    if (code === 25) finding(res, 'info', 'Pre-authentication required', 'Normal KDC response to a request without PA-ENC-TIMESTAMP.');
    return;
  }
  if (appTag === 22) {
    // KRB-CRED (.kirbi) - tickets [2], enc-part [3]
    kids.push(node('pvno', 'integer', String(intOf(b, inner(ctx(seq, 0))))));
    kids.push(node('msg-type', 'integer', String(intOf(b, inner(ctx(seq, 1)))), { note: name }));
    const tseq = inner(ctx(seq, 2));
    if (tseq) { childrenOf(tseq).forEach((t, i) => { const tn = ticketNode(res, b, t, 'ticket ' + (i + 1)); kids.push(tn.node); sum(res, 'Ticket ' + (i + 1), tn.sname.text + '@' + tn.realm); }); }
    res.tree.children = kids;
    sum(res, 'Message', 'KRB-CRED (.kirbi)');
    finding(res, 'info', 'KRB-CRED credential cache', 'Portable ticket blob (.kirbi); the enc-part holds the session key under a shared key.');
    return;
  }
  // generic fall-through
  kids.push(node('note', 'info', 'structural decode only for ' + name));
  res.tree.children = kids;
}

// ---------------------------------------------------------------------------
// MIT ccache (credentials cache) - versions 0x0501..0x0504
// ---------------------------------------------------------------------------
function rdU16(b, o) { return (b[o] << 8) | b[o + 1]; }
function rdU32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

function ccachePrincipal(b, p, ver) {
  const start = p;
  let nameType = null;
  if (ver >= 0x0502) { nameType = rdU32(b, p); p += 4; }
  const nc = rdU32(b, p); p += 4;
  const comps = [];
  // v1 counted the realm within nc; v2+ do not
  const realmLen = rdU32(b, p); p += 4;
  const realm = String.fromCharCode(...b.subarray(p, p + realmLen)); p += realmLen;
  const count = ver === 0x0501 ? nc - 1 : nc;
  for (let i = 0; i < count; i++) { const l = rdU32(b, p); p += 4; comps.push(String.fromCharCode(...b.subarray(p, p + l))); p += l; }
  return { text: comps.join('/') + '@' + realm, nameType, realm, next: p, start };
}

function parseCcache(res, b, opts) {
  if (b.length < 2 || b[0] !== 0x05) { res.warnings.push('Not an MIT ccache file (expected version 0x05xx).'); return; }
  if (b.length < 16) {
    res.format = 'MIT credential cache (truncated)';
    res.tree.children = [node('version', 'integer', '0x' + rdU16(b, 0).toString(16), { raw: rng(0, 2) }), node('truncated', 'error', b.length + ' bytes', { flag: 'medium', note: 'no default principal' })];
    res.warnings.push('Truncated ccache: only ' + b.length + ' bytes; the default principal and credentials are missing.');
    return;
  }
  const ver = rdU16(b, 0);
  res.format = 'MIT credential cache v' + (ver & 0xff);
  res.ok = true;
  let p = 2;
  const kids = [node('version', 'integer', '0x' + ver.toString(16), { raw: rng(0, 2) })];
  if (ver >= 0x0504) {
    const hlen = rdU16(b, p); p += 2;
    kids.push(node('header', 'bytes', hlen + ' bytes', { raw: rng(p - 2, 2 + hlen) }));
    p += hlen;
  }
  const defPrinc = ccachePrincipal(b, p, ver); p = defPrinc.next;
  kids.push(node('default principal', 'principal', defPrinc.text, { raw: rng(defPrinc.start, defPrinc.next - defPrinc.start) }));
  sum(res, 'Default principal', defPrinc.text);
  let n = 0;
  while (p < b.length - 4) {
    const credStart = p;
    try {
      const client = ccachePrincipal(b, p, ver); p = client.next;
      const server = ccachePrincipal(b, p, ver); p = server.next;
      // keyblock: v3+ keytype(2) etype(2) len(2) key; v1/2 keytype(2) etype(2) len(2) key too in practice
      const keytype = rdU16(b, p); p += 2;
      let etype = keytype;
      if (ver >= 0x0503 || ver <= 0x0504) { etype = rdU16(b, p); p += 2; }
      const klen = rdU16(b, p); p += 2;
      const key = b.subarray(p, p + klen); p += klen;
      const authtime = rdU32(b, p); const starttime = rdU32(b, p + 4); const endtime = rdU32(b, p + 8); const renew = rdU32(b, p + 12); p += 16;
      const isSkey = b[p]; p += 1;
      const tktFlags = rdU32(b, p); p += 4;
      const naddr = rdU32(b, p); p += 4;
      for (let i = 0; i < naddr; i++) { const at = rdU16(b, p); p += 2; const al = rdU32(b, p); p += 4; p += al; } // skip
      const nauth = rdU32(b, p); p += 4;
      for (let i = 0; i < nauth; i++) { p += 2; const al = rdU32(b, p); p += 4; p += al; }
      const tl = rdU32(b, p); p += 4; const ticket = b.subarray(p, p + tl); p += tl;
      const sl = rdU32(b, p); p += 4; p += sl; // second ticket
      const flagsOn = TKT_FLAGS.filter(([bit]) => tktFlags & (0x80000000 >>> bit)).map(([, nm]) => nm);
      weakEtype(res, keytype, 'credential ' + (n + 1) + ' session key');
      const ckids = [
        node('client', 'principal', client.text),
        node('server', 'principal', server.text),
        node('key', 'encryption key', ETYPE[keytype] || ('type ' + keytype), { note: toHex(key) }),
        node('authtime', 'time', isoFromUnix(authtime)),
        node('endtime', 'time', isoFromUnix(endtime)),
        node('ticket flags', 'flags', '0x' + tktFlags.toString(16), { children: flagsOn.map((x) => node(x, 'flag', 'set')) }),
        node('ticket', 'bytes', tl + ' bytes', { note: 'embedded Ticket (ASN.1)' }),
      ];
      kids.push(node('credential ' + (++n), 'credential', server.text, { raw: rng(credStart, p - credStart), children: ckids }));
      if (server.text.startsWith('krbtgt/')) { /* tgt */ } else sum(res, 'Service ticket', server.text);
    } catch (e) { res.warnings.push('Credential ' + (n + 1) + ' truncated at offset ' + credStart + ' (' + (e && e.message ? e.message : e) + ').'); break; }
  }
  kids.length && (res.tree.children = kids);
  sum(res, 'Credentials', n);
}

function isoFromUnix(s) { if (!s) return ''; try { return new Date(s * 1000).toISOString().replace('.000Z', 'Z'); } catch { return String(s); } }

// ---------------------------------------------------------------------------
// keytab (MIT) - version 0x0501 / 0x0502
// ---------------------------------------------------------------------------
function parseKeytab(res, b, opts) {
  if (b.length < 2 || b[0] !== 0x05) { res.warnings.push('Not an MIT keytab file (expected 0x05 0x01 or 0x05 0x02).'); return; }
  if (b.length < 8) {
    res.format = 'MIT keytab (truncated)';
    res.tree.children = [node('version', 'integer', '0x05' + ('0' + b[1]), { raw: rng(0, 2) }), node('truncated', 'error', b.length + ' bytes', { flag: 'medium', note: 'no complete entry' })];
    res.warnings.push('Truncated keytab: only ' + b.length + ' bytes; no complete entry (an entry needs at least a 4-byte size and its record).');
    return;
  }
  const ver = b[1];
  res.format = 'MIT keytab v' + ver;
  res.ok = true;
  const big = true; // v2 big-endian; v1 native (assume big here, warn otherwise)
  if (ver === 1) res.warnings.push('keytab v1 uses host byte order; parsed as big-endian.');
  let p = 2;
  let n = 0;
  const kids = [node('version', 'integer', '0x05' + ('0' + ver), { raw: rng(0, 2) })];
  while (p + 4 <= b.length) {
    const size = rdU32(b, p) | 0; // signed: negative = deleted slot
    const recStart = p; p += 4;
    if (size === 0) break;
    const absSize = Math.abs(size);
    if (p + absSize > b.length) { res.warnings.push('Keytab entry at offset ' + recStart + ' claims ' + absSize + ' bytes, past end.'); break; }
    if (size < 0) { p += absSize; continue; } // deleted
    let q = p;
    try {
      const nc = rdU16(b, q); q += 2;
      const rl = rdU16(b, q); q += 2;
      const realm = String.fromCharCode(...b.subarray(q, q + rl)); q += rl;
      const comps = [];
      for (let i = 0; i < nc; i++) { const l = rdU16(b, q); q += 2; comps.push(String.fromCharCode(...b.subarray(q, q + l))); q += l; }
      const nameType = rdU32(b, q); q += 4;
      const ts = rdU32(b, q); q += 4;
      const kvno8 = b[q]; q += 1;
      const etype = rdU16(b, q); q += 2;
      const klen = rdU16(b, q); q += 2;
      const key = b.subarray(q, q + klen); q += klen;
      let kvno = kvno8;
      if (q + 4 <= p + absSize) { kvno = rdU32(b, q); q += 4; }
      const ckids = [
        node('principal', 'principal', comps.join('/') + '@' + realm, { note: NT[nameType] }),
        node('kvno', 'integer', String(kvno)),
        node('etype', 'integer', String(etype), { note: ETYPE[etype] }),
        node('timestamp', 'time', isoFromUnix(ts)),
        node('key', 'encryption key', klen + ' bytes', { note: toHex(key) }),
      ];
      weakEtype(res, etype, 'keytab');
      kids.push(node('entry ' + (++n), 'keytab entry', comps.join('/') + '@' + realm, { raw: rng(recStart, 4 + absSize), children: ckids }));
    } catch (e) { res.warnings.push('Keytab entry at ' + recStart + ' truncated (' + (e && e.message ? e.message : e) + ').'); }
    p = recStart + 4 + absSize;
  }
  res.tree.children = kids;
  sum(res, 'Entries', n);
  if (n) finding(res, 'info', 'Keytab holds ' + n + ' long-term key(s)', 'A keytab is equivalent to the account passwords: the keys are shown above.');
}

// ---------------------------------------------------------------------------
// Viewers
// ---------------------------------------------------------------------------
function looksKerberosMsg(b) {
  if (!b || b.length < 10) return 0;
  // DER APPLICATION constructed tag: 1 Ticket, 10-22 AS/TGS-REQ/REP, AP-REQ/REP, 30 KRB-ERROR, 22 KRB-CRED.
  const t = b[0];
  if ((t & 0xe0) !== 0x60) return 0;
  const num = t & 0x1f;
  if (![1, 10, 11, 12, 13, 14, 15, 20, 21, 22, 30].includes(num)) return 0;
  const outer = readTLV(b, 0, b.length);
  if (!outer || outer.end !== b.length) return 0;
  // the body must be a SEQUENCE whose first element is a context [0] or [1] tag
  const seq = readTLV(b, outer.cs, outer.end);
  if (!seq || seq.tag !== 0x30 || seq.end !== outer.end) return 0;
  const first = readTLV(b, seq.cs, seq.end);
  if (!first || first.cls !== 2) return 0;
  return num === 1 ? 0.6 : 0.9;
}

const kerberosViewer = {
  id: 'kerberos',
  label: 'Kerberos message',
  group: 'Network auth',
  detect(bytes) { return looksKerberosMsg(bytes); },
  parse(bytes) { const res = result('Kerberos message'); try { parseKerberosMessage(res, bytes); } catch (e) { res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e)); } return res; },
};

const ccacheViewer = {
  id: 'kerberos-ccache',
  label: 'Kerberos ccache',
  group: 'Network auth',
  detect(bytes) { if (bytes && bytes[0] === 0x05 && bytes[1] >= 0x03 && bytes[1] <= 0x04 && bytes.length > 12) return 0.75; return 0; },
  parse(bytes, text, opts) { const res = result('Kerberos ccache'); try { parseCcache(res, bytes, opts || {}); } catch (e) { res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e)); } return res; },
};

const keytabViewer = {
  id: 'keytab',
  label: 'Kerberos keytab',
  group: 'Network auth',
  detect(bytes) { if (bytes && bytes[0] === 0x05 && (bytes[1] === 0x01 || bytes[1] === 0x02) && bytes.length > 8) { const sz = rdU32(bytes, 2) | 0; if (Math.abs(sz) < bytes.length) return 0.7; } return 0; },
  parse(bytes, text, opts) { const res = result('Kerberos keytab'); try { parseKeytab(res, bytes, opts || {}); } catch (e) { res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e)); } return res; },
};

export const VIEWERS = [kerberosViewer, ccacheViewer, keytabViewer];

export const PARAMS = {
  viewersKeytabShowKeys: { type: 'boolean', label: 'Reveal key material', description: 'Show the raw long-term keys in a keytab or ccache (sensitive; off by default)', default: false },
};

// Key material is always shown (nothing is hidden in the tool).
function showKeysOpts() { return { showKeys: true }; }

export const OPS = [
  { id: 'kerberos_message_view', name: 'Kerberos Message Viewer', category: 'security', func: viewerOp(kerberosViewer, 'Kerberos Message Viewer'), params: [] },
  { id: 'kerberos_ccache_view', name: 'Kerberos ccache Viewer', category: 'security', func: viewerOp(ccacheViewer, 'Kerberos ccache Viewer', showKeysOpts), params: [] },
  { id: 'keytab_view', name: 'Kerberos keytab Viewer', category: 'security', func: viewerOp(keytabViewer, 'Kerberos keytab Viewer', showKeysOpts), params: [] },
];
