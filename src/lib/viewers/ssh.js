/**
 * SSH key material viewers: public keys (one-line and RFC 4716), OpenSSH
 * private keys (openssh-key-v1) and legacy PEM private keys, certificates
 * (*-cert-v01@openssh.com) with signature verification, known_hosts (plain and
 * hashed, host check) and authorized_keys options.
 *
 * Fingerprints match ssh-keygen -l (SHA256 base64 without padding, MD5 colon hex).
 * Exports: VIEWERS, OPS, PARAMS, parsePublicBlob, sshFingerprints, SshReader.
 */

import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { md5, sha1 } from '@noble/hashes/legacy.js';
import { hmac } from '@noble/hashes/hmac.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { toHex, toB64, fromB64, latin1, utf8, allPemBlocks, isoFromUnix } from './common.js';
import { parseDER, childrenOf, content, decodeOID } from '../binary/derReader.js';

const TE = new TextEncoder();

// ---------------------------------------------------------------------------
// SSH wire reader (RFC 4251), bounds-checked
// ---------------------------------------------------------------------------
export class SshReader {
  constructor(bytes, start = 0, end = bytes.length) { this.b = bytes; this.p = start; this.end = end; }
  left() { return this.end - this.p; }
  need(n, what) {
    if (n < 0 || this.p + n > this.end) {
      const e = new Error('truncated ' + what + ' at offset ' + this.p + ': needs ' + n + ' bytes, ' + Math.max(0, this.end - this.p) + ' left');
      e.offset = this.p;
      throw e;
    }
  }
  u8(what = 'byte') { this.need(1, what); return this.b[this.p++]; }
  u32(what = 'uint32') { this.need(4, what); const v = ((this.b[this.p] << 24) >>> 0) + (this.b[this.p + 1] << 16) + (this.b[this.p + 2] << 8) + this.b[this.p + 3]; this.p += 4; return v; }
  u64(what = 'uint64') { this.need(8, what); let v = 0n; for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(this.b[this.p + i]); this.p += 8; return v; }
  bytes(n, what = 'bytes') { this.need(n, what); const s = this.b.subarray(this.p, this.p + n); this.p += n; return s; }
  /** SSH string: returns { data, off (data offset), start (length field offset) } */
  str(what = 'string') { const start = this.p; const n = this.u32(what + ' length'); const off = this.p; const data = this.bytes(n, what); return { data, off, start, len: n }; }
  text(what) { const s = this.str(what); return { ...s, value: utf8(s.data) }; }
}

function bitLen(b) {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  if (i === b.length) return 0;
  return (b.length - i - 1) * 8 + (32 - Math.clz32(b[i]));
}

function bigOf(b) { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; }

export function sshFingerprints(blob) {
  const md = toHex(md5(blob)).match(/../g).join(':');
  return { sha256: 'SHA256:' + toB64(sha256(blob)).replace(/=+$/, ''), md5: 'MD5:' + md };
}

const CURVES = {
  nistp256: { bits: 256, curve: p256, name: 'P-256', hash: 'SHA-256' },
  nistp384: { bits: 384, curve: p384, name: 'P-384', hash: 'SHA-384' },
  nistp521: { bits: 521, curve: p521, name: 'P-521', hash: 'SHA-512' },
};

const TYPE_LABEL = {
  'ssh-rsa': 'RSA', 'ssh-dss': 'DSA', 'ssh-ed25519': 'ED25519', 'ssh-ed448': 'ED448',
  'ecdsa-sha2-nistp256': 'ECDSA', 'ecdsa-sha2-nistp384': 'ECDSA', 'ecdsa-sha2-nistp521': 'ECDSA',
  'sk-ecdsa-sha2-nistp256@openssh.com': 'ECDSA-SK', 'sk-ssh-ed25519@openssh.com': 'ED25519-SK',
};

// map a byte range inside a base64-decoded blob onto its position in the text
function b64Mapper(textStart) {
  return (o, l) => {
    const a = Math.floor(o / 3) * 4;
    const b = Math.ceil((o + l) / 3) * 4;
    return rng(textStart + a, b - a);
  };
}
const idMapper = (base = 0) => (o, l) => rng(base + o, l);

/**
 * Parse the key fields of a public key blob starting at reader position.
 * Returns { type, bits, curve, label, nodes, pub: { ... } }. Throws on truncation.
 */
function readKeyFields(r, type, map, nodes) {
  const base = type.replace(/-cert-v0[01]@openssh\.com$/, '');
  const info = { type, bits: 0, label: TYPE_LABEL[base] || base, pub: {} };
  const f = (key, s, note) => { nodes.push(node(key, 'bytes', toHex(s.data), { raw: map(s.start, s.len + 4), note: note || s.len + ' bytes' })); return s; };
  if (base === 'ssh-rsa') {
    const e = f('e (public exponent)', r.str('RSA e'));
    const n = f('n (modulus)', r.str('RSA n'));
    info.bits = bitLen(n.data);
    nodes[nodes.length - 2].note = 'e = ' + bigOf(e.data).toString();
    nodes[nodes.length - 1].note = info.bits + ' bits';
    info.pub = { e: e.data, n: n.data };
  } else if (base === 'ssh-dss') {
    const p = f('p', r.str('DSA p')); f('q', r.str('DSA q')); f('g', r.str('DSA g')); f('y', r.str('DSA y'));
    info.bits = bitLen(p.data);
  } else if (/^ecdsa-sha2-/.test(base) || base === 'sk-ecdsa-sha2-nistp256@openssh.com') {
    const c = r.text('curve name');
    nodes.push(node('curve', 'string', c.value, { raw: map(c.start, c.len + 4), note: CURVES[c.value] ? CURVES[c.value].name : 'unknown curve' }));
    const q = f('Q (public point)', r.str('EC point'), null);
    nodes[nodes.length - 1].note = q.len + ' bytes, ' + (q.data[0] === 4 ? 'uncompressed' : 'compressed or invalid') + ' point';
    info.curve = c.value;
    info.bits = CURVES[c.value] ? CURVES[c.value].bits : 0;
    info.pub = { curve: c.value, q: q.data };
    if (base.startsWith('sk-')) { const a = r.text('application'); nodes.push(node('application', 'string', a.value, { raw: map(a.start, a.len + 4), note: 'FIDO relying party' })); }
  } else if (base === 'ssh-ed25519' || base === 'sk-ssh-ed25519@openssh.com') {
    const k = f('public key', r.str('Ed25519 key'));
    info.bits = 256;
    info.pub = { ed: k.data };
    if (k.len !== 32) nodes[nodes.length - 1].flag = 'medium';
    if (base.startsWith('sk-')) { const a = r.text('application'); nodes.push(node('application', 'string', a.value, { raw: map(a.start, a.len + 4), note: 'FIDO relying party' })); }
  } else if (base === 'ssh-ed448') {
    f('public key', r.str('Ed448 key'));
    info.bits = 456;
  } else {
    throw new Error('unsupported key type "' + type + '"');
  }
  return info;
}

/**
 * Parse a public key or certificate blob. Returns
 * { ok, type, bits, label, fp, nodes, cert?, error?, signedEnd? }
 */
export function parsePublicBlob(blob, map = idMapper(0)) {
  const nodes = [];
  const out = { ok: false, nodes, fp: sshFingerprints(blob) };
  const r = new SshReader(blob);
  try {
    const t = r.text('key type');
    out.type = t.value;
    nodes.push(node('key type', 'string', t.value, { raw: map(t.start, t.len + 4) }));
    if (/-cert-v0[01]@openssh\.com$/.test(t.value)) {
      out.cert = parseCertBody(r, t.value, map, nodes, blob);
      out.certFp = out.fp;
      out.fp = sshFingerprints(out.cert.plainBlob);
      Object.assign(out, { bits: out.cert.key.bits, label: out.cert.key.label + '-CERT', curve: out.cert.key.curve, pub: out.cert.key.pub });
    } else {
      const k = readKeyFields(r, t.value, map, nodes);
      Object.assign(out, { bits: k.bits, label: k.label, curve: k.curve, pub: k.pub });
      if (r.left() > 0) out.trailing = r.left();
    }
    out.ok = true;
  } catch (e) {
    out.error = e.message;
  }
  return out;
}

const CERT_TYPES = { 1: 'user', 2: 'host' };
// principals that grant administrative access when the certificate is accepted
const PRIV_PRINCIPAL = /^(root|admin|administrator|toor|sudo|wheel|domain admins|enterprise admins|system|superuser)$/i;
const STD_EXT = {
  'permit-X11-forwarding': 'low', 'permit-agent-forwarding': 'medium', 'permit-port-forwarding': 'medium', 'permit-pty': 'info',
  'permit-user-rc': 'low', 'no-touch-required': 'medium', 'verify-required': 'info',
};

function timeStr(v) {
  if (v === 0n) return 'always (0)';
  if (v >= 0xffffffffffffffffn) return 'forever';
  return isoFromUnix(Number(v));
}

function parseOptionList(s, map, kind) {
  // string of { name string, data string } pairs; data holds an inner string (or empty)
  const r = new SshReader(s.data);
  const list = [];
  while (r.left() > 0) {
    const n = r.text(kind + ' name');
    const d = r.str(kind + ' data');
    let value = '';
    if (d.len) {
      try { const ir = new SshReader(d.data); const iv = ir.str('inner'); value = utf8(iv.data); } catch { value = toHex(d.data); }
    }
    list.push({ name: n.value, value, raw: map(s.off + n.start, d.off + d.len - n.start) });
  }
  return list;
}

function parseCertBody(r, type, map, nodes, blob) {
  const cert = { type };
  const nonce = r.str('nonce');
  nodes.push(node('nonce', 'bytes', toHex(nonce.data), { raw: map(nonce.start, nonce.len + 4) }));
  const kn = [];
  const kfStart = r.p;
  cert.key = readKeyFields(r, type, map, kn);
  const baseType = type.replace(/-cert-v0[01]@openssh\.com$/, '');
  cert.plainBlob = concat([sshString(TE.encode(baseType)), blob.subarray(kfStart, r.p)]);
  cert.baseType = baseType;
  nodes.push(node('certified key', cert.key.label, undefined, { children: kn }));
  const serS = r.p;
  cert.serial = r.u64('serial');
  nodes.push(node('serial', 'uint64', cert.serial.toString(), { raw: map(serS, 8) }));
  const ctS = r.p;
  cert.certType = r.u32('certificate type');
  nodes.push(node('type', 'uint32', String(cert.certType), { raw: map(ctS, 4), note: (CERT_TYPES[cert.certType] || 'unknown') + ' certificate' }));
  const kid = r.text('key id');
  cert.keyId = kid.value;
  nodes.push(node('key id', 'string', kid.value, { raw: map(kid.start, kid.len + 4) }));
  const pr = r.str('valid principals');
  cert.principals = [];
  try { const ir = new SshReader(pr.data); while (ir.left() > 0) cert.principals.push(ir.text('principal').value); } catch (e) { cert.principalsError = e.message; }
  nodes.push(node('valid principals', 'list', cert.principals.length ? undefined : '(empty)', { raw: map(pr.start, pr.len + 4), flag: cert.principals.length ? undefined : 'high', note: cert.principals.length ? undefined : 'any principal', help: cert.principals.length ? undefined : 'An empty principal list makes the certificate valid for every user or host name.', children: cert.principals.map((p, i) => node(String(i), 'string', p, PRIV_PRINCIPAL.test(p) ? { flag: 'medium', note: 'privileged account' } : undefined)) }));
  const vaS = r.p;
  cert.validAfter = r.u64('valid after');
  cert.validBefore = r.u64('valid before');
  nodes.push(node('valid after', 'uint64', cert.validAfter.toString(), { raw: map(vaS, 8), note: timeStr(cert.validAfter) }));
  nodes.push(node('valid before', 'uint64', cert.validBefore.toString(), { raw: map(vaS + 8, 8), note: timeStr(cert.validBefore) }));
  const co = r.str('critical options');
  cert.critical = parseOptionList(co, map, 'critical option');
  nodes.push(node('critical options', 'list', cert.critical.length ? undefined : '(none)', { raw: map(co.start, co.len + 4), children: cert.critical.map((o) => node(o.name, 'option', o.value, { raw: o.raw })) }));
  const ex = r.str('extensions');
  cert.extensions = parseOptionList(ex, map, 'extension');
  nodes.push(node('extensions', 'list', cert.extensions.length ? undefined : '(none)', { raw: map(ex.start, ex.len + 4), children: cert.extensions.map((o) => node(o.name, 'extension', o.value || undefined, { raw: o.raw, flag: STD_EXT[o.name] && STD_EXT[o.name] !== 'info' ? STD_EXT[o.name] : undefined, note: STD_EXT[o.name] ? undefined : 'non-standard extension' })) }));
  const rs = r.str('reserved');
  nodes.push(node('reserved', 'bytes', rs.len ? toHex(rs.data) : '(empty)', { raw: map(rs.start, rs.len + 4) }));
  const sk = r.str('signature key');
  cert.caBlob = sk.data;
  const ca = parsePublicBlob(sk.data, (o, l) => map(sk.off + o, l));
  cert.ca = ca;
  nodes.push(node('signature key (CA)', ca.label || 'key', ca.fp.sha256, { raw: map(sk.start, sk.len + 4), note: (ca.bits ? ca.bits + '-bit ' : '') + (ca.label || '') + ', ' + ca.fp.md5, children: ca.nodes }));
  cert.signedEnd = r.p;
  const sg = r.str('signature');
  try {
    const sr = new SshReader(sg.data);
    const alg = sr.text('signature algorithm');
    const sb = sr.str('signature blob');
    cert.sigAlg = alg.value;
    cert.sigBlob = sb.data;
    nodes.push(node('signature', 'signature', alg.value, { raw: map(sg.start, sg.len + 4), children: [node('blob', 'bytes', toHex(sb.data), { raw: map(sg.off + sb.start, sb.len + 4), note: sb.len + ' bytes' })] }));
  } catch (e) {
    nodes.push(node('signature', 'invalid', toHex(sg.data), { raw: map(sg.start, sg.len + 4), flag: 'medium', note: e.message }));
  }
  cert.signedData = blob.subarray(0, cert.signedEnd);
  return cert;
}

// ---------------------------------------------------------------------------
// signature verification
// ---------------------------------------------------------------------------
const DIGEST_INFO = {
  sha1: '3021300906052b0e03021a05000414',
  sha256: '3031300d060960864801650304020105000420',
  sha512: '3051300d060960864801650304020305000440',
};

function modPow(b, e, m) {
  let r = 1n;
  b %= m;
  while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; }
  return r;
}

function rsaVerifyPkcs1(pub, hashName, data, sig) {
  const n = bigOf(pub.n), e = bigOf(pub.e);
  const k = Math.ceil(bitLen(pub.n) / 8);
  if (sig.length > k) return false;
  const m = modPow(bigOf(sig), e, n);
  let hex = m.toString(16);
  hex = hex.padStart(k * 2, '0');
  const h = { sha1, sha256, sha512 }[hashName](data);
  const t = DIGEST_INFO[hashName] + toHex(h);
  const ps = k * 2 - 6 - t.length;
  if (ps < 16) return false;
  return hex === '0001' + 'f'.repeat(ps) + '00' + t;
}

function mpintPair(blob) {
  const r = new SshReader(blob);
  const a = r.str('r').data;
  const b = r.str('s').data;
  return [a, b];
}

/** Verify an SSH signature (algorithm string + blob) over data with a parsed CA key. Returns { ok, detail } */
export function verifySshSignature(caPub, caType, alg, sigBlob, data) {
  try {
    if (alg === 'ssh-ed25519') {
      if (!caPub.ed) return { ok: null, detail: 'CA key is not Ed25519' };
      return { ok: ed25519.verify(sigBlob, data, caPub.ed), detail: 'Ed25519' };
    }
    if (/^ecdsa-sha2-nistp(256|384|521)$/.test(alg)) {
      const c = CURVES[alg.slice(11)];
      if (!caPub.q) return { ok: null, detail: 'CA key is not ECDSA' };
      const [r, s] = mpintPair(sigBlob);
      const size = Math.ceil(c.bits / 8);
      const pad = (x) => { let y = x; while (y.length > size && y[0] === 0) y = y.subarray(1); const o = new Uint8Array(size); o.set(y, size - y.length); return o; };
      const compact = new Uint8Array(size * 2);
      compact.set(pad(r), 0); compact.set(pad(s), size);
      return { ok: c.curve.verify(compact, data, caPub.q, { lowS: false }), detail: 'ECDSA ' + c.name + ' / ' + c.hash };
    }
    if (alg === 'rsa-sha2-256' || alg === 'rsa-sha2-512' || alg === 'ssh-rsa') {
      if (!caPub.n) return { ok: null, detail: 'CA key is not RSA' };
      const h = alg === 'ssh-rsa' ? 'sha1' : alg === 'rsa-sha2-256' ? 'sha256' : 'sha512';
      return { ok: rsaVerifyPkcs1(caPub, h, data, sigBlob), detail: 'RSA PKCS#1 v1.5 / ' + h.toUpperCase() };
    }
    return { ok: null, detail: 'signature algorithm ' + alg + ' not supported for verification' };
  } catch (e) {
    return { ok: false, detail: 'verification error: ' + e.message };
  }
}

// ---------------------------------------------------------------------------
// public key text parsing
// ---------------------------------------------------------------------------
const KEYTYPE_RE = /^(ssh-(rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|sk-ssh-ed25519@openssh\.com|[a-z0-9-]+-cert-v0[01]@openssh\.com|x509v3-[a-z0-9-]+)$/;

function b64decode(s) {
  try { return fromB64(s); } catch { return null; }
}

/** Find "type base64 [comment]" inside a line. Returns { type, b64, b64Start, comment, typeStart } or null */
function findKeyInLine(line, from = 0) {
  const ws = (c) => c === ' ' || c === '\t';
  let idx = from;
  for (;;) {
    const a = line.indexOf('AAAA', idx);
    if (a < 0) return null;
    idx = a + 4;
    if (a <= from || !ws(line[a - 1])) continue;
    let e = a - 1;
    while (e > from && ws(line[e - 1])) e--;
    let st = e;
    while (st > from && !ws(line[st - 1])) st--;
    const type = line.slice(st, e);
    if (!KEYTYPE_RE.test(type)) continue;
    let be = a;
    while (be < line.length && /[A-Za-z0-9+/=]/.test(line[be])) be++;
    if (be < line.length && !ws(line[be])) continue;
    return { type, b64: line.slice(a, be), b64Start: a, comment: line.slice(be).trim(), typeStart: st };
  }
}

function keySummaryLine(pk, comment) {
  return pk.bits + ' ' + pk.fp.sha256 + ' ' + (comment || 'no comment') + ' (' + pk.label + ')';
}

function addKeyFindings(res, pk, path) {
  if (!pk.ok) return;
  const base = String(pk.type).replace(/-cert-v0[01]@openssh\.com$/, '');
  if (base === 'ssh-rsa' && pk.bits < 2048) finding(res, pk.bits < 1024 ? 'high' : 'medium', 'Short RSA key', pk.bits + ' bits (2048 is the minimum in current practice).', path);
  if (base === 'ssh-dss') finding(res, 'medium', 'DSA key', 'ssh-dss is disabled by default since OpenSSH 7.0.', path);
  if (base === 'ssh-rsa' && pk.pub && pk.pub.e && bigOf(pk.pub.e) < 65537n) finding(res, 'low', 'Small RSA public exponent', 'e = ' + bigOf(pk.pub.e).toString(), path);
}

function fpNodes(pk) {
  const out = [node('fingerprint SHA256', 'derived', pk.fp.sha256, { note: pk.cert ? 'of the certified key' : undefined, help: pk.cert ? 'Fingerprint of the certified key, as ssh-keygen -l prints it.' : undefined }), node('fingerprint MD5', 'derived', pk.fp.md5)];
  if (pk.certFp) out.push(node('certificate blob SHA256', 'derived', pk.certFp.sha256, { note: 'hash of the whole certificate' }));
  return out;
}

function blobNode(key, pk, map, b64Len, b64Start) {
  return node(key, pk.label || 'key', undefined, { raw: rng(b64Start, b64Len), note: pk.ok ? keySummaryLine(pk, '') .replace(/ no comment /, ' ') : 'invalid blob: ' + pk.error, flag: pk.ok ? undefined : 'medium', children: pk.nodes.concat(fpNodes(pk)) });
}

function certSummary(res, cert, now) {
  sum(res, 'Certificate type', (CERT_TYPES[cert.certType] || 'unknown') + ' certificate');
  sum(res, 'Key id', JSON.stringify(cert.keyId));
  sum(res, 'Serial', cert.serial.toString());
  sum(res, 'Principals', cert.principals.length ? cert.principals.join(', ') : '(any)');
  sum(res, 'Valid', 'from ' + timeStr(cert.validAfter) + ' to ' + timeStr(cert.validBefore));
  if (cert.ca && cert.ca.ok) sum(res, 'Signing CA', cert.ca.label + ' ' + cert.ca.fp.sha256 + (cert.sigAlg ? ' (using ' + cert.sigAlg + ')' : ''));
  if (!cert.principals.length) finding(res, 'high', 'Certificate without principals', 'An empty principal list is valid for every user or host name.', 'valid principals');
  if (cert.validBefore >= 0xffffffffffffffffn) finding(res, 'medium', 'Certificate never expires', 'valid before = forever.', 'valid before');
  else if (Number(cert.validBefore) < now) finding(res, 'medium', 'Certificate expired', 'valid before ' + timeStr(cert.validBefore) + '.', 'valid before');
  if (cert.validAfter !== 0n && Number(cert.validAfter) > now) finding(res, 'low', 'Certificate not yet valid', 'valid after ' + timeStr(cert.validAfter) + '.', 'valid after');
  if (cert.validBefore < 0xffffffffffffffffn && Number(cert.validBefore - cert.validAfter) > 366 * 86400 && cert.validAfter !== 0n) finding(res, 'low', 'Long certificate lifetime', Math.round(Number(cert.validBefore - cert.validAfter) / 86400) + ' days.', 'valid before');
  if (cert.certType === 1 && !cert.critical.length) finding(res, 'info', 'No critical options', 'No force-command or source-address restriction.', 'critical options');
  for (const e of cert.extensions) if (STD_EXT[e.name] && STD_EXT[e.name] !== 'info') finding(res, STD_EXT[e.name], 'Extension ' + e.name, 'Granted by the certificate.', 'extensions');
  const priv = cert.certType === 1 ? cert.principals.filter((p) => PRIV_PRINCIPAL.test(p)) : [];
  if (priv.length) finding(res, 'medium', 'Privileged principal', 'The certificate is valid for ' + priv.join(', ') + '.', 'valid principals');
  for (const c of cert.critical) if (!['force-command', 'source-address', 'verify-required'].includes(c.name)) finding(res, 'medium', 'Unknown critical option ' + c.name, 'sshd refuses certificates with critical options it does not recognise.', 'critical options');
  if (cert.ca && cert.ca.ok && cert.sigAlg) {
    const v = verifySshSignature(cert.ca.pub, cert.ca.type, cert.sigAlg, cert.sigBlob, cert.signedData);
    sum(res, 'Signature', v.ok === true ? 'valid (' + v.detail + ')' : v.ok === false ? 'INVALID (' + v.detail + ')' : 'not checked (' + v.detail + ')');
    if (v.ok === false) finding(res, 'high', 'Certificate signature does not verify', v.detail, 'signature');
    if (cert.sigAlg === 'ssh-rsa') finding(res, 'medium', 'SHA-1 RSA signature (ssh-rsa)', 'Disabled by default since OpenSSH 8.8.', 'signature');
    return v;
  }
  return null;
}

function parsePublicKeyText(text, res, now) {
  // RFC 4716
  const rfc = /---- BEGIN SSH2 PUBLIC KEY ----\r?\n([\s\S]*?)---- END SSH2 PUBLIC KEY ----/.exec(text);
  if (rfc) {
    res.format = 'SSH public key (RFC 4716)';
    const bodyStart = rfc.index + rfc[0].indexOf(rfc[1]);
    const lines = rfc[1].split(/\r?\n/);
    const headers = [];
    let b64 = '';
    let cont = null;
    let b64Start = -1;
    let pos = bodyStart;
    for (const l of lines) {
      const ls = pos; pos += l.length + 1;
      if (cont !== null) { cont.value += l.replace(/\\$/, ''); if (!/\\$/.test(l)) cont = null; continue; }
      const hm = /^([\x21-\x39\x3b-\x7e]{1,64}):\s?(.*)$/.exec(l);
      if (hm && !b64) { const h = { name: hm[1], value: hm[2].replace(/\\$/, ''), start: ls, len: l.length }; headers.push(h); if (/\\$/.test(l)) cont = h; continue; }
      if (l.trim()) { if (b64Start < 0) b64Start = ls; b64 += l.trim(); }
    }
    const blob = b64decode(b64);
    for (const h of headers) res.tree.children.push(node(h.name, 'header', h.value.replace(/^"(.*)"$/, '$1'), { raw: rng(h.start, h.len) }));
    if (!blob) { res.warnings.push('Key body is not valid base64.'); return; }
    const pk = parsePublicBlob(blob, b64Mapper(b64Start));
    res.tree.children.push(blobNode('key', pk, null, b64.length, b64Start));
    if (pk.error) res.warnings.push('Key blob: ' + pk.error);
    const comment = (headers.find((h) => /^comment$/i.test(h.name)) || {}).value;
    describeKey(res, pk, comment ? comment.replace(/^"(.*)"$/, '$1') : '', now);
    return;
  }
  let pos = 0;
  let count = 0;
  for (const raw of text.split('\n')) {
    const ls = pos; pos += raw.length + 1;
    const line = raw.replace(/\r$/, '');
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const k = findKeyInLine(line);
    if (!k) { res.warnings.push('Line at offset ' + ls + ' is not an SSH public key: ' + line.slice(0, 80)); continue; }
    const blob = b64decode(k.b64);
    if (!blob) { res.warnings.push('Key at offset ' + ls + ' is not valid base64.'); continue; }
    const pk = parsePublicBlob(blob, b64Mapper(ls + k.b64Start));
    count++;
    const label = count === 1 ? 'key' : 'key ' + count;
    const kn = node(label, pk.label || k.type, undefined, { raw: rng(ls, line.length), note: pk.ok ? keySummaryLine(pk, k.comment) : 'invalid: ' + pk.error, children: [] });
    kn.children.push(node('type field', 'string', k.type, { raw: rng(ls + k.typeStart, k.type.length) }));
    kn.children.push(blobNode('blob', pk, null, k.b64.length, ls + k.b64Start));
    if (k.comment) kn.children.push(node('comment', 'string', k.comment, { raw: rng(ls + line.lastIndexOf(k.comment), k.comment.length) }));
    if (pk.ok && pk.type !== k.type) { kn.flag = 'medium'; finding(res, 'medium', 'Type field does not match the blob', k.type + ' vs ' + pk.type, label); }
    if (pk.error) res.warnings.push(label + ': ' + pk.error);
    res.tree.children.push(kn);
    if (count === 1) describeKey(res, pk, k.comment, now);
    else addKeyFindings(res, pk, label);
  }
  if (count > 1) sum(res, 'Keys', count);
}

function describeKey(res, pk, comment, now) {
  res.ok = pk.ok;
  sum(res, 'Type', pk.type);
  if (pk.ok) {
    sum(res, 'Size', pk.bits + ' bits' + (pk.curve ? ' (' + pk.curve + ')' : ''));
    sum(res, 'Fingerprint', keySummaryLine(pk, comment));
    sum(res, 'MD5', pk.fp.md5);
  }
  sum(res, 'Comment', comment);
  addKeyFindings(res, pk, 'key');
  if (pk.cert) {
    res.format = 'SSH certificate';
    certSummary(res, pk.cert, now);
    if (pk.cert.ca && pk.cert.ca.ok) res.embedded.push({ label: 'signing CA public key', text: pk.cert.ca.type + ' ' + toB64(pk.cert.caBlob), hint: 'ssh-key' });
  }
}

function parsePublicKeyBinary(bytes, res, now) {
  const pk = parsePublicBlob(bytes, idMapper(0));
  res.tree.children.push(...pk.nodes, ...fpNodes(pk));
  if (pk.error) res.warnings.push(pk.error);
  if (pk.trailing) res.warnings.push(pk.trailing + ' trailing bytes after the key.');
  describeKey(res, pk, '', now);
}

function looksLikeBlob(bytes) {
  if (!bytes || bytes.length < 11) return '';
  const n = (bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) >>> 0;
  if (n < 7 || n > 64 || 4 + n > bytes.length) return '';
  const t = latin1(bytes, 4, 4 + n);
  return KEYTYPE_RE.test(t) ? t : '';
}

/** First non-blank, non-comment line from the first 64 KB (cheap detector gate). */
function firstLine(text) {
  for (const l of text.slice(0, 65536).split('\n')) { const t = l.trim(); if (t && !t.startsWith('#')) return t; }
  return '';
}

const sshKeyViewer = {
  id: 'ssh-key',
  label: 'SSH public key',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null) {
      if (!/^\s*(ssh-|ecdsa-|sk-|rsa-|x509v3-|webauthn-|---- BEGIN SSH2|#)/.test(text.slice(0, 64))) return 0;
      const t = text.trim();
      if (/^---- BEGIN SSH2 PUBLIC KEY ----/.test(t)) return 0.98;
      const lines = t.split('\n').filter((l) => l.trim() && !/^\s*#/.test(l));
      if (lines.length && lines.every((l) => { const k = findKeyInLine(l.trim()); return k && k.typeStart === 0; })) return /-cert-v0/.test(lines[0]) ? 0.6 : 0.95;
      return 0;
    }
    const t = looksLikeBlob(bytes);
    return t ? (/-cert-/.test(t) ? 0.5 : 0.85) : 0;
  },
  parse: safeParse('SSH public key', (bytes, text, opts) => {
    const res = result('SSH public key');
    const now = opts.now !== undefined ? opts.now : Math.floor(Date.now() / 1000);
    if (text != null && /AAAA|---- BEGIN SSH2/.test(text)) parsePublicKeyText(text, res, now);
    else parsePublicKeyBinary(bytes, res, now);
    return res;
  }),
};

const sshCertViewer = {
  id: 'ssh-cert',
  label: 'SSH certificate',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null) return /^\s*\S+-cert-v0[01]@openssh\.com\s+AAAA/.test(text.slice(0, 256)) ? 0.98 : 0;
    return /-cert-v0[01]@openssh\.com$/.test(looksLikeBlob(bytes)) ? 0.9 : 0;
  },
  parse: sshKeyViewer.parse,
};

// ---------------------------------------------------------------------------
// OpenSSH private key (openssh-key-v1) and legacy PEM
// ---------------------------------------------------------------------------
const MAGIC = 'openssh-key-v1\0';
const CIPHERS = {
  none: 'not encrypted', 'aes128-ctr': 'AES-128-CTR', 'aes192-ctr': 'AES-192-CTR', 'aes256-ctr': 'AES-256-CTR', 'aes128-cbc': 'AES-128-CBC',
  'aes192-cbc': 'AES-192-CBC', 'aes256-cbc': 'AES-256-CBC', 'aes128-gcm@openssh.com': 'AES-128-GCM', 'aes256-gcm@openssh.com': 'AES-256-GCM',
  'chacha20-poly1305@openssh.com': 'ChaCha20-Poly1305', '3des-cbc': '3DES-CBC',
};

function privateFields(r, type, nodes, map) {
  const f = (key, what, secret) => {
    const s = r.str(what);
    nodes.push(node(key, secret ? 'secret' : 'bytes', secret ? '(' + s.len + ' bytes, not shown)' : toHex(s.data), { raw: map(s.start, s.len + 4), flag: secret ? 'info' : undefined }));
    return s;
  };
  if (type === 'ssh-rsa') { const n = f('n', 'RSA n'); f('e', 'RSA e'); f('d', 'RSA d', true); f('iqmp', 'RSA iqmp', true); f('p', 'RSA p', true); f('q', 'RSA q', true); return { pubBlobParts: null, bits: bitLen(n.data) }; }
  if (type === 'ssh-dss') { f('p', 'DSA p'); f('q', 'DSA q'); f('g', 'DSA g'); f('y', 'DSA y'); f('x', 'DSA x', true); return {}; }
  if (/^ecdsa-sha2-/.test(type)) { const c = r.text('curve'); nodes.push(node('curve', 'string', c.value, { raw: map(c.start, c.len + 4) })); f('Q', 'EC point'); f('d', 'EC scalar', true); return {}; }
  if (type === 'ssh-ed25519') { f('public key', 'Ed25519 public'); f('private key', 'Ed25519 private', true); return {}; }
  if (type === 'sk-ssh-ed25519@openssh.com') { f('public key', 'Ed25519 public'); const a = r.text('application'); nodes.push(node('application', 'string', a.value)); r.u8('flags'); f('key handle', 'key handle', true); f('reserved', 'reserved'); return {}; }
  if (type === 'sk-ecdsa-sha2-nistp256@openssh.com') { const c = r.text('curve'); nodes.push(node('curve', 'string', c.value)); f('Q', 'EC point'); const a = r.text('application'); nodes.push(node('application', 'string', a.value)); r.u8('flags'); f('key handle', 'key handle', true); f('reserved', 'reserved'); return {}; }
  throw new Error('unknown private key type "' + type + '"');
}

function parseOpensshPrivate(bytes, res, map) {
  const r = new SshReader(bytes);
  try {
    const m = r.bytes(MAGIC.length, 'magic');
    if (latin1(m) !== MAGIC) { res.warnings.push('Missing "openssh-key-v1" magic.'); return; }
    res.tree.children.push(node('magic', 'string', 'openssh-key-v1', { raw: map(0, MAGIC.length) }));
    const cipher = r.text('cipher name');
    const kdf = r.text('kdf name');
    const kopt = r.str('kdf options');
    res.tree.children.push(node('cipher', 'string', cipher.value, { raw: map(cipher.start, cipher.len + 4), note: CIPHERS[cipher.value] || 'unknown cipher' }));
    const kn = node('kdf', 'string', kdf.value, { raw: map(kdf.start, kdf.len + 4), children: [] });
    res.tree.children.push(kn);
    sum(res, 'Cipher', cipher.value + (cipher.value === 'none' ? ' (not encrypted)' : ''));
    if (kdf.value === 'bcrypt' && kopt.len) {
      const kr = new SshReader(bytes, kopt.off, kopt.off + kopt.len);
      const salt = kr.str('bcrypt salt');
      const rounds = kr.u32('bcrypt rounds');
      kn.children.push(node('salt', 'bytes', toHex(salt.data), { raw: map(salt.start, salt.len + 4), note: salt.len + ' bytes' }));
      kn.children.push(node('rounds', 'uint32', String(rounds), { raw: map(kr.p - 4, 4) }));
      sum(res, 'KDF', 'bcrypt, ' + rounds + ' rounds, ' + salt.len + '-byte salt');
      if (rounds < 16) finding(res, 'low', 'Low bcrypt round count', rounds + ' rounds (ssh-keygen default is 16; -a raises it).', 'kdf.rounds');
    } else sum(res, 'KDF', kdf.value);
    if (cipher.value === 'none') finding(res, 'high', 'Private key is not passphrase-protected', 'Anyone who obtains the file can use the key.', 'cipher');
    const nkS = r.p;
    const nkeys = r.u32('number of keys');
    res.tree.children.push(node('number of keys', 'uint32', String(nkeys), { raw: map(nkS, 4) }));
    if (nkeys > 1024) { res.warnings.push('Implausible key count ' + nkeys + '.'); return; }
    const pubs = [];
    for (let i = 0; i < nkeys; i++) {
      const pb = r.str('public key ' + i);
      const pk = parsePublicBlob(pb.data, (o, l) => map(pb.off + o, l));
      pubs.push(pk);
      res.tree.children.push(node('public key ' + (i + 1), pk.label || 'key', pk.fp.sha256, { raw: map(pb.start, pb.len + 4), note: pk.ok ? pk.bits + ' bits ' + pk.label + ', ' + pk.fp.md5 : pk.error, children: pk.nodes }));
      if (i === 0) {
        sum(res, 'Type', pk.type);
        if (pk.ok) sum(res, 'Fingerprint', pk.bits + ' ' + pk.fp.sha256 + ' (' + pk.label + ')');
        addKeyFindings(res, pk, 'public key 1');
        if (pk.ok) res.embedded.push({ label: 'public key', text: pk.type + ' ' + toB64(pb.data), hint: 'ssh-key' });
      }
    }
    const priv = r.str('private section');
    const pn = node('private section', cipher.value === 'none' ? 'plaintext' : 'encrypted', undefined, { raw: map(priv.start, priv.len + 4), note: priv.len + ' bytes', children: [] });
    res.tree.children.push(pn);
    if (cipher.value !== 'none') {
      pn.value = '(encrypted with ' + cipher.value + ')';
      const bs = /cbc|ctr/.test(cipher.value) ? (cipher.value.startsWith('3des') ? 8 : 16) : 8;
      if (priv.len % bs) res.warnings.push('Encrypted section length ' + priv.len + ' is not a multiple of the ' + bs + '-byte block size.');
      if (/gcm|poly1305/.test(cipher.value) && r.left() >= 16) {
        const tagS = r.p;
        const tag = r.bytes(16, 'authentication tag');
        res.tree.children.push(node('authentication tag', 'bytes', toHex(tag), { raw: map(tagS, 16) }));
      }
      res.ok = true;
      return;
    }
    const pr = new SshReader(bytes, priv.off, priv.off + priv.len);
    const c1 = pr.u32('check-int 1');
    const c2 = pr.u32('check-int 2');
    pn.children.push(node('check-int 1', 'uint32', '0x' + c1.toString(16).padStart(8, '0'), { raw: map(priv.off, 4) }));
    pn.children.push(node('check-int 2', 'uint32', '0x' + c2.toString(16).padStart(8, '0'), { raw: map(priv.off + 4, 4), note: c1 === c2 ? 'matches check-int 1' : 'MISMATCH', flag: c1 === c2 ? undefined : 'high' }));
    sum(res, 'Check-int', c1 === c2 ? 'match' : 'mismatch (corrupt or wrongly decrypted)');
    if (c1 !== c2) finding(res, 'high', 'check-int mismatch', 'The private section is corrupt.', 'private section');
    for (let i = 0; i < nkeys; i++) {
      const kn2 = [];
      const t = pr.text('private key type');
      kn2.push(node('key type', 'string', t.value, { raw: map(t.start, t.len + 4) }));
      privateFields(pr, t.value, kn2, map);
      const cm = pr.text('comment');
      kn2.push(node('comment', 'string', cm.value, { raw: map(cm.start, cm.len + 4) }));
      if (i === 0) sum(res, 'Comment', cm.value);
      if (pubs[i] && pubs[i].ok && t.value !== pubs[i].type) finding(res, 'high', 'Private key type differs from the public key', t.value + ' vs ' + pubs[i].type, 'private section');
      pn.children.push(node('private key ' + (i + 1), t.value, undefined, { children: kn2 }));
    }
    const padS = pr.p;
    const pad = pr.bytes(pr.left(), 'padding');
    let padOk = true;
    for (let i = 0; i < pad.length; i++) if (pad[i] !== i + 1) padOk = false;
    pn.children.push(node('padding', 'bytes', toHex(pad) || '(none)', { raw: map(padS, pad.length), note: padOk ? 'deterministic 1, 2, 3, ...' : 'unexpected padding', flag: padOk ? undefined : 'low' }));
    res.ok = true;
  } catch (e) {
    res.warnings.push('Truncated or malformed: ' + e.message);
    res.ok = res.tree.children.length > 1;
  }
}

const PEM_TYPES = { 'RSA PRIVATE KEY': 'RSA (PKCS#1)', 'DSA PRIVATE KEY': 'DSA (OpenSSL)', 'EC PRIVATE KEY': 'EC (SEC 1)' };
const EC_OIDS = { '1.2.840.10045.3.1.7': ['nistp256', 'P-256'], '1.3.132.0.34': ['nistp384', 'P-384'], '1.3.132.0.35': ['nistp521', 'P-521'], '1.3.132.0.10': [null, 'secp256k1'] };

function sshString(b) { const o = new Uint8Array(4 + b.length); o[0] = b.length >>> 24; o[1] = (b.length >> 16) & 255; o[2] = (b.length >> 8) & 255; o[3] = b.length & 255; o.set(b, 4); return o; }
function mpint(b) { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; let x = b.subarray(i); if (x[0] & 0x80) { const y = new Uint8Array(x.length + 1); y.set(x, 1); x = y; } return sshString(x); }
function concat(parts) { const n = parts.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o; }

function parseLegacyPem(text, res) {
  const blocks = allPemBlocks(text);
  const b = blocks.find((x) => PEM_TYPES[x.label]);
  if (!b) { res.warnings.push('No RSA / DSA / EC PRIVATE KEY block found.'); return; }
  res.format = 'Legacy PEM private key (' + PEM_TYPES[b.label] + ')';
  res.tree.children.push(node('label', 'string', b.label, { raw: rng(b.start, 11 + b.label.length + 5) }));
  sum(res, 'Format', PEM_TYPES[b.label]);
  const hdrs = Object.entries(b.headers);
  if (hdrs.length) res.tree.children.push(node('headers', 'headers', undefined, { children: hdrs.map(([k, v]) => node(k, 'header', v)) }));
  const dek = b.headers['DEK-Info'];
  if (/ENCRYPTED/.test(b.headers['Proc-Type'] || '')) {
    const [alg, iv] = String(dek || '').split(',');
    res.tree.children.push(node('encryption', 'DEK-Info', alg || '(missing)', { note: 'EVP_BytesToKey (MD5, 1 iteration)', help: 'key = MD5-based EVP_BytesToKey(passphrase, first 8 IV bytes), 1 iteration', children: [node('IV', 'hex', iv || '')] }));
    sum(res, 'Encryption', (alg || 'unknown') + ', IV ' + (iv || ''));
    finding(res, 'medium', 'Weak legacy PEM encryption', 'Proc-Type 4,ENCRYPTED derives the key with a single MD5 iteration; passphrases are cheap to brute-force. Convert with ssh-keygen -p -o.', 'encryption');
    res.tree.children.push(node('ciphertext', 'bytes', b.bytes ? b.bytes.length + ' bytes' : 'invalid base64'));
    res.ok = true;
    return;
  }
  finding(res, 'high', 'Private key is not passphrase-protected', 'Legacy PEM without Proc-Type ENCRYPTED.', 'label');
  if (!b.bytes) { res.warnings.push('Body is not valid base64.'); return; }
  const { root, warnings } = parseDER(b.bytes);
  res.warnings.push(...warnings);
  const kids = childrenOf(root);
  const ints = kids.filter((k) => k.num === 2 && k.cls === 0).map((k) => content(b.bytes, k));
  let blob = null;
  if (b.label === 'RSA PRIVATE KEY' && ints.length >= 9) {
    const names = ['version', 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qinv'];
    const secret = new Set(['d', 'p', 'q', 'dp', 'dq', 'qinv']);
    res.tree.children.push(node('RSAPrivateKey', 'SEQUENCE', undefined, { children: ints.map((v, i) => node(names[i] || 'extra', 'INTEGER', secret.has(names[i]) ? '(' + v.length + ' bytes, not shown)' : toHex(v), { note: names[i] === 'n' ? bitLen(v) + ' bits' : undefined })) }));
    blob = concat([sshString(TE.encode('ssh-rsa')), mpint(ints[2]), mpint(ints[1])]);
  } else if (b.label === 'DSA PRIVATE KEY' && ints.length >= 6) {
    const names = ['version', 'p', 'q', 'g', 'y', 'x'];
    res.tree.children.push(node('DSAPrivateKey', 'SEQUENCE', undefined, { children: ints.map((v, i) => node(names[i] || 'extra', 'INTEGER', names[i] === 'x' ? '(' + v.length + ' bytes, not shown)' : toHex(v))) }));
    blob = concat([sshString(TE.encode('ssh-dss')), mpint(ints[1]), mpint(ints[2]), mpint(ints[3]), mpint(ints[4])]);
  } else if (b.label === 'EC PRIVATE KEY') {
    let curve = null, pub = null;
    for (const k of kids) {
      if (k.cls === 2 && k.num === 0 && k.children && k.children[0]) {
        if (k.children[0].num === 6) curve = decodeOID(content(b.bytes, k.children[0]));
        else curve = 'explicit';
      }
      if (k.cls === 2 && k.num === 1 && k.children && k.children[0]) pub = content(b.bytes, k.children[0]).subarray(1);
    }
    let ci = EC_OIDS[curve] || [null, curve || 'unknown'];
    if (curve === 'explicit') {
      const byLen = { 65: ['nistp256', 'P-256'], 97: ['nistp384', 'P-384'], 133: ['nistp521', 'P-521'] }[pub ? pub.length : 0];
      ci = byLen ? [byLen[0], byLen[1] + ' (explicit curve parameters, inferred from the point size)'] : [null, 'explicit curve parameters'];
      finding(res, 'low', 'Explicit EC curve parameters', 'The key embeds the full curve definition instead of a named-curve OID; some libraries reject it.', 'ECPrivateKey.curve');
    }
    res.tree.children.push(node('ECPrivateKey', 'SEQUENCE', undefined, { children: [node('curve', 'OID', curve || '(absent)', { note: ci[1] }), node('public key', 'BIT STRING', pub ? toHex(pub) : '(absent)')] }));
    if (ci[0] && pub) blob = concat([sshString(TE.encode('ecdsa-sha2-' + ci[0])), sshString(TE.encode(ci[0])), sshString(pub)]);
  }
  if (blob) {
    const pk = parsePublicBlob(blob);
    sum(res, 'Type', pk.type);
    sum(res, 'Fingerprint', pk.bits + ' ' + pk.fp.sha256 + ' (' + pk.label + ')');
    sum(res, 'MD5', pk.fp.md5);
    addKeyFindings(res, pk, 'key');
    res.embedded.push({ label: 'derived SSH public key', text: pk.type + ' ' + toB64(blob), hint: 'ssh-key' });
  }
  res.ok = true;
}

const privViewer = {
  id: 'openssh-private-key',
  label: 'SSH private key',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (bytes && bytes.length > 15 && latin1(bytes, 0, 15) === MAGIC) return 0.98;
    if (text != null) {
      if (/-----BEGIN OPENSSH PRIVATE KEY-----/.test(text)) return 0.9;
      if (/-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----/.test(text)) return 0.8;
    }
    return 0;
  },
  parse: safeParse('SSH private key', (bytes, text) => {
    const res = result('OpenSSH private key (openssh-key-v1)');
    if (bytes && bytes.length > 15 && latin1(bytes, 0, 15) === MAGIC) { parseOpensshPrivate(bytes, res, idMapper(0)); return res; }
    if (text != null && /-----BEGIN OPENSSH PRIVATE KEY-----/.test(text)) {
      const b = allPemBlocks(text).find((x) => x.label === 'OPENSSH PRIVATE KEY');
      if (!b || !b.bytes) { res.warnings.push('PEM body is not valid base64.'); return res; }
      const bodyStart = text.indexOf('\n', b.start) + 1;
      // base64 lines are wrapped; ranges are approximate within the armoured text
      parseOpensshPrivate(b.bytes, res, (o, l) => { const a = Math.floor(o / 3) * 4, z = Math.ceil((o + l) / 3) * 4; const w = (x) => bodyStart + x + Math.floor(x / 70); return rng(w(a), w(z) - w(a)); });
      return res;
    }
    if (text != null) { parseLegacyPem(text, res); return res; }
    res.warnings.push('Not an OpenSSH private key: expected "openssh-key-v1" or a PEM private key block.');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// known_hosts
// ---------------------------------------------------------------------------
function wildcardMatch(pat, s) {
  const re = new RegExp('^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
  return re.test(s);
}

function hostName(h) {
  const t = String(h).trim();
  const m = /^\[([^\]]+)\]:(\d+)$/.exec(t) || /^([^:\s]+):(\d+)$/.exec(t);
  if (m) return m[2] === '22' ? m[1].toLowerCase() : '[' + m[1].toLowerCase() + ']:' + m[2];
  return t.toLowerCase();
}

/** Does a known_hosts host field match a host name (already normalised)? Returns 'match' | 'negated' | '' */
export function knownHostMatch(field, name) {
  if (field.startsWith('|1|')) {
    const [, , salt, hash] = field.split('|');
    const s = b64decode(salt), h = b64decode(hash);
    if (!s || !h) return '';
    return toB64(hmac(sha1, s, TE.encode(name))) === toB64(h) ? 'match' : '';
  }
  let res = '';
  for (const p of field.split(',')) {
    if (p.startsWith('!')) { if (wildcardMatch(p.slice(1), name)) return 'negated'; }
    else if (wildcardMatch(p, name)) res = 'match';
  }
  return res;
}

const knownHostsViewer = {
  id: 'known-hosts',
  label: 'SSH known_hosts',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text == null) return 0;
    const head = firstLine(text);
    if (!/^(@(cert-authority|revoked)\s+)?\S+\s+\S+\s+AAAA/.test(head)) return 0;
    const lines = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    if (!lines.length) return 0;
    let good = 0, strong = 0;
    for (const l of lines) {
      const m = /^(@(cert-authority|revoked)\s+)?(\S+)\s+(\S+)\s+AAAA/.exec(l);
      if (m && KEYTYPE_RE.test(m[4]) && !KEYTYPE_RE.test(m[3]) && !/=/.test(m[3].replace(/^\|1\|.*$/, ''))) { good++; if (m[1] || m[3].startsWith('|1|')) strong++; }
    }
    if (good !== lines.length) return 0;
    return strong ? 0.95 : 0.85;
  },
  parse: safeParse('known_hosts', (bytes, text, opts) => {
    const s = text != null ? text : utf8(bytes);
    const res = result('SSH known_hosts');
    const name = opts.host ? hostName(opts.host) : '';
    const matches = [];
    let pos = 0, n = 0, hashed = 0;
    s.split('\n').forEach((raw, no) => {
      const ls = pos; pos += raw.length + 1;
      const line = raw.replace(/\r$/, '');
      if (!line.trim() || /^\s*#/.test(line)) return;
      const m = /^(\s*)(@(cert-authority|revoked)\s+)?(\S+)\s+/.exec(line);
      const k = m ? findKeyInLine(line, m[0].length) : null;
      if (!m || !k) { res.warnings.push('Line ' + (no + 1) + ' is not a known_hosts entry.'); return; }
      n++;
      const field = m[4];
      const marker = m[3] || '';
      const blob = b64decode(k.b64);
      const pk = blob ? parsePublicBlob(blob, b64Mapper(ls + k.b64Start)) : { ok: false, nodes: [], fp: { sha256: '', md5: '' }, error: 'invalid base64' };
      const kids = [];
      if (marker) kids.push(node('marker', 'string', '@' + marker, { raw: rng(ls + m[1].length, marker.length + 1), note: marker === 'revoked' ? 'revoked key' : 'trusted host CA', help: marker === 'revoked' ? 'Connections presenting this key are refused.' : 'This key is a CA trusted for host certificates of the matching hosts.', flag: marker === 'cert-authority' ? 'low' : undefined }));
      const hostStart = ls + line.indexOf(field, m[1].length + (marker ? marker.length + 1 : 0));
      if (field.startsWith('|1|')) {
        hashed++;
        const [, , salt, hash] = field.split('|');
        kids.push(node('hosts', 'hashed', field, { raw: rng(hostStart, field.length), note: 'HMAC-SHA1(salt, host name)', children: [node('salt', 'base64', salt), node('hash', 'base64', hash)] }));
      } else {
        kids.push(node('hosts', 'patterns', field, { raw: rng(hostStart, field.length), children: field.split(',').map((p, i) => node(String(i), p.startsWith('!') ? 'negated pattern' : /[*?]/.test(p) ? 'wildcard' : 'host', p)) }));
        if (/\*/.test(field) && !marker) finding(res, 'low', 'Wildcard host pattern on line ' + (no + 1), field, 'line ' + (no + 1));
      }
      kids.push(blobNode('key', pk, null, k.b64.length, ls + k.b64Start));
      if (k.comment) kids.push(node('comment', 'string', k.comment));
      let mt = '';
      if (name) {
        mt = knownHostMatch(field, name);
        if (mt) {
          kids.push(node('host check', 'result', mt === 'match' ? 'matches ' + name : 'excluded by negated pattern', { flag: 'info' }));
          if (mt === 'match') matches.push({ line: no + 1, marker, type: pk.type, fp: pk.fp.sha256 });
        }
      }
      res.tree.children.push(node('line ' + (no + 1), marker ? '@' + marker : 'entry', undefined, { raw: rng(ls, line.length), note: (pk.ok ? pk.label + ' ' + pk.fp.sha256 : 'invalid key') + (mt === 'match' ? '  <- matches ' + name : ''), children: kids }));
      addKeyFindings(res, pk, 'line ' + (no + 1));
    });
    res.ok = n > 0;
    sum(res, 'Entries', n);
    sum(res, 'Hashed', hashed ? hashed + ' of ' + n : 'none');
    if (n && hashed < n) finding(res, 'info', 'Unhashed host names', (n - hashed) + ' entries reveal host names (HashKnownHosts is off or entries were added manually).');
    if (name) {
      sum(res, 'Host check', name + ': ' + (matches.length ? matches.map((x) => 'line ' + x.line + (x.marker ? ' @' + x.marker : '') + ' ' + x.type).join('; ') : 'no matching line'));
    }
    return res;
  }),
};

// ---------------------------------------------------------------------------
// authorized_keys
// ---------------------------------------------------------------------------
const OPT_RISK = {
  command: ['info', 'forced command: only this command runs'],
  from: ['info', 'source address restriction'],
  restrict: ['info', 'disables all forwarding, pty and user-rc'],
  'no-pty': ['info', 'no terminal'], 'no-port-forwarding': ['info', 'no TCP forwarding'], 'no-agent-forwarding': ['info', 'no agent forwarding'],
  'no-X11-forwarding': ['info', 'no X11 forwarding'], 'no-user-rc': ['info', 'skips ~/.ssh/rc'], 'no-touch-required': ['medium', 'FIDO key usable without user presence'],
  'verify-required': ['info', 'FIDO user verification (PIN) required'],
  environment: ['high', 'sets environment variables (LD_PRELOAD-style abuse when PermitUserEnvironment is on)'],
  permitopen: ['medium', 'allowed local forwarding destinations'], permitlisten: ['medium', 'allowed remote forwarding listeners'],
  tunnel: ['medium', 'forces a tun device'], 'cert-authority': ['medium', 'trusts every certificate signed by this key'],
  principals: ['info', 'accepted certificate principals'], 'expiry-time': ['info', 'key stops being accepted after this time'],
  pty: ['low', 're-enables pty after restrict'], 'port-forwarding': ['medium', 're-enables port forwarding after restrict'],
  'agent-forwarding': ['medium', 're-enables agent forwarding after restrict'], 'X11-forwarding': ['low', 're-enables X11 after restrict'], 'user-rc': ['low', 're-enables ~/.ssh/rc after restrict'],
};

function splitOptions(s) {
  const out = [];
  let cur = '', q = false, start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && q && s[i + 1] === '"') { cur += '"'; i++; continue; }
    if (c === '"') { q = !q; cur += c; continue; }
    if (c === ',' && !q) { out.push({ text: cur, start }); cur = ''; start = i + 1; continue; }
    cur += c;
  }
  if (cur) out.push({ text: cur, start });
  return { opts: out, unterminated: q };
}

function optionsEnd(line) {
  // options end at the first unquoted whitespace
  let q = false;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '"' && line[i - 1] !== '\\') q = !q;
    else if (/\s/.test(line[i]) && !q) return i;
  }
  return line.length;
}

const authKeysViewer = {
  id: 'authorized-keys',
  label: 'SSH authorized_keys',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text == null) return 0;
    if (!/ AAAA/.test(firstLine(text))) return 0;
    const lines = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    if (!lines.length) return 0;
    let withOpts = 0;
    for (const l of lines) {
      const k0 = findKeyInLine(l);
      if (!k0) return 0;
      if (k0.typeStart !== 0) {
        const opt = l.slice(0, optionsEnd(l));
        if (!/^(command|from|no-|restrict|environment|permit|tunnel|cert-authority|principals|expiry-time|pty|port-forwarding|agent-forwarding|x11-forwarding|user-rc|verify-required)/i.test(opt)) return 0;
        withOpts++;
      }
    }
    return withOpts ? 0.93 : (lines.length > 1 ? 0.7 : 0.4);
  },
  parse: safeParse('authorized_keys', (bytes, text, opts) => {
    const s = text != null ? text : utf8(bytes);
    const now = opts.now !== undefined ? opts.now : Math.floor(Date.now() / 1000);
    const res = result('SSH authorized_keys');
    let pos = 0, n = 0, restricted = 0;
    s.split('\n').forEach((raw, no) => {
      const ls = pos; pos += raw.length + 1;
      const line = raw.replace(/\r$/, '');
      const lead = line.length - line.replace(/^\s+/, '').length;
      const body = line.slice(lead);
      if (!body || body.startsWith('#')) return;
      const path = 'line ' + (no + 1);
      let k = findKeyInLine(body);
      if (!k) { res.warnings.push('Line ' + (no + 1) + ' is not an authorized_keys entry.'); return; }
      n++;
      const kids = [];
      let optNames = [];
      if (k.typeStart > 0) {
        const optText = body.slice(0, optionsEnd(body));
        const sp = splitOptions(optText);
        if (sp.unterminated) res.warnings.push(path + ': unterminated quote in options.');
        const on = node('options', 'list', undefined, { raw: rng(ls + lead, optText.length), children: [] });
        for (const o of sp.opts) {
          const eq = o.text.indexOf('=');
          const name = eq < 0 ? o.text : o.text.slice(0, eq);
          let val = eq < 0 ? '' : o.text.slice(eq + 1);
          if (/^".*"$/.test(val)) val = val.slice(1, -1);
          const lname = name.toLowerCase() === 'x11-forwarding' ? 'X11-forwarding' : name.toLowerCase() === 'no-x11-forwarding' ? 'no-X11-forwarding' : name.toLowerCase();
          optNames.push(lname);
          const risk = OPT_RISK[lname];
          const nd = node(name, 'option', val || 'set', { raw: rng(ls + lead + o.start, o.text.length), note: risk ? risk[1] : 'unknown option', help: risk ? undefined : 'sshd rejects the whole line when an option is unknown.', flag: risk ? (risk[0] !== 'info' ? risk[0] : undefined) : 'medium' });
          if (lname === 'expiry-time') {
            const m = /^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?(Z)?$/.exec(val);
            if (m) {
              const d = Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0));
              nd.note += '; ' + new Date(d).toISOString() + (m[7] ? '' : ' (local time of the server; shown as UTC)');
              if (d / 1000 < now) { nd.flag = 'low'; finding(res, 'low', 'Expired key on ' + path, 'expiry-time ' + val + ' is in the past.', path); }
            }
          }
          if (risk && risk[0] !== 'info') finding(res, risk[0], 'Option ' + name + ' on ' + path, risk[1] + (val ? ': ' + val : ''), path);
          if (!risk) finding(res, 'medium', 'Unknown option ' + name + ' on ' + path, 'sshd ignores or rejects lines with unknown options.', path);
          if (lname === 'from' && /(^|,)\*($|,)|0\.0\.0\.0\/0/.test(val)) finding(res, 'low', 'from= allows any address on ' + path, val, path);
          if (lname === 'command' && /\$SSH_ORIGINAL_COMMAND/.test(val)) finding(res, 'medium', 'Forced command passes $SSH_ORIGINAL_COMMAND on ' + path, 'The wrapper decides what the client may run: review it.', path);
          on.children.push(nd);
        }
        kids.push(on);
      }
      const blob = b64decode(k.b64);
      const pk = blob ? parsePublicBlob(blob, b64Mapper(ls + lead + k.b64Start)) : { ok: false, nodes: [], fp: { sha256: '', md5: '' }, error: 'invalid base64' };
      kids.push(blobNode('key', pk, null, k.b64.length, ls + lead + k.b64Start));
      if (k.comment) kids.push(node('comment', 'string', k.comment));
      const isRestricted = optNames.some((o) => ['command', 'from', 'restrict'].includes(o));
      if (isRestricted) restricted++;
      else finding(res, 'low', 'Unrestricted key on ' + path, 'No command=, from= or restrict: full shell and forwarding for ' + (pk.fp.sha256 || 'this key') + (k.comment ? ' (' + k.comment + ')' : '') + '.', path);
      res.tree.children.push(node(path, pk.label || 'key', undefined, { raw: rng(ls, line.length), note: (pk.ok ? pk.bits + ' ' + pk.fp.sha256 + ' ' + (k.comment || '') + ' (' + pk.label + ')' : 'invalid key: ' + pk.error), children: kids }));
      addKeyFindings(res, pk, path);
    });
    res.ok = n > 0;
    sum(res, 'Keys', n);
    sum(res, 'Restricted', restricted + ' of ' + n + ' (command=, from= or restrict)');
    return res;
  }),
};

export const VIEWERS = [sshKeyViewer, sshCertViewer, privViewer, knownHostsViewer, authKeysViewer];

export const PARAMS = {
  viewersSshHost: { type: 'string', label: 'Host to check', description: 'Host name or host:port to look up in the known_hosts entries (hashed entries included); empty skips the check', default: '', placeholder: 'git.example.org:2222' },
};

export const OPS = [
  { id: 'ssh_key_inspect', name: 'SSH Public Key Inspector', category: 'key_format', func: viewerOp(sshKeyViewer, 'SSH Public Key Inspector'), params: [] },
  { id: 'ssh_cert_inspect', name: 'SSH Certificate Inspector', category: 'key_format', func: viewerOp(sshCertViewer, 'SSH Certificate Inspector'), params: [] },
  { id: 'ssh_private_key_inspect', name: 'SSH Private Key Inspector', category: 'key_format', func: viewerOp(privViewer, 'SSH Private Key Inspector'), params: [] },
  { id: 'ssh_known_hosts_inspect', name: 'SSH known_hosts Inspector', category: 'key_format', func: viewerOp(knownHostsViewer, 'SSH known_hosts Inspector', (host) => ({ host: host || '' })), params: ['viewersSshHost'] },
  { id: 'ssh_authorized_keys_inspect', name: 'SSH authorized_keys Inspector', category: 'key_format', func: viewerOp(authKeysViewer, 'SSH authorized_keys Inspector'), params: [] },
];
