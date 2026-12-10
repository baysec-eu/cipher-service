/**
 * JOSE viewers beyond JWS: JWE (compact + JSON serialisation, optional
 * decryption), JWKS / JWK, PASETO v1-v4 (structure, optional verify / decrypt).
 *
 * Decryption / verification only run when the analyst supplies a key; nothing
 * leaves the browser. Key material never appears in findings.
 *
 * Exports: VIEWERS, OPS, PARAMS, pae(pieces), parseJwe(text, opts),
 *          parseJwks(text, opts), parsePaseto(text, opts)
 */

import { gcm, cbc, ctr, aeskw } from '@noble/ciphers/aes.js';
import { xchacha20, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { b64urlToBytes, bytesToB64url, utf8, utf8Strict, isoFromUnix, fromHex, allPemBlocks, inflateLimited } from './common.js';
import { parseJsonText, sniffString } from './textFormats.js';
import { jwkThumbprint, classifyAlg, HEADER_PARAMS } from './jwtViewer.js';
import { loadRsaKey, importRsaWebCrypto, modPow, bytesToBigInt, bigIntToBytes } from '../crypto/keyLoader.js';
import { parseDER, childrenOf, content, decodeOID, decodeBitString } from '../binary/derReader.js';
import { trimEndSet } from '../util/trimEnd.js';

const TE = new TextEncoder();

const HEXT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
function toHex(b) {
  const parts = [];
  for (let i = 0; i < b.length; i += 65536) {
    const end = Math.min(b.length, i + 65536);
    const a = new Array(end - i);
    for (let j = i; j < end; j++) a[j - i] = HEXT[b[j]];
    parts.push(a.join(''));
  }
  return parts.join('');
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
function cat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

function u32be(n) { return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]); }

function le64(n) {
  const out = new Uint8Array(8);
  let v = BigInt(n) & 0x7fffffffffffffffn;
  for (let i = 0; i < 8; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

/** PASETO pre-authentication encoding. */
export function pae(pieces) {
  const parts = [le64(pieces.length)];
  for (const p of pieces) { parts.push(le64(p.length)); parts.push(p); }
  return cat(...parts);
}

function ctEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function plainOf(nd) {
  if (!nd) return undefined;
  switch (nd.type) {
    case 'object': { const o = {}; for (const c of nd.children) o[c.key] = plainOf(c); return o; }
    case 'array': return nd.children.map(plainOf);
    case 'string': return nd.value;
    case 'number': return Number(nd.value);
    case 'boolean': return nd.value === 'true';
    default: return null;
  }
}

function mapRange(segStart, r) {
  if (!r) return undefined;
  const a = Math.floor(r.offset / 3) * 4;
  const b = Math.ceil((r.offset + r.length) / 3) * 4;
  return rng(segStart + a, b - a);
}

function remap(nd, segStart) {
  if (nd.raw) nd.raw = mapRange(segStart, nd.raw);
  delete nd.keyRaw;
  for (const c of nd.children || []) remap(c, segStart);
}

function jsonSegment(seg) {
  const bytes = b64urlToBytes(seg || '');
  if (!bytes) return { error: 'not valid base64url' };
  const text = utf8Strict(bytes);
  if (text == null) return { bytes, error: 'not UTF-8 text' };
  try {
    const p = parseJsonText(text);
    if (p.docs.length !== 1 || p.docs[0].type !== 'object') return { bytes, text, error: 'not a JSON object' };
    return { bytes, text, tree: p.docs[0], value: plainOf(p.docs[0]), dupes: p.dupes };
  } catch (e) { return { bytes, text, error: 'invalid JSON: ' + e.message }; }
}

function rel(seconds) {
  const s = Math.abs(seconds);
  return s < 120 ? Math.round(s) + ' seconds' : s < 7200 ? Math.round(s / 60) + ' minutes' : s < 172800 ? Math.round(s / 3600) + ' hours' : Math.round(s / 86400) + ' days';
}

function errMsg(e) { return e && e.message ? e.message : String(e); }

// ---------------------------------------------------------------------------
// key loading (JWK / JWKS / PEM / raw hex or base64url / password)
// ---------------------------------------------------------------------------
const CURVE_OIDS = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };

function ecFromPkcs8(der) {
  const { root } = parseDER(der);
  if (!root) return null;
  const k = childrenOf(root);
  if (k.length < 3) return null;
  const alg = childrenOf(k[1]);
  const algOid = alg[0] ? decodeOID(content(der, alg[0])) : '';
  const octet = content(der, k[2]);
  if (algOid === '1.3.101.110') { // X25519
    const inner = parseDER(octet).root;
    return inner ? { kty: 'OKP', crv: 'X25519', d: content(octet, inner) } : null;
  }
  if (algOid === '1.3.101.112') {
    const inner = parseDER(octet).root;
    return inner ? { kty: 'OKP', crv: 'Ed25519', d: content(octet, inner) } : null;
  }
  if (algOid === '1.2.840.10045.2.1') {
    const crv = CURVE_OIDS[alg[1] ? decodeOID(content(der, alg[1])) : ''];
    const ecp = parseDER(octet).root;
    const kids = childrenOf(ecp);
    if (!crv || kids.length < 2) return null;
    return { kty: 'EC', crv, d: content(octet, kids[1]) };
  }
  return null;
}

function spkiPublic(der) {
  const { root } = parseDER(der);
  const k = childrenOf(root);
  if (k.length < 2) return null;
  const alg = childrenOf(k[0]);
  const oid = alg[0] ? decodeOID(content(der, alg[0])) : '';
  const bits = decodeBitString(content(der, k[1])).bytes;
  const crv = oid === '1.2.840.10045.2.1' ? CURVE_OIDS[alg[1] ? decodeOID(content(der, alg[1])) : ''] : oid === '1.3.101.112' ? 'Ed25519' : oid === '1.3.101.110' ? 'X25519' : oid === '1.2.840.113549.1.1.1' ? 'RSA' : '';
  return { oid, crv, pub: bits };
}

function rawBytes(text) {
  const t = String(text).trim();
  const h = t.replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (h.length >= 2 && h.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(h)) return fromHex(h);
  const b = b64urlToBytes(trimEndSet(t, '='));
  if (b && b.length && /^[A-Za-z0-9+/_=-]+$/.test(t)) return b;
  return TE.encode(t);
}

/** Returns { jwk?, raw?, pem?, text } describing the supplied key text. */
function readKeyText(keyText, kid) {
  const t = String(keyText || '').trim();
  if (!t) return null;
  if (t[0] === '{') {
    try {
      const j = JSON.parse(t);
      if (Array.isArray(j.keys)) {
        const pick = (kid !== undefined && j.keys.find((k) => k.kid === kid)) || j.keys.find((k) => k.d || k.k) || j.keys[0];
        return { jwk: pick, text: t };
      }
      if (j.kty) return { jwk: j, text: t };
    } catch { /* not JSON */ }
  }
  if (t.includes('-----BEGIN ')) return { pem: allPemBlocks(t), text: t };
  return { raw: rawBytes(t), text: t };
}

function jwkBytes(v) { return v ? b64urlToBytes(v) : null; }

async function rsaFromKey(k, need) {
  const src = k.jwk ? JSON.stringify(k.jwk) : k.text;
  return loadRsaKey(src, { need, opName: 'JOSE' });
}

function ecPrivate(k) {
  if (k.jwk && (k.jwk.kty === 'EC' || k.jwk.kty === 'OKP') && k.jwk.d) return { crv: k.jwk.crv, d: jwkBytes(k.jwk.d) };
  if (k.pem) for (const b of k.pem) if (/PRIVATE KEY/.test(b.label) && b.bytes) { const e = ecFromPkcs8(b.bytes); if (e) return e; }
  if (k.pem) for (const b of k.pem) if (/EC PRIVATE KEY/.test(b.label) && b.bytes) {
    const r = parseDER(b.bytes).root; const kids = childrenOf(r);
    let crv = '';
    for (const c of kids) if (c.cls === 2 && c.num === 0 && c.children && c.children[0]) crv = CURVE_OIDS[decodeOID(content(b.bytes, c.children[0]))] || '';
    if (kids[1]) return { crv, d: content(b.bytes, kids[1]) };
  }
  return null;
}

// ---------------------------------------------------------------------------
// JWE
// ---------------------------------------------------------------------------
export const ENC_INFO = {
  A128GCM: { size: 16, note: 'AES-128-GCM' }, A192GCM: { size: 24, note: 'AES-192-GCM' }, A256GCM: { size: 32, note: 'AES-256-GCM' },
  'A128CBC-HS256': { size: 32, note: 'AES-128-CBC + HMAC-SHA-256 (truncated to 128 bits)' },
  'A192CBC-HS384': { size: 48, note: 'AES-192-CBC + HMAC-SHA-384 (truncated to 192 bits)' },
  'A256CBC-HS512': { size: 64, note: 'AES-256-CBC + HMAC-SHA-512 (truncated to 256 bits)' },
};

export function explainJweAlg(alg) {
  const a = String(alg || '');
  if (a === 'dir') return 'direct: the shared symmetric key is the content key; no encrypted key part';
  if (a === 'RSA1_5') return 'RSAES-PKCS1-v1_5 key encryption (padding-oracle prone, deprecated)';
  if (a === 'RSA-OAEP') return 'RSAES-OAEP with SHA-1 / MGF1-SHA-1';
  let m;
  if ((m = /^RSA-OAEP-(256|384|512)$/.exec(a))) return 'RSAES-OAEP with SHA-' + m[1];
  if ((m = /^A(128|192|256)KW$/.exec(a))) return 'AES-' + m[1] + ' key wrap (RFC 3394)';
  if ((m = /^A(128|192|256)GCMKW$/.exec(a))) return 'AES-' + m[1] + '-GCM key wrap (iv and tag in the header)';
  if (a === 'ECDH-ES') return 'ECDH ephemeral-static key agreement; derived key is the content key';
  if ((m = /^ECDH-ES\+A(128|192|256)KW$/.exec(a))) return 'ECDH-ES key agreement, then AES-' + m[1] + ' key wrap';
  if ((m = /^PBES2-HS(256|384|512)\+A(128|192|256)KW$/.exec(a))) return 'password-based: PBKDF2-HMAC-SHA-' + m[1] + ', then AES-' + m[2] + ' key wrap';
  return 'unrecognised key-management algorithm';
}

function concatKdf(z, keyBits, algId, apu, apv) {
  const other = cat(u32be(algId.length), algId, u32be(apu.length), apu, u32be(apv.length), apv, u32be(keyBits));
  const out = [];
  let have = 0;
  for (let i = 1; have < keyBits / 8; i++) { const h = sha256(cat(u32be(i), z, other)); out.push(h); have += h.length; }
  return cat(...out).slice(0, keyBits / 8);
}

function kwSize(alg) { const m = /A(128|192|256)(GCM)?KW$/.exec(alg); return m ? +m[1] / 8 : 0; }

async function unwrapCek(h, encKey, key, opts) {
  const alg = h.alg;
  const enc = ENC_INFO[h.enc];
  if (!enc) throw new Error('unsupported enc ' + h.enc);
  const k = readKeyText(key, h.kid);
  if (!k) throw new Error('no key supplied');
  if (alg === 'dir') {
    const cek = k.jwk ? jwkBytes(k.jwk.k) : k.raw;
    if (!cek || cek.length !== enc.size) throw new Error('dir needs a ' + enc.size + '-byte key for ' + h.enc + ' (got ' + (cek ? cek.length : 0) + ')');
    return cek;
  }
  let m;
  if ((m = /^A(128|192|256)KW$/.exec(alg))) {
    const kek = k.jwk ? jwkBytes(k.jwk.k) : k.raw;
    if (!kek || kek.length !== +m[1] / 8) throw new Error(alg + ' needs a ' + (+m[1] / 8) + '-byte key (got ' + (kek ? kek.length : 0) + ')');
    return aeskw(kek).decrypt(encKey);
  }
  if ((m = /^A(128|192|256)GCMKW$/.exec(alg))) {
    const kek = k.jwk ? jwkBytes(k.jwk.k) : k.raw;
    if (!kek || kek.length !== +m[1] / 8) throw new Error(alg + ' needs a ' + (+m[1] / 8) + '-byte key (got ' + (kek ? kek.length : 0) + ')');
    const iv = b64urlToBytes(h.iv || ''), tag = b64urlToBytes(h.tag || '');
    if (!iv || !tag) throw new Error(alg + ' header lacks iv / tag');
    return gcm(kek, iv).decrypt(cat(encKey, tag));
  }
  if ((m = /^PBES2-HS(256|384|512)\+A(128|192|256)KW$/.exec(alg))) {
    const p2c = Number(h.p2c);
    // Empty -> 1,000,000; an explicit 0 refuses every PBES2 token.
    const max = opts.maxIterations === undefined || opts.maxIterations === null || opts.maxIterations === '' || Number.isNaN(Number(opts.maxIterations)) ? 1000000 : Number(opts.maxIterations);
    if (!(p2c > 0)) throw new Error('p2c missing or invalid');
    if (p2c > max) throw new Error('p2c ' + p2c + ' exceeds the iteration limit ' + max + ' (raise the limit parameter to try)');
    const p2s = b64urlToBytes(h.p2s || '') || new Uint8Array(0);
    const salt = cat(TE.encode(alg), new Uint8Array([0]), p2s);
    const pw = k.jwk && k.jwk.k ? jwkBytes(k.jwk.k) : TE.encode(k.text);
    const hash = { 256: sha256, 384: sha384, 512: sha512 }[m[1]];
    const kek = pbkdf2(hash, pw, salt, { c: p2c, dkLen: +m[2] / 8 });
    return aeskw(kek).decrypt(encKey);
  }
  if (/^ECDH-ES/.test(alg)) {
    const priv = ecPrivate(k);
    if (!priv) throw new Error('ECDH-ES needs an EC or X25519 private key (JWK with d, or PKCS#8 PEM)');
    const epk = h.epk || {};
    let z;
    if (epk.kty === 'OKP' && epk.crv === 'X25519') z = x25519.getSharedSecret(priv.d, jwkBytes(epk.x));
    else if (epk.kty === 'EC') {
      const c = { 'P-256': p256, 'P-384': p384, 'P-521': p521 }[epk.crv];
      if (!c) throw new Error('unsupported epk curve ' + epk.crv);
      const size = { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[epk.crv];
      const pad = (b) => { const o = new Uint8Array(size); o.set(b.slice(-size), size - Math.min(size, b.length)); return o; };
      const pub = cat(new Uint8Array([4]), pad(jwkBytes(epk.x)), pad(jwkBytes(epk.y)));
      z = c.getSharedSecret(pad(priv.d), pub).slice(1);
    } else throw new Error('epk missing or unsupported');
    const direct = alg === 'ECDH-ES';
    const bits = (direct ? enc.size : kwSize(alg)) * 8;
    const derived = concatKdf(z, bits, TE.encode(direct ? h.enc : alg), b64urlToBytes(h.apu || '') || new Uint8Array(0), b64urlToBytes(h.apv || '') || new Uint8Array(0));
    return direct ? derived : aeskw(derived).decrypt(encKey);
  }
  if (alg === 'RSA-OAEP' || /^RSA-OAEP-(256|384|512)$/.test(alg)) {
    const rk = await rsaFromKey(k, 'private');
    const hash = alg === 'RSA-OAEP' ? 'SHA-1' : 'SHA-' + alg.slice(9);
    const wk = await importRsaWebCrypto(rk, 'RSA-OAEP', hash, ['decrypt']);
    return new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: 'RSA-OAEP' }, wk, encKey));
  }
  if (alg === 'RSA1_5') {
    const rk = await rsaFromKey(k, 'private');
    const kLen = Math.ceil(rk.bits / 8);
    const em = bigIntToBytes(modPow(bytesToBigInt(encKey), rk.d, rk.n), kLen);
    let i = 2;
    if (em[0] !== 0 || em[1] !== 2) throw new Error('PKCS#1 v1.5 padding check failed');
    while (i < em.length && em[i] !== 0) i++;
    if (i < 10 || i >= em.length) throw new Error('PKCS#1 v1.5 padding malformed');
    return em.slice(i + 1);
  }
  throw new Error('unsupported alg ' + alg);
}

function decryptContent(encName, cek, iv, ct, tag, aadStr) {
  const info = ENC_INFO[encName];
  if (cek.length !== info.size) throw new Error('content key is ' + cek.length + ' bytes, ' + encName + ' needs ' + info.size);
  const aad = TE.encode(aadStr);
  if (/GCM$/.test(encName)) return gcm(cek, iv, aad).decrypt(cat(ct, tag));
  const half = info.size / 2;
  const macKey = cek.slice(0, half), encKey = cek.slice(half);
  const hash = { 32: sha256, 48: sha384, 64: sha512 }[info.size];
  const al = new Uint8Array(8);
  const bits = aad.length * 8;
  new DataView(al.buffer).setUint32(0, Math.floor(bits / 4294967296));
  new DataView(al.buffer).setUint32(4, bits >>> 0);
  const mac = hmac(hash, macKey, cat(aad, iv, ct, al)).slice(0, half);
  if (!ctEq(mac, tag)) throw new Error('authentication tag mismatch (wrong key or tampered token)');
  return cbc(encKey, iv).decrypt(ct);
}

function headerNode(label, seg, start, res, path) {
  const d = jsonSegment(seg);
  if (!d.tree) {
    res.warnings.push(label + ': ' + d.error + '.');
    return { node: node(label, 'invalid', seg, { raw: rng(start, seg.length), flag: 'high', note: d.error }), value: {} };
  }
  remap(d.tree, start);
  for (const c of d.tree.children) if (HEADER_PARAMS[c.key]) c.help = HEADER_PARAMS[c.key];
  for (const x of d.dupes || []) finding(res, 'high', 'Duplicate header parameter', x.replace(/^\$/, label), path);
  return { node: node(label, 'object', undefined, { raw: rng(start, seg.length), children: d.tree.children, note: 'base64url JSON, ' + d.bytes.length + ' bytes' }), value: d.value };
}

function annotateJweHeader(res, h, hn, path) {
  const kids = (hn && hn.children) || [];
  const an = kids.find((c) => c.key === 'alg');
  if (an) { an.note = String(h.alg || ''); an.help = explainJweAlg(h.alg); }
  const en = kids.find((c) => c.key === 'enc');
  if (en) en.note = ENC_INFO[h.enc] ? ENC_INFO[h.enc].note : 'unrecognised content encryption';
  const alg = String(h.alg || '');
  if (!h.alg) finding(res, 'high', 'No alg in the JWE header', '', path);
  else if (/unrecognised/.test(explainJweAlg(alg))) {
    const c = classifyAlg(alg);
    finding(res, 'medium', 'Unrecognised JWE alg', alg + (c.family !== 'unknown' ? ' (' + c.family + ' is a JWS algorithm)' : ''), path + '.alg');
  }
  if (h.enc !== undefined && !ENC_INFO[h.enc]) finding(res, 'medium', 'Unrecognised enc', String(h.enc), path + '.enc');
  if (alg === 'RSA1_5') { if (an) an.flag = 'medium'; finding(res, 'medium', 'RSA1_5 key encryption', 'PKCS#1 v1.5 key transport is vulnerable to padding-oracle attacks; RFC 8725 recommends RSA-OAEP.', path + '.alg'); }
  if (/^PBES2/.test(alg)) {
    const c = Number(h.p2c);
    if (!(c > 0)) finding(res, 'medium', 'PBES2 without a valid p2c', String(h.p2c), path + '.p2c');
    else if (c < 1000) finding(res, 'medium', 'Low PBES2 iteration count', c + ' iterations; a password-protected token can be brute-forced quickly.', path + '.p2c');
    else if (c > 1000000) finding(res, 'medium', 'Very high PBES2 iteration count', c + ' iterations: decrypting costs a recipient a lot of CPU (denial-of-service vector).', path + '.p2c');
    const s = b64urlToBytes(h.p2s || '');
    if (!s || s.length < 8) finding(res, 'low', 'Short or missing p2s salt', (s ? s.length : 0) + ' bytes', path + '.p2s');
  }
  if (/^ECDH-ES/.test(alg)) {
    const e = h.epk;
    if (!e) finding(res, 'high', 'ECDH-ES without epk', 'The ephemeral public key is missing.', path + '.epk');
    else if (e.kty === 'EC') {
      const c = { 'P-256': p256, 'P-384': p384, 'P-521': p521 }[e.crv];
      if (c) {
        try {
          const size = { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[e.crv];
          const pad = (b) => { const o = new Uint8Array(size); o.set(b.slice(-size), size - Math.min(size, b.length)); return o; };
          c.Point.fromBytes(cat(new Uint8Array([4]), pad(jwkBytes(e.x) || new Uint8Array(0)), pad(jwkBytes(e.y) || new Uint8Array(0))));
        } catch { finding(res, 'high', 'epk is not a point on ' + e.crv, 'Invalid-curve attack indicator.', path + '.epk'); }
      }
    }
    if (e && (e.d)) finding(res, 'high', 'Private key in epk', 'The ephemeral key carries private material.', path + '.epk');
  }
  if (h.zip !== undefined) finding(res, 'low', 'Compressed plaintext (zip=' + h.zip + ')', 'Compression before encryption can leak plaintext length patterns.', path + '.zip');
  for (const u of ['jku', 'x5u']) if (h[u] !== undefined) finding(res, 'medium', u + ' remote key reference', String(h[u]), path + '.' + u);
  if (Array.isArray(h.x5c)) h.x5c.forEach((c, i) => { const der = b64urlToBytes(String(c)); if (der) res.embedded.push({ label: 'x5c[' + i + '] certificate', bytes: der, hint: 'x509' }); });
  if (h.jwk) res.embedded.push({ label: 'header jwk', text: JSON.stringify(h.jwk, null, 2), hint: 'jwks' });
}

function partNode(label, seg, start, note) {
  const b = seg ? b64urlToBytes(seg) : new Uint8Array(0);
  const n = node(label, 'bytes', seg === '' ? '(empty)' : seg, { raw: seg ? rng(start, seg.length) : undefined, note: (b ? b.length + ' bytes' : 'not valid base64url') + (note ? '; ' + note : '') });
  if (b && b.length) n.children = [node('hex', 'bytes', toHex(b))];
  return { node: n, bytes: b };
}

function emitPlaintext(res, pt, h, opts) {
  let plain = pt;
  let limited = false;
  if (h.zip === 'DEF') {
    const r = inflateLimited(pt, 'deflate', opts && opts.budget, 'JWE zip=DEF');
    if (r.error && !r.bytes.length) res.warnings.push('zip=DEF but the plaintext does not inflate: ' + r.error);
    else { plain = r.bytes; limited = r.limited; if (r.error && !r.limited) res.warnings.push('zip=DEF stream incomplete: ' + r.error); }
  }
  const text = utf8Strict(plain);
  const pn = node('plaintext', text != null ? 'text' : 'bytes', text != null ? text : toHex(plain), { note: plain.length + ' bytes' + (h.zip === 'DEF' ? ' after inflate' : '') + (limited ? ' (stopped at limit)' : '') + (/^JWT$/i.test(h.cty || '') ? ', nested JWT' : '') });
  const sn = text != null ? sniffString(text) : {};
  res.embedded.push(text != null ? { label: 'decrypted payload', text, hint: sn.hint === 'jwt' || sn.hint === 'jwe' ? sn.hint : (/^\s*[{[]/.test(text) ? 'json' : 'auto') } : { label: 'decrypted payload', bytes: plain, hint: 'auto' });
  return pn;
}

export async function parseJwe(text, opts = {}) {
  const res = result('JWE');
  const raw = String(text);
  const t = raw.trim();
  const lead = raw.indexOf(t.slice(0, 1));
  let header = {};
  let iv, ct, tag, aadStr, recipients = [];
  if (t[0] === '{') {
    let doc;
    try { doc = JSON.parse(t); } catch (e) { res.warnings.push('Not valid JSON: ' + e.message); return res; }
    if (typeof doc.ciphertext !== 'string') { res.warnings.push('JSON serialisation without a "ciphertext" member; expected a JWE JSON object.'); return res; }
    const pos = (s) => (s ? lead + t.indexOf('"' + s + '"') + 1 : 0);
    const general = Array.isArray(doc.recipients);
    res.format = general ? 'JWE (general JSON serialisation, ' + doc.recipients.length + ' recipient' + (doc.recipients.length === 1 ? '' : 's') + ')' : 'JWE (flattened JSON serialisation)';
    let prot = {};
    if (doc.protected !== undefined) {
      const hn = headerNode('protected header', doc.protected, pos(doc.protected), res, 'protected');
      res.tree.children.push(hn.node);
      prot = hn.value;
    }
    if (doc.unprotected) res.tree.children.push(node('shared unprotected header', 'object', undefined, { children: Object.entries(doc.unprotected).map(([k, v]) => node(k, typeof v, typeof v === 'string' ? v : JSON.stringify(v), { help: HEADER_PARAMS[k] })) }));
    const recs = general ? doc.recipients : [{ header: doc.header, encrypted_key: doc.encrypted_key }];
    recs.forEach((r, i) => {
      const h = { ...(doc.unprotected || {}), ...(r.header || {}), ...prot };
      for (const k of Object.keys(r.header || {})) if (k in prot) finding(res, 'high', 'Parameter in both protected and per-recipient header', k, 'recipients[' + i + ']');
      const kids = [];
      if (r.header) kids.push(node('header', 'object', undefined, { children: Object.entries(r.header).map(([k, v]) => node(k, typeof v, typeof v === 'string' ? v : JSON.stringify(v), { help: k === 'alg' ? explainJweAlg(v) : HEADER_PARAMS[k] })) }));
      const ek = partNode('encrypted key', r.encrypted_key || '', pos(r.encrypted_key));
      kids.push(ek.node);
      // flattened serialisation: the merged header is annotated once below
      if (general) annotateJweHeader(res, h, kids[0], 'recipients[' + i + ']');
      res.tree.children.push(node(general ? 'recipient ' + (i + 1) : 'recipient', 'recipient', undefined, { children: kids, note: String(h.alg || '') }));
      recipients.push({ h, ek: ek.bytes || new Uint8Array(0) });
    });
    header = recipients[0] ? recipients[0].h : prot;
    if (!general) annotateJweHeader(res, header, res.tree.children[0], 'protected');
    const ivp = partNode('iv', doc.iv || '', pos(doc.iv));
    const ctp = partNode('ciphertext', doc.ciphertext, pos(doc.ciphertext));
    const tagp = partNode('tag', doc.tag || '', pos(doc.tag));
    res.tree.children.push(ivp.node, ctp.node, tagp.node);
    if (doc.aad !== undefined) res.tree.children.push(partNode('aad', doc.aad, pos(doc.aad), 'additional authenticated data').node);
    iv = ivp.bytes; ct = ctp.bytes; tag = tagp.bytes;
    aadStr = (doc.protected || '') + (doc.aad !== undefined ? '.' + doc.aad : '');
  } else {
    const parts = t.split('.');
    if (parts.length !== 5) {
      res.warnings.push('Compact JWE has 5 segments (header.encrypted_key.iv.ciphertext.tag); found ' + parts.length + '.');
      if (parts.length < 1 || !parts[0]) return res;
    }
    res.format = 'JWE (compact)';
    let o = lead;
    const starts = parts.map((p) => { const s = o; o += p.length + 1; return s; });
    const hn = headerNode('protected header', parts[0], starts[0], res, 'header');
    header = hn.value;
    res.tree.children.push(hn.node);
    annotateJweHeader(res, header, hn.node, 'header');
    const labels = ['encrypted key', 'iv', 'ciphertext', 'tag'];
    const got = [];
    for (let i = 1; i < 5; i++) {
      if (parts[i] === undefined) { res.warnings.push('Missing ' + labels[i - 1] + ' segment (token truncated).'); got.push(null); continue; }
      const pnn = partNode(labels[i - 1], parts[i], starts[i]);
      res.tree.children.push(pnn.node);
      got.push(pnn.bytes);
    }
    recipients = [{ h: header, ek: got[0] || new Uint8Array(0) }];
    [, iv, ct, tag] = got;
    aadStr = parts[0];
  }
  res.ok = !!(header && header.alg);
  // part length checks
  if (header.alg === 'dir' || header.alg === 'ECDH-ES') { if (recipients.some((r) => r.ek && r.ek.length)) finding(res, 'medium', 'Encrypted key present with ' + header.alg, 'This algorithm must use an empty encrypted key.'); }
  if (/GCM$/.test(header.enc || '')) {
    if (iv && iv.length !== 12) finding(res, 'medium', 'Unusual GCM IV length', iv.length + ' bytes (96-bit IV expected).');
    if (tag && tag.length !== 16) finding(res, 'medium', 'GCM tag is not 128 bits', tag.length + ' bytes.');
  } else if (ENC_INFO[header.enc]) {
    if (iv && iv.length !== 16) finding(res, 'medium', 'CBC IV is not 16 bytes', iv.length + ' bytes.');
    if (ct && ct.length % 16) finding(res, 'medium', 'Ciphertext is not a multiple of the AES block', ct.length + ' bytes.');
  }
  sum(res, 'Key management', header.alg || '?');
  sum(res, 'Content encryption', (header.enc || '?') + (ENC_INFO[header.enc] ? ' - ' + ENC_INFO[header.enc].note : ''));
  if (header.kid !== undefined) sum(res, 'Key id', String(header.kid));
  if (header.cty) sum(res, 'Content type', header.cty + (/^JWT$/i.test(header.cty) ? ' (nested JWT)' : ''));
  if (header.zip) sum(res, 'Compression', header.zip);
  sum(res, 'Ciphertext', ct ? ct.length + ' bytes' : 'missing');
  if (opts.key) {
    let done = false;
    const errs = [];
    for (let i = 0; i < recipients.length && !done; i++) {
      try {
        const cek = await unwrapCek(recipients[i].h, recipients[i].ek, opts.key, opts);
        if (!iv || !ct || !tag) throw new Error('iv, ciphertext or tag missing');
        const pt = decryptContent(recipients[i].h.enc, cek, iv, ct, tag, aadStr);
        const pn = emitPlaintext(res, pt, recipients[i].h, opts);
        res.tree.children.push(node('decryption', 'result', 'OK' + (recipients.length > 1 ? ' (recipient ' + (i + 1) + ')' : ''), { note: 'content key ' + cek.length + ' bytes', children: [pn] }));
        sum(res, 'Decryption', 'OK');
        done = true;
      } catch (e) { errs.push((recipients.length > 1 ? 'recipient ' + (i + 1) + ': ' : '') + errMsg(e)); }
    }
    if (!done) {
      res.tree.children.push(node('decryption', 'result', 'failed', { flag: 'medium', note: errs.join('; ') }));
      sum(res, 'Decryption', 'failed: ' + errs.join('; '));
      res.warnings.push('Decryption failed: ' + errs.join('; '));
    }
  } else sum(res, 'Decryption', 'not attempted (no key supplied)');
  return res;
}

const jweViewer = {
  id: 'jwe',
  label: 'JWE (encrypted JOSE)',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (/^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t)) return 0.98;
    if (/^\{[\s\S]*"ciphertext"\s*:/.test(t) && /"(iv|tag|protected|recipients)"\s*:/.test(t)) return 0.97;
    return 0;
  },
  parse: safeParse('JWE', (bytes, text, opts) => parseJwe(text != null ? text : utf8(bytes), opts)),
};

// ---------------------------------------------------------------------------
// JWKS / JWK
// ---------------------------------------------------------------------------
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'];

function rsaBits(n) {
  const b = jwkBytes(n);
  if (!b || !b.length) return 0;
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  if (i >= b.length) return 0;
  return (b.length - i) * 8 - Math.clz32(b[i]) + 24;
}

function keySize(k) {
  if (k.kty === 'RSA') return rsaBits(k.n) + '-bit RSA';
  if (k.kty === 'EC') return (k.crv || '?') + ' (' + ({ 'P-256': 256, 'P-384': 384, 'P-521': 521, secp256k1: 256 }[k.crv] || '?') + '-bit)';
  if (k.kty === 'OKP') return k.crv || 'OKP';
  if (k.kty === 'oct') { const b = jwkBytes(k.k); return (b ? b.length * 8 : 0) + '-bit symmetric'; }
  if (k.kty === 'AKP') return (k.alg || 'post-quantum') + ' public key';
  return '';
}

export async function parseJwks(text, opts = {}) {
  const res = result('JWK Set');
  const s = String(text);
  let p;
  try { p = parseJsonText(s); } catch (e) { res.warnings.push('Not valid JSON: ' + e.message); return res; }
  const doc = p.docs[0];
  if (!doc || doc.type !== 'object') { res.warnings.push('Expected a JSON object with "keys" or a single JWK.'); return res; }
  const value = plainOf(doc);
  let keyNodes, keys;
  if (Array.isArray(value.keys)) {
    const kn = doc.children.find((c) => c.key === 'keys');
    keyNodes = kn.children; keys = value.keys;
    res.format = 'JWK Set (' + keys.length + ' key' + (keys.length === 1 ? '' : 's') + ')';
  } else if (value.kty) { keyNodes = [doc]; keys = [value]; res.format = 'JWK (single key)'; }
  else { res.warnings.push('No "keys" array and no "kty": not a JWK or JWK Set.'); res.tree = doc; return res; }
  res.ok = true;
  const kids = new Map();
  let tokenHeader = null;
  if (opts.token) {
    const seg = String(opts.token).trim().replace(/^Bearer\s+/i, '').split('.')[0];
    const h = jsonSegment(seg);
    if (h.value) tokenHeader = h.value; else res.warnings.push('Supplied token header could not be decoded: ' + h.error + '.');
  }
  const matches = [];
  keys.forEach((k, i) => {
    const nd = keyNodes[i];
    nd.key = 'key ' + (i + 1) + (k.kid !== undefined ? ' (kid ' + k.kid + ')' : '');
    nd.type = 'jwk';
    const tp = jwkThumbprint(k);
    const notes = [k.kty || '?', keySize(k), k.use ? 'use ' + k.use : '', Array.isArray(k.key_ops) ? 'ops ' + k.key_ops.join(',') : '', k.alg || ''].filter(Boolean);
    nd.note = notes.join('; ');
    nd.children = nd.children || [];
    for (const c of nd.children) {
      if (PRIVATE_MEMBERS.includes(c.key)) { c.flag = 'high'; c.note = 'private / secret key material'; }
      if (c.key === 'x5c' && c.children) c.children.forEach((x, j) => { const der = b64urlToBytes(String(x.value || '')); if (der) { x.note = 'DER certificate, ' + der.length + ' bytes'; res.embedded.push({ label: 'key ' + (i + 1) + ' x5c[' + j + ']', bytes: der, hint: 'x509' }); } });
    }
    if (tp) nd.children.push(node('thumbprint (RFC 7638 SHA-256)', 'derived', tp.sha256, { note: 'hex ' + tp.sha256Hex }));
    else res.warnings.push('Key ' + (i + 1) + ': cannot compute an RFC 7638 thumbprint (missing required members for kty ' + k.kty + ').');
    const path = 'keys[' + i + ']';
    const priv = PRIVATE_MEMBERS.filter((m) => k[m] !== undefined);
    if (priv.length) {
      nd.flag = 'high';
      finding(res, 'high', k.kty === 'oct' ? 'Symmetric secret key in the set' : 'Private key material in the set', 'Key ' + (i + 1) + ' contains ' + priv.join(', ') + '. A published JWKS must only hold public keys.', path);
    }
    if (k.kty === 'RSA') {
      const bits = rsaBits(k.n);
      if (bits && bits < 2048) { nd.flag = nd.flag || 'medium'; finding(res, bits < 1024 ? 'high' : 'medium', 'Weak RSA key', 'Key ' + (i + 1) + ' is ' + bits + ' bits.', path); }
      const e = jwkBytes(k.e);
      if (e && toHex(e) !== '010001') finding(res, toHex(e).replace(/^0+/, '') === '3' || toHex(e) === '01' ? 'medium' : 'low', 'Unusual RSA exponent', 'e = 0x' + toHex(e) + ' on key ' + (i + 1) + '.', path);
    }
    if (k.kty === 'oct') { const b = jwkBytes(k.k); if (b && b.length < 32) finding(res, 'medium', 'Short symmetric key', (b.length * 8) + ' bits on key ' + (i + 1) + '.', path); }
    if (!k.kty) finding(res, 'medium', 'Key without kty', 'Key ' + (i + 1), path);
    if (k.use && Array.isArray(k.key_ops)) finding(res, 'low', 'Both use and key_ops', 'RFC 7517 says they should not be used together (key ' + (i + 1) + ').', path);
    if (k.alg && /^HS/.test(k.alg) && k.kty !== 'oct') finding(res, 'medium', 'HMAC alg on an asymmetric key', 'Key ' + (i + 1) + ' alg ' + k.alg + ' kty ' + k.kty + ' (algorithm confusion risk).', path);
    if (k.kid === undefined && keys.length > 1) finding(res, 'low', 'Key without kid', 'Verifiers cannot select key ' + (i + 1) + ' deterministically.', path);
    if (k.kid !== undefined) { if (kids.has(k.kid)) finding(res, 'medium', 'Duplicate kid', JSON.stringify(k.kid) + ' on keys ' + (kids.get(k.kid) + 1) + ' and ' + (i + 1) + '.', path); else kids.set(k.kid, i); }
    if (tokenHeader && tokenHeader.kid !== undefined && k.kid === tokenHeader.kid) matches.push(i);
  });
  if (tokenHeader) {
    const kid = tokenHeader.kid;
    if (kid === undefined) res.tree.children = [];
    const line = kid === undefined ? 'token header has no kid' : matches.length ? 'kid ' + JSON.stringify(kid) + ' matches key ' + matches.map((m) => m + 1).join(', ') : 'kid ' + JSON.stringify(kid) + ' matches no key';
    sum(res, 'Token kid match', line);
    if (kid !== undefined && !matches.length) finding(res, 'medium', 'Token kid not in this set', JSON.stringify(kid));
    for (const m of matches) {
      const k = keys[m];
      const a = String(tokenHeader.alg || '');
      const fam = classifyAlg(a).family;
      const ok = (fam === 'HMAC' && k.kty === 'oct') || (/^RSA/.test(fam) && k.kty === 'RSA') || (fam === 'ECDSA' && k.kty === 'EC') || (fam === 'EdDSA' && k.kty === 'OKP') || (/JWE/.test(fam));
      if (!ok) finding(res, 'high', 'Token alg does not fit the matched key', 'Token alg ' + a + ' vs key kty ' + k.kty + ' (algorithm confusion).', 'keys[' + m + ']');
      if (k.alg && a && k.alg !== a) finding(res, 'medium', 'Token alg differs from the key alg', a + ' vs ' + k.alg, 'keys[' + m + ']');
    }
  }
  res.tree = node('JWKS', 'object', undefined, { raw: doc.raw, children: doc.children });
  if (keys.length === 1 && value.kty) res.tree = keyNodes[0];
  sum(res, 'Keys', keys.length);
  const types = {};
  for (const k of keys) types[k.kty || '?'] = (types[k.kty || '?'] || 0) + 1;
  sum(res, 'Key types', Object.entries(types).map(([k, v]) => k + ' x' + v).join(', '));
  sum(res, 'Private keys', keys.filter((k) => PRIVATE_MEMBERS.some((m) => k[m] !== undefined)).length || 'none');
  return res;
}

const jwksViewer = {
  id: 'jwks',
  label: 'JWK / JWK Set',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (t[0] !== '{') return 0;
    if (/"keys"\s*:\s*\[/.test(t) && /"kty"\s*:/.test(t)) return 0.97;
    if (/^\{[\s\S]*"kty"\s*:\s*"(RSA|EC|OKP|oct|AKP)"/.test(t)) return 0.96;
    return 0;
  },
  parse: safeParse('JWK Set', (bytes, text, opts) => parseJwks(text != null ? text : utf8(bytes), opts)),
};

// ---------------------------------------------------------------------------
// PASETO
// ---------------------------------------------------------------------------
const PASETO_INFO = {
  'v1.local': 'AES-256-CTR + HMAC-SHA-384 (HKDF-SHA-384 keys); legacy',
  'v1.public': 'RSASSA-PSS 2048-bit, SHA-384; legacy',
  'v2.local': 'XChaCha20-Poly1305; legacy',
  'v2.public': 'Ed25519; legacy',
  'v3.local': 'AES-256-CTR + HMAC-SHA-384 (HKDF-SHA-384 keys)',
  'v3.public': 'ECDSA P-384, SHA-384',
  'v4.local': 'XChaCha20 + BLAKE2b-MAC',
  'v4.public': 'Ed25519',
};

const PASETO_LAYOUT = {
  'v1.local': { n: 32, t: 48 }, 'v2.local': { n: 24, t: 16 }, 'v3.local': { n: 32, t: 48 }, 'v4.local': { n: 32, t: 32 },
  'v1.public': { s: 256 }, 'v2.public': { s: 64 }, 'v3.public': { s: 96 }, 'v4.public': { s: 64 },
};

function pasetoKey(text, purpose, version) {
  const t = String(text || '').trim();
  if (!t) return null;
  let m;
  if ((m = /^k([1-4])\.(local|public|secret)\.([A-Za-z0-9_-]+)$/.exec(t))) return { bytes: b64urlToBytes(m[3]), paserk: 'k' + m[1] + '.' + m[2] };
  if (t.includes('-----BEGIN')) {
    const blocks = allPemBlocks(t);
    for (const b of blocks) {
      if (/PUBLIC KEY/.test(b.label) && b.bytes) {
        const sp = spkiPublic(b.bytes);
        if (sp && sp.crv === 'RSA') return { pem: t, rsa: true };
        if (sp) return { bytes: sp.pub, crv: sp.crv };
      }
    }
    return { pem: t, rsa: true };
  }
  return { bytes: rawBytes(t) };
}

function claimsTree(res, msgBytes, start, mapFn) {
  const txt = utf8Strict(msgBytes);
  if (txt == null) return node('message', 'bytes', toHex(msgBytes), { note: 'not UTF-8 (' + msgBytes.length + ' bytes)' });
  let p;
  try { p = parseJsonText(txt); } catch { p = null; }
  if (!p || p.docs.length !== 1) return node('message', 'text', txt, { note: 'not JSON' });
  const d = p.docs[0];
  if (mapFn) mapFn(d);
  const claims = plainOf(d);
  const now = Date.now() / 1000;
  for (const c of d.children || []) {
    if (['exp', 'nbf', 'iat'].includes(c.key) && c.type === 'string') {
      const t = Date.parse(c.value) / 1000;
      if (isFinite(t)) {
        let st = '';
        if (c.key === 'exp') st = t < now ? 'expired ' + rel(now - t) + ' ago' : 'expires in ' + rel(t - now);
        else if (c.key === 'nbf') st = t > now ? 'not valid for another ' + rel(t - now) : 'valid since ' + rel(now - t);
        else st = rel(now - t) + ' ago';
        c.note = st;
        if ((c.key === 'exp' && t < now) || (c.key === 'nbf' && t > now)) c.flag = 'medium';
      } else { c.flag = 'low'; c.note = 'not an ISO 8601 time'; }
    }
  }
  if (claims && typeof claims === 'object') {
    if (claims.exp === undefined) finding(res, 'medium', 'No exp claim', 'PASETO libraries add exp by default; this token never expires unless the verifier enforces a lifetime.', 'message');
    else { const t = Date.parse(claims.exp) / 1000; if (isFinite(t) && t < now) finding(res, 'medium', 'Token expired', String(claims.exp), 'message.exp'); sum(res, 'Expires', String(claims.exp)); }
    if (claims.nbf !== undefined) { const t = Date.parse(claims.nbf) / 1000; if (isFinite(t) && t > now) finding(res, 'medium', 'Token not yet valid', String(claims.nbf), 'message.nbf'); }
    if (claims.iss !== undefined) sum(res, 'Issuer', String(claims.iss));
    if (claims.sub !== undefined) sum(res, 'Subject', String(claims.sub));
  }
  return node('message', 'object', undefined, { raw: d.raw, children: d.children, note: 'claims (JSON)' });
}

export async function parsePaseto(text, opts = {}) {
  const res = result('PASETO');
  const raw = String(text);
  const t = raw.trim();
  const lead = raw.indexOf(t.slice(0, 1));
  const m = /^(v[1-4])\.(local|public)\.([A-Za-z0-9_-]*)(?:\.([A-Za-z0-9_-]*))?(\..*)?$/.exec(t);
  if (!m) {
    const pm = /^(v\d+|k\d+)\.([a-z]+)\./.exec(t);
    res.warnings.push(pm ? 'Unsupported PASETO header "' + pm[1] + '.' + pm[2] + '." (expected v1-v4 local/public).' : 'Not a PASETO token: expected version.purpose.payload[.footer].');
    return res;
  }
  const [, ver, purpose, payB64, footB64, extra] = m;
  const kind = ver + '.' + purpose;
  const h = kind + '.';
  res.format = 'PASETO ' + kind;
  if (extra) res.warnings.push('Extra segments after the footer: ' + extra.slice(0, 80));
  const payStart = lead + h.length;
  const pay = b64urlToBytes(payB64);
  res.tree.children.push(node('header', 'string', h, { raw: rng(lead, h.length), note: PASETO_INFO[kind] }));
  if (!pay) { res.warnings.push('Payload is not valid base64url.'); return res; }
  const L = PASETO_LAYOUT[kind];
  const pn = node('payload', 'bytes', undefined, { raw: rng(payStart, payB64.length), note: pay.length + ' bytes', children: [] });
  const sub = (a, b) => mapRange(payStart, { offset: a, length: b - a });
  let nonce, cbytes, tagb, msg, sig;
  if (purpose === 'local') {
    if (pay.length < L.n + L.t) { res.warnings.push('Payload too short for ' + kind + ': ' + pay.length + ' bytes, needs at least ' + (L.n + L.t) + '.'); }
    nonce = pay.slice(0, L.n);
    if (ver === 'v2') { cbytes = pay.slice(L.n); tagb = cbytes.slice(-16); }
    else { cbytes = pay.slice(L.n, Math.max(L.n, pay.length - L.t)); tagb = pay.slice(Math.max(L.n, pay.length - L.t)); }
    pn.children.push(node('nonce', 'bytes', toHex(nonce), { raw: sub(0, L.n), note: nonce.length + ' bytes' }));
    pn.children.push(node('ciphertext', 'bytes', toHex(ver === 'v2' ? cbytes.slice(0, -16) : cbytes), { raw: sub(L.n, pay.length - L.t), note: (ver === 'v2' ? Math.max(0, cbytes.length - 16) : cbytes.length) + ' bytes (plaintext length)' }));
    pn.children.push(node(ver === 'v2' ? 'poly1305 tag' : 'MAC', 'bytes', toHex(tagb), { raw: sub(pay.length - L.t, pay.length), note: tagb.length + ' bytes' }));
    sum(res, 'Plaintext length', (ver === 'v2' ? Math.max(0, cbytes.length - 16) : cbytes.length) + ' bytes');
  } else {
    if (pay.length < L.s) res.warnings.push('Payload too short for ' + kind + ': ' + pay.length + ' bytes, signature alone is ' + L.s + '.');
    msg = pay.slice(0, Math.max(0, pay.length - L.s));
    sig = pay.slice(Math.max(0, pay.length - L.s));
    pn.children.push(claimsTree(res, msg, payStart, (d) => remap(d, payStart)));
    pn.children.push(node('signature', 'bytes', toHex(sig), { raw: sub(msg.length, pay.length), note: sig.length + ' bytes' }));
  }
  res.tree.children.push(pn);
  let foot = new Uint8Array(0);
  if (footB64 !== undefined) {
    foot = b64urlToBytes(footB64) || new Uint8Array(0);
    const fStart = payStart + payB64.length + 1;
    const ft = utf8Strict(foot);
    let fn = node('footer', 'text', ft != null ? ft : toHex(foot), { raw: rng(fStart, footB64.length), note: foot.length + ' bytes, authenticated but not encrypted' });
    if (ft && /^\s*\{/.test(ft)) {
      try {
        const p = parseJsonText(ft);
        const d = p.docs[0];
        remap(d, fStart);
        fn = node('footer', 'object', undefined, { raw: rng(fStart, footB64.length), children: d.children, note: 'JSON footer' });
        const fv = plainOf(d);
        if (fv.kid !== undefined) { sum(res, 'Key id (footer)', String(fv.kid)); if (/^k[1-4]\.(lid|pid|sid)\./.test(String(fv.kid))) fn.note += '; kid is a PASERK id'; }
        if (fv.wpk !== undefined) { finding(res, 'medium', 'Wrapped key in footer (wpk)', 'The footer carries a wrapped key; it is visible to anyone.', 'footer.wpk'); }
      } catch { /* plain text footer */ }
    }
    res.tree.children.push(fn);
  }
  if (ver === 'v1' || ver === 'v2') finding(res, 'low', 'Legacy PASETO version ' + ver, 'Deprecated; v3 (NIST) or v4 (modern) are current.', 'header');
  sum(res, 'Version / purpose', kind + ' - ' + PASETO_INFO[kind]);
  sum(res, 'Footer', footB64 !== undefined ? foot.length + ' bytes' : 'none');
  res.ok = true;
  const implicit = TE.encode(opts.implicit || '');
  if ((ver === 'v1' || ver === 'v2') && opts.implicit) res.warnings.push('Implicit assertions are not part of ' + ver + '; ignored.');
  if (opts.key) {
    try {
      const k = pasetoKey(opts.key, purpose, ver);
      if (k.paserk) {
        const want = 'k' + ver.slice(1) + '.' + purpose;
        if (k.paserk !== want && !(purpose === 'public' && k.paserk === 'k' + ver.slice(1) + '.public')) throw new Error('PASERK ' + k.paserk + ' cannot be used for a ' + kind + ' token (key bound to another version or purpose)');
      }
      const hb = TE.encode(h);
      let outcome = '';
      if (purpose === 'public') {
        let ok = false;
        if (ver === 'v4' || ver === 'v2') {
          if (!k.bytes || k.bytes.length !== 32) throw new Error(kind + ' needs a 32-byte Ed25519 public key');
          const m2 = ver === 'v4' ? pae([hb, msg, foot, implicit]) : pae([hb, msg, foot]);
          ok = ed25519.verify(sig, m2, k.bytes);
        } else if (ver === 'v3') {
          let pk = k.bytes;
          if (!pk) throw new Error('v3.public needs a P-384 public key');
          const P = p384.Point.fromBytes(pk);
          const comp = P.toBytes(true);
          ok = p384.verify(sig, pae([comp, hb, msg, foot, implicit]), comp, { lowS: false });
        } else {
          const rk = await loadRsaKey(k.pem || opts.key, { need: 'public', opName: 'PASETO v1' });
          const wk = await importRsaWebCrypto(rk, 'RSA-PSS', 'SHA-384', ['verify']);
          ok = await globalThis.crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 48 }, wk, sig, pae([hb, msg, foot]));
        }
        outcome = ok ? 'signature valid' : 'signature INVALID';
        if (!ok) finding(res, 'high', 'Signature does not verify with the supplied key', kind);
        res.tree.children.push(node('verification', 'result', outcome, { flag: ok ? undefined : 'high' }));
        sum(res, 'Verification', outcome);
      } else {
        const key = k.bytes;
        if (!key || key.length !== 32) throw new Error(kind + ' needs a 32-byte symmetric key (got ' + (key ? key.length : 0) + ')');
        let pt;
        if (ver === 'v4') {
          const tmp = blake2b(cat(TE.encode('paseto-encryption-key'), nonce), { key, dkLen: 56 });
          const ak = blake2b(cat(TE.encode('paseto-auth-key-for-aead'), nonce), { key, dkLen: 32 });
          const t2 = blake2b(pae([hb, nonce, cbytes, foot, implicit]), { key: ak, dkLen: 32 });
          if (!ctEq(t2, tagb)) throw new Error('MAC mismatch (wrong key, implicit assertion or tampered token)');
          pt = xchacha20(tmp.slice(0, 32), tmp.slice(32), cbytes);
        } else if (ver === 'v3') {
          const tmp = hkdf(sha384, key, undefined, cat(TE.encode('paseto-encryption-key'), nonce), 48);
          const ak = hkdf(sha384, key, undefined, cat(TE.encode('paseto-auth-key-for-aead'), nonce), 48);
          const t2 = hmac(sha384, ak, pae([hb, nonce, cbytes, foot, implicit]));
          if (!ctEq(t2, tagb)) throw new Error('MAC mismatch (wrong key, implicit assertion or tampered token)');
          pt = ctr(tmp.slice(0, 32), tmp.slice(32)).decrypt(cbytes);
        } else if (ver === 'v1') {
          const ek = hkdf(sha384, key, nonce.slice(0, 16), TE.encode('paseto-encryption-key'), 32);
          const ak = hkdf(sha384, key, nonce.slice(0, 16), TE.encode('paseto-auth-key-for-aead'), 32);
          const t2 = hmac(sha384, ak, pae([hb, nonce, cbytes, foot]));
          if (!ctEq(t2, tagb)) throw new Error('MAC mismatch (wrong key or tampered token)');
          pt = ctr(ek, nonce.slice(16)).decrypt(cbytes);
        } else {
          pt = xchacha20poly1305(key, nonce, pae([hb, nonce, foot])).decrypt(cbytes);
        }
        const cn = claimsTree(res, pt, 0);
        cn.key = 'decrypted message';
        delete cn.raw;
        (function strip(n) { delete n.raw; for (const c of n.children || []) strip(c); })(cn);
        res.tree.children.push(node('decryption', 'result', 'OK', { note: pt.length + ' bytes', children: [cn] }));
        res.embedded.push({ label: 'decrypted PASETO message', text: utf8(pt), hint: /^\s*\{/.test(utf8(pt)) ? 'json' : 'auto' });
        sum(res, 'Decryption', 'OK');
      }
    } catch (e) {
      const msgE = errMsg(e);
      res.tree.children.push(node(purpose === 'public' ? 'verification' : 'decryption', 'result', 'failed', { flag: 'medium', note: msgE }));
      sum(res, purpose === 'public' ? 'Verification' : 'Decryption', 'failed: ' + msgE);
      if (purpose === 'public' && /invalid/i.test(msgE)) finding(res, 'high', 'Signature does not verify with the supplied key', kind);
    }
  } else sum(res, purpose === 'public' ? 'Verification' : 'Decryption', 'not attempted (no key supplied)');
  return res;
}

const pasetoViewer = {
  id: 'paseto',
  label: 'PASETO',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (/^v[1-4]\.(local|public)\.[A-Za-z0-9_-]{20,}(\.[A-Za-z0-9_-]*)?$/.test(t)) return 0.98;
    return 0;
  },
  parse: safeParse('PASETO', (bytes, text, opts) => parsePaseto(text != null ? text : utf8(bytes), opts)),
};

export const VIEWERS = [jweViewer, jwksViewer, pasetoViewer];

export const PARAMS = {
  viewersJoseKey: { type: 'text', label: 'Decryption key (optional)', description: 'JWK, JWKS, PEM private key, raw key as hex or base64url, or the password for PBES2; empty skips decryption', default: '', placeholder: '{"kty":"oct","k":"..."} or -----BEGIN PRIVATE KEY-----' },
  viewersJoseMaxIterations: { type: 'number', label: 'PBES2 iteration limit', description: 'Refuse to run PBKDF2 when p2c exceeds this value', default: 1000000 },
  viewersJwksToken: { type: 'text', label: 'JWT to match (optional)', description: 'Token whose kid and alg are checked against the key set', default: '' },
  viewersPasetoKey: { type: 'text', label: 'Key (optional)', description: 'Symmetric key (local) or public key (public) as hex, base64url, PASERK or PEM; empty skips the check', default: '' },
  viewersPasetoImplicit: { type: 'string', label: 'Implicit assertion', description: 'v3 / v4 implicit assertion bound into the MAC or signature', default: '' },
};

export const OPS = [
  { id: 'jwe_inspect', name: 'JWE Inspector / Decrypt', category: 'security', func: viewerOp(jweViewer, 'JWE Inspector', (key, maxIt) => ({ key: key || '', maxIterations: maxIt })), params: ['viewersJoseKey', 'viewersJoseMaxIterations'] },
  { id: 'jwks_inspect', name: 'JWKS Inspector', category: 'security', func: viewerOp(jwksViewer, 'JWKS Inspector', (token) => ({ token: token || '' })), params: ['viewersJwksToken'] },
  { id: 'paseto_inspect', name: 'PASETO Inspector', category: 'security', func: viewerOp(pasetoViewer, 'PASETO Inspector', (key, implicit) => ({ key: key || '', implicit: implicit || '' })), params: ['viewersPasetoKey', 'viewersPasetoImplicit'] },
];

export { ctEq, cat, readKeyText, rawBytes };
export const _internal = { isoFromUnix, bytesToB64url };
