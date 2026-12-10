/**
 * Token structure viewers: Fernet, Macaroons (v1 / v2 binary / v2 JSON),
 * framework signed cookies (Django signing, Rails MessageVerifier /
 * MessageEncryptor, Express cookie-signature, Flask / itsdangerous structure),
 * AWS Signature Version 4 (Authorization header and presigned URL), and
 * otpauth:// / otpauth-migration:// provisioning URIs.
 *
 * Verification / decryption only run when the analyst supplies a key; secrets
 * never appear in findings.
 *
 * Exports: VIEWERS, OPS, PARAMS and the parse* functions.
 */

import { cbc, gcm } from '@noble/ciphers/aes.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { b64urlToBytes, bytesToB64url, utf8, utf8Strict, isoFromUnix, toB64, inflateLimited } from './common.js';
import { parseJsonText, sniffString } from './textFormats.js';
import { base32Decode } from '../security/totp.js';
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

function cat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const o = new Uint8Array(n);
  let p = 0;
  for (const a of arrs) { o.set(a, p); p += a.length; }
  return o;
}

function ctEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function rel(seconds) {
  const s = Math.abs(seconds);
  return s < 120 ? Math.round(s) + ' seconds' : s < 7200 ? Math.round(s / 60) + ' minutes' : s < 172800 ? Math.round(s / 3600) + ' hours' : Math.round(s / 86400) + ' days';
}

function b64any(s) {
  // standard or URL-safe base64, padding optional
  const t = String(s).replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(t)) return null;
  return b64urlToBytes(trimEndSet(t, '='));
}

function keyBytes(text) {
  if (text instanceof Uint8Array) return text; // read per Root key format
  const t = String(text || '');
  return TE.encode(t);
}

function jsonOrText(bytes, label, res) {
  const t = utf8Strict(bytes);
  if (t == null) {
    if (bytes[0] === 0x04 && bytes[1] === 0x08) { res.embedded.push({ label: label + ' (Ruby Marshal)', bytes, hint: 'ruby-marshal' }); return node(label, 'bytes', toHex(bytes), { note: 'Ruby Marshal data (' + bytes.length + ' bytes)' }); }
    if (bytes[0] === 0x80) { res.embedded.push({ label: label + ' (pickle)', bytes, hint: 'pickle' }); return node(label, 'bytes', toHex(bytes), { note: 'Python pickle (' + bytes.length + ' bytes)' }); }
    res.embedded.push({ label, bytes, hint: 'auto' });
    return node(label, 'bytes', toHex(bytes), { note: bytes.length + ' bytes, binary' });
  }
  try {
    const p = parseJsonText(t);
    if (p.docs.length === 1 && (p.docs[0].type === 'object' || p.docs[0].type === 'array')) {
      const d = p.docs[0];
      (function strip(n) { delete n.raw; delete n.keyRaw; for (const c of n.children || []) strip(c); })(d);
      d.key = label;
      d.note = 'JSON';
      return d;
    }
  } catch { /* text */ }
  const sn = sniffString(t);
  if (sn.embed) res.embedded.push({ label, text: t, hint: sn.hint });
  return node(label, 'text', t, { note: sn.note });
}

// ---------------------------------------------------------------------------
// Fernet
// ---------------------------------------------------------------------------
export function parseFernet(text, opts = {}) {
  const res = result('Fernet token');
  const isBytes = text instanceof Uint8Array;
  const raw = isBytes ? '' : String(text);
  const t = raw.trim();
  const lead = raw.indexOf(t.slice(0, 1));
  const b = isBytes ? text : b64any(t);
  if (!b) { res.warnings.push('Not base64url text; a Fernet token is base64url of 0x80 | timestamp | IV | ciphertext | HMAC.'); return res; }
  const R = isBytes ? (a, l) => rng(a, Math.max(0, Math.min(l, b.length - a))) : (a, l) => { const s = lead + Math.floor(a / 3) * 4; return rng(s, Math.min(t.length, lead + Math.ceil((a + l) / 3) * 4) - s); };
  const kids = [];
  kids.push(node('version', 'byte', '0x' + (b[0] || 0).toString(16).padStart(2, '0'), { raw: R(0, 1), note: b[0] === 0x80 ? 'Fernet 0x80' : 'unexpected (Fernet uses 0x80)', flag: b[0] === 0x80 ? undefined : 'high' }));
  if (b.length < 9) { res.warnings.push('Token truncated: ' + b.length + ' bytes, the header alone is 9.'); res.tree.children = kids; return res; }
  let ts = 0;
  for (let i = 1; i < 9; i++) ts = ts * 256 + b[i];
  const now = opts.now !== undefined ? opts.now : Date.now() / 1000;
  kids.push(node('timestamp', 'uint64', String(ts), { raw: R(1, 8), note: isoFromUnix(ts) + (ts > now + 60 ? ' (in the future)' : ' (' + rel(now - ts) + ' ago)') }));
  if (b.length < 57) res.warnings.push('Token truncated: ' + b.length + ' bytes, minimum is 57 (header + IV + HMAC).');
  const iv = b.slice(9, 25);
  kids.push(node('IV', 'bytes', toHex(iv), { raw: R(9, iv.length), note: iv.length + ' bytes' }));
  const ct = b.slice(25, Math.max(25, b.length - 32));
  const mac = b.slice(Math.max(25, b.length - 32));
  kids.push(node('ciphertext', 'bytes', toHex(ct), { raw: R(25, ct.length), note: ct.length + ' bytes (AES-128-CBC, plaintext ' + Math.max(0, ct.length - 16) + '-' + Math.max(0, ct.length - 1) + ' bytes)' }));
  kids.push(node('HMAC-SHA256', 'bytes', toHex(mac), { raw: R(b.length - mac.length, mac.length), note: mac.length + ' bytes' }));
  if (ct.length % 16) finding(res, 'medium', 'Ciphertext is not a multiple of 16 bytes', ct.length + ' bytes; the token is malformed or truncated.');
  if (ts > now + 60) finding(res, 'low', 'Timestamp in the future', isoFromUnix(ts));
  res.tree.children = kids;
  res.ok = b[0] === 0x80 && b.length >= 57;
  res.format = 'Fernet token';
  sum(res, 'Created', isoFromUnix(ts));
  sum(res, 'Plaintext size', ct.length ? (ct.length - 16) + ' to ' + (ct.length - 1) + ' bytes' : '0');
  if (opts.key) {
    const k = b64any(String(opts.key).trim());
    if (!k || k.length !== 32) { sum(res, 'Verification', 'failed: key must be 32 bytes of base64url (got ' + (k ? k.length : 0) + ')'); return res; }
    const calc = hmac(sha256, k.slice(0, 16), b.slice(0, b.length - 32));
    if (!ctEq(calc, mac)) {
      sum(res, 'Verification', 'HMAC mismatch');
      finding(res, 'high', 'HMAC does not verify with the supplied key', 'Wrong key or tampered token.');
      kids.push(node('verification', 'result', 'HMAC mismatch', { flag: 'high' }));
      return res;
    }
    try {
      const pt = cbc(k.slice(16), iv).decrypt(ct);
      kids.push(node('verification', 'result', 'HMAC valid', { children: [jsonOrText(pt, 'plaintext', res)] }));
      if (!res.embedded.some((e) => e.label === 'plaintext')) res.embedded.push({ label: 'Fernet plaintext', bytes: pt, hint: 'auto' });
      sum(res, 'Verification', 'HMAC valid, decrypted ' + pt.length + ' bytes');
      if (opts.ttl && now - ts > Number(opts.ttl)) finding(res, 'medium', 'Token older than the TTL', rel(now - ts) + ' old, TTL ' + opts.ttl + ' seconds.');
    } catch (e) { sum(res, 'Verification', 'HMAC valid but decryption failed (' + e.message + ')'); }
  } else sum(res, 'Verification', 'not attempted (no key supplied)');
  return res;
}

const fernetViewer = {
  id: 'fernet',
  label: 'Fernet token',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (!/^gAAAAA[A-Za-z0-9_-]{60,}={0,2}$/.test(t)) return 0;
    const b = b64any(t);
    return b && b[0] === 0x80 && b.length >= 73 && (b.length - 57) % 16 === 0 ? 0.97 : 0.5;
  },
  parse: safeParse('Fernet token', (bytes, text, opts) => parseFernet(text != null ? text : bytes, opts)),
};

// ---------------------------------------------------------------------------
// Macaroons
// ---------------------------------------------------------------------------
function readVarint(b, p) {
  let v = 0, s = 0;
  for (let i = 0; i < 10; i++) {
    if (p >= b.length) return null;
    const c = b[p++];
    v += (c & 0x7f) * Math.pow(2, s);
    if (!(c & 0x80)) return { v, p };
    s += 7;
  }
  return null;
}

function macaroonV1(b) {
  const fields = [];
  let p = 0;
  const warnings = [];
  while (p < b.length) {
    if (p + 4 > b.length) { warnings.push('Truncated packet header at byte ' + p + '.'); break; }
    const hx = String.fromCharCode(b[p], b[p + 1], b[p + 2], b[p + 3]);
    if (!/^[0-9a-fA-F]{4}$/.test(hx)) { warnings.push('Bad packet length "' + hx + '" at byte ' + p + '.'); break; }
    const len = parseInt(hx, 16);
    if (len < 5 || p + len > b.length) { warnings.push('Packet at byte ' + p + ' declares ' + len + ' bytes; ' + (b.length - p) + ' remain.'); break; }
    const body = b.subarray(p + 4, p + len);
    const sp = body.indexOf(0x20);
    if (sp < 0 || body[body.length - 1] !== 0x0a) { warnings.push('Packet at byte ' + p + ' lacks "key value\\n" layout.'); break; }
    fields.push({ key: utf8(body.subarray(0, sp)), value: body.subarray(sp + 1, body.length - 1), offset: p, length: len });
    p += len;
  }
  return { fields, warnings };
}

const V2_TYPES = { 0: 'EOS', 1: 'location', 2: 'identifier', 4: 'vid', 6: 'signature' };

function macaroonV2(b) {
  const warnings = [];
  const sections = [];
  let cur = [];
  let p = 1;
  let sig = null;
  while (p < b.length) {
    const st = p;
    const t = readVarint(b, p);
    if (!t) { warnings.push('Truncated field type at byte ' + p + '.'); break; }
    p = t.p;
    if (t.v === 0) { sections.push(cur); cur = []; continue; }
    const l = readVarint(b, p);
    if (!l) { warnings.push('Truncated field length at byte ' + p + '.'); break; }
    p = l.p;
    if (p + l.v > b.length) { warnings.push('Field at byte ' + st + ' declares ' + l.v + ' bytes; ' + (b.length - p) + ' remain.'); break; }
    const f = { type: t.v, key: V2_TYPES[t.v] || 'type ' + t.v, value: b.subarray(p, p + l.v), offset: st, length: p + l.v - st };
    p += l.v;
    if (t.v === 6) sig = f; else cur.push(f);
  }
  if (cur.length) sections.push(cur);
  return { sections, sig, warnings };
}

function macSig(rootKey, identifier, caveats) {
  let sig = hmac(sha256, hmac(sha256, TE.encode('macaroons-key-generator'), rootKey), identifier);
  for (const c of caveats) {
    if (c.vid) sig = hmac(sha256, sig, cat(hmac(sha256, sig, c.vid), hmac(sha256, sig, c.cid)));
    else sig = hmac(sha256, sig, c.cid);
  }
  return sig;
}

function valNode(key, v, raw) {
  const t = utf8Strict(v);
  const printable = t != null && !/[\u0000-\u0008\u000e-\u001f]/.test(t);
  return node(key, printable ? 'string' : 'bytes', printable ? t : toHex(v), { raw, note: printable ? '' : v.length + ' bytes binary' });
}

export function parseMacaroon(bytes, text, opts = {}) {
  const res = result('Macaroon');
  let b = bytes;
  let identifier = null, sig = null, location = null;
  const caveats = [];
  const t = text != null ? text.trim() : '';
  if (t[0] === '{' || t[0] === '[') {
    let j;
    try { j = JSON.parse(t); } catch (e) { res.warnings.push('Invalid JSON: ' + e.message); return res; }
    if (Array.isArray(j)) { res.warnings.push('A JSON array of macaroons (bundle); showing the first.'); j = j[0] || {}; }
    const dec = (o, k) => (o[k + '64'] !== undefined ? b64any(o[k + '64']) : o[k] !== undefined ? TE.encode(String(o[k])) : null);
    res.format = 'Macaroon v' + (j.v || (j.i !== undefined || j.i64 !== undefined || j.s64 !== undefined ? 2 : 1)) + ' (JSON)';
    location = dec(j, 'l') || (j.location !== undefined ? TE.encode(j.location) : null);
    identifier = dec(j, 'i') || (j.identifier !== undefined ? TE.encode(j.identifier) : null);
    sig = dec(j, 's') || (j.signature !== undefined ? (/^[0-9a-f]{64}$/.test(j.signature) ? Uint8Array.from(j.signature.match(/../g).map((h) => parseInt(h, 16))) : null) : null);
    for (const c of j.c || j.caveats || []) caveats.push({ cid: dec(c, 'i') || (c.cid !== undefined ? TE.encode(c.cid) : new Uint8Array(0)), vid: dec(c, 'v') || (c.vid ? b64any(c.vid) : null), cl: dec(c, 'l') || (c.cl ? TE.encode(c.cl) : null) });
    const kids = [];
    if (location) kids.push(valNode('location', location));
    if (identifier) kids.push(valNode('identifier', identifier));
    caveats.forEach((c, i) => kids.push(node('caveat ' + (i + 1), c.vid ? 'third-party caveat' : 'first-party caveat', undefined, { children: [valNode('cid', c.cid), ...(c.vid ? [node('vid', 'bytes', toHex(c.vid), { note: c.vid.length + ' bytes (encrypted verification key)' })] : []), ...(c.cl ? [valNode('location', c.cl)] : [])] })));
    if (sig) kids.push(node('signature', 'bytes', toHex(sig), { note: sig.length + ' bytes HMAC-SHA256 chain' }));
    res.tree.children = kids;
  } else if (b && b[0] === 0x02) {
    const m = macaroonV2(b);
    res.warnings.push(...m.warnings);
    res.format = 'Macaroon v2 (binary)';
    const kids = [node('version', 'byte', '2', { raw: rng(0, 1) })];
    m.sections.forEach((sec, si) => {
      if (si === 0) {
        for (const f of sec) {
          kids.push(valNode(f.key, f.value, rng(f.offset, f.length)));
          if (f.type === 1) location = f.value;
          if (f.type === 2) identifier = f.value;
        }
      } else if (sec.length) {
        const c = { cid: new Uint8Array(0), vid: null, cl: null };
        const ck = [];
        for (const f of sec) {
          if (f.type === 2) c.cid = f.value;
          else if (f.type === 4) c.vid = f.value;
          else if (f.type === 1) c.cl = f.value;
          ck.push(f.type === 4 ? node('vid', 'bytes', toHex(f.value), { raw: rng(f.offset, f.length), note: f.value.length + ' bytes (encrypted verification key)' }) : valNode(f.type === 2 ? 'cid' : f.key, f.value, rng(f.offset, f.length)));
        }
        caveats.push(c);
        kids.push(node('caveat ' + caveats.length, c.vid ? 'third-party caveat' : 'first-party caveat', undefined, { children: ck }));
      }
    });
    if (m.sig) { sig = m.sig.value; kids.push(node('signature', 'bytes', toHex(sig), { raw: rng(m.sig.offset, m.sig.length), note: sig.length + ' bytes HMAC-SHA256 chain' })); }
    else res.warnings.push('No signature field.');
    res.tree.children = kids;
  } else {
    const m = macaroonV1(b);
    res.warnings.push(...m.warnings);
    res.format = 'Macaroon v1';
    const kids = [];
    let cur = null;
    for (const f of m.fields) {
      const r = rng(f.offset, f.length);
      if (f.key === 'location') { location = f.value; kids.push(valNode('location', f.value, r)); }
      else if (f.key === 'identifier') { identifier = f.value; kids.push(valNode('identifier', f.value, r)); }
      else if (f.key === 'cid') { cur = { cid: f.value, vid: null, cl: null, node: node('caveat ' + (caveats.length + 1), 'first-party caveat', undefined, { children: [valNode('cid', f.value, r)] }) }; caveats.push(cur); kids.push(cur.node); }
      else if (f.key === 'vid' && cur) { cur.vid = f.value; cur.node.type = 'third-party caveat'; cur.node.children.push(node('vid', 'bytes', toHex(f.value), { raw: r, note: f.value.length + ' bytes (encrypted verification key)' })); }
      else if (f.key === 'cl' && cur) { cur.cl = f.value; cur.node.children.push(valNode('location', f.value, r)); }
      else if (f.key === 'signature') { sig = f.value; kids.push(node('signature', 'bytes', toHex(f.value), { raw: r, note: f.value.length + ' bytes HMAC-SHA256 chain' })); }
      else kids.push(valNode(f.key, f.value, r));
    }
    res.tree.children = kids;
  }
  res.ok = !!identifier;
  if (!identifier) res.warnings.push('No identifier found: not a complete macaroon.');
  if (location) sum(res, 'Location', utf8(location));
  if (identifier) sum(res, 'Identifier', utf8Strict(identifier) != null ? utf8(identifier) : toHex(identifier));
  sum(res, 'Caveats', caveats.length + (caveats.some((c) => c.vid) ? ' (' + caveats.filter((c) => c.vid).length + ' third-party)' : ''));
  if (!caveats.length && identifier) finding(res, 'medium', 'Macaroon without caveats', 'Unrestricted bearer credential: anyone holding it has the full authority of the identifier.');
  for (const c of caveats) {
    const s = utf8(c.cid);
    const tm = /^time\s*(<|before)\s*(.+)$/i.exec(s);
    if (tm) { const d = Date.parse(tm[2]); if (isFinite(d) && d < Date.now()) finding(res, 'info', 'Time caveat already passed', s); }
  }
  if (caveats.some((c) => c.vid)) finding(res, 'info', 'Third-party caveat', 'Needs a discharge macaroon from ' + caveats.filter((c) => c.vid).map((c) => (c.cl ? utf8(c.cl) : 'an unnamed location')).join(', ') + '.');
  if (opts.key && identifier && sig) {
    const calc = macSig(keyBytes(opts.key), identifier, caveats);
    const ok = ctEq(calc, sig);
    res.tree.children.push(node('verification', 'result', ok ? 'signature valid' : 'signature mismatch', { flag: ok ? undefined : 'high', note: 'HMAC chain recomputed from the supplied root key' }));
    sum(res, 'Verification', ok ? 'signature valid' : 'signature mismatch');
    if (!ok) finding(res, 'high', 'Signature does not match the supplied root key', 'Wrong key or the macaroon was modified.');
  } else if (opts.key) sum(res, 'Verification', 'not possible (identifier or signature missing)');
  return res;
}

const macaroonViewer = {
  id: 'macaroon',
  label: 'Macaroon',
  group: 'Tokens',
  detect(bytes, text) {
    if (text != null) {
      const t = text.trim();
      if (/^\{[\s\S]*"(i|i64|identifier)"\s*:[\s\S]*"(s64|signature|s)"\s*:/.test(t) && /"v"\s*:\s*2|"caveats"|"c"\s*:/.test(t)) return 0.9;
      if (/^[0-9a-f]{4}(location|identifier) /.test(t)) return 0.95;
    }
    if (bytes && bytes.length > 6) {
      if (/^[0-9a-f]{4}(location|identifier) $/.test(utf8(bytes.subarray(0, 4 + 11)).replace(/^([0-9a-f]{4}(location|identifier) ).*/s, '$1'))) return 0.95;
      if (bytes[0] === 2 && (bytes[1] === 1 || bytes[1] === 2) && bytes[2] < 0x80 && bytes.length > 3 + bytes[2]) {
        const m = macaroonV2(bytes);
        if (m.sig && m.sig.value.length === 32 && !m.warnings.length) return 0.9;
      }
    }
    return 0;
  },
  parse: safeParse('Macaroon', (bytes, text, opts) => parseMacaroon(bytes, text, opts)),
};

// ---------------------------------------------------------------------------
// Signed cookies
// ---------------------------------------------------------------------------
const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
function b62decode(s) { let n = 0; for (const c of s) { const i = B62.indexOf(c); if (i < 0) return NaN; n = n * 62 + i; } return n; }

function djangoSig(value, secret, salt, hash) {
  const key = hash(TE.encode(salt + 'signer' + secret));
  return bytesToB64url(hmac(hash, key, TE.encode(value)));
}

function railsKey(secret, salt, len, hash) {
  return pbkdf2(hash, TE.encode(secret), TE.encode(salt), { c: 1000, dkLen: len });
}

function splitCookieInput(t) {
  let s = t.trim();
  let name = '';
  const m = /^(?:Set-)?Cookie:\s*/i.exec(s);
  if (m) s = s.slice(m[0].length);
  const eq = /^([A-Za-z0-9_.!#$&'*+^`|~-]{1,128})=(.+)$/s.exec(s);
  if (eq && !/^(s:|s%3A)/.test(s) && !/^[A-Za-z0-9+/]+={1,2}(--|$)/.test(s)) { name = eq[1]; s = eq[2]; }
  s = s.split(';')[0].trim();
  if (/^".*"$/.test(s)) s = s.slice(1, -1);
  return { name, value: s, offset: t.indexOf(s) };
}

/** Rails 5.2+ AES-256-GCM cookie: base64(data)--base64(iv, 12 bytes)--base64(tag, 16 bytes). */
function railsGcmShape(d) {
  const p = d.split('--');
  if (p.length !== 3 || !p[0]) return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(p[0]) || !/^[A-Za-z0-9+/]{16}$/.test(p[1]) || !/^[A-Za-z0-9+/]{22}==$/.test(p[2])) return false;
  const iv = b64urlToBytes(p[1]), tag = b64urlToBytes(p[2]), data = b64urlToBytes(p[0]);
  return !!(iv && iv.length === 12 && tag && tag.length === 16 && data && data.length > 0);
}

function detectFramework(v) {
  const d = (() => { try { return decodeURIComponent(v); } catch { return v; } })();
  if (/^s:[^.]*\.[A-Za-z0-9+/]{43}$/.test(d)) return 'express';
  if (railsGcmShape(d)) return 'rails-gcm';
  if (/^[A-Za-z0-9+/=_-]+--[0-9a-f]{40}$|^[A-Za-z0-9+/=_-]+--[0-9a-f]{64}$/.test(d)) return 'rails';
  if (/^\.?[A-Za-z0-9_-]+:[0-9A-Za-z]{5,8}:[A-Za-z0-9_-]{27,86}$/.test(d)) return 'django';
  if (/^\.?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{4,8}\.[A-Za-z0-9_-]{27,86}$/.test(d)) return 'flask';
  // Django Signer without timestamp: value:signature, signature = base64url HMAC (27 chars SHA-1, 43 SHA-256, 86 SHA-512)
  { const m = /^[^:]+:([A-Za-z0-9_-]{27}|[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{86})$/.exec(d); if (m && !/^[0-9a-fA-F]+$/.test(m[1])) return 'django-nots'; }
  return '';
}

export function parseSignedCookie(text, opts = {}) {
  const res = result('Signed cookie');
  const raw = String(text);
  const { name, value, offset } = splitCookieInput(raw);
  const fwSel = opts.framework && opts.framework !== 'auto' ? opts.framework : '';
  let v = value;
  let urlDecoded = false;
  if (/%[0-9A-Fa-f]{2}/.test(v)) { try { v = decodeURIComponent(v); urlDecoded = true; } catch { /* keep */ } }
  let fw = fwSel || detectFramework(value);
  if (fw === 'rails' && railsGcmShape(v)) fw = 'rails-gcm';
  if (!fw) { res.warnings.push('Not a recognised signed cookie: expected Django (value:ts:sig), Rails (data--digest or data--iv--tag), Express (s:value.sig) or Flask (payload.ts.sig).'); return res; }
  const kids = [];
  if (name) kids.push(node('cookie name', 'string', name, { raw: rng(raw.indexOf(name), name.length) }));
  const R = (a, l) => (urlDecoded ? undefined : rng(offset + a, l));
  const secret = opts.secret || '';
  if (fw === 'django' || fw === 'django-nots') {
    res.format = 'Django signed value' + (fw === 'django' ? ' (TimestampSigner)' : ' (Signer, no timestamp)');
    const parts = v.split(':');
    const sigP = parts[parts.length - 1];
    const tsP = fw === 'django' ? parts[parts.length - 2] : null;
    const valP = parts.slice(0, fw === 'django' ? -2 : -1).join(':');
    let compressed = valP.startsWith('.');
    const body = compressed ? valP.slice(1) : valP;
    const vn = node('value', 'string', valP, { raw: R(0, valP.length), note: compressed ? 'zlib-compressed base64 JSON (leading ".")' : 'base64 JSON (signing.dumps) or plain value' });
    let data = b64any(body);
    if (data && compressed) { const r = inflateLimited(data, 'zlib', opts.budget, 'Django zlib payload'); if (r.error && !r.bytes.length) { res.warnings.push('Leading "." but zlib inflate failed: ' + r.error); data = null; } else data = r.bytes; }
    if (data && utf8Strict(data) != null) vn.children = [jsonOrText(data, 'decoded', res)];
    kids.push(vn);
    let ts = null;
    if (tsP != null) {
      ts = b62decode(tsP);
      kids.push(node('timestamp', 'base62', tsP, { raw: R(valP.length + 1, tsP.length), note: isFinite(ts) ? isoFromUnix(ts) + ' (' + rel(Date.now() / 1000 - ts) + ' ago)' : 'not base62' }));
      sum(res, 'Signed at', isFinite(ts) ? isoFromUnix(ts) : '?');
    }
    const sigBytes = b64any(sigP);
    kids.push(node('signature', 'base64url', sigP, { raw: R(v.length - sigP.length, sigP.length), note: (sigBytes ? sigBytes.length + ' bytes, ' : '') + (sigP.length === 43 ? 'HMAC-SHA256 (Django 3.1+)' : sigP.length === 27 ? 'HMAC-SHA1 (Django < 3.1 or legacy)' : sigP.length === 86 ? 'HMAC-SHA512' : 'unexpected length') }));
    if (sigP.length === 27) finding(res, 'low', 'Legacy SHA-1 signature', 'Django switched signing to SHA-256 in 3.1.');
    if (secret) {
      const salts = opts.salt ? [opts.salt] : ['django.core.signing', 'django.contrib.sessions.backends.signed_cookies'];
      const signed = v.slice(0, v.length - sigP.length - 1);
      let hit = null;
      for (const salt of salts) for (const [hn, h] of [['sha256', sha256], ['sha1', sha1], ['sha512', sha512]]) if (!hit && djangoSig(signed, secret, salt, h) === sigP) hit = { salt, hn };
      kids.push(node('verification', 'result', hit ? 'signature valid' : 'signature mismatch', { flag: hit ? undefined : 'high', note: hit ? 'HMAC-' + hit.hn.toUpperCase() + ', salt ' + hit.salt : 'tried salts ' + salts.join(', ') + ' with SHA-256 / SHA-1 / SHA-512' }));
      sum(res, 'Verification', hit ? 'valid (salt ' + hit.salt + ')' : 'mismatch');
    }
  } else if (fw === 'flask') {
    res.format = 'Flask / itsdangerous signed session';
    const parts = v.split('.');
    const compressed = parts[0] === '';
    const p = compressed ? parts.slice(1) : parts;
    const payload = p[0], tsP = p[1], sigP = p[2];
    let data = b64any(payload);
    if (data && compressed) { const r = inflateLimited(data, 'zlib', opts.budget, 'Flask zlib payload'); if (r.error && !r.bytes.length) res.warnings.push('zlib inflate failed: ' + r.error); else data = r.bytes; }
    const vn = node('payload', 'base64url', (compressed ? '.' : '') + payload, { raw: R(0, payload.length + (compressed ? 1 : 0)), note: compressed ? 'zlib-compressed JSON' : 'JSON' });
    if (data) vn.children = [jsonOrText(data, 'decoded', res)];
    kids.push(vn);
    const tb = b64any(tsP || '');
    let ts = 0;
    if (tb) for (const x of tb) ts = ts * 256 + x;
    kids.push(node('timestamp', 'base64url', tsP, { raw: R(v.indexOf('.' + tsP + '.') + 1, (tsP || '').length), note: tb ? isoFromUnix(ts) : 'invalid' }));
    kids.push(node('signature', 'base64url', sigP, { raw: R(v.length - (sigP || '').length, (sigP || '').length), note: 'HMAC-SHA1 (itsdangerous default); verify with Flask Session Sign/Verify' }));
    sum(res, 'Signed at', tb ? isoFromUnix(ts) : '?');
    if (secret) res.warnings.push('Flask signature checking is done by the Flask Session Sign/Verify operation.');
  } else if (fw === 'express') {
    res.format = 'Express cookie-signature';
    const body = v.slice(2);
    const dot = body.lastIndexOf('.');
    const val = body.slice(0, dot), sigP = body.slice(dot + 1);
    kids.push(node('prefix', 'string', 's:', { raw: R(0, 2), note: 'signed cookie marker' }));
    const vn = node('value', 'string', val, { raw: R(2, val.length) });
    if (/^j:/.test(val)) { vn.note = 'JSON cookie (j: prefix)'; vn.children = [jsonOrText(TE.encode(val.slice(2)), 'decoded', res)]; }
    else vn.note = 'session id or plain value';
    kids.push(vn);
    kids.push(node('signature', 'base64', sigP, { raw: R(2 + dot + 1, sigP.length), note: 'HMAC-SHA256, base64 without padding' }));
    if (secret) {
      const secrets = String(secret).split(/\r?\n/).filter(Boolean);
      const ok = secrets.findIndex((s) => toB64(hmac(sha256, TE.encode(s), TE.encode(val))).replace(/=+$/, '') === sigP);
      kids.push(node('verification', 'result', ok >= 0 ? 'signature valid' : 'signature mismatch', { flag: ok >= 0 ? undefined : 'high', note: secrets.length > 1 ? 'secret ' + (ok + 1) + ' of ' + secrets.length : '' }));
      sum(res, 'Verification', ok >= 0 ? 'valid' : 'mismatch');
    }
  } else if (fw === 'rails') {
    res.format = 'Rails signed cookie (MessageVerifier)';
    const i = v.lastIndexOf('--');
    const data = v.slice(0, i), dig = v.slice(i + 2);
    const db = b64any(data);
    const vn = node('data', 'base64', data, { raw: R(0, data.length) });
    if (db) {
      const inner = jsonOrText(db, 'decoded', res);
      vn.children = [inner];
      const j = utf8Strict(db);
      if (j && /"_rails"/.test(j)) {
        try {
          const env = JSON.parse(j)._rails;
          const msg = b64any(env.message || '');
          if (msg) vn.children.push(jsonOrText(msg, '_rails.message', res));
          if (env.exp) sum(res, 'Expires', env.exp + (Date.parse(env.exp) < Date.now() ? ' (expired)' : ''));
          if (env.pur) sum(res, 'Purpose', env.pur);
        } catch { /* ignore */ }
      }
      if (db[0] === 0x04 && db[1] === 0x08) finding(res, 'medium', 'Ruby Marshal serialised cookie', 'Older Rails cookie serializer; deserialising untrusted Marshal data is dangerous if the secret leaks.');
    }
    kids.push(vn);
    kids.push(node('digest', 'hex', dig, { raw: R(i + 2, dig.length), note: dig.length === 40 ? 'HMAC-SHA1' : 'HMAC-SHA256' }));
    if (secret) {
      const h = dig.length === 40 ? sha1 : sha256;
      let hit = null;
      for (const [dn, dh] of [['SHA1', sha1], ['SHA256', sha256]]) {
        if (hit) break;
        const key = railsKey(secret, opts.salt || 'signed cookie', 64, dh);
        if (toHex(hmac(h, key, TE.encode(data))) === dig) hit = dn;
      }
      if (!hit && toHex(hmac(h, TE.encode(secret), TE.encode(data))) === dig) hit = 'raw secret (no key derivation)';
      kids.push(node('verification', 'result', hit ? 'digest valid' : 'digest mismatch', { flag: hit ? undefined : 'high', note: hit ? 'key derivation PBKDF2-' + hit : 'tried PBKDF2-SHA1 / PBKDF2-SHA256 with salt "' + (opts.salt || 'signed cookie') + '"' }));
      sum(res, 'Verification', hit ? 'valid' : 'mismatch');
    }
  } else if (fw === 'rails-gcm') {
    res.format = 'Rails encrypted cookie (AES-256-GCM)';
    const [c64, iv64, tag64] = v.split('--');
    const ct = b64any(c64), iv = b64any(iv64), tag = b64any(tag64);
    let o = 0;
    kids.push(node('ciphertext', 'base64', c64, { raw: R(o, c64.length), note: ct ? ct.length + ' bytes' : 'invalid base64' })); o += c64.length + 2;
    kids.push(node('IV', 'base64', iv64, { raw: R(o, iv64.length), note: iv ? iv.length + ' bytes' : 'invalid base64' })); o += iv64.length + 2;
    kids.push(node('auth tag', 'base64', tag64, { raw: R(o, tag64.length), note: tag ? tag.length + ' bytes' : 'invalid base64' }));
    if (iv && iv.length !== 12) finding(res, 'low', 'Unusual IV length', iv.length + ' bytes (Rails uses 12).');
    if (secret && ct && iv && tag) {
      let pt = null, which = '';
      for (const [dn, dh] of [['SHA256', sha256], ['SHA1', sha1]]) {
        if (pt) break;
        const key = railsKey(secret, opts.salt || 'authenticated encrypted cookie', 32, dh);
        try { pt = gcm(key, iv).decrypt(cat(ct, tag)); which = dn; } catch { /* next */ }
      }
      if (pt) {
        const dn = node('decryption', 'result', 'OK', { note: 'key PBKDF2-' + which + ' of secret_key_base', children: [jsonOrText(pt, 'plaintext', res)] });
        const j = utf8Strict(pt);
        if (j && /"_rails"/.test(j)) {
          try { const env = JSON.parse(j)._rails; const msg = b64any(env.message || ''); if (msg) dn.children.push(jsonOrText(msg, '_rails.message', res)); if (env.pur) sum(res, 'Purpose', env.pur); if (env.exp) sum(res, 'Expires', env.exp); } catch { /* ignore */ }
        }
        kids.push(dn);
        sum(res, 'Decryption', 'OK');
      } else { kids.push(node('decryption', 'result', 'failed', { flag: 'medium', note: 'tag check failed with PBKDF2-SHA256 and PBKDF2-SHA1 keys (salt "' + (opts.salt || 'authenticated encrypted cookie') + '")' })); sum(res, 'Decryption', 'failed'); }
    }
  }
  res.tree.children = kids;
  res.ok = true;
  sum(res, 'Framework', res.format);
  if (!secret) sum(res, 'Verification', 'not attempted (no secret supplied)');
  return res;
}

const signedCookieViewer = {
  id: 'signed-cookie',
  label: 'Framework signed cookie',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    if (text.length > 16384) return 0;
    const t = text.trim();
    if (/\s/.test(t.replace(/^(Set-)?Cookie:\s*/i, ''))) return 0;
    const { value } = splitCookieInput(t);
    const fw = detectFramework(value);
    if (fw === 'express' || fw === 'rails' || fw === 'rails-gcm') return 0.9;
    if (fw === 'django' || fw === 'flask') return 0.85;
    if (fw === 'django-nots') return 0.4;
    return 0;
  },
  parse: safeParse('Signed cookie', (bytes, text, opts) => parseSignedCookie(text != null ? text : utf8(bytes), opts)),
};

// ---------------------------------------------------------------------------
// AWS Signature Version 4
// ---------------------------------------------------------------------------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** Account id encoded in newer access key ids (public research; heuristic). */
export function awsAccountFromKeyId(akid) {
  if (!/^(AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|AIPA|APKA|ABIA|ACCA)[A-Z2-7]{16}$/.test(akid)) return null;
  const s = akid.slice(4);
  let bits = 0n;
  for (const c of s) bits = (bits << 5n) | BigInt(B32.indexOf(c));
  const n = bits >> 32n; // first 48 bits of the 80-bit value
  const acct = (n & 0x7fffffffff80n) >> 7n;
  return acct.toString().padStart(12, '0');
}

const AKID_PREFIX = { AKIA: 'long-term access key (IAM user)', ASIA: 'temporary STS credentials', AIDA: 'IAM user id', AROA: 'IAM role id', ABIA: 'STS bearer token', ACCA: 'context-specific credential' };

function amzDate(s) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(s || '');
  return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : NaN;
}

export function sigv4Sign(secret, date8, region, service, stringToSign) {
  let k = hmac(sha256, TE.encode('AWS4' + secret), TE.encode(date8));
  k = hmac(sha256, k, TE.encode(region));
  k = hmac(sha256, k, TE.encode(service));
  k = hmac(sha256, k, TE.encode('aws4_request'));
  return toHex(hmac(sha256, k, TE.encode(stringToSign)));
}

export function parseSigv4(text, opts = {}) {
  const res = result('AWS Signature V4');
  const raw = String(text);
  const t = raw.trim();
  const now = opts.now !== undefined ? opts.now : Date.now();
  let alg, cred, signedHeaders, sig, amz = '', expires = null, token = null, presigned = false;
  const pos = (s) => (s ? raw.indexOf(s) : -1);
  const R = (s) => { const p = pos(s); return p >= 0 ? rng(p, s.length) : undefined; };
  const am = /(AWS4-HMAC-SHA256|AWS4-ECDSA-P256-SHA256)\s+(.*)$/s.exec(t);
  if (am && !/X-Amz-Algorithm=/i.test(t)) {
    alg = am[1];
    const kv = {};
    for (const part of am[2].split(/\r?\n/)[0].split(/,\s*/)) { const e = part.indexOf('='); if (e > 0) kv[part.slice(0, e).trim()] = part.slice(e + 1).trim(); }
    cred = kv.Credential; signedHeaders = kv.SignedHeaders; sig = kv.Signature;
    const dm = /x-amz-date:\s*(\d{8}T\d{6}Z)/i.exec(t);
    if (dm) amz = dm[1];
    const tm = /x-amz-security-token:\s*(\S+)/i.exec(t);
    if (tm) token = tm[1];
    res.format = 'AWS SigV4 Authorization header' + (alg === 'AWS4-ECDSA-P256-SHA256' ? ' (SigV4a)' : '');
  } else if (/X-Amz-Algorithm=/i.test(t)) {
    presigned = true;
    const q = t.includes('?') ? t.slice(t.indexOf('?') + 1).split('#')[0] : t;
    const p = {};
    for (const part of q.split('&')) { const e = part.indexOf('='); if (e > 0) { let v = part.slice(e + 1); try { v = decodeURIComponent(v.replace(/\+/g, ' ')); } catch { /* keep */ } p[part.slice(0, e)] = { v, raw: part.slice(e + 1) }; } }
    const g = (k) => { const f = Object.keys(p).find((x) => x.toLowerCase() === k.toLowerCase()); return f ? p[f] : null; };
    alg = (g('X-Amz-Algorithm') || {}).v; cred = (g('X-Amz-Credential') || {}).v; signedHeaders = (g('X-Amz-SignedHeaders') || {}).v; sig = (g('X-Amz-Signature') || {}).v;
    amz = (g('X-Amz-Date') || {}).v || ''; expires = g('X-Amz-Expires') ? Number(g('X-Amz-Expires').v) : null; token = g('X-Amz-Security-Token') ? g('X-Amz-Security-Token').v : null;
    res.format = 'AWS SigV4 presigned URL';
    if (t.includes('?')) { const u = t.slice(0, t.indexOf('?')); res.tree.children.push(node('endpoint', 'url', u, { raw: rng(raw.indexOf(u), u.length) })); }
  } else { res.warnings.push('No AWS4-HMAC-SHA256 Authorization header or X-Amz-Algorithm query parameter found.'); return res; }
  res.ok = !!cred;
  const kids = res.tree.children;
  kids.push(node('algorithm', 'string', alg, { raw: R(alg), note: alg === 'AWS4-HMAC-SHA256' ? 'SigV4, HMAC-SHA256 key chain' : alg === 'AWS4-ECDSA-P256-SHA256' ? 'SigV4a, ECDSA P-256 (multi-region)' : 'unknown' }));
  let scope = null;
  if (cred) {
    const parts = cred.split('/');
    const [akid, date8, region, service, term] = parts;
    scope = { akid, date8, region, service };
    const cn = node('credential', 'string', cred, { raw: R(cred), children: [] });
    const pre = akid ? akid.slice(0, 4) : '';
    const acct = akid ? awsAccountFromKeyId(akid) : null;
    cn.children.push(node('access key id', 'string', akid, { note: [AKID_PREFIX[pre] || 'unrecognised prefix', acct ? 'account ' + acct + ' (decoded from the key id)' : ''].filter(Boolean).join('; ') }));
    cn.children.push(node('date', 'string', date8));
    cn.children.push(node('region', 'string', region, { note: alg === 'AWS4-ECDSA-P256-SHA256' ? 'SigV4a uses a region set header instead' : '' }));
    cn.children.push(node('service', 'string', service));
    cn.children.push(node('terminator', 'string', term, { flag: term === 'aws4_request' ? undefined : 'medium' }));
    if (parts.length !== 5 || term !== 'aws4_request') finding(res, 'medium', 'Malformed credential scope', 'Expected AKID/yyyymmdd/region/service/aws4_request.');
    kids.push(cn);
    sum(res, 'Access key id', akid + (AKID_PREFIX[pre] ? ' (' + AKID_PREFIX[pre] + ')' : ''));
    if (acct) sum(res, 'Account (decoded)', acct);
    sum(res, 'Scope', [date8, region, service].join(' / '));
    if (pre === 'AKIA') finding(res, 'medium', 'Long-term access key in use', 'Signed requests reveal the key id of a permanent IAM user key; prefer temporary credentials.');
  }
  if (signedHeaders) {
    const hs = signedHeaders.split(';');
    kids.push(node('signed headers', 'list', signedHeaders, { raw: R(signedHeaders), children: hs.map((h, i) => node(String(i), 'header', h)) }));
    if (!hs.includes('host')) finding(res, 'medium', 'host is not a signed header', 'SigV4 requires the host header to be signed.');
    if (!presigned && !hs.includes('x-amz-date') && !hs.includes('date')) finding(res, 'low', 'No signed date header', 'Neither x-amz-date nor date is signed.');
    if (scope && scope.service === 's3' && !presigned && !hs.includes('x-amz-content-sha256')) finding(res, 'info', 'x-amz-content-sha256 not signed', 'S3 requests normally sign the payload hash.');
  }
  if (sig) {
    const n = node('signature', 'hex', sig, { raw: R(sig), note: /^[0-9a-f]{64}$/.test(sig) ? '32-byte HMAC-SHA256' : (alg === 'AWS4-ECDSA-P256-SHA256' ? 'DER ECDSA signature' : 'unexpected format') });
    if (alg === 'AWS4-HMAC-SHA256' && !/^[0-9a-f]{64}$/.test(sig)) { n.flag = 'medium'; finding(res, 'medium', 'Malformed signature', 'Expected 64 lowercase hex characters.'); }
    kids.push(n);
  }
  if (amz) {
    const d = amzDate(amz);
    const n = node('x-amz-date', 'string', amz, { raw: R(amz), note: isFinite(d) ? new Date(d).toISOString() : 'not yyyymmddThhmmssZ' });
    kids.push(n);
    if (scope && amz.slice(0, 8) !== scope.date8) finding(res, 'medium', 'Date does not match the credential scope', amz + ' vs ' + scope.date8);
    if (isFinite(d)) {
      sum(res, 'Signed at', new Date(d).toISOString());
      if (presigned && expires != null) {
        const end = d + expires * 1000;
        kids.push(node('X-Amz-Expires', 'integer', String(expires), { note: rel(expires) + '; ' + (end < now ? 'expired ' + rel((now - end) / 1000) + ' ago' : 'valid for another ' + rel((end - now) / 1000)) + ' (' + new Date(end).toISOString() + ')' }));
        sum(res, 'Expires', new Date(end).toISOString() + (end < now ? ' (expired)' : ''));
        if (expires > 604800) finding(res, 'medium', 'X-Amz-Expires above the 7-day maximum', expires + ' seconds.');
        else if (expires > 86400) finding(res, 'low', 'Long-lived presigned URL', rel(expires) + '.');
      } else if (!presigned && Math.abs(now - d) > 15 * 60000) finding(res, 'info', 'Request date outside the 15-minute window', 'AWS rejects it as a live request (' + rel((now - d) / 1000) + ' from now).');
    }
  }
  if (token) {
    kids.push(node('security token', 'string', token.length + ' chars', { note: 'temporary-credential session token' }));
    if (presigned) finding(res, 'medium', 'Session token inside the URL', 'Presigned URLs with X-Amz-Security-Token expose a usable temporary credential to anyone holding the link until it expires.');
  }
  if (opts.secret && opts.canonical && scope && amz) {
    const creq = String(opts.canonical).replace(/\r\n/g, '\n');
    const sts = alg + '\n' + amz + '\n' + [scope.date8, scope.region, scope.service, 'aws4_request'].join('/') + '\n' + toHex(sha256(TE.encode(creq)));
    const calc = sigv4Sign(opts.secret, scope.date8, scope.region, scope.service, sts);
    const ok = calc === sig;
    kids.push(node('recomputed', 'result', ok ? 'signature matches' : 'signature differs', { flag: ok ? undefined : 'high', note: 'canonical request hash ' + toHex(sha256(TE.encode(creq))), children: [node('string to sign', 'text', sts), node('computed signature', 'hex', calc)] }));
    sum(res, 'Recomputed signature', ok ? 'matches' : 'differs');
  } else if (opts.secret || opts.canonical) res.warnings.push('Recomputation needs both the secret access key and the canonical request (plus a date in the input).');
  return res;
}

const sigv4Viewer = {
  id: 'aws-sigv4',
  label: 'AWS Signature V4',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    if (text.length > 65536) return 0;
    if (/AWS4-(HMAC|ECDSA-P256)-SHA256\s+Credential=/.test(text)) return 0.97;
    if (/[?&]X-Amz-Algorithm=AWS4-/i.test(text) && /X-Amz-Credential=/i.test(text)) return 0.96;
    return 0;
  },
  parse: safeParse('AWS Signature V4', (bytes, text, opts) => parseSigv4(text != null ? text : utf8(bytes), opts)),
};

// ---------------------------------------------------------------------------
// otpauth:// and otpauth-migration://
// ---------------------------------------------------------------------------
const B32ENC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(b) {
  let out = '', bits = 0, v = 0;
  for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { out += B32ENC[(v >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32ENC[(v << (5 - bits)) & 31];
  return out;
}

function pbFields(b, start = 0, end = b.length) {
  const out = [];
  let p = start;
  while (p < end) {
    const st = p;
    const k = readVarint(b, p);
    if (!k) throw new Error('truncated key at byte ' + p);
    p = k.p;
    const field = Math.floor(k.v / 8), wt = k.v % 8;
    if (wt === 0) { const v = readVarint(b, p); if (!v) throw new Error('truncated varint at byte ' + p); out.push({ field, wt, v: v.v, start: st, end: v.p }); p = v.p; }
    else if (wt === 2) { const l = readVarint(b, p); if (!l) throw new Error('truncated length at byte ' + p); if (l.p + l.v > end) throw new Error('field ' + field + ' at byte ' + st + ' overruns the message'); out.push({ field, wt, bytes: b.subarray(l.p, l.p + l.v), start: st, end: l.p + l.v }); p = l.p + l.v; }
    else if (wt === 1) { out.push({ field, wt, bytes: b.subarray(p, p + 8), start: st, end: p + 8 }); p += 8; }
    else if (wt === 5) { out.push({ field, wt, bytes: b.subarray(p, p + 4), start: st, end: p + 4 }); p += 4; }
    else throw new Error('unsupported wire type ' + wt + ' at byte ' + st);
  }
  return out;
}

const MIG_ALG = { 0: 'unspecified (SHA1)', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' };
const MIG_DIGITS = { 0: 'unspecified (6)', 1: '6', 2: '8' };
const MIG_TYPE = { 0: 'unspecified', 1: 'HOTP', 2: 'TOTP' };

function secretFindings(res, len, label) {
  if (len < 10) finding(res, 'medium', 'Short OTP secret' + (label ? ' (' + label + ')' : ''), (len * 8) + ' bits; RFC 4226 requires at least 128 bits (160 recommended).');
  else if (len < 16) finding(res, 'low', 'OTP secret below 128 bits' + (label ? ' (' + label + ')' : ''), (len * 8) + ' bits.');
}

export function parseOtpauth(text) {
  const res = result('OTP provisioning URI');
  const raw = String(text);
  const t = raw.trim();
  const lead = raw.indexOf(t.slice(0, 1));
  let m;
  if ((m = /^otpauth-migration:\/\/offline\?(.*)$/is.exec(t))) {
    res.format = 'Google Authenticator export (otpauth-migration)';
    const q = m[1];
    const dm = /(?:^|&)data=([^&]*)/.exec(q);
    if (!dm) { res.warnings.push('No data= parameter.'); return res; }
    let d = dm[1];
    try { d = decodeURIComponent(d); } catch { /* keep */ }
    const b = b64any(d.replace(/ /g, '+'));
    if (!b) { res.warnings.push('data= is not base64.'); return res; }
    const dn = node('data', 'protobuf', b.length + ' bytes', { raw: rng(lead + t.indexOf(dm[1]), dm[1].length), note: 'MigrationPayload', children: [] });
    res.tree.children.push(dn);
    let fields;
    try { fields = pbFields(b); } catch (e) { res.warnings.push('Protobuf error: ' + e.message + '.'); fields = []; }
    let count = 0;
    for (const f of fields) {
      if (f.field === 1 && f.wt === 2) {
        count++;
        let sub = [];
        try { sub = pbFields(f.bytes); } catch (e) { res.warnings.push('Entry ' + count + ': ' + e.message + '.'); }
        const get = (n) => sub.find((x) => x.field === n);
        const secret = get(1) ? get(1).bytes : new Uint8Array(0);
        const name = get(2) ? utf8(get(2).bytes) : '';
        const issuer = get(3) ? utf8(get(3).bytes) : '';
        const alg = get(4) ? get(4).v : 0, digits = get(5) ? get(5).v : 0, type = get(6) ? get(6).v : 0;
        const counter = get(7) ? get(7).v : null;
        const b32 = base32Encode(secret);
        const kids = [
          node('secret', 'base32', b32, { note: secret.length + ' bytes (' + secret.length * 8 + ' bits)', flag: 'high' }),
          node('name', 'string', name), node('issuer', 'string', issuer),
          node('algorithm', 'enum', String(alg), { note: MIG_ALG[alg] || 'unknown' }),
          node('digits', 'enum', String(digits), { note: MIG_DIGITS[digits] || 'unknown' }),
          node('type', 'enum', String(type), { note: MIG_TYPE[type] || 'unknown' }),
        ];
        if (counter !== null) kids.push(node('counter', 'integer', String(counter)));
        dn.children.push(node('entry ' + count, 'otp', (issuer ? issuer + ': ' : '') + name, { raw: rng(f.start, f.end - f.start), children: kids, note: 'offsets inside the decoded data' }));
        secretFindings(res, secret.length, (issuer ? issuer + ' ' : '') + name);
        if (alg === 4) finding(res, 'low', 'MD5 OTP algorithm', name);
        const ty = type === 1 ? 'hotp' : 'totp';
        const uri = 'otpauth://' + ty + '/' + encodeURIComponent((issuer ? issuer + ':' : '') + name) + '?secret=' + b32 + (issuer ? '&issuer=' + encodeURIComponent(issuer) : '') + (alg >= 2 ? '&algorithm=' + MIG_ALG[alg] : '') + (digits === 2 ? '&digits=8' : '') + (type === 1 ? '&counter=' + (counter || 0) : '');
        res.embedded.push({ label: 'entry ' + count + ' as otpauth URI', text: uri, hint: 'otpauth' });
      } else {
        const label = { 2: 'version', 3: 'batch_size', 4: 'batch_index', 5: 'batch_id' }[f.field] || 'field ' + f.field;
        dn.children.push(node(label, 'integer', f.v !== undefined ? String(f.v) : toHex(f.bytes)));
        if (f.field === 3) sum(res, 'Batch', ((fields.find((x) => x.field === 4) || {}).v || 0) + 1 + ' of ' + f.v);
      }
    }
    res.ok = count > 0;
    sum(res, 'Accounts', count);
    finding(res, 'high', 'Export contains ' + count + ' OTP secret' + (count === 1 ? '' : 's'), 'Anyone with this URI or its QR code can generate the second-factor codes.');
    return res;
  }
  if (!(m = /^otpauth:\/\/(totp|hotp)\/([^?#]*)(?:\?([^#]*))?/i.exec(t))) { res.warnings.push('Not an otpauth:// URI: expected otpauth://totp/label?secret=... or otpauth-migration://offline?data=...'); return res; }
  const [, type, labelRaw, q] = m;
  res.format = 'otpauth ' + type.toUpperCase() + ' URI';
  let label = labelRaw;
  try { label = decodeURIComponent(labelRaw); } catch { /* keep */ }
  const ci = label.indexOf(':');
  const lIssuer = ci >= 0 ? label.slice(0, ci) : '';
  const account = ci >= 0 ? label.slice(ci + 1).trim() : label;
  const kids = [node('type', 'string', type.toLowerCase(), { raw: rng(lead + 10, type.length) }), node('label', 'string', label, { raw: rng(lead + 11 + type.length, labelRaw.length), children: [node('issuer prefix', 'string', lIssuer), node('account', 'string', account)] })];
  const params = {};
  let pos = lead + t.indexOf('?') + 1;
  for (const part of (q || '').split('&')) {
    const st = pos; pos += part.length + 1;
    if (!part) continue;
    const e = part.indexOf('=');
    const k = (e < 0 ? part : part.slice(0, e)).toLowerCase();
    let v = e < 0 ? '' : part.slice(e + 1);
    try { v = decodeURIComponent(v.replace(/\+/g, ' ')); } catch { /* keep */ }
    params[k] = v;
    const n = node(k, 'parameter', v, { raw: rng(st, part.length) });
    if (k === 'secret') {
      let sb = null;
      try { sb = base32Decode(v); } catch (er) { n.flag = 'medium'; n.note = 'not base32: ' + er.message; }
      if (sb) { n.note = sb.length + ' bytes (' + sb.length * 8 + ' bits)'; n.flag = 'high'; n.children = [node('hex', 'bytes', toHex(sb))]; secretFindings(res, sb.length); }
    } else if (k === 'algorithm') { n.note = /^SHA(1|256|512)$/i.test(v) ? 'HMAC-' + v.toUpperCase() : 'non-standard'; if (/^SHA(256|512)$/i.test(v)) n.note += ' (many authenticator apps ignore this and use SHA1)'; }
    else if (k === 'period') n.note = v + ' seconds';
    else if (k === 'image') { n.note = 'logo URL fetched by some apps'; }
    kids.push(n);
  }
  res.tree.children = kids;
  res.ok = params.secret !== undefined;
  if (!params.secret) finding(res, 'medium', 'No secret parameter', 'The URI cannot provision an authenticator.');
  else finding(res, 'high', 'OTP secret present', 'Anyone holding this URI or its QR code can generate the codes.');
  if (lIssuer && params.issuer && lIssuer !== params.issuer) finding(res, 'low', 'Issuer mismatch', 'Label prefix "' + lIssuer + '" vs issuer parameter "' + params.issuer + '".');
  if (type.toLowerCase() === 'hotp' && params.counter === undefined) finding(res, 'medium', 'HOTP without counter', 'counter is required for HOTP.');
  if (params.digits && !/^(6|8)$/.test(params.digits)) finding(res, 'low', 'Unusual digit count', params.digits);
  if (params.period && params.period !== '30') finding(res, 'info', 'Non-default period', params.period + ' seconds (many apps only support 30).');
  sum(res, 'Type', type.toUpperCase());
  sum(res, 'Issuer', params.issuer || lIssuer);
  sum(res, 'Account', account);
  sum(res, 'Algorithm', (params.algorithm || 'SHA1') + ', ' + (params.digits || '6') + ' digits' + (type.toLowerCase() === 'totp' ? ', ' + (params.period || '30') + ' s' : ', counter ' + (params.counter || '?')));
  return res;
}

const otpauthViewer = {
  id: 'otpauth',
  label: 'otpauth / Authenticator export',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (/^otpauth:\/\/(totp|hotp)\//i.test(t)) return 0.98;
    if (/^otpauth-migration:\/\/offline\?/i.test(t)) return 0.98;
    return 0;
  },
  parse: safeParse('OTP provisioning URI', (bytes, text) => parseOtpauth(text != null ? text : utf8(bytes))),
};

export const VIEWERS = [fernetViewer, macaroonViewer, signedCookieViewer, sigv4Viewer, otpauthViewer];

export const PARAMS = {
  viewersFernetKey: { type: 'string', label: 'Fernet key (optional)', description: '32-byte key as base64url; empty skips verification and decryption', default: '' },
  viewersFernetTtl: { type: 'number', label: 'TTL seconds (optional)', description: 'Flag tokens older than this; 0 disables', default: 0 },
  viewersMacaroonKey: { type: 'string', label: 'Root key (optional)', description: 'Root key text; recomputes the HMAC chain', default: '' },
  viewersCookieSecret: { type: 'text', label: 'Secret (optional)', description: 'Django SECRET_KEY, Rails secret_key_base or Express secret (one per line for rotation)', default: '' },
  viewersCookieSalt: { type: 'string', label: 'Salt (optional)', description: 'Django salt or Rails cookie salt; empty tries the framework defaults', default: '' },
  viewersCookieFramework: { type: 'select', label: 'Framework', description: 'Cookie format; auto detects it', default: 'auto', options: [{ value: 'auto', label: 'Auto-detect' }, { value: 'django', label: 'Django' }, { value: 'rails', label: 'Rails signed' }, { value: 'rails-gcm', label: 'Rails encrypted (GCM)' }, { value: 'express', label: 'Express' }, { value: 'flask', label: 'Flask' }] },
  viewersSigv4Secret: { type: 'string', label: 'Secret access key (optional)', description: 'Recomputes the signature together with the canonical request', default: '' },
  viewersSigv4Canonical: { type: 'text', label: 'Canonical request (optional)', description: 'Exact canonical request text the signer used', default: '' },
};

export const OPS = [
  { id: 'fernet_inspect', name: 'Fernet Token Inspector', category: 'security', func: viewerOp(fernetViewer, 'Fernet Token Inspector', (key, ttl) => ({ key: key || '', ttl: Number(ttl) || 0 })), params: ['viewersFernetKey', 'viewersFernetTtl'] },
  { id: 'macaroon_inspect', name: 'Macaroon Inspector', category: 'security', func: viewerOp(macaroonViewer, 'Macaroon Inspector', (key) => ({ key: key || '' })), params: ['viewersMacaroonKey'] },
  { id: 'signed_cookie_inspect', name: 'Signed Cookie Inspector (Django / Rails / Express)', category: 'security', func: viewerOp(signedCookieViewer, 'Signed Cookie Inspector', (secret, salt, fw) => ({ secret: secret || '', salt: salt || '', framework: fw || 'auto' })), params: ['viewersCookieSecret', 'viewersCookieSalt', 'viewersCookieFramework'] },
  { id: 'aws_sigv4_inspect', name: 'AWS SigV4 Inspector', category: 'security', func: viewerOp(sigv4Viewer, 'AWS SigV4 Inspector', (secret, canonical) => ({ secret: secret || '', canonical: canonical || '' })), params: ['viewersSigv4Secret', 'viewersSigv4Canonical'] },
  { id: 'otpauth_inspect', name: 'otpauth / Authenticator Export Decode', category: 'security', func: viewerOp(otpauthViewer, 'otpauth Decode'), params: [] },
];

export { base32Encode, sha384 };
