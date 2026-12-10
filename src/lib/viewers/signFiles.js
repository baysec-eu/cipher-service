/**
 * age encrypted files (binary and armored), minisign and signify keys and
 * signatures.
 *
 * age: header stanzas (X25519, scrypt with work factor, ssh-rsa, ssh-ed25519,
 * mlkem768x25519, p256tag, plugin and grease stanzas), header MAC, payload
 * nonce and STREAM chunk layout. Nothing is decrypted.
 * minisign / signify: public keys, secret keys (KDF parameters, checksum when
 * unencrypted), signatures (algorithm, key id, trusted comment, global
 * signature); Ed25519 verification against a supplied public key and message.
 *
 * Exports: VIEWERS, OPS, PARAMS
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { toHex, fromB64, latin1, utf8, isoFromUnix, fromHex } from './common.js';

const TE = new TextEncoder();
const AGE_MAGIC = 'age-encryption.org/v1\n';
const CHUNK = 65536;

function b64raw(s) {
  // age uses unpadded standard base64
  if (!/^[A-Za-z0-9+/]*$/.test(s)) return null;
  if (s.length % 4 === 1) return null;
  try { return fromB64(s + '='.repeat((4 - (s.length % 4)) % 4)); } catch { return null; }
}

const STANZAS = {
  X25519: 'X25519 recipient (age1...)',
  scrypt: 'passphrase (scrypt)',
  'ssh-rsa': 'SSH RSA recipient (RSA-OAEP)',
  'ssh-ed25519': 'SSH Ed25519 recipient',
  mlkem768x25519: 'post-quantum hybrid recipient (ML-KEM-768 + X25519)',
  p256tag: 'P-256 tagged recipient (hardware tokens)',
  mlkem768p256tag: 'post-quantum tagged recipient (ML-KEM-768 + P-256)',
};

function parseAge(bytes, res, rawMap) {
  const map = rawMap || ((o, l) => rng(o, l));
  if (latin1(bytes, 0, Math.min(bytes.length, AGE_MAGIC.length)) !== AGE_MAGIC) {
    res.warnings.push('Missing "age-encryption.org/v1" header line.');
    return;
  }
  res.tree.children.push(node('version line', 'string', 'age-encryption.org/v1', { raw: map(0, AGE_MAGIC.length - 1) }));
  let p = AGE_MAGIC.length;
  const lineAt = (q) => { const e = bytes.indexOf(0x0a, q); return e < 0 ? null : { text: latin1(bytes, q, e), end: e + 1 }; };
  const stanzas = [];
  let macLine = null;
  let headerEnd = -1;
  for (;;) {
    const l = lineAt(p);
    if (!l) { res.warnings.push('Header is truncated at offset ' + p + ': no "---" MAC line.'); break; }
    if (l.text.startsWith('--- ') || l.text === '---') { macLine = { text: l.text, start: p, end: l.end }; headerEnd = l.end; break; }
    if (!l.text.startsWith('-> ')) { res.warnings.push('Unexpected header line at offset ' + p + ': ' + JSON.stringify(l.text.slice(0, 80))); p = l.end; continue; }
    const args = l.text.slice(3).split(' ');
    const st = { type: args[0], args: args.slice(1), start: p, body: '', bodyLines: 0 };
    p = l.end;
    // body: base64 lines of 64 chars, ending with a line shorter than 64 (possibly empty)
    for (;;) {
      const b = lineAt(p);
      if (!b) { res.warnings.push('Stanza ' + st.type + ' body is truncated.'); break; }
      if (b.text.startsWith('-> ') || b.text.startsWith('---')) { res.warnings.push('Stanza ' + st.type + ' body is not terminated by a short line (spec violation).'); break; }
      st.body += b.text;
      st.bodyLines++;
      p = b.end;
      if (b.text.length < 64) break;
    }
    st.end = p;
    stanzas.push(st);
  }
  const kids = [];
  const types = [];
  for (const st of stanzas) {
    const body = b64raw(st.body);
    const known = STANZAS[st.type];
    const isGrease = !known && /grease|^[^\w]/.test(st.type);
    const sk = [];
    const note = known || (/^[a-z0-9.+-]+$/.test(st.type) && st.type.includes('-') ? 'plugin or extension stanza' : isGrease ? 'grease stanza (ignored)' : 'unknown stanza type');
    types.push(st.type);
    st.args.forEach((a, i) => {
      let an = 'argument ' + (i + 1), av = a, anote;
      if (st.type === 'X25519' && i === 0) { an = 'ephemeral share'; const b = b64raw(a); anote = b ? b.length + ' bytes' : 'invalid base64'; }
      if (st.type === 'scrypt' && i === 0) { an = 'salt'; const b = b64raw(a); anote = b ? b.length + ' bytes' : 'invalid base64'; }
      if (st.type === 'scrypt' && i === 1) { an = 'work factor (log2 N)'; anote = 'N = 2^' + a; }
      if ((st.type === 'ssh-rsa' || st.type === 'ssh-ed25519') && i === 0) { an = 'key tag'; anote = 'first 4 bytes of SHA-256 of the SSH public key blob'; }
      if (st.type === 'ssh-ed25519' && i === 1) an = 'ephemeral share';
      sk.push(node(an, 'argument', av, { note: anote }));
    });
    sk.push(node('body', 'base64', st.body || '(empty)', { raw: map(st.start + 3 + st.type.length + 1 + st.args.join(' ').length + 1, st.end - st.start - (3 + st.type.length + 1 + st.args.join(' ').length + 1)), note: body ? body.length + ' bytes' + (body.length === 32 && /X25519|scrypt|ssh-ed25519/.test(st.type) ? ' (wrapped 16-byte file key + 16-byte tag)' : '') : 'invalid base64' }));
    if (st.type === 'scrypt') {
      const wf = parseInt(st.args[1], 10);
      if (wf < 18) finding(res, wf < 15 ? 'medium' : 'low', 'Low scrypt work factor', 'log2 N = ' + wf + ' (age defaults to 18).', 'stanza scrypt');
      if (stanzas.length > 1) finding(res, 'medium', 'scrypt stanza mixed with other recipients', 'The spec requires a scrypt stanza to be the only one.', 'stanza scrypt');
    }
    kids.push(node('stanza ' + st.type, 'stanza', undefined, { raw: map(st.start, st.end - st.start), note, children: sk }));
  }
  res.tree.children.push(node('recipients', 'stanzas', undefined, { note: stanzas.length + ' stanza' + (stanzas.length === 1 ? '' : 's'), children: kids }));
  sum(res, 'Recipients', stanzas.map((s) => s.type + (s.type === 'scrypt' ? ' (log2 N ' + s.args[1] + ')' : '')).join(', ') || 'none');
  if (macLine) {
    const mac = macLine.text.slice(4);
    const mb = b64raw(mac);
    res.tree.children.push(node('header MAC', 'HMAC-SHA-256', mac || '(missing)', { raw: map(macLine.start, macLine.end - macLine.start - 1), note: mb && mb.length === 32 ? 'HMAC-SHA256, 32 bytes' : 'malformed MAC', help: mb && mb.length === 32 ? 'Computed over the header up to "---" with a key derived from the file key.' : undefined, flag: mb && mb.length === 32 ? undefined : 'medium' }));
    sum(res, 'Header MAC', mb && mb.length === 32 ? 'present (32 bytes)' : 'missing or malformed');
  }
  if (headerEnd > 0) {
    const pay = bytes.length - headerEnd;
    const pn = node('payload', 'STREAM', undefined, { raw: map(headerEnd, pay), children: [] });
    if (pay < 16) { res.warnings.push('Payload is shorter than the 16-byte nonce.'); pn.note = pay + ' bytes'; }
    else {
      pn.children.push(node('nonce', 'bytes', toHex(bytes.subarray(headerEnd, headerEnd + 16)), { raw: map(headerEnd, 16), note: 'HKDF salt for the payload key' }));
      const ct = pay - 16;
      const chunks = Math.max(1, Math.ceil(ct / (CHUNK + 16)));
      const plain = ct - 16 * chunks;
      pn.children.push(node('ciphertext', 'bytes', ct + ' bytes', { raw: map(headerEnd + 16, ct), note: chunks + ' chunk' + (chunks === 1 ? '' : 's'), help: 'Chunks of up to 64 KiB, each followed by a 16-byte ChaCha20-Poly1305 tag.' }));
      if (plain < 0 || (ct % (CHUNK + 16) > 0 && ct % (CHUNK + 16) < 16)) res.warnings.push('Ciphertext length ' + ct + ' does not fit the 64 KiB STREAM chunking (truncated file?).');
      pn.note = 'plaintext ' + Math.max(0, plain) + ' bytes';
      sum(res, 'Payload', Math.max(0, plain) + ' bytes plaintext in ' + chunks + ' chunk' + (chunks === 1 ? '' : 's'));
    }
    res.tree.children.push(pn);
  }
  res.ok = stanzas.length > 0 || !!macLine;
}

function ageArmored(text) {
  const m = /-----BEGIN AGE ENCRYPTED FILE-----\r?\n([\s\S]*?)-----END AGE ENCRYPTED FILE-----/.exec(text);
  if (!m) return null;
  const lines = m[1].split(/\r?\n/).filter((l) => l.length);
  const bad = lines.slice(0, -1).some((l) => l.length !== 64) || (lines.length && lines[lines.length - 1].length > 64);
  try { return { bytes: fromB64(lines.join('')), strictOk: !bad, start: m.index, end: m.index + m[0].length }; } catch { return { bytes: null }; }
}

const ageViewer = {
  id: 'age',
  label: 'age encrypted file',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (bytes && bytes.length >= 22 && latin1(bytes, 0, 22) === AGE_MAGIC) return 0.98;
    if (text != null && /-----BEGIN AGE ENCRYPTED FILE-----/.test(text)) return 0.9;
    return 0;
  },
  parse: safeParse('age', (bytes, text) => {
    const res = result('age encrypted file');
    if (bytes && latin1(bytes, 0, Math.min(22, bytes.length)) === AGE_MAGIC) { parseAge(bytes, res); return res; }
    if (text != null) {
      const a = ageArmored(text);
      if (a && a.bytes) {
        res.format = 'age encrypted file (armored)';
        if (!a.strictOk) res.warnings.push('Armor lines are not exactly 64 columns (age rejects non-canonical armor).');
        res.embedded.push({ label: 'binary age file', bytes: a.bytes, hint: 'age' });
        parseAge(a.bytes, res, () => undefined);
        return res;
      }
    }
    res.warnings.push('Not an age file: expected "age-encryption.org/v1" or an AGE ENCRYPTED FILE armor block.');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// minisign / signify
// ---------------------------------------------------------------------------
function le64(b) { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; }
function keyIdMinisign(keynum) { return le64(keynum).toString(16).toUpperCase().padStart(16, '0'); }

/** Split a minisign/signify file into lines with offsets. */
function lines(text) {
  const out = [];
  let p = 0;
  for (const raw of text.split('\n')) { out.push({ text: raw.replace(/\r$/, ''), start: p, len: raw.replace(/\r$/, '').length }); p += raw.length + 1; }
  return out.filter((l) => l.text.length);
}

function decodeB64Line(l) {
  try { return fromB64(l.text.trim()); } catch { return null; }
}

function messageBytes(m) {
  if (m == null) return null;
  const s = String(m);
  if (/^hex:/i.test(s)) return fromHex(s.slice(4));
  if (/^base64:/i.test(s)) { try { return fromB64(s.slice(7).trim()); } catch { return null; } }
  return TE.encode(s);
}

function pubKeyFromParam(p) {
  if (!p) return null;
  const t = String(p).trim();
  const ls = t.split(/\r?\n/).map((x) => x.trim()).filter((x) => x && !/^untrusted comment:/i.test(x));
  for (const l of ls) {
    try {
      const b = fromB64(l);
      if (b.length === 42 && b[0] === 0x45 && b[1] === 0x64) return { keynum: b.subarray(2, 10), pk: b.subarray(10) };
      if (b.length === 32) return { keynum: null, pk: b };
    } catch { /* next */ }
    if (/^[0-9a-fA-F]{64}$/.test(l)) return { keynum: null, pk: fromHex(l) };
  }
  return null;
}

function kindOf(text) {
  const ls = lines(text);
  if (ls.length < 2 || !/^untrusted comment: /.test(ls[0].text)) return null;
  const b = decodeB64Line(ls[1]);
  if (!b || b.length < 2 || b[0] !== 0x45) return null;
  const comment = ls[0].text.slice(19);
  const hasTrusted = ls.length >= 4 && /^trusted comment: /.test(ls[2].text);
  const tool = /signify/i.test(comment) ? 'signify' : /minisign/i.test(comment) ? 'minisign' : null;
  if (b.length === 42) return { what: 'public key', tool, ls, b };
  if (b.length === 74 && hasTrusted) return { what: 'signature', tool: 'minisign', ls, b };
  if (b.length === 74) return { what: 'signature', tool: tool || 'signify', ls, b };
  if (b.length === 158) return { what: 'secret key', tool: 'minisign', ls, b };
  if (b.length === 104) return { what: 'secret key', tool: 'signify', ls, b };
  return { what: 'unknown', tool, ls, b };
}

function parseSigFile(text, res, tool, opts) {
  const k = kindOf(text);
  if (!k) { res.warnings.push('Expected "untrusted comment:" followed by a base64 line starting with "Ed".'); return; }
  const t = k.tool || tool;
  res.format = t + ' ' + k.what;
  const [c0, l1] = k.ls;
  res.tree.children.push(node('untrusted comment', 'string', c0.text.slice(19), { raw: rng(c0.start, c0.len), note: 'not covered by any signature' }));
  const b = k.b;
  const alg = latin1(b, 0, 2);
  const algNote = alg === 'Ed' ? 'Ed25519 over the message' : alg === 'ED' ? 'Ed25519 over BLAKE2b-512(message) (prehashed)' : 'unknown algorithm';
  const kids = [node('algorithm', 'string', alg, { note: algNote })];
  const keynum = b.subarray(2, 10);
  kids.push(node('key id', 'bytes', toHex(keynum), { note: t === 'minisign' ? 'printed by minisign as ' + keyIdMinisign(keynum) : undefined }));
  sum(res, 'Tool', t);
  sum(res, 'Algorithm', alg + ' - ' + algNote);
  if (k.what !== 'secret key') sum(res, 'Key id', t === 'minisign' ? keyIdMinisign(keynum) + ' (bytes ' + toHex(keynum) + ')' : toHex(keynum));
  if (k.what === 'public key') {
    kids.push(node('public key', 'Ed25519', toHex(b.subarray(10)), { note: '32 bytes' }));
    res.tree.children.push(node('key', 'base64', l1.text, { raw: rng(l1.start, l1.len), children: kids }));
    res.ok = true;
    return;
  }
  if (k.what === 'signature') {
    const sig = b.subarray(10, 74);
    kids.push(node('signature', 'Ed25519', toHex(sig), { note: '64 bytes' }));
    res.tree.children.push(node('signature line', 'base64', l1.text, { raw: rng(l1.start, l1.len), children: kids }));
    let trusted = null, gsig = null;
    if (t === 'minisign') {
      const tl = k.ls[2], gl = k.ls[3];
      if (tl && /^trusted comment: /.test(tl.text)) {
        trusted = tl.text.slice(17);
        const tn = node('trusted comment', 'string', trusted, { raw: rng(tl.start, tl.len), note: 'covered by the global signature' });
        const ts = /timestamp:(\d+)/.exec(trusted);
        if (ts) tn.children = [node('timestamp', 'unix', ts[1], { note: isoFromUnix(+ts[1]) })];
        res.tree.children.push(tn);
        sum(res, 'Trusted comment', trusted);
      } else finding(res, 'medium', 'No trusted comment', 'minisign 0.6+ always writes a trusted comment and a global signature.');
      if (gl) {
        gsig = decodeB64Line(gl);
        res.tree.children.push(node('global signature', 'Ed25519', gsig ? toHex(gsig) : gl.text, { raw: rng(gl.start, gl.len), note: gsig && gsig.length === 64 ? 'signs signature || trusted comment' : 'malformed', flag: gsig && gsig.length === 64 ? undefined : 'medium' }));
      }
      if (alg === 'Ed') finding(res, 'low', 'Legacy non-prehashed minisign signature', 'Ed (pure) signatures are deprecated; current minisign writes ED (BLAKE2b prehash).');
    } else if (k.ls.length > 2) {
      const msgStart = k.ls[2].start;
      const embedded = text.slice(msgStart);
      res.tree.children.push(node('embedded message', 'text', embedded, { raw: rng(msgStart, TE.encode(embedded).length), note: 'signify -e style' }));
      if (opts.message == null || opts.message === '') opts = { ...opts, message: embedded };
    }
    // verification
    const pkInfo = pubKeyFromParam(opts.publicKey);
    const msg = messageBytes(opts.message);
    if (pkInfo && msg) {
      const v = [];
      if (pkInfo.keynum && toHex(pkInfo.keynum) !== toHex(keynum)) { v.push(node('key id check', 'result', 'MISMATCH: signature key id ' + toHex(keynum) + ', public key ' + toHex(pkInfo.keynum), { flag: 'high' })); finding(res, 'high', 'Key id mismatch', 'The supplied public key is not the signing key.'); }
      let ok = false;
      try { ok = ed25519.verify(sig, alg === 'ED' ? blake2b(msg, { dkLen: 64 }) : msg, pkInfo.pk); } catch { ok = false; }
      v.push(node('signature', 'result', ok ? 'valid' : 'INVALID', { flag: ok ? undefined : 'high', note: msg.length + '-byte message' }));
      sum(res, 'Signature', ok ? 'valid' : 'INVALID');
      if (!ok) finding(res, 'high', 'Signature does not verify', 'With the supplied public key and message.');
      if (trusted != null && gsig && gsig.length === 64) {
        const cat = new Uint8Array(64 + TE.encode(trusted).length); cat.set(sig); cat.set(TE.encode(trusted), 64);
        let gok = false;
        try { gok = ed25519.verify(gsig, cat, pkInfo.pk); } catch { gok = false; }
        v.push(node('global signature', 'result', gok ? 'valid' : 'INVALID', { flag: gok ? undefined : 'high' }));
        sum(res, 'Global signature', gok ? 'valid (trusted comment authentic)' : 'INVALID');
        if (!gok) finding(res, 'high', 'Global signature does not verify', 'The trusted comment was altered or the key is wrong.');
      }
      res.tree.children.push(node('verification', 'results', undefined, { children: v }));
    } else if (opts.publicKey || opts.message) res.warnings.push('Verification needs both a public key and the signed message.');
    res.ok = true;
    return;
  }
  if (k.what === 'secret key') {
    if (t === 'minisign') {
      const kdf = latin1(b, 2, 4);
      const ck = latin1(b, 4, 6);
      const salt = b.subarray(6, 38);
      const ops = le64(b.subarray(38, 46)), mem = le64(b.subarray(46, 54));
      const knum = b.subarray(54, 62);
      kids[1] = node('key id', 'bytes', toHex(knum), { note: 'printed by minisign as ' + keyIdMinisign(knum) + (kdf === 'Sc' ? ' (XOR-encrypted together with the key)' : '') });
      kids.push(node('KDF algorithm', 'string', kdf === '\0\0' ? '(none)' : kdf, { note: kdf === 'Sc' ? 'scrypt' : kdf === '\0\0' ? 'not encrypted' : 'unknown' }));
      kids.push(node('checksum algorithm', 'string', ck, { note: ck === 'B2' ? 'BLAKE2b-256' : 'unknown' }));
      kids.push(node('KDF salt', 'bytes', toHex(salt)));
      kids.push(node('opslimit', 'uint64', ops.toString()), node('memlimit', 'uint64', mem.toString(), { note: Number(mem) / 1048576 + ' MiB' }));
      kids.push(node('secret key + checksum', 'secret', '(104 bytes, not shown)'));
      sum(res, 'Key id', kdf === 'Sc' ? '(encrypted)' : keyIdMinisign(knum));
      sum(res, 'Protection', kdf === 'Sc' ? 'scrypt, opslimit ' + ops + ', memlimit ' + Number(mem) / 1048576 + ' MiB' : 'NONE');
      if (kdf !== 'Sc') {
        finding(res, 'high', 'Unencrypted minisign secret key', 'Created with -W or decrypted; anyone with the file can sign.');
        const sk = b.subarray(62, 126), chk = b.subarray(126, 158);
        const calc = blake2b(new Uint8Array([...b.subarray(0, 2), ...knum, ...sk]), { dkLen: 32 });
        const ok = toHex(calc) === toHex(chk);
        kids.push(node('checksum', 'result', ok ? 'valid' : 'MISMATCH', { flag: ok ? undefined : 'high' }));
        sum(res, 'Checksum', ok ? 'valid' : 'mismatch (corrupt file)');
        try { kids.push(node('derived public key', 'Ed25519', toHex(ed25519.getPublicKey(sk.subarray(0, 32))), { note: toHex(ed25519.getPublicKey(sk.subarray(0, 32))) === toHex(sk.subarray(32)) ? 'matches the embedded public half' : 'does not match the embedded public half' })); } catch { /* ignore */ }
      } else if (ops < 33554432n) finding(res, 'low', 'Low scrypt opslimit', ops.toString() + ' (minisign default 33554432).');
    } else {
      const kdf = latin1(b, 2, 4);
      const rounds = (b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7]) >>> 0;
      const salt = b.subarray(8, 24), chk = b.subarray(24, 32), knum = b.subarray(32, 40), sk = b.subarray(40, 104);
      kids[1] = node('key id', 'bytes', toHex(knum));
      kids.push(node('KDF algorithm', 'string', kdf, { note: kdf === 'BK' ? 'bcrypt_pbkdf' : 'unknown' }));
      kids.push(node('KDF rounds', 'uint32', String(rounds), { note: rounds === 0 ? 'not encrypted' : undefined }));
      kids.push(node('salt', 'bytes', toHex(salt)), node('checksum', 'bytes', toHex(chk), { note: 'first 8 bytes of SHA-512(secret key)' }));
      kids.push(node('secret key', 'secret', '(64 bytes, not shown)'));
      sum(res, 'Key id', toHex(knum));
      sum(res, 'Protection', rounds ? 'bcrypt_pbkdf, ' + rounds + ' rounds' : 'NONE');
      if (rounds === 0) {
        finding(res, 'high', 'Unencrypted signify secret key', 'Created with -n; anyone with the file can sign.');
        const ok = toHex(sha512(sk).subarray(0, 8)) === toHex(chk);
        sum(res, 'Checksum', ok ? 'valid' : 'mismatch');
      } else if (rounds < 16) finding(res, 'low', 'Low bcrypt_pbkdf rounds', String(rounds));
    }
    res.tree.children.push(node('key', 'base64', l1.text, { raw: rng(l1.start, l1.len), children: kids }));
    res.ok = true;
    return;
  }
  res.warnings.push('Unrecognised ' + (t || 'minisign/signify') + ' blob of ' + b.length + ' bytes.');
}

function detectSig(text, tool) {
  if (text == null) return 0;
  const k = kindOf(text.trim());
  if (!k) return 0;
  if (k.tool === tool) return 0.95;
  if (k.tool && k.tool !== tool) return 0.1;
  return 0.6;
}

const minisignViewer = {
  id: 'minisign',
  label: 'minisign key / signature',
  group: 'PKI and keys',
  detect: (bytes, text) => detectSig(text, 'minisign'),
  parse: safeParse('minisign', (bytes, text, opts) => { const r = result('minisign'); parseSigFile(text != null ? text : utf8(bytes), r, 'minisign', opts || {}); return r; }),
};

const signifyViewer = {
  id: 'signify',
  label: 'signify key / signature',
  group: 'PKI and keys',
  detect: (bytes, text) => detectSig(text, 'signify'),
  parse: safeParse('signify', (bytes, text, opts) => { const r = result('signify'); parseSigFile(text != null ? text : utf8(bytes), r, 'signify', opts || {}); return r; }),
};

export const VIEWERS = [ageViewer, minisignViewer, signifyViewer];

export const PARAMS = {
  viewersSignPublicKey: { type: 'text', label: 'Public key (optional)', description: 'minisign / signify public key (file content or base64 line) used to verify a signature', default: '', placeholder: 'untrusted comment: ...\\nRWQ...' },
  viewersSignMessage: { type: 'text', label: 'Signed message (optional)', description: 'Message that was signed; prefix with hex: or base64: for binary data', default: '' },
};

const verifyArgs = (publicKey, message) => ({ publicKey: publicKey || '', message: message || '' });

export const OPS = [
  { id: 'age_file_inspect', name: 'age File Inspector', category: 'key_format', func: viewerOp(ageViewer, 'age File Inspector'), params: [] },
  { id: 'minisign_inspect', name: 'minisign Inspector', category: 'key_format', func: viewerOp(minisignViewer, 'minisign Inspector', verifyArgs), params: ['viewersSignPublicKey', 'viewersSignMessage'] },
  { id: 'signify_inspect', name: 'signify Inspector', category: 'key_format', func: viewerOp(signifyViewer, 'signify Inspector', verifyArgs), params: ['viewersSignPublicKey', 'viewersSignMessage'] },
];

