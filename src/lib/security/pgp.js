// OpenPGP operations (RFC 4880 / RFC 9580) backed by the openpgp library.
// Browser-safe: openpgp ships a pure-JS build and uses Web Crypto where it can.
// All inputs and outputs are strings (ASCII-armored text), so these ops plug
// straight into the linear recipe and graph views without binary marshalling.
//
// Pairs: pgp_encrypt <-> pgp_decrypt, pgp_sign <-> pgp_verify.
// One-way by nature: pgp_generate_keypair (generator), pgp_parse_key (analyzer).

import * as openpgp from 'openpgp';

// openpgp emits a verbose console warning when a private key is read before its
// subkeys are bound; keep the op output clean without suppressing real errors.
if (openpgp && openpgp.config) {
  openpgp.config.showComment = false;
  openpgp.config.showVersion = false;
}

const PUBLIC_HEADER = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
const PRIVATE_HEADER = '-----BEGIN PGP PRIVATE KEY BLOCK-----';
const CLEARTEXT_HEADER = '-----BEGIN PGP SIGNED MESSAGE-----';

function clean(s) {
  return (s === undefined || s === null) ? '' : String(s);
}

// -------------------------------------------------------------------------
// Key generation (one-way generator)
// -------------------------------------------------------------------------
// Output concatenates the armored public and private blocks so a single string
// carries the whole keypair. Split on PRIVATE_HEADER to recover each half.
export async function pgpGenerateKeypair(input, name, email, passphrase, keyType, curve, rsaBits) {
  const uName = clean(name) || 'Baysec User';
  const uEmail = clean(email) || 'user@baysec.eu';
  const pass = clean(passphrase);
  const type = (clean(keyType) || 'ecc').toLowerCase();

  const opts = {
    userIDs: [{ name: uName, email: uEmail }],
    format: 'armored'
  };
  if (pass) opts.passphrase = pass;

  if (type === 'rsa') {
    opts.type = 'rsa';
    const bits = parseInt(rsaBits, 10);
    opts.rsaBits = Number.isFinite(bits) && bits >= 2048 ? bits : 3072;
  } else {
    opts.type = 'ecc';
    opts.curve = clean(curve) || 'curve25519';
  }

  const { publicKey, privateKey, revocationCertificate } = await openpgp.generateKey(opts);

  let out = publicKey.trim() + '\n\n' + privateKey.trim();
  if (revocationCertificate) {
    out += '\n\n' + revocationCertificate.trim();
  }
  return out;
}

// -------------------------------------------------------------------------
// Encrypt / Decrypt (reversible pair)
// -------------------------------------------------------------------------
export async function pgpEncrypt(input, recipientPublicKey) {
  const text = clean(input);
  const armoredKey = clean(recipientPublicKey);
  if (!armoredKey) throw new Error('A recipient public key (armored) is required');

  const pubKey = await openpgp.readKey({ armoredKey: armoredBlock(armoredKey, 'PUBLIC') });
  const message = await openpgp.createMessage({ text });
  const encrypted = await openpgp.encrypt({
    message,
    encryptionKeys: pubKey,
    format: 'armored'
  });
  return encrypted.trim();
}

// An OpenPGP message: armored text, or a binary message given as a data URL,
// hex or Base64 (how the pipeline hands over an uploaded .gpg / .pgp file).
function binaryPgpBytes(text) {
  const t = String(text || '').trim();
  const du = /^data:[^,]*;base64,([A-Za-z0-9+/=\s]*)$/i.exec(t);
  const fromB64 = (b) => { try { return Uint8Array.from(atob(b.replace(/\s+/g, '')), (c) => c.charCodeAt(0)); } catch { return null; } };
  if (du) return fromB64(du[1]);
  const c = t.replace(/\s+/g, '');
  if (c && c.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(c)) return Uint8Array.from(c.match(/../g), (h) => parseInt(h, 16));
  if (c && /^[A-Za-z0-9+/]+={0,2}$/.test(c)) return fromB64(c);
  return null;
}

async function readPgpMessage(text) {
  if (text instanceof Uint8Array) return openpgp.readMessage({ binaryMessage: text });
  if (/-----BEGIN PGP/.test(text)) return openpgp.readMessage({ armoredMessage: text });
  const bytes = binaryPgpBytes(text);
  if (!bytes) throw new Error('not an OpenPGP message: expected armored text (-----BEGIN PGP MESSAGE-----) or a binary .gpg / .pgp file');
  return openpgp.readMessage({ binaryMessage: bytes });
}

// One armored block of the wanted kind out of text that may hold several (the
// PGP Generate Keypair output is public key + private key + revocation
// certificate in one string). Returns the text unchanged when there is no such block.
function armoredBlock(text, kind) {
  const m = new RegExp(`-----BEGIN PGP ${kind} KEY BLOCK-----[\\s\\S]*?-----END PGP ${kind} KEY BLOCK-----`).exec(text);
  return m ? m[0] : text;
}

// Armored text, or a binary key file (data URL / Base64 / hex).
function armoredInside(text) {
  const b = binaryPgpBytes(text);
  if (!b) return null;
  const t = new TextDecoder('utf-8', { fatal: false }).decode(b);
  return /-----BEGIN PGP/.test(t) ? { text: t } : { bytes: b };
}
async function readKeysAny(text, what) {
  const t = clean(text);
  // A private key block alone still serves as a public key (its public part).
  if (/-----BEGIN PGP/.test(t)) return openpgp.readKeys({ armoredKeys: armoredBlock(t, 'PUBLIC') });
  const a = armoredInside(t);
  if (a && a.text) return openpgp.readKeys({ armoredKeys: armoredBlock(a.text, 'PUBLIC') });
  if (a && a.bytes) return openpgp.readKeys({ binaryKeys: a.bytes });
  throw new Error(`could not read the ${what}: expected an armored key block or a binary key file`);
}
async function readPrivateKeyAny(text) {
  const t = clean(text);
  if (/-----BEGIN PGP/.test(t)) return openpgp.readPrivateKey({ armoredKey: armoredBlock(t, 'PRIVATE') });
  const a = armoredInside(t);
  if (a && a.text) return openpgp.readPrivateKey({ armoredKey: armoredBlock(a.text, 'PRIVATE') });
  if (a && a.bytes) return openpgp.readPrivateKey({ binaryKey: a.bytes });
  throw new Error('could not read the private key: expected an armored key block or a binary key file');
}
async function readSignatureAny(text) {
  const t = clean(text).trim();
  if (/-----BEGIN PGP SIGNATURE/.test(t)) return openpgp.readSignature({ armoredSignature: t });
  const a = armoredInside(t);
  if (a && a.text) return openpgp.readSignature({ armoredSignature: a.text });
  if (a && a.bytes) return openpgp.readSignature({ binarySignature: a.bytes });
  throw new Error('could not read the detached signature: expected -----BEGIN PGP SIGNATURE----- or a binary .sig file');
}

const hexId = (id) => id.toHex().toUpperCase();

// One line per signature: key ID, fingerprint when the key is known, and
// VALID / INVALID / UNKNOWN KEY. Returns { lines, valid, any }.
async function signatureReport(signatures, keys) {
  const lines = [];
  let valid = false;
  for (const sig of signatures || []) {
    const keyId = hexId(sig.keyID);
    let fp = '';
    for (const k of keys || []) {
      const hit = k.getKeys(sig.keyID)[0];
      if (hit) { fp = hit.getFingerprint().toUpperCase(); break; }
    }
    let created = '';
    try { const s = await sig.signature; const c = s && s.packets && s.packets[0] && s.packets[0].created; if (c) created = fmtDate(c); } catch { /* not readable */ }
    let status;
    try { await sig.verified; status = 'VALID'; valid = true; }
    catch (e) {
      const m = e && e.message ? e.message : String(e);
      status = /Could not find signing key/i.test(m) || !fp ? 'UNKNOWN KEY (supply the signer\'s public key)' : 'INVALID - ' + m;
    }
    lines.push(`Signature: ${status}`);
    lines.push(`Signer Key ID: ${keyId}${fp ? ' (fingerprint ' + fp + ')' : ''}`);
    if (created) lines.push(`Signed: ${created}`);
  }
  return { lines, valid, any: !!(signatures && signatures.length) };
}

function utf8OrNull(b) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return null; }
}

// pgpVerifyKey: optional sender public key (checks a sign+encrypt message).
// pgpSigStatus: 'show' puts the signature status above the plaintext of a
// signed message; 'off' returns the plaintext only. Unsigned messages always
// give the plaintext alone. Binary plaintext that is not UTF-8 comes back as bytes.
export async function pgpDecrypt(input, privateKey, passphrase, pgpVerifyKey = '', pgpSigStatus = 'show') {
  const msgIn = input instanceof Uint8Array ? input : clean(input);
  const armoredKey = clean(privateKey);
  if (!armoredKey) throw new Error('A private key (armored) is required');
  if (!msgIn || !msgIn.length) throw new Error('No PGP message to decrypt');

  let privKey = await readPrivateKeyAny(armoredKey);
  const pass = clean(passphrase);
  if (!privKey.isDecrypted()) {
    if (!pass) throw new Error('Private key is passphrase-protected; supply the passphrase');
    privKey = await openpgp.decryptKey({ privateKey: privKey, passphrase: pass });
  }

  const message = await readPgpMessage(msgIn);
  // no sender key given: the decryption key's own public half (self-signed mail)
  const verKeys = clean(pgpVerifyKey).trim() ? await readKeysAny(pgpVerifyKey, 'sender public key') : [privKey.toPublic()];
  // low level so the literal packet format is known: text literals come back
  // as text (CRLF -> LF like openpgp.decrypt), binary literals as exact bytes
  const dm = (await message.decrypt([privKey])).unwrapCompressed();
  const lit = dm.packets.findPacket(openpgp.enums.packet.literalData);
  if (!lit) throw new Error('decrypted, but the message holds no literal data packet');
  const signatures = await dm.verify(verKeys);
  const isText = lit.format !== openpgp.enums.literal.binary;
  const bytes = isText ? new TextEncoder().encode(lit.getText()) : lit.getBytes();
  const text = isText ? lit.getText() : utf8OrNull(bytes);
  const show = String(pgpSigStatus || 'show').toLowerCase() !== 'off';
  if (!show || !signatures || !signatures.length) return text !== null ? text : bytes;
  const rep = await signatureReport(signatures, verKeys);
  return rep.lines.join('\n') + '\n\nDecrypted message:\n' + (text !== null ? text : new TextDecoder().decode(bytes));
}

// -------------------------------------------------------------------------
// Sign / Verify (reversible pair of sorts: verify consumes what sign produced)
// -------------------------------------------------------------------------
// mode 'clearsign' -> human-readable cleartext signed message (message visible).
// mode 'inline'    -> armored signed message (message embedded, not plaintext).
export async function pgpSign(input, privateKey, passphrase, mode) {
  const text = clean(input);
  const armoredKey = clean(privateKey);
  if (!armoredKey) throw new Error('A private key (armored) is required to sign');

  let privKey = await readPrivateKeyAny(armoredKey);
  const pass = clean(passphrase);
  if (!privKey.isDecrypted()) {
    if (!pass) throw new Error('Private key is passphrase-protected; supply the passphrase');
    privKey = await openpgp.decryptKey({ privateKey: privKey, passphrase: pass });
  }

  const m = (clean(mode) || 'clearsign').toLowerCase();
  if (m === 'inline') {
    const message = await openpgp.createMessage({ text });
    const signed = await openpgp.sign({ message, signingKeys: privKey, format: 'armored' });
    return signed.trim();
  }
  // default: clearsigned
  const message = await openpgp.createCleartextMessage({ text });
  const signed = await openpgp.sign({ message, signingKeys: privKey, format: 'armored' });
  return signed.trim();
}

// Detached mode (pgpDetachedSig set): the input is the signed data. The
// pipeline hands a file over as Base64 (or a data URL), typed text as text:
// both readings are checked and the one that verifies is reported.
async function verifyDetached(input, sigText, pubKeys) {
  const signature = await readSignatureAny(sigText);
  const cands = [];
  if (input instanceof Uint8Array) cands.push({ binary: input, as: 'bytes' });
  else {
    const s = clean(input);
    const du = /^data:[^,]*;base64,/i.test(s.trim()) ? binaryPgpBytes(s) : null;
    if (du) cands.push({ binary: du, as: 'file' });
    else {
      cands.push({ text: s, as: 'text' });
      cands.push({ binary: new TextEncoder().encode(s), as: 'text bytes' });
      const c = s.replace(/\s+/g, '');
      if (c.length >= 4 && /^[A-Za-z0-9+/]+={0,2}$/.test(c) && c.length % 4 === 0) { const b = binaryPgpBytes(c); if (b) cands.push({ binary: b, as: 'file (Base64)' }); }
    }
  }
  let best = null;
  for (const c of cands) {
    const message = c.text !== undefined ? await openpgp.createMessage({ text: c.text }) : await openpgp.createMessage({ binary: c.binary });
    const r = await openpgp.verify({ message, signature, verificationKeys: pubKeys, format: 'binary' });
    const rep = await signatureReport(r.signatures, pubKeys);
    rep.as = c.as;
    if (rep.valid) return rep;
    if (!best) best = rep;
  }
  return best;
}

export async function pgpVerify(input, publicKey, pgpDetachedSig = '') {
  const msgIn = input instanceof Uint8Array ? input : clean(input);
  const armoredKey = clean(publicKey);
  if (!armoredKey) throw new Error('A public key (armored) is required to verify');
  if (!msgIn || !msgIn.length) throw new Error('No signed message to verify');

  const pubKeys = await readKeysAny(armoredKey, 'public key');

  if (clean(pgpDetachedSig).trim()) {
    const rep = await verifyDetached(msgIn, pgpDetachedSig, pubKeys);
    if (!rep.any) return 'Signature: INVALID\nReason: the detached signature holds no signature packet';
    return ['Detached signature over the input (' + rep.as + ')', ...rep.lines].join('\n');
  }

  let verificationResult;
  let payload = null;
  if (typeof msgIn === 'string' && msgIn.includes(CLEARTEXT_HEADER)) {
    const cleartextMessage = await openpgp.readCleartextMessage({ cleartextMessage: msgIn });
    payload = cleartextMessage.getText();
    verificationResult = await openpgp.verify({ message: cleartextMessage, verificationKeys: pubKeys });
  } else {
    const message = await readPgpMessage(msgIn);
    verificationResult = await openpgp.verify({ message, verificationKeys: pubKeys, format: 'binary' });
    const d = verificationResult.data;
    const b = d instanceof Uint8Array ? d : new TextEncoder().encode(String(d || ''));
    const t = utf8OrNull(b);
    payload = t !== null ? t : '(binary, ' + b.length + ' bytes)';
  }

  const rep = await signatureReport(verificationResult.signatures, pubKeys);
  const lines = rep.any ? rep.lines.map((l) => l.replace(/^Signature: (UNKNOWN KEY.*)$/, 'Signature: INVALID - $1')) : ['Signature: INVALID', 'Signer Key ID: (none)', 'Reason: the message carries no signature'];
  if (payload !== null && payload !== undefined) {
    lines.push('');
    lines.push('Signed message:');
    lines.push(payload);
  }
  return lines.join('\n');
}

// -------------------------------------------------------------------------
// Key / packet parser (analyzer, never throws)
// -------------------------------------------------------------------------
const PACKET_TAGS = {
  0: 'Reserved', 1: 'Public-Key Encrypted Session Key', 2: 'Signature',
  3: 'Symmetric-Key Encrypted Session Key', 4: 'One-Pass Signature',
  5: 'Secret Key', 6: 'Public Key', 7: 'Secret Subkey', 8: 'Compressed Data',
  9: 'Symmetrically Encrypted Data', 10: 'Marker', 11: 'Literal Data',
  12: 'Trust', 13: 'User ID', 14: 'Public Subkey', 17: 'User Attribute',
  18: 'Sym. Encrypted Integrity Protected Data', 19: 'Modification Detection Code',
  20: 'AEAD Encrypted Data', 21: 'Padding', 60: 'Private/Experimental'
};

function fmtDate(d) {
  if (!d) return '(none)';
  try { return new Date(d).toISOString(); } catch { return String(d); }
}

async function describeKey(armored) {
  const lines = [];
  let key;
  try {
    key = await openpgp.readKey({ armoredKey: armored });
  } catch (e) {
    return null;
  }
  const isPrivate = key.isPrivate();
  lines.push('Type: ' + (isPrivate ? 'PGP Private Key' : 'PGP Public Key'));
  try { lines.push('Primary Key ID: ' + key.getKeyID().toHex().toUpperCase()); } catch { /* ignore */ }
  try { lines.push('Fingerprint: ' + key.getFingerprint().toUpperCase()); } catch { /* ignore */ }
  try {
    const algoInfo = key.getAlgorithmInfo();
    let a = algoInfo.algorithm;
    if (algoInfo.curve) a += ' (' + algoInfo.curve + ')';
    if (algoInfo.bits) a += ' (' + algoInfo.bits + ' bits)';
    lines.push('Algorithm: ' + a);
  } catch { /* ignore */ }
  try { lines.push('Created: ' + fmtDate(key.getCreationTime())); } catch { /* ignore */ }
  try {
    const exp = await key.getExpirationTime();
    lines.push('Expires: ' + (exp === Infinity ? 'never' : fmtDate(exp)));
  } catch { /* ignore */ }
  try {
    const uids = key.getUserIDs();
    if (uids && uids.length) {
      lines.push('User IDs:');
      uids.forEach(u => lines.push('  - ' + u));
    }
  } catch { /* ignore */ }
  try {
    const subs = key.getSubkeys();
    if (subs && subs.length) {
      lines.push('Subkeys: ' + subs.length);
      subs.forEach(s => {
        try {
          const ai = s.getAlgorithmInfo();
          let a = ai.algorithm;
          if (ai.curve) a += ' (' + ai.curve + ')';
          if (ai.bits) a += ' (' + ai.bits + ' bits)';
          lines.push('  - ' + s.getKeyID().toHex().toUpperCase() + ' ' + a);
        } catch { /* ignore */ }
      });
    }
  } catch { /* ignore */ }

  // Packet dump
  try {
    const packets = key.toPacketList();
    lines.push('Packets: ' + packets.length);
    packets.forEach((p, i) => {
      const tag = (p.constructor && typeof p.constructor.tag === 'number') ? p.constructor.tag : undefined;
      const name = tag !== undefined && PACKET_TAGS[tag] ? PACKET_TAGS[tag] : (p.constructor ? p.constructor.name : 'Unknown');
      lines.push('  [' + i + '] tag ' + (tag !== undefined ? tag : '?') + ': ' + name);
    });
  } catch { /* ignore */ }

  return lines.join('\n');
}

function dumpPackets(lines, packets) {
  lines.push('Packets: ' + packets.length);
  packets.forEach((p, i) => {
    const tag = (p.constructor && typeof p.constructor.tag === 'number') ? p.constructor.tag : undefined;
    const name = tag !== undefined && PACKET_TAGS[tag] ? PACKET_TAGS[tag] : (p.constructor ? p.constructor.name : 'Unknown');
    let extra = '';
    try {
      if (tag === 1 && p.publicKeyID) extra = ' keyID=' + p.publicKeyID.toHex().toUpperCase();
      else if (tag === 2) {
        const issuer = p.issuerKeyID || (typeof p.getIssuerKeyID === 'function' ? p.getIssuerKeyID() : null);
        if (issuer && issuer.toHex) extra = ' issuer=' + issuer.toHex().toUpperCase();
        if (p.created) extra += ' created=' + fmtDate(p.created);
      } else if (tag === 4 && p.issuerKeyID) extra = ' keyID=' + p.issuerKeyID.toHex().toUpperCase();
      else if (tag === 11 && p.filename !== undefined) extra = ' filename=' + (p.filename || '(none)');
    } catch { /* ignore */ }
    lines.push('  [' + i + '] tag ' + (tag !== undefined ? tag : '?') + ': ' + name + extra);
  });
}

const ARMOR_TYPE_NAMES = {
  0: 'Multipart message (section)', 1: 'Multipart message (last)',
  2: 'Cleartext signed message', 3: 'PGP Message',
  4: 'PGP Public Key Block', 5: 'PGP Private Key Block', 6: 'PGP Signature'
};

async function describeMessage(armored) {
  const lines = [];
  let armorType;
  try {
    const unarmored = await openpgp.unarmor(armored);
    armorType = unarmored.type;
  } catch (e) {
    return null;
  }
  lines.push('Type: ' + (ARMOR_TYPE_NAMES[armorType] || ('PGP armor block (type ' + armorType + ')')));

  try {
    if (armorType === 2) {
      // Cleartext signed message
      const ct = await openpgp.readCleartextMessage({ cleartextMessage: armored });
      const packets = ct.signature && ct.signature.packets ? ct.signature.packets : [];
      dumpPackets(lines, packets);
      const txt = ct.getText();
      if (txt !== undefined) {
        lines.push('');
        lines.push('Signed text:');
        lines.push(txt);
      }
    } else if (armorType === 6) {
      const sig = await openpgp.readSignature({ armoredSignature: armored });
      dumpPackets(lines, sig.packets || []);
    } else {
      // message, multipart, or anything else with a packet list
      const msg = await openpgp.readMessage({ armoredMessage: armored });
      dumpPackets(lines, msg.packets || []);
      try {
        const ids = msg.getEncryptionKeyIDs();
        if (ids && ids.length) lines.push('Encryption Key IDs: ' + ids.map(k => k.toHex().toUpperCase()).join(', '));
      } catch { /* ignore */ }
      try {
        const sids = msg.getSigningKeyIDs();
        if (sids && sids.length) lines.push('Signing Key IDs: ' + sids.map(k => k.toHex().toUpperCase()).join(', '));
      } catch { /* ignore */ }
    }
  } catch (e) {
    lines.push('(packet detail unavailable: ' + e.message + ')');
  }
  return lines.join('\n');
}

export async function pgpParseKey(input) {
  const armored = clean(input).trim();
  if (!armored) return 'No PGP data supplied.';

  // Try as a key first, then as a message/signature.
  try {
    const keyDump = await describeKey(armored);
    if (keyDump) return keyDump;
  } catch { /* fall through */ }

  try {
    const msgDump = await describeMessage(armored);
    if (msgDump) return msgDump;
  } catch { /* fall through */ }

  return 'Unable to parse input as a PGP key, message, or signature. Expected an ASCII-armored PGP block.';
}
