// Generic "Verify Signature": the key type comes from the key.
//   RSA      -> RSASSA-PSS (salt auto-detect or fixed) / PKCS#1 v1.5, chosen hash
//   EC       -> ECDSA over the chosen hash, signature DER or raw r||s
//   Ed25519 / Ed448 -> pure EdDSA (no context)
// Returns true / false like the original op (stored recipes compare it).
// Legacy: the op was fixed RSA-PSS / SHA-256 / salt 32 over the UTF-8 text.
// Scheme 'auto' (the default) tries PSS with the salt detected from the
// signature (covers salt 32) and then PKCS#1 v1.5, so every signature the old
// op accepted is still accepted.

import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { parseKeys, loadRsaKey, importRsaWebCrypto, decodeBinaryCandidates, dataUrlToBytes, hexToBytes, base64ToBytes, HASH_FNS } from '../crypto/keyLoader.js';
import { loadFamilyKey, EC_CURVES } from '../crypto/keyFamilies.js';
import { pssVerifyRaw } from './sigVariants.js';

const HASH_NAMES = { 'SHA-1': 'SHA-1', 'SHA-256': 'SHA-256', 'SHA-384': 'SHA-384', 'SHA-512': 'SHA-512' };
function normHash(h) {
  const v = String(h || '').trim().toUpperCase().replace(/^SHA(\d)/, 'SHA-$1');
  return HASH_NAMES[v] || 'SHA-256';
}

// Message candidates. The pipeline hands this op file bytes as a latin1
// string, typed text as a JS string: in auto both readings are tried (they
// only differ when the text has characters 0x80-0xFF).
function messageCandidates(input, fmt) {
  if (input instanceof Uint8Array) return [input];
  const s = String(input == null ? '' : input);
  const du = dataUrlToBytes(s);
  if (du) return [du];
  const f = String(fmt || 'auto').toLowerCase();
  const utf8 = new TextEncoder().encode(s);
  if (f === 'text') return [utf8];
  if (f === 'hex') return [hexToBytes(s.trim())];
  if (f === 'base64') return [base64ToBytes(s)];
  let latin = null;
  if (!/[^\u0000-ÿ]/.test(s)) { latin = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) latin[i] = s.charCodeAt(i); }
  if (f === 'bytes') {
    if (!latin) throw new Error('message has characters above U+00FF, so it is not raw bytes; choose Text');
    return [latin];
  }
  return latin && /[\u0080-ÿ]/.test(s) ? [utf8, latin] : [utf8];
}

function signatureCandidates(signature, fits) {
  const s = String(signature == null ? '' : signature).trim();
  if (!s) throw new Error('no signature given');
  const c = decodeBinaryCandidates(s, 'auto', fits);
  return c.map((x) => x.bytes);
}

function detectKey(publicKey) {
  const { keys, errors } = parseKeys(publicKey);
  if (!keys.length) throw new Error(`could not read the public key${errors.length ? ': ' + errors[0] : ''}`);
  const rec = keys.find((k) => !k.isPrivate) || keys[0];
  if (rec.kind === 'RSA') return 'rsa';
  const f = String(rec.family || (rec.publicPart && rec.publicPart.family) || '');
  if (rec.kind === 'encrypted' && rec.publicPart && rec.publicPart.kind === 'RSA') return 'rsa';
  if (f === 'EC') return 'ec';
  if (f === 'Ed25519') return 'ed25519';
  if (f === 'Ed448') return 'ed448';
  throw new Error(`this is ${f || rec.kind || 'an unsupported'} key; Verify Signature takes RSA, EC (ECDSA), Ed25519 or Ed448 public keys`);
}

function parseSalt(v) {
  const t = String(v == null ? '' : v).trim().toLowerCase();
  if (t === '' || t === 'auto') return 'auto';
  if (t === 'digest' || t === 'hash') return 'digest';
  if (t === 'max') return 'max';
  const n = parseInt(t, 10);
  if (!Number.isFinite(n) || n < 0) throw new Error(`salt length "${v}" is not valid (auto, digest, max or a number of bytes)`);
  return n;
}

export async function verifySignatureGeneric(input, signature, publicKey, sigScheme = 'auto', sigHash = 'SHA-256', verifySaltLength = 'auto', verifyMsgFormat = 'auto') {
  const fam = detectKey(publicKey);
  const msgs = messageCandidates(input, verifyMsgFormat);
  const hash = normHash(sigHash);
  const scheme = String(sigScheme || 'auto').toLowerCase();

  if (fam === 'rsa') {
    const k = await loadRsaKey(publicKey, { need: 'public', opName: 'Verify Signature' });
    const kLen = Math.ceil(k.bits / 8);
    const sigs = signatureCandidates(signature, (b) => b.length === kLen);
    if (!sigs.some((b) => b.length === kLen)) throw new Error(`signature is ${sigs[0].length} bytes, an RSA-${k.bits} signature is ${kLen} bytes`);
    const tryPss = scheme === 'auto' || scheme === 'pss';
    const tryV15 = scheme === 'auto' || scheme === 'pkcs1v15';
    if (!tryPss && !tryV15) throw new Error(`scheme "${sigScheme}" does not apply to an RSA key (auto, pss or pkcs1v15)`);
    let salt = parseSalt(verifySaltLength);
    const hLen = HASH_FNS[hash](new Uint8Array(0)).length;
    if (salt === 'digest') salt = hLen;
    else if (salt === 'max') salt = Math.ceil((k.bits - 1) / 8) - hLen - 2;
    let v15Key = null;
    for (const sig of sigs.filter((b) => b.length === kLen)) {
      for (const m of msgs) {
        if (tryPss && pssVerifyRaw(k, hash, m, sig, salt)) return true;
        if (tryV15) {
          v15Key = v15Key || await importRsaWebCrypto(k, 'RSASSA-PKCS1-v1_5', hash, ['verify']);
          if (await globalThis.crypto.subtle.verify('RSASSA-PKCS1-v1_5', v15Key, sig, m)) return true;
        }
      }
    }
    return false;
  }

  if (scheme !== 'auto' && !(fam === 'ec' && scheme === 'ecdsa') && !(fam !== 'ec' && scheme === 'eddsa')) {
    throw new Error(`scheme "${sigScheme}" does not apply to ${fam === 'ec' ? 'an EC key (use auto or ecdsa)' : 'an EdDSA key (use auto or eddsa)'}`);
  }

  if (fam === 'ec') {
    const k = await loadFamilyKey(publicKey, { family: 'ec', need: 'public', opName: 'Verify Signature' });
    const E = EC_CURVES[k.curve];
    const C = E.curve;
    // raw r||s by length, otherwise DER
    const parse = (b) => {
      const out = [];
      if (b.length === 2 * E.len) { try { out.push(C.Signature.fromBytes(b, 'compact')); } catch { /* not raw */ } }
      if (b[0] === 0x30) { try { out.push(C.Signature.fromBytes(b, 'der')); } catch { /* not DER */ } }
      return out;
    };
    const sigs = signatureCandidates(signature, (b) => parse(b).length > 0).flatMap(parse);
    if (!sigs.length) throw new Error(`signature is neither DER nor a ${2 * E.len}-byte raw r||s for ${k.curve}`);
    for (const m of msgs) {
      const digest = HASH_FNS[hash](m);
      for (const S of sigs) {
        try { if (C.verify(S.toBytes('compact'), digest, k.pk, { prehash: false, lowS: false })) return true; } catch { /* invalid */ }
      }
    }
    return false;
  }

  const scheme2 = fam === 'ed25519' ? ed25519 : ed448;
  const sigLen = fam === 'ed25519' ? 64 : 114;
  const k = await loadFamilyKey(publicKey, { family: fam, need: 'public', opName: 'Verify Signature' });
  const sigs = signatureCandidates(signature, (b) => b.length === sigLen).filter((b) => b.length === sigLen);
  if (!sigs.length) throw new Error(`${fam === 'ed25519' ? 'Ed25519' : 'Ed448'} signatures are ${sigLen} bytes`);
  for (const sig of sigs) for (const m of msgs) {
    try { if (scheme2.verify(sig, m, k.pk)) return true; } catch { /* invalid */ }
  }
  return false;
}
