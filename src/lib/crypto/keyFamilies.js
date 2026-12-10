// Key loading for the non-RSA families, on top of keyLoader.js.
//
// One call for every asymmetric op that is not RSA:
//   loadFamilyKey(value, { family, need, passphrase, opName, curve, level })
// family: 'ed25519' | 'ed448' | 'x25519' | 'x448' | 'ec' | 'mlkem' | 'mldsa' |
//         'slhdsa' | 'falcon' | 'hybrid' | 'dh'
// need:   'private' | 'public'
//
// Accepted forms (auto-detected):
//   - the whole output of the family's keygen op ("PrivateKey: ..", "PublicKey: ..",
//     "SecretKey: ..", "P: ..", "G: .."); the op picks the line it needs
//   - PEM / DER (hex, base64, attached file): PKCS#8, SPKI, SEC1 (EC), encrypted
//     PKCS#8 and encrypted OpenSSH (with Key passphrase), certificates
//   - JWK (EC, OKP), OpenSSH public lines and openssh-key-v1 private keys
//     (Ed25519, ECDSA)
//   - raw key bytes as hex / base64 / attached file (length checked)
//   - EC: raw scalar, uncompressed (04..) or compressed (02/03..) points
//   - ML-KEM / ML-DSA PKCS#8 with seed, expanded key or both (OpenSSL 3.5+),
//     SLH-DSA PKCS#8 (raw), SPKI for all three (NIST OIDs)
//   - DH: PKCS#8 / SPKI (dhKeyAgreement, X9.42), DH PARAMETERS, raw hex numbers
// A public key is derived from a private key where the scheme allows it.
// Errors name what was found and what the operation needs.

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ed448, x448 } from '@noble/curves/ed448.js';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  parseKeys, describeKey, dataUrlToBytes, hexToBytes, bytesToHex, base64ToBytes,
  isHexString, isBase64String, bytesToBigInt, bigIntToBytes, decryptKeyRecord, modPow
} from './keyLoader.js';

const OKP = {
  ed25519: { label: 'Ed25519', sk: 32, pk: 32, scheme: ed25519 },
  ed448: { label: 'Ed448', sk: 57, pk: 57, scheme: ed448 },
  x25519: { label: 'X25519', sk: 32, pk: 32, scheme: x25519 },
  x448: { label: 'X448', sk: 56, pk: 56, scheme: x448 }
};
export const EC_CURVES = {
  'P-256': { curve: p256, len: 32, ssh: 'nistp256', oid: '1.2.840.10045.3.1.7' },
  'P-384': { curve: p384, len: 48, ssh: 'nistp384', oid: '1.3.132.0.34' },
  'P-521': { curve: p521, len: 66, ssh: 'nistp521', oid: '1.3.132.0.35' },
  secp256k1: { curve: secp256k1, len: 32, ssh: null, oid: '1.3.132.0.10' }
};
export function normCurve(c) {
  const s = String(c || '').trim().toLowerCase().replace(/[_\s]/g, '-');
  if (['p-256', 'p256', 'prime256v1', 'secp256r1', 'nistp256'].includes(s)) return 'P-256';
  if (['p-384', 'p384', 'secp384r1', 'nistp384'].includes(s)) return 'P-384';
  if (['p-521', 'p521', 'secp521r1', 'nistp521'].includes(s)) return 'P-521';
  if (['secp256k1', 'k-256', 'k256'].includes(s)) return 'secp256k1';
  return null;
}
const MLKEM = { 512: ml_kem512, 768: ml_kem768, 1024: ml_kem1024 };
const MLDSA = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };
const MLKEM_K = { 512: 2, 768: 3, 1024: 4 };

const FAMILY_LABEL = {
  ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', ec: 'EC',
  mlkem: 'ML-KEM', mldsa: 'ML-DSA', slhdsa: 'SLH-DSA', falcon: 'Falcon', hybrid: 'hybrid KEM', dh: 'Diffie-Hellman'
};

// Which loader family a parsed record belongs to.
function recFamily(rec) {
  if (rec.kind === 'RSA') return 'rsa';
  const f = String(rec.family || '');
  if (f === 'Ed25519') return 'ed25519';
  if (f === 'Ed448') return 'ed448';
  if (f === 'X25519') return 'x25519';
  if (f === 'X448') return 'x448';
  if (f === 'EC') return 'ec';
  if (f.startsWith('ML-KEM')) return 'mlkem';
  if (f.startsWith('ML-DSA')) return 'mldsa';
  if (f.startsWith('SLH-DSA')) return 'slhdsa';
  if (f === 'DH') return 'dh';
  return 'other';
}

const strip0x = (s) => String(s).trim().replace(/^0x/i, '');
function tlvAt(b, o) {
  const tag = b[o]; let p = o + 1; let len = b[p++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p++]; }
  return { tag, vStart: p, vEnd: p + len, end: p + len };
}
function kidsOf(b, node) { const out = []; let p = node.vStart; while (p < node.vEnd) { const c = tlvAt(b, p); out.push(c); p = c.end; } return out; }

// ---------------------------------------------------------------------------
// labelled keygen output
// ---------------------------------------------------------------------------

function parseLabelled(text) {
  if (/-----BEGIN /.test(text)) return null;
  const lines = {};
  const re = /(^|\n)\s*(PrivateKey|SecretKey|PublicKey|P|G)\s*[:=]\s*([0-9a-fA-F]+)\s*(?=\n|$)/g;
  let m;
  while ((m = re.exec(text))) lines[m[2]] = m[3];
  if (!lines.PrivateKey && !lines.SecretKey && !lines.PublicKey) return null;
  const alg = /Algorithm:\s*([^\n(]+)/.exec(text);
  return { sk: lines.PrivateKey || lines.SecretKey || null, pk: lines.PublicKey || null, P: lines.P || null, G: lines.G || null, alg: alg ? alg[1].trim() : '' };
}
function familyFromAlgorithmLine(alg) {
  const a = alg.toLowerCase();
  if (!a) return null;
  if (/^(x25519mlkem|secp\d+r1mlkem|mlkem\d+x25519)/.test(a.replace(/[-\s]/g, ''))) return 'hybrid';
  if (a.startsWith('ed25519')) return 'ed25519';
  if (a.startsWith('ed448')) return 'ed448';
  if (a.startsWith('x25519')) return 'x25519';
  if (a.startsWith('x448')) return 'x448';
  if (a.startsWith('ml-kem')) return 'mlkem';
  if (a.startsWith('ml-dsa')) return 'mldsa';
  if (a.startsWith('slh-dsa')) return 'slhdsa';
  if (a.startsWith('falcon')) return 'falcon';
  if (a.startsWith('diffie-hellman')) return 'dh';
  if (a.startsWith('ecdsa') || a.startsWith('ec ') || a.startsWith('ecdh')) return 'ec';
  if (a.startsWith('rsa')) return 'rsa';
  return null;
}
function levelFromAlgorithmLine(alg) {
  const m = /(\d{2,4})/.exec(alg || '');
  return m ? m[1] : null;
}

// ---------------------------------------------------------------------------
// raw bytes
// ---------------------------------------------------------------------------

function rawBytes(text) {
  const t = String(text).trim();
  const du = dataUrlToBytes(t);
  if (du) return { bytes: du, as: 'attached file' };
  const c = strip0x(t).replace(/[\s:]/g, '');
  if (isHexString(c)) return { bytes: hexToBytes(c), as: 'hex' };
  if (isBase64String(c)) { try { return { bytes: base64ToBytes(c), as: 'base64' }; } catch { return null; } }
  return null;
}

// ---------------------------------------------------------------------------
// family normalisers: record -> { sk?, pk?, ... }
// ---------------------------------------------------------------------------

function okpFromRecord(fam, rec) {
  const out = { format: rec.format };
  if (rec.seed) out.sk = rec.seed;
  else if (rec.privOctet) {
    const o = rec.privOctet;
    out.sk = o[0] === 0x04 ? o.slice(tlvAt(o, 0).vStart, tlvAt(o, 0).vEnd) : o;
  } else if (rec.jwkD) out.sk = rec.jwkD;
  if (rec.pub) out.pk = rec.pub;
  else if (rec.jwkX) out.pk = rec.jwkX;
  return out;
}

function ecFromRecord(rec) {
  const out = { format: rec.format, curve: normCurve(rec.curve) || rec.curve };
  if (rec.ecPriv) out.sk = rec.ecPriv;
  else if (rec.privOctet) {
    // PKCS#8 wraps SEC1: SEQ { INT 1, OCTET d, [0] curve?, [1] pub? }
    const o = rec.privOctet;
    const top = tlvAt(o, 0);
    const k = kidsOf(o, top);
    out.sk = o.slice(k[1].vStart, k[1].vEnd);
    const p1 = k.find((x) => x.tag === 0xa1);
    if (p1 && !rec.pub) { const bs = tlvAt(o, p1.vStart); out.pk = o.slice(bs.vStart + 1, bs.vEnd); }
  } else if (rec.jwkD) out.sk = rec.jwkD;
  if (rec.pub) out.pk = rec.pub;
  else if (rec.jwkX && rec.jwkY) out.pk = Uint8Array.from([4, ...rec.jwkX, ...rec.jwkY]);
  return out;
}

function pqFromRecord(fam, rec) {
  const name = String(rec.family);
  const level = fam === 'slhdsa' ? name.replace(/^SLH-DSA-/, '').toLowerCase().replace(/^(sha2|shake)-/, '$1-') : (/(\d+)$/.exec(name) || [])[1];
  const out = { format: rec.format, level };
  if (rec.privOctet) {
    const o = rec.privOctet;
    if (fam === 'slhdsa') out.sk = o;
    else if (o[0] === 0x30) {
      const k = kidsOf(o, tlvAt(o, 0));
      for (const x of k) {
        const v = o.slice(x.vStart, x.vEnd);
        if (x.tag === 0x04 && v.length <= 64) out.seed = v; else if (x.tag === 0x04) out.sk = v;
      }
    } else if (o[0] === 0x80) out.seed = o.slice(tlvAt(o, 0).vStart, tlvAt(o, 0).vEnd);
    else if (o[0] === 0x04) out.sk = o.slice(tlvAt(o, 0).vStart, tlvAt(o, 0).vEnd);
  }
  if (rec.pub) out.pk = rec.pub;
  return out;
}

function dhFromRecord(rec) {
  const out = { format: rec.format, params: rec.params || null };
  const int = (b) => { const t = tlvAt(b, 0); return bytesToBigInt(b.slice(t.vStart, t.vEnd)); };
  if (rec.privOctet) out.x = int(rec.privOctet);
  if (rec.pub) out.y = int(rec.pub);
  return out;
}

// ---------------------------------------------------------------------------
// completing a key: derive public, check lengths, pick scheme parameters
// ---------------------------------------------------------------------------

function slhScheme(level) { return level; }

function complete(fam, k, hints) {
  if (OKP[fam]) {
    const S = OKP[fam];
    if (k.sk && k.sk.length !== S.sk) throw new Error(`${S.label} private key must be ${S.sk} bytes, got ${k.sk.length}`);
    if (k.pk && k.pk.length !== S.pk) throw new Error(`${S.label} public key must be ${S.pk} bytes, got ${k.pk.length}`);
    if (k.sk && !k.pk) { k.pk = S.scheme.getPublicKey(k.sk); k.derived = true; }
    k.label = S.label;
    return k;
  }
  if (fam === 'ec') {
    let cname = normCurve(k.curve) || null;
    const hinted = normCurve(hints.curve);
    if (!cname && k.pk) {
      for (const [n, C] of Object.entries(EC_CURVES)) if ((k.pk.length === 2 * C.len + 1 && k.pk[0] === 4) || (k.pk.length === C.len + 1 && (k.pk[0] === 2 || k.pk[0] === 3))) { cname = n; if (n === hinted) break; }
      if (hinted && EC_CURVES[hinted] && (k.pk.length === 2 * EC_CURVES[hinted].len + 1 || k.pk.length === EC_CURVES[hinted].len + 1)) cname = hinted;
    }
    if (!cname) cname = hinted || 'P-256';
    const C = EC_CURVES[cname];
    if (!C) throw new Error(`curve ${k.curve} is not supported (P-256, P-384, P-521, secp256k1)`);
    if (k.sk) {
      let d = k.sk;
      while (d.length > C.len && d[0] === 0) d = d.slice(1);
      if (d.length < C.len) { const p = new Uint8Array(C.len); p.set(d, C.len - d.length); d = p; }
      if (d.length !== C.len) throw new Error(`${cname} private scalar must be ${C.len} bytes, got ${k.sk.length}`);
      k.sk = d;
      if (!k.pk) { k.pk = C.curve.getPublicKey(d, false); k.derived = true; }
    }
    if (k.pk) {
      try { k.pk = C.curve.Point.fromBytes(k.pk).toBytes(false); }
      catch { throw new Error(`the public point is not on curve ${cname}`); }
    }
    k.curve = cname; k.label = `EC ${cname}`;
    if (hinted && hinted !== cname) k.note = `key is on ${cname} (the Curve setting ${hinted} is ignored)`;
    return k;
  }
  if (fam === 'mlkem') {
    const level = String(k.level || hints.level || 768);
    const S = MLKEM[level];
    if (!S) throw new Error(`unknown ML-KEM level ${level}`);
    if (k.seed) { const kp = S.keygen(k.seed); k.sk = k.sk || kp.secretKey; k.pk = k.pk || kp.publicKey; }
    if (k.sk && k.sk.length !== S.lengths.secretKey) throw new Error(`ML-KEM-${level} secret key must be ${S.lengths.secretKey} bytes, got ${k.sk.length}`);
    if (k.pk && k.pk.length !== S.lengths.publicKey) throw new Error(`ML-KEM-${level} public key must be ${S.lengths.publicKey} bytes, got ${k.pk.length}`);
    if (k.sk && !k.pk) { const kk = MLKEM_K[level]; k.pk = k.sk.slice(384 * kk, 384 * kk + 384 * kk + 32); k.derived = true; }
    k.level = level; k.label = `ML-KEM-${level}`;
    return k;
  }
  if (fam === 'mldsa') {
    const level = String(k.level || hints.level || 65);
    const S = MLDSA[level];
    if (!S) throw new Error(`unknown ML-DSA level ${level}`);
    if (k.seed) { const kp = S.keygen(k.seed); k.sk = k.sk || kp.secretKey; k.pk = k.pk || kp.publicKey; }
    if (k.sk && k.sk.length !== S.lengths.secretKey) throw new Error(`ML-DSA-${level} secret key must be ${S.lengths.secretKey} bytes, got ${k.sk.length}`);
    if (k.pk && k.pk.length !== S.lengths.publicKey) throw new Error(`ML-DSA-${level} public key must be ${S.lengths.publicKey} bytes, got ${k.pk.length}`);
    k.level = level; k.label = `ML-DSA-${level}`;
    return k;
  }
  if (fam === 'slhdsa') {
    const level = String(k.level || hints.level || 'sha2-128f');
    if (k.sk && !k.pk) { k.pk = k.sk.slice(k.sk.length / 2); k.derived = true; }
    k.level = level; k.label = `SLH-DSA-${level}`;
    return k;
  }
  if (fam === 'dh') {
    if (!k.params && hints.p) k.params = { p: hints.p, g: hints.g || 2n };
    if (k.x != null && k.y == null && k.params) { k.y = modPow(k.params.g, k.x, k.params.p); k.derived = true; }
    k.label = 'Diffie-Hellman';
    return k;
  }
  k.label = FAMILY_LABEL[fam];
  return k;
}

// ---------------------------------------------------------------------------
// main entry points
// ---------------------------------------------------------------------------

function needText(fam, need, hints) {
  const lvl = hints.levelLabel ? ` ${hints.levelLabel}` : '';
  return `${FAMILY_LABEL[fam]}${lvl} ${need} key`;
}
const an = (w) => (/^[AEIOUX]/i.test(String(w)) && !/^(EU|UNI)/i.test(String(w)) ? 'an' : 'a');

// Gather the key material for `fam` from `value` (sync). Encrypted keys are
// returned as { encrypted: rec } for the async wrapper.
function gather(value, fam, need, hints) {
  const text = String(value == null ? '' : value);
  if (!text.trim()) throw new Error(`no key given; paste, attach or generate ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
  const who = hints.opName ? `${hints.opName} needs` : 'this operation needs';

  // 1. keygen output with labelled lines
  const lab = parseLabelled(text);
  if (lab) {
    const lf = familyFromAlgorithmLine(lab.alg);
    if (lf && lf !== fam && !(fam === 'hybrid' && lf === 'hybrid')) {
      throw new Error(`this is ${/^[AEIOU]/i.test(lab.alg) ? 'an' : 'a'} ${lab.alg} key (keygen output); ${who} ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
    }
    const k = { format: 'keygen output', fromLines: true };
    if (fam === 'dh') {
      if (lab.sk) k.x = BigInt('0x' + lab.sk);
      if (lab.pk) k.y = BigInt('0x' + lab.pk);
      if (lab.P) k.params = { p: BigInt('0x' + lab.P), g: lab.G ? BigInt('0x' + lab.G) : 2n };
    } else {
      if (lab.sk) k.sk = hexToBytes(lab.sk);
      if (lab.pk) k.pk = hexToBytes(lab.pk);
    }
    if (lf && lab.alg) k.level = fam === 'slhdsa' ? (/(sha2|shake)-\d+[sf]/i.exec(lab.alg) || [])[0] : levelFromAlgorithmLine(lab.alg);
    if (k.level && fam === 'slhdsa') k.level = k.level.toLowerCase();
    if (fam === 'ec' && /P-\d{3}|secp256k1/i.test(lab.alg)) k.curve = (/P-\d{3}|secp256k1/i.exec(lab.alg) || [])[0];
    return k;
  }

  // 2. structured forms
  let parsed = null;
  try { parsed = parseKeys(text); } catch { parsed = null; }
  if (parsed && parsed.keys.length) {
    const recs = parsed.keys;
    const mine = recs.filter((r) => recFamily(r) === fam || (r.kind === 'encrypted'));
    if (!mine.length) {
      throw new Error(`this is ${describeKey(recs[0])}; ${who} ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
    }
    const priv = mine.find((r) => r.isPrivate && r.kind !== 'encrypted');
    const enc = mine.find((r) => r.kind === 'encrypted');
    const pub = mine.find((r) => !r.isPrivate);
    let rec = need === 'private' ? (priv || enc) : (pub || priv || enc);
    if (!rec) {
      if (need === 'private') throw new Error(`this is ${describeKey(mine[0])}; ${who} ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
      rec = mine[0];
    }
    if (rec.kind === 'encrypted') {
      if (need === 'public' && rec.publicPart && recFamily(rec.publicPart) === fam) rec = rec.publicPart;
      else return { encrypted: rec };
    }
    const k = OKP[fam] ? okpFromRecord(fam, rec) : fam === 'ec' ? ecFromRecord(rec) : (fam === 'mlkem' || fam === 'mldsa' || fam === 'slhdsa') ? pqFromRecord(fam, rec) : fam === 'dh' ? dhFromRecord(rec) : { format: rec.format };
    // a separate public record (e.g. PKCS#8 + SPKI pasted together)
    if (pub && pub !== rec && need === 'private') {
      const pk = OKP[fam] ? okpFromRecord(fam, pub).pk : fam === 'ec' ? ecFromRecord(pub).pk : pub.pub;
      if (pk && !k.pk) k.pk = pk;
    }
    if (fam === 'dh' && !k.params) { const pr = recs.find((r) => r.params); if (pr) k.params = pr.params; }
    if (need === 'private' && !k.sk && k.x == null && !k.seed) throw new Error(`this is ${describeKey(rec)}; ${who} ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
    return k;
  }

  // 3. raw bytes
  const raw = rawBytes(text);
  if (raw) {
    const b = raw.bytes;
    const k = { format: `raw ${raw.as}` };
    if (fam === 'dh') { if (need === 'private') k.x = bytesToBigInt(b); else k.y = bytesToBigInt(b); return k; }
    if (fam === 'ec') {
      const isPoint = (b[0] === 4 || b[0] === 2 || b[0] === 3) && [33, 49, 67, 65, 97, 133].includes(b.length);
      if (isPoint) { if (need === 'private') throw new Error(`this is a ${b.length}-byte EC public point (${raw.as}); ${who} an EC private key`); k.pk = b; }
      else { if (need === 'public' && ![32, 48, 66].includes(b.length)) throw new Error(`${b.length} bytes (${raw.as}) is not an EC point or scalar`); k.sk = b; }
      return k;
    }
    if (OKP[fam]) {
      const S = OKP[fam];
      const len = need === 'private' ? S.sk : S.pk;
      if (b.length === 64 && fam === 'ed25519' && need === 'private') { k.sk = b.slice(0, 32); k.pk = b.slice(32); return k; } // seed||pk (NaCl / OpenSSH form)
      if (b.length !== len) throw new Error(`${S.label} ${need} key must be ${len} bytes; got ${b.length} bytes (read as ${raw.as})`);
      if (need === 'private') k.sk = b; else k.pk = b;
      return k;
    }
    if (need === 'private') k.sk = b; else k.pk = b;
    return k;
  }
  const err = parsed && parsed.errors && parsed.errors.length ? parsed.errors[0] : 'unrecognised format';
  throw new Error(`could not read the key (${err}); ${who} ${an(FAMILY_LABEL[fam])} ${needText(fam, need, hints)}`);
}

/**
 * Load a key of `family` (async: decrypts encrypted keys with `passphrase`).
 * Returns { label, sk?, pk?, curve?, level?, params?, x?, y?, format, derived? }.
 */
export async function loadFamilyKey(value, { family, need = 'private', passphrase = '', opName = '', curve, level, p, g } = {}) {
  const hints = { opName, curve, level, p, g };
  let k = gather(value, family, need, hints);
  if (k.encrypted) {
    const rec = await decryptKeyRecord(k.encrypted, passphrase, opName);
    if (recFamily(rec) !== family) throw new Error(`this is ${describeKey(rec)}; ${opName || 'this operation'} needs ${an(FAMILY_LABEL[family])} ${needText(family, need, hints)}`);
    k = OKP[family] ? okpFromRecord(family, rec) : family === 'ec' ? ecFromRecord(rec) : (family === 'mlkem' || family === 'mldsa' || family === 'slhdsa') ? pqFromRecord(family, rec) : family === 'dh' ? dhFromRecord(rec) : { format: rec.format };
    k.format = rec.format;
  }
  k = complete(family, k, hints);
  if (need === 'private' && !k.sk && k.x == null) throw new Error(`${opName || 'this operation'} needs the private key, but only a public key was found (${k.format})`);
  if (need === 'public' && !k.pk && k.y == null) throw new Error(`${opName || 'this operation'} needs the public key, and it cannot be derived from this ${k.label} private key (${k.format}) - paste the public key too`);
  return k;
}

/** UI summary for a family key field (sync, never throws). */
export function summarizeFamilyKey(value, family, need, hints = {}) {
  const s = String(value == null ? '' : value);
  if (!s.trim()) return null;
  try {
    let k = gather(s, family, need, hints);
    if (k.encrypted) return { ok: true, keys: 1, text: `${k.encrypted.format}, needs passphrase` };
    k = complete(family, k, hints);
    const halves = [k.sk || k.x != null ? 'private' : null, k.pk || k.y != null ? 'public' : null].filter(Boolean).join(' + ');
    const uses = need === 'private' ? 'uses the private key' : (k.derived && need === 'public' ? 'public key derived from the private key' : 'uses the public key');
    const fp = k.pk ? bytesToHex(k.pk).slice(0, 16) : '';
    return { ok: true, keys: 1, text: `${k.label} ${halves} (${k.format})${k.note ? ' - ' + k.note : ''}`, uses, fingerprint: '', pkPrefix: fp };
  } catch (e) {
    return { ok: false, keys: 0, text: e.message, warn: e.message };
  }
}

export { bigIntToBytes, bytesToHex, hexToBytes };
