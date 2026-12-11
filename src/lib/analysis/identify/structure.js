// Rule-based head for modern cryptography material, password hashes and
// structured formats. Structure decides here, not a model: it reuses the
// repo's own recognisers and only describes what the bytes ARE and where to
// open them next.
//   - viewers/registry.js detectAll: keys, certificates, CSRs, CRLs, PKCS#7/#12,
//     JWT/JWE/JWK, SSH and OpenPGP material, tokens, serialized formats
//   - binary/fileIdentify.js identifyFile: containers and file types (bytes)
//   - analysis/detect.js: crypto artefacts not covered above (e.g. openssl enc text)
//   - hashing/identifyHash.js: password-hash strings and digest length families
//   - opaque-ciphertext facts: length, block multiples, repeated blocks, entropy,
//     length layouts ("consistent with", never asserted)
import { identifyHash } from '../../hashing/identifyHash.js';
import { entropy } from './layers.js';

const CRYPTO_GROUPS = new Set(['PKI and keys', 'Tokens', 'Network auth']);
const r4 = (v) => Math.round(v * 10000) / 10000;

function hexOrB64Bytes(text) {
  const t = text.trim();
  const c = t.replace(/\s+/g, '');
  if (c.length >= 16 && c.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(c)) {
    const out = new Uint8Array(c.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
    return { bytes: out, format: 'Hex' };
  }
  // Base64 only when it looks like Base64: no word spaces (line breaks allowed),
  // mixed character classes, and a valid length
  const wordy = /\S\s+\S/.test(t.replace(/\r?\n/g, ''));
  const mixed = /[a-z]/.test(c) && /[A-Z]/.test(c) && (/[0-9+/_-]/.test(c) || /=$/.test(c));
  if (!wordy && mixed && c.length >= 16 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(c) && c.length % 4 !== 1) {
    try {
      let s = c.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''); while (s.length % 4) s += '=';
      const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return { bytes: out, format: 'Base64' };
    } catch { return null; }
  }
  return null;
}

// --- password hashes / digests ------------------------------------------------
export function hashHypotheses(text, ops) {
  const t = String(text).trim();
  if (!t || t.length > 300 || /\s/.test(t)) return [];
  const rep = identifyHash(t);
  const hy = [];
  const sec = (name) => { const m = rep.split('\n\n').find(b => b.startsWith(name)); return m ? m.split('\n').slice(1).map(l => l.replace(/^\s*\d+\.\s*/, '').trim()).filter(Boolean) : []; };
  const identified = sec('Identified (high confidence):');
  const cands = sec('Candidates (length/charset-based, not certain):').concat(sec('Other candidates:'));
  const verify = ops.has('verify_password_hash') ? 'verify_password_hash' : 'identify_hash';
  if (identified.length) {
    const name = identified[0];
    const facts = { format: name, length: t.length };
    const bc = t.match(/^\$2[abxy]\$(\d{2})\$/); if (bc) facts.cost = Number(bc[1]);
    const rounds = t.match(/rounds=(\d+)/); if (rounds) facts.rounds = Number(rounds[1]);
    hy.push({ head: 'hash', family: 'password-hash', label: 'Password hash: ' + name + (facts.cost ? ', cost ' + facts.cost : ''), p: 0.97, evidence: facts, next: [{ kind: 'op', id: verify }, { kind: 'op', id: 'identify_hash' }] });
    return hy;
  }
  const isHex = /^[0-9a-fA-F]+$/.test(t);
  if (cands.length && isHex) {
    const bytes = t.length / 2;
    hy.push({ head: 'hash', family: 'digest-length', label: `${t.length} hex characters: ${cands[0]}-length digest (several algorithms share this length)`, p: 0.6,
      evidence: { length: t.length, bytes, sameLength: cands.slice(0, 6) }, next: [{ kind: 'op', id: 'identify_hash' }] });
  } else if (cands.length && cands.some(c => /base64/.test(c))) {
    hy.push({ head: 'hash', family: 'digest-length', label: `${t.length} Base64 characters: ${cands[0].replace(' [candidate]', '').replace(' (base64)', '')}-length digest in Base64, or any value of that size`, p: 0.35,
      evidence: { length: t.length, sameLength: cands.slice(0, 4) }, next: [{ kind: 'op', id: 'identify_hash' }] });
  } else if (cands.length && /descrypt/.test(cands[0]) && !/^[a-z]+$/i.test(t)) {
    hy.push({ head: 'hash', family: 'password-hash', label: 'Possibly a traditional DES crypt hash (13 characters)', p: 0.3, evidence: { length: 13 }, next: [{ kind: 'op', id: verify }] });
  }
  return hy;
}

// --- opaque ciphertext facts ----------------------------------------------------
export function opaqueFacts(bytes) {
  const n = bytes.length;
  const H = entropy(bytes);
  const blocks = new Map(); let repeated = 0;
  for (let i = 0; i + 16 <= n; i += 16) { const k = Array.from(bytes.subarray(i, i + 16)).join(','); const c = blocks.get(k) || 0; if (c) repeated++; blocks.set(k, c + 1); }
  const layouts = [];
  if (n === 16 || n === 32) layouts.push(`${n} bytes: consistent with a ${n * 8}-bit key, digest or single block`);
  if (n > 28) layouts.push(`consistent with 12-byte nonce + ${n - 28} bytes data + 16-byte tag (AEAD layout)`);
  if (n % 16 === 0 && n >= 32) layouts.push(`consistent with 16-byte IV + ${n / 16 - 1} block(s) of 16 bytes (CBC layout)`);
  const observations = [];
  if (repeated) observations.push(`repeated blocks: ${repeated} of ${Math.floor(n / 16)} 16-byte blocks repeat - typical when a block cipher is used without chaining`);
  return { bytes: n, multipleOf8: n % 8 === 0, multipleOf16: n % 16 === 0, entropy: r4(H), repeatedBlocks: repeated, layouts, observations };
}

function highEntropy(bytes) {
  const n = bytes.length; if (n < 16) return false;
  const H = entropy(bytes);
  // the maximum entropy reachable with n samples is log2(min(n, 256))
  const cap = Math.log2(Math.min(n, 256));
  return H >= cap * 0.92 || H >= 7.2;
}

function inputFormatOf(isBytes, layers) {
  if (isBytes) return 'File';
  const l = (layers || []).join(' ').toLowerCase();
  if (/hex/.test(l)) return 'Hex';
  if (/base64/.test(l)) return 'Base64';
  return 'Text';
}

/**
 * identifyStructure(input, { ops }) -> hypotheses (ranked) for modern-crypto material,
 * structured formats and opaque data. input: string or Uint8Array.
 */
export async function identifyStructure(input, opts = {}) {
  const ops = opts.ops || new Set();
  const isBytes = input instanceof Uint8Array;
  const text = isBytes ? null : String(input);
  const hy = [];
  if (text != null) hy.push(...hashHypotheses(text, ops));
  if (hy.length && hy[0].p >= 0.9) return hy;

  // structured viewers (keys, certificates, tokens, PGP, serialized formats)
  let covered = false;
  try {
    const { detectAll } = await import('../../viewers/registry.js');
    const rows = await detectAll(input, { limits: { maxDetectMs: opts.budgetMs || 400 } });
    for (const r of rows.slice(0, 6)) {
      // rows between 0.45 and 0.6 that parse are kept as low-confidence candidates (never a verdict)
      if (r.parsed === false || r.confidence < 0.45 || (r.confidence < 0.6 && (r.parsed !== true || hy.some(h => h.p >= 0.6)))) continue;
      if (r.viewer.id === 'asn1' && rows.some(x => x !== r && x.parsed !== false && x.confidence >= 0.6)) continue;
      const crypto = CRYPTO_GROUPS.has(r.viewer.group);
      const summary = (r.result && Array.isArray(r.result.summary) ? r.result.summary : []).slice(0, 5).map(s => [s.label, String(s.value).slice(0, 80)]);
      const pem = (r.layers || []).find(l => /^PEM /.test(l));
      const keyFact = summary.find(([k]) => k === 'Key' || k === 'Type');
      const label = r.viewer.label + (pem ? ' [' + pem.slice(4) + ']' : '') + (keyFact ? ': ' + keyFact[1] : '');
      hy.push({
        head: crypto ? 'crypto' : 'format', family: r.viewer.id, label, p: r4(Math.min(0.99, r.confidence)),
        evidence: { layers: r.layers || [], summary: Object.fromEntries(summary) },
        next: [{ kind: 'view', id: 'structured', viewer: r.viewer.id, inputFormat: inputFormatOf(isBytes, r.layers) }],
      });
      if (crypto) covered = true;
    }
  } catch { /* viewers unavailable: other heads still answer */ }

  // file containers for bytes
  let bytes = isBytes ? input : null, bytesFormat = 'File';
  if (!bytes && text) { const d = hexOrB64Bytes(text); if (d) { bytes = d.bytes; bytesFormat = d.format; } }
  if (bytes && bytes.length) {
    try {
      const { identifyFile } = await import('../../binary/fileIdentify.js');
      const f = identifyFile(bytes);
      if (f && f.id !== 'unknown' && f.confidence !== 'low' && f.family !== 'text' && !/text/i.test(f.id) && !hy.some(h => h.label === f.type)) {
        hy.push({ head: f.family === 'certificate' ? 'crypto' : 'file', family: f.id, label: f.type, p: f.confidence === 'high' ? 0.9 : 0.6,
          evidence: { how: f.how, ...(f.detail ? { detail: f.detail } : {}) },
          next: f.id === 'openssl_enc' ? [{ kind: 'op', id: 'openssl_enc_decrypt', inputFormat: bytesFormat }]
            : f.family === 'certificate' ? [{ kind: 'view', id: 'structured', inputFormat: bytesFormat }, { kind: 'view', id: 'binary', inputFormat: bytesFormat }]
              : [{ kind: 'view', id: 'binary', inputFormat: bytesFormat }] });
        if (f.family === 'certificate') covered = true;
      }
    } catch { /* ignore */ }
  }
  // crypto artefacts in text that the viewers do not parse (openssl enc in Base64, ...)
  if (text && !covered) {
    try {
      const { detectInput } = await import('../detect.js');
      const d = detectInput(text);
      for (const f of d.findings) {
        if (f.category !== 'CRYPTO' || (f.confidence !== 'certain' && f.confidence !== 'likely')) continue;
        if (hy.some(h => h.label === f.name)) continue;
        const salted = /Salted__/.test(f.name);
        // armour inside prose ("paste the -----BEGIN CERTIFICATE----- block") is not the artefact itself
        if (!salted && !/^(-----BEGIN |ssh-|ecdsa-|eyJ|\$|\{)/.test(text.trim())) continue;
        hy.push({ head: 'crypto', family: salted ? 'openssl_enc' : 'crypto-artefact', label: f.name, p: f.confidence === 'certain' ? 0.9 : 0.7,
          evidence: f.detail ? { detail: String(f.detail).slice(0, 120) } : {},
          next: salted ? [{ kind: 'op', id: 'openssl_enc_decrypt', inputFormat: 'Base64' }] : [{ kind: 'op', id: 'crypto_detect' }] });
        covered = true;
      }
    } catch { /* ignore */ }
  }
  // opaque data: only the facts the structure gives
  const facts = bytes && bytes.length >= 16 ? opaqueFacts(bytes) : null;
  if (!hy.some(h => h.p >= 0.6) && facts && (highEntropy(bytes) || (facts.repeatedBlocks && facts.multipleOf16 && facts.entropy >= 3)) && (isBytes || bytes.length >= 16)) {
    hy.push({ head: 'opaque', family: 'opaque', label: 'High-entropy bytes: encrypted, compressed or random', p: null,
      evidence: { inputFormat: bytesFormat, ...facts }, next: [{ kind: 'view', id: 'binary', inputFormat: bytesFormat }] });
  }
  // a recognised crypto structure makes the bare length-family guess moot
  const out = hy.some(h => h.head === 'crypto' && h.p >= 0.85) ? hy.filter(h => h.family !== 'digest-length') : hy;
  out.sort((a, b) => (b.p ?? 0.5) - (a.p ?? 0.5));
  return out;
}
