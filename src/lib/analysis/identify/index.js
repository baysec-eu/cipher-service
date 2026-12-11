// Identify engine: "what is this, and what do I open next?"
//
//   identify(input, opts) -> Promise<{
//     verdict: 'identified' | 'uncertain' | 'insufficient' | 'unknown',
//     hypotheses: [{ head, family, label, p, sub?, subLabel?, evidence, next: [...] }],
//     layers: { chain, final } | null,     // recursive decode chain (head 2)
//     classical: { ... } | null,           // classical-cipher head output (head 1)
//     ms
//   }>
//
// Heads: structure (modern crypto, hashes, formats - rule based), layers
// (recursive decoding, validated by actually decoding), classical (calibrated
// MLP over ciphertext statistics, English + Polish). p is a calibrated
// probability for the classical head and a structure confidence for the rule
// heads (both measured on held-out sets, see scripts/identify/eval.mjs);
// p null = descriptive facts only (opaque data).
// Deterministic; runs in a worker via client.js; no network.
import { classifyClassical, MIN_SYMBOLS } from './classical.js';
import { identifyLayers, chainOps } from './layers.js';
import { identifyStructure } from './structure.js';
import { nextLabel } from './next.js';
import { identifyArtifacts, embeddedHyps, classicalGate, ARTIFACT_OPS } from './artifacts.js';

// Catalogue ids the engine may suggest (tests check them against opCatalog.js).
export const KNOWN_OPS = new Set(['verify_password_hash', 'identify_hash', 'openssl_enc_decrypt', 'crypto_detect', ...ARTIFACT_OPS]);

const nowMs = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

function letterDominant(text) {
  const c = text.replace(/\s+/g, '');
  if (!c.length) return false;
  let l = 0; for (const ch of c) if (/\p{L}/u.test(ch)) l++;
  return l / c.length >= 0.7;
}

// The classifier models English and Polish only: plain text that fits its language model
// weakly (German, French, Spanish, Latin) is still plain text, but the language is not claimed.
function plainLabel(h, ev) {
  if (!/^Plain text \((English|Polish)\)$/.test(h.label) || !ev) return h.label;
  const fit = /English/.test(h.label) ? ev.fitEnglish : ev.fitPolish;
  return fit != null && fit < 1 ? 'Plain text (natural language, closest model: ' + (/English/.test(h.label) ? 'English' : 'Polish') + ')' : h.label;
}

function classicalAsHypotheses(cl, prefix) {
  return cl.hypotheses.slice(0, 4).map(h => ({
    head: 'classical', family: h.family, label: (prefix || '') + plainLabel(h, cl.evidence) + (h.subLabel ? ': ' + h.subLabel : '') + (h.period ? ', period ' + h.period : ''),
    p: h.p, sub: h.sub, subLabel: h.subLabel, period: h.period, language: h.language, key: h.key,
    evidence: cl.evidence, next: h.next,
  }));
}

export async function identify(input, opts = {}) {
  const t0 = nowMs();
  const budgetMs = opts.budgetMs || 180;
  const isBytes = input instanceof Uint8Array;
  const text = isBytes ? null : String(input == null ? '' : input);
  if (!isBytes && !text.trim()) return { verdict: 'unknown', hypotheses: [], layers: null, classical: null, ms: 0 };
  const ops = opts.ops || KNOWN_OPS;
  const hyps = [];

  // 1) structure: crypto material, hashes, structured formats, files
  let structure = [];
  if (opts.structure !== false) {
    try { structure = await identifyStructure(input, { ops, budgetMs: Math.max(60, budgetMs) }); } catch { structure = []; }
  }
  const strong = structure.find(h => h.p != null && ((h.p >= 0.6 && (h.head === 'crypto' || h.head === 'hash')) || (h.p >= 0.9 && h.head === 'file')));
  hyps.push(...structure);

  // 1b) analyst artefacts: indicators, timestamps, keys, hex dumps, headers, logs, commands, scripts
  let art = { hyps: [], container: null, hidden: false, structured: false };
  if (text != null && opts.artifacts !== false && !(strong && strong.p >= 0.9)) {
    try { art = await identifyArtifacts(text, { ops }); } catch { /* artefact head unavailable */ }
    hyps.push(...art.hyps);
  }
  const extracted = art.hyps.some(h => /^(byte-array|hexdump|char-codes|indicator-list|deobfuscation|data-uri)$/.test(h.family) && h.p >= 0.85);

  // 2) recursive layers
  let layers = null;
  if (!strong || strong.head === 'file') {
    layers = await identifyLayers(input, { budgetMs: Math.max(40, budgetMs * 0.4) });
    if (layers.accepted) {
      const chain = layers.chain.map(s => s.label).join(' > ');
      const fin = layers.final;
      const p = fin.score >= 0.85 ? 0.95 : fin.score >= 0.6 ? 0.85 : 0.6;
      hyps.push({ head: 'layers', family: 'encoding-chain', label: `${chain} > ${fin.kind}`, p, depth: layers.chain.length,
        evidence: { steps: layers.chain.map(s => ({ op: s.op, result: s.kind })), result: fin.preview },
        next: [{ kind: 'recipe', ops: chainOps(layers.chain) }] });
    } else layers = { ...layers, chain: [] };
  }

  // 2b) a value embedded in ordinary text (command line, script, log line, JSON field)
  if (text != null && !strong && !(layers && layers.accepted) && !extracted && opts.artifacts !== false) {
    const left = Math.max(20, budgetMs - (nowMs() - t0));
    // the container named in the label: the artefact head's reading, else a confident format (URL, JSON, Cookie)
    const fmt = structure.find(h => h.head === 'format' && h.p >= 0.85);
    const container = art.container || (fmt ? fmt.label.replace(/ \/ NDJSON$/, '').replace(/^Cookie \/ Set-Cookie$/, 'Cookie') : null);
    try { hyps.push(...await embeddedHyps(text, container, (tok) => identifyLayers(tok, { budgetMs: Math.min(30, left / 2), maxDepth: 4 }), Math.min(60, left))); } catch { /* ignore */ }
  }

  // 3) classical cipher head (on the decoded text when a layer chain ends in text)
  let classical = null;
  const finalText = layers && layers.accepted && layers.final.value && layers.final.value.text != null ? layers.final.value.text : null;
  const target = finalText != null && !/^(JSON|XML|PEM|code|PowerShell)/.test(layers.final.kind) ? finalText : (layers && layers.accepted ? null : text);
  // Base64 / hex text that decodes to high-entropy bytes is encoded binary, not a glyph cipher
  const encodedBinary = finalText == null && structure.some(h => h.head === 'opaque' && (h.evidence.inputFormat === 'Base64' || h.evidence.inputFormat === 'Hex'));
  // One unbroken Base64-shaped token (both letter cases plus digits, + / or padding) is an encoding,
  // not a glyph cipher: classical ciphers do not produce that alphabet.
  const b64Token = (() => { const c = (target || '').trim(); return c.length >= 16 && c.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(c) && /[a-z]/.test(c) && /[A-Z]/.test(c) && /[0-9+/=]/.test(c); })();
  if (b64Token && !(layers && layers.accepted) && !hyps.some(h => h.head === 'opaque' || (h.p != null && h.p >= 0.85))) {
    // without + / = a short Base64-alphabet token is as likely an API key or session id
    const surely = /[+/=]/.test(target) || target.trim().length >= 64;
    hyps.push({ head: 'layers', family: 'encoding', label: surely ? 'Base64 (decodes to binary data)' : 'Base64-alphabet token: Base64 of binary data, or a random key / session id', p: surely ? 0.7 : 0.4, evidence: { inputFormat: 'Base64' }, next: [{ kind: 'recipe', ops: ['base64_decode'] }] });
  }
  if (target != null && !strong && !encodedBinary && !b64Token && !/-----BEGIN [A-Z0-9 ]+-----/.test(target)) {
    const tokensOrGlyphs = /^\d+(?:[\s,;]+\d+){3,}$/.test(target.trim()) || (target.trim().split(/\s+/).length < 4 && new Set(target.replace(/\s+/g, '')).size > 26);
    const plainNumbers = layers && !layers.accepted && !tokensOrGlyphs && /^[\d\s,.-]+$/.test(target.trim());
    // the gate (artifacts.js classicalGate): only text shaped like a cipher text reaches the classifier
    const onInput = target === text;
    const ruled = hyps.some(h => h.p != null && h.p >= 0.8 && h.head !== 'layers' && h.head !== 'unicode');
    let gate = classicalGate(target, { hidden: onInput && art.hidden, structured: onInput && (art.structured || ruled), glyphs: tokensOrGlyphs });
    // natural text in a non-Latin script: the classifier has no model for it (it would see "symbols")
    const letters = target.match(/\p{L}/gu) || [];
    const nonLatin = letters.filter(ch => !/\p{Script=Latin}/u.test(ch));
    if (gate.ok && letters.length >= 8 && nonLatin.length / letters.length > 0.5 && target.trim().split(/\s+/).length >= 4) {
      gate = { ok: false, why: 'non-Latin script' };
      const sc = ['Cyrillic', 'Greek', 'Arabic', 'Hebrew', 'Han', 'Hiragana', 'Katakana', 'Hangul', 'Devanagari', 'Thai', 'Armenian', 'Georgian'].find(n => new RegExp(`\\p{Script=${n}}`, 'u').test(nonLatin.join(''))) || 'non-Latin';
      hyps.push({ head: 'classical', family: 'script', label: `Text in ${sc === 'Han' ? 'Chinese / Japanese (Han)' : sc} script (no cipher model for this alphabet)`, p: 0.5, evidence: { letters: letters.length, nonLatin: nonLatin.length }, next: [] });
    }
    if ((letterDominant(target) || tokensOrGlyphs) && !plainNumbers && gate.ok) {
      classical = classifyClassical(target);
      if (classical.status === 'ok') {
        const prefix = finalText != null ? 'then ' : '';
        const scale = finalText != null ? (hyps.find(h => h.head === 'layers') || { p: 1 }).p : 1;
        hyps.push(...classicalAsHypotheses(classical, prefix).map(h => ({ ...h, p: Math.round(h.p * scale * 10000) / 10000 })));
      }
    }
  }

  // a decoded layer chain or a classical verdict makes length-family and opaque guesses moot
  if ((layers && layers.accepted) || (classical && classical.status === 'ok') || hyps.some(h => (h.head === 'embedded' || h.head === 'artefact' || h.head === 'indicator') && h.p >= 0.9)) {
    for (let i = hyps.length - 1; i >= 0; i--) if (hyps[i].family === 'digest-length' || hyps[i].head === 'opaque') hyps.splice(i, 1);
  }
  // a generic YAML reading of header / log lines adds nothing next to the specific one
  if (hyps.some(h => h.p != null && h.p >= 0.8 && h.family !== 'yaml' && (h.head === 'format' || h.head === 'script' || h.head === 'indicator' || h.head === 'embedded'))) {
    for (let i = hyps.length - 1; i >= 0; i--) if (hyps[i].family === 'yaml' && hyps[i].p < 0.8) hyps.splice(i, 1);
  }
  // unknown, but say what the input looks like (low confidence, never a verdict)
  if (text != null && !hyps.some(h => h.p != null && h.p >= 0.6)) {
    const c = text.trim();
    // a long even-length hex token that is not a digest length: hex-encoded binary (shellcode, keys, blobs)
    if (/^[0-9a-fA-F]+$/.test(c) && c.length >= 40 && c.length % 2 === 0 && ![40, 56, 64, 96, 128].includes(c.length) && /[0-9]/.test(c) && /[a-fA-F]/.test(c)) {
      hyps.push({ head: 'layers', family: 'encoding', label: `Hex-encoded binary data (${c.length / 2} bytes)`, p: 0.65, evidence: { bytes: c.length / 2 }, next: [{ kind: 'recipe', ops: ['hex_decode'] }, { kind: 'view', id: 'binary', inputFormat: 'Hex' }] });
    }
    else if (!/\s/.test(c) && c.length >= 12 && c.length <= 512 && /^[\x21-\x7e]+$/.test(c) && !hyps.length) {
      const alpha = [/[A-Z]/.test(c) && 'A-Z', /[a-z]/.test(c) && 'a-z', /[0-9]/.test(c) && '0-9', /[^A-Za-z0-9]/.test(c) && 'symbols'].filter(Boolean).join(', ');
      hyps.push({ head: 'opaque', family: 'token', label: `Opaque token (${c.length} characters, ${alpha}): key, session id, hash or encrypted value`, p: 0.25, evidence: { length: c.length, alphabet: alpha }, next: [{ kind: 'op', id: 'identify_hash' }] });
    }
  }
  // ranking: rule heads with high confidence first, then by p; descriptive rows last
  hyps.sort((a, b) => (b.p ?? 0.3) - (a.p ?? 0.3));
  const top = hyps[0];
  let verdict = 'unknown';
  if (classical && classical.status === 'insufficient' && (!top || (top.p ?? 0) < 0.6)) verdict = 'insufficient';
  else if (top && (top.p ?? 0) >= 0.6) verdict = 'identified';
  else if (top) verdict = 'uncertain';
  const out = { verdict, hypotheses: hyps.slice(0, 8), layers: layers && layers.accepted ? { chain: layers.chain, final: { kind: layers.final.kind, preview: layers.final.preview } } : null, classical, ms: Math.round((nowMs() - t0) * 10) / 10 };
  if (verdict === 'insufficient') out.insufficient = { letters: classical.letters, needed: MIN_SYMBOLS };
  return out;
}

/** Plain-text report block (used by the Detect / Magic operation). */
export function formatIdentifyReport(r) {
  const lines = ['=== Identify ==='];
  if (r.verdict === 'insufficient') lines.push(`Not enough data: ${r.insufficient.letters} symbols, at least ${r.insufficient.needed} needed for a cipher-type verdict.`);
  if (!r.hypotheses.length && r.verdict !== 'insufficient') lines.push('No hypothesis: nothing recognised.');
  r.hypotheses.filter((h, i) => i === 0 || h.p == null || h.p >= 0.02).slice(0, 5).forEach((h, i) => {
    const p = h.p == null ? '  -- ' : h.p >= 0.995 ? ' >99%' : (String(Math.round(h.p * 100)).padStart(3) + '%');
    const nx = h.next && h.next[0] ? '  -> ' + (h.next[0].kind === 'recipe' ? h.next[0].ops.map(o => (typeof o === 'string' ? o : o.id)).join(' > ') : h.next[0].id) : '';
    lines.push(`${i + 1}. ${p}  ${h.label}${nx}`);
  });
  const top = r.hypotheses[0];
  if (top && top.evidence) {
    const e = top.evidence;
    const parts = [];
    if (top.head === 'classical') {
      parts.push(`letters=${e.letters}`, `symbols=${e.symbols}`, `IC=${e.ic} (EN ${e.icEnglish}, PL ${e.icPolish}, PL+diacritics ${e.icPolishDiacritics})`,
        `period=${e.bestPeriod} (IC ${e.bestPeriodIC})`, `digraphIC=${e.digraphIC}`, `fit EN/PL=${e.fitEnglish}/${e.fitPolish}`, `best shift fit=${e.bestShiftFit}`, `periodic fit=${e.periodicFit}`,
        `doubles=${e.doubledLetters}`, `hasJ=${e.hasJ}`, `even=${e.evenLength}`);
    } else {
      for (const [k, v] of Object.entries(e)) {
        if (v == null) continue;
        if (typeof v === 'object') { const s = Array.isArray(v) ? v.map(x => (typeof x === 'object' ? JSON.stringify(x) : x)).join('; ') : Object.entries(v).map(([a, b]) => `${a}: ${b}`).join('; '); if (s) parts.push(`${k}=${s}`); }
        else parts.push(`${k}=${v}`);
      }
    }
    lines.push('Evidence: ' + parts.join(', '));
  }
  return lines.join('\n');
}

export { nextLabel };

/** Identify block for the Detect / Magic operation (detect_input). */
export async function identifyReportForOp(input, inputFormat = 'auto') {
  let arg = input;
  const s = typeof input === 'string' ? input.trim() : '';
  if (inputFormat === 'hex' && s) { const c = s.replace(/[\s:]/g, ''); if (/^([0-9a-fA-F]{2})+$/.test(c)) arg = Uint8Array.from(c.match(/../g).map(h => parseInt(h, 16))); }
  else if (inputFormat === 'base64' && s) { try { const bin = atob(s.replace(/\s+/g, '')); arg = Uint8Array.from(bin, ch => ch.charCodeAt(0)); } catch { /* keep text */ } }
  return formatIdentifyReport(await identify(arg));
}
