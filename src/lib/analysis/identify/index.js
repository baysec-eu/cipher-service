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
import { identifyLayers } from './layers.js';
import { identifyStructure } from './structure.js';
import { nextLabel } from './next.js';

// Catalogue ids the engine may suggest (tests check them against opCatalog.js).
export const KNOWN_OPS = new Set(['verify_password_hash', 'identify_hash', 'openssl_enc_decrypt', 'crypto_detect']);

const nowMs = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

function letterDominant(text) {
  const c = text.replace(/\s+/g, '');
  if (!c.length) return false;
  let l = 0; for (const ch of c) if (/\p{L}/u.test(ch)) l++;
  return l / c.length >= 0.7;
}

function classicalAsHypotheses(cl, prefix) {
  return cl.hypotheses.slice(0, 4).map(h => ({
    head: 'classical', family: h.family, label: (prefix || '') + h.label + (h.subLabel ? ': ' + h.subLabel : '') + (h.period ? ', period ' + h.period : ''),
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
        next: [{ kind: 'recipe', ops: layers.chain.map(s => s.op) }] });
    } else layers = { ...layers, chain: [] };
  }

  // 3) classical cipher head (on the decoded text when a layer chain ends in text)
  let classical = null;
  const finalText = layers && layers.accepted && layers.final.value && layers.final.value.text != null ? layers.final.value.text : null;
  const target = finalText != null && !/^(JSON|XML|PEM|code)/.test(layers.final.kind) ? finalText : (layers && layers.accepted ? null : text);
  // Base64 / hex text that decodes to high-entropy bytes is encoded binary, not a glyph cipher
  const encodedBinary = finalText == null && structure.some(h => h.head === 'opaque' && (h.evidence.inputFormat === 'Base64' || h.evidence.inputFormat === 'Hex'));
  if (target != null && !strong && !encodedBinary && !/-----BEGIN [A-Z0-9 ]+-----/.test(target)) {
    const tokensOrGlyphs = /^\d+(?:[\s,;]+\d+){3,}$/.test(target.trim()) || (target.trim().split(/\s+/).length < 4 && new Set(target.replace(/\s+/g, '')).size > 26);
    const plainNumbers = layers && !layers.accepted && !tokensOrGlyphs && /^[\d\s,.-]+$/.test(target.trim());
    if ((letterDominant(target) || tokensOrGlyphs) && !plainNumbers) {
      classical = classifyClassical(target);
      if (classical.status === 'ok') {
        const prefix = finalText != null ? 'then ' : '';
        const scale = finalText != null ? (hyps.find(h => h.head === 'layers') || { p: 1 }).p : 1;
        hyps.push(...classicalAsHypotheses(classical, prefix).map(h => ({ ...h, p: Math.round(h.p * scale * 10000) / 10000 })));
      }
    }
  }

  // a decoded layer chain or a classical verdict makes length-family and opaque guesses moot
  if ((layers && layers.accepted) || (classical && classical.status === 'ok')) {
    for (let i = hyps.length - 1; i >= 0; i--) if (hyps[i].family === 'digest-length' || hyps[i].head === 'opaque') hyps.splice(i, 1);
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
    const nx = h.next && h.next[0] ? '  -> ' + (h.next[0].kind === 'recipe' ? h.next[0].ops.join(' > ') : h.next[0].id) : '';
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
