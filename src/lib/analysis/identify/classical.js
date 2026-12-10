// Classical-cipher head: ciphertext statistics -> small MLP -> calibrated
// family probabilities, plus deterministic sub-labels (Caesar / ROT13 / Atbash /
// affine key, period estimate, Playfair-type flags) and short structured evidence.
import { MODEL } from './model.js';
import { computeFeatures, parseSymbols } from './features.js';
import { nextForClassical } from './next.js';
import { wordEvidence, wordsOf, dictionaryShare } from './wordStructure.js';

export const MIN_SYMBOLS = 20;       // below this: "not enough data"
export const UNCERTAIN_P = 0.5;      // calibrated top probability below this is flagged uncertain

export const FAMILY_LABEL = {
  plain_en: 'Plain text (English)',
  plain_pl: 'Plain text (Polish)',
  mono: 'Monoalphabetic substitution',
  transposition: 'Transposition',
  periodic: 'Polyalphabetic, periodic key',
  autokey: 'Autokey / running key',
  digraphic: 'Digraphic substitution',
  fractionating: 'Fractionating cipher',
  homophonic: 'Homophonic substitution',
  random: 'Not a classical cipher (random-looking)',
};

const SUB_LABEL = {
  caesar: 'Caesar shift', rot13: 'ROT13', atbash: 'Atbash', affine: 'Affine', keyword: 'keyword or random alphabet',
  polybius: 'Polybius square', vigenere: 'Vigenere / Beaufort / Porta / Gronsfeld', playfair: 'Playfair-type (no J, no doubled pair)',
  hill: 'Hill or other digraphic', adfgx: 'ADFGX', adfgvx: 'ADFGVX', trifid: 'Trifid (27 symbols)', bifid: 'Bifid / fractionated Morse',
  nihilist: 'Nihilist (number sums)',
};

// Plain-language fit (uni + digraph per letter, natural log above uniform).
// A best-affine decryption that reaches this level is treated as an
// identified Caesar / Atbash / affine key. Set from the validation books:
// keyword-alphabet substitutions stay below it (95th percentile 0.47 at 20
// letters, -0.25 at 50), plain and shifted texts sit above (5th pct 0.4-0.7).
export const plainFitThreshold = (letters) => (letters < 50 ? 0.65 : 0.35);

function mlp(x) {
  const { D, H, K, mean, std, W1, b1, W2, b2, T } = MODEL;
  const z = new Float64Array(D);
  for (let j = 0; j < D; j++) z[j] = (x[j] - mean[j]) / std[j];
  const h = new Float64Array(H);
  for (let i = 0; i < H; i++) { let s = b1[i]; const off = i * D; for (let j = 0; j < D; j++) s += W1[off + j] * z[j]; h[i] = Math.tanh(s); }
  const o = new Float64Array(K);
  let mx = -Infinity;
  for (let k = 0; k < K; k++) { let s = b2[k]; const off = k * H; for (let i = 0; i < H; i++) s += W2[off + i] * h[i]; o[k] = s / T; if (o[k] > mx) mx = o[k]; }
  let sum = 0; for (let k = 0; k < K; k++) { o[k] = Math.exp(o[k] - mx); sum += o[k]; }
  for (let k = 0; k < K; k++) o[k] /= sum;
  return Array.from(o);
}

const r4 = (v) => Math.round(v * 10000) / 10000;

function monoSub(st) {
  // Pick the language whose best affine decryption fits best.
  let best = null;
  for (const lang of ['en', 'pl']) {
    const a = st.lang[lang].aff;
    if (!best || a.score > best.score) best = { lang, score: a.score, a };
  }
  if (best && best.score >= plainFitThreshold(st.letters) && st.letters >= 20) {
    const { a, b } = best.a;
    if (a === 1 && b === 0) return { sub: null, lang: best.lang };
    if (a === 1) return { sub: b === 13 ? 'rot13' : 'caesar', shift: b, lang: best.lang };
    if (a === 25 && b === 25) return { sub: 'atbash', lang: best.lang };
    return { sub: 'affine', a, b, lang: best.lang };
  }
  return { sub: 'keyword', lang: best ? best.lang : null };
}
// bestAffine reports the ENCRYPTION key (y = a*x + b), which is what
// affine_decode takes; a Caesar shift b is undone with caesar(26 - b).

/** Rule checks for symbol sets that are unambiguous before statistics. */
function ruleHypotheses(text, P) {
  const t = String(text).trim();
  const compact = t.replace(/\s+/g, '');
  if (/^[1-5]+$/.test(compact) && compact.length >= 20 && compact.length % 2 === 0) {
    return { cls: 'mono', sub: 'polybius', why: { symbolSet: 'digits 1-5', pairs: compact.length / 2 } };
  }
  if (P.mode === 'tokens') {
    const nums = t.split(/[\s,;]+/).filter(Boolean).map(Number);
    if (nums.length >= 10 && nums.every(n => n >= 22 && n <= 110) && nums.every(n => { const d = n >= 100 ? [n % 10, Math.floor(n / 10) % 10] : [n % 10, Math.floor(n / 10)]; return d.every(x => x >= 2 || x === 0); })) {
      return { cls: 'fractionating', sub: 'nihilist', why: { symbolSet: 'numbers 22-110', tokens: nums.length } };
    }
  }
  const letters = compact.toUpperCase().replace(/[^A-Z]/g, '');
  if (letters.length >= 20 && letters.length === compact.length) {
    const set = new Set(letters);
    if ([...set].every(c => 'ADFGVX'.includes(c)) && set.has('V')) return { cls: 'fractionating', sub: 'adfgvx', why: { symbolSet: 'A D F G V X' } };
  }
  return null;
}

/**
 * Classify a piece of text as a classical cipher family.
 * Returns { status: 'ok' | 'insufficient', letters, hypotheses: [...], evidence }.
 * Each hypothesis: { family, label, p, sub, subLabel, period?, language?, next: [...] }.
 */
const AFFINE_MIN = 8;          // the shift / Atbash / affine rule runs from this many letters
export const RULE_P = 0.97;   // confidence of a rule verdict (decoded text reads as a language)
export const SHORT_SPACED = 80;
export const SHORT_CAP = 0.45;    // short spaced text: polyalphabetic above this needs word evidence
export const SHORT_MONO_P = 0.3;  // mono-first answer under the cap (measured hit rate about 0.3)
const INV26 = { 1: 1, 3: 9, 5: 21, 7: 15, 9: 3, 11: 19, 15: 7, 17: 23, 19: 11, 21: 5, 23: 17, 25: 25 };

// Shift / Atbash / affine tried directly: the best key per language decodes
// the words; the verdict needs real words (spaced text) or a strong
// language fit (unspaced text).
function affineRule(text, st) {
  const W = wordsOf(text);
  let best = null;
  for (const lang of ['en', 'pl']) {
    const { a, b, score } = st.lang[lang].aff;
    const ai = INV26[a];
    const dec = (w) => Array.from(w).map(ch => { const c = ch.charCodeAt(0) - 65; return c >= 0 && c < 26 ? String.fromCharCode(65 + ((ai * (c - b)) % 26 + 26 * 26) % 26) : ch; }).join('');
    let ok = false, ev = {};
    if (W.words.length >= 2 && !W.grouped) {
      const folded = W.words.map(w => w.replace(/[ĄĆĘŁŃÓŚŹŻ]/g, c => ({ Ą: 'A', Ć: 'C', Ę: 'E', Ł: 'L', Ń: 'N', Ó: 'O', Ś: 'S', Ź: 'Z', Ż: 'Z' })[c]));
      if (folded.every(w => /^[A-Z]+$/.test(w))) {
        const d = dictionaryShare(folded.map(dec), lang);
        ok = d.hit >= 2 && d.share >= 0.5; ev = { wordsKnown: `${d.hit}/${d.n}` };
      }
    } else if (st.letters >= 20) {
      ok = score >= plainFitThreshold(st.letters) + 0.35; ev = { fit: r4(score) };
    }
    if (ok && (!best || score > best.score)) best = { lang, a, b, score, ev };
  }
  if (!best) return null;
  const { a, b } = best;
  if (a === 1 && b === 0) return { family: best.lang === 'en' ? 'plain_en' : 'plain_pl', sub: null, lang: best.lang, ev: best.ev };
  const sub = a === 1 ? (b === 13 ? 'rot13' : 'caesar') : (a === 25 && b === 25 ? 'atbash' : 'affine');
  return { family: 'mono', sub, a, b, lang: best.lang, ev: best.ev };
}

function renorm(order) { const s = order.reduce((x, h) => x + h.p, 0) || 1; for (const h of order) h.p /= s; return order; }

/**
 * Classify a piece of text as a classical cipher family.
 * Returns { status: 'ok' | 'insufficient', letters, hypotheses: [...], evidence }.
 * Each hypothesis: { family, label, p, sub, subLabel, period?, language?, next: [...] }.
 */
export function classifyClassical(text, opts = {}) {
  const legacy = opts.legacy === true; // evaluation only: the model without the word / direct-key rules
  const P = parseSymbols(text);
  const N = P.seq.length;
  const short = N < MIN_SYMBOLS;
  if (short && (legacy || !(P.mode === 'letters' && P.folded.length >= AFFINE_MIN))) {
    return { status: 'insufficient', letters: N, minLetters: MIN_SYMBOLS, hypotheses: [], evidence: { symbols: N, needed: MIN_SYMBOLS } };
  }
  const f = computeFeatures(text, P);
  const st = f.stats;
  const aff = P.mode === 'letters' && !legacy ? affineRule(text, st) : null;
  if (short && !aff) {
    return { status: 'insufficient', letters: N, minLetters: MIN_SYMBOLS, hypotheses: [], evidence: { symbols: N, needed: MIN_SYMBOLS } };
  }
  const probs = short ? MODEL.classes.map(() => 1 / MODEL.classes.length) : mlp(f.x);
  const rule = ruleHypotheses(text, P);
  let order = probs.map((p, i) => ({ family: MODEL.classes[i], p }));
  const notes = {};
  if (rule) {
    // Unambiguous symbol-set rule: the rule family takes most of the mass.
    order = order.map(h => ({ ...h, p: h.family === rule.cls ? 0.9 + 0.1 * h.p : 0.1 * h.p }));
    if (!order.some(h => h.family === rule.cls)) order.push({ family: rule.cls, p: 0.9 });
  }
  // Word structure (texts that keep word divisions)
  const W = P.mode === 'letters' && !legacy ? wordEvidence(text) : { spaced: false };
  if (W.spaced && !rule) {
    notes.words = W.words.length; notes.wordPatternLLR = r4(W.llr);
    // surviving word divisions: digraphic, fractionating and transposition output is
    // normally written without them; odd-length words are near impossible for digraphic
    for (const h of order) {
      if (h.family === 'transposition') h.p *= 0.01;
      if (h.family === 'digraphic' || h.family === 'fractionating') h.p *= W.oddWords ? 0.002 : 0.1;
    }
    renorm(order);
    if (W.oddWords) notes.oddLengthWords = true;
    if (N < SHORT_SPACED && !(W.llr <= 0)) {
      // short spaced text whose words do not look random: polyalphabetic /
      // digraphic / fractionating are capped below 0.5 and monoalphabetic is
      // listed first; the verdict is "uncertain" (calibration rule)
      const mono = order.find(h => h.family === 'mono');
      const CAPPED = new Set(['periodic', 'autokey', 'digraphic', 'fractionating']);
      const topNow = order.reduce((a, b) => (b.p > a.p ? b : a), order[0]);
      if (order.some(h => CAPPED.has(h.family) && h.p > SHORT_CAP) || CAPPED.has(topNow.family)) {
        // "uncertain": monoalphabetic first at SHORT_MONO_P (measured hit rate of
        // such answers), every other class below it, mass spread by water-filling
        mono.p = Math.max(mono.p, SHORT_MONO_P);
        const others = order.filter(h => h !== mono);
        const lim = mono.p - 0.01;
        const room = 1 - mono.p;
        let free = others.slice();
        for (const h of others) h.p = Math.min(h.p, lim);
        for (let round = 0; round < 12 && free.length; round++) {
          const fixed = others.filter(h => !free.includes(h)).reduce((x, h) => x + h.p, 0);
          const fs = free.reduce((x, h) => x + h.p + 1e-6, 0);
          const scale = (room - fixed) / fs;
          let clamped = false;
          for (const h of free) { h.p = (h.p + 1e-6) * scale; if (h.p > lim) { h.p = lim; clamped = true; } }
          if (!clamped) break;
          free = free.filter(h => h.p < lim);
        }
        const total = order.reduce((x, h) => x + h.p, 0);
        if (total < 1) mono.p += 1 - total;
        notes.shortSpacedCap = true;
      }
    }
  }
  if (aff) {
    // decoded text reads as a language: the rule wins
    order = order.map(h => ({ ...h, p: h.family === aff.family ? RULE_P + (1 - RULE_P) * h.p : (1 - RULE_P) * h.p }));
    renorm(order);
    notes.directKey = aff.family === 'mono' ? { sub: aff.sub, a: aff.a, b: aff.b, language: aff.lang, ...aff.ev } : { plain: aff.lang, ...aff.ev };
  }
  order.sort((a, b) => b.p - a.p);
  const bestLang = (() => {
    const en = st.lang.en, pl = st.lang.pl;
    const se = Math.max(en.aff.score, en.per.score), sp = Math.max(pl.aff.score, pl.per.score);
    return se >= sp ? 'en' : 'pl';
  })();
  const hyps = order.slice(0, 5).map(h => {
    const out = { family: h.family, label: FAMILY_LABEL[h.family], p: r4(h.p), sub: null, subLabel: null };
    if (rule && rule.cls === h.family) { out.sub = rule.sub; }
    else if (h.family === 'mono') {
      // with word divisions a shift / affine sub-label needs the dictionary check of affineRule
      const m = aff && aff.family === 'mono' ? { sub: aff.sub, shift: aff.b, a: aff.a, b: aff.b, lang: aff.lang }
        : (W.spaced || (W.words && W.words.length >= 2 && !W.grouped)) ? { sub: 'keyword', lang: bestLang } : monoSub(st);
      out.sub = m.sub; out.language = m.lang;
      if (m.sub === 'caesar' || m.sub === 'rot13') out.key = { shift: m.shift };
      if (m.sub === 'affine') out.key = { a: m.a, b: m.b };
      out._info = { shift: m.shift, a: m.a, b: m.b };
    } else if (h.family === 'periodic') {
      const per = st.lang[bestLang].per;
      out.sub = 'vigenere'; out.period = per.p > 1 ? per.p : st.bestPeriod;
    } else if (h.family === 'digraphic') {
      out.sub = !st.hasJ && st.evenDoubles === 0 && st.evenLength ? 'playfair' : 'hill';
    } else if (h.family === 'fractionating') {
      out.sub = P.plus ? 'trifid' : (P.alphabet.length <= 5 && P.alphabet.every(c => 'ADFGX'.includes(c)) ? 'adfgx' : 'bifid');
    } else if (h.family === 'plain_en' || h.family === 'plain_pl') {
      out.language = h.family === 'plain_en' ? 'en' : 'pl';
    } else if (h.family === 'transposition' || h.family === 'autokey') {
      out.language = bestLang;
    }
    if (h.family === 'homophonic') out.symbols = P.alphabet.length;
    out.subLabel = out.sub ? SUB_LABEL[out.sub] || out.sub : null;
    out.next = nextForClassical(h.family, out.sub, { ...(out._info || {}), polish: out.language === 'pl' && P.diacritics > 0 });
    delete out._info;
    return out;
  });
  const top = hyps[0];
  const evidence = {
    letters: N, symbols: P.alphabet.length, mode: P.mode,
    ic: r4(st.ic), icEnglish: 0.0654, icPolish: 0.0593, icPolishDiacritics: 0.0497,
    bestPeriod: st.bestPeriod, bestPeriodIC: r4(st.bestPeriodIC), maxKappa: r4(st.maxKappa),
    digraphIC: r4(st.dic), evenDigraphIC: r4(st.edi), doubledLetters: st.doubles, evenLength: st.evenLength, hasJ: st.hasJ,
    fitEnglish: r4(st.lang.en.fit.uni + st.lang.en.fit.di), fitPolish: r4(st.lang.pl.fit.uni + st.lang.pl.fit.di),
    bestShiftFit: r4(Math.max(st.lang.en.aff.score, st.lang.pl.aff.score)),
    periodicFit: r4(Math.max(st.lang.en.per.score, st.lang.pl.per.score)),
    ...notes,
  };
  const uncertain = top.p < UNCERTAIN_P || (!!notes.shortSpacedCap && !aff);
  return { status: 'ok', letters: N, uncertain, hypotheses: hyps, evidence, truncated: P.truncated };
}

// Banner adapter for the Substitution view: same { kind, label, reason } shape
// the banner renders today (kind drives the CSS class kind-<kind>).
const BANNER_KIND = { plain_en: 'plaintext', plain_pl: 'plaintext', mono: 'substitution', transposition: 'transposition', periodic: 'polyalphabetic', autokey: 'polyalphabetic', digraphic: 'digraphic', fractionating: 'fractionating', homophonic: 'homophonic', random: 'data' };
export function identifyBanner(text) {
  const r = classifyClassical(String(text == null ? '' : text).slice(0, 20000));
  if (r.status !== 'ok') return { kind: 'tooshort', label: 'Too short for a verdict', reason: `${r.letters} symbols, ${r.minLetters} needed`, identify: r };
  const h = r.hypotheses[0], e = r.evidence;
  const label = h.label + (h.subLabel ? ': ' + h.subLabel : '') + (h.period ? ', period ' + h.period : '') + (r.uncertain ? ' (low confidence)' : '');
  const second = r.hypotheses[1] && r.hypotheses[1].p >= 0.1 ? `; next ${r.hypotheses[1].label} ${Math.round(r.hypotheses[1].p * 100)}%` : '';
  const reason = `${Math.round(h.p * 100)}%${second}. ${e.letters} letters, IC ${e.ic} (EN ${e.icEnglish}, PL ${e.icPolish}, PL with diacritics ${e.icPolishDiacritics}).`;
  return { kind: BANNER_KIND[h.family] || h.family, label, reason, identify: r };
}
