// Ciphertext statistics for the classical-cipher head of the identify engine.
// The feature set follows the classical identification literature (index of
// coincidence and its periodic variants, max kappa, digraphic IC, even-position
// digraphic IC, long-repeat and odd-spacing tests, doubled-letter tests, parity
// and alphabet flags) plus per-language fit (English, Polish) computed against
// small letter tables built from public-domain books (langTables.js).
// Pure, deterministic, no I/O.
import { TABLES, PL_DIA_ALPHABET } from './langTables.js';
import { wordsOf, patternLLR, dictionaryShare } from './wordStructure.js';

const FOLD = { 'Ą': 'A', 'Ć': 'C', 'Ę': 'E', 'Ł': 'L', 'Ń': 'N', 'Ó': 'O', 'Ś': 'S', 'Ź': 'Z', 'Ż': 'Z' };
const MAX_N = 3000;
const LOG26 = Math.log(26);

// Language tables as typed arrays (natural-log units).
const LANG = {};
for (const lang of ['en', 'pl']) {
  const t = TABLES[lang];
  const uni = new Float64Array(26);
  let s = 0; for (let i = 0; i < 26; i++) { uni[i] = Math.max(t.uni[i], 0.5); s += uni[i]; }
  for (let i = 0; i < 26; i++) uni[i] = Math.log(uni[i] / s);
  const di = new Float64Array(676);
  for (let i = 0; i < 676; i++) di[i] = t.di[i] / 10;
  const sorted = Array.from(t.uni, x => x / 1e4).sort((a, b) => b - a);
  LANG[lang] = { uni, di, sorted, ic: t.ic };
}
const PLDIA_SORTED = Array.from(TABLES.plDia.uni, x => x / 1e4).sort((a, b) => b - a);
const PLDIA_IC = TABLES.plDia.ic;

const isLetter = (ch) => /\p{L}/u.test(ch);

/**
 * Parse an input into a symbol sequence.
 * mode 'letters': every letter is a symbol (case folded); spaces/punct are separators.
 * mode 'glyphs':  every non-space character is a symbol (case kept) - glyph ciphers.
 * mode 'tokens':  runs of digits separated by spaces/commas are symbols.
 */
export function parseSymbols(text) {
  const src = String(text == null ? '' : text).slice(0, MAX_N * 4);
  const trimmed = src.trim();
  const nonSpace = trimmed.replace(/\s+/g, '');
  const words = trimmed.split(/\s+/).filter(Boolean);
  let mode = 'letters';
  if (/^\d+(?:[\s,;]+\d+){3,}$/.test(trimmed) && words.length > 3 && words.some(w => w.replace(/\D/g, '').length > 1)) mode = 'tokens';
  else {
    let letters = 0; for (const ch of nonSpace) if (isLetter(ch)) letters++;
    const distinctCS = new Set(Array.from(nonSpace)).size;
    const glyphy = words.length < 4 && distinctCS > 26 && (/[a-z]/.test(nonSpace) && /[A-Z]/.test(nonSpace) || letters < nonSpace.length * 0.8);
    if (glyphy) mode = 'glyphs';
  }
  const syms = [];
  const raw = [];
  const wordLens = [];
  if (mode === 'tokens') {
    for (const t of trimmed.split(/[\s,;]+/)) if (t) { raw.push(t); }
  } else if (mode === 'glyphs') {
    for (const ch of Array.from(nonSpace)) raw.push(ch);
  } else {
    let wl = 0;
    for (const ch of Array.from(trimmed)) {
      if (isLetter(ch) || ch === '+') { raw.push(ch === '+' ? '+' : ch.toUpperCase()); wl++; }
      else if (/\s/.test(ch)) { if (wl) wordLens.push(wl); wl = 0; }
    }
    if (wl) wordLens.push(wl);
  }
  const lim = raw.slice(0, MAX_N);
  const map = new Map();
  for (const s of lim) { let v = map.get(s); if (v === undefined) { v = map.size; map.set(s, v); } syms.push(v); }
  // folded A-Z view (letters mode only)
  const folded = [];
  const boundary = []; // true where a word boundary precedes position i
  let diacritics = 0, plus = 0;
  if (mode === 'letters') {
    let pos = 0, wi = 0, left = wordLens[0] || Infinity;
    for (const s of lim) {
      if (s === '+') { plus++; }
      let ch = s;
      if (FOLD[ch]) { ch = FOLD[ch]; diacritics++; }
      const c = ch.charCodeAt(0) - 65;
      if (ch.length === 1 && c >= 0 && c < 26) { folded.push(c); boundary.push(false); }
      pos++;
    }
    // word boundaries for folded letters
    let k = 0;
    for (const wl of wordLens) { if (k < boundary.length) boundary[k] = true; k += wl; }
    if (boundary.length) boundary[0] = true;
    void wi; void left;
  }
  return {
    mode, seq: Int32Array.from(syms), alphabet: [...map.keys()], folded: Int32Array.from(folded),
    boundary, words: wordLens, diacritics, plus, nonLetterOther: mode === 'letters' ? 0 : 1,
    total: raw.length, truncated: raw.length > MAX_N,
  };
}

function icOf(seq, k) {
  const n = seq.length; if (n < 2) return 0;
  const c = new Int32Array(k); for (const v of seq) c[v]++;
  let s = 0; for (let i = 0; i < k; i++) s += c[i] * (c[i] - 1);
  return s / (n * (n - 1));
}
function entropyOf(seq, k) {
  const n = seq.length; if (!n) return 0;
  const c = new Int32Array(k); for (const v of seq) c[v]++;
  let h = 0; for (let i = 0; i < k; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
  return h;
}
export function periodicIC(seq, k, p) {
  let sum = 0, cols = 0;
  for (let r = 0; r < p; r++) {
    const c = new Int32Array(k); let n = 0;
    for (let i = r; i < seq.length; i += p) { c[seq[i]]++; n++; }
    if (n < 2) continue;
    let s = 0; for (let i = 0; i < k; i++) s += c[i] * (c[i] - 1);
    sum += s / (n * (n - 1)); cols++;
  }
  return cols ? sum / cols : 0;
}
function kappa(seq, p) {
  const n = seq.length - p; if (n <= 0) return 0;
  let same = 0; for (let i = 0; i < n; i++) if (seq[i] === seq[i + p]) same++;
  return same / n;
}
function digraphIC(seq, k, step, offset) {
  const counts = new Map(); let n = 0;
  for (let i = offset; i + 1 < seq.length; i += step) { const key = seq[i] * k + seq[i + 1]; counts.set(key, (counts.get(key) || 0) + 1); n++; }
  if (n < 2) return 0;
  let s = 0; for (const c of counts.values()) s += c * (c - 1);
  return s / (n * (n - 1));
}
// Long-repeat (LR) and odd-spacing (ROD) tests on trigram repeats.
function repeats(seq, k) {
  const first = new Map(); let rep = 0, odd = 0, pairs = 0;
  const spacings = [];
  for (let i = 0; i + 2 < seq.length; i++) {
    const key = (seq[i] * k + seq[i + 1]) * k + seq[i + 2];
    const prev = first.get(key);
    if (prev !== undefined) {
      rep++;
      for (const p of prev) { const d = i - p; pairs++; if (d % 2) odd++; if (spacings.length < 400) spacings.push(d); }
      prev.push(i);
    } else first.set(key, [i]);
  }
  return { lr: seq.length > 2 ? rep / (seq.length - 2) : 0, rod: pairs ? odd / pairs : 0.5, spacings };
}

// Counts for language scoring on the folded A-Z view.
function letterCounts(folded, boundary) {
  const U = new Float64Array(26), C = new Float64Array(676);
  let nd = 0;
  for (let i = 0; i < folded.length; i++) {
    U[folded[i]]++;
    if (i > 0 && !boundary[i]) { C[folded[i - 1] * 26 + folded[i]]++; nd++; }
  }
  return { U, C, n: folded.length, nd };
}
function langFit(cnt, L) {
  let u = 0, d = 0;
  for (let i = 0; i < 26; i++) if (cnt.U[i]) u += cnt.U[i] * L.uni[i];
  for (let i = 0; i < 676; i++) if (cnt.C[i]) d += cnt.C[i] * L.di[i];
  return { uni: cnt.n ? u / cnt.n + LOG26 : 0, di: cnt.nd ? d / cnt.nd + LOG26 : 0 };
}
const INV26 = { 1: 1, 3: 9, 5: 21, 7: 15, 9: 3, 11: 19, 15: 7, 17: 23, 19: 11, 21: 5, 23: 17, 25: 25 };
// Best affine decryption (covers identity, Caesar, Atbash) scored by uni+digraph fit.
export function bestAffine(cnt, L) {
  let best = { score: -Infinity, a: 1, b: 0 };
  const d = new Int32Array(26);
  for (const a of [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]) {
    const ai = INV26[a];
    for (let b = 0; b < 26; b++) {
      for (let x = 0; x < 26; x++) d[x] = ((ai * (x - b)) % 26 + 26 * 26) % 26;
      let u = 0, g = 0;
      for (let x = 0; x < 26; x++) if (cnt.U[x]) u += cnt.U[x] * L.uni[d[x]];
      for (let x = 0; x < 26; x++) { const dx = d[x] * 26; for (let y = 0; y < 26; y++) { const c = cnt.C[x * 26 + y]; if (c) g += c * L.di[dx + d[y]]; } }
      const s = (cnt.n ? u / cnt.n : 0) + (cnt.nd ? g / cnt.nd : 0) + 2 * LOG26;
      if (s > best.score) best = { score: s, a, b };
    }
  }
  return best;
}
// Periodic (Vigenere / Beaufort columns) decryption at period p, each column
// solved by the best unigram shift; returns digraph fit of the result.
export function periodicSolve(folded, boundary, p, L) {
  const out = new Int32Array(folded.length);
  const key = [];
  for (let r = 0; r < p; r++) {
    const c = new Float64Array(26); let n = 0;
    for (let i = r; i < folded.length; i += p) { c[folded[i]]++; n++; }
    let best = -Infinity, bs = 0, bm = 0;
    for (let m = 0; m < 2; m++) for (let s = 0; s < 26; s++) {
      let u = 0;
      for (let x = 0; x < 26; x++) if (c[x]) { const dx = m ? ((s - x) % 26 + 26) % 26 : ((x - s) % 26 + 26) % 26; u += c[x] * L.uni[dx]; }
      if (u > best) { best = u; bs = s; bm = m; }
    }
    key.push(bm ? -bs - 1 : bs);
    for (let i = r; i < folded.length; i += p) out[i] = bm ? ((bs - folded[i]) % 26 + 26) % 26 : ((folded[i] - bs) % 26 + 26) % 26;
  }
  const cnt = letterCounts(out, boundary);
  const f = langFit(cnt, L);
  return { score: f.uni + f.di, key };
}
function sortedDist(U, n, sorted, k) {
  const f = Array.from(U.slice(0, k), x => x / (n || 1)).sort((a, b) => b - a);
  let d = 0; for (let i = 0; i < Math.max(k, sorted.length); i++) d += Math.abs((f[i] || 0) - (sorted[i] || 0));
  return d;
}

export const FEATURE_NAMES = [
  'logN', 'symbols', 'IC', 'entropy', 'maxPeriodicIC', 'bestPeriod', 'periodicGain', 'maxKappa',
  'DIC', 'EDI', 'LR', 'ROD', 'doubles', 'evenDoubles', 'evenLength', 'hasJ', 'missingLetters',
  'diacritics', 'spaced', 'grouped', 'meanWord', 'tokens', 'glyphs', 'plus',
  'enUni', 'enDi', 'enSorted', 'enAffine', 'enAffineGain', 'enPeriodic', 'enPeriodicGain',
  'plUni', 'plDi', 'plSorted', 'plAffine', 'plAffineGain', 'plPeriodic', 'plPeriodicGain',
  'plDiaSorted', 'icVsEn', 'icVsPl', 'icVsPlDia', 'kasiski', 'shortWords',
  'wordsSpaced', 'oddWords', 'wordPatternLLR', 'wordPatternLLRperWord', 'shiftKeyWordsKnown',
];

/** Compute the feature vector + a few named statistics for evidence. */
export function computeFeatures(text, parsedIn) {
  const P = parsedIn || parseSymbols(text);
  const seq = P.seq, k = Math.max(1, P.alphabet.length), N = seq.length;
  const ic = icOf(seq, k);
  const H = entropyOf(seq, k);
  const maxP = Math.max(2, Math.min(20, Math.floor(N / 5)));
  const pics = [];
  let bestPeriod = 1, bestPIC = 0;
  for (let p = 2; p <= maxP; p++) {
    const v = periodicIC(seq, k, p); pics.push([p, v]);
    // prefer the smallest period that reaches ~95% of the best (avoid multiples)
    if (v > bestPIC * 1.05 || (bestPIC === 0)) { bestPIC = v; bestPeriod = p; }
  }
  let maxK = 0; for (let p = 1; p <= Math.min(20, N - 1); p++) maxK = Math.max(maxK, kappa(seq, p));
  const dic = digraphIC(seq, k, 1, 0);
  const edi = digraphIC(seq, k, 2, 0);
  const rp = repeats(seq, k);
  let dbl = 0, edbl = 0;
  for (let i = 0; i + 1 < N; i++) if (seq[i] === seq[i + 1]) { dbl++; if (i % 2 === 0) edbl++; }
  const F = P.folded;
  const fl = new Set(F);
  const words = P.words;
  const spaced = words.length >= 3 ? 1 : 0;
  const grouped = words.length >= 3 && words.slice(0, -1).every(w => w === words[0]) && words[0] >= 4 ? 1 : 0;
  const meanWord = spaced && !grouped ? words.reduce((a, b) => a + b, 0) / words.length : 0;
  const shortWords = spaced && !grouped ? words.filter(w => w <= 2).length / words.length : 0;
  const cnt = letterCounts(F, P.boundary);
  const lf = {};
  for (const lang of ['en', 'pl']) {
    const L = LANG[lang];
    const fit = langFit(cnt, L);
    const aff = F.length >= 2 ? bestAffine(cnt, L) : { score: 0, a: 1, b: 0 };
    // periodic: top candidate periods by periodic IC
    let per = { score: fit.uni + fit.di, key: [], p: 1 };
    if (F.length >= 20) {
      // top periods by periodic IC plus their divisors; a longer period must
      // beat a shorter one clearly (more columns always fit a little better)
      const top = pics.slice().sort((a, b) => b[1] - a[1]).slice(0, 3).map(x => x[0]);
      const cands = new Set();
      for (const p of top) for (let d = 2; d <= p; d++) if (p % d === 0) cands.add(d);
      let bestSel = -Infinity;
      for (const p of [...cands].sort((a, b) => a - b)) {
        if (F.length / p < 4) continue;
        const r = periodicSolve(F, P.boundary, p, L);
        const sel = r.score - 0.04 * p;
        if (r.score > per.score - 0.04 && sel > bestSel) { bestSel = sel; per = { ...r, p }; }
      }
    }
    lf[lang] = { fit, aff, per, sorted: sortedDist(cnt.U, cnt.n, L.sorted, 26) };
  }
  // sorted profile on the raw (diacritic) letters vs Polish with diacritics
  const rawCounts = new Float64Array(Math.max(k, 35));
  for (const v of seq) rawCounts[v]++;
  const plDiaSorted = sortedDist(rawCounts, N, PLDIA_SORTED, Math.max(k, 35));
  // Kasiski: share of repeat spacings divisible by the best period
  const ks = rp.spacings.length ? rp.spacings.filter(d => d % bestPeriod === 0).length / rp.spacings.length : 0;
  const x = [
    Math.log(Math.max(N, 1)) / 7, Math.min(k, 80) / 30, ic * 26, H / 5.2, bestPIC * 26, bestPeriod / 20,
    ic > 0 ? Math.min(bestPIC / ic, 3) : 0, maxK * 26,
    dic * 676 / 10, edi * 676 / 10, Math.min(rp.lr * 10, 5), rp.rod, N > 1 ? Math.min(dbl / (N - 1) * 20, 3) : 0,
    N > 1 ? Math.min(edbl / Math.floor(N / 2) * 40, 3) : 0, N % 2 === 0 ? 1 : 0,
    fl.has(9) ? 1 : 0, P.mode === 'letters' ? (26 - fl.size) / 26 : 0,
    P.total ? P.diacritics / P.total * 5 : 0, spaced, grouped, meanWord / 10,
    P.mode === 'tokens' ? 1 : 0, P.mode === 'glyphs' ? 1 : 0, P.plus ? 1 : 0,
  ];
  for (const lang of ['en', 'pl']) {
    const l = lf[lang];
    const base = l.fit.uni + l.fit.di;
    x.push(l.fit.uni, l.fit.di, l.sorted, l.aff.score, l.aff.score - base, l.per.score, l.per.score - Math.max(base, l.aff.score));
  }
  x.push(plDiaSorted, ic * 26 - LANG.en.ic * 26, ic * 26 - LANG.pl.ic * 26, ic * 26 - PLDIA_IC * 26, ks, shortWords);
  // word structure (texts that keep word divisions): isomorph-pattern likelihood
  // ratio natural-vs-random, odd-length words, and how many words the best
  // shift / affine key turns into frequent words
  const W = P.mode === 'letters' ? wordsOf(text) : { spaced: false, words: [] };
  let wl = 0, wlw = 0, known = 0;
  if (W.spaced) {
    const le = patternLLR(W.words, 'en'), lp = patternLLR(W.words, 'pl');
    const b = le.llr >= lp.llr ? le : lp;
    wl = Math.max(-3, Math.min(3, b.llr / 10)); wlw = b.n ? Math.max(-3, Math.min(3, b.llr / b.n)) : 0;
    const folded = W.words.map(w => w.replace(/[ĄĆĘŁŃÓŚŹŻ]/g, c => FOLD[c]));
    if (folded.every(w => /^[A-Z]+$/.test(w))) {
      for (const lang of ['en', 'pl']) {
        const { a, b: bb } = lf[lang].aff; const ai = INV26[a];
        const dec = folded.map(w => Array.from(w, ch => String.fromCharCode(65 + ((ai * (ch.charCodeAt(0) - 65 - bb)) % 26 + 676) % 26)).join(''));
        known = Math.max(known, dictionaryShare(dec, lang).share);
      }
    }
  }
  x.push(W.spaced ? 1 : 0, W.spaced && W.oddWords ? 1 : 0, wl, wlw, known);
  for (let i = 0; i < x.length; i++) if (!Number.isFinite(x[i])) x[i] = 0;
  return {
    x, parsed: P,
    stats: {
      letters: N, symbols: k, ic, entropy: H, bestPeriod, bestPeriodIC: bestPIC, maxKappa: maxK, dic, edi,
      lr: rp.lr, rod: rp.rod, doubles: dbl, evenDoubles: edbl, hasJ: fl.has(9), evenLength: N % 2 === 0,
      lang: lf, mode: P.mode,
    },
  };
}

export const LANG_IC = { en: LANG.en.ic, pl: LANG.pl.ic, plDia: PLDIA_IC };
