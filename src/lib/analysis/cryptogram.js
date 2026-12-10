// Cryptogram workspace engine (browser-safe, no DOM). Sits on top of the
// monoalphabetic solver in cryptanalysis.js and the homophonic solver in
// homophonic.js and adds what an interactive cryptogram tool needs:
//
//   parseCipher          - any symbol alphabet: letters (case folded or not),
//                          digits, punctuation, Unicode symbols, or
//                          multi-character tokens ("12 5 19", "12,5,19")
//   cipherStats          - frequencies, n-grams, doubles, IC, word lengths,
//                          repeated sequences (Kasiski spacings)
//   classifyCipher       - substitution / polyalphabetic / transposition /
//                          plaintext / high-entropy data, with a reason
//   solveCryptogramSteps - generator: progressive ranked candidates from the
//                          substitution search (+ Caesar, Atbash, affine,
//                          Vigenere, Beaufort, homophonic) in symbol space
//   patternHelper        - dictionary words fitting a cipher word's pattern
//                          and the current mapping
//   encryptCryptogram    - the reverse direction (keyword or random key)
//
// Language packs: LANGUAGES lists the available models. Only English ships:
// the n-gram tables (quadgrams.js, fivegrams_en.js) and the word list
// (wordlist_en.js) are English, and the solver core assumes the 26-letter
// Latin alphabet. A new language needs its own frequency table, n-gram tables
// and word list generated from a citable corpus, plus an alphabet-size
// generalisation of the solver core for letters beyond A-Z.

import {
  solveSubstitutionSteps, caesarBruteForce, solveVigenere, affineBruteForce,
  englishness5, indexOfCoincidence, chiSquaredEnglish, toIndices, ENGLISH_FREQ,
  dictionaryMatches, segmentPlaintext, deriveCipherAlphabet, detectCipherType, isDictionaryWord, commonPlainScore,
} from './cryptanalysis.js';
import { solveHomophonic } from './homophonic.js';
import { solveWithModelSteps, modelFitness, modelCoverage, segmentWithModel, readingQuality } from './langSolver.js';
import { makeSentenceScorer } from './wordSearch.js';
import { segmentPairScore } from './noSpaceSolver.js';

export const LANGUAGES = {
  en: { id: 'en', name: 'English', alphabet: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', freq: ENGLISH_FREQ },
};

const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const isLetter = (ch) => /^\p{L}$/u.test(ch);
const isSpace = (ch) => /\s/.test(ch);
const isPunct = (ch) => /^[\p{P}]$/u.test(ch);

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------
// Returns { units, symbols, tokenMode, symbolOrder } where units is the whole
// text as a sequence of { t: 'sym', s } and { t: 'sep', s, word } entries.
// A separator with word=true is a word boundary.
export function parseCipher(text, opts = {}) {
  const src = String(text == null ? '' : text);
  // caseSensitive: true / false / 'auto' (default). Auto keeps case only for
  // glyph-style ciphertexts: no word spaces, both cases present, and more than
  // 26 distinct symbols once case is kept (Zodiac-like homophonic texts).
  let caseSensitive = opts.caseSensitive;
  if (caseSensitive === undefined || caseSensitive === 'auto') {
    const t = src.trim();
    const wordsCount = t.split(/\s+/).filter(Boolean).length;
    const distinctCS = new Set(Array.from(t.replace(/\s+/g, ''))).size;
    caseSensitive = wordsCount < 4 && /[a-z]/.test(t) && /[A-Z]/.test(t) && distinctCS > 26;
  }
  caseSensitive = !!caseSensitive;
  // ignorePunct: true / false / 'auto' (default): punctuation is a cipher
  // symbol in glyph-style texts (no word spaces and more than 26 distinct
  // characters, or no letters at all), otherwise it is passed through.
  let ignorePunct = opts.ignorePunct;
  if (ignorePunct === undefined || ignorePunct === 'auto') {
    const t = src.trim();
    const wordsCount = t.split(/\s+/).filter(Boolean).length;
    const distinctAll = new Set(Array.from(t.replace(/\s+/g, ''))).size;
    ignorePunct = !((wordsCount < 4 && distinctAll > 26) || !/[A-Za-z0-9]/.test(t));
  }
  ignorePunct = !!ignorePunct;
  let mode = opts.symbolMode || 'auto';
  if (mode === 'auto') {
    const trimmed = src.trim();
    const numList = /^\d+(?:[\s,;/|]+\d+)+$/.test(trimmed);
    const parts = trimmed.split(/[\s,;]+/).filter(Boolean);
    const multi = parts.length > 3 && parts.every(p => p.length > 1 && p.length <= 4 && !/^[A-Za-z]+$/.test(p)) && /[\s,]/.test(trimmed);
    mode = numList || multi ? 'tokens' : 'chars';
  }
  const units = [];
  if (mode === 'tokens') {
    // Symbols are runs of non-separator characters; " / ", "|" or a line break
    // between tokens marks a word boundary, commas and single spaces do not.
    const re = /([^\s,;/|]+)|(\s*[/|]\s*|\s*\n\s*)|([\s,;]+)/g;
    let m;
    while ((m = re.exec(src))) {
      if (m[1]) units.push({ t: 'sym', s: caseSensitive ? m[1] : m[1].toUpperCase() });
      else if (m[2]) units.push({ t: 'sep', s: m[2], word: true });
      else units.push({ t: 'sep', s: m[3], word: false, gap: true });
    }
  } else {
    // digits: 'symbols' | 'pass' | 'auto' (default): digits pass through when
    // the text also contains letters (dates, times, "kotek123"), and are
    // cipher symbols in letter-free text (digit and punctuation ciphers).
    const dm = opts.digits || 'auto';
    const digitsPass = dm === 'pass' || (dm === 'auto' && /\p{L}/u.test(src) && !ignorePunctFalseGlyph(src, ignorePunct));
    for (const ch of Array.from(src)) {
      if (isSpace(ch)) units.push({ t: 'sep', s: ch, word: true });
      else if (ignorePunct && isPunct(ch)) units.push({ t: 'sep', s: ch, word: false, punct: true });
      else if (digitsPass && /[0-9]/.test(ch)) units.push({ t: 'sep', s: ch, word: false, punct: true });
      else units.push({ t: 'sym', s: caseSensitive || !isLetter(ch) ? ch : ch.toUpperCase() });
    }
  }
  const counts = new Map();
  for (const u of units) if (u.t === 'sym') counts.set(u.s, (counts.get(u.s) || 0) + 1);
  const symbols = [...counts.entries()].map(([sym, count]) => ({ sym, count }))
    .sort((a, b) => b.count - a.count || (a.sym < b.sym ? -1 : 1));
  return { units, symbols, tokenMode: mode === 'tokens', caseSensitive, ignorePunct, length: units.filter(u => u.t === 'sym').length };
}

// Glyph-style texts (punctuation treated as symbols) keep digits as symbols too.
function ignorePunctFalseGlyph(src, ignorePunct) { return !ignorePunct; }

// Words of the parsed text as arrays of symbols (split at word boundaries;
// punctuation separators also split words, as in the solver).
export function cipherWords(parsed) {
  const words = [];
  let cur = [];
  for (const u of parsed.units) {
    if (u.t === 'sym') cur.push(u.s);
    else if (u.word || u.punct) { if (cur.length) words.push(cur); cur = []; }
  }
  if (cur.length) words.push(cur);
  return words;
}

// Render units with a mapping. Unmapped symbols become `placeholder` (or the
// symbol itself when placeholder is null).
export function applyMapping(parsed, mapping, placeholder = '_') {
  let out = '';
  for (const u of parsed.units) {
    if (u.t === 'sym') {
      const p = mapping[u.s];
      out += p ? p : (placeholder == null ? u.s : placeholder);
    } else out += parsed.tokenMode ? (u.word ? ' ' : '') : u.s;
  }
  return out;
}

// True when every symbol is a plain A-Z letter (classical ciphers apply).
function lettersOnlyAlphabet(parsed) {
  return parsed.symbols.length > 0 && parsed.symbols.every(s => /^[A-Z]$/.test(s.sym));
}

// Map an arbitrary alphabet of <= 26 symbols onto letters so the letter
// solver can run; real letters keep their identity.
function toLetterProblem(parsed) {
  const symToLetter = new Map();
  const letterToSym = new Map();
  if (lettersOnlyAlphabet(parsed)) {
    for (const { sym } of parsed.symbols) { symToLetter.set(sym, sym); letterToSym.set(sym, sym); }
  } else {
    parsed.symbols.forEach(({ sym }, i) => { symToLetter.set(sym, ALPHA[i]); letterToSym.set(ALPHA[i], sym); });
  }
  let text = '';
  for (const u of parsed.units) {
    if (u.t === 'sym') text += symToLetter.get(u.s);
    else if (u.word) text += ' ';
    else if (u.punct) text += u.s === "'" ? "'" : '.';
  }
  return { text, symToLetter, letterToSym };
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------
function gcd(a, b) { while (b) { [a, b] = [b, a % b]; } return a; }

export function cipherStats(parsed) {
  const seq = parsed.units.filter(u => u.t === 'sym').map(u => u.s);
  const N = seq.length;
  const freq = parsed.symbols.map(s => ({ ...s, pct: N ? 100 * s.count / N : 0 }));
  const gram = (k) => {
    const m = new Map();
    for (let i = 0; i + k <= N; i++) {
      const g = seq.slice(i, i + k).join(parsed.tokenMode ? ' ' : '');
      m.set(g, (m.get(g) || 0) + 1);
    }
    return [...m.entries()].filter(([, c]) => c > 1).sort((a, b) => b[1] - a[1]).slice(0, 15).map(([g, c]) => ({ g, c }));
  };
  const doubles = new Map();
  for (let i = 0; i + 1 < N; i++) if (seq[i] === seq[i + 1]) doubles.set(seq[i], (doubles.get(seq[i]) || 0) + 1);
  let ic = 0;
  if (N > 1) {
    let sum = 0;
    for (const s of parsed.symbols) sum += s.count * (s.count - 1);
    ic = sum / (N * (N - 1));
  }
  const wl = new Map();
  for (const w of cipherWords(parsed)) wl.set(w.length, (wl.get(w.length) || 0) + 1);
  const wordLengths = [...wl.entries()].sort((a, b) => a[0] - b[0]).map(([len, count]) => ({ len, count }));
  // Repeated sequences (length >= 3) and their spacings, for key-length hints.
  const repeats = [];
  const factorCounts = new Map();
  for (let k = Math.min(6, Math.floor(N / 2)); k >= 3; k--) {
    const pos = new Map();
    for (let i = 0; i + k <= N; i++) {
      const g = seq.slice(i, i + k).join('\u0001');
      if (!pos.has(g)) pos.set(g, []);
      pos.get(g).push(i);
    }
    for (const [g, ps] of pos) {
      if (ps.length < 2) continue;
      const spacings = [];
      for (let i = 1; i < ps.length; i++) spacings.push(ps[i] - ps[0]);
      const label = g.split('\u0001').join(parsed.tokenMode ? ' ' : '');
      if (repeats.some(r => r.seq.includes(label))) continue;
      repeats.push({ seq: label, positions: ps, spacings });
      for (const sp of spacings) for (let f = 2; f <= 20; f++) if (sp % f === 0) factorCounts.set(f, (factorCounts.get(f) || 0) + 1);
    }
  }
  repeats.sort((a, b) => b.seq.length - a.seq.length || b.positions.length - a.positions.length);
  const factors = [...factorCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([f, c]) => ({ f, c }));
  let entropy = 0;
  for (const s of parsed.symbols) { const p = s.count / N; entropy -= p * Math.log2(p); }
  return {
    length: N, distinct: parsed.symbols.length, freq, bigrams: gram(2), trigrams: gram(3),
    doubles: [...doubles.entries()].sort((a, b) => b[1] - a[1]).map(([s, c]) => ({ s, c })),
    ic, entropy, wordLengths, repeats: repeats.slice(0, 40), factors,
  };
}

// ---------------------------------------------------------------------------
// Classification: what kind of cipher is this?
// ---------------------------------------------------------------------------
export function classifyCipher(parsed) {
  const st = cipherStats(parsed);
  const N = st.length;
  const k = st.distinct;
  const notes = [];
  const syms = parsed.symbols.map(x => x.sym).join('');
  if (/[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Han}]/u.test(syms)) {
    return { kind: 'unsupported', label: 'Unsupported script', reason: 'The language models cover English and Polish (Latin letters). Cyrillic, Greek and other scripts are not supported; map their symbols by hand.', stats: st };
  }
  const compact = parsed.units.filter(u => u.t === 'sym').map(u => u.s).join('');
  if (compact.length >= 16 && /^[A-Za-z0-9+/=_-]+$/.test(compact) && /[a-z]/.test(compact) && /[A-Z]/.test(compact) && /[0-9]/.test(compact) && k > 30 && parsed.caseSensitive) {
    return { kind: 'data', label: 'Not a substitution cipher (looks like Base64)', reason: 'Mixed-case letters and digits from the Base64 alphabet with a flat distribution: decode it as Base64 instead.', stats: st };
  }
  if (N < 20) return { kind: 'tooshort', label: 'Too short for a verdict', reason: `Only ${N} symbols: too little text to judge the cipher type.`, stats: st };
  const lettersOnly = lettersOnlyAlphabet(parsed);
  if (lettersOnly) {
    const plain = applyMapping(parsed, Object.fromEntries(parsed.symbols.map(s => [s.sym, s.sym])), null);
    const e5 = englishness5(plain);
    const words = plain.split(/[^A-Z]+/).filter(w => w.length > 0);
    const inDict = words.filter(w => isDictionaryWord(w)).length;
    if ((words.length >= 4 && inDict / words.length >= 0.75) || e5 > -4.3) return { kind: 'plaintext', label: 'Already readable English', reason: `${inDict} of ${words.length} words are dictionary words; 5-gram fitness ${e5.toFixed(2)} per window (English prose about -5, random letters about -8).`, stats: st };
    const idx = toIndices(plain);
    const ic = indexOfCoincidence(idx);
    const chi = chiSquaredEnglish(idx);
    if (N >= 40 && ic >= 0.055 && chi < N * 1.2) {
      return { kind: 'transposition', label: 'Transposition (letters keep English frequencies)', reason: `IC ${ic.toFixed(4)} and an English letter distribution (chi-sq ${chi.toFixed(0)}) but scrambled order. Substitution will not help; try the transposition tools.`, stats: st };
    }
    if (N >= 100 && ic < 0.05) {
      return { kind: 'polyalphabetic', label: 'Polyalphabetic (Vigenere family)', reason: `IC ${ic.toFixed(4)} is well below English (0.066).` + (st.factors.length ? ` Repeated-sequence spacings favour key length ${st.factors.slice(0, 3).map(f => f.f).join(', ')}.` : ''), stats: st };
    }
    return { kind: 'substitution', label: 'Monoalphabetic substitution', reason: N < 100 ? `Short text: ${N} letters, IC ${ic.toFixed(4)}.` : `IC ${ic.toFixed(4)} near English (0.066), ${k} distinct letters.`, stats: st };
  }
  if (k > 26) {
    const ratio = N / k;
    if (k > 64 && st.entropy > 6) {
      return { kind: 'data', label: 'High-entropy data, not a substitution cipher', reason: `${k} distinct symbols, entropy ${st.entropy.toFixed(2)} bits per symbol: this looks like encoded or encrypted binary data.`, stats: st };
    }
    if (ratio < 3) notes.push('Very few repeats per symbol: a homophonic solve needs more text.');
    return { kind: 'homophonic', label: `Homophonic substitution (${k} symbols for 26 letters)`, reason: `${k} distinct symbols is more than the alphabet, so several symbols stand for one letter.` + (notes.length ? ' ' + notes.join(' ') : ''), stats: st };
  }
  return { kind: 'substitution', label: 'Symbol substitution', reason: `${k} distinct symbols (<= 26): each symbol stands for one letter.`, stats: st };
}

// ---------------------------------------------------------------------------
// Solving
// ---------------------------------------------------------------------------
// Translate symbol-space clues to the letter problem.
function translateClues(clues, symToLetter) {
  const fixed = {}, exclude = {};
  for (const [sym, p] of Object.entries((clues && clues.fixed) || {})) {
    const l = symToLetter.get(sym);
    if (l && /^[A-Za-z]$/.test(p)) fixed[l] = p.toUpperCase();
  }
  for (const [sym, ps] of Object.entries((clues && clues.exclude) || {})) {
    const l = symToLetter.get(sym);
    if (l) exclude[l] = String(ps).toUpperCase().replace(/[^A-Z]/g, '');
  }
  return { fixed, exclude, cribs: (clues && clues.cribs) || [] };
}

// Parse a clue string like "A=E, Q=U; X!=E, crib: ATTACK" into
// { fixed, exclude, cribs }. Symbols may be any characters (or tokens).
export function parseClues(str) {
  const fixed = {}, exclude = {}, cribs = [];
  for (const part of String(str || '').split(/[,;\n]+/)) {
    const p = part.trim();
    if (!p) continue;
    let m;
    if ((m = p.match(/^(?:crib|word|contains)\s*[: ]\s*(.+)$/i))) { cribs.push(m[1].trim()); continue; }
    if ((m = p.match(/^(.+?)\s*(?:!=|<>|≠)\s*(.+)$/))) { const s = m[1].trim(); exclude[s] = (exclude[s] || '') + m[2].trim(); continue; }
    if ((m = p.match(/^(.+?)\s*(?:=|->|:)\s*(.+)$/))) { fixed[m[1].trim()] = m[2].trim(); continue; }
    if (/^[A-Za-z]{3,}$/.test(p)) cribs.push(p);
  }
  return { fixed, exclude, cribs };
}

function mappingFromLetterKey(letterKey, letterToSym) {
  const m = {};
  for (const [cl, pl] of Object.entries(letterKey)) {
    const sym = letterToSym.get(cl);
    if (sym !== undefined) m[sym] = pl;
  }
  return m;
}

// Detect a keyword-mixed alphabet behind a solved key (plain -> cipher in
// alphabet order is "KEYWORD" + the remaining letters in order).
export function keywordFromMapping(mapping) {
  const plainToCipher = {};
  for (const [c, p] of Object.entries(mapping)) if (/^[A-Z]$/.test(c) && /^[A-Z]$/.test(p)) plainToCipher[p] = c;
  if (Object.keys(plainToCipher).length < 20) return null;
  const known = ALPHA.split('').map(p => plainToCipher[p] || null);
  // longest alphabetical-order tail
  let start = 25;
  while (start > 0) {
    const prev = known[start - 1], cur = known[start];
    if (prev && cur && prev < cur) start--; else if (!prev || !cur) start--; else break;
  }
  const head = known.slice(0, start).filter(Boolean).join('');
  if (start > 14 || head.length < 2) return null;
  const derived = deriveCipherAlphabet(head);
  let agree = 0, total = 0;
  for (let i = 0; i < 26; i++) if (known[i]) { total++; if (derived[i] === known[i]) agree++; }
  return agree === total ? { keyword: head, alphabet: derived } : null;
}

// Keyword-mixed alphabets, general form: the plain -> cipher alphabet (or
// its inverse, cipher -> plain) is KEYWORD + the remaining letters in
// alphabet order, optionally rotated by a shift. Works on a partial mapping
// (symbols seen in the text); returns the structure that agrees with the most
// letters, or null when fewer than minAgree letters (and less than 90 %) fit.
// fixes: symbols whose solved letter disagrees with the structure, with the
// letter the structure gives them.
export function detectKeywordAlphabet(mapping, base = ALPHA, minAgree = 14) {
  const A = Array.from(base);
  const N = A.length;
  const pos = new Map(A.map((c, i) => [c, i]));
  const pairs = [];
  for (const [c, p] of Object.entries(mapping)) if (pos.has(c) && pos.has(p)) pairs.push([c, p]);
  if (pairs.length < minAgree) return null;
  let best = null;
  for (const inverse of [false, true]) {
    // X[i] = image of A[i] in this orientation
    const X = new Array(N).fill(null);
    for (const [c, p] of pairs) { if (inverse) X[pos.get(c)] = p; else X[pos.get(p)] = c; }
    for (let shift = 0; shift < N; shift++) {
      // unrotated keyword alphabet: kw[j] = X[(j - shift) mod N]
      const kw = new Array(N);
      for (let j = 0; j < N; j++) kw[j] = X[(j - shift + N) % N];
      // every keyword length k: the visible letters before k are the keyword
      for (let k = 2; k <= Math.min(16, N - 6); k++) {
      const head = [];
      for (let j = 0; j < k; j++) if (kw[j] !== null) head.push(kw[j]);
      if (head.length < 2) continue;
      const seen = new Set(head);
      if (seen.size !== head.length) continue;
      const derived = head.concat(A.filter(c => !seen.has(c)));
      let agree = 0, total = 0;
      for (let i = 0; i < N; i++) {
        if (X[i] === null) continue;
        total++;
        if (derived[(i + shift) % N] === X[i]) agree++;
      }
      // evidence: letters explained by the alphabetical tail (the keyword
      // letters themselves explain nothing)
      const evidence = agree - head.length;
      if (agree < minAgree || agree < 0.9 * total || evidence < 10) continue;
      if (!best || evidence > best.evidence || (evidence === best.evidence && (shift === 0) > (best.shift === 0))) {
        // plain -> cipher alphabet in this orientation
        const rot = A.map((_, i) => derived[(i + shift) % N]);
        let p2c = rot;
        if (inverse) { p2c = new Array(N); rot.forEach((pl, i) => { p2c[pos.get(pl)] = A[i]; }); }
        // fixes in symbol -> plain form
        const fx = {};
        for (const [c] of pairs) {
          const want = A[p2c.indexOf(c)];
          if (want !== undefined && mapping[c] !== want) fx[c] = want;
        }
        best = { keyword: head.join(''), alphabet: p2c.join(''), shift, inverse, agree, total, evidence, fixes: fx };
      }
      }
    }
  }
  return best;
}

const fitness = (t) => englishness5(t);

// Main generator. options: { spaces, clues: {fixed, exclude, cribs},
// caseSensitive, ignorePunct, symbolMode, maxCandidates, restarts }.
// Yields { phase, progress, candidates } and returns the final result.
// Decrypted letters written back into the original text (spaces and
// punctuation kept exactly as they were).
function overlayLetters(original, decrypted) {
  const dl = String(decrypted).toUpperCase().replace(/[^A-Z]/g, '');
  let i = 0;
  return String(original).toUpperCase().replace(/[A-Z]/g, ch => (i < dl.length ? dl[i++] : ch));
}

function* solveEnglishSteps(text, options = {}) {
  const parsed = parseCipher(text, options);
  const cls = classifyCipher(parsed);
  const maxCandidates = options.maxCandidates || 8;
  const candidates = [];
  const pushCand = (c) => {
    if (candidates.some(x => x.plaintext === c.plaintext)) return;
    candidates.push(c);
    candidates.sort((a, b) => b.fitness - a.fitness);
    if (candidates.length > maxCandidates * 2) candidates.length = maxCandidates * 2;
  };
  const top = () => candidates.slice(0, maxCandidates);
  const render = (mapping) => applyMapping(parsed, mapping, '_');
  const base = { classification: { kind: cls.kind, label: cls.label, reason: cls.reason }, tokenMode: parsed.tokenMode };

  if (parsed.length < 4) {
    return { ...base, candidates: [], error: 'Not enough symbols to solve (need at least 4).' };
  }
  if (cls.kind === 'data') return { ...base, candidates: [], error: cls.reason };

  // Homophonic: more symbols than letters.
  if (parsed.symbols.length > 26) {
    yield { ...base, phase: 'homophonic', progress: 0.05, candidates: [] };
    const tokens = parsed.units.filter(u => u.t === 'sym').map(u => u.s);
    // stops once two restarts agree on the best key (step-based)
    const r = solveHomophonic(tokens.join(' '), options.restarts || 24, 1000, { symbolMode: 'whitespace', timeLimitMs: options.timeLimitMs, earlyStop: 2 });
    if (r.error) return { ...base, candidates: [], error: r.error };
    const mapping = r.mapping;
    const pt = render(mapping);
    pushCand({ label: 'Homophonic', method: 'homophonic', mapping, plaintext: pt, fitness: fitness(pt), segmented: r.readable });
    const warnings = [];
    if (options.clues && (Object.keys(options.clues.fixed || {}).length || (options.clues.cribs || []).length)) warnings.push('Clues are not used by the homophonic search; lock cells and edit by hand instead.');
    // a symbol seen once cannot be determined by statistics: its letter is marked
    const once = parsed.symbols.filter(x => x.count === 1).map(x => x.sym);
    return { ...base, candidates: top(), best: top()[0], warnings, uncertain: once, uncertainNote: once.length ? `${once.length} letter${once.length === 1 ? '' : 's'} uncertain (symbols seen once)` : null };
  }

  const lp = toLetterProblem(parsed);
  const clues = translateClues(options.clues, lp.symToLetter);
  const hasClues = Object.keys(clues.fixed).length || Object.keys(clues.exclude).length || clues.cribs.length;
  const classical = lettersOnlyAlphabet(parsed) && !hasClues;

  // Classical families first (instant), so something useful shows at once.
  if (classical) {
    const identity = (fn) => {
      const m = {};
      for (const { sym } of parsed.symbols) m[sym] = fn(sym.charCodeAt(0) - 65);
      return m;
    };
    const cz = caesarBruteForce(lp.text)[0];
    if (cz) {
      const mapping = identity(c => ALPHA[(c - cz.shift + 26) % 26]);
      const pt = render(mapping);
      pushCand({ label: cz.shift === 0 ? 'Plaintext (no shift)' : `Caesar / ROT${cz.shift}`, method: 'caesar', complexity: 1, mapping, plaintext: pt, fitness: fitness(pt), detail: { shift: cz.shift } });
    }
    {
      const mapping = identity(c => ALPHA[25 - c]);
      const pt = render(mapping);
      pushCand({ label: 'Atbash', method: 'atbash', complexity: 1, mapping, plaintext: pt, fitness: fitness(pt) });
    }
    const af = affineBruteForce(lp.text)[0];
    if (af && af.a !== 1) {
      const ai = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25].find(x => (x * af.a) % 26 === 1);
      const mapping = identity(c => ALPHA[((ai * (c - af.b)) % 26 + 26) % 26]);
      const pt = render(mapping);
      pushCand({ label: `Affine (a=${af.a}, b=${af.b})`, method: 'affine', complexity: 2, mapping, plaintext: pt, fitness: fitness(pt), detail: { a: af.a, b: af.b } });
    }
    if (parsed.length >= 60) {
      try {
        const v = solveVigenere(lp.text, 20);
        if (v && !v.error && v.plaintext) {
          pushCand({ label: `Vigenere (key ${v.key})`, method: 'vigenere', complexity: 2, mapping: null, plaintext: overlayLetters(text, v.plaintext), fitness: fitness(v.plaintext), detail: { key: v.key, keyLength: v.keyLength } });
        }
        // Beaufort: P = K - C. Negating the ciphertext turns it into a
        // Vigenere problem whose recovered key is -K.
        const neg = lp.text.replace(/[A-Z]/g, ch => ALPHA[(26 - (ch.charCodeAt(0) - 65)) % 26]);
        const b = solveVigenere(neg, 20);
        if (b && !b.error && b.plaintext) {
          const key = String(b.key).replace(/[A-Z]/g, ch => ALPHA[(26 - (ch.charCodeAt(0) - 65)) % 26]);
          pushCand({ label: `Beaufort (key ${key})`, method: 'beaufort', complexity: 2, mapping: null, plaintext: overlayLetters(text, b.plaintext), fitness: fitness(b.plaintext), detail: { key, keyLength: b.keyLength } });
        }
      } catch (_) { /* ignore */ }
    }
    yield { ...base, phase: 'classical', progress: 0.05, candidates: top() };
  }

  // General substitution search with progressive candidates.
  const subOpts = { spaces: options.spaces || 'auto', fixed: clues.fixed, exclude: clues.exclude, cribs: clues.cribs, maxCandidates, restarts: options.restarts };
  const it = solveSubstitutionSteps(lp.text, subOpts);
  let step;
  const subCands = (list) => list.map((c, i) => {
    const mapping = mappingFromLetterKey(c.key, lp.letterToSym);
    const pt = render(mapping);
    return { label: i === 0 ? 'Substitution' : `Substitution #${i + 1}`, method: 'substitution', complexity: 3, mapping, plaintext: pt, fitness: fitness(pt), objective: c.score };
  });
  const merged = (subs) => {
    const all = [...candidates.filter(c => c.method !== 'substitution'), ...subs];
    // substitution candidates keep the solver's own order among themselves
    return all;
  };
  while (!(step = it.next()).done) {
    const subs = subCands(step.value.candidates || []);
    yield { ...base, phase: 'substitution', progress: 0.05 + 0.95 * step.value.progress, candidates: rankCandidates(merged(subs)).slice(0, maxCandidates) };
  }
  const res = step.value;
  if (res.error) return { ...base, candidates: top(), error: res.error };
  const subs = subCands(res.candidates || []);
  const ranked = rankCandidates(merged(subs)).slice(0, maxCandidates);
  const best = ranked[0];
  const uncertain = (res.uncertain || []).map(l => lp.letterToSym.get(l)).filter(s => s !== undefined);
  // A substitution solution that reads as English settles the question,
  // whatever the raw statistics of a short text suggested.
  if (best && best.method === 'substitution' && parsed.length >= 20 && commonPlainScore(best.plaintext) > 0.8 && cls.kind !== 'substitution' && cls.kind !== 'tooshort') {
    base.classification = { kind: 'substitution', label: 'Monoalphabetic substitution', reason: `The substitution solution reads as English (5-gram fitness ${best.fitness.toFixed(2)} per window).` };
  }
  const out = {
    ...base,
    candidates: ranked,
    best,
    uncertain,
    mode: res.mode,
    warnings: res.warnings || [],
  };
  if (res.mode === 'nospace' && best && best.method === 'substitution') out.segmented = segmentPlaintext(best.plaintext).text;
  if (best && best.method === 'substitution' && lettersOnlyAlphabet(parsed)) {
    const kw = keywordFromMapping(best.mapping);
    if (kw) { out.keyword = kw.keyword; out.keywordAlphabet = kw.alphabet; }
  }
  return out;
}

// Order candidates: by fitness, but a simpler method (Caesar, Atbash, affine,
// Vigenere) whose text is as good as the substitution solution wins, and the
// substitution solver's own ranking is kept among its candidates.
function rankCandidates(list) {
  const subs = list.filter(c => c.method === 'substitution');
  const others = list.filter(c => c.method !== 'substitution');
  // One scale for every method: dictionary coverage + 5-gram (commonPlainScore).
  const sc = (c) => (c.common !== undefined ? c.common : (c.common = commonPlainScore(c.plaintext)));
  const bestSub = subs[0];
  const out = [];
  const good = others.filter(c => !bestSub || sc(c) >= sc(bestSub) - 0.03).sort((a, b) => (a.complexity || 1) - (b.complexity || 1) || sc(b) - sc(a));
  out.push(...good, ...subs, ...others.filter(c => !good.includes(c)).sort((a, b) => sc(b) - sc(a)));
  // drop duplicates of the same plaintext, keep first (simplest)
  const seen = new Set();
  return out.filter(c => { if (seen.has(c.plaintext)) return false; seen.add(c.plaintext); return true; });
}

// ---------------------------------------------------------------------------
// Language dispatch. options.language: 'en' (default), 'pl', 'pl-ascii' or
// 'auto'. options.models = { en, pl, 'pl-ascii' } holds language packs loaded
// by the caller (lang/packs.js). With a pack, substitution cryptograms are
// solved by dictionary search + word language model (langSolver.js); without
// the English pack the built-in n-gram engine is used. 'auto' compares the
// COMPLETE solutions of each language (share of letters in known words, then
// language-model score) and keeps the better one.
// ---------------------------------------------------------------------------
const EN_NORM = -5.0;   // typical 5-gram log10 per window of English prose (built-in engine)
const PACK_NORM = { en: -4.1, pl: -4.45, 'pl-ascii': -4.3 }; // typical pack quadgram log10 per window (measured)
const crossScore = (q) => q.coverage + 0.3 * (q.lmPerLetter + 0.75);
// typical sentence score per letter of true text, measured on development
// sentences (median): with word spaces and without
// another language's readings are interleaved (texts of 25+ letters) only
// within this distance of the best row (cross-language key)
const MERGE_MARGIN = 0.15;
const S_NORM = { en: [0.57, 0.70], pl: [0.61, 0.72], 'pl-ascii': [0.61, 0.72] };
// confidence with word spaces: softening of the word-model scores and the
// minimum probability of reading 1 (under 30 letters, 30-59, 60 and more)
const P1_TAU = 0.5, P1_MIN = [0.45, 0.5, 0.2];

// Confidence of reading 1. 'high': clear winner; 'ambiguous': other complete
// readings score almost the same (below the unicity distance); 'none': even
// the best reading is mostly not words (no confident reading).
export function confidenceOf({ coverage, gap, letters, words, method, lm }) {
  if (method === 'homophonic') return coverage >= 0.6 ? 'high' : 'ambiguous';
  if (method && method !== 'substitution') return coverage >= 0.8 ? 'high' : 'none';
  if (coverage < (words ? 0.6 : 0.75)) return 'none';
  if (!words) {
    // no word boundaries: the best segmentation must read like real text
    // (true text scores about -0.75 per letter, junk splits below -1.3)
    if (lm != null && lm < -1.35) return 'none';
    if (lm != null && lm < -0.95) return 'ambiguous';
  }
  const need = letters < 40 ? 3 : letters < 80 ? 1.3 : letters < 150 ? 0.8 : 0.4;
  if (gap < need || coverage < (words ? 0.85 : 0.9)) return 'ambiguous';
  return 'high';
}
const POLISH_LETTER_RE = /[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/;

function usePack(parsed, cls, model) {
  if (!model) return false;
  if (parsed.symbols.length > model.K) return false;
  // with word boundaries the substitution search always runs: the type guess
  // from letter statistics is language-dependent (Polish has a lower IC)
  if (decideWords(parsed, 'auto')) return !/^data$/.test(cls.kind);
  return !/polyalphabetic|transposition|data|tooshort-data/.test(cls.kind);
}

// Do the spaces look like real word boundaries?
export function decideWords(parsed, spaces) {
  const tokens = cipherWords(parsed);
  if (spaces === 'trust') return tokens.length >= 2;
  if (spaces === 'ignore') return false;
  const n = parsed.length;
  const avg = n / Math.max(1, tokens.length);
  const L0 = tokens[0] ? tokens[0].length : 0;
  const fixedWidth = tokens.length >= 4 && tokens.slice(0, -1).every(t => t.length === L0) && L0 >= 3;
  return tokens.length >= 2 && avg <= 12 && !fixedWidth;
}

function* runEnglish(text, options) {
  const models = options.models || {};
  const parsed = parseCipher(text, options);
  const cls = classifyCipher(parsed);
  // With word boundaries the English pack (dictionary search + word model)
  // is used; without them the built-in 5-gram engine is stronger.
  // English pack: dictionary search with word boundaries; without them the
  // built-in 5-gram engine (segmentation-refined) is stronger.
  const words = decideWords(parsed, options.spaces);
  const ng = options.ngrams && options.ngrams.en;
  // polyalphabetic statistics: the Vigenere / Beaufort solver answers first
  // when its reading is English; otherwise the substitution search runs
  if (/polyalphabetic/.test(cls.kind) && models.en) {
    const old = yield* tagLanguage(solveEnglishSteps(text, options), 'en', models.en);
    if (old.best && /vigenere|beaufort/.test(old.best.method) && old.quality && old.quality.coverage >= 0.8) return old;
  }
  if (models.en && parsed.symbols.length <= 26 && usePack(parsed, cls, models.en) && (words || ng)) return yield* solvePackSteps(text, options, models.en, parsed, cls);
  return yield* tagLanguage(solveEnglishSteps(text, options), 'en', models.en);
}

export function* solveCryptogramSteps(text, options = {}) {
  // every solve ends within its time budget with what it has
  // (wall clock only as a final safety stop for very long inputs: what is
  // found for normal texts depends on step budgets alone, so it is the same on
  // every run and machine)
  if (options.deadline === undefined) options = { ...options, deadline: String(text || '').length > 1500 ? Date.now() + (options.timeBudgetMs || 28000) : 0 };
  const res = yield* solveCryptogramCore(text, options);
  try { applyKeywordStructure(res, text, options); } catch (_) { /* optional */ }
  try { applyConfidence(res, text, options); } catch (_) { /* keep the run's own confidence */ }
  return res;
}

// Confidence of reading 1 over the final (merged, all languages) list: the
// cross-language keys are turned back into word-model units and softened
// into a probability. "Confident" needs that probability >= 0.8 and, with
// word spaces, every word of reading 1 a dictionary word above a frequency
// floor; anything else (unknown words, rare names, a close reading in the
// other language) gets the notice.
const CONF_P1 = 0.8, CONF_TAU = 0.5, CONF_FLOOR = -7.6;
function applyConfidence(res, text, options) {
  if (!res || !res.best || !res.candidates || !res.candidates.length) return;
  if (res.best.method === 'homophonic' || res.confidence === undefined) return;
  const n = parseCipher(text, options).length;
  const keyed = res.candidates.filter(c => Number.isFinite(c.cross));
  if (!keyed.length || !Number.isFinite(res.best.cross)) return;
  const e0 = res.best.cross * n / 0.3;
  let z = 0, close = 0;
  for (const c of keyed) { const e = c.cross * n / 0.3; z += Math.pow(10, CONF_TAU * (e - e0)); if (e >= e0 - 2) close++; }
  const p1 = Math.min(1, 1 / z);
  res.p1 = Number(p1.toFixed(3));
  let wordsOk = true;
  const model = (options.models || {})[res.best.language || res.language];
  if (res.mode !== 'nospace') {
    if (!model) wordsOk = false;
    else {
      // every word a dictionary word above the frequency floor; a long text
      // (60+ symbols) with a clear winner (p1 >= 0.95 and a lead of 0.055 over
      // reading 2) may have up to 10 % of its words rare or unknown (names,
      // jargon) without the notice
      const ws = res.best.plaintext.toLowerCase().split(/[^\p{L}]+/u).filter(Boolean);
      let bad = 0;
      for (const w0 of ws) {
        const w = model.K === 26 ? w0.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l') : w0;
        const arr = Array.from(w, ch => model.indexOf.get(ch));
        const j = arr.some(x => x === undefined) ? -2 : model.lookup(arr, arr.length);
        if (j < 0 || model.vlp[j] < CONF_FLOOR) bad++;
      }
      const second = keyed.find(c => c !== res.best);
      const lead = second ? res.best.cross - second.cross : 1;
      wordsOk = bad === 0 || (n >= 60 && p1 >= 0.95 && lead >= 0.055 && bad <= 0.1 * ws.length);
    }
  } else wordsOk = !!(res.quality && res.quality.coverage >= 0.95 && res.quality.lmPerLetter >= -0.95 && n >= 60);
  let confident = p1 >= CONF_P1 && wordsOk && n >= 16;
  // the only doubt is the letter of one or two symbols seen once (another
  // dictionary-valid variant exists): reading 1 is kept without the notice and
  // exactly those letters are marked uncertain
  // (texts under 60 symbols get the notice instead: too little context)
  if (!confident && wordsOk && n >= 60 && res.best.mapping) {
    const counts = new Map(parseCipher(text, options).symbols.map(x => [x.sym, x.count]));
    const near = keyed.filter(c => c !== res.best && c.cross * n / 0.3 >= e0 - 3);
    const doubt = new Set();
    let onlyOnce = near.length > 0;
    for (const c of near) {
      if (!c.mapping || c.language !== res.best.language) { onlyOnce = false; break; }
      for (const [sym, l] of Object.entries(c.mapping)) if (res.best.mapping[sym] !== l) { if (counts.get(sym) !== 1) onlyOnce = false; doubt.add(sym); }
    }
    if (onlyOnce && doubt.size && doubt.size <= 2) {
      confident = true;
      res.uncertain = [...doubt];
      res.uncertainNote = `${doubt.size} letter${doubt.size === 1 ? '' : 's'} uncertain (symbol${doubt.size === 1 ? '' : 's'} seen once): ${[...doubt].map(sy => res.best.mapping[sy]).join(', ')}`;
    }
  }
  if (res.confidence !== 'none' || confident) res.confidence = confident ? 'high' : 'ambiguous';
  res.ambiguous = res.confidence !== 'high';
  res.noConfident = res.confidence === 'none';
  if (!confident) res.closeCount = Math.max(res.closeCount || 0, close);
}

// Keyword-mixed alphabet behind the best reading: report it, and when the
// structure is strong, correct letters of rare symbols that break it.
function applyKeywordStructure(res, text, options) {
  if (!res || !res.best || res.best.method !== 'substitution' || !res.best.mapping) return;
  const m = res.best.mapping;
  const keys = Object.keys(m), vals = Object.values(m);
  const inAZ = (x) => /^[A-Z]$/.test(x);
  const PL = PLAIN_ALPHABETS.pl;
  let base = null;
  if (keys.every(inAZ) && vals.every(inAZ)) base = ALPHA;
  else if (keys.every(x => PL.includes(x)) && vals.every(x => PL.includes(x))) base = PL;
  if (!base) return;
  const kw = detectKeywordAlphabet(m, base);
  delete res.keyword; delete res.keywordAlphabet;
  if (!kw) return;
  res.keyword = kw.keyword; res.keywordAlphabet = kw.alphabet;
  if (kw.shift) res.keywordShift = kw.shift;
  if (kw.inverse) res.keywordInverse = true;
  const fixes = Object.entries(kw.fixes);
  if (!fixes.length) return;
  const parsed = parseCipher(text, options);
  const count = new Map(parsed.symbols.map(x => [x.sym, x.count]));
  const fixedByClue = new Set(Object.keys((options.clues && options.clues.fixed) || {}));
  // only letters of symbols seen once or twice are corrected, and only when
  // the correction puts more letters into dictionary words (or keeps them
  // all and the structure is strong)
  if (fixes.length > 3 || fixes.some(([c]) => (count.get(c) || 0) > 2 || fixedByClue.has(c))) return;
  const model = (options.models || {})[res.best.language || res.language];
  if (!model) return;
  const mapping = { ...m };
  for (const [c, p] of fixes) mapping[c] = p;
  const plaintext = applyMapping(parsed, mapping, '_');
  const cov = (pt) => {
    const ws = pt.toLowerCase().split(/[^\p{L}]+/u).filter(Boolean).map(w => Array.from(model.K === 26 ? w.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l') : w, ch => model.indexOf.get(ch)));
    if (ws.some(w => w.some(x => x === undefined))) return -1;
    return modelCoverage(model, ws);
  };
  const c0 = cov(res.best.plaintext), c1 = cov(plaintext);
  if (!(c1 > c0 || (c1 >= c0 && c1 > 0 && kw.evidence >= 14))) return;
  if (res.candidates.some(c => c.plaintext === plaintext)) {
    const i = res.candidates.findIndex(c => c.plaintext === plaintext);
    const [c] = res.candidates.splice(i, 1);
    res.candidates.unshift(c);
  } else res.candidates.unshift({ ...res.best, label: `${res.best.label} (keyword alphabet)`, mapping, plaintext, restored: undefined, segmented: undefined, keywordFix: true });
  res.best = res.candidates[0];
  if (res.restored && !res.best.restored) delete res.restored;
}

// The text is one unit repeated (3 times or more)?
function repeatUnit(text) {
  const s = String(text || '').replace(/\s+/g, ' ').trim();
  if (s.length < 12) return null;
  for (const t of [s + ' ', s]) {
    const L = t.length;
    for (let p = 1; p <= L / 3; p++) {
      if (L % p) continue;
      const u = t.slice(0, p);
      if (u.repeat(L / p) === t) return { unit: u.trim(), times: L / p };
    }
  }
  return null;
}

function* solveCryptogramCore(text, options = {}) {
  const lang = options.language || 'en';
  const models = options.models || {};
  {
    const p0 = parseCipher(text, options);
    const c0 = classifyCipher(p0);
    if (c0.kind === 'unsupported' || c0.kind === 'data') return { classification: { kind: c0.kind, label: c0.label, reason: c0.reason }, candidates: [], error: c0.reason, refused: true };
    // degenerate statistics, answered at once
    const rep = repeatUnit(text);
    if (rep) {
      const sub = yield* solveCryptogramCore(rep.unit, options);
      const full = parseCipher(text, options);
      for (const c of sub.candidates || []) if (c.mapping) { c.plaintext = applyMapping(full, c.mapping, '_'); delete c.restored; delete c.segmented; }
      if (sub.best && sub.best.mapping) sub.best = sub.candidates[0];
      delete sub.restored; delete sub.segmented;
      sub.warnings = [...(sub.warnings || []), `The text is "${rep.unit.length > 40 ? rep.unit.slice(0, 40) + '...' : rep.unit}" repeated ${rep.times} times; the repeated part was solved once.`];
      return sub;
    }
    if (p0.length >= 10 && p0.symbols.every(x => x.count === 1) && !decideWords(p0, options.spaces || 'auto')) {
      return { classification: { kind: c0.kind, label: c0.label, reason: c0.reason }, candidates: [], error: 'Every letter appears once: any reading fits, so letter statistics cannot solve it. Add a clue or map the symbols by hand.' };
    }
  }
  if (lang === 'en') return yield* runEnglish(text, options);
  const plModel = models[lang === 'auto' ? 'pl' : lang] || (lang === 'pl-ascii' ? models.plAscii : null);
  if (lang === 'pl' || lang === 'pl-ascii') {
    if (!plModel) return { candidates: [], error: 'The Polish language pack is not loaded.', classification: null };
    return yield* solvePackSteps(text, options, plModel);
  }
  // auto
  const parsed = parseCipher(text, options);
  const k = parsed.symbols.length;
  const runs = [];
  const pre = options.precomputed || {};
  const noSpaces = !decideWords(parsed, options.spaces || 'auto');
  const plA = models['pl-ascii'] || models.plAscii;
  // cipher symbols with Polish letters: the text is Polish, English is not tried
  if ((k <= 26 || k > 35 || !models.pl) && !(POLISH_LETTER_RE.test(text) && models.pl && k <= 35)) runs.push(['en', pre.en ? function* () { return pre.en; } : () => runEnglish(text, options)]);
  // without word spaces and with at most 26 symbols, Polish is tried in its
  // 26-letter (no diacritics) form only - the 35-letter search adds nothing
  if (models.pl && k <= 35 && !(noSpaces && plA && k <= 26 && !POLISH_LETTER_RE.test(text))) runs.push(['pl', () => solvePackSteps(text, options, models.pl)]);
  if (plA && k <= 26 && !POLISH_LETTER_RE.test(text)) runs.push(['pl-ascii', () => solvePackSteps(text, options, plA)]);
  const results = [];
  for (let r = 0; r < runs.length; r++) {
    const it = runs[r][1]();
    let st;
    while (!(st = it.next()).done) {
      yield { ...st.value, progress: (r + (st.value.progress || 0)) / runs.length, phase: `${st.value.phase || 'search'} (${runs[r][0]})` };
    }
    results.push(st.value);
  }
  let ok = results.filter(x => x && x.best);
  if (!ok.length) return results.find(x => x && !x.excludedByClue) || results[0];
  // One ranking for all languages: every reading carries its cross-language
  // key (cross); readings are sorted by it, Polish with and without
  // diacritics counted as one language (the same text folded is listed once).
  const keyOf = (c, r) => (c.cross !== undefined ? c.cross : (r.languageScore ?? -Infinity) - 0.001);
  const foldT = (t) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[łŁ]/g, 'L').toUpperCase();
  const all = [];
  for (const r of ok) for (const c of r.candidates) all.push({ ...c, language: c.language || r.language, _k: keyOf(c, r), _r: r });
  all.sort((a, b) => b._k - a._k);
  const seenAt = new Map();
  const merged = [];
  for (const c of all) {
    const k = foldT(c.plaintext);
    if (!seenAt.has(k)) { seenAt.set(k, merged.length); merged.push(c); continue; }
    // the same text with diacritics (35-letter key) is kept when it scores close
    const i = seenAt.get(k), o = merged[i];
    if (c.plaintext !== k && o.plaintext === foldT(o.plaintext) && o._k - c._k < 0.08) merged[i] = { ...c, _k: o._k };
  }
  const win = merged[0]._r;
  const langOf = (l) => (l === 'pl-ascii' ? 'pl' : l);
  const byLang = new Map();
  for (const r of ok) { const l = langOf(r.language); if (!byLang.has(l) || byLang.get(l) < r.languageScore) byLang.set(l, r.languageScore); }
  win.languageScores = [...byLang.entries()].sort((a, b) => b[1] - a[1]).map(([language, score]) => ({ language, score: Number(score.toFixed(3)) }));
  const other = merged.find(c => langOf(c.language) !== langOf(win.language));
  win.languageUncertain = !!(other && merged[0]._k - other._k < 0.03);
  // the first rows hold the top three readings of each language (another
  // language's only when close in score), interleaved, so the best reading
  // of either language is never pushed below row six by the other language
  {
    const groups = new Map();
    for (const c of merged) { const g = langOf(c.language); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(c); }
    // with clues the list stays in score order: a true clue must never push
    // the right reading down to make room for the other language
    const cl = options.clues || {};
    const clued = Object.keys(cl.fixed || {}).length || Object.keys(cl.exclude || {}).length || (cl.cribs || []).length;
    if (groups.size > 1 && !clued) {
      // very short texts (not unique in either language): the whole list
      // alternates between the languages, each in its own order
      // longer texts: only the top three of each language, and of another
      // language only rows whose score is close to the best row (a clearly
      // English text does not get nonsense Polish rows between its readings)
      const best = merged[0]._k;
      const once = new Set(parsed.symbols.filter(x => x.count === 1).map(x => x.sym));
      const onceTwin = (a, b) => !!(a.mapping && b.mapping) && langOf(a.language) === langOf(b.language)
        && Object.keys(b.mapping).every(sy => b.mapping[sy] === a.mapping[sy] || once.has(sy));
      const heads = [...groups.values()].map(l => (parsed.length < 25 ? l : l.slice(0, 3).filter(c => best - c._k <= MERGE_MARGIN)));
      const first = [];
      const idx = heads.map(() => 0);
      while (heads.some((h, i) => idx[i] < h.length)) {
        let bi = -1;
        for (let i = 0; i < heads.length; i++) if (idx[i] < heads[i].length && (bi < 0 || heads[i][idx[i]]._k > heads[bi][idx[bi]]._k)) bi = i;
        // alternate when one language would take more than its share in a row
        const taken = first.filter(c => langOf(c.language) === langOf(heads[bi][idx[bi]].language)).length;
        const other = heads.findIndex((h, i) => i !== bi && idx[i] < h.length && first.filter(c => langOf(c.language) === langOf(h[0].language)).length < taken);
        const pick = other >= 0 && taken >= 1 && first.length >= 1 && langOf(first[first.length - 1].language) === langOf(heads[bi][0].language) ? other : bi;
        const got = heads[pick][idx[pick]++];
        first.push(got);
        // a reading that differs from the one just listed only in letters of
        // symbols seen once (the same row in the list) stays next to it
        while (idx[pick] < heads[pick].length && onceTwin(got, heads[pick][idx[pick]])) first.push(heads[pick][idx[pick]++]);
      }
      const set = new Set(first);
      merged.splice(0, merged.length, ...first, ...merged.filter(c => !set.has(c)));
    }
  }
  const keepN = parsed.length < 25 ? 90 : Math.max(win.candidates.length, options.maxCandidates || 12) + 4;
  const kept = merged.slice(0, keepN);
  // the best simple-key reading of each family is always listed
  const fams = new Set(kept.filter(c => c.structured).map(c => c.method));
  for (const c of merged.slice(keepN)) if (c.structured && !fams.has(c.method)) { kept.push(c); fams.add(c.method); }
  win.candidates = kept.map(({ _k, _r, ...c }) => c);
  win.best = win.candidates[0];
  if (win.best.restored) win.restored = win.best.restored; else delete win.restored;
  if (win.best.segmented) win.segmented = win.best.segmented; else delete win.segmented;
  if (win.languageUncertain) { win.ambiguous = true; win.confidence = 'ambiguous'; }
  return win;
}
const LANG_LABEL = { en: 'English', pl: 'Polish', 'pl-ascii': 'Polish, no diacritics' };

function* tagLanguage(gen, language, enModel) {
  let st;
  while (!(st = gen.next()).done) yield st.value;
  const res = st.value;
  res.language = language;
  if (res.candidates) res.candidates.forEach(c => { c.language = language; });
  if (res.best && enModel && res.best.plaintext) {
    const words = res.best.plaintext.toLowerCase().split(/[^a-z]+/).filter(Boolean).map(w => [...w].map(ch => enModel.indexOf.get(ch)));
    if (words.length) {
      const q = readingQuality(enModel, words.flat(), (res.mode === 'nospace' || res.best.method === 'homophonic') ? null : words);
      res.quality = q;
      res.wordCoverage = res.mode === 'nospace' ? null : q.coverage;
      res.languageScore = crossScore(q) + (res.best.method !== 'substitution' && q.coverage >= 0.9 ? 0.1 : 0);
      const conf = confidenceOf({ coverage: q.coverage, gap: res.best.method === 'substitution' ? (res.candidates[1] ? 2 : 99) : 99, letters: words.flat().length, words: res.mode !== 'nospace', method: res.best.method });
      // the built-in engine has no comparable score gap: only coverage decides
      res.confidence = res.mode === 'nospace' ? confidenceOf({ coverage: q.coverage, gap: 99, letters: words.flat().length, words: false, method: res.best.method, lm: q.lmPerLetter }) : conf;
      // no word spaces: a letter that could be swapped at almost no cost
      // means another reading is just as good
      if (res.mode === 'nospace' && res.confidence === 'high' && (res.uncertain || []).length) res.confidence = 'ambiguous';
      // homophonic: the doubt is shown letter by letter (symbols seen once)
      if (res.best.method === 'homophonic') res.confidence = q.coverage >= 0.5 ? 'high' : res.confidence;
      res.ambiguous = res.confidence === 'ambiguous' || res.confidence === 'none';
      res.noConfident = res.confidence === 'none';
      return res;
    }
  }
  if (res.best) {
    const ws = res.best.plaintext.split(/[^A-Z]+/).filter(Boolean);
    let all = 0, hit = 0;
    for (const w of ws) { all += w.length; if (isDictionaryWord(w)) hit += w.length; }
    const cov = all ? hit / all : 0;
    const fit = res.best.fitness - EN_NORM;
    res.wordCoverage = cov;
    res.languageScore = res.mode === 'nospace' ? fit : cov + 0.05 * fit;
  } else res.languageScore = -Infinity;
  return res;
}

// Substitution search with a language pack, in symbol space.
function* solvePackSteps(text, options, model, parsedIn, clsIn) {
  const parsed = parsedIn || parseCipher(text, options);
  const cls = clsIn || classifyCipher(parsed);
  const maxCandidates = options.maxCandidates || 12;
  const kind = cls.kind === 'plaintext' ? 'substitution' : cls.kind;
  const base = { classification: { kind, label: kind === 'substitution' ? `Monoalphabetic substitution (${model.name})` : cls.label, reason: cls.reason }, tokenMode: parsed.tokenMode, language: model.id };
  if (parsed.length < 4) return { ...base, candidates: [], error: 'Not enough symbols to solve (need at least 4).' };
  if (parsed.symbols.length > model.K) return { ...base, candidates: [], error: `${parsed.symbols.length} symbols do not fit the ${model.K}-letter ${model.name} alphabet.` };
  const idOf = new Map(parsed.symbols.map((s, i) => [s.sym, i]));
  const symOf = parsed.symbols.map(s => s.sym);
  const cipher = parsed.units.filter(u => u.t === 'sym').map(u => idOf.get(u.s));
  const wordsSym = cipherWords(parsed);
  const tokens = wordsSym.map(w => w.map(s => idOf.get(s)));
  const useWords = decideWords(parsed, options.spaces || 'auto');
  const fold = (ch) => ({ 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' }[ch] || ch);
  const letterIdx = (ch) => {
    let c = String(ch || '').toLowerCase();
    if (model.K === 26) c = fold(c);
    const i = model.indexOf.get(c);
    return i === undefined ? -1 : i;
  };
  const clues = options.clues || {};
  const fixed = {}, exclude = {};
  // a given letter this alphabet cannot spell rules the language out
  for (const [sym, p] of Object.entries(clues.fixed || {})) {
    if (idOf.get(sym) === undefined) continue;
    if (letterIdx(p) < 0 && Array.from(String(p)).length === 1 && /\p{L}/u.test(String(p))) return { ...base, candidates: [], error: `The clue ${sym}=${String(p).toUpperCase()} uses a letter outside the ${model.name} alphabet.`, excludedByClue: true };
  }
  for (const [sym, p] of Object.entries(clues.fixed || {})) { const id = idOf.get(sym); const li = letterIdx(p); if (id !== undefined && li >= 0) fixed[id] = li; }
  for (const [sym, ps] of Object.entries(clues.exclude || {})) { const id = idOf.get(sym); if (id === undefined) continue; exclude[id] = Array.from(String(ps)).map(letterIdx).filter(x => x >= 0); }
  const cribsRaw = (clues.cribs || []).map(w => Array.from(String(w).toLowerCase()).filter(ch => /\p{L}/u.test(ch)));
  if (cribsRaw.some(a => a.length >= 2 && a.some(ch => letterIdx(ch) < 0))) return { ...base, candidates: [], error: `A crib uses a letter outside the ${model.name} alphabet.`, excludedByClue: true };
  const cribs = cribsRaw.map(a => a.map(letterIdx)).filter(a => a.length >= 2 && a.every(x => x >= 0));
  const toMapping = (key) => { const m = {}; symOf.forEach((s, id) => { m[s] = model.upper[key[id]]; }); return m; };
  const render = (mapping) => applyMapping(parsed, mapping, '_');
  const conv = (list) => list.map((c, i) => {
    const mapping = toMapping(c.key);
    const seq = cipher.map(id => c.key[id]);
    return { label: `${i === 0 ? 'Substitution' : `Substitution #${i + 1}`} (${model.name})`, method: 'substitution', complexity: 3, mapping, plaintext: render(mapping), fitness: modelFitness(model, seq), score: c.score };
  });
  const ngram = useWords ? null : (options.ngrams && options.ngrams[model.id]) || null;
  // very short texts are never unique: more readings are listed
  const listN = cipher.length < 25 ? 60 : Math.max(maxCandidates, 16);
  const it = solveWithModelSteps(model, cipher, useWords ? tokens : null, { fixed, exclude, cribs, maxCandidates: listN, listMax: options.listMax, restarts: options.restarts, ngram, deadline: options.deadline });
  let st;
  while (!(st = it.next()).done) yield { ...base, phase: 'substitution', progress: st.value.progress, candidates: conv(st.value.candidates.slice(0, maxCandidates)) };
  const res = st.value;
  // Clues must never push the true reading down. When the constrained search
  // was not exhaustive, the unconstrained search runs too and its readings
  // that agree with every clue join the list, ranked by the same score.
  const hasClues = Object.keys(fixed).length || Object.keys(exclude).length || cribs.length;
  if (hasClues && !res.complete && res.candidates && res.candidates.length) {
    const it2 = solveWithModelSteps(model, cipher, useWords ? tokens : null, { maxCandidates: Math.max(maxCandidates, 16) * 2, restarts: options.restarts, ngram, deadline: options.deadline });
    let st2;
    while (!(st2 = it2.next()).done) yield { ...base, phase: 'substitution', progress: 0.95, candidates: conv(res.candidates.slice(0, maxCandidates)) };
    const cribOk = (key) => cribs.every(cw => {
      if (useWords) return tokens.some(t => t.length === cw.length && t.every((id, i) => key[id] === cw[i]));
      for (let i = 0; i + cw.length <= cipher.length; i++) { let ok = true; for (let k = 0; k < cw.length; k++) if (key[cipher[i + k]] !== cw[k]) { ok = false; break; } if (ok) return true; }
      return false;
    });
    const agree = (key) => Object.entries(fixed).every(([id, li]) => key[id] === li) && Object.entries(exclude).every(([id, ls]) => !ls.includes(key[id])) && cribOk(key);
    const sig = (key) => cipher.map(id => key[id]).join(',');
    const seenK = new Set(res.candidates.map(c => sig(c.key)));
    for (const c of st2.value.candidates || []) if (agree(c.key) && !seenK.has(sig(c.key))) { res.candidates.push(c); seenK.add(sig(c.key)); }
    res.candidates.sort((a, b) => b.score - a.score);
    res.best = res.candidates[0];
    res.gap = res.candidates.length > 1 ? res.candidates[0].score - res.candidates[1].score : 99;
  }
  const candidates = conv(res.candidates.slice(0, cipher.length < 25 ? 90 : Math.round(maxCandidates * 1.5)));
  // every word a dictionary word above the frequency floor? (variants that
  // are not are not offered as alternatives of a row)
  const FLOOR = -7.6;
  candidates.forEach((c, i) => {
    const key = res.candidates[i].key;
    if (!useWords) {
      // without spaces: every letter inside a dictionary word of the best split
      // every word of the best split a common dictionary word
      const seg = segmentWithModel(model, cipher.map(id => key[id])).toLowerCase().split(' ');
      c.allWords = seg.every(w => { const a = Array.from(w, ch => model.indexOf.get(ch)); if (a.some(x => x === undefined)) return false; const j = model.lookup(a, a.length); return j >= 0 && model.vlp[j] >= -5.4; });
      return;
    }
    c.allWords = tokens.every(t => { const j = model.lookup(Uint8Array.from(t, id => key[id]), t.length); return j >= 0 && model.vlp[j] >= FLOOR; });
  });
  // Cross-language key of every reading (one scale for all languages):
  // share of letters in known words + 0.3 x (sentence score per letter + the
  // typical value for true text). Readings of all languages are ranked by it,
  // so a clue that removes readings can never lift the others above the truth.
  const crossOf = (key, score) => {
    const seq = cipher.map(id => key[id]);
    const q = readingQuality(model, seq, useWords ? tokens.map(t => t.map(id => key[id])) : null);
    return q.coverage + 0.3 * (score / Math.max(1, cipher.length) + (S_NORM[model.id] || S_NORM.en)[useWords ? 0 : 1]);
  };
  candidates.forEach((c, i) => { c.cross = crossOf(res.candidates[i].key, res.candidates[i].score); });
  // Simple shifts (Caesar / Atbash / affine) over the language's alphabet,
  // scored on the same scale; the simpler reading wins a tie.
  const common = (seqWords) => {
    const flat = seqWords.flat();
    const cov = useWords ? modelCoverage(model, seqWords) : 0;
    return cov + 0.05 * (modelFitness(model, flat) - (PACK_NORM[model.id] || -4.4)) * (useWords ? 1 : 20);
  };
  // Simple keys are always tried (every shift, Atbash, every affine key, over
  // A-Z and for Polish also the 32- and 35-letter alphabets) and the best of
  // each family is always listed, labelled with its key. Prior for simple
  // keys: a reading from a structured key that is mostly dictionary words
  // ranks above a free substitution with an equal or slightly better score.
  const alphabets = model.id === 'pl' ? [['AĄBCĆDEĘFGHIJKLŁMNŃOÓPRSŚTUWYZŹŻ', 'Polish alphabet'], [PLAIN_ALPHABETS.pl, 'Polish alphabet with Q, V, X'], [ALPHA, 'A-Z']] : [[ALPHA, 'A-Z']];
  {
    const bestOf = {};
    // with clues only simple keys that agree with every clue
    const agreeKey = (key) => Object.entries(fixed).every(([id, li]) => key[id] === li) && Object.entries(exclude).every(([id, ls]) => !ls.includes(key[id])) &&
      cribs.every(cw => useWords ? tokens.some(t => t.length === cw.length && t.every((id, i) => key[id] === cw[i])) : cipher.some((_, i) => i + cw.length <= cipher.length && cw.every((l, k) => key[cipher[i + k]] === l)));
    const scorer = useWords ? makeSentenceScorer(model, tokens) : null;
    for (const [shiftAlpha, alphaName] of alphabets) {
      const shiftArr = Array.from(shiftAlpha);
      const N = shiftArr.length;
      if (!symOf.every(sy => shiftArr.includes(sy))) continue;
      const tryMap = (label, method, complexity, f, detail) => {
        const mapping = {};
        for (const sy of symOf) mapping[sy] = shiftArr[f(shiftArr.indexOf(sy))];
        const key = symOf.map(sy => model.indexOf.get(model.K === 26 ? fold(mapping[sy].toLowerCase()) : mapping[sy]));
        if (key.some(x => x === undefined) || !agreeKey(key)) return;
        const ws = tokens.map(t => t.map(id => key[id]));
        const cm = common(ws);
        // an affine key with a = b = N-1 is Atbash
        if (method === 'affine' && detail.a === N - 1 && detail.b === N - 1) return;
        const fam = method === 'caesar' && complexity === 0 ? 'plain' : method;
        if (bestOf[fam] && bestOf[fam].common >= cm) return;
        bestOf[fam] = { label, method, complexity, mapping, plaintext: render(mapping), fitness: modelFitness(model, ws.flat()), common: cm, detail: { alphabet: alphaName, ...detail }, key, structured: true };
      };
      tryMap('Plaintext (no shift)', 'caesar', 0, c => c, { shift: 0 });
      for (let k = 1; k < N; k++) tryMap(`Caesar / ROT${k} (${alphaName})`, 'caesar', 1, c => (c - k + N) % N, { shift: k });
      tryMap(`Atbash (${alphaName})`, 'atbash', 1, c => N - 1 - c, {});
      for (let a = 3; a < N; a += 2) {
        let ai = 1; while ((a * ai) % N !== 1 && ai < N) ai++;
        if ((a * ai) % N !== 1) continue;
        for (let b = 0; b < N; b++) tryMap(`Affine a=${a}, b=${b} (${alphaName})`, 'affine', 2, c => ((ai * (c - b)) % N + N) % N, { a, b });
      }
    }
    for (const top of Object.values(bestOf)) {
      const sc = useWords ? scorer.score(top.key) : segmentPairScore(model, Uint8Array.from(cipher, id => top.key[id]));
      const cov = useWords ? modelCoverage(model, tokens.map(t => t.map(id => top.key[id]))) : 0;
      // prior for a simple key, larger when the reading is mostly words
      top.cross = crossOf(top.key, sc) + (!useWords ? 0.15 : cov >= 0.75 ? 0.3 : cov >= 0.6 ? 0.15 : 0.02);
      delete top.key;
      const dup = candidates.findIndex(c => c.plaintext === top.plaintext);
      if (dup >= 0) {
        // the same text from two simple keys: the simpler label is kept
        if (candidates[dup].structured && (candidates[dup].complexity || 0) <= top.complexity) continue;
        candidates.splice(dup, 1);
      }
      candidates.push(top);
    }
  }
  // one order everywhere: the cross-language key (stable: ties keep the search order)
  candidates.sort((a, b) => (b.cross ?? -Infinity) - (a.cross ?? -Infinity));
  // per-reading extras for the first readings (the auto-language merge may
  // promote any of them to reading 1)
  candidates.slice(0, 8).forEach(c => {
    if (model.restoreWord && c.method === 'substitution') c.restored = c.plaintext.replace(/[A-Za-z]+/g, (w) => { const r = model.restoreWord(w.toLowerCase()); return r ? (w === w.toUpperCase() ? r.toUpperCase() : r) : w; });
  });
  // word breaks for every listed reading of a text without spaces (the
  // Alternatives list can show them; display only, ranking is unchanged)
  if (res.mode === 'nospace') for (const c of candidates) if (c.mapping && !c.segmented) c.segmented = segmentWithModel(model, cipher.map(id => model.indexOf.get(c.mapping[symOf[id]])));
  const best = candidates[0];
  const out = { ...base, candidates, best, uncertain: res.uncertain.map(id => symOf[id]), warnings: res.warnings, mode: res.mode, ambiguous: res.ambiguous && best.method === 'substitution', closeCount: res.closeCount, gap: res.gap, letters: res.letters, exact: !!res.complete };
  const fit = best.fitness - (PACK_NORM[model.id] || -4.4);
  const bestKey = best.mapping ? symOf.map(sy => model.indexOf.get(best.mapping[sy])) : res.best.key;
  const cov = useWords ? modelCoverage(model, tokens.map(t => t.map(id => bestKey[id]))) : null;
  out.wordCoverage = cov;
  // Cross-language scale: share of letters in known words plus the word-model
  // log-probability per letter, both measured with this language's model
  // (calibrated: true English and true Polish text both score about -0.75
  // per letter with full coverage).
  const q = readingQuality(model, cipher.map(id => bestKey[id]), useWords ? tokens.map(t => t.map(id => bestKey[id])) : null);
  out.quality = q;
  // the banner reports what produced the best reading
  if (q.coverage >= 0.8 && /polyalphabetic|transposition|tooshort|plaintext/.test(cls.kind)) out.classification = { kind: 'substitution', label: best.method === 'substitution' ? `Monoalphabetic substitution (${model.name})` : best.label, reason: `${Math.round(q.coverage * 100)}% of the letters form ${model.name} words.` };
  // the language's score is the key of its best reading (classical readings
  // carry the Occam bonus: a clean simple shift beats a free substitution)
  out.languageScore = Math.max(...candidates.map(c => (c.cross === undefined ? -Infinity : c.cross)));
  if (!Number.isFinite(out.languageScore)) out.languageScore = crossScore(q);
  // Confidence and the "too short to be unique" notice. With word spaces:
  // the probability of reading 1 among this language's readings (word-model
  // scores, softened), with a threshold by text length fitted on development
  // sentences (wrong reading 1 without the notice under 3 %).
  if (useWords && best.method === 'substitution') {
    const subs = candidates.filter(c => c.method === 'substitution' && Number.isFinite(c.score));
    const s0 = best.score;
    let z = 0;
    for (const c of subs) z += Math.pow(10, P1_TAU * (c.score - s0));
    out.p1 = z > 0 ? Math.min(1, 1 / z) : 1;
    const th = res.letters < 30 ? P1_MIN[0] : res.letters < 60 ? P1_MIN[1] : P1_MIN[2];
    // under 16 letters (two or three short words) a reading is never unique
    out.confidence = q.coverage < 0.6 ? 'none' : (q.coverage < 0.85 || out.p1 < th || res.letters < 16) ? 'ambiguous' : 'high';
  } else {
    const conf = confidenceOf({ coverage: q.coverage, gap: res.gap, letters: res.letters, words: useWords, method: best.method, lm: q.lmPerLetter });
    out.confidence = (!useWords && conf === 'high' && res.uncertain.length) ? 'ambiguous' : conf;
  }
  out.ambiguous = out.confidence === 'ambiguous' || out.confidence === 'none';
  out.noConfident = out.confidence === 'none';
  for (const cc of res.clueConflicts || []) out.warnings.push(`Clue ignored: ${symOf[cc.symbol] ?? cc.symbol}=${model.upper[cc.letter]} (${cc.why === 'letter already used' ? 'that plaintext letter is already given to another symbol' : 'that symbol already has a different letter'}).`);
  out.candidates.forEach(c => { c.language = model.id; });
  // Diacritic restoration: each decoded word becomes its most frequent
  // dictionary form with diacritics (unknown words stay as they are).
  if (best.restored) out.restored = best.restored;
  if (best.segmented) out.segmented = best.segmented;
  return out;
}

export function solveCryptogram(text, options) {
  const it = solveCryptogramSteps(text, options);
  let r = it.next();
  while (!r.done) r = it.next();
  return r.value;
}

// ---------------------------------------------------------------------------
// Word-pattern helper
// ---------------------------------------------------------------------------
// word: array of cipher symbols; mapping: { sym: plainText }. Returns the
// dictionary words with the same letter pattern that agree with the letters
// already mapped (and, when strict, do not reuse plain letters that other
// symbols already map to).
export function patternHelper(word, mapping, opts = {}) {
  const ids = new Map();
  const pat = word.map(s => { if (!ids.has(s)) ids.set(s, ids.size); return ids.get(s); });
  const known = word.map(s => (mapping[s] && /^[A-Za-z]$/.test(mapping[s]) ? mapping[s].toUpperCase() : null));
  let exclude = null;
  if (opts.strict !== false) {
    exclude = new Set();
    for (const [s, p] of Object.entries(mapping)) if (!word.includes(s) && /^[A-Za-z]$/.test(p || '')) exclude.add(p.toUpperCase());
  }
  if (opts.model) {
    // language pack (Polish): same contract, letters from the pack alphabet
    const m = opts.model;
    const fold = (c) => ({ 'Ą': 'A', 'Ć': 'C', 'Ę': 'E', 'Ł': 'L', 'Ń': 'N', 'Ó': 'O', 'Ś': 'S', 'Ź': 'Z', 'Ż': 'Z' }[c] || c);
    const knownL = word.map(s => { const v = (mapping[s] || '').toUpperCase(); if (Array.from(v).length !== 1) return null; return m.K === 26 ? fold(v) : v; });
    const ex = new Set();
    if (opts.strict !== false) for (const [s, p] of Object.entries(mapping)) if (!word.includes(s) && p && Array.from(p).length === 1) ex.add(m.K === 26 ? fold(p.toUpperCase()) : p.toUpperCase());
    const ids2 = new Map();
    const patStr = word.map(s => { if (!ids2.has(s)) ids2.set(s, ids2.size); return String.fromCharCode(65 + ids2.get(s)); }).join('');
    const list = m.byPattern(patStr);
    const out = [];
    for (const { w, lp } of list) {
      const up = Array.from(w, x => m.upper[x]);
      let okw = true;
      for (let i = 0; i < up.length; i++) {
        if (knownL[i]) { if (knownL[i] !== up[i]) { okw = false; break; } }
        else if (ex.has(up[i])) { okw = false; break; }
      }
      if (!okw) continue;
      out.push({ word: up.join(''), lp });
      if (out.length >= (opts.limit || 300)) break;
    }
    return { matches: out, total: list.length };
  }
  return dictionaryMatches(pat, known, exclude, opts.limit || 300);
}

// ---------------------------------------------------------------------------
// Encrypt mode
// ---------------------------------------------------------------------------
// Plain alphabets for encrypt mode. Polish keeps q, v and x (loanwords), the
// same 35 letters the Polish solver uses.
export const PLAIN_ALPHABETS = {
  en: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  pl: 'AĄBCĆDEĘFGHIJKLŁMNŃOÓPQRSŚTUVWXYZŹŻ',
};

export function randomAlphabet(seed, base = ALPHA) {
  const a = Array.from(base);
  let s = (seed >>> 0) || (Date.now() >>> 0) || 1;
  const rnd = () => { s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a.join('');
}

// Keyword-mixed alphabet over any plain alphabet: keyword letters first
// (deduplicated), then the rest of the alphabet in order.
export function keywordAlphabet(keyword, base = ALPHA) {
  const letters = Array.from(base);
  const seen = new Set();
  let out = '';
  for (const ch of Array.from(String(keyword || '').toUpperCase())) if (letters.includes(ch) && !seen.has(ch)) { seen.add(ch); out += ch; }
  for (const ch of letters) if (!seen.has(ch)) out += ch;
  return out;
}

// opts: { lang ('en' | 'pl'), keyword | alphabet, keepSpaces (default true),
// keepPunct (default true), groups (0 or 5) }. Returns { ciphertext, alphabet, plainAlphabet }.
export function encryptCryptogram(plain, opts = {}) {
  const base = PLAIN_ALPHABETS[opts.lang] || PLAIN_ALPHABETS.en;
  const baseArr = Array.from(base);
  const given = opts.alphabet ? Array.from(opts.alphabet.toUpperCase()) : null;
  const alphabet = given && given.length === baseArr.length ? given.join('')
    : opts.keyword ? keywordAlphabet(opts.keyword, base) : randomAlphabet(opts.seed, base);
  const cipherArr = Array.from(alphabet);
  const keepSpaces = opts.keepSpaces !== false;
  const keepPunct = opts.keepPunct !== false;
  let out = '';
  for (const ch of Array.from(String(plain || '').toUpperCase())) {
    const i = baseArr.indexOf(ch);
    if (i >= 0) out += cipherArr[i];
    else if (/\s/.test(ch)) { if (keepSpaces) out += ch; }
    else if (keepPunct) out += ch;
  }
  if (!keepSpaces && opts.groups) {
    const letters = Array.from(out.replace(/\s+/g, ''));
    const groups = [];
    for (let i = 0; i < letters.length; i += opts.groups) groups.push(letters.slice(i, i + opts.groups).join(''));
    out = groups.join(' ');
  }
  return { ciphertext: out, alphabet, plainAlphabet: base };
}

export { detectCipherType, ALPHA };
