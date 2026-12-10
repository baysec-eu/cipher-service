// Automatic cryptanalysis engine (quipqiup-style) - browser-safe pure JS.
//
// Provides:
//   solveSubstitution  - monoalphabetic substitution auto-solver (hill-climbing
//                         with simulated-annealing style restarts, quadgram fitness)
//   caesarBruteForce   - all 26 shifts ranked by n-gram fitness
//   solveVigenere      - key-length estimation (IC/Kasiski) + per-column Caesar
//   xorBruteForce      - single-byte + short multi-byte XOR ranked by English fitness
//   autoSolve          - tries substitution + caesar + vigenere + atbash, best wins
//   detectCipherType   - statistical classifier of likely cipher class
//
// Fitness is English quadgram (primary) / trigram (fallback) log-probability from
// src/lib/analysis/quadgrams.js (generated from a large English corpus).

import { QUADGRAMS, QUADGRAMS_FLOOR, TRIGRAMS, TRIGRAMS_FLOOR } from './quadgrams.js';
import { COMMON_WORDS } from './commonwords.js';
import { WORD_BANDS_EN } from './wordlist_en.js';
import { FIVEGRAMS_EN, FIVEGRAMS_EN_FLOOR } from './fivegrams_en.js';

const WORD_SET = new Set(COMMON_WORDS);

const A = 65; // 'A'
const POW = [1, 26, 676, 17576]; // 26^0..26^3

// ---------------------------------------------------------------------------
// Build fast lookup tables (sparse -> dense typed arrays).
// ---------------------------------------------------------------------------
let QUAD = null; // Float64Array length 26^4, log10 prob
let TRI = null;  // Float64Array length 26^3

function ensureTables() {
  if (QUAD) return;
  QUAD = new Float64Array(26 * 26 * 26 * 26);
  QUAD.fill(QUADGRAMS_FLOOR / 100);
  for (const g in QUADGRAMS) {
    const code = (g.charCodeAt(0) - A) * 17576 + (g.charCodeAt(1) - A) * 676 +
                 (g.charCodeAt(2) - A) * 26 + (g.charCodeAt(3) - A);
    QUAD[code] = QUADGRAMS[g] / 100;
  }
  TRI = new Float64Array(26 * 26 * 26);
  TRI.fill(TRIGRAMS_FLOOR / 100);
  for (const g in TRIGRAMS) {
    const code = (g.charCodeAt(0) - A) * 676 + (g.charCodeAt(1) - A) * 26 +
                 (g.charCodeAt(2) - A);
    TRI[code] = TRIGRAMS[g] / 100;
  }
}

// Expose the dense quadgram table (built on first use) to sibling modules such as
// homophonic.js so they can score without rebuilding / duplicating the data tables.
export function getQuadTable() {
  ensureTables();
  return QUAD;
}

// Convert text to an array of letter indices 0..25 (letters only).
export function toIndices(text) {
  const out = [];
  const up = text.toUpperCase();
  for (let i = 0; i < up.length; i++) {
    const c = up.charCodeAt(i);
    if (c >= 65 && c <= 90) out.push(c - A);
  }
  return out;
}

// Quadgram fitness of a letter-index array. Falls back to trigrams for very
// short texts (< 4 letters).
function scoreIndices(idx) {
  ensureTables();
  const n = idx.length;
  if (n >= 4) {
    let s = 0;
    for (let i = 0; i + 3 < n; i++) {
      s += QUAD[idx[i] * 17576 + idx[i + 1] * 676 + idx[i + 2] * 26 + idx[i + 3]];
    }
    return s;
  }
  if (n >= 3) {
    let s = 0;
    for (let i = 0; i + 2 < n; i++) {
      s += TRI[idx[i] * 676 + idx[i + 1] * 26 + idx[i + 2]];
    }
    return s;
  }
  return -999;
}

// Per-position fitness (normalized). Higher (closer to 0) = more English-like.
// English prose ~ -2.5..-3.2; random text ~ -7..-8.
function normalizedScore(idx) {
  const n = idx.length;
  const windows = Math.max(1, n - 3);
  return scoreIndices(idx) / windows;
}

export function scoreText(text) {
  return scoreIndices(toIndices(text));
}
export function englishness(text) {
  return normalizedScore(toIndices(text));
}

// ---------------------------------------------------------------------------
// Letter frequency helpers
// ---------------------------------------------------------------------------
// English expected frequencies (fraction), index 0..25 = A..Z
export const ENGLISH_FREQ = [
  0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015, 0.06094,
  0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749, 0.07507, 0.01929,
  0.00095, 0.05987, 0.06327, 0.09056, 0.02758, 0.00978, 0.02360, 0.00150,
  0.01974, 0.00074
];

function letterCounts(idx) {
  const counts = new Array(26).fill(0);
  for (const i of idx) counts[i]++;
  return counts;
}

// Index of coincidence of a letter-index array.
export function indexOfCoincidence(idx) {
  const counts = letterCounts(idx);
  const n = idx.length;
  if (n < 2) return 0;
  let sum = 0;
  for (let i = 0; i < 26; i++) sum += counts[i] * (counts[i] - 1);
  return sum / (n * (n - 1));
}

// Chi-squared statistic of observed letter distribution vs English.
export function chiSquaredEnglish(idx) {
  const counts = letterCounts(idx);
  const n = idx.length;
  if (n === 0) return Infinity;
  let chi = 0;
  for (let i = 0; i < 26; i++) {
    const expected = ENGLISH_FREQ[i] * n;
    const diff = counts[i] - expected;
    chi += (diff * diff) / (expected || 1e-9);
  }
  return chi;
}

// ---------------------------------------------------------------------------
// Reconstruct full plaintext from a key, preserving case and non-letters.
// key: array length 26, key[cipherIndex] = plainIndex
// ---------------------------------------------------------------------------
function applyKeyToText(text, key) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      out += String.fromCharCode(A + key[c - A]);
    } else if (c >= 97 && c <= 122) {
      out += String.fromCharCode(97 + key[c - 97]);
    } else {
      out += text[i];
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Monoalphabetic substitution auto-solver (hill climbing + restarts)
// ---------------------------------------------------------------------------
function shuffledKey(rng) {
  const k = [];
  for (let i = 0; i < 26; i++) k.push(i);
  for (let i = 25; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = k[i]; k[i] = k[j]; k[j] = t;
  }
  return k;
}

// Deterministic PRNG so results are reproducible across runs/tests.
function makeRng(seed) {
  let s = seed >>> 0;
  return function () {
    // xorshift32
    s ^= s << 13; s >>>= 0;
    s ^= s >> 17;
    s ^= s << 5; s >>>= 0;
    return (s >>> 0) / 4294967296;
  };
}

// Frequency-seeded key: map most frequent cipher letter -> most frequent English.
function freqSeedKey(cipherIdx) {
  const counts = letterCounts(cipherIdx);
  const cipherOrder = Array.from({ length: 26 }, (_, i) => i)
    .sort((a, b) => counts[b] - counts[a]);
  const englishOrder = Array.from({ length: 26 }, (_, i) => i)
    .sort((a, b) => ENGLISH_FREQ[b] - ENGLISH_FREQ[a]);
  const key = new Array(26);
  for (let r = 0; r < 26; r++) key[cipherOrder[r]] = englishOrder[r];
  return key;
}

// Decode cipher indices with a key into plain indices (new array).
function decodeIdx(cipherIdx, key) {
  const n = cipherIdx.length;
  const out = new Array(n);
  for (let i = 0; i < n; i++) out[i] = key[cipherIdx[i]];
  return out;
}

// Score the decode of a key without allocating (hot path).
function scoreKey(cipherIdx, key) {
  const n = cipherIdx.length;
  if (n < 4) return scoreIndices(decodeIdx(cipherIdx, key));
  let s = 0;
  let a = key[cipherIdx[0]], b = key[cipherIdx[1]], c = key[cipherIdx[2]];
  for (let i = 3; i < n; i++) {
    const d = key[cipherIdx[i]];
    s += QUAD[a * 17576 + b * 676 + c * 26 + d];
    a = b; b = c; c = d;
  }
  return s;
}

// Extract word tokens as arrays of cipher-letter indices (0..25). Used for the
// dictionary-word bonus that disambiguates quadgram-equivalent keys.
function buildTokens(text) {
  const tokens = [];
  let cur = [];
  const up = text.toUpperCase();
  for (let i = 0; i < up.length; i++) {
    const c = up.charCodeAt(i);
    if (c >= 65 && c <= 90) cur.push(c - A);
    else { if (cur.length) { tokens.push(cur); cur = []; } }
  }
  if (cur.length) tokens.push(cur);
  return tokens;
}

// Dictionary-word bonus: reward decoded tokens that are real common words,
// weighted by length so longer matches count more.
function wordBonus(tokens, key) {
  let bonus = 0;
  for (const tok of tokens) {
    const L = tok.length;
    if (L < 2) continue;
    let s = '';
    for (let i = 0; i < L; i++) s += String.fromCharCode(65 + key[tok[i]]);
    if (WORD_SET.has(s)) bonus += L;
  }
  return bonus;
}

// ---------------------------------------------------------------------------
// Word-level stage (used when the ciphertext keeps its word boundaries).
//
// Quadgram fitness alone cannot pin down letters that occur only once or twice
// in a short text: swapping two rare letters barely moves the n-gram score, and
// on ~100-letter texts a wrong key often scores HIGHER than the true one. When
// spaces are preserved, every cipher word must decode to a real word, which is
// a far stronger constraint. This stage scores a key by the unigram
// log-probability of each decoded word (dictionary from wordlist_en.js), with a
// fixed out-of-vocabulary penalty, plus a small quadgram term as tie-break, and
// anneals over letter swaps and "fit this cipher word to a dictionary word of
// the same letter pattern" moves.
// ---------------------------------------------------------------------------
let DICT_HASH = null;    // Map<base-27 hash, log10 p> for words of <= 11 letters
let DICT_LONG = null;    // Map<string, log10 p> for longer words
let DICT_PATTERN = null; // Map<pattern string, [{ w: Uint8Array, lp }]> sorted by lp desc

const WS_OOV_BASE = -7.5;  // below the rarest dictionary word (~ -6.3)
const WS_OOV_PER = 0.5;    // extra penalty per letter of an unknown word
const WS_QUAD_WEIGHT = 0.15;  // weight of the 5-gram context term

function wordPattern(arr) {
  const first = new Map();
  let p = '';
  for (let i = 0; i < arr.length; i++) {
    if (!first.has(arr[i])) first.set(arr[i], first.size);
    p += String.fromCharCode(65 + first.get(arr[i]));
  }
  return p;
}

function ensureDict() {
  if (DICT_HASH) return;
  DICT_HASH = new Map();
  DICT_LONG = new Map();
  DICT_PATTERN = new Map();
  for (const [band, words] of WORD_BANDS_EN) {
    const lp = band / 100;
    for (const w of words.split(' ')) {
      if (!w) continue;
      const arr = new Uint8Array(w.length);
      let h = 0;
      for (let i = 0; i < w.length; i++) { arr[i] = w.charCodeAt(i) - A; h = h * 27 + arr[i] + 1; }
      if (w.length <= 11) { if (!DICT_HASH.has(h)) DICT_HASH.set(h, lp); }
      else if (!DICT_LONG.has(w)) DICT_LONG.set(w, lp);
      const pat = wordPattern(arr);
      let list = DICT_PATTERN.get(pat);
      if (!list) { list = []; DICT_PATTERN.set(pat, list); }
      list.push({ w: arr, lp });
    }
  }
  // Bands are emitted most-frequent first, so each pattern list is already sorted.
}

// True when the spaces in the text look like real word boundaries (not absent,
// and not fixed-width groups such as the classic 5-letter blocks).
function hasWordBoundaries(tokens) {
  if (tokens.length < 3) return false;
  let letters = 0;
  for (const t of tokens) letters += t.length;
  if (letters / tokens.length > 12) return false;
  const L = tokens[0].length;
  let same = 0;
  for (let i = 0; i < tokens.length - 1; i++) if (tokens[i].length === L) same++;
  if (tokens.length >= 4 && same === tokens.length - 1 && L >= 3) return false;
  return true;
}

// Prepare unique cipher words with counts for fast scoring.
function buildWordModel(tokens) {
  ensureDict();
  ensureFive();
  const uniq = new Map();
  for (const t of tokens) {
    const k = t.join(',');
    const e = uniq.get(k);
    if (e) e.count++;
    else uniq.set(k, { c: t, count: 1, pat: wordPattern(t) });
  }
  const words = [...uniq.values()];
  for (const w of words) w.cands = DICT_PATTERN.get(w.pat) || [];
  return words;
}

function decodedWordScore(c, key) {
  const L = c.length;
  if (L <= 11) {
    let h = 0;
    for (let i = 0; i < L; i++) h = h * 27 + key[c[i]] + 1;
    const lp = DICT_HASH.get(h);
    return lp === undefined ? WS_OOV_BASE - WS_OOV_PER * L : lp;
  }
  let s = '';
  for (let i = 0; i < L; i++) s += String.fromCharCode(A + key[c[i]]);
  const lp = DICT_LONG.get(s);
  return lp === undefined ? WS_OOV_BASE - WS_OOV_PER * L : lp;
}

// Dense natural-English 5-gram table (Project Gutenberg prose, from
// fivegrams_en.js): 26^5 Int16 cells in log10(prob)*100 units (~24MB), built
// lazily once and shared with the homophonic solver. Used as the context term
// across word boundaries (e.g. "WE MUST" vs "BE MUST") and as the main fitness
// when the ciphertext has no word boundaries.
let FIVE_TABLE = null;
export function getFiveTable() {
  if (FIVE_TABLE) return FIVE_TABLE;
  FIVE_TABLE = new Int16Array(11881376);
  FIVE_TABLE.fill(FIVEGRAMS_EN_FLOOR);
  for (const g in FIVEGRAMS_EN) {
    const code = (g.charCodeAt(0) - A) * 456976 + (g.charCodeAt(1) - A) * 17576 +
                 (g.charCodeAt(2) - A) * 676 + (g.charCodeAt(3) - A) * 26 + (g.charCodeAt(4) - A);
    FIVE_TABLE[code] = FIVEGRAMS_EN[g];
  }
  return FIVE_TABLE;
}
function ensureFive() { getFiveTable(); }

function fiveScoreKey(cipherIdx, key) {
  const n = cipherIdx.length;
  if (n < 5) return 0;
  const F = FIVE_TABLE;
  let a = key[cipherIdx[0]], b = key[cipherIdx[1]], c = key[cipherIdx[2]], d = key[cipherIdx[3]];
  let s = 0;
  for (let i = 4; i < n; i++) {
    const e = key[cipherIdx[i]];
    s += F[a * 456976 + b * 17576 + c * 676 + d * 26 + e];
    a = b; b = c; c = d; d = e;
  }
  return s * 0.01;
}

function wordStageScore(words, cipherIdx, key) {
  let s = 0;
  for (let i = 0; i < words.length; i++) s += words[i].count * decodedWordScore(words[i].c, key);
  return s + WS_QUAD_WEIGHT * fiveScoreKey(cipherIdx, key);
}

// Rewrite the key so that cipher word `c` decodes to plain letters `w`
// (pattern-compatible by construction). Swaps keep the key a permutation.
function fitWord(key, c, w) {
  for (let i = 0; i < c.length; i++) {
    const want = w[i];
    if (key[c[i]] === want) continue;
    let j = 0;
    while (key[j] !== want) j++;
    key[j] = key[c[i]];
    key[c[i]] = want;
  }
}

// Dictionary words with the cipher word's letter pattern that differ from its
// current decode in 1..maxMis positions (most frequent first, at most `limit`).
function nearCandidates(w, key, maxMis, limit) {
  const c = w.c, L = c.length, cands = w.cands, out = [];
  for (let k = 0; k < cands.length && out.length < limit; k++) {
    const cw = cands[k].w;
    let mis = 0;
    for (let i = 0; i < L && mis <= maxMis; i++) if (cw[i] !== key[c[i]]) mis++;
    if (mis > 0 && mis <= maxMis) out.push(cands[k]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Hard constraints (clues): fixed assignments ("A=E"), exclusions ("X is not
// E") and cribs (plain words known to occur). Keys are kept valid throughout
// the search: a move that breaks a constraint is rejected.
// ---------------------------------------------------------------------------
function letterIndexOf(ch) {
  const c = String(ch || '').toUpperCase().charCodeAt(0);
  return c >= 65 && c <= 90 ? c - A : -1;
}

function buildConstraints(opts) {
  const fixed = new Int8Array(26).fill(-1);
  const excl = new Int32Array(26);
  const usedPlain = new Uint8Array(26);
  const fixedList = [];
  const warnings = [];
  let active = false;
  if (opts && opts.fixed) {
    for (const [c, p] of Object.entries(opts.fixed)) {
      const ci = letterIndexOf(c), pi = letterIndexOf(p);
      if (ci < 0 || pi < 0) continue;
      if (fixed[ci] >= 0) continue;
      if (usedPlain[pi]) { warnings.push(`Ignored ${c}=${p}: plain letter ${p} is already fixed to another cipher letter.`); continue; }
      fixed[ci] = pi; usedPlain[pi] = 1; fixedList.push(ci); active = true;
    }
  }
  if (opts && opts.exclude) {
    for (const [c, ps] of Object.entries(opts.exclude)) {
      const ci = letterIndexOf(c);
      if (ci < 0) continue;
      for (const ch of String(ps || '')) {
        const pi = letterIndexOf(ch);
        if (pi < 0) continue;
        if (fixed[ci] === pi) { warnings.push(`Ignored exclusion ${c}!=${ch}: it contradicts ${c}=${ch}.`); continue; }
        excl[ci] |= (1 << pi); active = true;
      }
    }
  }
  return { active, fixed, excl, fixedList, warnings };
}

function keyValid(key, cons) {
  if (!cons.active) return true;
  const { fixed, excl } = cons;
  for (let c = 0; c < 26; c++) {
    if (fixed[c] >= 0 && key[c] !== fixed[c]) return false;
    if ((excl[c] >> key[c]) & 1) return false;
  }
  return true;
}

// Make a key satisfy the constraints (fixed letters first, then exclusions by
// swapping with free letters). Returns the same array.
function repairKey(key, cons, rng) {
  if (!cons.active) return key;
  const { fixed, excl } = cons;
  for (const c of cons.fixedList) {
    if (key[c] === fixed[c]) continue;
    const j = key.indexOf(fixed[c]);
    key[j] = key[c]; key[c] = fixed[c];
  }
  for (let tries = 0; tries < 2000; tries++) {
    let bad = -1;
    for (let c = 0; c < 26; c++) if ((excl[c] >> key[c]) & 1) { bad = c; break; }
    if (bad < 0) break;
    const j = Math.floor(rng() * 26);
    if (j === bad || fixed[j] >= 0) continue;
    if ((excl[bad] >> key[j]) & 1) continue;
    if ((excl[j] >> key[bad]) & 1) continue;
    const t = key[bad]; key[bad] = key[j]; key[j] = t;
  }
  return key;
}

// Cribs: each crib word gets every placement where it could sit (a cipher word
// with the same letter pattern, or with no word boundaries any window of the
// right length and pattern) that is consistent with the fixed/excluded letters.
function buildCribs(cribWords, cipherIdx, tokens, cons) {
  const out = [];
  const errors = [];
  for (const raw of cribWords || []) {
    const word = String(raw || '').toUpperCase().replace(/[^A-Z]/g, '');
    if (word.length < 2) continue;
    const w = Uint8Array.from(word, ch => ch.charCodeAt(0) - A);
    const pat = wordPattern(w);
    const seen = new Set();
    const placements = [];
    const consider = (arr) => {
      if (wordPattern(arr) !== pat) return;
      for (let i = 0; i < arr.length; i++) {
        const c = arr[i];
        if (cons.fixed[c] >= 0 && cons.fixed[c] !== w[i]) return;
        if ((cons.excl[c] >> w[i]) & 1) return;
        // the plain letter is fixed to a different cipher letter
        for (const fc of cons.fixedList) if (cons.fixed[fc] === w[i] && fc !== c) return;
      }
      const sig = Array.from(arr).join(',');
      if (seen.has(sig)) return;
      seen.add(sig);
      placements.push(Array.from(arr));
    };
    if (tokens) {
      for (const t of tokens) if (t.length === w.length) consider(t);
    } else {
      for (let i = 0; i + w.length <= cipherIdx.length; i++) consider(cipherIdx.slice(i, i + w.length));
    }
    if (!placements.length) errors.push(`Crib "${word}" does not fit anywhere in the ciphertext with the given clues.`);
    else out.push({ word, w, placements });
  }
  return { cribs: out, errors };
}

const CRIB_BONUS = 40;
function cribsSatisfied(cribs, key) {
  let n = 0;
  for (const cr of cribs) {
    for (const p of cr.placements) {
      let okp = true;
      for (let i = 0; i < p.length; i++) if (key[p[i]] !== cr.w[i]) { okp = false; break; }
      if (okp) { n++; break; }
    }
  }
  return n;
}

// Generic annealer over keys. ctx: { score(key), present, words|null, cribs,
// cons, rng }. Moves: letter swaps, word-pattern fits (when word boundaries
// are trusted) and crib placements. Returns { key, score }.
function annealKey(ctx, startKey, steps) {
  const { present, words, cribs, cons, rng } = ctx;
  const score = ctx.score;
  let key = repairKey(startKey.slice(), cons, rng);
  let cur = score(key);
  let bestKey = key.slice();
  let best = cur;
  const T0 = ctx.T0 || 2.5, T1 = ctx.T1 || 0.05;
  const backup = new Array(26);
  const fixed = cons.fixed;
  const pWord = words ? 0.3 : 0;
  const pCrib = cribs.length ? 0.06 : 0;
  for (let step = 0; step < steps; step++) {
    const T = T0 * Math.pow(T1 / T0, step / steps);
    for (let i = 0; i < 26; i++) backup[i] = key[i];
    const r0 = rng();
    if (r0 < pCrib) {
      const cr = cribs[Math.floor(rng() * cribs.length)];
      fitWord(key, cr.placements[Math.floor(rng() * cr.placements.length)], cr.w);
    } else if (r0 < pCrib + pWord) {
      // Fit a random cipher word (prefer currently unknown ones) to a
      // dictionary word with the same letter pattern, biased to common words.
      let w = words[Math.floor(rng() * words.length)];
      if (decodedWordScore(w.c, key) > WS_OOV_BASE && rng() < 0.7) {
        w = words[Math.floor(rng() * words.length)];
      }
      if (!w.cands.length) continue;
      let pick;
      if (rng() < 0.6) {
        // Near fit: a dictionary word that differs from the current decode in
        // only one or two letters (the usual "almost a word" repair).
        const near = nearCandidates(w, key, 2, 64);
        if (near.length) pick = near[Math.floor(rng() * near.length)];
      }
      if (!pick) {
        const r = rng();
        pick = w.cands[Math.floor(r * r * r * w.cands.length)];
      }
      fitWord(key, w.c, pick.w);
    } else {
      const i = present[Math.floor(rng() * present.length)];
      let j = Math.floor(rng() * 26);
      if (j === i) j = (j + 1) % 26;
      if (fixed[i] >= 0 || fixed[j] >= 0) continue;
      const t = key[i]; key[i] = key[j]; key[j] = t;
    }
    if (cons.active && !keyValid(key, cons)) {
      for (let i = 0; i < 26; i++) key[i] = backup[i];
      continue;
    }
    const s = score(key);
    const d = s - cur;
    if (d >= 0 || rng() < Math.exp(d / T)) {
      cur = s;
      if (s > best) { best = s; bestKey = key.slice(); }
    } else {
      for (let i = 0; i < 26; i++) key[i] = backup[i];
    }
  }
  // Greedy polish: all swaps involving a present letter, word fits, crib fits.
  key = bestKey.slice();
  cur = best;
  const tryFit = (letters, plain) => {
    for (let i = 0; i < 26; i++) backup[i] = key[i];
    fitWord(key, letters, plain);
    if (!cons.active || keyValid(key, cons)) {
      const s = score(key);
      if (s > cur + 1e-9) { cur = s; return true; }
    }
    for (let i = 0; i < 26; i++) key[i] = backup[i];
    return false;
  };
  let improved = true;
  let rounds = 0;
  while (improved && rounds++ < 50) {
    improved = false;
    for (const i of present) {
      if (fixed[i] >= 0) continue;
      for (let j = 0; j < 26; j++) {
        if (j === i || fixed[j] >= 0) continue;
        const t = key[i]; key[i] = key[j]; key[j] = t;
        if (!cons.active || keyValid(key, cons)) {
          const s = score(key);
          if (s > cur + 1e-9) { cur = s; improved = true; continue; }
        }
        const u = key[i]; key[i] = key[j]; key[j] = u;
      }
    }
    if (words) {
      for (const w of words) {
        if (decodedWordScore(w.c, key) > WS_OOV_BASE) continue;
        const near = nearCandidates(w, key, 3, 2000);
        for (let k = 0; k < near.length; k++) if (tryFit(w.c, near[k].w)) improved = true;
      }
    }
    for (const cr of cribs) {
      if (cribsSatisfied([cr], key)) continue;
      for (const p of cr.placements) if (tryFit(p, cr.w)) improved = true;
    }
  }
  return { key, score: cur };
}

// Cipher letters whose assignment is not pinned down: some other choice for
// that letter (a single swap), or another dictionary reading of a word that
// contains it, scores (almost) as well under the objective. Letters fixed by
// the user are never reported.
const WS_UNCERTAIN_MARGIN = 1.0;
function uncertainLetters(ctx, key) {
  const { present, words, cons } = ctx;
  const score = ctx.score;
  const base = score(key);
  const flagged = new Uint8Array(26);
  const fixed = cons.fixed;
  for (const i of present) {
    if (fixed[i] >= 0) continue;
    for (let j = 0; j < 26; j++) {
      if (j === i || fixed[j] >= 0) continue;
      const t = key[i]; key[i] = key[j]; key[j] = t;
      const okk = !cons.active || keyValid(key, cons);
      const s = okk ? score(key) : -Infinity;
      key[j] = key[i]; key[i] = t;
      if (s >= base - WS_UNCERTAIN_MARGIN) { flagged[i] = 1; break; }
    }
  }
  if (words) {
    const trial = new Array(26);
    const n = ctx.n;
    for (const w of words) {
      const curWs = decodedWordScore(w.c, key);
      // Short texts: any alternative reading; long texts: near readings only.
      const near = nearCandidates(w, key, n < 200 ? w.c.length : 2, 1500);
      for (const cand of near) {
        // A much rarer reading of this word cannot come within the margin unless
        // other words improve, which does not happen at a converged optimum.
        if (w.count * (cand.lp - curWs) < -6) continue;
        for (let i = 0; i < 26; i++) trial[i] = key[i];
        fitWord(trial, w.c, cand.w);
        if (cons.active && !keyValid(trial, cons)) continue;
        if (score(trial) >= base - WS_UNCERTAIN_MARGIN) {
          for (const c of w.c) if (trial[c] !== key[c] && fixed[c] < 0) flagged[c] = 1;
        }
      }
    }
  }
  return present.filter(i => flagged[i]);
}

// Dictionary word segmentation (Viterbi over the unigram word model; unknown
// stretches pay the out-of-vocabulary cost). Used to re-space plaintext
// recovered from a cryptogram without word boundaries.
export function segmentPlaintext(text) {
  ensureDict();
  const s = String(text || '').toUpperCase().replace(/[^A-Z]/g, '');
  const L = s.length;
  if (!L) return { text: '', score: 0 };
  const MAXW = 18;
  const best = new Float64Array(L + 1).fill(-Infinity);
  const back = new Int32Array(L + 1);
  best[0] = 0;
  for (let i = 1; i <= L; i++) {
    for (let j = Math.max(0, i - MAXW); j < i; j++) {
      if (best[j] === -Infinity) continue;
      const len = i - j;
      let lp;
      if (len <= 11) {
        let h = 0;
        for (let k = j; k < i; k++) h = h * 27 + (s.charCodeAt(k) - A) + 1;
        lp = DICT_HASH.get(h);
      } else lp = DICT_LONG.get(s.slice(j, i));
      if (lp === undefined) lp = -9 - 1.5 * len;
      const v = best[j] + lp;
      if (v > best[i]) { best[i] = v; back[i] = j; }
    }
  }
  const parts = [];
  for (let i = L; i > 0; i = back[i]) parts.unshift(s.slice(back[i], i));
  return { text: parts.join(' '), score: best[L] };
}

// Beam search that assigns dictionary words (matching each cipher word's letter
// pattern and consistent with the partial key and the constraints) word by
// word, allowing a word to be skipped as unknown at the out-of-vocabulary cost.
// Returns up to `k` full keys (unassigned letters filled by frequency).
function wordBeamSeeds(words, cipherIdx, k, cons) {
  const BEAM = 160;
  const MAX_CANDS = 3000;
  // Static order: most constrained first, then maximise overlap with letters
  // already covered by earlier words.
  const remaining = words.filter(w => w.c.length >= 2 || w.cands.length);
  const order = [];
  const covered = new Uint8Array(26);
  for (const c of cons.fixedList) covered[c] = 1;
  while (remaining.length) {
    let bi = 0, bv = -Infinity;
    for (let i = 0; i < remaining.length; i++) {
      const w = remaining[i];
      const distinct = new Set(w.c);
      let cov = 0;
      for (const c of distinct) if (covered[c]) cov++;
      const v = 2.5 * cov + (distinct.size - cov) * 0.6 - Math.log10(w.cands.length + 1) + (w.cands.length ? 0 : -50);
      if (v > bv) { bv = v; bi = i; }
    }
    const w = remaining.splice(bi, 1)[0];
    for (const c of w.c) covered[c] = 1;
    order.push(w);
  }

  const map0 = new Int8Array(26).fill(-1), inv0 = new Int8Array(26).fill(-1);
  for (const c of cons.fixedList) { map0[c] = cons.fixed[c]; inv0[cons.fixed[c]] = c; }
  let beam = [{ map: map0, inv: inv0, score: 0 }];
  for (const w of order) {
    const c = w.c, L = c.length;
    const skip = w.count * (WS_OOV_BASE - WS_OOV_PER * L);
    const next = [];
    for (const st of beam) {
      next.push({ map: st.map, inv: st.inv, score: st.score + skip });
      const lim = Math.min(w.cands.length, MAX_CANDS);
      for (let ci = 0; ci < lim; ci++) {
        const cand = w.cands[ci];
        const pw = cand.w;
        let okw = true;
        for (let i = 0; i < L; i++) {
          const m = st.map[c[i]];
          if (m >= 0) { if (m !== pw[i]) { okw = false; break; } }
          else if (st.inv[pw[i]] >= 0 || ((cons.excl[c[i]] >> pw[i]) & 1)) { okw = false; break; }
        }
        if (!okw) continue;
        next.push({ map: st.map, inv: st.inv, score: st.score + w.count * cand.lp, w: c, p: pw });
      }
    }
    next.sort((a, b) => b.score - a.score);
    const keep = next.slice(0, BEAM);
    beam = keep.map(e => {
      if (!e.p) return e;
      const map = e.map.slice(), inv = e.inv.slice();
      for (let i = 0; i < e.w.length; i++) { map[e.w[i]] = e.p[i]; inv[e.p[i]] = e.w[i]; }
      return { map, inv, score: e.score };
    });
  }

  // Fill unassigned cipher letters: most frequent cipher letter -> most frequent
  // unused English letter.
  const counts = letterCounts(cipherIdx);
  const engOrder = Array.from({ length: 26 }, (_, i) => i).sort((a, b) => ENGLISH_FREQ[b] - ENGLISH_FREQ[a]);
  const ciOrder = Array.from({ length: 26 }, (_, i) => i).sort((a, b) => counts[b] - counts[a]);
  const out = [];
  const seen = new Set();
  for (const st of beam) {
    const key = Array.from(st.map);
    const used = new Uint8Array(26);
    for (const v of key) if (v >= 0) used[v] = 1;
    let e = 0;
    for (const c of ciOrder) {
      if (key[c] >= 0) continue;
      while (used[engOrder[e]]) e++;
      key[c] = engOrder[e]; used[engOrder[e]] = 1;
    }
    const sig = key.join(',');
    if (seen.has(sig)) continue;
    seen.add(sig);
    out.push(key);
    if (out.length >= k) break;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Substitution solver entry points.
//
// solveSubstitutionSteps(text, opts) is a generator: it yields a progress
// object after every restart ({ done, progress, candidates }) so a Web Worker
// or a chunked main-thread loop can stream ranked candidates while the search
// continues; its final value is the full result. solveSubstitution() runs it
// to completion (catalogue operations, tests).
//
// opts: { restarts, maxIterations, spaces: 'auto'|'trust'|'ignore',
//         fixed: { A: 'E' }, exclude: { X: 'EA' }, cribs: ['ATTACK'],
//         maxCandidates }
// ---------------------------------------------------------------------------
export function solveSubstitution(text, restarts, maxIterations, opts) {
  const it = solveSubstitutionSteps(text, { ...(opts || {}), restarts, maxIterations });
  let r = it.next();
  while (!r.done) r = it.next();
  return r.value;
}

export function* solveSubstitutionSteps(text, opts = {}) {
  ensureTables();
  const cipherIdx = toIndices(text);
  const n = cipherIdx.length;
  if (n < 4) {
    return { plaintext: text, key: {}, score: scoreIndices(cipherIdx), restarts: 0, candidates: [],
             unassigned: [], error: 'Text too short for reliable substitution analysis (need >= 4 letters).' };
  }
  const restarts = opts.restarts, maxIterations = opts.maxIterations;
  const spaces = opts.spaces || 'auto';
  const maxCandidates = Math.max(1, Math.floor(Number(opts.maxCandidates) || 8));
  const tokens = buildTokens(text);
  const useWords = spaces === 'trust' ? tokens.length >= 2 : spaces === 'ignore' ? false : hasWordBoundaries(tokens);
  const hasClues = !!(opts.fixed && Object.keys(opts.fixed).length) ||
    !!(opts.exclude && Object.keys(opts.exclude).length) || !!(opts.cribs && opts.cribs.length);

  // Legacy n-gram path (no trusted word boundaries, no clues): unchanged
  // behaviour for the catalogue operation, plus 5-gram refinement below.
  const cons = buildConstraints(opts);
  const { cribs, errors: cribErrors } = buildCribs(opts.cribs, cipherIdx, useWords ? tokens : null, cons);
  const counts = letterCounts(cipherIdx);
  const present = [];
  for (let i = 0; i < 26; i++) if (counts[i] > 0) present.push(i);
  const rng = makeRng(0x9e3779b1 ^ n);

  const pool = new Map(); // plaintext signature -> { key, score }
  const addCandidate = (key, score) => {
    const sig = present.map(c => key[c]).join(',');
    const e = pool.get(sig);
    if (!e || e.score < score) pool.set(sig, { key: key.slice(), score });
  };
  const rankedPool = () => [...pool.values()].sort((a, b) => b.score - a.score);
  const summarize = (list) => list.slice(0, maxCandidates).map(c => ({
    plaintext: applyKeyToText(text, c.key),
    key: keyMapping(c.key, counts),
    score: c.score,
  }));

  let ctx, seeds, R, steps, method;
  let ranBase = 0;
  if (useWords) {
    const words = buildWordModel(tokens);
    const scoreFn = cribs.length
      ? (key) => wordStageScore(words, cipherIdx, key) + CRIB_BONUS * cribsSatisfied(cribs, key)
      : (key) => wordStageScore(words, cipherIdx, key);
    ctx = { score: scoreFn, present, words, cribs, cons, rng, n };
    // Restarts override scales the word stage; iterations override its length.
    R = Math.max(1, Math.floor(Number(restarts) || 0) || (n < 150 ? 24 : n < 400 ? 16 : 10));
    steps = Math.max(2000, Math.floor(Number(maxIterations) || 0) || 6000);
    const ngramR = Math.min(8, R);
    const ngramRuns = ngramAnnealRestarts(cipherIdx, ngramR, 90, (key) => scoreKey(cipherIdx, key), rng, cons);
    ngramRuns.sort((a, b) => b.score - a.score);
    // Dictionary beam search over word-pattern matches: strong seeds when most
    // letters occur only once or twice (pangram-like texts).
    const beamKeys = wordBeamSeeds(words, cipherIdx, 6, cons);
    seeds = [...beamKeys, ...ngramRuns.slice(0, 3).map(r => r.key)];
    method = 'word-pattern + n-gram';
  } else {
    // No trusted word boundaries: annealing on natural-English 5-grams (plus
    // the quadgram table as a secondary term); every restart is a candidate.
    // Crib placements are then polished in by the generic annealer.
    ensureFive();
    const defaultR = n < 80 ? 140 : n < 120 ? 70 : n < 250 ? 30 : 14;
    const ngR = Math.max(1, Math.floor(Number(restarts) || 0) || defaultR);
    const stepsPerTemp = Math.max(60, Math.floor((Number(maxIterations) || 0) / 60) || 130);
    const scoreFn = (key) => fiveScoreKey(cipherIdx, key) + 0.3 * scoreKey(cipherIdx, key) +
      (cribs.length ? CRIB_BONUS * cribsSatisfied(cribs, key) : 0);
    ctx = { score: scoreFn, present, words: null, cribs, cons, rng, n, T0: 4, T1: 0.1 };
    let doneR = 0;
    const chunk = 4;
    while (doneR < ngR) {
      const k = Math.min(chunk, ngR - doneR);
      for (const run of ngramAnnealRestarts(cipherIdx, k, stepsPerTemp, scoreFn, rng, cons, doneR)) addCandidate(run.key, run.score);
      doneR += k;
      yield { done: false, progress: 0.85 * doneR / ngR, candidates: summarize(rankedPool()) };
    }
    if (n < 200) {
      // Short patristocrats: rare letters are only pinned down by whole words,
      // so refine the best keys with a dictionary segmentation objective (best
      // split of the decoded letters into dictionary words) plus 5-grams.
      ensureDict();
      const seq = new Int32Array(n);
      const bs = new Float64Array(n + 1);
      const segScore = (key) => {
        for (let i = 0; i < n; i++) seq[i] = key[cipherIdx[i]];
        bs.fill(-Infinity); bs[0] = 0;
        for (let i = 1; i <= n; i++) {
          let bi = -Infinity;
          for (let j = Math.max(0, i - 14); j < i; j++) {
            const bj = bs[j];
            if (bj === -Infinity) continue;
            const len = i - j;
            let lp;
            if (len <= 11) { let h = 0; for (let k = j; k < i; k++) h = h * 27 + seq[k] + 1; lp = DICT_HASH.get(h); }
            if (lp === undefined) lp = -9 - 1.5 * len;
            if (bj + lp > bi) bi = bj + lp;
          }
          bs[i] = bi;
        }
        return bs[n] + 0.3 * fiveScoreKey(cipherIdx, key) + (cribs.length ? CRIB_BONUS * cribsSatisfied(cribs, key) : 0);
      };
      const segCtx = { score: segScore, present, words: null, cribs, cons, rng, n, T0: 2, T1: 0.05 };
      const tops = rankedPool().slice(0, n < 80 ? 8 : 4);
      pool.clear();
      for (const t of tops) {
        const res = annealKey(segCtx, t.key, n < 120 ? 3000 : 2000);
        addCandidate(res.key, res.score);
        yield { done: false, progress: 0.9, candidates: summarize(rankedPool()) };
      }
      ctx = segCtx;
    }
    ranBase = ngR;
    R = cribs.length ? 3 : 0;
    steps = 4000;
    seeds = rankedPool().slice(0, R).map(c => c.key);
    method = 'n-gram (no word boundaries)';
  }

  const total = Math.max(R, seeds.length);
  let best = -Infinity;
  let hits = 0;
  let ran = 0;
  for (let r = 0; r < total; r++) {
    const start = r < seeds.length ? seeds[r] : shuffledKey(rng);
    const res = annealKey(ctx, start, steps);
    ran++;
    addCandidate(res.key, res.score);
    if (res.score > best + 1e-9) { best = res.score; hits = 1; }
    else if (res.score > best - 1e-9) hits++;
    yield { done: false, progress: (r + 1) / total, candidates: summarize(rankedPool()) };
    // Stop early once the same optimum has been reached independently 3 times.
    if (hits >= 3 && r >= (useWords ? Math.min(seeds.length, 5) : seeds.length + 2)) break;
  }

  let ranked = rankedPool();
  const warnings = [...cons.warnings, ...cribErrors];
  if (cribs.length) {
    const full = ranked.filter(c => cribsSatisfied(cribs, c.key) === cribs.length);
    if (full.length) ranked = full;
    else warnings.push('No solution containing every crib was found; showing the best partial matches.');
  }
  const bestKey = ranked[0].key;
  const uncertain = uncertainLetters(ctx, bestKey.slice());
  const result = substitutionResult(text, cipherIdx, bestKey, { restarts: ran + ranBase, uncertain, method });
  result.candidates = summarize(ranked);
  result.mode = useWords ? 'words' : 'nospace';
  result.objective = ranked[0].score;
  if (!useWords) result.segmented = segmentPlaintext(result.plaintext).text;
  if (warnings.length) result.warnings = warnings;
  if (hasClues) result.clues = { fixed: cons.fixedList.length, cribs: cribs.map(c => c.word) };
  return result;
}

function keyMapping(key, counts) {
  const mapping = {};
  for (let c = 0; c < 26; c++) if (counts[c] > 0) mapping[String.fromCharCode(A + c)] = String.fromCharCode(A + key[c]);
  return mapping;
}

// One simulated-annealing run per restart under `combined`; returns every
// restart's polished key and score. Keys stay valid under `cons`.
function ngramAnnealRestarts(cipherIdx, R, stepsPerTemp, combined, rng, cons, offset = 0) {
  // Simulated-annealing schedule: start hot, cool geometrically. Temperatures are
  // in the same log10 units as the fitness delta of a single swap.
  const T_START = 10.0;
  const T_MIN = 0.2;
  const COOL = 0.93;
  const runs = [];
  const fixed = cons ? cons.fixed : null;
  const constrained = !!(cons && cons.active);

  for (let r = 0; r < R; r++) {
    // First restart uses the frequency seed; the rest start random.
    let key = r + offset === 0 ? freqSeedKey(cipherIdx) : shuffledKey(rng);
    if (constrained) repairKey(key, cons, rng);
    let curScore = combined(key);
    let localBestKey = key.slice();
    let localBestScore = curScore;

    for (let T = T_START; T > T_MIN; T *= COOL) {
      for (let step = 0; step < stepsPerTemp; step++) {
        const i = Math.floor(rng() * 26);
        let j = Math.floor(rng() * 26);
        if (i === j) j = (j + 1) % 26;
        if (constrained && (fixed[i] >= 0 || fixed[j] >= 0)) continue;
        const t = key[i]; key[i] = key[j]; key[j] = t;
        if (constrained && !keyValid(key, cons)) { key[j] = key[i]; key[i] = t; continue; }
        const s = combined(key);
        const delta = s - curScore;
        if (delta > 0 || rng() < Math.exp(delta / T)) {
          curScore = s;
          if (s > localBestScore) { localBestScore = s; localBestKey = key.slice(); }
        } else {
          const u = key[i]; key[i] = key[j]; key[j] = u; // revert
        }
      }
    }
    // Greedy polish of the best key found in this restart.
    key = localBestKey.slice();
    curScore = localBestScore;
    let improved = true;
    while (improved) {
      improved = false;
      for (let i = 0; i < 26; i++) {
        for (let j = i + 1; j < 26; j++) {
          if (constrained && (fixed[i] >= 0 || fixed[j] >= 0)) continue;
          const t = key[i]; key[i] = key[j]; key[j] = t;
          if (constrained && !keyValid(key, cons)) { key[j] = key[i]; key[i] = t; continue; }
          const s = combined(key);
          if (s > curScore) { curScore = s; improved = true; }
          else { const u = key[i]; key[i] = key[j]; key[j] = u; }
        }
      }
    }
    runs.push({ key, score: curScore });
  }
  return runs;
}

// Shared result builder. Cipher letters that never occur in the ciphertext
// cannot be determined, so they are left out of `key` and listed in `unassigned`.
function substitutionResult(text, cipherIdx, bestKey, extra) {
  const plaintext = applyKeyToText(text, bestKey);
  const counts = letterCounts(cipherIdx);
  const mapping = keyMapping(bestKey, counts);
  const unassigned = [];
  for (let c = 0; c < 26; c++) if (!counts[c]) unassigned.push(String.fromCharCode(A + c));
  // Report the pure quadgram fitness (comparable across methods in autoSolve).
  const quadScore = scoreKey(cipherIdx, bestKey);
  const out = {
    plaintext,
    key: mapping,
    score: quadScore,
    normalizedScore: quadScore / Math.max(1, cipherIdx.length - 3),
    restarts: extra.restarts,
    unassigned,
  };
  if (extra.uncertain) out.uncertain = extra.uncertain.map(i => String.fromCharCode(A + i));
  if (extra.method) out.method = extra.method;
  return out;
}

// ---------------------------------------------------------------------------
// 2. Caesar / ROT brute force
// ---------------------------------------------------------------------------
function caesarDecodeText(text, shift) {
  const s = ((shift % 26) + 26) % 26;
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) out += String.fromCharCode(((c - A - s + 26) % 26) + A);
    else if (c >= 97 && c <= 122) out += String.fromCharCode(((c - 97 - s + 26) % 26) + 97);
    else out += text[i];
  }
  return out;
}

export function caesarBruteForce(text) {
  const results = [];
  for (let shift = 0; shift < 26; shift++) {
    const pt = caesarDecodeText(text, shift);
    const idx = toIndices(pt);
    results.push({ shift, plaintext: pt, score: scoreIndices(idx),
                   normalizedScore: normalizedScore(idx) });
  }
  results.sort((a, b) => b.score - a.score);
  return results;
}

// ---------------------------------------------------------------------------
// Atbash
// ---------------------------------------------------------------------------
function atbashText(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) out += String.fromCharCode(90 - (c - 65));
    else if (c >= 97 && c <= 122) out += String.fromCharCode(122 - (c - 97));
    else out += text[i];
  }
  return out;
}

// ---------------------------------------------------------------------------
// 3. Vigenere auto-solver
// ---------------------------------------------------------------------------
// Kasiski: find spacings between repeated trigrams, return factor histogram.
function kasiskiFactors(idx, maxLen) {
  const positions = new Map();
  for (let i = 0; i + 3 <= idx.length; i++) {
    const tri = idx[i] * 676 + idx[i + 1] * 26 + idx[i + 2];
    if (!positions.has(tri)) positions.set(tri, []);
    positions.get(tri).push(i);
  }
  const factorVotes = new Array(maxLen + 1).fill(0);
  for (const arr of positions.values()) {
    if (arr.length < 2) continue;
    for (let a = 0; a < arr.length - 1; a++) {
      for (let b = a + 1; b < arr.length; b++) {
        const d = arr[b] - arr[a];
        for (let f = 2; f <= maxLen; f++) if (d % f === 0) factorVotes[f]++;
      }
    }
  }
  return factorVotes;
}

// Average IC of columns when text is split into `period` interleaved columns.
function averageColumnIC(idx, period) {
  const cols = Array.from({ length: period }, () => []);
  for (let i = 0; i < idx.length; i++) cols[i % period].push(idx[i]);
  let sum = 0, n = 0;
  for (const col of cols) {
    if (col.length < 2) continue;
    sum += indexOfCoincidence(col);
    n++;
  }
  return n ? sum / n : 0;
}

// Recover the best Caesar shift for one column via chi-squared vs English.
function bestColumnShift(col) {
  let best = 0, bestChi = Infinity;
  for (let s = 0; s < 26; s++) {
    const shifted = col.map(c => (c - s + 26) % 26);
    const chi = chiSquaredEnglish(shifted);
    if (chi < bestChi) { bestChi = chi; best = s; }
  }
  return best;
}

export function estimateKeyLengths(text, maxKeyLength) {
  const idx = toIndices(text);
  const maxLen = Math.min(Math.max(2, Math.floor(Number(maxKeyLength) || 0) || 16),
                          Math.floor(idx.length / 2) || 2);
  const candidates = [];
  const ENGLISH_IC = 0.0667;
  for (let period = 1; period <= maxLen; period++) {
    const ic = averageColumnIC(idx, period);
    candidates.push({ period, ic, diff: Math.abs(ic - ENGLISH_IC) });
  }
  const kasiski = kasiskiFactors(idx, maxLen);
  // Rank by closeness of column IC to English IC; blend in Kasiski votes.
  const maxVotes = Math.max(1, ...kasiski);
  candidates.forEach(c => {
    const vote = (kasiski[c.period] || 0) / maxVotes;
    // Lower is better: IC diff minus a small Kasiski bonus.
    c.rank = c.diff - vote * 0.01;
  });
  candidates.sort((a, b) => a.rank - b.rank);
  return candidates;
}

export function solveVigenere(text, maxKeyLength) {
  ensureTables();
  const idx = toIndices(text);
  if (idx.length < 8) {
    return { plaintext: text, key: '', keyLength: 0, score: scoreIndices(idx),
             error: 'Text too short for Vigenere analysis (need >= 8 letters).' };
  }
  const candidates = estimateKeyLengths(text, maxKeyLength);
  // Try the top few candidate key lengths, recover each, keep the best by quadgram.
  const tried = [];
  const seen = new Set();
  // Consider the best-ranked lengths plus their small multiples (IC can favour
  // divisors of the true length).
  const toTry = [];
  for (const c of candidates.slice(0, 5)) {
    for (const mult of [1, 2, 3]) {
      const L = c.period * mult;
      if (L >= 1 && L <= (Number(maxKeyLength) || 16) && !seen.has(L)) {
        seen.add(L); toTry.push(L);
      }
    }
  }
  for (const L of toTry) {
    const cols = Array.from({ length: L }, () => []);
    for (let i = 0; i < idx.length; i++) cols[i % L].push(idx[i]);
    const shifts = cols.map(bestColumnShift);
    const keyStr = shifts.map(s => String.fromCharCode(A + s)).join('');
    const plaintext = vigenereDecode(text, keyStr);
    const sc = scoreIndices(toIndices(plaintext));
    tried.push({ keyLength: L, key: keyStr, plaintext, score: sc });
  }
  tried.sort((a, b) => b.score - a.score);
  const best = tried[0];
  return {
    plaintext: best.plaintext,
    key: best.key,
    keyLength: best.keyLength,
    score: best.score,
    normalizedScore: best.score / Math.max(1, idx.length - 3),
    candidateKeyLengths: candidates.slice(0, 5).map(c => ({ period: c.period, ic: Number(c.ic.toFixed(4)) })),
  };
}

function vigenereDecode(text, key) {
  const keyIdx = toIndices(key);
  if (keyIdx.length === 0) return text;
  let out = '';
  let k = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const shift = keyIdx[k % keyIdx.length];
    if (c >= 65 && c <= 90) {
      out += String.fromCharCode(((c - A - shift + 26) % 26) + A); k++;
    } else if (c >= 97 && c <= 122) {
      out += String.fromCharCode(((c - 97 - shift + 26) % 26) + 97); k++;
    } else {
      out += text[i];
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 4. XOR brute force (single-byte + short multi-byte) ranked by English fitness
// ---------------------------------------------------------------------------
function parseBytes(input) {
  const trimmed = input.trim();
  // hex?
  if (/^[0-9a-fA-F\s]+$/.test(trimmed) && trimmed.replace(/\s/g, '').length % 2 === 0
      && trimmed.replace(/\s/g, '').length >= 2) {
    const hex = trimmed.replace(/\s/g, '');
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    return bytes;
  }
  // raw
  const bytes = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) bytes[i] = input.charCodeAt(i) & 0xff;
  return bytes;
}

// English-ish fitness for a candidate byte array (printable + letter quadgrams).
function byteFitness(bytes) {
  let printable = 0, letters = '';
  for (const b of bytes) {
    if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e)) printable++;
    const ch = String.fromCharCode(b);
    if (/[a-zA-Z]/.test(ch)) letters += ch;
  }
  const printableRatio = bytes.length ? printable / bytes.length : 0;
  // Heavy penalty for non-printable; quadgram score for the letters.
  const quad = letters.length >= 4 ? normalizedScore(toIndices(letters)) : -8;
  return { printableRatio, quad, fitness: printableRatio * 10 + quad };
}

export function xorBruteForce(input, maxKeyLength) {
  const bytes = parseBytes(input);
  const maxLen = Math.max(1, Math.min(Math.floor(Number(maxKeyLength) || 0) || 1, 8));
  const results = [];

  // Single byte (and the general multi-byte loop covers length 1 too, but single
  // byte is cheap and exhaustive, so do it directly for all keys 0..255).
  for (let k = 0; k < 256; k++) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ k;
    const f = byteFitness(out);
    results.push({
      keyLength: 1,
      keyHex: k.toString(16).padStart(2, '0'),
      plaintext: Array.from(out).map(b => String.fromCharCode(b)).join(''),
      printableRatio: Number(f.printableRatio.toFixed(3)),
      fitness: f.fitness,
    });
  }

  // Multi-byte: recover each key position independently by best single-byte XOR.
  for (let L = 2; L <= maxLen; L++) {
    if (bytes.length < L * 4) continue;
    const key = new Uint8Array(L);
    for (let pos = 0; pos < L; pos++) {
      let bestK = 0, bestScore = -Infinity;
      for (let k = 0; k < 256; k++) {
        let letters = '', printable = 0, cnt = 0;
        for (let i = pos; i < bytes.length; i += L) {
          const b = bytes[i] ^ k; cnt++;
          if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e)) printable++;
          const ch = String.fromCharCode(b);
          if (/[a-zA-Z ]/.test(ch)) letters += ch;
        }
        const score = (cnt ? printable / cnt : 0) + letters.length * 0.01;
        if (score > bestScore) { bestScore = score; bestK = k; }
      }
      key[pos] = bestK;
    }
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ key[i % L];
    const f = byteFitness(out);
    results.push({
      keyLength: L,
      keyHex: Array.from(key).map(b => b.toString(16).padStart(2, '0')).join(''),
      plaintext: Array.from(out).map(b => String.fromCharCode(b)).join(''),
      printableRatio: Number(f.printableRatio.toFixed(3)),
      fitness: f.fitness,
    });
  }

  results.sort((a, b) => b.fitness - a.fitness);
  return results.slice(0, 20);
}

// ---------------------------------------------------------------------------
// 5. Auto-solve: try substitution + caesar + vigenere + atbash, best wins
// ---------------------------------------------------------------------------
// One scale for comparing plaintexts from different methods: share of letters
// that sit in dictionary words (when the text has word breaks) plus a small
// natural-English 5-gram term; without word breaks, 5-gram fitness alone.
export function commonPlainScore(plaintext) {
  const words = String(plaintext || '').toUpperCase().split(/[^A-Z]+/).filter(Boolean);
  const e5 = englishness5(plaintext);
  // No real word boundaries (one block, or fixed-width groups such as 5-letter
  // blocks): judge by the best dictionary segmentation instead.
  const fixedWidth = words.length >= 3 && words.slice(0, -1).every(w => w.length === words[0].length);
  if (words.length < 2 || fixedWidth) {
    const seg = segmentPlaintext(words.join('')).text.split(' ').filter(Boolean);
    let all = 0, hit = 0;
    for (const w of seg) { all += w.length; if (w.length >= 2 && isDictionaryWord(w)) hit += w.length; }
    return (all ? hit / all : 0) + 0.05 * (e5 + 5);
  }
  let all = 0, hit = 0;
  for (const w of words) { all += w.length; if (isDictionaryWord(w)) hit += w.length; }
  return (all ? hit / all : 0) + 0.05 * (e5 + 5);
}

export function autoSolve(text, restarts) {
  ensureTables();
  const idx = toIndices(text);
  const candidates = [];

  // Caesar (simplest)
  const caesar = caesarBruteForce(text)[0];
  candidates.push({
    method: 'caesar', complexity: 1,
    plaintext: caesar.plaintext, score: caesar.score,
    detail: { shift: caesar.shift },
  });

  // Atbash
  const atText = atbashText(text);
  candidates.push({
    method: 'atbash', complexity: 1,
    plaintext: atText, score: scoreIndices(toIndices(atText)),
    detail: {},
  });

  // Vigenere
  if (idx.length >= 20) {
    try {
      const vig = solveVigenere(text, 16);
      candidates.push({
        method: 'vigenere', complexity: 2,
        plaintext: vig.plaintext, score: vig.score,
        detail: { key: vig.key, keyLength: vig.keyLength },
      });
    } catch (_) { /* ignore */ }
  }

  // Substitution (most general)
  if (idx.length >= 4) {
    const sub = solveSubstitution(text, restarts, undefined);
    candidates.push({
      method: 'substitution', complexity: 3,
      plaintext: sub.plaintext, score: sub.score,
      detail: { key: sub.key, uncertain: sub.uncertain || [], unassigned: sub.unassigned || [] },
    });
  }

  // Affine (a != 1; a = 1 is Caesar)
  if (idx.length >= 4) {
    const af = affineBruteForce(text).find(c => c.a !== 1);
    if (af) candidates.push({ method: 'affine', complexity: 1.5, plaintext: af.plaintext, score: af.score, detail: { a: af.a, b: af.b } });
  }

  // Normalize scores per quadgram window for fair comparison.
  const windows = Math.max(1, idx.length - 3);
  candidates.forEach(c => { c.normalizedScore = c.score / windows; c.common = commonPlainScore(c.plaintext); });

  // Rank every method on one scale (dictionary coverage of the decoded words
  // plus natural-English 5-gram fitness), so a short substitution solution
  // full of non-words cannot beat a clean Caesar / Atbash / affine reading.
  const byScore = [...candidates].sort((a, b) => b.common - a.common);
  const best = byScore[0];

  // Prefer the SIMPLEST method whose common score is within a small margin of
  // the best (a Caesar sample is also solvable by substitution with the same
  // plaintext, so we report the simpler explanation).
  const simplePreferred = [...candidates]
    .filter(c => c.common >= best.common - 0.03)
    .sort((a, b) => a.complexity - b.complexity || b.common - a.common)[0];

  const chosen = simplePreferred || best;
  return {
    method: chosen.method,
    plaintext: chosen.plaintext,
    score: chosen.score,
    normalizedScore: chosen.normalizedScore,
    detail: chosen.detail,
    ranking: byScore.map(c => ({
      method: c.method,
      normalizedScore: Number(c.normalizedScore.toFixed(3)),
      preview: c.plaintext.slice(0, 60),
    })),
  };
}

// ---------------------------------------------------------------------------
// detect_cipher_type: statistical classifier of likely cipher class
// ---------------------------------------------------------------------------
export function detectCipherType(text) {
  const raw = text || '';
  const trimmed = raw.trim();
  const findings = [];
  const upper = trimmed.toUpperCase();
  const letters = (trimmed.match(/[A-Za-z]/g) || []).length;
  const digits = (trimmed.match(/[0-9]/g) || []).length;
  const idx = toIndices(trimmed);

  // --- Non-cipher / encoding detectors first ---
  const compact = trimmed.replace(/\s+/g, '');

  // Morse
  if (/^[.\-\/\s]+$/.test(trimmed) && /[.\-]/.test(trimmed)) {
    findings.push({ label: 'likely', cipher: 'Morse code', metric: 'character set is only . - / and whitespace', nextOp: null });
  }
  // Binary
  else if (/^[01\s]+$/.test(trimmed) && compact.length >= 8 && compact.length % 8 === 0) {
    findings.push({ label: 'likely', cipher: 'Binary (base-2 text encoding)', metric: `only 0/1, length ${compact.length} divisible by 8`, nextOp: null });
  }
  // Bacon (two distinct symbols, grouped in 5s)
  else if (letters > 0 && new Set(upper.replace(/[^A-Z]/g, '').split('')).size === 2 && letters % 5 === 0 && letters >= 10) {
    findings.push({ label: 'possible', cipher: 'Baconian cipher', metric: `only 2 distinct letters, count ${letters} divisible by 5`, nextOp: null });
  }
  // A1Z26 / number groups
  else if (digits > 0 && letters === 0 && /^[\d\s,.\-]+$/.test(trimmed)) {
    const nums = (trimmed.match(/\d+/g) || []).map(Number);
    if (nums.length && nums.every(n => n >= 1 && n <= 26)) {
      findings.push({ label: 'likely', cipher: 'A1Z26 (number-to-letter)', metric: 'all number groups fall in 1..26', nextOp: null });
    } else {
      findings.push({ label: 'possible', cipher: 'Numeric substitution / code', metric: 'groups of digits, some outside 1..26', nextOp: null });
    }
  }
  // Hex
  else if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0 && compact.length >= 4 && digits > 0) {
    findings.push({ label: 'likely', cipher: 'Hexadecimal encoding (not a cipher)', metric: `only 0-9a-f, even length ${compact.length}`, nextOp: null });
  }
  // Base64
  else if (/^[A-Za-z0-9+/]+={0,2}$/.test(compact) && compact.length % 4 === 0 && compact.length >= 8 && (/[a-z]/.test(compact) && /[A-Z0-9]/.test(compact) || /=$/.test(compact))) {
    findings.push({ label: 'possible', cipher: 'Base64 encoding (not a cipher)', metric: `base64 charset, length ${compact.length} divisible by 4${/=$/.test(compact) ? ', = padding present' : ''}`, nextOp: null });
  }

  // --- Classical cipher statistics (alphabetic text) ---
  if (letters >= 20) {
    const ic = indexOfCoincidence(idx);
    const chi = chiSquaredEnglish(idx);
    const englishFreqMatch = chi < letters * 1.2; // loose threshold
    const icStr = ic.toFixed(4);

    // Is the text itself already plain English? With this corpus, readable
    // English scores about -4.5 per gram and random/enciphered text about -7..-8.
    const ENGLISH_THRESHOLD = -5.5;
    const nScore = idx.length >= 4 ? normalizedScore(idx) : -9;
    const looksEnglish = nScore > ENGLISH_THRESHOLD;

    if (looksEnglish) {
      findings.push({ label: 'likely', cipher: 'Plaintext / already readable English', metric: `quadgram fitness ${nScore.toFixed(2)} per gram (English ~ -4.5, random ~ -7.5)`, nextOp: null });
    }

    // IC interpretation
    let icInterp;
    if (ic >= 0.058) icInterp = 'monoalphabetic or transposition of English (IC ~ 0.066)';
    else if (ic >= 0.045) icInterp = 'borderline - short text or long polyalphabetic key';
    else icInterp = 'polyalphabetic such as Vigenere (IC ~ 0.038-0.045)';
    findings.push({ label: 'metric', cipher: `Index of Coincidence = ${icStr}`, metric: icInterp, nextOp: null });

    if (ic >= 0.058) {
      // Monoalphabetic family OR transposition. Distinguish by frequency profile.
      if (englishFreqMatch && !looksEnglish) {
        findings.push({ label: 'likely', cipher: 'Transposition (columnar / rail fence / scytale)', metric: `English letter frequencies preserved (chi-sq ${chi.toFixed(0)}) but order scrambled`, nextOp: 'auto_solve_cipher' });
        findings.push({ label: 'possible', cipher: 'Monoalphabetic substitution', metric: `IC ${icStr} also fits substitution`, nextOp: 'solve_substitution' });
      } else if (!looksEnglish) {
        // Check if a single Caesar shift explains it (frequency shape preserved but rotated)
        const caesar = caesarBruteForce(trimmed)[0];
        const caesarGood = normalizedScore(toIndices(caesar.plaintext)) > ENGLISH_THRESHOLD;
        if (caesarGood) {
          findings.push({ label: 'likely', cipher: 'Caesar / ROT shift (monoalphabetic)', metric: `IC ${icStr}; a single shift of ${caesar.shift} yields readable English`, nextOp: 'caesar_bruteforce' });
        } else {
          findings.push({ label: 'likely', cipher: 'Monoalphabetic substitution', metric: `IC ${icStr} near English; flat/shifted frequency profile (chi-sq ${chi.toFixed(0)})`, nextOp: 'solve_substitution' });
        }
      }
    } else if (ic < 0.052) {
      // Polyalphabetic
      const cands = estimateKeyLengths(trimmed, 16).slice(0, 3)
        .map(c => c.period).filter(p => p > 1);
      const klen = cands.length ? cands.join(', ') : 'unknown';
      findings.push({ label: 'likely', cipher: 'Polyalphabetic (Vigenere / Beaufort)', metric: `IC ${icStr} below English; estimated key length ~ ${klen}`, nextOp: 'solve_vigenere' });
      findings.push({ label: 'possible', cipher: 'Polygraphic (Playfair / Hill)', metric: `low IC ${icStr} can also arise from digraph ciphers`, nextOp: null });
    } else {
      // Borderline
      findings.push({ label: 'possible', cipher: 'Monoalphabetic substitution', metric: `IC ${icStr} borderline`, nextOp: 'solve_substitution' });
      findings.push({ label: 'possible', cipher: 'Polyalphabetic (Vigenere)', metric: `IC ${icStr} borderline`, nextOp: 'solve_vigenere' });
    }
  } else if (letters > 0 && findings.length === 0) {
    findings.push({ label: 'note', cipher: 'Too little text for reliable statistics', metric: `only ${letters} letters; need >= 20 for IC/frequency analysis`, nextOp: 'auto_solve_cipher' });
  }

  if (findings.length === 0) {
    findings.push({ label: 'note', cipher: 'Unrecognized', metric: 'no classical cipher signature detected', nextOp: 'auto_solve_cipher' });
  }

  return { findings };
}

// ---------------------------------------------------------------------------
// String-formatting wrappers for the operation registry (return plain strings).
// ---------------------------------------------------------------------------
export function opSolveSubstitution(input, restarts, maxIterations) {
  const r = solveSubstitution(input, restarts, maxIterations);
  const lines = [];
  lines.push('=== Substitution Auto-Solver ===');
  if (r.error) lines.push('Note: ' + r.error);
  lines.push('Fitness: ' + r.score.toFixed(1) + ' (per gram ' + (r.normalizedScore || 0).toFixed(2) + '), restarts ' + r.restarts);
  lines.push('');
  lines.push('Plaintext:');
  lines.push(r.plaintext);
  lines.push('');
  lines.push('Key (cipher -> plain):');
  lines.push(Object.entries(r.key).map(([c, p]) => c + '->' + p).join(' '));
  if (r.uncertain && r.uncertain.length) {
    lines.push('Low-confidence cipher letters (another reading fits almost as well): ' + r.uncertain.join(' '));
  }
  if (r.unassigned && r.unassigned.length && Object.keys(r.key).length) {
    lines.push('Not in the ciphertext, cannot be determined: ' + r.unassigned.join(' '));
  }
  return lines.join('\n');
}

export function opCaesarBruteForce(input) {
  const results = caesarBruteForce(input);
  const lines = ['=== Caesar / ROT Brute Force (ranked by English fitness) ==='];
  results.forEach((r, i) => {
    lines.push(`#${i + 1}  shift=${String(r.shift).padStart(2)}  (ROT${r.shift})  fitness=${r.normalizedScore.toFixed(2)}`);
    lines.push('     ' + r.plaintext.slice(0, 120));
  });
  return lines.join('\n');
}

export function opSolveVigenere(input, maxKeyLength) {
  const r = solveVigenere(input, maxKeyLength);
  const lines = ['=== Vigenere Auto-Solver ==='];
  if (r.error) { lines.push('Note: ' + r.error); return lines.join('\n'); }
  lines.push('Recovered key: ' + r.key + '  (length ' + r.keyLength + ')');
  lines.push('Fitness: ' + r.score.toFixed(1) + ' (per gram ' + (r.normalizedScore || 0).toFixed(2) + ')');
  if (r.candidateKeyLengths) {
    lines.push('Candidate key lengths (period/IC): ' +
      r.candidateKeyLengths.map(c => c.period + '/' + c.ic).join(', '));
  }
  lines.push('');
  lines.push('Plaintext:');
  lines.push(r.plaintext);
  return lines.join('\n');
}

export function opAutoSolve(input, restarts) {
  const r = autoSolve(input, restarts);
  const lines = ['=== Auto Solve ==='];
  lines.push('Best method: ' + r.method + (r.detail && r.detail.shift !== undefined ? ' (shift ' + r.detail.shift + ')' : '') +
    (r.detail && r.detail.key && typeof r.detail.key === 'string' ? ' (key ' + r.detail.key + ')' : ''));
  lines.push('Fitness per gram: ' + r.normalizedScore.toFixed(2));
  lines.push('');
  lines.push('Plaintext:');
  lines.push(r.plaintext);
  lines.push('');
  lines.push('Method ranking:');
  r.ranking.forEach(m => lines.push('  ' + m.method.padEnd(13) + ' ' + String(m.normalizedScore).padStart(7) + '  ' + m.preview));
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Generic substitution primitives (encode/decode ciphers)
// ---------------------------------------------------------------------------
// Derive a full 26-letter cipher alphabet from either a complete permutation or
// a keyword. Keyword letters come first (deduped), then the remaining letters of
// the alphabet in order. A complete 26-letter permutation passes through intact.
export function deriveCipherAlphabet(keyAlphabet) {
  const raw = String(keyAlphabet || '').toUpperCase().replace(/[^A-Z]/g, '');
  if (raw.length === 0) {
    throw new Error('keyAlphabet is required: give a 26-letter permutation or a keyword.');
  }
  const seen = new Set();
  let out = '';
  for (const ch of raw) if (!seen.has(ch)) { seen.add(ch); out += ch; }
  for (let i = 0; i < 26; i++) {
    const ch = String.fromCharCode(A + i);
    if (!seen.has(ch)) { seen.add(ch); out += ch; }
  }
  if (out.length !== 26) {
    throw new Error('Could not build a 26-letter cipher alphabet from the key.');
  }
  return out;
}

function substituteWithAlphabet(text, cipherAlphabet, invert) {
  // forward: plaintext A-Z -> cipherAlphabet[i]; inverse map for decode.
  const fwd = cipherAlphabet;              // index of plain letter -> cipher letter
  const invMap = new Array(26);
  for (let i = 0; i < 26; i++) invMap[fwd.charCodeAt(i) - A] = String.fromCharCode(A + i);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      out += invert ? invMap[c - A] : fwd[c - A];
    } else if (c >= 97 && c <= 122) {
      const up = invert ? invMap[c - 97] : fwd[c - 97];
      out += up.toLowerCase();
    } else {
      out += text[i];
    }
  }
  return out;
}

export function substitutionEncode(text, keyAlphabet) {
  return substituteWithAlphabet(text, deriveCipherAlphabet(keyAlphabet), false);
}
export function substitutionDecode(text, keyAlphabet) {
  return substituteWithAlphabet(text, deriveCipherAlphabet(keyAlphabet), true);
}

// Arbitrary character-table substitution (tr-style, but as a reversible cipher).
// Builds a map from[i] -> to[i]; unmapped characters pass through unchanged.
function charSubstitute(text, from, to, invert) {
  const src = invert ? String(to || '') : String(from || '');
  const dst = invert ? String(from || '') : String(to || '');
  if (src.length === 0) throw new Error('char_substitute needs both "from" and "to" character lists.');
  if (src.length !== dst.length) {
    throw new Error(`"from" (${src.length}) and "to" (${dst.length}) must be the same length.`);
  }
  const map = new Map();
  // First mapping for a given source char wins (stable, reversible when 1:1).
  for (let i = 0; i < src.length; i++) if (!map.has(src[i])) map.set(src[i], dst[i]);
  let out = '';
  for (const ch of text) out += map.has(ch) ? map.get(ch) : ch;
  return out;
}
export function charSubstituteEncode(text, from, to) { return charSubstitute(text, from, to, false); }
export function charSubstituteInverse(text, from, to) { return charSubstitute(text, from, to, true); }

export function opDetectCipherType(input) {
  const r = detectCipherType(input);
  const lines = ['=== Cryptogram / Cipher Detector ==='];
  for (const f of r.findings) {
    const tag = f.label.toUpperCase().padEnd(8);
    let line = tag + f.cipher;
    if (f.metric) line += '  [' + f.metric + ']';
    if (f.nextOp) line += '  -> try: ' + f.nextOp;
    lines.push(line);
  }
  // NCID-style statistical feature classifier (extension - see RESEARCH 3.2).
  const ncid = ncidClassify(input);
  if (ncid) {
    lines.push('');
    lines.push('--- NCID feature classifier ---');
    lines.push('Features: ' + ncid.featureLine);
    lines.push('Periodic IC (1..' + ncid.maxPeriod + '): ' + ncid.icByPeriodStr);
    lines.push('Top candidate cipher classes:');
    ncid.ranking.forEach((c, i) => {
      lines.push(`  #${i + 1} ${c.cls.padEnd(26)} confidence ${(c.confidence * 100).toFixed(0)}%  ${c.reason}`);
    });
  }
  return lines.join('\n');
}

// ===========================================================================
// NCID-style statistical cipher-type feature classifier (extends the detector).
// Implements the classic feature set from RESEARCH 3.2 (no neural net): index
// of coincidence at periods 1..30, digraphic IC, Shannon entropy, chi-squared
// vs English, distinct-symbol count, symbol-set class, the Playfair no-doubles
// test, and the maximum autocorrelation (repeat) period, then a small
// threshold/rule decision tree that ranks the top-3 ACA cipher classes.
// ===========================================================================
function autocorrelationIC(idx, period) {
  // fraction of positions p where idx[p] == idx[p+period]
  const n = idx.length - period;
  if (n <= 0) return 0;
  let same = 0;
  for (let i = 0; i < n; i++) if (idx[i] === idx[i + period]) same++;
  return same / n;
}

// Digraphic index of coincidence (over non-overlapping letter pairs).
function digraphIC(idx) {
  const n = Math.floor(idx.length / 2);
  if (n < 2) return 0;
  const counts = new Map();
  for (let i = 0; i + 1 < idx.length; i += 2) {
    const key = idx[i] * 26 + idx[i + 1];
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  let sum = 0;
  for (const c of counts.values()) sum += c * (c - 1);
  return sum / (n * (n - 1));
}

function shannonEntropyBits(idx) {
  const counts = new Array(26).fill(0);
  for (const i of idx) counts[i]++;
  const n = idx.length;
  if (!n) return 0;
  let h = 0;
  for (let i = 0; i < 26; i++) {
    if (counts[i]) { const p = counts[i] / n; h -= p * Math.log2(p); }
  }
  return h;
}

// Fraction of doubled letters (AA, LL, ...). Playfair never produces doubles
// within a digraph, so low doubles + even length is a Playfair signal.
function doubledLetterRatio(idx) {
  if (idx.length < 2) return 0;
  let d = 0;
  for (let i = 0; i + 1 < idx.length; i++) if (idx[i] === idx[i + 1]) d++;
  return d / (idx.length - 1);
}

export function ncidFeatures(text) {
  const raw = String(text == null ? '' : text);
  const upper = raw.toUpperCase();
  const idx = toIndices(upper);
  const letters = idx.length;
  const compact = upper.replace(/\s+/g, '');
  const distinctSymbols = new Set(compact.split('')).size;
  const digitCount = (raw.match(/[0-9]/g) || []).length;

  // symbol-set class
  const onlyAZ = /^[A-Z\s]+$/.test(upper) && letters > 0;
  const onlyDigits = /^[0-9\s,]+$/.test(raw) && digitCount > 0;
  const letterSet = new Set((upper.match(/[A-Z]/g) || []));
  const adfgx = letterSet.size > 0 && [...letterSet].every(c => 'ADFGX'.includes(c));
  const adfgvx = letterSet.size > 0 && [...letterSet].every(c => 'ADFGVX'.includes(c));
  let symbolClass = 'mixed';
  if (adfgx) symbolClass = '5-letter {A,D,F,G,X} (ADFGX)';
  else if (adfgvx) symbolClass = '6-letter {A,D,F,G,V,X} (ADFGVX)';
  else if (onlyDigits) symbolClass = 'digits only';
  else if (onlyAZ) symbolClass = 'A-Z';

  const ic = letters >= 2 ? indexOfCoincidence(idx) : 0;
  const dic = digraphIC(idx);
  const entropy = shannonEntropyBits(idx);
  const chi = letters ? chiSquaredEnglish(idx) : Infinity;
  const doubles = doubledLetterRatio(idx);

  const maxPeriod = Math.min(30, Math.max(2, Math.floor(letters / 2)));
  const icByPeriod = [];
  for (let p = 1; p <= maxPeriod; p++) {
    // average IC of the p interleaved columns (normalized to alphabet 26)
    icByPeriod.push({ period: p, ic: averageColumnIC(idx, p) });
  }
  // best (highest) periodic IC for period >= 2
  let bestPeriod = 1, bestPeriodIC = 0;
  for (let p = 2; p <= maxPeriod; p++) {
    if (icByPeriod[p - 1].ic > bestPeriodIC) { bestPeriodIC = icByPeriod[p - 1].ic; bestPeriod = p; }
  }
  // max autocorrelation (repeat) period
  let maxRepeatPeriod = 0, maxRepeat = 0;
  for (let p = 1; p <= maxPeriod; p++) {
    const a = autocorrelationIC(idx, p);
    if (a > maxRepeat) { maxRepeat = a; maxRepeatPeriod = p; }
  }

  return {
    letters, distinctSymbols, digitCount, symbolClass,
    ic, dic, entropy, chi, doubles,
    maxPeriod, icByPeriod, bestPeriod, bestPeriodIC,
    maxRepeatPeriod, maxRepeat,
    lengthParity: letters % 2 === 0 ? 'even' : 'odd',
  };
}

// Rule/threshold decision tree -> ranked cipher classes with confidence.
export function ncidClassify(text) {
  const f = ncidFeatures(text);
  if (f.letters < 1 && f.digitCount < 1) return null;
  const ENGLISH_IC = 0.0667;
  const scores = []; // {cls, confidence, reason}

  const add = (cls, confidence, reason) => scores.push({ cls, confidence: Math.max(0, Math.min(1, confidence)), reason });

  // Symbol-set driven classes first
  if (f.symbolClass.startsWith('5-letter')) {
    add('ADFGX', 0.9, 'ciphertext uses only A,D,F,G,X');
  }
  if (f.symbolClass.startsWith('6-letter')) {
    add('ADFGVX', 0.9, 'ciphertext uses only A,D,F,G,V,X');
  }
  if (f.distinctSymbols > 26 || (f.symbolClass === 'digits only')) {
    add('Homophonic / number substitution', 0.75,
      `${f.distinctSymbols} distinct symbols` + (f.distinctSymbols > 26 ? ' (> 26 => homophonic)' : ' (numeric tokens)'));
  }

  if (f.letters >= 20) {
    const icHigh = f.ic >= 0.058;
    const icMid = f.ic >= 0.050 && f.ic < 0.058;
    const icLow = f.ic < 0.050;

    if (icHigh) {
      // monoalphabetic family OR transposition (both keep single-symbol IC high)
      if (f.chi < f.letters * 1.3) {
        add('Transposition (columnar/rail-fence)', 0.7,
          `IC ${f.ic.toFixed(4)} ~ English and letter frequencies English-like (order scrambled)`);
        add('Monoalphabetic substitution', 0.55, `IC ${f.ic.toFixed(4)} also fits a 1:1 substitution`);
      } else {
        add('Monoalphabetic substitution', 0.75,
          `IC ${f.ic.toFixed(4)} ~ English but frequency profile shifted (chi-sq ${f.chi.toFixed(0)})`);
        add('Transposition (columnar/rail-fence)', 0.4, `IC ${f.ic.toFixed(4)} near English`);
      }
    } else if (icLow) {
      const conf = 0.5 + Math.min(0.4, (0.0667 - f.ic) * 6);
      add('Polyalphabetic (Vigenere/Beaufort)', conf,
        `IC ${f.ic.toFixed(4)} below English; strongest periodic IC at period ${f.bestPeriod} (${f.bestPeriodIC.toFixed(4)})`);
      // Playfair / polygraphic: no doubled letters, even length, low IC, high DIC
      if (f.doubles < 0.005 && f.lengthParity === 'even') {
        add('Polygraphic (Playfair/Two-square)', 0.55,
          `no doubled letters, even length, digraph IC ${f.dic.toFixed(4)}`);
      } else {
        add('Polygraphic (Playfair/Hill)', 0.35, `low IC ${f.ic.toFixed(4)} can also arise from digraph ciphers`);
      }
    } else {
      add('Monoalphabetic substitution', 0.45, `IC ${f.ic.toFixed(4)} borderline`);
      add('Polyalphabetic (Vigenere)', 0.45, `IC ${f.ic.toFixed(4)} borderline; best period ${f.bestPeriod}`);
    }

    // Random / strong-cipher / OTP signal
    if (f.ic < 0.040 && f.entropy > 4.0) {
      add('Random / OTP / modern cipher', 0.4,
        `flat IC ${f.ic.toFixed(4)}, high entropy ${f.entropy.toFixed(2)} bits (near-uniform letters)`);
    }
  } else if (f.letters > 0) {
    add('Too short for reliable classification', 0.3, `only ${f.letters} letters (need >= 20)`);
  }

  scores.sort((a, b) => b.confidence - a.confidence);
  const ranking = scores.slice(0, 3);
  const featureLine =
    `IC=${f.ic.toFixed(4)} digraphIC=${f.dic.toFixed(4)} entropy=${f.entropy.toFixed(2)}b ` +
    `chi2=${f.chi === Infinity ? 'inf' : f.chi.toFixed(0)} symbols=${f.distinctSymbols} ` +
    `class=${f.symbolClass} doubles=${(f.doubles * 100).toFixed(1)}% len=${f.letters}(${f.lengthParity}) ` +
    `maxRepeat@${f.maxRepeatPeriod}`;
  const icByPeriodStr = f.icByPeriod
    .filter(x => x.period <= Math.min(f.maxPeriod, 12))
    .map(x => `${x.period}:${x.ic.toFixed(3)}`).join(' ');
  return { ranking, featureLine, icByPeriodStr, maxPeriod: Math.min(f.maxPeriod, 12), features: f };
}

// ===========================================================================
// Transposition / period detector + grid untranspose library.
// ===========================================================================
// Map a ciphertext (any glyphs) to an integer symbol sequence (whitespace
// stripped). Works for both letter ciphers and arbitrary-glyph grids (Z340).
function toSymbolSeq(text) {
  const compact = String(text == null ? '' : text).replace(/\s+/g, '');
  const map = new Map();
  const seq = new Int32Array(compact.length);
  for (let i = 0; i < compact.length; i++) {
    const ch = compact[i];
    let v = map.get(ch);
    if (v === undefined) { v = map.size; map.set(ch, v); }
    seq[i] = v;
  }
  return { seq, distinct: map.size };
}

// Count repeated adjacent bigram INSTANCES in a sequence (occurrences beyond the
// first for each distinct adjacent pair).
function repeatedBigramInstances(seq) {
  const counts = new Map();
  for (let i = 0; i + 1 < seq.length; i++) {
    const key = seq[i] * 1000003 + seq[i + 1];
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  let repeats = 0;
  for (const c of counts.values()) if (c > 1) repeats += (c - 1);
  return repeats;
}

// Average IC of the columns when the sequence is written row-major into `cols`
// columns (column samples). For a columnar transposition of a monoalphabetic
// text this stays ~ language IC; it is reported as a diagnostic.
function columnICForWidth(seq, cols) {
  const colArrs = Array.from({ length: cols }, () => []);
  for (let i = 0; i < seq.length; i++) colArrs[i % cols].push(seq[i]);
  let sum = 0, n = 0;
  for (const col of colArrs) {
    if (col.length < 2) continue;
    const counts = new Map();
    for (const v of col) counts.set(v, (counts.get(v) || 0) + 1);
    let s = 0; for (const c of counts.values()) s += c * (c - 1);
    sum += s / (col.length * (col.length - 1)); n++;
  }
  return n ? sum / n : 0;
}

// Read a grid (rows x cols, filled row-major) column-major -> rearranged seq.
function readColumnMajor(seq, rows, cols) {
  const out = [];
  for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
    const pos = r * cols + c; if (pos < seq.length) out.push(seq[pos]);
  }
  return out;
}

export function detectTranspositionPeriod(text, maxPeriod) {
  const { seq, distinct } = toSymbolSeq(text);
  const N = seq.length;
  if (N < 8) return { error: 'Too few symbols for transposition analysis (need >= 8).', N };
  const blank = maxPeriod === undefined || maxPeriod === null || String(maxPeriod).trim() === '' || Number.isNaN(Number(maxPeriod));
  const want = blank ? 30 : Math.floor(Number(maxPeriod));
  if (want < 2) throw new Error(`Max period must be at least 2 (got ${want})`);
  const maxP = Math.min(want, Math.floor(N / 2));
  const baseline = repeatedBigramInstances(seq);

  const candidates = [];
  for (let p = 2; p <= maxP; p++) {
    const rows = Math.ceil(N / p);
    const colMajor = readColumnMajor(seq, rows, p);
    const reps = repeatedBigramInstances(colMajor);
    candidates.push({
      period: p, rows, cols: p,
      exactRectangle: N % p === 0,
      columnarBigramRepeats: reps,
      columnIC: columnICForWidth(seq, p),
    });
  }
  // Diagonal / (1,2)-decimation scan over plausible grid shapes (Z340-style).
  // For each factor pair rows x cols = N, test the (1,2)-decimation read.
  const decimations = [];
  for (let cols = 2; cols <= Math.min(40, N); cols++) {
    if (N % cols !== 0) continue;
    const rows = N / cols;
    if (rows < 2) continue;
    for (const [nStep, mStep] of [[1, 2], [2, 1], [1, 1]]) {
      if (gcd(nStep, rows) !== 1 || gcd(mStep, cols) !== 1) continue;
      const read = decimationRead(seq, rows, cols, nStep, mStep);
      decimations.push({ rows, cols, nStep, mStep, bigramRepeats: repeatedBigramInstances(read) });
    }
  }

  candidates.sort((a, b) => b.columnarBigramRepeats - a.columnarBigramRepeats);
  decimations.sort((a, b) => b.bigramRepeats - a.bigramRepeats);
  return {
    N, distinct, baselineBigramRepeats: baseline,
    topPeriods: candidates.slice(0, 6),
    topDecimations: decimations.slice(0, 6),
  };
}

export function opDetectTranspositionPeriod(input, maxPeriod) {
  const r = detectTranspositionPeriod(input, maxPeriod);
  const lines = ['=== Transposition / Period Detector ==='];
  if (r.error) { lines.push('Note: ' + r.error); return lines.join('\n'); }
  lines.push(`Length ${r.N}, ${r.distinct} distinct symbols. Baseline repeated bigrams (no transposition): ${r.baselineBigramRepeats}`);
  lines.push('');
  lines.push('Columnar read, ranked by repeated-bigram gain over baseline:');
  for (const c of r.topPeriods) {
    const gain = c.columnarBigramRepeats - r.baselineBigramRepeats;
    lines.push(`  period ${String(c.period).padStart(2)}  grid ${c.rows}x${c.cols}${c.exactRectangle ? ' (exact)' : '        '}  bigram-repeats ${String(c.columnarBigramRepeats).padStart(3)} (${gain >= 0 ? '+' : ''}${gain})  colIC ${c.columnIC.toFixed(4)}`);
  }
  if (r.topDecimations.length) {
    lines.push('');
    lines.push('Diagonal / (n,m)-decimation reads on exact rectangles (Z340-style), ranked:');
    for (const d of r.topDecimations) {
      lines.push(`  ${d.rows}x${d.cols} (${d.nStep},${d.mStep})-decimation  bigram-repeats ${d.bigramRepeats}`);
    }
  }
  lines.push('');
  lines.push('Suggested next: untranspose_grid with the top rows/cols and a read order');
  lines.push('(columns / diagonals / boustrophedon / decimation), then solve_substitution or solve_homophonic.');
  return lines.join('\n');
}

function gcd(a, b) { while (b) { [a, b] = [b, a % b]; } return a; }

// (n,m)-decimation read order over an rows x cols grid, per Oranchak/Blake/Van
// Eycke (arXiv:2403.17350): cell visited at step k is (n*k mod rows, m*k mod
// cols) - "n-down, m-across, wrapping periodically". For the Z340 cipher the
// paper uses a 20x17 grid and the (1,2)-decimation. If the steps do not cover
// every cell (not coprime), remaining cells are appended in row order.
function decimationRead(seq, rows, cols, nStep, mStep) {
  const total = rows * cols;
  const out = [];
  const seen = new Uint8Array(total);
  for (let k = 0; k < total; k++) {
    const r = (nStep * k) % rows;
    const c = (mStep * k) % cols;
    const pos = r * cols + c;
    if (!seen[pos]) { seen[pos] = 1; if (pos < seq.length) out.push(seq[pos]); }
  }
  for (let pos = 0; pos < total; pos++) if (!seen[pos] && pos < seq.length) out.push(seq[pos]);
  return out;
}

// Build the cell-visitation permutation for a named read order over rows x cols.
// Returns an array `perm` of grid cell indices (row-major pos = r*cols + c) in
// the order they are read. Entries >= N (beyond the ciphertext) are dropped so
// perm is a permutation of 0..N-1.
function buildReadOrder(readOrder, rows, cols, N, rowStep, colStep) {
  const order = [];
  const push = (r, c) => { const pos = r * cols + c; if (pos < N) order.push(pos); };
  switch (readOrder) {
    case 'rows':
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) push(r, c);
      break;
    case 'columns':
      for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) push(r, c);
      break;
    case 'boustrophedon': // snake by rows
      for (let r = 0; r < rows; r++) {
        if (r % 2 === 0) for (let c = 0; c < cols; c++) push(r, c);
        else for (let c = cols - 1; c >= 0; c--) push(r, c);
      }
      break;
    case 'boustrophedon_columns': // snake by columns
      for (let c = 0; c < cols; c++) {
        if (c % 2 === 0) for (let r = 0; r < rows; r++) push(r, c);
        else for (let r = rows - 1; r >= 0; r--) push(r, c);
      }
      break;
    case 'diagonals': // anti-diagonals (r+c = d)
      for (let d = 0; d <= rows + cols - 2; d++) {
        for (let r = 0; r <= d; r++) { const c = d - r; if (r < rows && c < cols) push(r, c); }
      }
      break;
    case 'decimation': {
      const total = rows * cols;
      const seen = new Uint8Array(total);
      const ns = Math.max(1, rowStep | 0), ms = Math.max(1, colStep | 0);
      for (let k = 0; k < total; k++) {
        const r = (ns * k) % rows, c = (ms * k) % cols, pos = r * cols + c;
        if (!seen[pos]) { seen[pos] = 1; if (pos < N) order.push(pos); }
      }
      for (let pos = 0; pos < total; pos++) if (!seen[pos] && pos < N) order.push(pos);
      break;
    }
    default:
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) push(r, c);
  }
  return order;
}

// Resolve rows/cols: if one is 0/missing, derive from the other and N.
function resolveGrid(N, rows, cols) {
  let R = Math.floor(Number(rows) || 0);
  let C = Math.floor(Number(cols) || 0);
  if (R > 0 && C <= 0) C = Math.ceil(N / R);
  else if (C > 0 && R <= 0) R = Math.ceil(N / C);
  else if (R <= 0 && C <= 0) { C = Math.ceil(Math.sqrt(N)); R = Math.ceil(N / C); }
  if (R * C < N) R = Math.ceil(N / C);
  return { R, C };
}

// UNTRANSPOSE: the ciphertext is written into the grid row-major (as received);
// reading the grid in `readOrder` recovers the pre-transposition sequence.
// Non-grid characters (whitespace) are stripped; output is the reordered glyphs.
export function untransposeGrid(text, rows, cols, readOrder, rowStep, colStep) {
  const compact = String(text == null ? '' : text).replace(/\s+/g, '');
  const N = compact.length;
  if (N === 0) return '';
  const { R, C } = resolveGrid(N, rows, cols);
  const perm = buildReadOrder(String(readOrder || 'columns'), R, C, N, rowStep ?? 1, colStep ?? 2);
  let out = '';
  for (let k = 0; k < perm.length; k++) out += compact[perm[k]];
  return out;
}

// TRANSPOSE (inverse): place the input into the grid following `readOrder`, then
// read row-major. transpose_grid(untranspose_grid(x)) === x for the same params.
export function transposeGrid(text, rows, cols, readOrder, rowStep, colStep) {
  const compact = String(text == null ? '' : text).replace(/\s+/g, '');
  const N = compact.length;
  if (N === 0) return '';
  const { R, C } = resolveGrid(N, rows, cols);
  const perm = buildReadOrder(String(readOrder || 'columns'), R, C, N, rowStep ?? 1, colStep ?? 2);
  const out = new Array(perm.length);
  // perm[k] = grid cell read k-th by untranspose. For the inverse, the input's
  // k-th glyph belongs at grid cell perm[k]; then we read row-major.
  for (let k = 0; k < perm.length; k++) out[perm[k]] = compact[k];
  return out.join('');
}

export function opUntransposeGrid(input, rows, cols, readOrder, rowStep, colStep) {
  const r = untransposeGrid(input, rows, cols, readOrder, rowStep, colStep);
  return r;
}
export function opTransposeGrid(input, rows, cols, readOrder, rowStep, colStep) {
  return transposeGrid(input, rows, cols, readOrder, rowStep, colStep);
}

// ===========================================================================
// Keyed-alphabet (Kryptos) Vigenere + K1/K2 presets.
// ===========================================================================
// Kryptos uses a Vigenere tableau built on a KEYED alphabet (keyword KRYPTOS):
// KRYPTOSABCDEFGHIJLMNQUVWXZ. Plaintext/ciphertext letters are indexed by their
// position in that keyed alphabet. Decrypt: plain = KA[(KApos(cipher) -
// KApos(key)) mod 26]; encrypt is the inverse. (Verified against Kryptos K1.)
export function keyedVigenereKryptos(text, key, alphabetKeyword, decrypt) {
  const KA = deriveCipherAlphabet(alphabetKeyword || 'KRYPTOS');
  const posOf = new Array(26);
  for (let i = 0; i < 26; i++) posOf[KA.charCodeAt(i) - A] = i;
  const keyLetters = String(key || '').toUpperCase().replace(/[^A-Z]/g, '');
  if (!keyLetters.length) throw new Error('A Vigenere key (keyword) is required.');
  const keyPos = Array.from(keyLetters, (ch) => posOf[ch.charCodeAt(0) - A]);
  let out = '';
  let k = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    let up, lower = false;
    if (code >= 65 && code <= 90) up = code;
    else if (code >= 97 && code <= 122) { up = code - 32; lower = true; }
    else { out += text[i]; continue; }
    const cp = posOf[up - 65];
    const kp = keyPos[k % keyPos.length];
    const np = decrypt ? ((cp - kp) % 26 + 26) % 26 : (cp + kp) % 26;
    const ch = KA[np];
    out += lower ? ch.toLowerCase() : ch;
    k++;
  }
  return out;
}

export function keyedVigenereKryptosEncrypt(text, key, alphabetKeyword) {
  return keyedVigenereKryptos(text, key, alphabetKeyword, false);
}
export function keyedVigenereKryptosDecrypt(text, key, alphabetKeyword) {
  return keyedVigenereKryptos(text, key, alphabetKeyword, true);
}

// Published Kryptos K1 (CIA sculpture, Sanborn 1990). Fully reproducible.
export const KRYPTOS_K1_CIPHERTEXT = 'EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJYQTQUXQBQVYUVLLTREVJYQTMKYRDMFD';
export const KRYPTOS_K1_PLAINTEXT = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';

export function opKryptosK1(input) {
  const cipher = (String(input || '').replace(/[^A-Za-z]/g, '') || KRYPTOS_K1_CIPHERTEXT).toUpperCase();
  const plain = keyedVigenereKryptos(cipher, 'PALIMPSEST', 'KRYPTOS', true);
  const lines = ['=== Kryptos K1 (keyed-alphabet Vigenere) ==='];
  lines.push('Keyed alphabet: KRYPTOSABCDEFGHIJLMNQUVWXZ   Key: PALIMPSEST');
  lines.push('Ciphertext: ' + cipher);
  lines.push('Plaintext:  ' + plain);
  if (cipher === KRYPTOS_K1_CIPHERTEXT) {
    lines.push(plain === KRYPTOS_K1_PLAINTEXT
      ? 'Verified: matches the published K1 plaintext (IQLUSION is Sanborn\'s deliberate misspelling).'
      : 'WARNING: does not match the published K1 plaintext.');
  }
  return lines.join('\n');
}

export function opKryptosK2(input) {
  // K2 uses the same keyed alphabet with key ABSCISSA. The authentic K2
  // ciphertext is long and its public transcriptions carry stray marks, so we
  // decode whatever ciphertext is supplied rather than ship a possibly-corrupt
  // copy. Paste the K2 ciphertext as input.
  const cipher = String(input || '').replace(/[^A-Za-z]/g, '').toUpperCase();
  const lines = ['=== Kryptos K2 (keyed-alphabet Vigenere, key ABSCISSA) ==='];
  lines.push('Keyed alphabet: KRYPTOSABCDEFGHIJLMNQUVWXZ   Key: ABSCISSA');
  if (!cipher) {
    lines.push('Paste the K2 ciphertext as input; it decrypts with key ABSCISSA over the KRYPTOS alphabet.');
    return lines.join('\n');
  }
  lines.push('Plaintext: ' + keyedVigenereKryptos(cipher, 'ABSCISSA', 'KRYPTOS', true));
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Helpers for the interactive cryptogram workspace (cryptogram.js / the view).
// ---------------------------------------------------------------------------
// Dictionary words with a given letter pattern ("ABCA" style, as produced by
// wordPattern), most frequent first. `known` (optional) is an array of plain
// letters or null per position; `exclude` is a set of plain letters that may
// not appear at unknown positions (letters already used elsewhere).
export function dictionaryMatches(patternArr, known, exclude, limit = 200) {
  ensureDict();
  const pat = wordPattern(patternArr);
  const list = DICT_PATTERN.get(pat) || [];
  const out = [];
  for (const { w, lp } of list) {
    let okw = true;
    for (let i = 0; i < w.length; i++) {
      const k = known && known[i];
      const ch = String.fromCharCode(A + w[i]);
      if (k) { if (k !== ch) { okw = false; break; } }
      else if (exclude && exclude.has(ch)) { okw = false; break; }
    }
    if (!okw) continue;
    out.push({ word: String.fromCharCode(...Array.from(w, x => x + A)), lp });
    if (out.length >= limit) break;
  }
  return { matches: out, total: list.length };
}

// Mean natural-English 5-gram log10 probability per window of the letters in
// `text` (about -3 for readable English, about -7.5 for random letters).
export function englishness5(text) {
  ensureFive();
  const idx = toIndices(text);
  if (idx.length < 5) return -9;
  const id = Array.from({ length: 26 }, (_, i) => i);
  return fiveScoreKey(idx, id) / (idx.length - 4);
}

// Affine cipher brute force (all 312 keys), ranked by n-gram fitness.
export function affineBruteForce(text) {
  const inv = {};
  for (let a = 1; a < 26; a += 2) if (a !== 13) for (let x = 1; x < 26; x++) if ((a * x) % 26 === 1) inv[a] = x;
  const out = [];
  for (const a of Object.keys(inv).map(Number)) {
    for (let b = 0; b < 26; b++) {
      const ai = inv[a];
      let pt = '';
      for (const ch of text) {
        const c = ch.charCodeAt(0);
        if (c >= 65 && c <= 90) pt += String.fromCharCode(A + ((ai * (c - A - b)) % 26 + 26) % 26);
        else if (c >= 97 && c <= 122) pt += String.fromCharCode(97 + ((ai * (c - 97 - b)) % 26 + 26) % 26);
        else pt += ch;
      }
      out.push({ a, b, plaintext: pt, score: scoreIndices(toIndices(pt)) });
    }
  }
  out.sort((x, y) => y.score - x.score);
  return out;
}

// True when `word` (letters only) is in the bundled English word list.
export function isDictionaryWord(word) {
  ensureDict();
  const w = String(word || '').toUpperCase().replace(/[^A-Z]/g, '');
  if (!w) return false;
  if (w.length > 11) return DICT_LONG.has(w);
  let h = 0;
  for (let i = 0; i < w.length; i++) h = h * 27 + (w.charCodeAt(i) - A) + 1;
  return DICT_HASH.has(h);
}
