// Homophonic substitution solver (Zodiac Z408 class) - browser-safe pure JS.
//
// Many ciphertext symbols can map to the same plaintext letter (one letter has
// several "homophones"), which defeats the 26-letter monoalphabetic solver.
// This module searches a symbol->letter map with simulated annealing, scored
// with the existing English quadgram fitness (reused from quadgrams.js via
// cryptanalysis.js - NOT duplicated here) plus a letter-distribution (chi-square)
// penalty that suppresses "n-gram spaghetti" (many symbols collapsing onto a few
// frequent letters), as described for the Z340 solve (Oranchak/Blake/Van Eycke,
// arXiv:2403.17350) and the Z408-class nested hill-climb literature.
//
// License note: AZdecrypt and Zenith are GPLv3. This is an independent
// reimplementation from the published method (simulated annealing over a
// symbol->letter assignment, frequency-seeded start, n-gram + entropy scoring);
// no code was copied from those projects.

import { ENGLISH_FREQ, indexOfCoincidence, getFiveTable } from './cryptanalysis.js';
import { COMMON_WORDS } from './commonwords.js';
import { KRYPTOS_K1_CIPHERTEXT } from './cryptanalysis.js';

const A = 65;

// Dense natural-English 5-gram log-prob table (26^5 cells, stored as Int16 in
// units of log10(prob)*100 to keep memory to ~24MB rather than ~95MB for
// Float64). Higher-order context is what makes homophonic solving reliable.
// Built lazily on first use and cached.
// The table itself lives in cryptanalysis.js (getFiveTable) so the monoalphabetic
// and homophonic solvers share one ~24MB copy.
const FIVE_F4 = 456976, FIVE_F3 = 17576, FIVE_F2 = 676, FIVE_F1 = 26;
function getEnglishFiveTable() {
  return getFiveTable();
}

// ---------------------------------------------------------------------------
// Symbol tokenisation. A homophonic ciphertext may be single glyphs with no
// separators (Zodiac), or whitespace/comma separated tokens (numeric codes).
// ---------------------------------------------------------------------------
export function tokenizeSymbols(text, mode) {
  const raw = String(text == null ? '' : text);
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const wsTokens = trimmed.split(/[\s,]+/).filter(Boolean);
  if (mode === 'chars') return Array.from(trimmed.replace(/\s+/g, ''));
  if (mode === 'whitespace') return wsTokens;
  // auto: only a clearly delimited token list is split on its separators -
  // a comma-separated list of numbers, a whitespace-separated list of numbers,
  // or a whitespace-separated list whose tokens are all multi-character
  // (e.g. "12 07 44 19"). Everything else - including Zodiac-style glyph/letter
  // grids that merely contain line breaks, and single-glyph strings that happen
  // to contain a comma symbol - is read as one symbol per non-whitespace char.
  const hasWs = /\s/.test(trimmed);
  const commaNumList = /^[0-9]+(?:\s*,\s*[0-9]+)+$/.test(trimmed);
  const wsNumList = hasWs && wsTokens.length > 1 && wsTokens.every((t) => /^[0-9]+$/.test(t));
  const wsMultiList = hasWs && wsTokens.length > 1 && wsTokens.every((t) => t.length > 1);
  if (commaNumList || wsNumList || wsMultiList) return wsTokens;
  return Array.from(trimmed.replace(/\s+/g, ''));
}

// Build the integer cipher stream + distinct-symbol table from tokens.
function buildCipher(tokens) {
  const symbolList = [];
  const symbolIndex = new Map();
  const cipher = new Int32Array(tokens.length);
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    let idx = symbolIndex.get(t);
    if (idx === undefined) {
      idx = symbolList.length;
      symbolIndex.set(t, idx);
      symbolList.push(t);
    }
    cipher[i] = idx;
  }
  return { cipher, symbolList };
}

// Deterministic PRNG (xorshift32) so solves are reproducible across runs/tests.
function makeRng(seed) {
  let s = (seed >>> 0) || 0x12345678;
  return function () {
    s ^= s << 13; s >>>= 0;
    s ^= s >> 17;
    s ^= s << 5; s >>>= 0;
    return (s >>> 0) / 4294967296;
  };
}

// Frequency-seeded initial key: sort symbols by how often they occur and sort
// the 26 letters by English frequency, then allocate letters to symbols so that
// the resulting plaintext letter distribution roughly matches English (each
// letter is reused in proportion to its frequency). This gives the annealer a
// sane starting point (the method's step 2).
function freqSeedKey(cipher, nSymbols, rng) {
  const symCounts = new Int32Array(nSymbols);
  for (let i = 0; i < cipher.length; i++) symCounts[cipher[i]]++;
  const symOrder = Array.from({ length: nSymbols }, (_, i) => i)
    .sort((a, b) => symCounts[b] - symCounts[a]);
  // Build a letter "slot pool": each letter repeated ~ proportional to frequency.
  const pool = [];
  for (let L = 0; L < 26; L++) {
    const slots = Math.max(1, Math.round(ENGLISH_FREQ[L] * nSymbols));
    for (let s = 0; s < slots; s++) pool.push(L);
  }
  // Order the pool by frequency descending so frequent symbols get frequent letters.
  pool.sort((a, b) => ENGLISH_FREQ[b] - ENGLISH_FREQ[a]);
  const key = new Int8Array(nSymbols);
  for (let r = 0; r < nSymbols; r++) {
    key[symOrder[r]] = pool[r % pool.length];
  }
  // Light shuffle of a few assignments to decorrelate restarts.
  for (let k = 0; k < Math.floor(nSymbols / 4); k++) {
    const i = Math.floor(rng() * nSymbols);
    key[i] = Math.floor(rng() * 26);
  }
  return key;
}

function randomKey(nSymbols, rng) {
  const key = new Int8Array(nSymbols);
  for (let i = 0; i < nSymbols; i++) key[i] = Math.floor(rng() * 26);
  return key;
}

// ---------------------------------------------------------------------------
// Core simulated-annealing solver.
// ---------------------------------------------------------------------------
export function solveHomophonic(text, restarts, iterations, options = {}) {
  const mode = options.symbolMode || 'auto';
  const tokens = tokenizeSymbols(text, mode);
  const L = tokens.length;
  if (L < 8) {
    return { error: 'Too few symbols for homophonic analysis (need >= 8).',
             plaintext: '', symbolCount: 0, length: L };
  }
  const { cipher, symbolList } = buildCipher(tokens);
  const n = symbolList.length;

  // Primary language model: natural-English 5-grams (Int16, *100 log10 units).
  // S scales a table cell back to log10 units so LAMBDA / temperatures stay in
  // the same units as the chi penalty.
  const FIVE = options.fiveTable || getEnglishFiveTable();
  const S = 0.01;
  const F4 = FIVE_F4, F3 = FIVE_F3, F2 = FIVE_F2, F1 = FIVE_F1;
  const ORDER = 5, LAST = ORDER - 1; // window [w .. w+4]

  // Occurrence lists per symbol (for incremental delta scoring).
  const occ = Array.from({ length: n }, () => []);
  for (let i = 0; i < L; i++) occ[cipher[i]].push(i);

  // Search budget (all bounded so the op always terminates).
  // R  = random restarts; sweepsPerRestart = coordinate-ascent sweeps per restart
  // (each sweep re-chooses every symbol's letter once). Restarts and sweeps are
  // bounded, so the search always terminates and is deterministic (seeded).
  // A wall-clock deadline applies only when the caller asks for one
  // (options.timeLimitMs), so results do not depend on machine load.
  const R = Math.max(1, Math.min(120, Math.floor(Number(restarts) || 0) ||
    (L < 200 ? 50 : L < 600 ? 40 : 24)));
  const sweepsPerRestart = Math.max(100, Math.min(20000,
    Math.floor(Number(iterations) || 0) || 1000));
  const deadline = Number(options.timeLimitMs) > 0
    ? Date.now() + Math.max(500, Math.min(120000, Number(options.timeLimitMs)))
    : Infinity;

  // chi-square penalty weight (keeps the plaintext letter distribution English-like
  // and prevents spaghetti). Tuned relative to quadgram log10 units.
  const LAMBDA = Number.isFinite(options.lambda) ? options.lambda : 1.0;

  const rng = makeRng((0x9e3779b1 ^ (L * 2654435761)) >>> 0);

  // Reusable scratch buffers.
  const decoded = new Int8Array(L);
  const letterCounts = new Int32Array(26);
  const expected = new Float64Array(26);
  for (let l = 0; l < 26; l++) expected[l] = Math.max(1e-9, ENGLISH_FREQ[l] * L);
  const stamp = new Int32Array(L).fill(-1);
  let moveStamp = 0; // unique per candidate move, for window-start dedup
  const startsBuf = new Int32Array(L);
  const fit = new Float64Array(26);
  const prob = new Float64Array(26);
  const perm = new Int32Array(n);
  for (let i = 0; i < n; i++) perm[i] = i;

  function fullScore() {
    let s = 0;
    for (let i = 0; i + LAST < L; i++) {
      s += FIVE[decoded[i] * F4 + decoded[i + 1] * F3 + decoded[i + 2] * F2 + decoded[i + 3] * F1 + decoded[i + 4]];
    }
    return s * S;
  }
  function chiFromCounts() {
    let chi = 0;
    for (let l = 0; l < 26; l++) {
      const d = letterCounts[l] - expected[l];
      chi += (d * d) / expected[l];
    }
    return chi;
  }

  let bestKey = null;
  let bestFitness = -Infinity;
  let bestQuad = -Infinity;

  let timedOut = false, agree = 0;
  for (let r = 0; r < R && !timedOut; r++) {
    const key = r === 0 ? freqSeedKey(cipher, n, rng) : (r % 3 === 0 ? randomKey(n, rng) : freqSeedKey(cipher, n, rng));
    // Initialise decoded + letter counts.
    letterCounts.fill(0);
    for (let i = 0; i < L; i++) { decoded[i] = key[cipher[i]]; letterCounts[decoded[i]]++; }
    let curQuad = fullScore();
    let curChi = chiFromCounts();
    let curFitness = curQuad - LAMBDA * curChi;

    let localBestKey = key.slice();
    let localBestFitness = curFitness;
    let localBestQuad = curQuad;

    // Nested / coordinate-ascent annealing (the effective homophonic method):
    // each "sweep" visits every symbol once, and for a visited symbol we score
    // ALL 26 candidate letters over just the quadgram windows that symbol
    // touches, then pick one by annealed Gibbs sampling (softmax at temperature
    // T, becoming greedy as T cools). This explores far better than random
    // single-letter moves. Reimplemented from the published method (not copied).
    const T_START = Number.isFinite(options.t0) ? options.t0 : 20.0;
    const T_MIN = Number.isFinite(options.tmin) ? options.tmin : 0.10;
    const COOL = Number.isFinite(options.cool) ? options.cool : 0.92;
    let tempSteps = 0;
    for (let T = T_START; T > T_MIN; T *= COOL) tempSteps++;
    const sweepsPerTemp = Math.max(1, Math.round(sweepsPerRestart / Math.max(1, tempSteps)));

    for (let T = T_START; T > T_MIN && !timedOut; T *= COOL) {
      for (let sw = 0; sw < sweepsPerTemp; sw++) {
        if ((sw & 7) === 0 && Date.now() > deadline) { timedOut = true; break; }
        // shuffle symbol visitation order
        for (let i = n - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); const t = perm[i]; perm[i] = perm[j]; perm[j] = t; }
        for (let pi0 = 0; pi0 < n; pi0++) {
          const s = perm[pi0];
          const positions = occ[s];
          const c = positions.length;
          if (c === 0) continue;
          const oldL = key[s];
          // affected window starts (deduped)
          moveStamp++;
          let nStarts = 0;
          for (let pi = 0; pi < c; pi++) {
            const p = positions[pi];
            const lo = p - LAST < 0 ? 0 : p - LAST;
            const hi = p < L - ORDER ? p : L - ORDER;
            for (let w = lo; w <= hi; w++) {
              if (stamp[w] !== moveStamp) { stamp[w] = moveStamp; startsBuf[nStarts++] = w; }
            }
          }
          const eOld = expected[oldL];
          const lcOld = letterCounts[oldL];
          const termOldOld = ((lcOld - eOld) * (lcOld - eOld)) / eOld;
          const termOldNew = ((lcOld - c - eOld) * (lcOld - c - eOld)) / eOld;
          // evaluate all 26 candidate letters
          for (let cand = 0; cand < 26; cand++) {
            for (let pi = 0; pi < c; pi++) decoded[positions[pi]] = cand;
            let q = 0;
            for (let k = 0; k < nStarts; k++) {
              const w = startsBuf[k];
              q += FIVE[decoded[w] * F4 + decoded[w + 1] * F3 + decoded[w + 2] * F2 + decoded[w + 3] * F1 + decoded[w + 4]];
            }
            q *= S;
            let chiCand;
            if (cand === oldL) {
              chiCand = curChi;
            } else {
              const eC = expected[cand];
              const lcC = letterCounts[cand];
              const termCandOld = ((lcC - eC) * (lcC - eC)) / eC;
              const termCandNew = ((lcC + c - eC) * (lcC + c - eC)) / eC;
              chiCand = curChi - termOldOld - termCandOld + termOldNew + termCandNew;
            }
            fit[cand] = q - LAMBDA * chiCand;
          }
          // restore decoded to current letter
          for (let pi = 0; pi < c; pi++) decoded[positions[pi]] = oldL;
          // annealed Gibbs choice
          let mx = -Infinity;
          for (let cand = 0; cand < 26; cand++) if (fit[cand] > mx) mx = fit[cand];
          let sum = 0;
          for (let cand = 0; cand < 26; cand++) { const p = Math.exp((fit[cand] - mx) / T); prob[cand] = p; sum += p; }
          let rprob = rng() * sum;
          let chosen = oldL;
          for (let cand = 0; cand < 26; cand++) { rprob -= prob[cand]; if (rprob <= 0) { chosen = cand; break; } }

          if (chosen !== oldL) {
            // apply and update running score + chi exactly
            let oldQ = 0;
            for (let k = 0; k < nStarts; k++) {
              const w = startsBuf[k];
              oldQ += FIVE[decoded[w] * F4 + decoded[w + 1] * F3 + decoded[w + 2] * F2 + decoded[w + 3] * F1 + decoded[w + 4]];
            }
            for (let pi = 0; pi < c; pi++) decoded[positions[pi]] = chosen;
            let newQ = 0;
            for (let k = 0; k < nStarts; k++) {
              const w = startsBuf[k];
              newQ += FIVE[decoded[w] * F4 + decoded[w + 1] * F3 + decoded[w + 2] * F2 + decoded[w + 3] * F1 + decoded[w + 4]];
            }
            curQuad += (newQ - oldQ) * S;
            const eC = expected[chosen];
            const lcC = letterCounts[chosen];
            curChi += (termOldNew - termOldOld) +
              (((lcC + c - eC) * (lcC + c - eC)) / eC - ((lcC - eC) * (lcC - eC)) / eC);
            letterCounts[oldL] = lcOld - c;
            letterCounts[chosen] = lcC + c;
            key[s] = chosen;
          }
          const curFit = curQuad - LAMBDA * curChi;
          if (curFit > localBestFitness) {
            localBestFitness = curFit;
            localBestQuad = curQuad;
            localBestKey = key.slice();
          }
        }
      }
    }
    void curFitness;

    // Greedy polish of the best key from this restart: for each symbol try every
    // letter, keep the best. (Uses full rescan; cheap because n,L are small.)
    {
      const key2 = localBestKey.slice();
      for (let i = 0; i < L; i++) { decoded[i] = key2[cipher[i]]; }
      let improved = true, passes = 0;
      while (improved && passes < 3) {
        improved = false; passes++;
        for (let s = 0; s < n; s++) {
          const positions = occ[s];
          if (!positions.length) continue;
          const origL = key2[s];
          let bestL = origL;
          // current fitness baseline via affected windows is complex; use full score.
          let bestFit = scoreKeyFull(cipher, key2, L, FIVE, LAMBDA, expected);
          for (let cand = 0; cand < 26; cand++) {
            if (cand === origL) continue;
            key2[s] = cand;
            const f = scoreKeyFull(cipher, key2, L, FIVE, LAMBDA, expected);
            if (f > bestFit) { bestFit = f; bestL = cand; }
          }
          key2[s] = bestL;
          if (bestL !== origL) improved = true;
        }
      }
      const polishedQuad = scoreNgramFull(cipher, key2, L, FIVE);
      const polishedFit = scoreKeyFull(cipher, key2, L, FIVE, LAMBDA, expected);
      if (polishedFit > localBestFitness) {
        localBestFitness = polishedFit;
        localBestQuad = polishedQuad;
        localBestKey = key2.slice();
      }
    }

    // agreement: the same letters for every symbol seen at least twice
    const sameKey = (a, b) => { if (!a || !b) return false; for (let q = 0; q < n; q++) if (occ[q].length >= 2 && a[q] !== b[q]) return false; return true; };
    if (localBestFitness > bestFitness + 1e-6) {
      agree = sameKey(localBestKey, bestKey) ? agree + 1 : 1;
      bestFitness = localBestFitness;
      bestQuad = localBestQuad;
      bestKey = localBestKey.slice();
    } else if (sameKey(localBestKey, bestKey)) agree++;
    // optional early stop once several restarts reach the same best key
    // (step-based: same result on every machine)
    if (options.earlyStop && agree >= (options.earlyStop | 0 || 3) && r >= 3) break;
    if (options.onRestart) options.onRestart(r, R);
  }

  // Build outputs.
  const plainArr = new Array(L);
  for (let i = 0; i < L; i++) plainArr[i] = String.fromCharCode(A + bestKey[cipher[i]]);
  const plaintext = plainArr.join('');
  const mapping = {};
  for (let s = 0; s < n; s++) mapping[symbolList[s]] = String.fromCharCode(A + bestKey[s]);

  const idxArr = Array.from(plaintext, (ch) => ch.charCodeAt(0) - A);
  return {
    plaintext,
    readable: segmentWords(plaintext),
    symbolCount: n,
    length: L,
    restarts: R,
    quadScore: bestQuad,
    normalizedScore: bestQuad / Math.max(1, L - 4),
    ic: Number(indexOfCoincidence(idxArr).toFixed(4)),
    mapping,
  };
}

// Full 5-gram score for a key (polish/compare only; hot path uses deltas).
// FIVE is the Int16 table in *100 log10 units; result is returned in log10 units.
function scoreNgramFull(cipher, key, L, FIVE) {
  let s = 0;
  let a = key[cipher[0]], b = key[cipher[1]], c = key[cipher[2]], d = key[cipher[3]];
  for (let i = 4; i < L; i++) {
    const e = key[cipher[i]];
    s += FIVE[a * 456976 + b * 17576 + c * 676 + d * 26 + e];
    a = b; b = c; c = d; d = e;
  }
  return s * 0.01;
}
function scoreKeyFull(cipher, key, L, FIVE, LAMBDA, expected) {
  const quad = scoreNgramFull(cipher, key, L, FIVE);
  const lc = new Int32Array(26);
  for (let i = 0; i < L; i++) lc[key[cipher[i]]]++;
  let chi = 0;
  for (let l = 0; l < 26; l++) { const d = lc[l] - expected[l]; chi += (d * d) / expected[l]; }
  return quad - LAMBDA * chi;
}

// ---------------------------------------------------------------------------
// Viterbi word segmentation for readable (spaced) output. Unigram model over
// the bundled common-word list; unknown words get a length-based penalty so the
// segmentation still prefers real words. ~linear, from scratch.
// ---------------------------------------------------------------------------
const WORD_COST = (() => {
  const m = new Map();
  const N = COMMON_WORDS.length;
  // Zipf-ish: rank by position in the (roughly frequency-ordered) list.
  for (let i = 0; i < N; i++) {
    const w = COMMON_WORDS[i];
    // cost = -log(prob); earlier words slightly cheaper.
    m.set(w, Math.log((i + 1) * Math.log(N + 1)));
  }
  return m;
})();
const MAX_WORD = 20;

export function segmentWords(text) {
  const s = String(text || '').toUpperCase().replace(/[^A-Z]/g, '');
  const L = s.length;
  if (!L) return '';
  const cost = new Float64Array(L + 1);
  const back = new Int32Array(L + 1);
  for (let i = 1; i <= L; i++) {
    let best = Infinity, bestj = i - 1;
    const lo = Math.max(0, i - MAX_WORD);
    for (let j = lo; j < i; j++) {
      const w = s.slice(j, i);
      const wc = WORD_COST.has(w) ? WORD_COST.get(w) : (9 + (i - j) * 3); // unknown penalty
      const c = cost[j] + wc;
      if (c < best) { best = c; bestj = j; }
    }
    cost[i] = best; back[i] = bestj;
  }
  const parts = [];
  let i = L;
  while (i > 0) { parts.unshift(s.slice(back[i], i)); i = back[i]; }
  return parts.join(' ');
}

// ---------------------------------------------------------------------------
// Homophonic ENCODER (for building fixtures and for a both-way encode op).
// symbolSets: map plaintext letter -> array of symbol tokens (homophones).
// Round-trips with solveHomophonic structurally (the solver recovers letters).
// ---------------------------------------------------------------------------
export function homophonicEncode(text, symbolSets, rngSeed) {
  const rng = makeRng((rngSeed >>> 0) || 0xabcdef);
  const counters = {};
  const out = [];
  const up = String(text || '').toUpperCase();
  for (const ch of up) {
    if (ch >= 'A' && ch <= 'Z') {
      const set = symbolSets[ch];
      if (!set || !set.length) throw new Error(`No homophone symbol defined for letter ${ch}`);
      // rotate through homophones (deterministic, even spread) with a little jitter
      const c = (counters[ch] || 0);
      counters[ch] = c + 1;
      const pick = set.length === 1 ? 0 : (c + (rng() < 0.5 ? 0 : 1)) % set.length;
      out.push(set[pick]);
    }
  }
  return out;
}

// Build a homophone table from per-letter multiplicities using a token generator.
// Used by the homophonic test fixtures.
export function buildHomophoneSets(multiplicities, tokenFor) {
  const sets = {};
  let next = 0;
  for (const letter of Object.keys(multiplicities)) {
    const count = multiplicities[letter];
    const arr = [];
    for (let i = 0; i < count; i++) arr.push(tokenFor(next++));
    sets[letter] = arr;
  }
  return sets;
}

// ---------------------------------------------------------------------------
// Operation wrapper (returns a formatted string for the recipe UI).
// ---------------------------------------------------------------------------
export function opSolveHomophonic(input, restarts, iterations) {
  const r = solveHomophonic(input, restarts, iterations);
  const lines = ['=== Homophonic Substitution Auto-Solver (Zodiac class) ==='];
  if (r.error) { lines.push('Note: ' + r.error); return lines.join('\n'); }
  lines.push(`Symbols: ${r.symbolCount} distinct over ${r.length} positions` +
    (r.symbolCount > 26 ? ' (homophonic: more symbols than letters)' : ''));
  lines.push(`Fitness: ${r.quadScore.toFixed(1)} (per gram ${r.normalizedScore.toFixed(2)}), IC ${r.ic}, restarts ${r.restarts}`);
  lines.push('');
  lines.push('Plaintext (raw):');
  lines.push(r.plaintext);
  lines.push('');
  lines.push('Plaintext (segmented, best-effort):');
  lines.push(r.readable);
  lines.push('');
  lines.push('Symbol -> letter map:');
  lines.push(Object.entries(r.mapping).map(([k, v]) => `${k}->${v}`).join('  '));
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Sample cryptograms the UI / preset library can load.
// ---------------------------------------------------------------------------
// Z340-style: a 340-symbol homophonic cipher (our own English plaintext) that
// has additionally been transposed with the (1,2)-decimation read order on a
// 20x17 grid - the structure Oranchak/Blake/Van Eycke recovered for the real
// Z340 (arXiv:2403.17350). Pipeline to load it: detect_transposition_period ->
// untranspose_grid (rows 20, cols 17, readOrder decimation, step 1,2) ->
// solve_homophonic. (The authentic Z340 glyph transcription is image-only and
// its full sectioned read order could not be verified, so this is a faithful
// reconstruction of the technique, not the original symbols.)
export const Z340_PLAINTEXT =
  'IWANTTOTELLYOUWHYIHIDEMYMESSAGESINSIDETHESEPATTERNSOFSYMBOLSBECAUSETHEGAMEOFHIDINGANDSEEKINGISTHEONLYTHINGTHATKEEPSMEAWAKEATNIGHTWHENTHECITYISQUIETANDDARKANDEVERYONEELSEHASGONETOSLEEPILAUGHATTHEDETECTIVESWHOCANNOTREADWHATISWRITTENINPLAINVIEWFORTHEYLOOKFORMEANINGINLETTERSBUTNEVERINTHESHAPESOFTHESILENCEBETWEENTHEMSOHEREISMYRIDDLEXXXXXXXXXXX';
export const Z340_CIPHERTEXT =
  'z79b18WMBAKsf2TxMAt0becNgb5n@54sv2YGsYh8k6G74h!fB2gU6zJ0bKkyzVa2J3rL0QAjMdVpt3KQvv4WCraZfWx5eCYuqAkZ0cbofwEwXtwRykFc53d52cpal8xSbZpu6wuYZuZSLi9MlgfTigadaqRd1lGv5CXLV#LxYJjDFS5YyIZdKWJo#n9GcqLP2mgt9dp5hF7#3#Nd56tF4LZN4CDUx9Uy#o6HRZ3fucIrKrrviaM#2sLje0IYXTG4YDYMmg#44gDqZOge8uedXbXX@#7eyLD2YBzBejTeEb0a#IjI@RAeZWv8MfwL@ZT#Q0qjQcJCB2vBzZRciC#p';

export const SAMPLE_CRYPTOGRAMS = [
  {
    id: 'z340',
    name: 'Zodiac Z340 (transposition + homophonic)',
    input: Z340_CIPHERTEXT,
    solveWith: 'detect_transposition_period -> untranspose_grid(20,17,decimation,1,2) -> solve_homophonic',
    note: '20x17 grid, (1,2)-decimation read order (arXiv:2403.17350).',
  },
  {
    id: 'kryptos_k1',
    name: 'CIA Kryptos K1 (keyed-alphabet Vigenere)',
    input: KRYPTOS_K1_CIPHERTEXT,
    solveWith: 'kryptos_k1  (or keyed_vigenere_kryptos_decrypt, key PALIMPSEST)',
    note: 'Keyed alphabet KRYPTOS, key PALIMPSEST.',
  },
];
