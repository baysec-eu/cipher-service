// Language-pack substitution solver (English and Polish packs, any alphabet
// size K). Works on symbol ids (0..S-1, S <= K); a key maps symbol id -> letter.
//
// Word boundaries kept (aristocrats): wordSearch.js - exhaustive pattern-
// constrained branch-and-bound over dictionary words with an admissible bound
// (exact for short texts), beam + neighbourhood improvement when the exact
// search cannot finish; unknown words (names, slang, flags) allowed. The
// readings are completed (letters that only unknown words use), scored with
// the word language model (unigrams, word pairs with back-off, recognised-
// only forms, unknown-word penalty) and ranked by that score alone.
// No word boundaries (patristocrats): noSpaceSolver.js - letter 5-gram
// annealing with many restarts, re-ranked by dictionary segmentation (needs
// the letter n-gram pack; without it the older quadgram annealer below runs).
// Everything is seeded: the same input gives the same output.
import { patternOf } from './lang/packs.js';
import { solveWords, makeSentenceScorer } from './wordSearch.js';
import { solveNoSpace } from './noSpaceSolver.js';

export function* solveWithModelSteps(model, cipher, tokens, opts = {}) {
  if (!tokens) {
    if (opts.ngram) return yield* solveNoSpaceSteps(model, cipher, opts);
    return yield* legacySolveSteps(model, cipher, tokens, opts);
  }
  return yield* solveWordsSteps(model, cipher, tokens, opts);
}

function constraintsOf(model, opts) {
  const K = model.K;
  const fixed = new Int16Array(K).fill(-1);
  const usedPlain = new Int16Array(K).fill(-1);
  const clueConflicts = [];
  for (const [c, p] of Object.entries(opts.fixed || {})) {
    const ci = Number(c);
    if (!(ci >= 0 && ci < K && p >= 0 && p < K)) continue;
    if (fixed[ci] >= 0 && fixed[ci] !== p) { clueConflicts.push({ symbol: ci, letter: p, why: 'symbol already fixed' }); continue; }
    if (usedPlain[p] >= 0 && usedPlain[p] !== ci) { clueConflicts.push({ symbol: ci, letter: p, why: 'letter already used' }); continue; }
    fixed[ci] = p; usedPlain[p] = ci;
  }
  let excl = null;
  for (const [c, ps] of Object.entries(opts.exclude || {})) for (const p of ps) { if (!excl) excl = new Uint8Array(K * K); excl[Number(c) * K + p] = 1; }
  return { fixed, excl, clueConflicts };
}

function* solveWordsSteps(model, cipher, tokens, opts) {
  const K = model.K, K2 = K * K, K3 = K2 * K, Q = model.quad;
  const n = cipher.length;
  const S = Math.max(0, ...cipher) + 1;
  if (S > K) throw new Error(`${S} distinct symbols do not fit the ${K}-letter ${model.name} alphabet.`);
  const counts = new Int32Array(K);
  for (const c of cipher) counts[c]++;
  const present = [];
  for (let i = 0; i < K; i++) if (counts[i]) present.push(i);
  const { fixed, excl, clueConflicts } = constraintsOf(model, opts);
  const scorer = makeSentenceScorer(model, tokens);
  const maxC = opts.maxCandidates || 12;
  const nWords = new Set(tokens.map(t => t.join(','))).size;
  const maxUnknown = Math.min(4, 1 + Math.floor(nWords / 4));

  // cribs: whole cipher words of the same pattern, compatible with the clues
  const cribs = [];
  const warnings = [];
  for (const cw of opts.cribs || []) {
    const pat = patternOf(cw);
    const seen = new Set(), pl = [];
    for (const t of tokens) {
      if (t.length !== cw.length || patternOf(t) !== pat) continue;
      let ok = true;
      for (let i = 0; i < t.length && ok; i++) {
        if (fixed[t[i]] >= 0 && fixed[t[i]] !== cw[i]) ok = false;
        else if (excl && excl[t[i] * K + cw[i]]) ok = false;
      }
      const sig = t.join(',');
      if (ok && !seen.has(sig)) { seen.add(sig); pl.push(t); }
    }
    if (pl.length) cribs.push({ w: cw, placements: pl });
    else warnings.push('crib');
  }
  const cribErrors = warnings.length;
  warnings.length = 0;
  const combos = [[]];
  for (const cr of cribs) {
    const next = [];
    for (const base of combos) for (const p of cr.placements) next.push([...base, { p, w: cr.w }]);
    combos.length = 0; combos.push(...next.slice(0, 8));
  }
  const cribsOk = (key) => cribs.every(cr => cr.placements.some(p => p.every((c, i) => key[c] === cr.w[i])));

  // ---- search ----
  const pool = new Map();
  let complete = true;
  const runs = combos.length;
  for (let r = 0; r < runs; r++) {
    const f = Int16Array.from(fixed);
    let ok = true;
    const inv = new Int16Array(K).fill(-1);
    for (let s = 0; s < K; s++) if (f[s] >= 0) inv[f[s]] = s;
    for (const { p, w } of combos[r]) for (let i = 0; i < p.length && ok; i++) {
      const c = p[i], l = w[i];
      if (f[c] === l) continue;
      if (f[c] >= 0 || inv[l] >= 0) { ok = false; break; }
      f[c] = l; inv[l] = c;
    }
    if (!ok) continue;
    const it = solveWords(model, tokens, { K, fixed: f, excl, maxUnknown, topN: Math.max(40, maxC * 3), exactBudget: opts.exactBudget, deadline: opts.deadline, ...opts.searchParams });
    let st;
    while (!(st = it.next()).done) {
      let partial = [];
      if (st.value.partial) partial = st.value.partial.map(res => {
        const key = Array.from(res.map); const used = new Uint8Array(K);
        for (const l of key) if (l >= 0) used[l] = 1;
        let f = 0;
        for (let i = 0; i < K; i++) if (key[i] < 0) { while (used[f]) f++; key[i] = f; used[f] = 1; }
        return { key, score: res.score };
      });
      yield { done: false, progress: 0.9 * (r + Math.min(1, st.value.progress || 0)) / runs, candidates: partial };
    }
    if (!st.value.complete) complete = false;
    for (const res of st.value.results) {
      const sig = res.map.join(',');
      const e = pool.get(sig);
      if (!e || e.score < res.score) pool.set(sig, res);
    }
  }

  // ---- complete the readings (letters only unknown words use) ----
  const freqOrder = Array.from({ length: K }, (_, i) => i).sort((a, b) => model.freq[b] - model.freq[a] || a - b);
  const quadScore = (key) => {
    if (n < 4) return 0;
    let a = key[cipher[0]], b = key[cipher[1]], c = key[cipher[2]], sc = 0;
    for (let i = 3; i < n; i++) { const d = key[cipher[i]]; sc += Q[a * K3 + b * K2 + c * K + d]; a = b; b = c; c = d; }
    return sc;
  };
  const scratch = new Uint8Array(64);
  const completeKey = (map) => {
    const key = Int16Array.from(map);
    const used = new Uint8Array(K);
    for (let s = 0; s < K; s++) if (key[s] >= 0) used[key[s]] = 1;
    const isExcl = (s, l) => excl && excl[s * K + l];
    // 1. unknown words with one or two open letters: the best dictionary or
    //    recognised form, if one exists
    const openWords = tokens.filter(t => t.some(s => key[s] < 0)).sort((a, b) => b.length - a.length);
    for (const t of openWords) {
      const open = [...new Set(t.filter(s => key[s] < 0))];
      if (!open.length || open.length > 2) continue;
      let bestLp = -Infinity, bestL = null;
      const L = t.length;
      const tryLetters = (ls) => {
        for (let i = 0; i < L; i++) { const s = t[i], k = open.indexOf(s); scratch[i] = k >= 0 ? ls[k] : key[s]; }
        const j = model.lookup(scratch, L);
        const lp = j >= 0 ? model.vlp[j] : j === -1 ? model.recogLp : -Infinity;
        if (lp > bestLp) { bestLp = lp; bestL = ls.slice(); }
      };
      for (let l1 = 0; l1 < K; l1++) {
        if (used[l1] || isExcl(open[0], l1)) continue;
        if (open.length === 1) { tryLetters([l1]); continue; }
        for (let l2 = 0; l2 < K; l2++) { if (l2 === l1 || used[l2] || isExcl(open[1], l2)) continue; tryLetters([l1, l2]); }
      }
      if (bestL) open.forEach((s, k) => { key[s] = bestL[k]; used[bestL[k]] = 1; });
    }
    // 2. unknown words with open letters: a beam over the open letters (in
    //    order of first position), scored by the letter quadgrams of the word
    //    (every combination when there are at most three)
    for (const t of openWords) {
      const L = t.length;
      if (L < 4) continue;
      const open = [];
      for (const s0 of t) if (key[s0] < 0 && !open.includes(s0)) open.push(s0);
      if (!open.length || open.length > 8) continue;
      const cand = [];
      for (let l = 0; l < K; l++) if (!used[l]) cand.push(l);
      const W = open.length <= 3 ? Infinity : 400;
      const partial = (ls) => {
        // windows whose letters are all known so far
        for (let i = 0; i < L; i++) { const s0 = t[i], k = open.indexOf(s0); scratch[i] = k < 0 ? key[s0] : k < ls.length ? ls[k] : 255; }
        let sc = 0;
        for (let i = 3; i < L; i++) {
          if (scratch[i] === 255 || scratch[i - 1] === 255 || scratch[i - 2] === 255 || scratch[i - 3] === 255) continue;
          sc += Q[scratch[i - 3] * K3 + scratch[i - 2] * K2 + scratch[i - 1] * K + scratch[i]];
        }
        return sc;
      };
      let beamF = [[]];
      for (let d = 0; d < open.length; d++) {
        const next = [];
        for (const ls of beamF) for (const l of cand) {
          if (ls.includes(l) || isExcl(open[d], l)) continue;
          const nl = ls.concat(l);
          next.push([partial(nl), nl]);
        }
        next.sort((a, b) => b[0] - a[0]);
        beamF = next.slice(0, W === Infinity ? next.length : W).map(x => x[1]);
      }
      if (beamF.length && beamF[0].length === open.length) open.forEach((s0, k) => { key[s0] = beamF[0][k]; used[beamF[0][k]] = 1; });
    }
    // 3. other open letters of the text: frequency order, then swaps under
    //    the letter quadgram score
    const openSyms = present.filter(s => key[s] < 0).sort((a, b) => counts[b] - counts[a] || a - b);
    let e = 0;
    for (const s of openSyms) { while (e < K && (used[freqOrder[e]] || isExcl(s, freqOrder[e]))) e++; if (e >= K) break; key[s] = freqOrder[e]; used[freqOrder[e]] = 1; }
    // symbols not in the text (or still open): the remaining letters
    let f2 = 0;
    for (let s = 0; s < K; s++) if (key[s] < 0) { while (used[freqOrder[f2]]) f2++; key[s] = freqOrder[f2]; used[freqOrder[f2]] = 1; }
    if (openSyms.length) {
      let cur = quadScore(key);
      for (let round = 0; round < 2; round++) {
        let improved = false;
        for (const i of openSyms) for (let j = 0; j < K; j++) {
          if (j === i || (counts[j] && map[j] >= 0) || fixed[j] >= 0) continue;
          if (isExcl(i, key[j]) || (counts[j] && isExcl(j, key[i]))) continue;
          [key[i], key[j]] = [key[j], key[i]];
          const sc = quadScore(key);
          if (sc > cur + 1e-9) { cur = sc; improved = true; } else [key[i], key[j]] = [key[j], key[i]];
        }
        if (!improved) break;
      }
    }
    return Array.from(key);
  };
  const final = new Map();
  const sigOf = (key) => present.map(c => key[c]).join(',');
  for (const res of [...pool.values()].sort((a, b) => b.score - a.score)) {
    const key = completeKey(res.map);
    if (cribs.length && !cribsOk(key)) continue;
    const sig = sigOf(key);
    if (final.has(sig)) continue;
    final.set(sig, { key, score: scorer.score(key), from: 'search' });
  }
  // keys proposed by another engine join the same ranking
  for (const k of opts.extraKeys || []) {
    if (!k || k.length !== K) continue;
    if (present.some(c => (fixed[c] >= 0 && k[c] !== fixed[c]) || (excl && excl[c * K + k[c]]))) continue;
    if (cribs.length && !cribsOk(k)) continue;
    const sig = sigOf(k);
    if (!final.has(sig)) final.set(sig, { key: k.slice(), score: scorer.score(k), from: 'extra' });
  }
  let list = [...final.values()].sort((a, b) => b.score - a.score);
  if (cribErrors) warnings.push(`${cribErrors} crib(s) do not fit the ciphertext.`);
  if (!list.length) {
    // nothing consistent (should not happen): fall back to the older engine
    return yield* legacySolveSteps(model, cipher, tokens, opts);
  }
  yield { done: false, progress: 0.95, candidates: list.slice(0, maxC) };
  // low-confidence symbols: an alternative letter (single swap) scores almost as well
  const bestKey = list[0].key.slice();
  const b0 = list[0].score;
  const uncertain = [];
  for (const i of present) {
    if (fixed[i] >= 0) continue;
    for (let j = 0; j < K; j++) {
      if (j === i || fixed[j] >= 0) continue;
      if (excl && (excl[i * K + bestKey[j]] || excl[j * K + bestKey[i]])) continue;
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      const sc = scorer.score(bestKey);
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      if (sc >= b0 - 1.0) { uncertain.push(i); break; }
    }
  }
  const close = list.filter(c => c.score >= list[0].score - 2).length;
  const gap = list.length > 1 ? list[0].score - list[1].score : 99;
  let inDict = 0, all = 0;
  for (const t of tokens) {
    const L = t.length; all += L;
    for (let i = 0; i < L; i++) scratch[i] = list[0].key[t[i]];
    if (model.lookup(scratch, L) !== -2) inDict += L;
  }
  return {
    candidates: list.slice(0, maxC), best: list[0], uncertain, warnings, mode: 'words',
    quadPerWindow: quadScore(list[0].key) / Math.max(1, n - 3), ambiguous: close > 1, closeCount: close,
    wordCoverage: all ? inDict / all : 0, lmPerWord: list[0].score / Math.max(1, tokens.length),
    evalScores: opts.evalKeys ? opts.evalKeys.map(k => scorer.score(k)) : undefined,
    gap, segmentCoverage: null, letters: n, complete,
    clueConflicts,
  };
}

function* solveNoSpaceSteps(model, cipher, opts) {
  const K = model.K;
  const n = cipher.length;
  const S = Math.max(0, ...cipher) + 1;
  if (S > K) throw new Error(`${S} distinct symbols do not fit the ${K}-letter ${model.name} alphabet.`);
  const { fixed, excl, clueConflicts } = constraintsOf(model, opts);
  const fixedObj = {};
  for (let s = 0; s < K; s++) if (fixed[s] >= 0) fixedObj[s] = fixed[s];
  const exclObj = {};
  if (excl) for (let s = 0; s < K; s++) { const ls = []; for (let l = 0; l < K; l++) if (excl[s * K + l]) ls.push(l); if (ls.length) exclObj[s] = ls; }
  const maxC = opts.maxCandidates || 12;
  const it = solveNoSpace(model, opts.ngram, cipher, { fixed: fixedObj, exclude: exclObj, cribs: opts.cribs || [], evals: opts.evals, extraKeys: opts.extraKeys, deadline: opts.deadline });
  let st;
  while (!(st = it.next()).done) yield { done: false, progress: st.value.progress, candidates: (st.value.candidates || []).map(c => ({ key: Array.from(c.key), score: c.score })) };
  const res = st.value;
  let list = res.candidates.map(c => ({ key: Array.from(c.key), score: c.score }));
  const warnings = res.warnings.length ? [`${res.warnings.length} crib(s) do not fit the ciphertext.`] : [];
  if (opts.cribs && opts.cribs.length) {
    const full = list.filter(c => res.cribsOk(c.key));
    if (full.length) list = full; else warnings.push('No solution containing every crib was found.');
  }
  const counts = new Int32Array(K);
  for (const c of cipher) counts[c]++;
  const present = [];
  for (let i = 0; i < K; i++) if (counts[i]) present.push(i);
  const bestKey = list[0].key.slice();
  const b0 = res.combined(bestKey);
  const uncertain = [];
  for (const i of present) {
    if (fixed[i] >= 0) continue;
    for (let j = 0; j < K; j++) {
      if (j === i || fixed[j] >= 0) continue;
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      const sc = res.combined(bestKey);
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      if (sc >= b0 - 1.0) { uncertain.push(i); break; }
    }
  }
  const gap = list.length > 1 ? list[0].score - list[1].score : 99;
  const seq = Uint8Array.from(cipher, c => list[0].key[c]);
  return {
    candidates: list.slice(0, maxC), best: list[0], uncertain, warnings, mode: 'nospace',
    quadPerWindow: modelFitness(model, seq), ambiguous: false, closeCount: list.filter(c => c.score >= list[0].score - 2).length,
    wordCoverage: null, lmPerWord: null, evalScores: opts.evalKeys ? opts.evalKeys.map(k => res.combined(k)) : undefined,
    gap, segmentCoverage: segmentationCoverageOf(model, seq), letters: n, complete: false,
    clueConflicts,
  };
}

function segmentationCoverageOf(model, seq) {
  const n = seq.length;
  const best = new Float64Array(n + 1).fill(-Infinity), cov = new Float64Array(n + 1);
  best[0] = 0;
  for (let i = 1; i <= n; i++) for (let j = Math.max(0, i - 14); j < i; j++) {
    if (best[j] === -Infinity) continue;
    const L = i - j, jj = model.lookup(seq.subarray(j, i), L);
    const known = jj >= 0 || jj === -1;
    const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * L;
    if (best[j] + lp > best[i]) { best[i] = best[j] + lp; cov[i] = cov[j] + (known && L >= 2 ? L : 0); }
  }
  return n ? cov[n] / n : 0;
}

// ---------------------------------------------------------------------------
// Older engine (quadgram annealing + dictionary beam), used for texts without
// spaces when the letter n-gram pack is not loaded.
const OOV_BASE = -9;
const OOV_PER = 0.6;
const QUAD_W = 0.05; // letter n-gram tie-break in the sentence score
const CRIB_BONUS = 40;
const ALPHA_EXTRA = 0.3;

function makeRng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}

function shuffled(K, rng) {
  const k = Array.from({ length: K }, (_, i) => i);
  for (let i = K - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [k[i], k[j]] = [k[j], k[i]]; }
  return k;
}

// Per-model back-off weights: alpha(w1) = log10 of the probability mass left
// for unseen continuations of w1 (small for very common words like "the").
function backoffWeights(model) {
  return model.alpha;
}

function* legacySolveSteps(model, cipher, tokens, opts = {}) {
  const K = model.K;
  const K2 = K * K, K3 = K2 * K;
  const Q = model.quad;
  const n = cipher.length;
  const S = Math.max(0, ...cipher) + 1;
  if (S > K) throw new Error(`${S} distinct symbols do not fit the ${K}-letter ${model.name} alphabet.`);
  const rng = makeRng(0x9e3779b1 ^ n ^ (K << 8));
  const counts = new Int32Array(K);
  for (const c of cipher) counts[c]++;
  const present = [];
  for (let i = 0; i < K; i++) if (counts[i]) present.push(i);
  const alpha = backoffWeights(model);

  // ---- constraints ----
  const fixed = new Int16Array(K).fill(-1);
  const excl = new Uint8Array(K * K);
  const fixedList = [];
  let active = false;
  const usedPlain = new Uint8Array(K);
  const clueConflicts = [];
  for (const [c, p] of Object.entries(opts.fixed || {})) {
    const ci = Number(c);
    if (!(ci >= 0 && ci < K && p >= 0 && p < K)) continue;
    if (fixed[ci] >= 0 && fixed[ci] !== p) { clueConflicts.push({ c: ci, p, why: 'symbol already fixed' }); continue; }
    if (usedPlain[p] && fixed[ci] !== p) { clueConflicts.push({ c: ci, p, why: 'letter already used' }); continue; }
    fixed[ci] = p; usedPlain[p] = 1; fixedList.push(ci); active = true;
  }
  for (const [c, ps] of Object.entries(opts.exclude || {})) for (const p of ps) { excl[Number(c) * K + p] = 1; active = true; }
  const valid = (key) => {
    if (!active) return true;
    for (let c = 0; c < K; c++) { if (fixed[c] >= 0 && key[c] !== fixed[c]) return false; if (excl[c * K + key[c]]) return false; }
    return true;
  };
  const repair = (key) => {
    if (!active) return key;
    for (const c of fixedList) if (key[c] !== fixed[c]) { const j = key.indexOf(fixed[c]); key[j] = key[c]; key[c] = fixed[c]; }
    for (let t = 0; t < 3000; t++) {
      let bad = -1;
      for (let c = 0; c < K; c++) if (excl[c * K + key[c]]) { bad = c; break; }
      if (bad < 0) break;
      const j = Math.floor(rng() * K);
      if (j === bad || fixed[j] >= 0 || excl[bad * K + key[j]] || excl[j * K + key[bad]]) continue;
      [key[bad], key[j]] = [key[j], key[bad]];
    }
    return key;
  };
  const fitWord = (key, c, w) => {
    for (let i = 0; i < c.length; i++) {
      const want = w[i];
      if (key[c[i]] === want) continue;
      const j = key.indexOf(want);
      key[j] = key[c[i]]; key[c[i]] = want;
    }
  };

  const quadScore = (key) => {
    if (n < 4) return 0;
    let a = key[cipher[0]], b = key[cipher[1]], c = key[cipher[2]], s = 0;
    for (let i = 3; i < n; i++) { const d = key[cipher[i]]; s += Q[a * K3 + b * K2 + c * K + d]; a = b; b = c; c = d; }
    return s;
  };

  // ---- words ----
  let words = null;
  const scratch = new Uint8Array(64);
  if (tokens) {
    const uniq = new Map();
    for (const t of tokens) {
      const k = t.join(',');
      const e = uniq.get(k);
      if (e) e.count++; else uniq.set(k, { c: t, count: 1, cands: model.byPattern(patternOf(t)) });
    }
    words = [...uniq.values()];
  }
  const oov = (L) => OOV_BASE - OOV_PER * L;
  // Unigram word score (used by the search and the annealer).
  const wordScore = (c, key) => {
    const L = c.length;
    for (let i = 0; i < L; i++) scratch[i] = key[c[i]];
    const j = model.lookup(scratch, L);
    return j >= 0 ? model.vlp[j] : j === -1 ? model.recogLp : oov(L);
  };
  // Sentence score with word bigrams (ranking of complete solutions).
  const sentenceScore = (key) => {
    let s = 0, prev = -1;
    for (const t of tokens) {
      const L = t.length;
      for (let i = 0; i < L; i++) scratch[i] = key[t[i]];
      const j = model.lookup(scratch, L);
      if (j >= 0) {
        let lp;
        if (prev >= 0) {
          const b = model.bigramLp(prev, j);
          if (!Number.isNaN(b)) lp = b;
          else lp = model.vlp[j] + alpha[prev]; // unseen pair: back off
        }
        else lp = model.vlp[j];
        s += lp; prev = j;
      } else { s += j === -1 ? model.recogLp : oov(L); prev = -1; }
    }
    return s + QUAD_W * quadScore(key);
  };

  // ---- cribs ----
  const cribs = [];
  const cribErrors = [];
  for (const cw of opts.cribs || []) {
    const pat = patternOf(cw);
    const seen = new Set();
    const pl = [];
    const consider = (arr) => {
      if (patternOf(arr) !== pat) return;
      for (let i = 0; i < arr.length; i++) {
        if (fixed[arr[i]] >= 0 && fixed[arr[i]] !== cw[i]) return;
        if (excl[arr[i] * K + cw[i]]) return;
      }
      const sig = arr.join(',');
      if (!seen.has(sig)) { seen.add(sig); pl.push(Array.from(arr)); }
    };
    if (tokens) for (const t of tokens) { if (t.length === cw.length) consider(t); }
    else for (let i = 0; i + cw.length <= n; i++) consider(cipher.slice(i, i + cw.length));
    if (pl.length) cribs.push({ w: cw, placements: pl });
    else cribErrors.push(cw);
  }
  const cribsOk = (key) => {
    let m = 0;
    for (const cr of cribs) if (cr.placements.some(p => p.every((c, i) => key[c] === cr.w[i]))) m++;
    return m;
  };

  const annealScore = words
    ? (key) => { let s = 0; for (const w of words) s += w.count * wordScore(w.c, key); return s + 0.3 * quadScore(key) + (cribs.length ? CRIB_BONUS * cribsOk(key) : 0); }
    : (key) => quadScore(key) + (cribs.length ? CRIB_BONUS * cribsOk(key) : 0);

  // Dictionary entries of a cipher word's pattern that differ from its current
  // decode in 1..maxMis positions (scans at most `scan` entries, most frequent first).
  const near = (w, key, maxMis, limit, scan = 4000) => {
    const out = [];
    const end = Math.min(w.cands.length, scan);
    for (let k = 0; k < end && out.length < limit; k++) {
      const cw = w.cands[k].w;
      let mis = 0;
      for (let i = 0; i < cw.length && mis <= maxMis; i++) if (cw[i] !== key[w.c[i]]) mis++;
      if (mis > 0 && mis <= maxMis) out.push(w.cands[k]);
    }
    return out;
  };

  const anneal = (start, steps, T0, T1, scoreFn = annealScore) => {
    let key = repair(start.slice());
    let cur = scoreFn(key), best = cur, bestKey = key.slice();
    const backup = new Array(K);
    for (let st = 0; st < steps; st++) {
      const T = T0 * Math.pow(T1 / T0, st / steps);
      for (let i = 0; i < K; i++) backup[i] = key[i];
      const r0 = rng();
      if (cribs.length && r0 < 0.06) {
        const cr = cribs[Math.floor(rng() * cribs.length)];
        fitWord(key, cr.placements[Math.floor(rng() * cr.placements.length)], cr.w);
      } else if (words && r0 < 0.36) {
        let w = words[Math.floor(rng() * words.length)];
        if (wordScore(w.c, key) > OOV_BASE && rng() < 0.7) w = words[Math.floor(rng() * words.length)];
        if (!w.cands.length) continue;
        let pick = null;
        if (rng() < 0.6) { const nn = near(w, key, 2, 32, 500); if (nn.length) pick = nn[Math.floor(rng() * nn.length)]; }
        if (!pick) { const r = rng(); pick = w.cands[Math.floor(r * r * r * Math.min(w.cands.length, 20000))]; }
        fitWord(key, w.c, pick.w);
      } else {
        const i = present[Math.floor(rng() * present.length)];
        let j = Math.floor(rng() * K);
        if (j === i) j = (j + 1) % K;
        if (fixed[i] >= 0 || fixed[j] >= 0) continue;
        [key[i], key[j]] = [key[j], key[i]];
      }
      if (active && !valid(key)) { for (let i = 0; i < K; i++) key[i] = backup[i]; continue; }
      const s = scoreFn(key);
      const d = s - cur;
      if (d >= 0 || rng() < Math.exp(d / T)) { cur = s; if (s > best) { best = s; bestKey = key.slice(); } }
      else for (let i = 0; i < K; i++) key[i] = backup[i];
    }
    key = bestKey.slice(); cur = best;
    const tryFit = (c, w) => {
      for (let i = 0; i < K; i++) backup[i] = key[i];
      fitWord(key, c, w);
      if (!active || valid(key)) { const s = scoreFn(key); if (s > cur + 1e-9) { cur = s; return true; } }
      for (let i = 0; i < K; i++) key[i] = backup[i];
      return false;
    };
    let improved = true, rounds = 0;
    while (improved && rounds++ < 8) {
      improved = false;
      for (const i of present) {
        if (fixed[i] >= 0) continue;
        for (let j = 0; j < K; j++) {
          if (j === i || fixed[j] >= 0) continue;
          [key[i], key[j]] = [key[j], key[i]];
          if (!active || valid(key)) { const s = scoreFn(key); if (s > cur + 1e-9) { cur = s; improved = true; continue; } }
          [key[i], key[j]] = [key[j], key[i]];
        }
      }
      if (words) for (const w of words) {
        if (wordScore(w.c, key) > OOV_BASE) continue;
        for (const cand of near(w, key, 2, 300, 2500)) if (tryFit(w.c, cand.w)) improved = true;
      }
      for (const cr of cribs) {
        if (cr.placements.some(p => p.every((c, i) => key[c] === cr.w[i]))) continue;
        for (const p of cr.placements) if (tryFit(p, cr.w)) improved = true;
      }
    }
    return { key, score: cur };
  };

  const freqSeed = () => {
    const ci = Array.from({ length: K }, (_, i) => i).sort((a, b) => counts[b] - counts[a] || a - b);
    const pi = Array.from({ length: K }, (_, i) => i).sort((a, b) => model.freq[b] - model.freq[a] || a - b);
    const key = new Array(K);
    for (let r = 0; r < K; r++) key[ci[r]] = pi[r];
    return key;
  };
  const fillKey = (map, inv) => {
    const ci = Array.from({ length: K }, (_, i) => i).sort((a, b) => counts[b] - counts[a] || a - b);
    const pi = Array.from({ length: K }, (_, i) => i).sort((a, b) => model.freq[b] - model.freq[a] || a - b);
    const key = Array.from(map);
    const used = new Uint8Array(K);
    for (const v of key) if (v >= 0) used[v] = 1;
    let e = 0;
    for (const c of ci) { if (key[c] >= 0) continue; while (used[pi[e]]) e++; key[c] = pi[e]; used[pi[e]] = 1; }
    return key;
  };

  // ---- dictionary search over word assignments (wide beam) ----
  // Deferred readings help English (long rare words fall off the per-word cap)
  // but crowd the beam for the inflection-rich Polish vocabulary (measured on
  // the everyday test sets), so they are used for the English pack only.
  const MAX_DEFERRED = model.id === 'en' ? 1 : 0;
  const dictionarySearch = function* (BEAM, CHILD, maxSkips) {
    const order = [];
    const rem = words.slice();
    const covered = new Uint8Array(K);
    for (const c of fixedList) covered[c] = 1;
    while (rem.length) {
      let bi = 0, bv = -Infinity;
      for (let i = 0; i < rem.length; i++) {
        const d = new Set(rem[i].c);
        let cov = 0;
        for (const c of d) if (covered[c]) cov++;
        const v = 3 * cov + 0.3 * (d.size - cov) - Math.log10(rem[i].cands.length + 1) + 0.01 * rem[i].c.length;
        if (v > bv) { bv = v; bi = i; }
      }
      const w = rem.splice(bi, 1)[0];
      for (const c of w.c) covered[c] = 1;
      order.push(w);
    }
    const m0 = new Int16Array(K).fill(-1), v0 = new Int16Array(K).fill(-1);
    for (const c of fixedList) { m0[c] = fixed[c]; v0[fixed[c]] = c; }
    let beam = [{ map: m0, inv: v0, s: 0, skips: 0 }];
    for (let depth = 0; depth < order.length; depth++) {
      const w = order[depth];
      yield { done: false, progress: 0.3 * depth / order.length, candidates: [] };
      const L = w.c.length;
      const skipPen = w.count * Math.max(oov(L), -14);
      const next = [];
      for (const st of beam) {
        if (st.skips < maxSkips) next.push({ map: st.map, inv: st.inv, s: st.s + skipPen, skips: st.skips + 1, deferred: st.deferred || 0 });
        let made = 0, lastLp = 0, more = false;
        const cands = w.cands;
        for (let ci = 0; ci < cands.length; ci++) {
          if (made >= CHILD) { more = true; break; }
          const cw = cands[ci].w;
          let ok = true;
          for (let i = 0; i < L; i++) {
            const m = st.map[w.c[i]];
            if (m >= 0) { if (m !== cw[i]) { ok = false; break; } }
            else if (st.inv[cw[i]] >= 0 || excl[w.c[i] * K + cw[i]]) { ok = false; break; }
          }
          if (!ok) continue;
          made++;
          lastLp = cands[ci].lp;
          next.push({ map: st.map, inv: st.inv, s: st.s + w.count * cands[ci].lp, skips: st.skips, deferred: st.deferred || 0, c: w.c, p: cw });
        }
        // More readings exist below the cap: keep a "deferred" state scored
        // with the best reading it could still have, resolved by complete().
        if (more && (st.deferred || 0) < MAX_DEFERRED) next.push({ map: st.map, inv: st.inv, s: st.s + w.count * (lastLp - 0.05), skips: st.skips, deferred: (st.deferred || 0) + 1 });
      }
      next.sort((a, b) => b.s - a.s);
      beam = next.slice(0, BEAM).map(e => {
        if (!e.p) return e;
        const map = e.map.slice(), inv = e.inv.slice();
        for (let i = 0; i < e.c.length; i++) { map[e.c[i]] = e.p[i]; inv[e.p[i]] = e.c[i]; }
        return { map, inv, s: e.s, skips: e.skips, deferred: e.deferred || 0 };
      });
    }
    return beam;
  };

  // Complete a partial mapping: letters left open by unknown words are chosen
  // by a short constrained local search on the sentence score.
  const fillCache = new Map();
  const complete = (st) => {
    // First give each word left unknown by the beam its best dictionary
    // reading that agrees with the letters fixed by the other words (the beam
    // caps the readings it tries per word, long words can fall off the end).
    let map = st.map, inv = st.inv;
    if (present.some(c => map[c] < 0)) {
      map = map.slice(); inv = inv.slice();
      for (let wi = 0; wi < words.length; wi++) {
        const w = words[wi];
        if (w.c.every(c => map[c] >= 0)) continue;
        let used = '';
        for (let x = 0; x < K; x++) used += inv[x] >= 0 && !w.c.includes(inv[x]) ? '1' : '0';
        const ck = wi + '|' + w.c.map(c => map[c]).join(',') + '|' + used;
        let bestW = fillCache.get(ck);
        if (bestW !== undefined) {
          if (bestW) for (let i = 0; i < bestW.length; i++) { map[w.c[i]] = bestW[i]; inv[bestW[i]] = w.c[i]; }
          continue;
        }
        bestW = null;
        let bestLp = -Infinity, seen = 0;
        for (const cand of w.cands) {
          if (cand.lp <= bestLp) break; // sorted by frequency: first consistent one wins
          const cw = cand.w;
          let ok = true;
          const tmp = new Map();
          for (let i = 0; i < cw.length && ok; i++) {
            const c = w.c[i], m = map[c];
            if (m >= 0) { if (m !== cw[i]) ok = false; }
            else if ((inv[cw[i]] >= 0 && inv[cw[i]] !== c) || excl[c * K + cw[i]] || (tmp.has(cw[i]) && tmp.get(cw[i]) !== c)) ok = false;
            else tmp.set(cw[i], c);
          }
          if (ok) { bestW = cw; bestLp = cand.lp; }
          if (++seen > 30000) break;
        }
        if (fillCache.size < 50000) fillCache.set(ck, bestW);
        if (bestW) for (let i = 0; i < bestW.length; i++) { map[w.c[i]] = bestW[i]; inv[bestW[i]] = w.c[i]; }
      }
    }
    let key = fillKey(map, inv);
    const open = present.filter(c => st.map[c] < 0 && fixed[c] < 0);
    if (!open.length) return key;
    let cur = sentenceScore(key);
    for (let round = 0; round < 3; round++) {
      let improved = false;
      for (const i of open) for (let j = 0; j < K; j++) {
        if (j === i || fixed[j] >= 0 || (st.map[j] >= 0 && counts[j])) continue;
        [key[i], key[j]] = [key[j], key[i]];
        const s = (!active || valid(key)) ? sentenceScore(key) : -Infinity;
        if (s > cur + 1e-9) { cur = s; improved = true; } else [key[i], key[j]] = [key[j], key[i]];
      }
      if (!improved) break;
    }
    return key;
  };

  const pool = new Map();
  const sigOf = (key) => present.map(c => key[c]).join(',');
  const add = (key, from) => {
    const sig = sigOf(key);
    if (pool.has(sig)) return;
    pool.set(sig, { key: key.slice(), score: words ? sentenceScore(key) + (cribs.length ? CRIB_BONUS * cribsOk(key) : 0) : annealScore(key), from });
  };
  const ranked = () => [...pool.values()].sort((a, b) => b.score - a.score);
  const maxC = opts.maxCandidates || 12;

  if (words) {
    const short = n <= 120;
    const uniqueN = words.length;
    const maxSkips = Math.min(3, Math.floor(uniqueN / 4) + (uniqueN >= 3 ? 1 : 0));
    // Cribs: every pattern-compatible placement is tried as a hard constraint
    // (its letters fixed for that run) and the results are merged.
    const placementRuns = [];
    if (cribs.length) {
      const combos = [[]];
      for (const cr of cribs) {
        const next = [];
        for (const base of combos) for (const pl of cr.placements) { next.push([...base, { pl, w: cr.w }]); if (next.length >= 8) break; }
        combos.length = 0; combos.push(...next.slice(0, 8));
      }
      placementRuns.push(...combos);
    } else placementRuns.push([]);
    const BEAM = short ? 2500 : 800, CHILD = short ? 250 : 120;
    for (const combo of placementRuns) {
      const saved = fixed.slice(), savedList = fixedList.slice(), savedUsed = usedPlain.slice(), savedActive = active;
      let ok = true;
      for (const { pl, w } of combo) for (let i = 0; i < pl.length && ok; i++) {
        const c = pl[i], p = w[i];
        if (fixed[c] === p) continue;
        if (fixed[c] >= 0 || usedPlain[p]) { ok = false; break; }
        fixed[c] = p; usedPlain[p] = 1; fixedList.push(c); active = true;
      }
      if (ok) {
        const beam = yield* dictionarySearch(BEAM, CHILD, maxSkips);
        const tops = beam.slice(0, short ? 300 : 80);
        for (const st of tops) add(complete(st), 'dictionary');
      }
      fixed.set(saved); fixedList.length = 0; fixedList.push(...savedList); usedPlain.set(savedUsed); active = savedActive;
    }
    yield { done: false, progress: 0.3, candidates: [] };
    yield { done: false, progress: 0.5, candidates: ranked().slice(0, maxC) };
    // Annealing seeded from the best dictionary solutions, plus a few fresh
    // starts; their results join the same ranking.
    const R = Math.max(1, Math.floor(Number(opts.restarts) || 0) || (short ? 6 : n < 300 ? 10 : 8));
    const seeds = [...ranked().slice(0, 3).map(c => c.key), freqSeed()];
    for (let r = 0; r < R; r++) {
      const res = anneal(r < seeds.length ? seeds[r] : shuffled(K, rng), short ? 3000 : 5000, 2.5, 0.05);
      add(res.key, 'anneal');
      yield { done: false, progress: 0.5 + 0.5 * (r + 1) / R, candidates: ranked().slice(0, maxC) };
    }
  } else {
    const hasExtra = (opts.extraKeys || []).length > 0;
    const R = Math.max(1, Math.floor(Number(opts.restarts) || 0) || (hasExtra ? 6 : n < 120 ? 30 : n < 250 ? 20 : 12));
    for (const k of opts.extraKeys || []) if (k && k.length === K) { const kk = repair(k.slice()); const sig = sigOf(kk); if (!pool.has(sig)) pool.set(sig, { key: kk, score: annealScore(kk) + 1e6 }); }
    const seeds = [freqSeed()];
    let best = -Infinity, hits = 0;
    for (let r = 0; r < R; r++) {
      const res = anneal(r < seeds.length ? seeds[r] : shuffled(K, rng), 9000, 6, 0.1);
      const sig = sigOf(res.key);
      if (!pool.has(sig)) pool.set(sig, { key: res.key, score: res.score });
      if (res.score > best + 1e-9) { best = res.score; hits = 1; } else if (res.score > best - 1e-9) hits++;
      yield { done: false, progress: 0.8 * (r + 1) / R, candidates: ranked().slice(0, maxC) };
      if (hits >= 3 && r >= 3) break;
    }
    if (n <= 160) {
      // dictionary segmentation refinement (rare letters need whole words)
      const seq = new Uint8Array(n);
      const bs = new Float64Array(n + 1);
      const segScore = (key) => {
        for (let i = 0; i < n; i++) seq[i] = key[cipher[i]];
        bs.fill(-Infinity); bs[0] = 0;
        for (let i = 1; i <= n; i++) {
          let bi = -Infinity;
          for (let j = Math.max(0, i - 12); j < i; j++) {
            const bj = bs[j];
            if (bj === -Infinity) continue;
            const L = i - j;
            const jj = model.lookup(seq.subarray(j, i), L);
            const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * L;
            if (bj + lp > bi) bi = bj + lp;
          }
          bs[i] = bi;
        }
        return bs[n] + 0.3 * quadScore(key) + (cribs.length ? CRIB_BONUS * cribsOk(key) : 0);
      };
      const tops = ranked().slice(0, hasExtra ? 6 : 4);
      pool.clear();
      for (const t of tops) {
        const res = anneal(t.key, n < 80 ? 2000 : 1200, 2, 0.05, segScore);
        const sig = sigOf(res.key);
        if (!pool.has(sig)) pool.set(sig, { key: res.key, score: res.score });
        yield { done: false, progress: 0.95, candidates: ranked().slice(0, maxC) };
      }
    }
  }

  // Keys proposed by another solver (the built-in English engine) join the
  // same ranking, completed with any free letters.
  if (words) for (const k of opts.extraKeys || []) {
    if (!k || k.length !== K) continue;
    add(repair(k.slice()), 'extra');
  }
  if (!words) for (const v of pool.values()) if (v.score > 5e5) v.score -= 1e6;
  if (words) {
    // Final polish of the leading readings under the sentence score: single
    // letter swaps (fixes a lone wrong letter such as "s" for "w").
    for (const c of ranked().slice(0, 20)) {
      const key = c.key.slice();
      let cur = sentenceScore(key);
      for (let round = 0; round < 3; round++) {
        let improved = false;
        for (const i of present) {
          if (fixed[i] >= 0) continue;
          for (let j = 0; j < K; j++) {
            if (j === i || fixed[j] >= 0) continue;
            [key[i], key[j]] = [key[j], key[i]];
            const sc = (!active || valid(key)) ? sentenceScore(key) : -Infinity;
            if (sc > cur + 1e-9) { cur = sc; improved = true; } else [key[i], key[j]] = [key[j], key[i]];
          }
        }
        if (!improved) break;
      }
      add(key, 'polish');
    }
  }
  // Ranking is the language-model score alone, so adding a correct clue can
  // only remove competitors and never lowers the true reading.
  let list = ranked();
  const warnings = cribErrors.length ? [`${cribErrors.length} crib(s) do not fit the ciphertext.`] : [];
  if (cribs.length) {
    const full = list.filter(c => cribsOk(c.key) === cribs.length);
    if (full.length) list = full; else warnings.push('No solution containing every crib was found.');
  }
  // low-confidence symbols: an alternative letter (single swap) scores almost as well
  const scoreFinal = words ? sentenceScore : annealScore;
  const bestKey = list[0].key.slice();
  const b0 = scoreFinal(bestKey);
  const uncertain = [];
  for (const i of present) {
    if (fixed[i] >= 0) continue;
    for (let j = 0; j < K; j++) {
      if (j === i || fixed[j] >= 0) continue;
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      const s = (!active || valid(bestKey)) ? scoreFinal(bestKey) : -Infinity;
      [bestKey[i], bestKey[j]] = [bestKey[j], bestKey[i]];
      if (s >= b0 - 1.0) { uncertain.push(i); break; }
    }
  }
  // Confidence: score gap to the best different reading, dictionary coverage
  // (words: letters in known words; no spaces: letters covered by the best
  // dictionary segmentation), and length.
  const close = list.filter(c => c.score >= list[0].score - 2).length;
  const gap = list.length > 1 ? list[0].score - list[1].score : 99;
  const segCov = words ? null : segmentationCoverage(list[0].key);
  const perWindow = quadScore(list[0].key) / Math.max(1, n - 3);
  const wordStats = words ? coverageOf(list[0].key) : null;
  return {
    candidates: list.slice(0, maxC), best: list[0], uncertain, warnings, mode: words ? 'words' : 'nospace',
    quadPerWindow: perWindow, ambiguous: words ? close > 1 : false, closeCount: close,
    wordCoverage: wordStats ? wordStats.cov : null, lmPerWord: wordStats ? list[0].score / Math.max(1, tokens.length) : null,
    evalScores: opts.evalKeys ? opts.evalKeys.map(k => scoreFinal(k)) : undefined,
    gap, segmentCoverage: segCov, letters: n,
    clueConflicts: clueConflicts.map(x => ({ symbol: x.c, letter: x.p, why: x.why })),
  };

  function segmentationCoverage(key) {
    const seq = Uint8Array.from(cipher, c => key[c]);
    const best = new Float64Array(n + 1).fill(-Infinity), cov = new Float64Array(n + 1);
    best[0] = 0;
    for (let i = 1; i <= n; i++) for (let j = Math.max(0, i - 14); j < i; j++) {
      if (best[j] === -Infinity) continue;
      const L = i - j, jj = model.lookup(seq.subarray(j, i), L);
      const known = jj >= 0 || jj === -1;
      const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * L;
      if (best[j] + lp > best[i]) { best[i] = best[j] + lp; cov[i] = cov[j] + (known && L >= 2 ? L : 0); }
    }
    return n ? cov[n] / n : 0;
  }

  function coverageOf(key) {
    let inDict = 0, all = 0;
    for (const t of tokens) {
      const L = t.length;
      all += L;
      for (let i = 0; i < L; i++) scratch[i] = key[t[i]];
      if (model.lookup(scratch, L) !== -2) inDict += L;
    }
    return { cov: all ? inDict / all : 0 };
  }
}

// Mean quadgram log10 probability per window for a letter-index sequence.
export function modelFitness(model, seq) {
  const K = model.K, K2 = K * K, K3 = K2 * K, Q = model.quad;
  if (seq.length < 4) return -9;
  let s = 0;
  for (let i = 3; i < seq.length; i++) s += Q[seq[i - 3] * K3 + seq[i - 2] * K2 + seq[i - 1] * K + seq[i]];
  return s / (seq.length - 3);
}

// Dictionary coverage: share of letters that sit in known word forms.
export function modelCoverage(model, wordsArr) {
  let inDict = 0, all = 0;
  for (const w of wordsArr) {
    all += w.length;
    if (model.lookup(w, w.length) !== -2) inDict += w.length;
  }
  return all ? inDict / all : 0;
}

// Dictionary word segmentation for a letter-index sequence (no-space mode).
export function segmentWithModel(model, seq) {
  const L = seq.length;
  const best = new Float64Array(L + 1).fill(-Infinity);
  const back = new Int32Array(L + 1);
  const arr = Uint8Array.from(seq);
  best[0] = 0;
  for (let i = 1; i <= L; i++) {
    for (let j = Math.max(0, i - 18); j < i; j++) {
      if (best[j] === -Infinity) continue;
      const len = i - j;
      const jj = model.lookup(arr.subarray(j, i), len);
      const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * len;
      if (best[j] + lp > best[i]) { best[i] = best[j] + lp; back[i] = j; }
    }
  }
  const parts = [];
  for (let i = L; i > 0; i = back[i]) parts.unshift(Array.from(arr.subarray(back[i], i), x => model.upper[x]).join(''));
  return parts.join(' ');
}

// Quality of a complete reading under a language model, on a scale that is
// comparable across languages: share of letters inside known word forms
// (with word boundaries: the given words; without: the best dictionary
// segmentation) and the word-model log-probability per letter.
export function readingQuality(model, seq, tokens) {
  const lpOf = (arr, L) => { const j = model.lookup(arr, L); return { known: j !== -2, lp: j >= 0 ? model.vlp[j] : j === -1 ? model.recogLp : -9 - 0.6 * L }; };
  if (tokens && tokens.length) {
    let cov = 0, all = 0, lp = 0;
    for (const t of tokens) {
      const arr = Uint8Array.from(t), r = lpOf(arr, arr.length);
      all += arr.length; if (r.known) cov += arr.length; lp += r.lp;
    }
    return { coverage: all ? cov / all : 0, lmPerLetter: all ? lp / all : -9 };
  }
  const n = seq.length, arr = Uint8Array.from(seq);
  const best = new Float64Array(n + 1).fill(-Infinity), cov = new Float64Array(n + 1);
  best[0] = 0;
  for (let i = 1; i <= n; i++) for (let j = Math.max(0, i - 14); j < i; j++) {
    if (best[j] === -Infinity) continue;
    const L = i - j, jj = model.lookup(arr.subarray(j, i), L);
    const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * L;
    if (best[j] + lp > best[i]) { best[i] = best[j] + lp; cov[i] = cov[j] + ((jj !== -2) && L >= 2 ? L : 0); }
  }
  return { coverage: n ? cov[n] / n : 0, lmPerLetter: n ? best[n] / n : -9 };
}
