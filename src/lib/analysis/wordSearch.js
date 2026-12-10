// Exhaustive pattern-constrained search for cryptograms with word boundaries
// (aristocrats), over symbol ids 0..S-1 and a language model from lang/packs.js.
//
// Every distinct cipher word gets the dictionary words of its letter pattern
// (SERWER -> ABCDBC) as candidates, sorted by an upper bound of their score.
// A depth-first branch-and-bound search assigns words, most constrained first
// (fewest consistent candidates), keeping the letter mapping one-to-one and
// filtering the candidate lists of the words that share symbols with each
// assignment (forward checking). Up to `maxUnknown` words may stay unknown
// (names, slang, flags). The bound on the remaining words is admissible (it
// never underestimates), so the `topN` best readings under the sentence
// score are found exactly unless the node budget runs out (then `complete`
// is false and the best readings found so far are returned).
//
// Sentence score (log10): per token
//   dictionary word w after dictionary word v: min(log P(w|v), log P(w) + PAIR_CAP)
//     when the pair is listed, else log P(w) + backoff(v)
//   dictionary word at the start or after an unknown word: log P(w)
//   recognised-only form (Polish word-form list): RECOG_LP
//   unknown word of L letters: -9 - 0.6 L, lowered by an implausible letter
//     sequence (letter quadgram model)
// Given letters (locks, cribs) are pre-assigned, so a true clue can only
// remove competing readings.

export const OOV_BASE = -9;
export const OOV_PER = 0.6;
export const PAIR_CAP = 3;
const CHAR_W = 0.5;

export const oovScore = (L) => OOV_BASE - OOV_PER * L;

const PACK_QREF = { en: -4.1, pl: -4.45, 'pl-ascii': -4.3 };

// Exact sentence scorer for complete keys (symbol id -> letter).
export function makeSentenceScorer(model, tokens) {
  const K = model.K, K2 = K * K, K3 = K2 * K, Q = model.quad;
  const qref = PACK_QREF[model.id] ?? -4.3;
  const scratch = new Uint8Array(64);
  const charAdj = (w, L) => {
    if (L < 4) return 0;
    let s = 0;
    for (let i = 3; i < L; i++) s += Q[w[i - 3] * K3 + w[i - 2] * K2 + w[i - 1] * K + w[i]];
    const per = s / (L - 3);
    return per < qref ? CHAR_W * (per - qref) * (L - 3) : 0;
  };
  const pair = (prev, j) => {
    const b = model.bigramLp(prev, j);
    return Number.isNaN(b) ? model.vlp[j] + model.alpha[prev] : Math.min(b, model.vlp[j] + PAIR_CAP);
  };
  const tokenScores = (key, out) => {
    let s = 0, prev = -1;
    for (let t = 0; t < tokens.length; t++) {
      const tk = tokens[t], L = tk.length;
      for (let i = 0; i < L; i++) scratch[i] = key[tk[i]];
      const j = model.lookup(scratch, L);
      let v;
      if (j >= 0) { v = prev >= 0 ? pair(prev, j) : model.vlp[j]; prev = j; }
      else { v = j === -1 ? model.recogLp : oovScore(L) + charAdj(scratch, L); prev = -1; }
      if (out) out[t] = v;
      s += v;
    }
    return s;
  };
  return { score: (key) => tokenScores(key, null), tokenScores, pair, charAdj };
}

// Distinct cipher words with their candidate lists (filtered by the given
// letters and exclusions, sorted by an upper bound of their token scores).
function prepareWords(model, tokens, P) {
  const K = model.K;
  const vlp = model.vlp, maxInto = model.maxInto;
  const CAP = PAIR_CAP;
  const fixed = P.fixed;
  const excl = P.excl;
  const unkTok = oovScore;
  // ---- distinct words ----
  const sigToWord = new Map();
  const words = [];
  const tokWord = new Int32Array(tokens.length);
  tokens.forEach((t, ti) => {
    const sig = t.join(',');
    let w = sigToWord.get(sig);
    if (w === undefined) {
      w = words.length; sigToWord.set(sig, w);
      const first = new Map();
      let pat = '';
      for (const s of t) { if (!first.has(s)) first.set(s, first.size); pat += String.fromCharCode(65 + first.get(s)); }
      words.push({ c: Int32Array.from(t), L: t.length, toks: [], pat, syms: [...first.keys()] });
    }
    words[w].toks.push(ti);
    tokWord[ti] = w;
  });
  const m = words.length;
  const usedByFixed = new Int16Array(K).fill(-1);
  for (let s = 0; s < K; s++) if (fixed[s] >= 0) usedByFixed[fixed[s]] = s;

  // ---- candidates (static filter by given letters and exclusions) ----
  // With P.base (the same words prepared without these letters) the lists
  // are filtered from the base lists, already sorted.
  const base = P.base;
  for (let wi = 0; wi < m; wi++) {
    const w = words[wi];
    const L = w.L;
    if (base) {
      const bw = base.words[wi];
      let allFixed = true;
      for (const s of w.syms) if (fixed[s] < 0) { allFixed = false; break; }
      const keepIdx = [];
      if (allFixed) {
        const dec = Uint8Array.from(w.c, s => fixed[s]);
        const j = model.find(dec, L);
        if (j >= 0) { const k = bw.cid.indexOf(j); if (k >= 0) keepIdx.push(k); }
      } else {
        const n0 = bw.cid.length;
        for (let k = 0; k < n0; k++) {
          const b = k * L;
          let ok = true;
          for (let i = 0; i < L; i++) {
            const s = w.c[i], l = bw.lt[b + i];
            if (fixed[s] >= 0) { if (fixed[s] !== l) { ok = false; break; } }
            else if (usedByFixed[l] >= 0) { ok = false; break; }
          }
          if (ok) keepIdx.push(k);
        }
      }
      const n = keepIdx.length;
      w.cid = Int32Array.from(keepIdx, k => bw.cid[k]);
      w.ub = Float64Array.from(keepIdx, k => bw.ub[k]);
      w.lt = new Uint8Array(n * L);
      for (let q = 0; q < n; q++) w.lt.set(bw.lt.subarray(keepIdx[q] * L, keepIdx[q] * L + L), q * L);
      w.all = Int32Array.from({ length: n }, (_, k) => k);
    } else {
    const ids = model.patternIds(w.pat);
    const keep = [];
    for (let k = 0; k < ids.length; k++) {
      const j = ids[k];
      const b = model.off[j];
      let ok = true;
      for (let i = 0; i < L; i++) {
        const s = w.c[i], l = model.flat[b + i];
        if (fixed[s] >= 0) { if (fixed[s] !== l) { ok = false; break; } }
        else if (usedByFixed[l] >= 0 || (excl && excl[s * K + l])) { ok = false; break; }
      }
      if (ok) keep.push(j);
    }
    const n = keep.length;
    const ubArr = new Float64Array(n);
    for (let k = 0; k < n; k++) {
      const j = keep[k];
      const tokUb = Math.max(vlp[j], Math.min(maxInto[j], vlp[j] + CAP));
      let u = 0;
      for (const t of w.toks) u += t === 0 ? vlp[j] : tokUb;
      ubArr[k] = u;
    }
    const order = Array.from({ length: n }, (_, k) => k).sort((a, b) => ubArr[b] - ubArr[a] || vlp[keep[b]] - vlp[keep[a]] || keep[a] - keep[b]);
    w.cid = Int32Array.from(order, k => keep[k]);
    w.ub = Float64Array.from(order, k => ubArr[k]);
    w.lt = new Uint8Array(n * L);
    for (let k = 0; k < n; k++) w.lt.set(model.wordAt(w.cid[k]), k * L);
    w.all = Int32Array.from({ length: n }, (_, k) => k);
    }
    let unk = 0;
    for (const t of w.toks) unk += unkTok(L);
    w.unk = unk;
    w.free = !!(P.freeUnknown && P.freeUnknown.has(wi));
  }
  // words sharing symbols
  const symWords = Array.from({ length: K }, () => []);
  words.forEach((w, wi) => { for (const s of w.syms) symWords[s].push(wi); });

  return { words, tokWord, m, symWords };
}

// tokens: array of symbol-id arrays (text order). P: { K, fixed (Int16Array,
// symbol -> letter or -1), excl (Uint8Array K*K or null), maxUnknown, topN,
// budget (search steps), freeUnknown (Set of word indices whose unknown status
// is free, e.g. pinned cribs outside the dictionary) }.
// Yields { progress } now and then; returns { results, complete, steps, words }.
export function* searchReadings(model, tokens, P) {
  const K = model.K;
  const vlp = model.vlp, maxInto = model.maxInto;
  const CAP = PAIR_CAP;
  const fixed = P.fixed;
  const excl = P.excl;
  const topN = P.topN || 60;
  const budget = P.budget || 4e6;
  const unkTok = oovScore;
  const { pair } = makeSentenceScorer(model, tokens);

  const { words, tokWord, m, symWords } = prepareWords(model, tokens, P);

  // ---- state ----
  const map = new Int16Array(K).fill(-1), inv = new Int16Array(K).fill(-1);
  for (let s = 0; s < K; s++) if (fixed[s] >= 0) { map[s] = fixed[s]; inv[fixed[s]] = s; }
  const assign = new Int32Array(m).fill(-2);
  const lists = words.map(w => w.all);
  const kMax = P.maxUnknown || 0;
  let steps = 0, aborted = false, nodes = 0;
  const heap = []; // min-heap of { score, sig, map, assign }
  const inHeap = new Map();
  let T = P.initialT ?? -Infinity;
  let T0pass = T;

  const consistent = (w, x) => {
    const L = w.L, base = x * L, c = w.c, lt = w.lt;
    for (let i = 0; i < L; i++) {
      const s = c[i], l = lt[base + i], mm = map[s];
      if (mm >= 0) { if (mm !== l) return false; }
      else if (inv[l] >= 0) return false;
    }
    return true;
  };
  const heapUp = (i) => { while (i > 0) { const p = (i - 1) >> 1; if (heap[p].score <= heap[i].score) break; [heap[p], heap[i]] = [heap[i], heap[p]]; i = p; } };
  const heapDown = (i) => {
    for (;;) {
      const l = 2 * i + 1, r = l + 1;
      let s = i;
      if (l < heap.length && heap[l].score < heap[s].score) s = l;
      if (r < heap.length && heap[r].score < heap[s].score) s = r;
      if (s === i) break;
      [heap[s], heap[i]] = [heap[i], heap[s]]; i = s;
    }
  };
  const leaf = () => {
    let s = 0;
    for (let t = 0; t < tokens.length; t++) {
      const w = tokWord[t], a = assign[w];
      if (a === -1) { s += unkTok(words[w].L); continue; }
      if (t === 0) { s += vlp[a]; continue; }
      const pa = assign[tokWord[t - 1]];
      s += pa >= 0 ? pair(pa, a) : vlp[a];
    }
    if (s <= T) return;
    const sig = map.join(',');
    const prev = inHeap.get(sig);
    if (prev) {
      if (prev.score >= s) return;
      prev.score = s; prev.assign = assign.slice();
      heapify();
      return;
    }
    const e = { score: s, sig, map: map.slice(), assign: assign.slice() };
    if (heap.length < topN) { heap.push(e); heapUp(heap.length - 1); inHeap.set(sig, e); }
    else {
      inHeap.delete(heap[0].sig);
      heap[0] = e; heapDown(0); inHeap.set(sig, e);
    }
    if (heap.length >= topN) T = Math.max(T0pass, heap[0].score);
  };
  const heapify = () => { for (let i = (heap.length >> 1) - 1; i >= 0; i--) heapDown(i); if (heap.length >= topN) T = Math.max(T0pass, heap[0].score); };

  // Bound of the current node. For every unassigned word: the best
  // consistent candidate under its token terms (exact word-pair scores
  // against assigned neighbours, optimistic ones elsewhere). Fills first[]
  // (first consistent position in the word's list, -1 if none).
  const first = new Int32Array(m);
  const gainBuf = [];
  const boundInfo = { contrib: new Float64Array(m), rightUb: new Float64Array(m), unkDyn: new Float64Array(m), extra: 0 };
  const tokUbOf = (j) => Math.max(vlp[j], Math.min(maxInto[j], vlp[j] + CAP));
  const dynOf = (w, b) => {
    let d = 0;
    for (const t of w.toks) {
      if (t === 0) d += vlp[b];
      else {
        const pw = tokWord[t - 1], pa = assign[pw];
        d += pa >= 0 ? pair(pa, b) : pa === -1 ? vlp[b] : tokUbOf(b);
      }
      if (t + 1 < tokens.length) {
        const nw = tokWord[t + 1], na = assign[nw];
        if (na >= 0) d += pair(b, na);
      }
    }
    return d;
  };
  const computeBound = (nUnknown) => {
    let partial = 0;
    for (let t = 0; t < tokens.length; t++) {
      const w = tokWord[t], a = assign[w];
      if (a === -2) continue;
      if (a === -1) { partial += unkTok(words[w].L); continue; }
      if (t === 0) { partial += vlp[a]; continue; }
      const pa = assign[tokWord[t - 1]];
      if (pa === -2) continue; // counted with the unassigned left word
      partial += pa >= 0 ? pair(pa, a) : vlp[a];
    }
    let sumKnown = 0, forced = 0;
    gainBuf.length = 0;
    for (let wi = 0; wi < m; wi++) {
      if (assign[wi] !== -2) continue;
      const w = words[wi], lst = lists[wi];
      let R = 0, unkD = w.unk;
      for (const t of w.toks) if (t + 1 < tokens.length) { const na = assign[tokWord[t + 1]]; if (na >= 0) { R += tokUbOf(na); unkD += vlp[na]; } }
      boundInfo.rightUb[wi] = R; boundInfo.unkDyn[wi] = unkD;
      let f = -1, best = -Infinity;
      for (let k = 0; k < lst.length; k++) {
        const x = lst[k];
        if (w.ub[x] + R <= best) break;
        steps++;
        if (!consistent(w, x)) continue;
        if (f < 0) f = k;
        const d = dynOf(w, w.cid[x]);
        if (d > best) best = d;
      }
      first[wi] = f;
      if (f < 0) {
        sumKnown += unkD; boundInfo.contrib[wi] = unkD;
        if (!w.free) forced++;
        continue;
      }
      sumKnown += best; boundInfo.contrib[wi] = best;
      if (w.free) { if (unkD > best) { sumKnown += unkD - best; boundInfo.contrib[wi] = unkD; } continue; }
      if (unkD > best) gainBuf.push([unkD - best, wi]);
    }
    const r = kMax - nUnknown - forced;
    if (r < 0) return -Infinity;
    gainBuf.sort((a, b) => b[0] - a[0] || a[1] - b[1]);
    let extra = 0;
    for (let g = 0; g < gainBuf.length; g++) {
      if (g < r) { sumKnown += gainBuf[g][0]; boundInfo.contrib[gainBuf[g][1]] += gainBuf[g][0]; }
      else { extra = gainBuf[g][0]; break; }
    }
    boundInfo.extra = extra;
    return partial + sumKnown;
  };

  // Passes with a falling threshold: the first passes look only at readings
  // close to the root bound (good answers early), later passes widen until
  // the topN best readings are certain or the budget runs out.
  let rootBound = null;
  const deltas = P.deltas || [3, 6, 10, 16, 25, 40, Infinity];
  let passes = 0;
  for (const delta of deltas) {
    passes++;
    if (rootBound === null) rootBound = computeBound(0);
    if (rootBound === -Infinity) break;
    const Tpass = Math.max(P.initialT ?? -Infinity, rootBound - delta);
    T = heap.length >= topN ? Math.max(Tpass, heap[0].score) : Tpass;
    T0pass = Tpass;
    yield* dfsWithLocalBuffers();
    if (aborted) break;
    if (heap.length >= topN) break;
  }
  heap.sort((a, b) => b.score - a.score);
  return { results: heap, complete: !aborted, steps, words, passes, nodes, rootBound };

  // Depth-first branch and bound with a per-level buffer for newly fixed symbols.
  function* dfsWithLocalBuffers() {
    const bufs = Array.from({ length: m + 1 }, () => new Int32Array(64));
    function* go(depth, nUnknown) {
      if (aborted) return;
      steps++;
      if (steps > budget || ((steps & 0xfff) === 0 && P.deadline && Date.now() > P.deadline)) { aborted = true; return; }
      if (depth === m) { leaf(); return; }
      nodes++;
      const bound = computeBound(nUnknown);
      if (bound <= T) return;
      if ((steps & 0x7fff) < 40) yield { steps };
      let u = -1, best = Infinity;
      for (let wi = 0; wi < m; wi++) {
        if (assign[wi] !== -2) continue;
        const v = first[wi] < 0 ? -1 : (lists[wi].length - first[wi]) - 0.001 * words[wi].syms.length;
        if (v < best) { best = v; u = wi; }
      }
      const w = words[u];
      const rest = bound - boundInfo.contrib[u];
      const extra = boundInfo.extra;
      const R = boundInfo.rightUb[u];
      const unkD = boundInfo.unkDyn[u];
      const lst = lists[u];
      const nbuf = bufs[depth];
      const fu = first[u];
      let triedUnknown = false;
      // a word whose letters are all known already reads as its dictionary
      // word (if any): leaving it unknown would give the same key, scored lower
      let allMapped = true;
      for (const s of w.syms) if (map[s] < 0) { allMapped = false; break; }
      const tryUnknown = function* () {
        triedUnknown = true;
        if (!(w.free || nUnknown < kMax)) return;
        if (allMapped && fu >= 0) return;
        if (rest + unkD + extra <= T) return;
        assign[u] = -1;
        yield* go(depth + 1, w.free ? nUnknown : nUnknown + 1);
        assign[u] = -2;
      };
      if (fu >= 0) {
        for (let k = fu; k < lst.length; k++) {
          const x = lst[k];
          if (!triedUnknown && unkD > w.ub[x] + R) yield* tryUnknown();
          if (aborted) return;
          if (rest + w.ub[x] + R + extra <= T) break;
          steps++;
          if (!consistent(w, x)) continue;
          let nn = 0;
          const L = w.L, base = x * L;
          for (let i = 0; i < L; i++) {
            const s = w.c[i];
            if (map[s] < 0) { const l = w.lt[base + i]; map[s] = l; inv[l] = s; nbuf[nn++] = s; }
          }
          assign[u] = w.cid[x];
          const saved = [];
          if (nn) {
            const touched = [];
            for (let q = 0; q < nn; q++) for (const wj of symWords[nbuf[q]]) if (assign[wj] === -2 && wj !== u && !touched.includes(wj)) touched.push(wj);
            for (const wj of touched) {
              const ww = words[wj], old = lists[wj];
              const out = new Int32Array(old.length);
              let c = 0;
              for (let k2 = 0; k2 < old.length; k2++) if (consistent(ww, old[k2])) out[c++] = old[k2];
              steps += old.length >> 3;
              saved.push(wj, old);
              lists[wj] = out.subarray(0, c);
            }
          }
          yield* go(depth + 1, nUnknown);
          for (let q = 0; q < saved.length; q += 2) lists[saved[q]] = saved[q + 1];
          assign[u] = -2;
          for (let q = 0; q < nn; q++) { const s = nbuf[q]; inv[map[s]] = -1; map[s] = -1; }
          if (aborted) return;
        }
      }
      if (!triedUnknown) yield* tryUnknown();
    }
    yield* go(0, 0);
  }
}

// Beam search over the distinct words in a fixed most-constrained-first
// order (anytime answer for long texts, where the exact search cannot finish).
// All states at one depth have the same words assigned, so their partial
// scores are compared directly (tokens next to a still unassigned word are
// counted with their unigram score until the neighbour is assigned).
export function* beamReadings(model, tokens, P) {
  const K = model.K, vlp = model.vlp;
  const { pair } = makeSentenceScorer(model, tokens);
  const unkTok = oovScore;
  const { words, tokWord, m } = prepareWords(model, tokens, P);
  const BEAM = P.beam || 1500, CHILD = P.child || 150, kMax = P.maxUnknown || 0;
  const fixed = P.fixed;
  // static order: most constrained first, or text order (every new word then
  // has its left neighbour assigned, so partial scores are exact)
  const order = [];
  if (P.textOrder) {
    const seenW = new Set();
    for (let t = 0; t < tokens.length; t++) if (!seenW.has(tokWord[t])) { seenW.add(tokWord[t]); order.push(tokWord[t]); }
  } else {
    const covered = new Uint8Array(K);
    for (let s = 0; s < K; s++) if (fixed[s] >= 0) covered[s] = 1;
    const rem = words.map((_, i) => i);
    while (rem.length) {
      let bi = 0, bv = -Infinity;
      for (let i = 0; i < rem.length; i++) {
        const w = words[rem[i]];
        let cov = 0;
        for (const s of w.syms) if (covered[s]) cov++;
        const v = 3 * cov + 0.3 * (w.syms.length - cov) - Math.log10(w.cid.length + 1) + 0.01 * w.L;
        if (v > bv) { bv = v; bi = i; }
      }
      const wi = rem.splice(bi, 1)[0];
      for (const s of words[wi].syms) covered[s] = 1;
      order.push(wi);
    }
  }
  const map0 = new Int16Array(K).fill(-1), inv0 = new Int16Array(K).fill(-1);
  for (let s = 0; s < K; s++) if (fixed[s] >= 0) { map0[s] = fixed[s]; inv0[fixed[s]] = s; }
  let beam = [{ map: map0, inv: inv0, assign: new Int32Array(m).fill(-2), s: 0, nu: 0 }];
  for (let depth = 0; depth < m; depth++) {
    const wi = order[depth], w = words[wi];
    // past the time budget: the narrowest beam that still finishes
    const late = P.deadline && Date.now() > P.deadline;
    if (late && beam.length > 20) beam.length = 20;
    const delta = (st, b) => {
      let d = 0;
      for (const t of w.toks) {
        if (b < 0) d += unkTok(w.L);
        else if (t === 0) d += vlp[b];
        else {
          const pw = tokWord[t - 1];
          const pa = pw === wi ? b : st.assign[pw];
          d += pa >= 0 ? pair(pa, b) : vlp[b];
        }
        if (t + 1 < tokens.length && b >= 0) {
          const nw = tokWord[t + 1];
          if (nw !== wi) { const na = st.assign[nw]; if (na >= 0) d += pair(b, na) - vlp[na]; }
        }
      }
      return d;
    };
    const next = [];
    // few states (first words): more readings per state, so a mid-frequency
    // first word is not cut off by the per-state cap
    const childCap = Math.max(CHILD, Math.floor(4 * BEAM / beam.length));
    for (const st of beam) {
      // unknown words beyond the allowance cost extra but keep the beam alive
      next.push({ st, x: -1, s: st.s + delta(st, -1) + (w.free || st.nu < kMax ? 0 : -6) });
      let made = 0;
      const L = w.L, n = w.cid.length;
      for (let x = 0; x < n && made < childCap; x++) {
        let ok = true;
        const base = x * L;
        for (let i = 0; i < L; i++) {
          const s = w.c[i], l = w.lt[base + i], mm = st.map[s];
          if (mm >= 0) { if (mm !== l) { ok = false; break; } }
          else if (st.inv[l] >= 0) { ok = false; break; }
        }
        if (!ok) continue;
        made++;
        next.push({ st, x, s: st.s + delta(st, w.cid[x]) });
      }
      // bounded memory: the same top BEAM survive the early cut
      if (next.length > 4 * BEAM) { next.sort((a, b) => b.s - a.s); next.length = BEAM; }
    }
    next.sort((a, b) => b.s - a.s);
    beam = next.slice(0, BEAM).map(e => {
      const st = e.st;
      const map = st.map.slice(), inv = st.inv.slice(), assign = st.assign.slice();
      if (e.x >= 0) {
        const base = e.x * w.L;
        for (let i = 0; i < w.L; i++) { const s = w.c[i], l = w.lt[base + i]; map[s] = l; inv[l] = s; }
        assign[wi] = w.cid[e.x];
      } else assign[wi] = -1;
      return { map, inv, assign, s: e.s, nu: st.nu + (e.x < 0 && !w.free ? 1 : 0) };
    });
    yield { progress: (depth + 1) / m };
  }
  return { results: beam.map(st => ({ score: st.s, map: st.map, assign: st.assign })), words, tokWord };
}

// Large-neighbourhood improvement: release one word, two neighbouring words,
// or an unknown word with its neighbours, keep the letters fixed by every
// other word, and solve the released part exactly.
export function* improveReadings(model, tokens, seeds, P) {
  const K = model.K;
  const out = [];
  const prep = prepareWords(model, tokens, P);
  const { words, tokWord, m } = prep;
  const windows = [];
  const seenW = new Set();
  const addW = (set) => { const k = [...set].sort((a, b) => a - b).join(','); if (!seenW.has(k)) { seenW.add(k); windows.push([...set]); } };
  for (let wi = 0; wi < m; wi++) addW(new Set([wi]));
  if (m <= (P.lnsPairsUpTo || 12)) for (let t = 0; t + 1 < tokens.length; t++) if (tokWord[t] !== tokWord[t + 1]) addW(new Set([tokWord[t], tokWord[t + 1]]));
  let steps = 0;
  for (let si = 0; si < seeds.length; si++) {
    const seed = seeds[si];
    const extra = [];
    for (let wi = 0; wi < m; wi++) if (seed.assign[wi] === -1) {
      const set = new Set([wi]);
      for (const t of words[wi].toks) { if (t > 0) set.add(tokWord[t - 1]); if (t + 1 < tokens.length) set.add(tokWord[t + 1]); }
      extra.push([...set]);
    }
    for (const win of si === 0 ? [...extra, ...windows] : extra) {
      if (P.deadline && Date.now() > P.deadline) return { results: out, steps };
      const rel = new Set(win);
      const fixed = Int16Array.from(P.fixed);
      for (let wi = 0; wi < m; wi++) {
        if (rel.has(wi)) continue;
        for (const s of words[wi].syms) if (seed.map[s] >= 0) fixed[s] = seed.map[s];
      }
      const it = searchReadings(model, tokens, { ...P, fixed, base: prep, topN: P.lnsTopN || 8, budget: P.lnsBudget || 3e5, deltas: [Infinity] });
      let st;
      while (!(st = it.next()).done);
      steps += st.value.steps;
      for (const r of st.value.results) out.push(r);
      if (steps > (P.lnsTotal || 2e7)) return { results: out, steps };
      yield { steps };
    }
  }
  return { results: out, steps };
}

// Driver: exact search for short texts; beam + neighbourhood improvement
// when the exact search cannot finish within its budget. Returns readings
// sorted by search score (unknown words at their upper bound).
export function* solveWords(model, tokens, P) {
  const pool = new Map();
  const add = (r) => {
    const sig = r.map.join(',');
    const e = pool.get(sig);
    if (!e || e.score < r.score) pool.set(sig, { score: r.score, map: r.map, assign: r.assign });
  };
  const nWords = new Set(tokens.map(t => t.join(','))).size;
  const topN = P.topN || 60;
  let complete = false, steps = 0, st;
  // 1. beam in text order (exact partial scores with word pairs): a quick
  //    good answer and a threshold for the exact search
  {
    const wide = nWords <= 12;
    const it = beamReadings(model, tokens, { ...P, textOrder: true, beam: P.beam || (wide ? 3000 : 1500), child: P.child || (wide ? 200 : 150) });
    while (!(st = it.next()).done) yield { progress: 0.15 * st.value.progress };
    for (const r of st.value.results) add(r);
    // first readings for the screen while the search goes on
    yield { progress: 0.15, partial: [...pool.values()].sort((a, b) => b.score - a.score).slice(0, 12) };
  }
  // 2. exact branch and bound above the topN-th beam reading (with topN
  //    readings above that score, the topN best are all above it)
  if (nWords <= (P.exactWords || 8)) {
    const sorted = [...pool.values()].sort((a, b) => b.score - a.score);
    const T0 = sorted.length >= topN ? sorted[topN - 1].score : -Infinity;
    const budget = P.exactBudget || 3e6;
    const it = searchReadings(model, tokens, { ...P, budget, initialT: T0 });
    while (!(st = it.next()).done) yield { progress: 0.15 + 0.4 * Math.min(1, st.value.steps / budget) };
    steps += st.value.steps;
    for (const r of st.value.results) add(r);
    complete = st.value.complete;
  }
  // 3. otherwise: beam in most-constrained order + neighbourhood improvement
  // a clear leader from the text-order beam (no unknown word, well ahead of
  // the next reading): only the neighbourhood check of that leader is needed
  const ranked0 = [...pool.values()].sort((a, b) => b.score - a.score);
  const clear = !complete && ranked0.length > 1 && !ranked0[0].assign.some(a => a === -1) && ranked0[0].score - ranked0[1].score >= 3;
  if (clear) {
    const it2 = improveReadings(model, tokens, ranked0.slice(0, 1), { ...P, lnsPairsUpTo: 0 });
    while (!(st = it2.next()).done) yield { progress: 0.7 + 0.25 * Math.min(1, st.value.steps / (P.lnsTotal || 2e7)) };
    for (const r of st.value.results) add(r);
  } else if (!complete && !(P.deadline && Date.now() > P.deadline)) {
    const it = beamReadings(model, tokens, P);
    while (!(st = it.next()).done) yield { progress: 0.55 + 0.15 * st.value.progress };
    for (const r of st.value.results) add(r);
    const seeds = [...pool.values()].sort((a, b) => b.score - a.score).slice(0, P.lnsSeeds || 4);
    const it2 = improveReadings(model, tokens, seeds, P);
    while (!(st = it2.next()).done) yield { progress: 0.7 + 0.25 * Math.min(1, st.value.steps / (P.lnsTotal || 2e7)) };
    for (const r of st.value.results) add(r);
    // second round from the improved leaders
    const seeds2 = [...pool.values()].sort((a, b) => b.score - a.score).slice(0, 2).filter(x => !seeds.includes(x));
    if (seeds2.length) {
      const it3 = improveReadings(model, tokens, seeds2, P);
      while (!(st = it3.next()).done) yield { progress: 0.95 };
      for (const r of st.value.results) add(r);
    }
  }
  const results = [...pool.values()].sort((a, b) => b.score - a.score).slice(0, P.topN || 60);
  return { results, complete, steps };
}
