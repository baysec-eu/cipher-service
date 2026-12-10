// Substitution solver for texts without word spaces (patristocrats), over
// symbol ids 0..S-1 (S <= K) and a language pack.
//
//  1. Simulated annealing over keys, scored by letter 5-grams (conditional
//     log-probabilities with back-off to 4-grams, quantised: lower cost is
//     better), many seeded random restarts with a fixed step budget.
//  2. The best distinct keys are re-ranked by a word segmentation score
//     (dictionary words of the language pack, unigram frequencies) plus the
//     5-gram score, and each is polished by single swaps under that score.
// Everything is seeded: the same input gives the same output.

export const SEG_W = 1.0;   // weight of the segmentation score
export const NG_W = 0.6;    // weight of the 5-gram log-probability while searching
export const NG_FINAL = 0.15; // and in the final ranking (with word pairs)
const CRIB_PEN = 400;       // cost units (q) for a missing crib

function makeRng(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
}

// Word segmentation of a letter sequence: best sum of word log-probabilities.
export function segmentScore(model, seq, maxL = 14) {
  const n = seq.length;
  const best = new Float64Array(n + 1);
  best.fill(-Infinity); best[0] = 0;
  for (let i = 1; i <= n; i++) {
    let bi = -Infinity;
    const j0 = Math.max(0, i - maxL);
    for (let j = i - 1; j >= j0; j--) {
      const bj = best[j];
      if (bj === -Infinity) continue;
      const L = i - j;
      const jj = model.lookup(seq.subarray(j, i), L);
      const lp = jj >= 0 ? model.vlp[jj] : jj === -1 ? model.recogLp - 1 : -9 - 1.5 * L;
      const v = bj + lp;
      if (v > bi) bi = v;
    }
    best[i] = bi;
  }
  return best[n];
}

// Segmentation score with word pairs: per position the best few partial
// segmentations (score, last word), word-pair log-probabilities with back-off.
export function segmentPairScore(model, seq, maxL = 14, keep = 6) {
  const n = seq.length;
  const vlp = model.vlp, alpha = model.alpha;
  const states = Array.from({ length: n + 1 }, () => []);
  states[0].push([0, -1]);
  for (let j = 0; j < n; j++) {
    const cur = states[j];
    if (!cur.length) continue;
    cur.sort((a, b) => b[0] - a[0]);
    if (cur.length > keep) cur.length = keep;
    for (let L = 1; L <= maxL && j + L <= n; L++) {
      const w = model.find(seq.subarray(j, j + L), L);
      const tgt = states[j + L];
      for (const [sc, prev] of cur) {
        if (w >= 0) {
          let lp = vlp[w];
          if (prev >= 0) { const b = model.bigramLp(prev, w); lp = Number.isNaN(b) ? vlp[w] + alpha[prev] : Math.min(b, vlp[w] + 3); }
          tgt.push([sc + lp, w]);
        } else tgt.push([sc - 9 - 1.5 * L, -1]);
      }
    }
  }
  let best = -Infinity;
  for (const [sc] of states[n]) if (sc > best) best = sc;
  return best;
}

// Fast segmentation score for annealing: vocabulary words only (recognised-
// only forms count as unknown), hashes extended letter by letter.
export function makeFastSegmenter(model, n, maxL = 14) {
  const { htable, hmask, flat, off, vlp } = model;
  const best = new Float64Array(n + 1);
  const lpAt = new Float64Array(n * maxL); // lpAt[j * maxL + (L-1)]
  const unk = new Float64Array(maxL + 1);
  for (let L = 1; L <= maxL; L++) unk[L] = -9 - 1.5 * L;
  return (seq) => {
    for (let j = 0; j < n; j++) {
      let h = 2166136261;
      const lim = Math.min(maxL, n - j);
      for (let L = 1; L <= lim; L++) {
        h = Math.imul(h ^ (seq[j + L - 1] + 1), 16777619);
        let s = ((h ^ L) >>> 0) & hmask;
        let lp = unk[L];
        for (;;) {
          const w = htable[s];
          if (w < 0) break;
          const b = off[w];
          if (off[w + 1] - b === L) {
            let eq = true;
            for (let k = 0; k < L; k++) if (flat[b + k] !== seq[j + k]) { eq = false; break; }
            if (eq) { lp = vlp[w]; break; }
          }
          s = (s + 1) & hmask;
        }
        lpAt[j * maxL + L - 1] = lp;
      }
    }
    best[0] = 0;
    for (let i = 1; i <= n; i++) {
      let bi = -Infinity;
      const j0 = Math.max(0, i - maxL);
      for (let j = j0; j < i; j++) { const v = best[j] + lpAt[j * maxL + (i - j) - 1]; if (v > bi) bi = v; }
      best[i] = bi;
    }
    return best[n];
  };
}

// opts: { fixed: {symbol: letter}, exclude: {symbol: [letters]}, cribs: [[letters]],
//         evals (annealing step budget), maxCandidates, extraKeys }
export function* solveNoSpace(model, ng, cipher, opts = {}) {
  const K = model.K;
  const n = cipher.length;
  const S = Math.max(0, ...cipher) + 1;
  const rng = makeRng(0x51ed270b ^ (n * 2654435761) ^ (K << 4));
  const counts = new Int32Array(K);
  for (const c of cipher) counts[c]++;
  const present = [];
  for (let i = 0; i < S; i++) if (counts[i]) present.push(i);
  // ---- constraints ----
  const fixed = new Int16Array(K).fill(-1);
  const letterFixed = new Uint8Array(K);
  for (const [c, p] of Object.entries(opts.fixed || {})) {
    const ci = Number(c);
    if (ci >= 0 && ci < K && p >= 0 && p < K && fixed[ci] < 0 && !letterFixed[p]) { fixed[ci] = p; letterFixed[p] = 1; }
  }
  const excl = new Uint8Array(K * K);
  let hasExcl = false;
  for (const [c, ps] of Object.entries(opts.exclude || {})) for (const p of ps) { excl[Number(c) * K + p] = 1; hasExcl = true; }
  const movable = present.filter(c => fixed[c] < 0);
  const freeLetters = [];
  for (let l = 0; l < K; l++) if (!letterFixed[l]) freeLetters.push(l);
  // cribs: every pattern-compatible placement
  const cribs = [];
  const warnings = [];
  for (const cw of opts.cribs || []) {
    const L = cw.length, pl = [];
    for (let i = 0; i + L <= n; i++) {
      let ok = true;
      for (let a = 0; a < L && ok; a++) for (let b = a + 1; b < L; b++) if ((cipher[i + a] === cipher[i + b]) !== (cw[a] === cw[b])) { ok = false; break; }
      if (ok) for (let a = 0; a < L; a++) { const s = cipher[i + a]; if ((fixed[s] >= 0 && fixed[s] !== cw[a]) || excl[s * K + cw[a]]) { ok = false; break; } }
      if (ok) pl.push(i);
    }
    if (pl.length) cribs.push({ w: cw, pl }); else warnings.push(cw);
  }
  // ---- n-gram cost ----
  const dec = new Uint8Array(n);
  const K4 = K ** 4;
  const t5 = ng.t5q, get5 = ng.get5q, c4 = ng.c4q;
  const cribCost = (key) => {
    let c = 0;
    for (const cr of cribs) {
      let hit = false;
      for (const p of cr.pl) { let ok = true; for (let a = 0; a < cr.w.length; a++) if (key[cipher[p + a]] !== cr.w[a]) { ok = false; break; } if (ok) { hit = true; break; } }
      if (!hit) c += CRIB_PEN;
    }
    return c;
  };
  const cost = (key) => {
    for (let i = 0; i < n; i++) dec[i] = key[cipher[i]];
    if (n < 5) return 0;
    let idx = ((dec[0] * K + dec[1]) * K + dec[2]) * K + dec[3];
    let s = c4[idx];
    if (t5) for (let i = 4; i < n; i++) { idx = (idx % K4) * K + dec[i]; s += t5[idx]; }
    else for (let i = 4; i < n; i++) { idx = (idx % K4) * K + dec[i]; s += get5(idx); }
    return cribs.length ? s + cribCost(key) : s;
  };
  const validKey = (key) => { if (!hasExcl) return true; for (const c of present) if (excl[c * K + key[c]]) return false; return true; };
  const randomKey = () => {
    const key = new Int16Array(K).fill(-1);
    const letters = freeLetters.slice();
    for (let i = letters.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [letters[i], letters[j]] = [letters[j], letters[i]]; }
    let li = 0;
    for (let c = 0; c < K; c++) if (fixed[c] >= 0) key[c] = fixed[c];
    for (let c = 0; c < K; c++) if (fixed[c] < 0) key[c] = letters[li++];
    return key;
  };
  // owner of each letter (inverse), for swap moves
  const anneal = (start, steps, T0, T1) => {
    const key = start.slice();
    const owner = new Int16Array(K).fill(-1);
    for (let c = 0; c < K; c++) owner[key[c]] = c;
    let cur = cost(key);
    let best = cur;
    const bestKey = key.slice();
    const lnT = Math.log(T1 / T0);
    for (let st = 0; st < steps; st++) {
      const T = T0 * Math.exp(lnT * st / steps);
      const a = movable[Math.floor(rng() * movable.length)];
      const l = freeLetters[Math.floor(rng() * freeLetters.length)];
      const la = key[a];
      if (l === la) continue;
      const b = owner[l]; // symbol currently holding l (present or not)
      key[a] = l; key[b] = la;
      if (hasExcl && (excl[a * K + l] || (counts[b] && excl[b * K + la]))) { key[a] = la; key[b] = l; continue; }
      const c = cost(key);
      const d = c - cur;
      if (d <= 0 || rng() < Math.exp(-d / T)) {
        cur = c; owner[l] = a; owner[la] = b;
        if (c < best) { best = c; bestKey.set(key); }
      } else { key[a] = la; key[b] = l; }
    }
    // greedy finish: all single swaps until no improvement
    key.set(bestKey);
    for (let c = 0; c < K; c++) owner[key[c]] = c;
    cur = best;
    let improved = true;
    while (improved) {
      improved = false;
      for (const a of movable) for (const l of freeLetters) {
        const la = key[a];
        if (l === la) continue;
        const b = owner[l];
        key[a] = l; key[b] = la;
        if (hasExcl && (excl[a * K + l] || (counts[b] && excl[b * K + la]))) { key[a] = la; key[b] = l; continue; }
        const c = cost(key);
        if (c < cur) { cur = c; owner[l] = a; owner[la] = b; improved = true; }
        else { key[a] = la; key[b] = l; }
      }
    }
    return { key, cost: cur };
  };
  // ---- annealing restarts ----
  const sigOf = (key) => present.map(c => key[c]).join(',');
  const pool = new Map();
  const budget = opts.evals || 2.5e6;
  const steps = Math.round(Math.min(60000, 6000 + 500 * n));
  const TA = 120, TB = 5, HITS = 6; // temperature (cost units) and early stop after HITS equal bests
  const R = Math.max(4, Math.floor(budget / (steps * 1.3)));
  let bestCost = Infinity, hits = 0;
  for (const k of opts.extraKeys || []) if (k && k.length === K) { const kk = Int16Array.from(k); if (validKey(kk)) pool.set(sigOf(kk), { key: kk, cost: cost(kk) }); }
  for (let r = 0; r < R; r++) {
    const res = anneal(randomKey(), steps, TA, TB);
    const sig = sigOf(res.key);
    if (!pool.has(sig) && validKey(res.key)) pool.set(sig, res);
    if (res.cost < bestCost - 1e-9) { bestCost = res.cost; hits = 1; } else if (res.cost <= bestCost + 1e-9) hits++;
    if ((r & 3) === 3) yield { progress: 0.8 * (r + 1) / R, candidates: ranked(8) };
    if (hits >= HITS && r >= 12) break;
    if (opts.deadline && Date.now() > opts.deadline - 6000 && r >= 2) break;
  }
  // ---- re-rank by segmentation + 5-grams, polish ----
  const seqBuf = new Uint8Array(n);
  const fastSeg = makeFastSegmenter(model, n);
  const combined = (key) => {
    for (let i = 0; i < n; i++) seqBuf[i] = key[cipher[i]];
    return SEG_W * fastSeg(seqBuf) - NG_W * cost(key) / 20;
  };
  const tops = [...pool.values()].sort((a, b) => a.cost - b.cost).slice(0, opts.rerank || 24);
  const final = new Map();
  let done = 0;
  for (const t of tops) {
    const key = t.key.slice();
    const owner = new Int16Array(K).fill(-1);
    for (let c = 0; c < K; c++) owner[key[c]] = c;
    let cur = combined(key);
    const polish = done < (opts.polish || 10);
    for (let round = 0; polish && round < 3; round++) {
      let improved = false;
      for (const a of movable) for (const l of freeLetters) {
        const la = key[a];
        if (l === la) continue;
        const b = owner[l];
        key[a] = l; key[b] = la;
        if (hasExcl && (excl[a * K + l] || (counts[b] && excl[b * K + la]))) { key[a] = la; key[b] = l; continue; }
        const c = combined(key);
        if (c > cur + 1e-9) { cur = c; owner[l] = a; owner[la] = b; improved = true; }
        else { key[a] = la; key[b] = l; }
      }
      if (!improved) break;
    }
    done++;
    const sig = sigOf(key);
    if (!final.has(sig) || final.get(sig).score < cur) final.set(sig, { key, score: cur });
    yield { progress: 0.8 + 0.1 * done / tops.length, candidates: [] };
  }
  const patCache = new Map();
  const patternAt = (i, L) => {
    const first = new Map();
    let p = '';
    for (let k = 0; k < L; k++) { const c = cipher[i + k]; if (!first.has(c)) first.set(c, first.size); p += String.fromCharCode(65 + first.get(c)); }
    return p;
  };
  const wordsFor = (p) => {
    let l = patCache.get(p);
    if (!l) { const ids = model.patternIds(p); l = ids.subarray(0, Math.min(ids.length, 60)); patCache.set(p, l); }
    return l;
  };
  const patCacheLong = new Map();
  // ---- stage 2b: dictionary word-break beam (left to right, words of the
  // pack consistent with the letters fixed so far, word-pair scores; states
  // ending at the same position cover the same text and compete directly) ----
  const late = () => opts.deadline && Date.now() > opts.deadline;
  // a long text whose annealing runs agree on one key is solved: the slower
  // word-level stages run only for short or unsettled texts
  const settled = hits >= HITS && n >= 70;
  if (!settled && n <= (opts.wordBeamMax || 160) && opts.wordBeam !== false && !late()) {
    const res = yield* wordBreakBeam();
    for (const r of res) {
      const sig = sigOf(r);
      if (!final.has(sig)) final.set(sig, { key: r, score: combined(r) });
    }
  }
  // ---- stage 3: annealing under the combined score from the leaders, with
  // dictionary-word moves (fit a frequent word of the same letter pattern
  // onto a stretch of the ciphertext) ----
  const leaders = [...final.values()].sort((a, b) => b.score - a.score).slice(0, opts.stage3 || 6);
  const S3 = opts.stage3Steps || Math.round(1500 + 60 * n);
  let li = 0;
  for (const ld of settled ? [] : leaders) {
    if (late()) break;
    const key = ld.key.slice();
    const owner = new Int16Array(K).fill(-1);
    for (let c = 0; c < K; c++) owner[key[c]] = c;
    let cur = combined(key), best = cur;
    const bestKey = key.slice(), backup = key.slice();
    for (let st = 0; st < S3; st++) {
      const T = 1.5 * Math.pow(0.1 / 1.5, st / S3);
      backup.set(key);
      if (rng() < 0.35) {
        const L = 3 + Math.floor(rng() * Math.min(9, n - 2));
        if (L > n) continue;
        const i = Math.floor(rng() * (n - L + 1));
        const ws = wordsFor(patternAt(i, L));
        if (!ws.length) continue;
        const r0 = rng();
        const j = ws[Math.floor(r0 * r0 * ws.length)];
        const wb = model.off[j];
        let ok = true;
        for (let k = 0; k < L && ok; k++) {
          const c = cipher[i + k], want = model.flat[wb + k];
          if (key[c] === want) continue;
          if (fixed[c] >= 0 || letterFixed[want]) { ok = false; break; }
          const b = owner[want], lc = key[c];
          key[c] = want; key[b] = lc; owner[want] = c; owner[lc] = b;
        }
        if (!ok || (hasExcl && !validKey(key))) { key.set(backup); for (let c = 0; c < K; c++) owner[key[c]] = c; continue; }
      } else {
        const a = movable[Math.floor(rng() * movable.length)];
        const l = freeLetters[Math.floor(rng() * freeLetters.length)];
        const la = key[a];
        if (l === la) continue;
        const b = owner[l];
        key[a] = l; key[b] = la; owner[l] = a; owner[la] = b;
        if (hasExcl && (excl[a * K + l] || (counts[b] && excl[b * K + la]))) { key.set(backup); owner[l] = b; owner[la] = a; continue; }
      }
      const c = combined(key);
      const d = c - cur;
      if (d >= 0 || rng() < Math.exp(d / T)) { cur = c; if (c > best) { best = c; bestKey.set(key); } }
      else { key.set(backup); for (let q = 0; q < K; q++) owner[key[q]] = q; }
    }
    const sig = sigOf(bestKey);
    if (!final.has(sig) || final.get(sig).score < best) final.set(sig, { key: bestKey, score: best });
    li++;
    yield { progress: 0.95 + 0.05 * li / leaders.length, candidates: [] };
  }
  // ---- final ranking: segmentation with word pairs + 5-grams; near variants
  // of the leader (single swaps that score almost as well) join the list ----
  const finalScore = (key) => {
    for (let i = 0; i < n; i++) seqBuf[i] = key[cipher[i]];
    return SEG_W * segmentPairScore(model, seqBuf) - NG_FINAL * cost(key) / 20;
  };
  let list = [...final.values()].sort((a, b) => b.score - a.score).slice(0, 40);
  for (const e of list) e.score = finalScore(e.key);
  list.sort((a, b) => b.score - a.score);
  if (list.length) {
    const lead = list[0].key.slice();
    const owner = new Int16Array(K).fill(-1);
    for (let c = 0; c < K; c++) owner[lead[c]] = c;
    const seen = new Set(list.map(e => sigOf(e.key)));
    const near = [];
    const baseC = combined(lead);
    for (const a of movable) for (const l of freeLetters) {
      const la = lead[a];
      if (l === la) continue;
      const b = owner[l];
      if (b < a && counts[b]) continue; // each swap of two present symbols once
      lead[a] = l; lead[b] = la;
      if (!(hasExcl && (excl[a * K + l] || (counts[b] && excl[b * K + la])))) {
        const c = combined(lead);
        if (c >= baseC - 3) {
          const sig = sigOf(lead);
          if (!seen.has(sig)) { seen.add(sig); near.push({ key: lead.slice(), score: 0 }); }
        }
      }
      lead[a] = la; lead[b] = l;
    }
    for (const e of near) e.score = finalScore(e.key);
    list = list.concat(near).sort((a, b) => b.score - a.score);
  }
  return { candidates: list, warnings, cribsOk: (key) => cribCost(key) === 0, ngramCost: cost, combined };

  function* wordBreakBeam() {
    const BEAM = opts.beam || 600, CHILD = opts.child || 12, maxL = 12;
    const maxUnk = n < 80 ? 1 : 2;
    const vlp = model.vlp, alpha = model.alpha;
    const pair = (a, b) => { const v = model.bigramLp(a, b); return Number.isNaN(v) ? vlp[b] + alpha[a] : Math.min(v, vlp[b] + 3); };
    const candAt = []; // candAt[i][L] = Int32Array of word ids (most frequent first)
    for (let i = 0; i < n; i++) {
      const row = [];
      for (let L = 1; L <= maxL && i + L <= n; L++) { const ids = wordsForLong(patternAt(i, L)); row[L] = ids; }
      candAt.push(row);
    }
    const map0 = new Int16Array(K).fill(-1), inv0 = new Int16Array(K).fill(-1);
    for (let c = 0; c < K; c++) if (fixed[c] >= 0) { map0[c] = fixed[c]; inv0[fixed[c]] = c; }
    const beams = Array.from({ length: n + 1 }, () => []);
    const buckets = new Map();
    beams[0].push({ map: map0, inv: inv0, score: 0, prev: -1, nu: 0 });
    for (let i = 0; i < n; i++) {
      let list = beams[i];
      if (!list.length) continue;
      list.sort((a, b) => b.score - a.score);
      if (list.length > BEAM) list.length = BEAM;
      // materialise lazily built children
      list = list.map(e => (e.map ? e : materialise(e)));
      beams[i] = null;
      for (const st of list) {
        for (let L = 1; L <= maxL && i + L <= n; L++) {
          let ids = candAt[i][L];
          // candidates with the right letter at the first already known position
          for (let k = 0; k < L; k++) {
            const mm = st.map[cipher[i + k]];
            if (mm >= 0) { ids = bucketOf(i, L, k, mm); break; }
          }
          let made = 0;
          for (let q = 0; q < ids.length && made < CHILD; q++) {
            const j = ids[q], b = model.off[j];
            let ok = true;
            for (let k = 0; k < L; k++) {
              const c = cipher[i + k], l = model.flat[b + k], mm = st.map[c];
              if (mm >= 0) { if (mm !== l) { ok = false; break; } }
              else if (st.inv[l] >= 0 && st.inv[l] !== c) { ok = false; break; }
              else if (hasExcl && excl[c * K + l]) { ok = false; break; }
            }
            if (!ok) continue;
            made++;
            beams[i + L].push({ parent: st, i, L, j, score: st.score + (st.prev >= 0 ? pair(st.prev, j) : vlp[j]), prev: j, nu: st.nu });
          }
          if (L >= 3 && st.nu < maxUnk) beams[i + L].push({ parent: st, i, L, j: -1, score: st.score - 9 - 0.6 * L - 3, prev: -1, nu: st.nu + 1 });
        }
      }
      // keep the waiting lists small (the same top BEAM survive either way)
      for (let j = i + 1; j <= Math.min(n, i + maxL); j++) {
        const lj = beams[j];
        if (lj && lj.length > 3 * BEAM) { lj.sort((a, b) => b.score - a.score); lj.length = BEAM; }
      }
      if ((i & 7) === 7) yield { progress: 0.9 + 0.05 * i / n, candidates: [] };
    }
    function bucketOf(i, L, k, letter) {
      const key = (i * 16 + L) * 16 + k;
      let g = buckets.get(key);
      if (!g) {
        const ids = candAt[i][L];
        const groups = Array.from({ length: K }, () => []);
        for (let q = 0; q < ids.length; q++) groups[model.flat[model.off[ids[q]] + k]].push(ids[q]);
        g = groups.map(a => Int32Array.from(a));
        buckets.set(key, g);
      }
      return g[letter];
    }
    const endList = beams[n] || [];
    endList.sort((a, b) => b.score - a.score);
    const out = [];
    const seen = new Set();
    for (const e of endList.slice(0, 60)) {
      const st = e.map ? e : materialise(e);
      const key = Int16Array.from(st.map);
      // letters left open by unknown chunks: frequency order, then 5-gram swaps
      const used = new Uint8Array(K);
      for (let c = 0; c < K; c++) if (key[c] >= 0) used[key[c]] = 1;
      const open = [];
      for (let c = 0; c < K; c++) if (key[c] < 0) open.push(c);
      let f = 0;
      for (const c of open) { while (used[f]) f++; key[c] = f; used[f] = 1; }
      if (open.some(c => counts[c])) {
        let cur = cost(key);
        for (let round = 0; round < 2; round++) for (const a of open) {
          if (!counts[a]) continue;
          for (const bb of open) {
            if (bb === a) continue;
            [key[a], key[bb]] = [key[bb], key[a]];
            const cc = cost(key);
            if (cc < cur) cur = cc; else [key[a], key[bb]] = [key[bb], key[a]];
          }
        }
      }
      const sig = sigOf(key);
      if (seen.has(sig)) continue;
      seen.add(sig);
      if (validKey(key)) out.push(key);
    }
    return out;
    function materialise(e) {
      const map = e.parent.map.slice(), inv = e.parent.inv.slice();
      if (e.j >= 0) {
        const b = model.off[e.j];
        for (let k = 0; k < e.L; k++) { const c = cipher[e.i + k], l = model.flat[b + k]; map[c] = l; inv[l] = c; }
      }
      return { map, inv, score: e.score, prev: e.prev, nu: e.nu };
    }
  }
  function wordsForLong(p) {
    let l = patCacheLong.get(p);
    if (!l) { const ids = model.patternIds(p); l = ids.subarray(0, Math.min(ids.length, 4000)); patCacheLong.set(p, l); }
    return l;
  }

  function ranked(k) {
    return [...pool.values()].sort((a, b) => a.cost - b.cost).slice(0, k).map(p => ({ key: p.key, score: -p.cost / 20 }));
  }
}
