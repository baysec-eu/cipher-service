// Syndrome-trellis codes: exactness (extract(embed(m)) == m on 1,000 random covers, costs, wet sets and
// constraint heights), wet elements never change, segmentation of long covers, and coding loss vs the
// payload-limited bound (constant / linear / square profiles, h = 10).
// Run: node tests/stc.test.mjs
import { stcEmbed, stcExtract, stcSegments, lambdaForPayload, binEntropy, WET } from '../src/lib/steganography/stc.js';

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
let sd = 20261210;
const rnd = () => { sd = (sd * 1664525 + 1013904223) >>> 0; return sd / 4294967296; };

// 1) 1,000 random cases
{
  let good = 0, infeasible = 0, unexpected = 0, wetMoved = 0, bad = [];
  for (let t = 0; t < 1000; t++) {
    const h = 7 + Math.floor(rnd() * 6);
    const n = h >= 11 ? 200 + Math.floor(rnd() * 600) : 200 + Math.floor(rnd() * 3000);
    const alpha = 0.02 + rnd() * 0.68, m = Math.max(1, Math.floor(n * alpha));
    const wetFrac = rnd() < 0.3 ? 0 : rnd() * 0.25;
    const profile = Math.floor(rnd() * 4);
    const x = new Uint8Array(n), c = new Float64Array(n), msg = new Uint8Array(m);
    for (let i = 0; i < n; i++) {
      x[i] = rnd() < 0.5 ? 1 : 0;
      const u = rnd();
      c[i] = rnd() < wetFrac ? Infinity : profile === 0 ? 1 : profile === 1 ? u : profile === 2 ? u * u : Math.exp(20 * u);
    }
    for (let i = 0; i < m; i++) msg[i] = rnd() < 0.5 ? 1 : 0;
    const r = stcEmbed(x, c, msg, { h });
    if (!r.ok) { infeasible++; if (alpha / (1 - wetFrac) <= 0.6) { unexpected++; bad.push({ infeasible: 1, n, m, h, wetFrac: +wetFrac.toFixed(3) }); } continue; }
    const back = stcExtract(r.y, m, { h });
    let same = true; for (let i = 0; i < m; i++) if (back[i] !== msg[i]) { same = false; break; }
    for (let i = 0; i < n; i++) if (!(c[i] < WET) && r.y[i] !== x[i]) wetMoved++;
    let d = 0; for (let i = 0; i < n; i++) if (r.y[i] !== x[i]) d += c[i];
    if (same && Math.abs(d - r.distortion) <= 1e-6 * Math.max(1, d)) good++; else bad.push({ t, n, m, h });
  }
  ok(`1000 random cases: extract(embed(m)) == m and reported distortion exact (${good} ok, ${infeasible} infeasible)`, good + infeasible === 1000, JSON.stringify(bad.slice(0, 5)));
  ok('wet elements never change', wetMoved === 0, `${wetMoved} moved`);
  ok(`infeasible only when the rate on dry elements exceeds 0.6 (${infeasible} such cases)`, unexpected === 0, `${unexpected} unexpected ${JSON.stringify(bad.slice(0, 4))}`);
}

// 2) wet + rate <= 0.7 is always solvable (paper Fig. 5 regime), and infeasibility is reported, not hidden
{
  const n = 4000, m = 2400, x = new Uint8Array(n), c = new Float64Array(n), msg = new Uint8Array(m);
  for (let i = 0; i < n; i++) { x[i] = rnd() < 0.5 ? 1 : 0; c[i] = rnd() < 0.1 ? Infinity : rnd(); }
  for (let i = 0; i < m; i++) msg[i] = rnd() < 0.5 ? 1 : 0;
  ok('rate 0.6, 10% wet: solved', stcEmbed(x, c, msg, { h: 10 }).ok);
  const all = new Float64Array(n).fill(Infinity);
  const r = stcEmbed(x, all, msg, { h: 7 });
  ok('all elements wet: reported as infeasible', !r.ok && r.distortion === Infinity);
}

// 3) segmentation: long covers are split deterministically and still round-trip
{
  const n = 300000, m = 30000, h = 12;
  const segs = stcSegments(n, m, h);
  ok(`segments for n=${n}, h=${h}: ${segs.length} (memory budget)`, segs.length > 1 && segs[segs.length - 1].e1 === n && segs[segs.length - 1].m1 === m);
  const x = new Uint8Array(n), c = new Float32Array(n), msg = new Uint8Array(m);
  for (let i = 0; i < n; i++) { x[i] = rnd() < 0.5 ? 1 : 0; c[i] = rnd(); }
  for (let i = 0; i < m; i++) msg[i] = rnd() < 0.5 ? 1 : 0;
  const r = stcEmbed(x, c, msg, { h });
  const back = stcExtract(r.y, m, { h });
  let same = r.ok; for (let i = 0; i < m && same; i++) if (back[i] !== msg[i]) same = false;
  ok('multi-segment round trip (h=12)', same);
}

// 4) coding loss l = (m_MAX - m) / m_MAX at the achieved distortion (paper eq. 7), h = 10
{
  const n = 100000;
  const mmax = (cost, D) => { // payload of the optimal binary sender with expected distortion D
    let lo = 0, hi = 1; const dist = (l) => { let s = 0; for (let i = 0; i < cost.length; i++) { const e = Math.exp(-l * cost[i]); s += (e / (1 + e)) * cost[i]; } return s; };
    while (dist(hi) > D) { lo = hi; hi *= 2; }
    for (let k = 0; k < 60; k++) { const mid = (lo + hi) / 2; if (dist(mid) > D) lo = mid; else hi = mid; }
    let H = 0; for (let i = 0; i < cost.length; i++) { const e = Math.exp(-hi * cost[i]); H += binEntropy(e / (1 + e)); } return H;
  };
  const rows = [];
  for (const [pname, f] of [['constant', () => 1], ['linear', (u) => u], ['square', (u) => u * u]]) {
    for (const alpha of [1 / 2, 1 / 6]) {
      const x = new Uint8Array(n), c = new Float64Array(n), m = Math.floor(n * alpha), msg = new Uint8Array(m);
      for (let i = 0; i < n; i++) { x[i] = rnd() < 0.5 ? 1 : 0; c[i] = f((i + 0.5) / n); }
      for (let i = 0; i < n; i++) { const j = Math.floor(rnd() * (i + 1)); const t = c[i]; c[i] = c[j]; c[j] = t; }
      for (let i = 0; i < m; i++) msg[i] = rnd() < 0.5 ? 1 : 0;
      const r = stcEmbed(x, c, msg, { h: 10 });
      const mm = mmax(c, r.distortion), loss = (mm - m) / mm;
      rows.push({ profile: pname, alpha: alpha.toFixed(3), loss: (loss * 100).toFixed(1) + '%', boundD: lambdaForPayload(c, m).distortion.toFixed(1), D: r.distortion.toFixed(1) });
      // Paper Fig. 7/8 (n = 1e6, h = 10): roughly 3-8% at alpha = 1/2 and up to ~14% at alpha = 1/6.
      ok(`coding loss ${pname} alpha=${alpha.toFixed(2)} h=10: ${(loss * 100).toFixed(1)}%`, loss >= 0 && loss < (alpha > 0.4 ? 0.09 : 0.15));
    }
  }
  console.table(rows);
}

console.log(`\nstc.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
