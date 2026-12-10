// Tests for the calibrated steganalysis detectors (src/lib/stegdetect/*): re-embedding
// statistic internals, its calibration, and the clean-image gate on a CC0 fixture.
// Run: node tests/stegDetect.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import fs from 'fs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ logLevel: 'error', server: { middlewareMode: true, hmr: false, ws: false } });
const RE = await server.ssrLoadModule('./src/lib/stegdetect/jpegReembed.js');
const JC = await server.ssrLoadModule('./src/lib/stegdetect/jpegCommon.js');
const FX = await server.ssrLoadModule('./tests/fixtures/stegdetect/fixtures.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + String(detail).slice(0, 300) : ''}`); }
}
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

// --- re-embedding statistic internals -------------------------------------------------
{
  const rnd = JC.prng(7);
  const bw = 12, bh = 10, co = new Int16Array(bw * bh * 64);
  for (let i = 0; i < co.length; i++) { const k = i & 63; co[i] = Math.round((rnd() - 0.5) * (k === 0 ? 200 : 24 / (1 + k / 6))); }
  const before = new Map(); for (const v of co) before.set(v >> 1, (before.get(v >> 1) || 0) + 1);
  const mod = Int16Array.from(co); let n = 0;
  const r = RE.reembedTwin(co, 0.3, 99, (i, d) => { mod[i] += d; n++; });
  const after = new Map(); for (const v of mod) after.set(v >> 1, (after.get(v >> 1) || 0) + 1);
  const pairsKept = [...before].every(([k, c]) => after.get(k) === c);
  ok('re-embedding twin: changes reported, LSB-pair bins (2k, 2k+1) keep their total', r.changes === n && n > 0 && pairsKept, JSON.stringify({ changes: r.changes, n }));
  let zeroOne = true; for (let i = 0; i < co.length; i++) if ((co[i] === 0 || co[i] === 1) && mod[i] !== co[i]) zeroOne = false;
  ok('re-embedding twin: coefficients 0 and 1 are never touched', zeroOne);
  // sparse border blockiness equals the blockiness of the full (unrounded) decoded plane
  const q = Int32Array.from({ length: 64 }, (_, k) => 2 + (k % 9));
  const sparse = RE.blockinessOfBorders(RE.borders(co, bw, bh, q), bw, bh);
  const full = RE.blockiness(JC.planeOf(co, bw, bh, q, false));
  ok('re-embedding: sparse border blockiness equals the full-plane value', Math.abs(sparse - full) < 1e-9, `${sparse} vs ${full}`);
  const m2 = Int16Array.from(co); RE.reembedTwin(co, 0.3, 99, (i, d) => { m2[i] += d; });
  ok('re-embedding twin: deterministic for a seed', m2.every((v, i) => v === mod[i]));
}

// --- re-embedding calibration: clean fixture stays above the threshold, a simulated full payload falls below
{
  ok('re-embedding: shipped calibration (rate 0.2, 3 walks, threshold 0.76)', RE.REEMBED.rate === 0.2 && RE.REEMBED.seeds === 3 && RE.REEMBED.threshold === 0.76);
  const bytes = b64(FX.CLEAN_JPEG[0].jpg);
  const clean = RE.reembedReport(bytes);
  ok('re-embedding: clean 384 px JPEG is applicable and above the threshold', clean.applicable && !clean.below, JSON.stringify({ ratio: clean.ratio, why: clean.why }));
  // simulate the random-walk scheme at about full capacity directly on the decoded coefficients
  const j = JC.openJpeg(bytes), c = j.dec.components[0];
  const win = JC.lumaWindow(j.dec);
  RE.reembedTwin(win.coeffs, 0.55, 4242, (i, d) => { const b = i >> 6, k = i & 63, by = Math.floor(b / win.bw), bx = b % win.bw; c.coeffs[(by * c.paddedBlocksW + bx) * 64 + k] += d; });
  const st = RE.reembedStatistic(j.dec, j.lumQuant);
  ok('re-embedding: simulated full payload falls below the threshold', st.ratio < RE.REEMBED.threshold, `ratio ${st.ratio}`);
}

console.log(`\n${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
