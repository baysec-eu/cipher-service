// Correctness tests for the advanced cryptanalysis area: homophonic
// substitution solver (Zodiac class), transposition period detector + grid
// untranspose/transpose (both-way), NCID-style cipher-type classifier, and the
// Kryptos keyed-alphabet Vigenere presets. Everything is exercised through
// applyOperation exactly as the UI dispatches (named params + omitted defaults),
// and asserted against ground truth (round-trips, published Kryptos K1, and the
// Z408 plaintext).
//
//   node tests/homophonic.test.mjs

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;
const hp = await server.ssrLoadModule('./src/lib/analysis/homophonic.js');
const Z408 = await import('./fixtures/z408.mjs');
const ca = await server.ssrLoadModule('./src/lib/analysis/cryptanalysis.js');

let pass = 0, fail = 0;
const fails = [];
function ok(cond, name, detail) {
  if (cond) { pass++; }
  else { fail++; fails.push(name + (detail ? ` :: ${detail}` : '')); console.log('FAIL:', name, detail || ''); }
}
const accuracy = (a, b) => {
  const n = Math.min(a.length, b.length);
  let m = 0; for (let i = 0; i < n; i++) if (a[i] === b[i]) m++;
  return m / Math.max(a.length, b.length);
};
// Extract the raw plaintext line from the solver's formatted output.
function plaintextFromSolve(out) {
  const lines = String(out).split('\n');
  const i = lines.findIndex((l) => l.startsWith('Plaintext (raw):'));
  return i >= 0 ? (lines[i + 1] || '') : '';
}

// ===========================================================================
// 1. Homophonic solver on the Zodiac Z408 fixture (ship + solve).
//    Assert >= 85% of letters recovered (homophonic solving is probabilistic;
//    the fixture is the authentic Z408 plaintext enciphered with 64 symbols
//    using the documented Zodiac homophone multiplicities).
// ===========================================================================
{
  const out = await applyOperation('solve_homophonic', Z408.Z408_CIPHERTEXT, { hcRestarts: 24, hcIterations: 1000 });
  const pt = plaintextFromSolve(out);
  const acc = accuracy(pt, Z408.Z408_PLAINTEXT);
  ok(acc >= 0.85, 'solve_homophonic: Z408 >= 85% letters recovered', `got ${(acc * 100).toFixed(1)}%`);
  ok(out.includes('homophonic: more symbols than letters'), 'solve_homophonic: reports homophonic (symbols > 26)');
  ok(pt.startsWith('ILIKEKILLING'), 'solve_homophonic: Z408 opening "ILIKEKILLING..." recovered', pt.slice(0, 20));
  console.log(`  [info] Z408 recovery: ${(acc * 100).toFixed(1)}%`);
}

// 1b. homophonicEncode is the structural inverse of the solver's model: a
//     freshly enciphered message decodes to itself symbol-for-symbol under the
//     true key (sanity-checks the encoder used to build fixtures).
{
  const plain = 'ATTACKATDAWNATTACKATDAWN';
  const mult = { A: 2, T: 2, C: 1, K: 1, D: 1, W: 1, N: 1 };
  const toks = ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o'];
  const sets = hp.buildHomophoneSets(mult, (i) => toks[i]);
  const cipher = hp.homophonicEncode(plain, sets, 5).join('');
  // invert the known homophone map and decode
  const inv = {}; for (const [L, arr] of Object.entries(sets)) for (const s of arr) inv[s] = L;
  const back = Array.from(cipher, (ch) => inv[ch]).join('');
  ok(back === plain, 'homophonicEncode: enciphers reversibly under the known homophone map');
}

// 1c. Bounded time + default (omitted) params path works and terminates.
{
  const t0 = Date.now();
  const out = await applyOperation('solve_homophonic', Z408.Z408_CIPHERTEXT.slice(0, 120), {});
  const dt = Date.now() - t0;
  ok(typeof out === 'string' && out.length > 20, 'solve_homophonic: omitted params (auto) returns a string');
  // The search is bounded by restarts x sweeps (no wall-clock budget, so the
  // result does not depend on machine load) and seeded: same input, same output.
  const a = await applyOperation('solve_homophonic', Z408.Z408_CIPHERTEXT.slice(0, 120), { hcRestarts: 4, hcIterations: 200 });
  const b = await applyOperation('solve_homophonic', Z408.Z408_CIPHERTEXT.slice(0, 120), { hcRestarts: 4, hcIterations: 200 });
  ok(a === b && a.length > 20, 'solve_homophonic: iteration-bounded and deterministic', `${dt}ms for the default budget`);
}

// 1d. Too-short input is handled gracefully (clear note, no throw).
{
  const out = await applyOperation('solve_homophonic', 'ABC', {});
  ok(out.includes('Too few symbols'), 'solve_homophonic: short input gives a clear note');
}

// ===========================================================================
// 2. Transposition period detector + grid untranspose/transpose (BOTH-WAY).
// ===========================================================================
{
  // Columnar-transpose a known English text with 7 columns; detector should
  // rank period 7 top by repeated-bigram gain.
  const plain = ('THEOLDLIGHTHOUSEKEEPERCLIMBEDTHESPIRALSTAIRCASEEVERYEVENING' +
    'TOLIGHTTHELAMPTHATWARNEDSHIPSAWAYFROMTHEROCKSBELOWTHECLIFF').toUpperCase();
  const ct = ca.transposeGrid(plain, 0, 7, 'columns');
  const out = await applyOperation('detect_transposition_period', ct, { ntMaxPeriod: 20 });
  // first ranked columnar period line
  const firstPeriod = (String(out).split('\n').find((l) => l.trim().startsWith('period ')) || '').match(/period\s+(\d+)/);
  ok(firstPeriod && Number(firstPeriod[1]) === 7, 'detect_transposition_period: finds true columnar period 7', firstPeriod && firstPeriod[1]);
}
{
  // Round-trip every read order through applyOperation (transpose then untranspose).
  const msg = 'MEETMEATMIDNIGHTBYTHEFOUNTAININTHECENTRALCITYPARKDONOTBELATE';
  for (const ro of ['rows', 'columns', 'diagonals', 'boustrophedon', 'boustrophedon_columns', 'decimation']) {
    const t = await applyOperation('transpose_grid', msg, { rows: 0, cols: 7, readOrder: ro, gridRowStep: 1, gridColStep: 2 });
    const back = await applyOperation('untranspose_grid', t, { rows: 0, cols: 7, readOrder: ro, gridRowStep: 1, gridColStep: 2 });
    ok(back === msg, `transpose/untranspose round-trip: ${ro}`, `got ${back.slice(0, 20)}`);
  }
}
{
  // Z340-style end-to-end: detector flags the 20x17 (1,2)-decimation, grid
  // untranspose recovers the homophonic stream, solver recovers the plaintext.
  const det = await applyOperation('detect_transposition_period', hp.Z340_CIPHERTEXT, { ntMaxPeriod: 25 });
  ok(/20x17 \(1,2\)-decimation/.test(det), 'detect_transposition_period: Z340 flags 20x17 (1,2)-decimation');
  const un = await applyOperation('untranspose_grid', hp.Z340_CIPHERTEXT, { rows: 20, cols: 17, readOrder: 'decimation', gridRowStep: 1, gridColStep: 2 });
  const r = hp.solveHomophonic(un, 24, 1000);
  const acc = accuracy(r.plaintext, hp.Z340_PLAINTEXT);
  ok(acc >= 0.85, 'Z340 pipeline: untranspose + solve_homophonic >= 85%', `got ${(acc * 100).toFixed(1)}%`);
  console.log(`  [info] Z340 pipeline recovery: ${(acc * 100).toFixed(1)}%`);
}
{
  // Grid with omitted params (defaults 20x17 columns) on a 340-char string.
  const s = 'ABCDEFGHIJ'.repeat(34);
  const t = await applyOperation('transpose_grid', s, {});
  const back = await applyOperation('untranspose_grid', t, {});
  ok(back === s, 'transpose/untranspose round-trip: omitted params (20x17 columns default)');
}

// ===========================================================================
// 3. NCID-style classifier is appended to detect_cipher_type (backward compat).
// ===========================================================================
{
  const english = ('WHENINTHECOURSEOFHUMANEVENTSITBECOMESNECESSARYFORONEPEOPLE' +
    'TODISSOLVETHEPOLITICALBANDSWHICHHAVECONNECTEDTHEMWITHANOTHER').toUpperCase();
  const vigKey = 'LEMON';
  // build a vigenere ciphertext for a low-IC (polyalphabetic) case
  let vig = '';
  for (let i = 0; i < english.length; i++) {
    const p = english.charCodeAt(i) - 65, k = vigKey.charCodeAt(i % vigKey.length) - 65;
    vig += String.fromCharCode(65 + (p + k) % 26);
  }
  const out = await applyOperation('detect_cipher_type', vig, {});
  ok(out.includes('NCID feature classifier'), 'detect_cipher_type: NCID section is appended');
  ok(out.includes('Top candidate cipher classes'), 'detect_cipher_type: ranks top-3 classes');
  ok(/IC=\d\.\d{4}/.test(out), 'detect_cipher_type: reports IC feature');
  ok(/Periodic IC/.test(out), 'detect_cipher_type: reports periodic IC 1..N');
  // original behaviour preserved: still reports an IC finding line
  ok(out.includes('Index of Coincidence'), 'detect_cipher_type: original findings preserved (backward compatible)');
  // Vigenere should rank polyalphabetic
  const cls = ca.ncidClassify(vig);
  ok(cls.ranking.some((c) => /Polyalphabetic/.test(c.cls)), 'ncidClassify: flags Polyalphabetic for a Vigenere ciphertext', cls.ranking.map((c) => c.cls).join('|'));
}
{
  // ADFGX symbol-set class detection
  const adfgx = 'ADFGXAADFGXXDAFGADXGFAADFGXGDAFXADFGXADFGXAADFGX';
  const cls = ca.ncidClassify(adfgx);
  ok(cls.ranking.some((c) => c.cls === 'ADFGX'), 'ncidClassify: recognises ADFGX symbol set', cls.ranking.map((c) => c.cls).join('|'));
  // homophonic / many symbols
  const cls2 = ca.ncidClassify(Z408.Z408_CIPHERTEXT);
  ok(cls2.ranking.some((c) => /Homophonic/.test(c.cls)), 'ncidClassify: flags homophonic for > 26 distinct symbols');
}

// ===========================================================================
// 4. Kryptos keyed-alphabet Vigenere: verify against published K1 + round-trip.
// ===========================================================================
{
  const out = await applyOperation('kryptos_k1', '', {});
  ok(out.includes('Verified'), 'kryptos_k1: decrypts bundled ciphertext to the published plaintext');
  // direct decrypt of K1 ciphertext through the general op
  const dec = await applyOperation('keyed_vigenere_kryptos_decrypt', ca.KRYPTOS_K1_CIPHERTEXT, { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' });
  ok(dec === ca.KRYPTOS_K1_PLAINTEXT, 'keyed_vigenere_kryptos_decrypt: K1 == published plaintext', dec.slice(0, 24));
  // encrypt the plaintext back to the ciphertext (both-way)
  const enc = await applyOperation('keyed_vigenere_kryptos_encrypt', ca.KRYPTOS_K1_PLAINTEXT, { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' });
  ok(enc === ca.KRYPTOS_K1_CIPHERTEXT, 'keyed_vigenere_kryptos_encrypt: K1 plaintext -> published ciphertext');
}
{
  // generic round-trip with arbitrary key + default alphabet, and omitted params
  const msg = 'ATTACKATDAWNTHISISATEST';
  const enc = await applyOperation('keyed_vigenere_kryptos_encrypt', msg, { kvKey: 'SECRET' });
  const dec = await applyOperation('keyed_vigenere_kryptos_decrypt', enc, { kvKey: 'SECRET' });
  ok(dec === msg, 'keyed_vigenere_kryptos: round-trip with custom key');
  // omitted params (defaults PALIMPSEST/KRYPTOS)
  const enc2 = await applyOperation('keyed_vigenere_kryptos_encrypt', msg, {});
  const dec2 = await applyOperation('keyed_vigenere_kryptos_decrypt', enc2, {});
  ok(dec2 === msg, 'keyed_vigenere_kryptos: round-trip with omitted (default) params');
}

// ===========================================================================
console.log('');
console.log('='.repeat(60));
console.log(`homophonic.test.mjs: ${pass} passed, ${fail} failed`);
if (fail) { console.log('Failures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail ? 1 : 0);
