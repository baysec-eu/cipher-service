// End-to-end check of every built-in Substitution example through the real
// worker code path (cryptogram.worker.js) with the options a default
// Auto-solve sends: reading 1 must be the exact plaintext, the cipher type
// and language must be right, and no caveat may be shown. Every example is
// solved twice (in a different order) and both results must be identical.
// Usage: node tests/substitutionExamples.test.mjs [runs]
const RUNS = Number(process.argv[2] || 2);
let pending = null;
globalThis.self = { postMessage(m) { if ((m.type === 'done' || m.type === 'error') && pending) { const p = pending; pending = null; p(m); } } };
await import('../src/lib/analysis/cryptogram.worker.js');
const { SUBSTITUTION_EXAMPLES, exampleOptions } = await import('../src/lib/analysis/substitutionExamples.js');
const { parseCipher } = await import('../src/lib/analysis/cryptogram.js');

let idc = 0;
const solve = (text, options) => new Promise((res) => { pending = res; self.onmessage({ data: { id: ++idc, text, options } }); });
const letters = (t) => Array.from(String(t)).filter(c => /\p{L}/u.test(c)).join('').toUpperCase();

let pass = 0, fail = 0;
const failures = [];
const ok = (name, cond, detail) => { if (cond) pass++; else { fail++; failures.push(`${name}: ${detail}`); } };
const seen = new Map();
const rows = [];
for (let run = 0; run < RUNS; run++) {
  const order = run % 2 ? [...SUBSTITUTION_EXAMPLES].reverse() : SUBSTITUTION_EXAMPLES;
  for (const ex of order) {
    const t0 = Date.now();
    const m = await solve(ex.text, exampleOptions(ex));
    const ms = Date.now() - t0;
    const d = m.data || {};
    const best = d.best || (d.candidates || [])[0] || {};
    const e = ex.expect;
    const got = e.lettersOnly ? letters(best.plaintext) : best.plaintext;
    const want = e.lettersOnly ? letters(e.plain) : e.plain;
    if (e.uncertainOnce) {
      // symbols seen once cannot be determined: every such position is flagged,
      // every other letter must be exact
      const parsed = parseCipher(ex.text, exampleOptions(ex));
      const syms = parsed.units.filter(u => u.t === 'sym').map(u => u.s);
      const once = new Set(parsed.symbols.filter(x => x.count === 1).map(x => x.sym));
      const flagged = new Set(d.uncertain || []);
      let wrongUnflagged = 0;
      for (let i = 0; i < want.length; i++) if (got[i] !== want[i] && !flagged.has(syms[i])) wrongUnflagged++;
      ok(`${ex.id}: letters of symbols seen twice or more exact`, got.length === want.length && wrongUnflagged === 0, `${wrongUnflagged} wrong letters outside the flagged positions`);
      ok(`${ex.id}: every symbol seen once flagged`, flagged.size === once.size && [...once].every(x => flagged.has(x)), `${flagged.size} flagged, ${once.size} seen once`);
      ok(`${ex.id}: uncertain letters stated`, once.size === 0 || /uncertain \(symbols? seen once\)/.test(d.uncertainNote || ''), String(d.uncertainNote));
    } else ok(`${ex.id}: reading 1 exact`, got === want, `${String(best.plaintext).slice(0, 80)}`);
    if (e.restored) ok(`${ex.id}: diacritics restored`, d.restored === e.restored, String(d.restored));
    if (e.method) ok(`${ex.id}: method ${e.method}`, best.method === e.method, best.method);
    if (e.kind) ok(`${ex.id}: cipher type ${e.kind}`, d.classification && d.classification.kind === e.kind, d.classification && d.classification.kind);
    ok(`${ex.id}: language ${e.language}`, d.language === e.language, d.language);
    ok(`${ex.id}: no caveat`, !d.ambiguous && !d.noConfident && !d.languageUncertain, `confidence ${d.confidence}, p1 ${d.p1}`);
    const sig = JSON.stringify((d.candidates || []).slice(0, 5).map(c => c.plaintext));
    if (seen.has(ex.id)) ok(`${ex.id}: same result on every run`, seen.get(ex.id) === sig, 'different readings');
    else seen.set(ex.id, sig);
    rows.push(`${ex.id.padEnd(13)} run ${run + 1} ${String(ms).padStart(6)} ms  ${got === want ? 'exact' : e.uncertainOnce ? 'flagged' : 'BAD'}  ${d.ambiguous ? 'caveat' : ''}`);
  }
}
console.log(rows.join('\n'));
console.log(`\nsubstitutionExamples.test.mjs: ${pass} passed, ${fail} failed`);
for (const f of failures) console.log('  - ' + f);
process.exit(fail ? 1 : 0);
