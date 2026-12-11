// Identify engine on what analysts actually paste: runs tests/identify.corpus.json
// (built from realistic artefacts: command lines, scripts, logs, headers, tokens, hashes,
// indicators, timestamps, hex dumps, hidden Unicode, classical ciphers, plain-text negatives)
// and reports accuracy, confident-wrong results (>= 60% on a wrong label) and timing.
// Every suggested operation must exist in the catalogue.
//   node tests/identifyCorpus.test.mjs [--verbose]
import fs from 'node:fs';

const L = '../src/lib/';
const { identify } = await import(L + 'analysis/identify/index.js');
const { operations } = await import(L + 'opCatalog.js');
const catalog = new Set(operations.map(o => o.id));
const corpus = JSON.parse(fs.readFileSync(new URL('./identify.corpus.json', import.meta.url), 'utf8'));
const verbose = process.argv.includes('--verbose');

let pass = 0, fail = 0, confidentWrong = 0;
const failures = [];
const missingOps = new Set();
const times = [];
const key = (h) => `${h.head} ${h.family || ''} ${h.label}`;
const nextIds = (h) => (h && h.next ? h.next.flatMap(n => (n.kind === 'recipe' ? n.ops.map(o => (typeof o === 'string' ? o : o.id)) : [n.id])) : []);
const show = (r) => r.hypotheses.slice(0, 3).map(h => `${h.p == null ? '-' : Math.round(h.p * 100) + '%'} ${h.label}`).join(' | ') || `(${r.verdict})`;
const isCipher = (h) => h.head === 'classical' && !/^(then )?Plain text/.test(h.label);

async function run(input) {
  const t0 = performance.now();
  const r = await identify(input);
  times.push(performance.now() - t0);
  for (const h of r.hypotheses) for (const n of h.next || []) {
    const ids = n.kind === 'recipe' ? n.ops.map(o => (typeof o === 'string' ? o : o.id)) : n.kind === 'op' ? [n.id] : [];
    for (const id of ids) if (!catalog.has(id)) missingOps.add(id);
  }
  return r;
}

// warm-up (lazy imports), not timed
await identify('warm up the lazy imports');

for (const e of corpus.positives) {
  const r = await run(e.input);
  const top = r.hypotheses[0];
  const re = new RegExp(e.expect, 'i');
  const okLabel = !!top && re.test(key(top));
  const okNext = !e.next || (top && (nextIds(top).includes(e.next) || (top.next || []).some(n => n.kind === 'view' && n.id === e.next)));
  if (okLabel && okNext) pass++;
  else {
    fail++;
    if (top && top.p != null && top.p >= 0.6 && !okLabel) confidentWrong++;
    failures.push(`${e.name}: want /${e.expect}/${e.next ? ' -> ' + e.next : ''}; got ${show(r)}${okLabel && !okNext ? ' (next: ' + nextIds(top).join(', ') + ')' : ''}`);
  }
  if (verbose) console.log(`${okLabel && okNext ? 'ok  ' : 'FAIL'} ${e.name.padEnd(40)} ${show(r).slice(0, 140)}`);
}

for (const e of corpus.negatives) {
  const r = await run(e.input);
  const top = r.hypotheses[0];
  const confident = r.hypotheses.filter(h => h.p != null && h.p >= 0.6);
  const plain = top && /Plain text/.test(top.label);
  let ok, cw = false;
  if (e.negative === 'plain') { ok = plain; cw = !ok && !!top && top.p >= 0.6; }
  else if (e.negative === 'unknown') { ok = confident.length === 0; cw = !ok; }
  else if (e.negative === 'plainOrUnknown') { ok = plain || confident.length === 0; cw = !ok; }
  else { ok = !r.hypotheses.some(h => isCipher(h) && h.p >= 0.02); cw = r.hypotheses.some(h => isCipher(h) && h.p >= 0.6); }
  if (ok) pass++;
  else { fail++; if (cw) confidentWrong++; failures.push(`[negative ${e.negative}] ${e.name}: got ${show(r)}`); }
  if (verbose) console.log(`${ok ? 'ok  ' : 'FAIL'} [${e.negative}] ${e.name.padEnd(30)} ${show(r).slice(0, 140)}`);
}

// the first suggested recipe, run with the real operations, must produce the expected text
const withYields = corpus.positives.filter(e => e.yields);
if (withYields.length) {
  const { createServer } = await import('vite');
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, logLevel: 'error', optimizeDeps: { noDiscovery: true } });
  try {
    const lib = await server.ssrLoadModule('./src/lib/index.js');
    for (const e of withYields) {
      const r = await identify(e.input);
      const rec = (r.hypotheses[0] && r.hypotheses[0].next || []).find(n => n.kind === 'recipe');
      let out = '', err = '';
      try {
        if (!rec) throw new Error('no recipe suggested');
        // steps as the Identify chip adds them (App.jsx onIdentifySuggest): id + params over the defaults
        const steps = rec.ops.map(st => (typeof st === 'string' ? { id: st, params: {} } : { id: st.id, params: st.params || {} }));
        const res = await lib.runRecipe(e.input, steps, { sliceMs: Infinity });
        if (!res.ok) throw new Error(res.error && res.error.message);
        const v = res.value;
        out = typeof v === 'string' ? v : v && v.bytes ? new TextDecoder('latin1').decode(v.bytes) : JSON.stringify(v);
      } catch (x) { err = String(x && x.message || x); }
      if (!err && out.includes(e.yields)) pass++;
      else { fail++; failures.push(`[recipe] ${e.name}: want output containing ${JSON.stringify(e.yields)}; got ${err || JSON.stringify(out.slice(0, 120))}`); }
    }
  } finally { await server.close(); }
}

const total = corpus.positives.length + corpus.negatives.length + withYields.length;
times.sort((a, b) => a - b);
const pct = (q) => times[Math.min(times.length - 1, Math.floor(times.length * q))].toFixed(1);
for (const f of failures) console.log('FAIL ' + f);
if (missingOps.size) console.log('FAIL suggested operations missing from the catalogue: ' + [...missingOps].join(', '));
console.log(`\nidentify corpus: ${corpus.positives.length + corpus.negatives.length} entries (${withYields.length} recipe runs), ${pass}/${total} checks correct (${(100 * pass / total).toFixed(1)}%), ${confidentWrong} confident-wrong, median ${pct(0.5)} ms, p95 ${pct(0.95)} ms, max ${pct(1)} ms`);
process.exit(fail || missingOps.size || corpus.positives.length + corpus.negatives.length < 150 ? 1 : 0);
