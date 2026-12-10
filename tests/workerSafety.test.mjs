// Worker safety: every operation in the catalogue runs once inside a worker
// thread with no `window` / `document` (like the browser execution worker,
// src/lib/pipeline/runWorker.js). A ReferenceError for a page-only global
// fails the test; any other outcome (result or a normal error) passes.
// Ops that block for long are stopped (the worker is restarted after them).
//
//   node tests/workerSafety.test.mjs

import { Worker, isMainThread, parentPort, workerData } from 'worker_threads';
import { fileURLToPath } from 'url';
import path from 'path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PAGE_ONLY = /\b(window|document|navigator|localStorage|sessionStorage|HTMLCanvasElement|Image)\b is not defined|Cannot read properties of undefined \(reading '(crypto|subtle)'\)/;
const PER_OP_MS = 20000;

if (!isMainThread) {
  // ---- worker side -------------------------------------------------------
  globalThis.self = globalThis;
  const quiet = () => {};
  console.log = console.error = console.warn = console.info = console.debug = quiet;
  delete globalThis.window;
  delete globalThis.document;
  const { createServer } = await import('vite');
  const server = await createServer({ root: ROOT, configFile: false, server: { middlewareMode: true, hmr: false }, logLevel: 'error', cacheDir: (await import('os')).tmpdir() + '/cipher-vite-tests-ws', optimizeDeps: { noDiscovery: true } });
  const L = await server.ssrLoadModule('./src/lib/index.js');
  const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
  const ids = L.operations.map((o) => o.id);
  if (workerData.list) { parentPort.postMessage({ type: 'list', ids }); await server.close(); process.exit(0); }
  const bytes = P.makeBytesValue(new TextEncoder().encode('Hello, world 0123456789'));
  for (let i = workerData.start; i < ids.length; i++) {
    const id = ids[i];
    parentPort.postMessage({ type: 'start', i, id });
    const out = [];
    for (const input of ['abc', bytes]) {
      try {
        const r = await L.runRecipe(input, [{ id }], { memoryBudget: 256 * 1024 * 1024 });
        out.push(r.ok ? 'ok' : `error: ${r.error.message} ${r.error.details || ''}`);
      } catch (e) {
        out.push(`threw: ${e && e.stack ? e.stack : e}`);
      }
    }
    parentPort.postMessage({ type: 'done', i, id, out });
  }
  parentPort.postMessage({ type: 'end' });
  await server.close();
  process.exit(0);
} else {
  // ---- main side ---------------------------------------------------------
  const file = fileURLToPath(import.meta.url);
  const ids = await new Promise((resolve, reject) => {
    const w = new Worker(file, { workerData: { list: true } });
    w.on('message', (m) => { if (m.type === 'list') resolve(m.ids); });
    w.on('error', reject);
  });
  const failures = [];
  const timeouts = [];
  let done = 0;
  let start = 0;
  while (start < ids.length) {
    start = await new Promise((resolve) => {
      const w = new Worker(file, { workerData: { start } });
      let current = start;
      let timer = null;
      const arm = () => { clearTimeout(timer); timer = setTimeout(() => { timeouts.push(ids[current]); w.terminate(); resolve(current + 1); }, PER_OP_MS); };
      w.on('message', (m) => {
        if (m.type === 'start') { current = m.i; arm(); }
        else if (m.type === 'done') {
          done++;
          if (process.env.SHOW && process.env.SHOW.split(',').includes(m.id)) console.log(m.id, m.out.map((o) => o.slice(0, 160)));
          for (const o of m.out) if (PAGE_ONLY.test(o)) { failures.push(`${m.id}: ${o.split('\n')[0]}`); break; }
        } else if (m.type === 'end') { clearTimeout(timer); w.terminate(); resolve(ids.length); }
      });
      w.on('error', (e) => { clearTimeout(timer); failures.push(`${ids[current]}: worker crashed (${e.message})`); resolve(current + 1); });
      arm();
    });
  }
  for (const f of failures) console.log(`FAIL  ${f}`);
  if (timeouts.length) console.log(`slow (stopped after ${PER_OP_MS / 1000} s, not a failure): ${timeouts.join(', ')}`);
  console.log(`\nworkerSafety.test.mjs: ${done} ops ran in a worker without window/document, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
}
