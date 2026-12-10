// Client for identify.worker.js. The worker is created on first use only
// (the engine and its model load lazily); if a worker cannot start, the engine
// runs on the main thread via a dynamic import. Results are cached per input.
let worker = null;
let failed = false;
let seq = 0;
const pending = new Map();
const cache = new Map();
const CACHE_MAX = 20;

function start() {
  if (worker || failed) return;
  try {
    worker = new Worker(new URL('./identify.worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = (ev) => {
      const m = ev.data || {};
      if (m.type === 'ready') return;
      const p = pending.get(m.id); if (!p) return;
      pending.delete(m.id);
      if (m.type === 'error') p.reject(new Error(m.error.message)); else p.resolve(m.value);
    };
    worker.onerror = (e) => {
      if (e && e.preventDefault) e.preventDefault();
      failed = true;
      for (const [, p] of pending) p.fallback();
      pending.clear();
      try { worker.terminate(); } catch { /* gone */ }
      worker = null;
    };
  } catch { failed = true; worker = null; }
}

async function local(input, opts) {
  const { identify } = await import('./index.js');
  return identify(input, opts);
}

function keyOf(input) {
  if (input instanceof Uint8Array) return 'b:' + input.length + ':' + Array.from(input.subarray(0, 64)).join(',');
  const s = String(input);
  return s.length > 4096 ? null : 's:' + s;
}

/** identifyInWorker(input, opts) -> Promise<result of identify()>; input: string or Uint8Array. */
export function identifyInWorker(input, opts = {}) {
  const k = keyOf(input);
  if (k && cache.has(k)) return Promise.resolve(cache.get(k));
  start();
  const run = failed || !worker ? local(input, opts) : new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject, fallback: () => local(input, opts).then(resolve, reject) });
    try { worker.postMessage({ id, input, opts }); } catch { pending.delete(id); local(input, opts).then(resolve, reject); }
  });
  return run.then((v) => {
    if (k) { cache.set(k, v); if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value); }
    return v;
  });
}

export function terminateIdentifyWorker() {
  if (worker) worker.terminate();
  worker = null;
}
