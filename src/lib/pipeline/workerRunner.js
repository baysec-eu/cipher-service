// Main-thread side of recipe execution. Recipes run in a Web Worker
// (runWorker.js) so no operation can block the page; Cancel terminates the
// worker (always works, whatever the op is doing) and a fresh one is spawned.
// A watchdog stops a run at a hard time limit, and slow regex steps get their
// own budget. Recipes that use main-thread-only operations (canvas / Web Audio
// decoding of uploaded media) run inline on the main thread instead.

import { CancelledError, isBytesValue, isLoopStep } from './pipeline.js';
import { packValue, unpackValue } from './workerProtocol.js';

// Operations that need the main thread. Empty: image and audio carriers are
// decoded in the worker (mediaCarrier.js; compressed audio is pre-decoded once
// by execution.js) and XML parsing has a DOM-free path (dataformat.js).
export const MAIN_THREAD_OPS = new Set([]);

// Operations that run a user-supplied regular expression.
export const REGEX_OPS = new Set(['regex_extract', 'find_replace', 'grep', 'sed_op', 'awk_op', 'filter_lines', 'count_occurrences', 'csplit_op', 'regex_test', 'split_string']);

export const DEFAULT_HARD_LIMIT_MS = 120000;
export const REGEX_BUDGET_MS = 5000;

function opIds(steps, out = []) {
  for (const s of steps || []) { if (isLoopStep(s)) opIds(s.steps, out); else if (s && s.id) out.push(s.id); }
  return out;
}

export function needsMainThread(steps) {
  return opIds(steps).some((id) => MAIN_THREAD_OPS.has(id));
}

export function createWorkerRunner(makeWorker) {
  let worker = null;
  let ready = null;
  let seq = 0;
  let queue = Promise.resolve();
  let active = null; // stopWith of the run in flight

  // One warm spare: Cancel / a crash swaps it in at once (its script is
  // already loaded and initialised) and a new spare starts in the background.
  let spare = null; // { w, ready }
  const create = () => {
    const w = makeWorker();
    const r = new Promise((resolve) => {
      const onMsg = (ev) => { if (ev.data && ev.data.type === 'ready') { w.removeEventListener('message', onMsg); resolve(); } };
      w.addEventListener('message', onMsg);
    });
    return { w, ready: r };
  };
  const makeSpare = () => {
    if (spare || typeof setTimeout !== 'function') return;
    // after the current worker is up, so both do not compete for the first load
    Promise.resolve(ready).then(() => { if (!spare) spare = create(); });
  };
  const spawn = () => {
    const next = spare || create();
    spare = null;
    worker = next.w;
    ready = next.ready;
    makeSpare();
  };
  const kill = () => { if (worker) { try { worker.terminate(); } catch { /* gone */ } } worker = null; ready = null; };
  const respawn = () => { kill(); spawn(); };

  const runOnce = (input, steps, opts = {}) => new Promise((resolve, reject) => {
    if (!worker) spawn();
    const w = worker;
    const id = ++seq;
    const hardLimit = opts.hardLimitMs || DEFAULT_HARD_LIMIT_MS;
    const started = Date.now();
    let current = null; // { path, opId, opName, at }
    let settled = false;
    const finish = (fn) => { if (settled) return; settled = true; if (active === stopWith) active = null; clearInterval(timer); w.removeEventListener('message', onMsg); w.removeEventListener('error', onErr); w.removeEventListener('messageerror', onMsgErr); if (opts.signal) opts.signal.removeEventListener('abort', onAbort); fn(); };
    const stopWith = (message) => finish(() => {
      respawn();
      resolve({ ok: false, value: '', lastGood: null, notes: [], stats: {}, error: { path: current ? current.path : [], opId: current ? current.opId : '', opName: current ? current.opName : '', message, details: '' } });
    });
    const onAbort = () => finish(() => { respawn(); reject(new CancelledError()); });
    const onErr = (e) => {
      if (e && e.preventDefault) e.preventDefault();
      const msg = String((e && e.message) || '');
      if (/dynamically imported module|Importing a module script failed|Failed to fetch/i.test(msg)) stopWith('run interrupted by a dev reload - run it again');
      else if (/allocation failed|out of memory|Invalid (string|array|typed array) length/i.test(msg)) stopWith(`the run ran out of memory (${msg.replace(/^Uncaught\s+/, '')}) - try a smaller input`);
      else stopWith(`the run stopped unexpectedly${msg ? ` (${msg})` : ' (out of memory?)'}`);
    };
    const onMsgErr = () => stopWith('the worker sent a result that could not be read (out of memory?)');
    const onMsg = (ev) => {
      const m = ev.data || {};
      if (m.id !== id) return;
      if (m.type === 'step') { current = { path: m.path, opId: m.opId, opName: m.opName, at: Date.now() }; if (opts.onStep) opts.onStep({ ...current, started }); }
      else if (m.type === 'progress') { if (opts.onProgress) opts.onProgress(m.progress); }
      else if (m.type === 'result') finish(() => {
        const r = m.result;
        const value = unpackValue(r.value);
        const variables = (r.variables || []).map((v) => ('value' in v ? { ...v, value: unpackValue(v.value) } : v));
        resolve({ ...r, value, variables, lastGood: r.lastGood ? { ...r.lastGood, value: r.lastGood.value === '__same__' ? value : unpackValue(r.lastGood.value) } : null });
      });
      else if (m.type === 'error') finish(() => resolve({ ok: false, value: '', lastGood: null, notes: [], stats: {}, error: { path: [], opId: '', opName: '', message: m.message, details: '' } }));
    };
    const timer = setInterval(() => {
      const now = Date.now();
      if (now - started > hardLimit) stopWith(`stopped after ${Math.round(hardLimit / 1000)} s (time limit)${current ? ` while running ${current.opName}` : ''}`);
      else if (current && REGEX_OPS.has(current.opId) && now - current.at > REGEX_BUDGET_MS) stopWith(`the pattern is very slow (catastrophic backtracking?) - stopped after ${REGEX_BUDGET_MS / 1000} s`);
      else if (opts.onTick) opts.onTick({ elapsedMs: now - started, current, stepMs: current ? now - current.at : 0 });
    }, 250);
    if (opts.signal) {
      if (opts.signal.aborted) { onAbort(); return; }
      opts.signal.addEventListener('abort', onAbort);
    }
    w.addEventListener('message', onMsg);
    w.addEventListener('error', onErr);
    w.addEventListener('messageerror', onMsgErr);
    active = stopWith;
    ready.then(() => {
      if (settled) return;
      const { signal, onProgress, onStep, onTick, hardLimitMs, ...rest } = opts; // eslint-disable-line no-unused-vars
      // Input is copied (not transferred): the page keeps its own value.
      try {
        w.postMessage({ type: 'run', id, input: packValue(input, null), steps, options: rest });
      } catch (e) {
        // A message that cannot be cloned is a failed run, never a stuck one.
        finish(() => resolve({ ok: false, value: '', lastGood: null, notes: [], stats: {}, error: { path: [], opId: '', opName: '', message: `could not hand the run to the worker (${e && e.message ? e.message : e})`, details: '' } }));
      }
    });
  });

  return {
    /** Run a recipe in the worker; serialised (one run at a time). */
    run(input, steps, opts) {
      const p = queue.then(() => runOnce(input, steps, opts));
      queue = p.catch(() => {});
      return p;
    },
    cancelAll: respawn,
    /** End the run in flight with an error (e.g. a dev reload replaced the code). */
    interrupt(message) { if (active) active(message); },
    warm() { if (!worker) spawn(); },
  };
}

export { isBytesValue };
