// Execution worker: runs recipes (runSteps through the op catalogue) off the
// main thread, so no operation can freeze the page and Cancel always works
// (the main thread terminates this worker). See workerRunner.js.
//
// Protocol (structured clone; byte values travel as ArrayBuffers):
//   in : { type: 'run', id, input, steps, options }
//        { type: 'ping', id }
//   out: { type: 'ready' }
//        { type: 'progress', id, progress }        (runSteps onProgress)
//        { type: 'step', id, path, opId, opName }  (a step starts)
//        { type: 'result', id, result }            (runSteps result)
//        { type: 'error', id, message }            (unexpected failure)

import '../../components/binary/devWorkerGuard.js'; // first: dev-only HMR client guard
import '../../polyfills.js';
import { runRecipe } from '../index.js';
import { isBytesValue, setGrantedMemory } from './pipeline.js';
import { setPixelBudget } from '../stegpixel/imageDecode.js';
import { packValue, unpackValue } from './workerProtocol.js';

// Memory guard: results larger than this are refused instead of shipped.
const MAX_RESULT_BYTES = 512 * 1024 * 1024;
const sizeOf = (v) => (isBytesValue(v) ? v.bytes.length : typeof v === 'string' ? v.length * 2 : 0);

// The largest buffer the browser actually grants (halving from 4 GB): caps
// the run's memory budget (pipeline.defaultMemoryBudget).
let probed = false;
function probeMemory() {
  for (let mb = 4096; mb >= 128; mb /= 2) {
    try { const b = new ArrayBuffer(mb * 1048576); if (b.byteLength) return mb * 1048576; } catch { /* smaller */ }
  }
  return 0;
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === 'ping') { self.postMessage({ type: 'pong', id: msg.id }); return; }
  if (msg.type !== 'run') return;
  const { id } = msg;
  try {
    const input = unpackValue(msg.input);
    // Pixel tools: 30 MP is a warning; "Continue" (allowLarge) lifts it for this run.
    setPixelBudget((msg.options || {}).allowLarge ? 1e10 : 30e6);
    if (!probed) { probed = true; setGrantedMemory(probeMemory()); }
    const r = await runRecipe(input, msg.steps || [], {
      ...(msg.options || {}),
      onProgress: (p) => self.postMessage({ type: 'progress', id, progress: { ...p } }),
      onStepStart: (s) => self.postMessage({ type: 'step', id, ...s }),
    });
    if (sizeOf(r.value) > MAX_RESULT_BYTES) {
      const size = sizeOf(r.value);
      const what = isBytesValue(r.value) ? `${(size / 1048576).toFixed(0)} MB of bytes` : `${r.value.length.toLocaleString('en-US')} characters (about ${(size / 1048576).toFixed(0)} MB in memory)`;
      self.postMessage({ type: 'result', id, result: { ok: false, value: '', lastGood: null, notes: r.notes, stats: r.stats, plan: r.plan, error: { path: r.lastGood ? r.lastGood.path : [], opId: '', opName: r.lastGood ? r.lastGood.opName : '', message: `the result is ${what} - over the ${MAX_RESULT_BYTES / 1048576} MB limit, refused to protect the page`, details: '' } } });
      return;
    }
    const transfer = [];
    const result = {
      ok: r.ok,
      value: packValue(r.value, transfer),
      error: r.error || null,
      lastGood: r.lastGood ? { ...r.lastGood, value: r.lastGood.value === r.value ? '__same__' : packValue(r.lastGood.value, transfer) } : null,
      notes: r.notes,
      stats: r.stats,
      plan: r.plan,
      steps: r.steps || [],
      variables: (r.variables || []).map((v) => ('value' in v ? { ...v, value: packValue(v.value, null) } : v)),
    };
    self.postMessage({ type: 'result', id, result }, transfer);
  } catch (e) {
    self.postMessage({ type: 'error', id, message: (e && e.message) || String(e) });
  }
};

self.postMessage({ type: 'ready' });
