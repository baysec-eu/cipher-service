/**
 * One byte-analysis worker per loaded file (the bytes are posted once). Jobs
 * return a promise and stream progress; the main thread only ever reads slices.
 */
const workers = new WeakMap();
const files = new WeakMap(); // bytes -> the File / Blob they were read from (posted instead of the bytes)
/** Remember the File the bytes came from: workers then read it themselves (no structured-clone copy). */
export function registerFile(bytes, file) { if (bytes && file instanceof Blob && file.size === bytes.length) files.set(bytes, file); }
export const fileFor = (bytes) => files.get(bytes) || null;
let nextId = 1;

export const LARGE_FILE = 64 * 1048576; // above this, heavy analysers wait for a click

function workerFor(bytes) {
  let w = workers.get(bytes);
  if (!w) {
    const worker = new Worker(new URL('./stego.bytes.worker.js', import.meta.url), { type: 'module' });
    const pending = new Map();
    worker.onmessage = (e) => {
      const m = e.data; const p = pending.get(m.id); if (!p) return;
      if (m.progress) { p.onProgress && p.onProgress(m.progress); return; }
      pending.delete(m.id);
      if (m.error) p.reject(new Error(m.error)); else p.resolve(m.cancelled ? null : m.result);
    };
    worker.onerror = (e) => {
      // The dev server's client inside a worker may try location.reload when its socket drops; that is not a job failure.
      if (/location\.reload/.test(e.message || '')) { e.preventDefault(); return; }
      for (const p of pending.values()) p.reject(new Error(e.message || 'worker error')); pending.clear();
    };
    const f = files.get(bytes);
    worker.postMessage(f ? { type: 'load', blob: f } : { type: 'load', bytes });
    w = { worker, pending };
    workers.set(bytes, w);
  }
  return w;
}

/** Run a job ('carve' | 'strings' | 'entropy' | 'appended') on the file's bytes. */
export function bytesJob(bytes, type, params = {}, onProgress) {
  const w = workerFor(bytes);
  const id = nextId++;
  const promise = new Promise((resolve, reject) => {
    w.pending.set(id, { resolve, reject, onProgress });
    w.worker.postMessage({ type, id, ...params });
  });
  promise.cancel = () => w.worker.postMessage({ type: 'cancel', id });
  return promise;
}

export const fmtMB = (n) => `${(n / 1048576).toFixed(n > 100 * 1048576 ? 0 : 1)} MB`;
