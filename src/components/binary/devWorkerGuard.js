// First import of the File Analyzer worker (analysis, slow scans, disassembly, forensic views).
//
// Dev server only: the HMR client can end up inside a module worker, and on a reload or
// update message it calls location.reload() or touches `document`, which do not exist in a
// worker. Those throws must not reach the worker's own error handling (which would report a
// crash and make the page restart the worker and fail running analyses). Imported first, it is
// evaluated before the worker's own modules and listeners; production builds skip it (no HMR client).

/** Errors raised by the dev server's HMR client inside a worker (dev only). */
export const isDevClientError = (msg, file) => /location\.reload is not a function|document is not defined/.test(String(msg || '')) || /\/@vite\/client/.test(String(file || ''));

if (import.meta.env && import.meta.env.DEV) {
  // registered first, so stopImmediatePropagation keeps it from the worker's own 'error' listener
  self.addEventListener('error', (e) => {
    if (isDevClientError(e.message, e.filename) || isDevClientError(e.error && e.error.stack)) { e.preventDefault(); e.stopImmediatePropagation(); }
  });
  self.addEventListener('unhandledrejection', (e) => {
    const r = e.reason;
    if (isDevClientError(r && r.message, r && r.stack)) { e.preventDefault(); e.stopImmediatePropagation(); }
  });
  // a reload request means nothing inside a worker: make it a no-op instead of a TypeError
  try {
    if (typeof self.location.reload !== 'function') Object.defineProperty(self.location, 'reload', { value: () => {}, configurable: true });
  } catch { /* WorkerLocation not extensible: the error filter above still applies */ }
}

