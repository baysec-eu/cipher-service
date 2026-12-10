// Lazily loaded code: a failed dynamic import (offline, or a new deployment
// replaced the files) becomes a clear message instead of a raw engine error.
import React from 'react';

const IMPORT_FAILED = /dynamically imported module|Importing a module script failed|error loading dynamically imported|Failed to fetch|Unable to preload CSS|ChunkLoadError|Loading chunk/i;

export function isImportFailure(e) { return IMPORT_FAILED.test(String((e && e.message) || e || '')); }

export function importFailureMessage(what, e) {
  const offline = typeof navigator !== 'undefined' && navigator && navigator.onLine === false;
  if (offline) return `could not load ${what}: the browser is offline - reload when online`;
  // Online: say what failed instead of guessing "offline" (a new deployment
  // replaced the files, a server error, or an error inside the module).
  const reason = String((e && e.message) || e || '').replace(/^TypeError:\s*/, '').slice(0, 200);
  return `could not load ${what}${reason ? ` (${reason})` : ''} - reload the page`;
}

/** Rewrite a dynamic-import failure into importFailureMessage(what); other errors unchanged. */
export function explainImportError(e, what) {
  if (!isImportFailure(e)) return e;
  const err = new Error(importFailureMessage(what, e));
  err.details = String((e && e.message) || e);
  return err;
}

/** React.lazy loader: a failed import renders the message (with a Reload button) instead of crashing. */
export function lazyView(loader, what) {
  return () => loader().catch((e) => ({
    default: function LoadFailed() {
      return React.createElement('div', { className: 'error-message view-load-failed', role: 'alert' },
        React.createElement('span', null, isImportFailure(e) ? importFailureMessage(what, e) : `could not load ${what}: ${(e && e.message) || e}`),
        ' ',
        React.createElement('button', { type: 'button', className: 'pio-btn', onClick: () => window.location.reload() }, 'Reload'));
    },
  }));
}
