// Register a view's search field, primary action and extra shortcuts with the
// global shortcut registry (src/lib/shared/shortcuts.js).
//
//   const searchRef = useRef(null);
//   useViewShortcuts({
//     search: searchRef,                 // a ref to an input, or a function
//     run: () => solve(), runLabel: 'Auto-solve',
//     shortcuts: [{ keys: 'Enter', label: 'Next match (in search)' }],
//   });
//
// The view id comes from the shell's ViewContext; pass { view } to override.
import { useEffect, useRef } from 'react';
import { registerView } from '../../lib/shared/shortcuts.js';
import { useView } from './ViewContext.js';

export default function useViewShortcuts({ search, run, runLabel = '', shortcuts = [], view } = {}) {
  const ctx = useView();
  const id = view || ctx.id || 'app';
  const latest = useRef({ search, run });
  latest.current = { search, run };
  const sig = JSON.stringify(shortcuts) + runLabel + (search ? 's' : '') + (run ? 'r' : '');
  useEffect(() => registerView(id, {
    search: search ? () => {
      const s = latest.current.search;
      const el = typeof s === 'function' ? s() : s && s.current;
      if (el && typeof el.focus === 'function') { el.focus(); if (typeof el.select === 'function') el.select(); return true; }
      return el === true;
    } : undefined,
    run: run ? () => latest.current.run && latest.current.run() : undefined,
    runLabel,
    shortcuts,
  }), [id, sig]); // eslint-disable-line react-hooks/exhaustive-deps
}
