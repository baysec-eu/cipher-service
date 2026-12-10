// Which top-level view a component lives in, and whether that view is the
// visible one. Provided by the shell (App.jsx) around every view; views that
// stay mounted while hidden use it to pause timers and global key handlers.
import { createContext, useContext, useEffect, useRef } from 'react';

// Default (outside the shell, e.g. tests): a visible anonymous view.
export const ViewContext = createContext({ id: null, tab: null, active: true });

/** { id, tab, active } of the enclosing view. id: 'workbench' | 'substitution' | 'steganography' | 'files' | 'data'. */
export const useView = () => useContext(ViewContext);
/** True while the enclosing view is the visible one. */
export const useViewActive = () => useContext(ViewContext).active;

/**
 * window keydown listener that only runs while the enclosing view is visible.
 * Drop-in replacement for useEffect(() => { window.addEventListener('keydown', h); ... }).
 *   useActiveKeydown((e) => { if (e.key === 'F') flip(); }, { target: window, capture: false, enabled: true });
 */
export function useActiveKeydown(handler, { target, capture = false, enabled = true, type = 'keydown' } = {}) {
  const active = useViewActive();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    if (!active || !enabled) return undefined;
    const t = target || window;
    const fn = (e) => ref.current(e);
    t.addEventListener(type, fn, capture);
    return () => t.removeEventListener(type, fn, capture);
  }, [active, enabled, target, capture, type]);
}

/** setInterval that only ticks while the enclosing view is visible. */
export function useActiveInterval(fn, ms, enabled = true) {
  const active = useViewActive();
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!active || !enabled || !ms) return undefined;
    const t = setInterval(() => ref.current(), ms);
    return () => clearInterval(t);
  }, [active, enabled, ms]);
}
