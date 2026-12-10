// Resizable panes: a 6 px keyboard-operable splitter handle, persisted sizes
// per view, and a maximize button for panel headers (Esc restores).
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Maximize2, Minimize2 } from 'lucide-react';
import { useView, useViewActive } from './ViewContext.js';
import './shared.css';

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

/**
 * Size state kept in localStorage per view: key "cipher.size.<view>.<name>".
 *   const [w, setW, resetW] = usePersistedSize('tree', 420);
 */
export function usePersistedSize(name, initial, view) {
  const ctx = useView();
  const key = `cipher.size.${view || ctx.id || 'app'}.${name}`;
  const [v, setV] = useState(() => {
    try { const s = localStorage.getItem(key); if (s != null) { const n = JSON.parse(s); if (n != null) return n; } } catch { /* storage unavailable */ }
    return initial;
  });
  const set = useCallback((n) => {
    setV((old) => {
      const next = typeof n === 'function' ? n(old) : n;
      try { localStorage.setItem(key, JSON.stringify(next)); } catch { /* storage unavailable */ }
      return next;
    });
  }, [key]);
  const reset = useCallback(() => { try { localStorage.removeItem(key); } catch { /* ignore */ } setV(initial); }, [key, initial]); // eslint-disable-line react-hooks/exhaustive-deps
  return [v, set, reset];
}

/**
 * Splitter handle.
 * Props
 *   orientation  'vertical' (a vertical bar between side-by-side panes, drags X)
 *                | 'horizontal' (a horizontal bar between stacked panes, drags Y)
 *   value        current size of the pane BEFORE the handle (px, or any unit you map)
 *   onChange(v)  new size; called while dragging and on keys
 *   min, max     bounds (default 80 / 4000)
 *   defaultValue size restored on double-click or Enter
 *   step         keyboard step (default 16; Shift = x4); Home / End = min / max
 *   invert       true when the handle sizes the pane AFTER it (dragging right shrinks)
 *   scale        px -> value factor (e.g. 1 / containerWidth for fractions)
 *   label        accessible name ("Resize tree and hex")
 */
export default function Splitter({ orientation = 'vertical', value, onChange, min = 80, max = 4000, defaultValue, step = 16, invert = false, scale = 1, label = 'Resize', className = '' }) {
  const vertical = orientation === 'vertical';
  const startRef = useRef(null);
  const down = (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    const start = vertical ? e.clientX : e.clientY;
    startRef.current = value;
    const move = (ev) => {
      const d = ((vertical ? ev.clientX : ev.clientY) - start) * scale * (invert ? -1 : 1);
      onChange(clamp(startRef.current + d, min, max));
    };
    const up = () => {
      document.removeEventListener('pointermove', move);
      document.removeEventListener('pointerup', up);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
    document.addEventListener('pointermove', move);
    document.addEventListener('pointerup', up);
    document.body.style.cursor = vertical ? 'col-resize' : 'row-resize';
    document.body.style.userSelect = 'none';
  };
  const key = (e) => {
    const s = (e.shiftKey ? step * 4 : step) * (invert ? -1 : 1);
    const dec = vertical ? 'ArrowLeft' : 'ArrowUp';
    const inc = vertical ? 'ArrowRight' : 'ArrowDown';
    let next = null;
    if (e.key === dec) next = value - s;
    else if (e.key === inc) next = value + s;
    else if (e.key === 'Home') next = min;
    else if (e.key === 'End') next = max;
    else if (e.key === 'Enter' && defaultValue != null) next = defaultValue;
    if (next == null) return;
    e.preventDefault();
    onChange(clamp(next, min, max));
  };
  return (
    <div
      className={`sh-split ${vertical ? 'v' : 'h'} ${className}`}
      role="separator"
      tabIndex={0}
      aria-orientation={vertical ? 'vertical' : 'horizontal'}
      aria-label={label}
      aria-valuenow={Math.round(value)}
      aria-valuemin={min}
      aria-valuemax={max}
      title={`${label} (drag, arrow keys; double-click resets)`}
      onPointerDown={down}
      onKeyDown={key}
      onDoubleClick={() => { if (defaultValue != null) onChange(defaultValue); }}
    />
  );
}

/**
 * Maximize state for one panel. Esc restores (only while the view is visible).
 *   const max = usePaneMaximize();
 *   <section className={max.maximized ? 'sh-maximized' : ''}> <MaximizeButton {...max} /> ...
 */
export function usePaneMaximize() {
  const [maximized, setMax] = useState(false);
  const active = useViewActive();
  useEffect(() => {
    if (!maximized || !active) return undefined;
    const k = (e) => { if (e.key === 'Escape' && !e.defaultPrevented) { e.preventDefault(); setMax(false); } };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [maximized, active]);
  return { maximized, toggle: () => setMax((m) => !m), restore: () => setMax(false) };
}

/** Panel-header button for usePaneMaximize(). */
export function MaximizeButton({ maximized, toggle, label = 'panel' }) {
  return (
    <button type="button" className="sh-btn icon" onClick={toggle} aria-pressed={maximized} aria-label={maximized ? `Restore ${label} (Esc)` : `Maximize ${label}`} title={maximized ? `Restore ${label} (Esc)` : `Maximize ${label}`}>
      {maximized ? <Minimize2 size={13} aria-hidden="true" /> : <Maximize2 size={13} aria-hidden="true" />}
    </button>
  );
}
