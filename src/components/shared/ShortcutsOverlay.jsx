// "?" overlay: global shortcuts plus the ones the current view registered.
import React, { useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { GLOBAL_SHORTCUTS, viewEntry, onRegistryChange, keyLabel } from '../../lib/shared/shortcuts.js';
import './shared.css';

export default function ShortcutsOverlay({ open, onClose, viewId, viewName }) {
  const [, setTick] = useState(0);
  const box = useRef(null);
  const prevFocus = useRef(null);
  useEffect(() => onRegistryChange(() => setTick((t) => t + 1)), []);
  useEffect(() => {
    if (!open) return undefined;
    prevFocus.current = document.activeElement;
    const b = box.current && box.current.querySelector('button');
    if (b) b.focus();
    return () => { const p = prevFocus.current; if (p && typeof p.focus === 'function' && document.contains(p)) p.focus(); };
  }, [open]);
  if (!open) return null;
  const entry = viewEntry(viewId);
  const viewRows = [
    ...(entry.run ? [{ keys: 'Ctrl+Enter', label: entry.runLabel || 'Run' }] : []),
    ...(entry.search ? [{ keys: '/', label: 'Focus search' }] : []),
    ...entry.shortcuts,
  ];
  const trap = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); onClose(); return; }
    if (e.key !== 'Tab') return;
    const f = [...box.current.querySelectorAll('button, [tabindex="0"]')];
    if (!f.length) return;
    const i = f.indexOf(document.activeElement);
    if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
    else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
  };
  const table = (rows) => (
    <table className="sh-keys">
      <tbody>{rows.map((r) => <tr key={r.keys + r.label}><td><kbd>{keyLabel(r.keys)}</kbd></td><td>{r.label}</td></tr>)}</tbody>
    </table>
  );
  return (
    <div className="sh-overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="sh-dialog" role="dialog" aria-modal="true" aria-labelledby="sh-keys-title" ref={box} onKeyDown={trap}>
        <div className="sh-dialog-head">
          <h2 id="sh-keys-title">Keyboard shortcuts</h2>
          <button type="button" className="sh-btn icon" onClick={onClose} aria-label="Close (Esc)" title="Close (Esc)"><X size={14} aria-hidden="true" /></button>
        </div>
        <div className="sh-lab">Everywhere</div>
        {table(GLOBAL_SHORTCUTS)}
        <div className="sh-lab">{viewName}</div>
        {viewRows.length ? table(viewRows) : <div className="sh-dim">No view-specific shortcuts</div>}
      </div>
    </div>
  );
}
