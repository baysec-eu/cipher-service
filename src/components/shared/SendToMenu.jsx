// "Send to" menu: Workbench input / Files / Data / Steganography.
// Publishes through the shared bus (src/lib/shared/sendTo.js); the shell then
// opens the target view with the value as its input. The current view is left
// out of the list automatically.
import React, { useEffect, useRef, useState } from 'react';
import { Send, ChevronDown } from 'lucide-react';
import { SEND_TARGETS, sendTo } from '../../lib/shared/sendTo.js';
import { useView } from './ViewContext.js';
import './shared.css';

/**
 * Props
 *   getValue   () => value | Promise<value>   string, Uint8Array, ArrayBuffer, Blob/File or { bytes }
 *   value      value (instead of getValue)
 *   meta       { name, type, label } suggested file name / MIME type / short description
 *   targets    subset of ['workbench', 'files', 'data', 'steganography']
 *   disabled, label ('Send to'), title, className, onSent(msg), onError(err)
 */
export default function SendToMenu({ getValue, value, meta = {}, targets, disabled = false, label = 'Send to', title, className = '', onSent, onError }) {
  const view = useView();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [up, setUp] = useState(false); // open upwards near the bottom of the window
  const wrap = useRef(null);
  const btn = useRef(null);
  const list = SEND_TARGETS.filter((t) => (!targets || targets.includes(t.id)) && t.id !== view.id);

  useEffect(() => {
    if (!open) return undefined;
    const off = (e) => { if (wrap.current && !wrap.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', off);
    const first = wrap.current && wrap.current.querySelector('[role="menuitem"]');
    if (first) first.focus();
    return () => document.removeEventListener('mousedown', off);
  }, [open]);

  const pick = async (t) => {
    setOpen(false);
    setBusy(true);
    try {
      const v = typeof getValue === 'function' ? await getValue() : value;
      if (v == null) throw new Error('Nothing to send');
      const msg = sendTo(t.id, v, { ...meta, source: meta.source || view.id || '' });
      if (onSent) onSent(msg);
    } catch (e) {
      if (onError) onError(e); else console.error(e); // eslint-disable-line no-console
    } finally { setBusy(false); }
  };

  const onMenuKey = (e) => {
    const items = [...wrap.current.querySelectorAll('[role="menuitem"]')];
    const i = items.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setOpen(false); if (btn.current) btn.current.focus(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); (items[(i + 1) % items.length] || items[0]).focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); (items[(i - 1 + items.length) % items.length] || items[0]).focus(); }
    else if (e.key === 'Home') { e.preventDefault(); items[0].focus(); }
    else if (e.key === 'End') { e.preventDefault(); items[items.length - 1].focus(); }
    else if (e.key === 'Tab') setOpen(false);
  };

  if (!list.length) return null;
  return (
    <div className={`sh-menu-wrap ${className}`} ref={wrap}>
      <button
        ref={btn}
        type="button"
        className={`sh-btn ${open ? 'on' : ''}`}
        aria-haspopup="menu"
        aria-expanded={open}
        disabled={disabled || busy}
        title={title || 'Open this in another view'}
        onClick={() => { if (btn.current) setUp(btn.current.getBoundingClientRect().bottom + 44 * list.length + 16 > window.innerHeight); setOpen((o) => !o); }}
        onKeyDown={(e) => { if (e.key === 'ArrowDown' && !open) { e.preventDefault(); setOpen(true); } }}
      >
        <Send size={13} aria-hidden="true" /> {label} <ChevronDown size={12} aria-hidden="true" />
      </button>
      {open && (
        <div className={`sh-menu ${up ? 'up' : ''}`} role="menu" aria-label={label} onKeyDown={onMenuKey}>
          {list.map((t) => (
            <button key={t.id} type="button" role="menuitem" className="sh-menu-item" onClick={() => pick(t)}>{t.label}</button>
          ))}
        </div>
      )}
    </div>
  );
}
