// The one action group for a value: Copy / Save / Send to, always in that
// order with those labels; Copy confirms with "Copied".
import React, { useEffect, useRef, useState } from 'react';
import { Copy, Check, Download } from 'lucide-react';
import SendToMenu from './SendToMenu.jsx';
import { copyText, saveFile } from '../../lib/shared/fileUtils.js';
import './shared.css';

/** Copy button with a "Copied" confirmation. text: string | () => string | Promise<string>. */
export function CopyButton({ text, label = 'Copy', title, iconOnly = false, className = '', disabled }) {
  const [state, setState] = useState(''); // '' | 'ok' | 'fail'
  const t = useRef(null);
  useEffect(() => () => clearTimeout(t.current), []);
  const run = async () => {
    const v = typeof text === 'function' ? await text() : text;
    const ok = await copyText(v);
    setState(ok ? 'ok' : 'fail');
    clearTimeout(t.current);
    t.current = setTimeout(() => setState(''), 1400);
  };
  const shown = state === 'ok' ? 'Copied' : state === 'fail' ? 'Copy failed' : label;
  return (
    <button type="button" className={`sh-btn ${iconOnly ? 'icon' : ''} ${className}`} onClick={run} disabled={disabled} title={title || label} aria-label={iconOnly ? shown : undefined}>
      {state === 'ok' ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      {!iconOnly && <span>{shown}</span>}
      <span className="sh-sr" role="status">{state === 'ok' ? 'Copied' : ''}</span>
    </button>
  );
}

/** Save button: downloads data (string | Uint8Array | Blob | () => any) as `name`. */
export function SaveButton({ name, data, type, label = 'Save', title, iconOnly = false, disabled }) {
  return (
    <button
      type="button"
      className={`sh-btn ${iconOnly ? 'icon' : ''}`}
      disabled={disabled}
      title={title || `Save as ${name}`}
      aria-label={iconOnly ? label : undefined}
      onClick={async () => { const d = typeof data === 'function' ? await data() : data; if (d != null) saveFile(name, d, type); }}
    >
      <Download size={13} aria-hidden="true" />{!iconOnly && <span>{label}</span>}
    </button>
  );
}

/**
 * Props (each part is optional; a part is shown when its prop is given)
 *   copy   string | () => string            text for the clipboard
 *   save   { name, data, type }             data: string | Uint8Array | Blob | () => ...
 *   send   { getValue | value, meta, targets }
 *   compact  icon-only Copy / Save (Send to keeps its label)
 *   children  extra actions, placed after Send to
 */
export default function CopySaveSend({ copy, save, send, compact = false, className = '', children }) {
  return (
    <div className={`sh-actions ${className}`} role="group" aria-label="Actions">
      {copy !== undefined && copy !== null && <CopyButton text={copy} iconOnly={compact} />}
      {save && <SaveButton name={save.name} data={save.data} type={save.type} iconOnly={compact} />}
      {send && <SendToMenu getValue={send.getValue} value={send.value} meta={send.meta} targets={send.targets} />}
      {children}
    </div>
  );
}
