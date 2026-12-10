// Monospace text block: ligatures off, wrap toggle, byte count, Copy / Save / Send to.
import React, { useMemo, useState } from 'react';
import { WrapText } from 'lucide-react';
import CopySaveSend from './CopySaveSend.jsx';
import { byteLength, formatBytes } from '../../lib/shared/fileUtils.js';
import './shared.css';

const hexOf = (b, max = 65536) => {
  const n = Math.min(b.length, max);
  let s = '';
  for (let i = 0; i < n; i++) s += b[i].toString(16).padStart(2, '0') + ((i + 1) % 16 ? ' ' : '\n');
  return s.trimEnd() + (b.length > max ? `\n... ${(b.length - max).toLocaleString('en-US')} more bytes (Save for all)` : '');
};

/**
 * Props
 *   value       string, or Uint8Array (shown as hex; Copy copies the hex, Save writes the bytes)
 *   name        file name for Save and Send to (default "text.txt" / "data.bin")
 *   type        MIME type for Save / Send to
 *   label       header label (optional)
 *   wrap        initial wrap state (default true)
 *   maxHeight   CSS max-height of the text area (default 24rem)
 *   actions     false hides Copy / Save / Send to
 *   sendTargets subset of send targets
 *   children    extra header actions
 */
export default function MonoText({ value, name, type, label, wrap: wrap0 = true, maxHeight = '24rem', actions = true, sendTargets, className = '', children }) {
  const [wrap, setWrap] = useState(wrap0);
  const isBytes = value instanceof Uint8Array;
  const text = useMemo(() => (isBytes ? hexOf(value) : String(value ?? '')), [value, isBytes]);
  const fname = name || (isBytes ? 'data.bin' : 'text.txt');
  const n = byteLength(isBytes ? value : text);
  return (
    <div className={`sh-mono ${className}`}>
      <div className="sh-mono-bar">
        {label && <span className="sh-mono-label">{label}</span>}
        <span className="sh-dim">{`${formatBytes(n)}${!isBytes && n !== text.length ? ` - ${text.length.toLocaleString('en-US')} chars` : ''}`}</span>
        <span className="sh-grow" />
        <button type="button" className={`sh-btn icon ${wrap ? 'on' : ''}`} aria-pressed={wrap} aria-label="Wrap lines" title="Wrap lines" onClick={() => setWrap((w) => !w)}><WrapText size={13} aria-hidden="true" /></button>
        {actions && (
          <CopySaveSend
            compact
            copy={() => text}
            save={{ name: fname, data: () => (isBytes ? value : text), type }}
            send={{ getValue: () => (isBytes ? value : text), meta: { name: fname, type }, targets: sendTargets }}
          />
        )}
        {children}
      </div>
      <pre className={`sh-mono-text ${wrap ? 'wrap' : ''}`} style={{ maxHeight }} tabIndex={0} aria-label={label || 'Text'}>{text}</pre>
    </div>
  );
}
