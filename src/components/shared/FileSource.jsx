// File input for a view: "Open file" button, drop or paste anywhere in the
// view, and once a file is loaded a one-line bar with type, name, size,
// SHA-256 (click to copy), Replace, Send to and Clear. Progress with Cancel.
import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Upload, RefreshCw, X } from 'lucide-react';
import SendToMenu from './SendToMenu.jsx';
import { useViewActive } from './ViewContext.js';
import { isTypingTarget } from '../../lib/shared/shortcuts.js';
import { copyText, formatBytes, sha256Hex } from '../../lib/shared/fileUtils.js';
import './shared.css';

const hasFiles = (e) => !!(e.dataTransfer && [...(e.dataTransfer.types || [])].includes('Files'));

function typeLabel(file) {
  const ext = /\.([A-Za-z0-9]{1,8})$/.exec(file.name || '');
  if (file.kind) return file.kind;
  if (ext) return ext[1].toUpperCase();
  if (file.type && file.type !== 'application/octet-stream') return file.type.split('/').pop().toUpperCase();
  return 'DATA';
}

/**
 * Props
 *   file        loaded file { name, size, type?, kind? (shown type, e.g. "PNG"), data?: Blob | Uint8Array } or null
 *   onFile(f)   a File was picked, dropped or pasted
 *   onText(t)   text was pasted outside a field (optional; without it text paste is left alone)
 *   onClear()   Clear button (optional)
 *   progress    null, a fraction 0..1, or { loaded, total }; shows a progress bar
 *   onCancel()  Cancel button next to the progress bar
 *   send        { getValue, meta } for Send to (default: the file data)
 *   scopeRef    element where drop works (default: the enclosing view pane)
 *   accept      <input accept>
 *   label       button label (default "Open file")
 *   hash        false turns the SHA-256 off
 *   extra       node added to the loaded bar (and next to "Open file" while empty)
 *   children    shown while no file is loaded (e.g. a textarea or an EmptyState)
 */
export default function FileSource({ file, onFile, onText, onClear, progress = null, onCancel, send, scopeRef, accept, label = 'Open file', hash = true, extra, className = '', children }) {
  const active = useViewActive();
  const root = useRef(null);
  const input = useRef(null);
  const [scope, setScope] = useState(null);
  const [over, setOver] = useState(false);
  const [sha, setSha] = useState({ for: null, value: '' });
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const el = (scopeRef && scopeRef.current) || (root.current && root.current.closest('[data-view-pane]')) || (root.current && root.current.parentElement);
    setScope(el || null);
  }, [scopeRef]);

  // drop anywhere in the scope
  useEffect(() => {
    if (!scope || !active) return undefined;
    let depth = 0;
    const enter = (e) => { if (!hasFiles(e)) return; depth++; setOver(true); };
    const overFn = (e) => { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; };
    const leave = (e) => { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) setOver(false); };
    const drop = (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0; setOver(false);
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) onFile(f);
    };
    scope.addEventListener('dragenter', enter);
    scope.addEventListener('dragover', overFn);
    scope.addEventListener('dragleave', leave);
    scope.addEventListener('drop', drop);
    return () => { scope.removeEventListener('dragenter', enter); scope.removeEventListener('dragover', overFn); scope.removeEventListener('dragleave', leave); scope.removeEventListener('drop', drop); };
  }, [scope, active, onFile]);

  // paste anywhere (outside text fields) while the view is visible
  useEffect(() => {
    if (!active) return undefined;
    const paste = (e) => {
      if (e.defaultPrevented || isTypingTarget(e.target)) return;
      const cd = e.clipboardData;
      if (!cd) return;
      const f = cd.files && cd.files[0];
      if (f) { e.preventDefault(); onFile(f); return; }
      const t = cd.getData('text');
      if (t && onText) { e.preventDefault(); onText(t); }
    };
    document.addEventListener('paste', paste);
    return () => document.removeEventListener('paste', paste);
  }, [active, onFile, onText]);

  // SHA-256 of the loaded data
  const data = file && file.data;
  useEffect(() => {
    let live = true;
    if (!hash || !data) { setSha({ for: null, value: '' }); return undefined; }
    setSha({ for: data, value: '' });
    sha256Hex(data).then((h) => { if (live) setSha({ for: data, value: h }); }, () => { if (live) setSha({ for: data, value: '' }); });
    return () => { live = false; };
  }, [data, hash]);

  const pick = () => input.current && input.current.click();
  const frac = progress == null ? null : typeof progress === 'number' ? progress : progress.total ? progress.loaded / progress.total : null;
  const sendValue = send || (data ? { getValue: () => data, meta: { name: file.name, type: file.type } } : null);

  return (
    <div className={`sh-src ${file ? 'loaded' : 'empty'} ${className}`} ref={root}>
      <input ref={input} type="file" hidden accept={accept} onChange={(e) => { const f = e.target.files && e.target.files[0]; e.target.value = ''; if (f) onFile(f); }} />
      {file ? (
        <div className="sh-src-bar">
          <span className="sh-src-type">{typeLabel(file)}</span>
          <span className="sh-src-name" title={file.name}>{file.name}</span>
          {file.size != null && <span className="sh-dim">{formatBytes(file.size)}</span>}
          {hash && data && (
            <button
              type="button"
              className="sh-src-sha"
              disabled={!sha.value}
              title={sha.value ? `SHA-256 ${sha.value} (click to copy)` : 'Computing SHA-256'}
              onClick={async () => { if (sha.value && (await copyText(sha.value))) { setCopied(true); setTimeout(() => setCopied(false), 1400); } }}
            >
              {copied ? 'Copied' : sha.value ? `SHA-256 ${sha.value.slice(0, 12)}...` : 'SHA-256 ...'}
            </button>
          )}
          <span className="sh-grow" />
          {frac != null && (
            <span className="sh-src-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(frac * 100)} aria-label="Progress">
              <span style={{ width: `${Math.round(frac * 100)}%` }} />
            </span>
          )}
          {frac != null && onCancel && <button type="button" className="sh-btn" onClick={onCancel}>Cancel</button>}
          {extra}
          <button type="button" className="sh-btn" onClick={pick} title="Open another file (or drop / paste one anywhere in this view)"><RefreshCw size={13} aria-hidden="true" /> Replace</button>
          {sendValue && <SendToMenu getValue={sendValue.getValue} value={sendValue.value} meta={sendValue.meta} />}
          {onClear && <button type="button" className="sh-btn" onClick={onClear}><X size={13} aria-hidden="true" /> Clear</button>}
        </div>
      ) : (
        <>
          {children}
          <div className="sh-src-open">
            <button type="button" className="sh-btn primary" onClick={pick} title="Open a file (or drop / paste one anywhere in this view)"><Upload size={13} aria-hidden="true" /> {label}</button>
            {extra}
            {frac != null && (
              <>
                <span className="sh-src-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(frac * 100)} aria-label="Progress"><span style={{ width: `${Math.round(frac * 100)}%` }} /></span>
                {onCancel && <button type="button" className="sh-btn" onClick={onCancel}>Cancel</button>}
              </>
            )}
          </div>
        </>
      )}
      {over && scope && createPortal(<div className="sh-drop-overlay" aria-hidden="true"><span>Drop to open</span></div>, scope)}
    </div>
  );
}
