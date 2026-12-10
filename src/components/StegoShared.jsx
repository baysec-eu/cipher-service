/**
 * Shared building blocks for the Steganography view's Analyze workspace:
 * tool cards with inline error + progress, complete (never truncated) text
 * results with Copy / Download, a virtualised hex dump, tables, simple canvas
 * charts, magic-byte detection and small byte helpers.
 */

import React, { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import { Copy, Check, Download, AlertTriangle, Loader2, Info } from 'lucide-react';

// --- phone layout ------------------------------------------------------------
// Phone-only sheets and the bottom bar (styles in mobile-steg.css; desktop never
// opens a sheet). sheet: id of the open full-screen sheet; secondary: the
// workspace's second bar button { label, sheet, tab }; replaceFile: open picker.
export const StegMobileContext = React.createContext({ sheet: null, setSheet: () => {}, secondary: null, setSecondary: () => {}, replaceFile: null });
export const useStegMobile = () => React.useContext(StegMobileContext);

// --- byte / file helpers ----------------------------------------------------
export const yieldUI = () => new Promise((r) => setTimeout(r, 0));

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const downloadBytes = (bytes, filename, mime = 'application/octet-stream') => downloadBlob(new Blob([bytes], { type: mime }), filename);
export const downloadText = (text, filename) => downloadBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), filename);

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) {
    // Fallback for non-secure contexts.
    try {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      const okc = document.execCommand('copy'); document.body.removeChild(ta); return okc;
    } catch (e2) { return false; }
  }
}

export const hex2 = (v) => v.toString(16).padStart(2, '0');
export const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`;
export const fmtInt = (n) => Number(n).toLocaleString('en-US');

export function latin1Text(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x4000) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 0x4000)));
  return s;
}

/** Printable preview: printable ASCII kept, newline/tab kept, everything else shown as '.'. */
export function printablePreview(bytes) {
  const out = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out[i] = (b === 10 || b === 9 || (b >= 32 && b < 127)) ? String.fromCharCode(b) : '.';
  }
  return out.join('');
}

export { printableRatio, detectMagic, detectLengthPrefix, bytesToText } from '../lib/stegformats/sniff.js';
import { printableRatio, detectMagic, detectLengthPrefix, bytesToText } from '../lib/stegformats/sniff.js';

// --- hooks ------------------------------------------------------------------
/**
 * Tool state: run(fn) wraps an async job with busy flag, progress and inline
 * error capture so one failing tool never breaks the rest of the view.
 */
/** "1 byte" / "2 bytes". */
export const plural = (n, one, many = `${one}s`) => `${fmtInt(n)} ${n === 1 ? one : many}`;

export function useTool() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [progress, setProgress] = useState(null); // { done, total, label } | null
  const runId = useRef(0);
  const run = useCallback(async (fn) => {
    const id = ++runId.current;
    setBusy(true); setError(''); setProgress(null);
    await yieldUI(); // let the busy state paint before heavy work starts
    try {
      const report = (done, total, label) => { if (runId.current === id) setProgress({ done, total, label }); };
      return await fn(report);
    } catch (e) {
      if (runId.current === id) setError((e && e.message) ? e.message : String(e));
      return undefined;
    } finally {
      if (runId.current === id) { setBusy(false); setProgress(null); }
    }
  }, []);
  return { busy, error, progress, run, setError };
}

/** Throw when an operation returned its "Error..." string instead of a value. */
export function checkOpResult(out, label) {
  if (typeof out === 'string' && /^Error\b/.test(out.trim())) {
    throw new Error(out.replace(/^Error\s*(\([^)]*\))?\s*:\s*/, '') + (label ? ` (${label})` : ''));
  }
  return out;
}

// --- presentational -----------------------------------------------------------
export function CopyButton({ text, getText, label = 'Copy', small }) {
  const [done, setDone] = useState(false);
  return (
    <button className={`sa-btn ${small ? 'sm' : ''}`} type="button"
      onClick={async () => { const okc = await copyText(getText ? getText() : text); if (okc) { setDone(true); setTimeout(() => setDone(false), 1300); } }}>
      {done ? <Check size={13} /> : <Copy size={13} />} {done ? 'Copied' : label}
    </button>
  );
}

export function DownloadButton({ onClick, label = 'Save', small, disabled }) {
  return (
    <button className={`sa-btn ${small ? 'sm' : ''}`} type="button" onClick={onClick} disabled={disabled}>
      <Download size={13} /> {label}
    </button>
  );
}

export function Progress({ busy, progress }) {
  if (!busy) return null;
  const pct = progress && progress.total ? Math.max(0, Math.min(100, Math.round((progress.done / progress.total) * 100))) : null;
  return (
    <div className="sa-progress" role="status">
      <Loader2 size={13} className="sa-spin" />
      <span>{progress?.label || 'Working...'}{pct != null ? ` ${pct}%` : ''}</span>
      {pct != null && <div className="sa-progress-bar"><div style={{ width: `${pct}%` }} /></div>}
    </div>
  );
}

export function InlineError({ error }) {
  if (!error) return null;
  return <div className="sa-error"><AlertTriangle size={13} /> <span>{error}</span></div>;
}

/** Collapsed explanation: a small "How to read this" toggle, closed by default. */
export function HowTo({ children, label = 'How to read this' }) {
  const [open, setOpen] = useState(false);
  if (!children) return null;
  return (
    <div className={`sa-howto ${open ? 'open' : ''}`}>
      <button type="button" className="sa-howto-btn" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <Info size={13} /> {label}
      </button>
      {open && <div className="sa-howto-body">{children}</div>}
    </div>
  );
}

/** Card wrapping one tool: short title, actions, progress, inline error; explanation folded away. */
export function ToolCard({ title, desc, actions, tool, children, className = '' }) {
  return (
    <section className={`sa-card ${className}`}>
      <header className="sa-card-head">
        <h4>{title}</h4>
        {actions && <div className="sa-card-actions">{actions}</div>}
      </header>
      {desc && <HowTo>{desc}</HowTo>}
      {tool && <Progress busy={tool.busy} progress={tool.progress} />}
      {tool && <InlineError error={tool.error} />}
      {children}
    </section>
  );
}

/** Complete, scrollable text output with Copy + Download. Never truncates. */
export function TextResult({ text, filename = 'result.txt', label, rows, className = '' }) {
  if (text == null) return null;
  return (
    <div className={`sa-text-result ${className}`}>
      <div className="sa-result-bar">
        <span className="sa-result-label">{label || `${plural(text.length, 'character')}`}</span>
        <span className="sa-gap" />
        <CopyButton text={text} small />
        <DownloadButton small onClick={() => downloadText(text, filename)} />
      </div>
      <textarea className="sa-pre" readOnly value={text} spellCheck={false} rows={rows || 10} />
    </div>
  );
}

export function hexDumpText(bytes, baseOffset = 0) {
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) lines.push(hexLine(bytes, off, baseOffset));
  return lines.join('\n');
}

function hexLine(bytes, off, baseOffset) {
  let h = '', a = '';
  for (let i = 0; i < 16; i++) {
    const p = off + i;
    if (p < bytes.length) {
      const b = bytes[p];
      h += hex2(b) + (i === 7 ? '  ' : ' ');
      a += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
    } else {
      h += i === 7 ? '    ' : '   ';
    }
  }
  return `${(baseOffset + off).toString(16).padStart(8, '0')}  ${h} ${a}`;
}

/** Virtualised hex dump: renders only visible rows, so any size works without truncation. */
export function HexDump({ bytes, baseOffset = 0, height = 260, filename = 'data.bin' }) {
  const ROW = 21;
  const ref = useRef(null);
  const [scrollTop, setScrollTop] = useState(0);
  const total = Math.ceil((bytes?.length || 0) / 16);
  useEffect(() => { if (ref.current) ref.current.scrollTop = 0; setScrollTop(0); }, [bytes]);
  if (!bytes) return null;
  const first = Math.max(0, Math.floor(scrollTop / ROW) - 5);
  const count = Math.ceil(height / ROW) + 10;
  const rows = [];
  for (let r = first; r < Math.min(total, first + count); r++) rows.push(<div key={r} className="sa-hex-row" style={{ top: r * ROW }}>{hexLine(bytes, r * 16, baseOffset)}</div>);
  return (
    <div className="sa-hex-wrap">
      <div className="sa-result-bar">
        <span className="sa-result-label">Hex dump - {plural(bytes.length, 'byte')}, {fmtInt(total)} rows</span>
        <span className="sa-gap" />
        <CopyButton small label="Copy hex dump" getText={() => hexDumpText(bytes, baseOffset)} />
        <DownloadButton small label="Save bytes" onClick={() => downloadBytes(bytes, filename)} />
      </div>
      <div className="sa-hex" ref={ref} style={{ height }} onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}>
        <div style={{ height: total * ROW, position: 'relative' }}>{rows}</div>
      </div>
    </div>
  );
}

/** Simple scrollable table. columns: [{ key, label, render?, mono?, align? }] */
export function DataTable({ columns, rows, maxHeight = 320, onRowClick, rowClass, empty = 'No rows.' }) {
  return (
    <div className="sa-table-wrap" style={{ maxHeight }}>
      <table className="sa-table">
        <thead><tr>{columns.map((c) => <th key={c.key} style={{ textAlign: c.align || 'left' }}>{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.length === 0 && <tr><td colSpan={columns.length} className="sa-empty">{empty}</td></tr>}
          {rows.map((r, i) => (
            <tr key={i} className={`${onRowClick ? 'clickable' : ''} ${rowClass ? rowClass(r) : ''}`} onClick={onRowClick ? () => onRowClick(r, i) : undefined}>
              {columns.map((c) => <td key={c.key} className={c.mono ? 'mono' : ''} style={{ textAlign: c.align || 'left' }}>{c.render ? c.render(r, i) : r[c.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Verdict chip. One vocabulary in this view: Hit / Worth a look / Nothing (the same words as the
 * Run everything report). level: 'detected' -> Hit, 'possible' -> Worth a look, anything else -> Nothing;
 * children: the observation, shown next to the chip.
 */
export const VERDICT_WORDS = { detected: 'Hit', possible: 'Worth a look', inconclusive: 'Nothing', clean: 'Nothing', neutral: 'Nothing' };
export function Verdict({ level, children }) {
  const word = VERDICT_WORDS[level] || 'Nothing';
  const detail = children != null && children !== '' && children !== word ? children : null;
  return <span className="sa-verdict-wrap"><span className={`sa-verdict ${level}`}>{word}</span>{detail != null && <span className="sa-verdict-detail">{detail}</span>}</span>;
}

/**
 * Canvas chart. series: [{ values: number[]|TypedArray, color, label }]
 * kind: 'bars' | 'line'. Hover shows the index (mapped by xLabel) and values.
 */
export function Chart({ series, kind = 'bars', height = 140, yMax, yLabel, xLabel = (i) => String(i), log = false, markers = [] }) {
  const canvasRef = useRef(null);
  const wrapRef = useRef(null);
  const [hover, setHover] = useState(null);
  const [width, setWidth] = useState(600);
  const n = series[0]?.values?.length || 0;

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setWidth(Math.max(200, Math.floor(el.clientWidth))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const maxV = useMemo(() => {
    if (yMax != null) return yMax;
    let m = 0;
    for (const s of series) for (let i = 0; i < s.values.length; i++) if (s.values[i] > m) m = s.values[i];
    return m || 1;
  }, [series, yMax]);

  useEffect(() => {
    const c = canvasRef.current;
    if (!c || !n) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = width * dpr; c.height = height * dpr;
    c.style.width = `${width}px`; c.style.height = `${height}px`;
    const ctx = c.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const css = getComputedStyle(document.documentElement);
    ctx.strokeStyle = css.getPropertyValue('--border').trim() || 'rgba(255,255,255,0.08)';
    ctx.lineWidth = 1;
    for (let g = 1; g < 4; g++) { const y = Math.round((height * g) / 4) + 0.5; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke(); }
    const scaleY = (v) => {
      const t = log ? Math.log10(1 + v) / Math.log10(1 + maxV) : v / maxV;
      return height - Math.max(0, Math.min(1, t)) * (height - 2);
    };
    for (const m of markers) {
      const y = scaleY(m.value);
      ctx.strokeStyle = m.color; ctx.setLineDash([4, 4]);
      ctx.beginPath(); ctx.moveTo(0, y + 0.5); ctx.lineTo(width, y + 0.5); ctx.stroke(); ctx.setLineDash([]);
    }
    for (const s of series) {
      ctx.fillStyle = s.color; ctx.strokeStyle = s.color;
      if (kind === 'bars') {
        const bw = width / n;
        ctx.globalAlpha = series.length > 1 ? 0.6 : 0.9;
        if (bw >= 1) {
          for (let i = 0; i < n; i++) { const y = scaleY(s.values[i]); ctx.fillRect(i * bw, y, Math.max(1, bw - (bw > 3 ? 1 : 0)), height - y); }
        } else {
          // more points than pixels: draw the max of each pixel column
          for (let px = 0; px < width; px++) {
            const a = Math.floor((px / width) * n), bnd = Math.max(a + 1, Math.floor(((px + 1) / width) * n));
            let m = 0; for (let i = a; i < bnd; i++) if (s.values[i] > m) m = s.values[i];
            const y = scaleY(m); ctx.fillRect(px, y, 1, height - y);
          }
        }
        ctx.globalAlpha = 1;
      } else {
        ctx.lineWidth = 1.5; ctx.beginPath();
        for (let i = 0; i < n; i++) { const x = n === 1 ? width / 2 : (i / (n - 1)) * width; const y = scaleY(s.values[i]); if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); }
        ctx.stroke();
        if (n <= 64) for (let i = 0; i < n; i++) { const x = n === 1 ? width / 2 : (i / (n - 1)) * width; ctx.fillRect(x - 2, scaleY(s.values[i]) - 2, 4, 4); }
      }
    }
    if (hover != null) {
      const x = kind === 'bars' ? (hover + 0.5) * (width / n) : (n === 1 ? width / 2 : (hover / (n - 1)) * width);
      ctx.strokeStyle = css.getPropertyValue('--text-muted').trim() || '#b3b3b3';
      ctx.beginPath(); ctx.moveTo(Math.round(x) + 0.5, 0); ctx.lineTo(Math.round(x) + 0.5, height); ctx.stroke();
    }
  }, [series, kind, height, width, maxV, n, hover, log, markers]);

  const onMove = (e) => {
    const r = e.currentTarget.getBoundingClientRect();
    const t = (e.clientX - r.left) / r.width;
    const i = kind === 'bars' ? Math.floor(t * n) : Math.round(t * (n - 1));
    setHover(Math.max(0, Math.min(n - 1, i)));
  };

  return (
    <div className="sa-chart" ref={wrapRef}>
      <canvas ref={canvasRef} onMouseMove={onMove} onMouseLeave={() => setHover(null)} />
      <div className="sa-chart-readout">
        {hover != null ? (
          <>
            <span>{xLabel(hover)}</span>
            {series.map((s) => <span key={s.label} style={{ color: s.color }}>{s.label}: {typeof s.values[hover] === 'number' ? (Number.isInteger(s.values[hover]) ? fmtInt(s.values[hover]) : s.values[hover].toFixed(3)) : '-'}</span>)}
          </>
        ) : <span className="sa-muted">{yLabel || 'Hover the chart for values'}</span>}
      </div>
    </div>
  );
}

/** Segmented button group. options: [{ value, label, title? }] */
export function Seg({ value, options, onChange, small }) {
  return (
    <div className={`sa-seg ${small ? 'sm' : ''}`}>
      {options.map((o) => (
        <button key={o.value} type="button" title={o.title} className={value === o.value ? 'active' : ''} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  );
}

/** Extraction result block: detection line + text preview + hex dump + downloads. */
export function BytesResult({ bytes, name = 'extracted', capacityBytes, note }) {
  const magic = useMemo(() => detectMagic(bytes), [bytes]);
  const framed = useMemo(() => detectLengthPrefix(bytes, capacityBytes), [bytes, capacityBytes]);
  const [view, setView] = useState('text');
  const text = useMemo(() => (view === 'printable' ? printablePreview(bytes) : bytesToText(bytes)), [bytes, view]);
  // LSB payloads are usually a text prefix followed by noise: judge the leading run.
  const lead = useMemo(() => {
    if (!bytes) return '';
    let i = 0;
    while (i < bytes.length && i < 4096) { const c = bytes[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) i++; else break; }
    return i >= 8 ? String.fromCharCode.apply(null, bytes.subarray(0, i)) : '';
  }, [bytes]);
  if (!bytes) return null;
  const ratio = printableRatio(bytes, 4096);
  return (
    <div className="sa-bytes-result">
      <div className="sa-detect-line">
        <span><strong>{fmtInt(bytes.length)}</strong> {bytes.length === 1 ? 'byte' : 'bytes'}</span>
        {magic && <span className="sa-tag ok">Signature: {magic.name}{magic.weak ? ' (2-byte match, weak)' : ''}</span>}
        {framed && <span className="sa-tag ok">Length-prefixed payload: {plural(framed.length, 'byte')}{framed.magic ? ` (${framed.magic.name})` : ''}{framed.complete ? '' : ' - incomplete'}</span>}
        {!magic && !framed && lead && <span className="sa-tag ok">Starts with {plural(lead.length, 'character')} of text{lead.length < bytes.length ? ', then binary' : ''}</span>}
        {!magic && !framed && !lead && <span className="sa-tag">{ratio > 0.9 ? 'Mostly printable text' : ratio > 0.6 ? 'Partly printable' : 'No known signature - looks like binary / noise'}</span>}
        {note && <span className="sa-muted">{note}</span>}
      </div>
      {!magic && !framed && lead && <div className="sa-headline sa-wrap sa-mono">{lead.length > 240 ? `${lead.slice(0, 240)}...` : lead}</div>}
      {framed && (
        <div className="sa-framed">
          <div className="sa-result-bar">
            <span className="sa-result-label">Payload after the 32-bit length header</span>
            <span className="sa-gap" />
            <CopyButton small text={bytesToText(framed.payload)} />
            <DownloadButton small label="Save payload" onClick={() => downloadBytes(framed.payload, `${name}_payload.${framed.magic ? framed.magic.ext : 'bin'}`, framed.magic?.mime)} />
          </div>
          <textarea className="sa-pre" readOnly rows={4} value={framed.magic && !framed.magic.text ? printablePreview(framed.payload) : bytesToText(framed.payload)} />
        </div>
      )}
      <div className="sa-result-bar">
        <Seg small value={view} onChange={setView} options={[{ value: 'text', label: 'Text' }, { value: 'printable', label: 'Printable only' }]} />
        <span className="sa-gap" />
        <CopyButton small text={text} />
        <DownloadButton small label={`Download${magic ? ' .' + magic.ext : ' raw'}`} onClick={() => downloadBytes(bytes, `${name}.${magic ? magic.ext : 'bin'}`, magic?.mime)} />
      </div>
      <textarea className="sa-pre" readOnly rows={6} value={text} spellCheck={false} />
      <HexDump bytes={bytes} filename={`${name}.bin`} height={220} />
    </div>
  );
}

/**
 * Tab strip + lazily mounted, persistent panels. tabs: [{ id, label, render(ctx) }].
 * A panel mounts on first visit and then stays mounted (hidden) so its state
 * and results survive tab switches.
 */
export function TabbedWorkspace({ tabs, ctx, info, initial }) {
  const [tab, setTab] = useState(initial || tabs[0]?.id);
  const [visited, setVisited] = useState(() => ({ [initial || tabs[0]?.id]: true }));
  useEffect(() => { setVisited((v) => (v[tab] ? v : { ...v, [tab]: true })); }, [tab]);
  return (
    <>
      <div className="sa-tabs" role="tablist">
        {tabs.map((t) => <button key={t.id} role="tab" type="button" className={tab === t.id ? 'active' : ''} onClick={() => setTab(t.id)}>{t.label}</button>)}
        <span className="sa-gap" />
        {info && <span className="sa-muted sa-small">{info}</span>}
      </div>
      <div className="sa-tabpanel">
        {tabs.map((t) => (visited[t.id] ? <div key={t.id} hidden={tab !== t.id} className="sa-stack">{t.render({ ...ctx, active: tab === t.id })}</div> : null))}
      </div>
    </>
  );
}
