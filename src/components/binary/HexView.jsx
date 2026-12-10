// Virtualised hex viewer: offset / hex / ASCII, region highlighting, go to
// offset, hex and text search, selection (copy / analyze), data inspector and
// bookmarks. Every byte of the file is reachable: past the browser's maximum
// element height the scroll position maps to rows proportionally.
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState, useCallback } from 'react';
import { ChevronUp, ChevronDown, Bookmark, X, FolderOpen } from 'lucide-react';
import { formatSize, download, usePhoneWidth } from './ui.jsx';
import { SendToMenu } from '../shared/index.js';

const ROW_H = 20;
const PER_ROW = 16;

function parsePattern(q, mode) {
  if (!q) return null;
  if (mode === 'hex') {
    const clean = q.replace(/0x/gi, '').replace(/[\s,]/g, '');
    if (!clean || clean.length % 2 || /[^0-9a-f]/i.test(clean)) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }
  if (mode === 'utf16') {
    const out = new Uint8Array(q.length * 2);
    for (let i = 0; i < q.length; i++) { const c = q.charCodeAt(i); out[i * 2] = c & 0xff; out[i * 2 + 1] = c >> 8; }
    return out;
  }
  return new TextEncoder().encode(q);
}

function findIn(b, p, from, back) {
  const n = p.length;
  if (!n) return -1;
  if (!back) {
    let i = Math.max(0, from);
    while (i + n <= b.length) {
      i = b.indexOf(p[0], i);
      if (i < 0 || i + n > b.length) return -1;
      let ok = true;
      for (let k = 1; k < n; k++) if (b[i + k] !== p[k]) { ok = false; break; }
      if (ok) return i;
      i++;
    }
    return -1;
  }
  let i = Math.min(from, b.length - n);
  while (i >= 0) {
    i = b.lastIndexOf(p[0], i);
    if (i < 0) return -1;
    let ok = true;
    for (let k = 1; k < n; k++) if (b[i + k] !== p[k]) { ok = false; break; }
    if (ok) return i;
    i--;
  }
  return -1;
}

const MAXH = 8e6; // px; browsers cap element height near 33.5M px

/** Parse a go-to offset: hex by default ("10a", "0x10a"), decimal with "d:" or "#" prefix. */
export function parseOffset(s) {
  const t = String(s || '').trim().replace(/_/g, '');
  if (!t) return null;
  let m = /^(?:d:|#)(\d+)$/i.exec(t);
  if (m) return Number(m[1]);
  m = /^(?:0x)?([0-9a-f]+)$/i.exec(t);
  return m ? parseInt(m[1], 16) : NaN;
}

const FILETIME_EPOCH = 11644473600000n;
function inspect(b, o) {
  const n = b.length - o;
  if (n <= 0) return [];
  const dv = new DataView(b.buffer, b.byteOffset + o, Math.min(16, n));
  const rows = [];
  const add = (k, need, f) => { if (n >= need) { try { rows.push([k, f()]); } catch { rows.push([k, '']); } } };
  add('uint8 / int8', 1, () => `${dv.getUint8(0)} / ${dv.getInt8(0)}`);
  add('uint16 LE / BE', 2, () => `${dv.getUint16(0, true)} / ${dv.getUint16(0, false)}`);
  add('int16 LE', 2, () => `${dv.getInt16(0, true)}`);
  add('uint32 LE / BE', 4, () => `${dv.getUint32(0, true)} / ${dv.getUint32(0, false)}`);
  add('int32 LE', 4, () => `${dv.getInt32(0, true)}`);
  add('uint64 LE / BE', 8, () => `${dv.getBigUint64(0, true)} / ${dv.getBigUint64(0, false)}`);
  add('float32 LE', 4, () => `${dv.getFloat32(0, true)}`);
  add('float64 LE', 8, () => `${dv.getFloat64(0, true)}`);
  add('Unix time (32-bit LE)', 4, () => { const v = dv.getUint32(0, true); return v ? new Date(v * 1000).toISOString() : '0'; });
  add('FILETIME (LE)', 8, () => { const v = dv.getBigUint64(0, true); const ms = v / 10000n - FILETIME_EPOCH; return v && ms > -8640000000000000n && ms < 8640000000000000n ? new Date(Number(ms)).toISOString() : String(v); });
  add('GUID', 16, () => { const h = (i, l) => Array.from(b.subarray(o + i, o + i + l), (x) => x.toString(16).padStart(2, '0')).join(''); return `${dv.getUint32(0, true).toString(16).padStart(8, '0')}-${dv.getUint16(4, true).toString(16).padStart(4, '0')}-${dv.getUint16(6, true).toString(16).padStart(4, '0')}-${h(8, 2)}-${h(10, 6)}`; });
  add('ULEB128 / SLEB128', 1, () => {
    let r = 0n, sh = 0n, i = 0, byte;
    do { byte = b[o + i]; r |= BigInt(byte & 0x7f) << sh; sh += 7n; i++; } while (byte & 0x80 && i < 10 && o + i < b.length);
    const sl = (byte & 0x40) && sh < 64n ? r - (1n << sh) : r;
    return `${r} / ${sl} (${i} byte${i > 1 ? 's' : ''})`;
  });
  return rows;
}

const COPY_LIMIT = 16 * 1024 * 1024;
function formatSel(b, fmt) {
  if (fmt === 'hex') { let s = ''; for (let i = 0; i < b.length; i++) s += (i && i % 16 === 0 ? '\n' : i ? ' ' : '') + b[i].toString(16).padStart(2, '0'); return s; }
  if (fmt === 'c') { const parts = []; for (let i = 0; i < b.length; i++) parts.push(`0x${b[i].toString(16).padStart(2, '0')}`); const lines = []; for (let i = 0; i < parts.length; i += 12) lines.push(`  ${parts.slice(i, i + 12).join(', ')}`); return `unsigned char data[${b.length}] = {\n${lines.join(',\n')}\n};`; }
  if (fmt === 'base64') { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
  let s = ''; for (let i = 0; i < b.length; i++) { const c = b[i]; s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : c === 10 ? '\n' : '.'; } return s;
}

export default function HexView({ bytes, regions = [], target, height = 560, onAnalyse }) {
  const scroller = useRef(null);
  const [top, setTop] = useState(0);
  const [sel, setSel] = useState(null); // { from, to } (to exclusive)
  const [anchor, setAnchor] = useState(null);
  const [goto, setGoto] = useState('');
  const [q, setQ] = useState('');
  const [mode, setMode] = useState('text');
  const [status, setStatus] = useState('');
  const [marks, setMarks] = useState([]); // [{ offset, note }]
  const rows = Math.ceil(bytes.length / PER_ROW);
  // phone layout: the dump fills the screen down to the bottom bar
  const phoneW = usePhoneWidth();
  const [fitH, setFitH] = useState(null);
  useLayoutEffect(() => {
    if (!phoneW || !scroller.current) { setFitH(null); return; }
    const bar = document.querySelector('.fa-panel .mobile-bar');
    const bottom = bar && bar.getBoundingClientRect().height ? bar.getBoundingClientRect().top : window.innerHeight;
    setFitH(Math.max(220, Math.floor(bottom - scroller.current.getBoundingClientRect().top - 14)));
  }, [phoneW, !!sel]); // eslint-disable-line react-hooks/exhaustive-deps
  const viewH = Math.min(fitH || height, rows * ROW_H + 8);
  const visible = Math.max(1, Math.floor(viewH / ROW_H));
  const scaled = rows * ROW_H > MAXH;
  const spacer = scaled ? MAXH : rows * ROW_H;
  const sorted = useMemo(() => regions.filter((r) => r.to > r.from).slice().sort((a, b) => a.from - b.from), [regions]);

  const regionAt = useCallback((off) => {
    let lo = 0, hi = sorted.length - 1, hit = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid].from <= off) { hit = mid; lo = mid + 1; } else hi = mid - 1;
    }
    // regions may nest (section inside headers) - walk back to the innermost that contains off
    for (let i = hit; i !== null && i >= 0 && i >= hit - 8; i--) if (sorted[i] && off >= sorted[i].from && off < sorted[i].to) return sorted[i];
    return null;
  }, [sorted]);

  const rowTop = useCallback((row) => (scaled ? (row / Math.max(1, rows - visible)) * (spacer - viewH) : row * ROW_H), [scaled, rows, visible, spacer, viewH]);
  const scrollTo = useCallback((off, len = 1) => {
    const o = Math.max(0, Math.min(bytes.length - 1, off));
    setSel({ from: o, to: Math.min(bytes.length, o + Math.max(1, len)) });
    setAnchor(o);
    const row = Math.max(0, Math.floor(o / PER_ROW) - Math.floor(visible / 3));
    if (scroller.current) { scroller.current.scrollTop = Math.min(spacer - viewH, Math.max(0, rowTop(row))); setTop(scroller.current.scrollTop); }
  }, [bytes.length, visible, rowTop, spacer, viewH]);

  useEffect(() => { if (target && typeof target.offset === 'number') scrollTo(target.offset, target.length || 1); }, [target, scrollTo]);

  const firstRow = scaled ? Math.min(rows - 1, Math.round((top / Math.max(1, spacer - viewH)) * Math.max(0, rows - visible))) : Math.floor(top / ROW_H);
  const first = Math.max(0, firstRow - (scaled ? 0 : 4));
  const last = Math.min(rows, firstRow + visible + (scaled ? 1 : 4));
  const yOf = (r) => (scaled ? top + (r - firstRow) * ROW_H : r * ROW_H);

  const doGoto = () => {
    const n = parseOffset(goto);
    if (n === null) return;
    if (Number.isNaN(n)) { setStatus('Invalid offset: hex (10a, 0x10a) or decimal with d: (d:266)'); return; }
    if (n < 0 || n >= bytes.length) { setStatus(`Offset out of range (0x0 - 0x${(bytes.length - 1).toString(16)})`); return; }
    setStatus('');
    scrollTo(n);
  };
  const doFind = (back) => {
    const p = parsePattern(q, mode);
    if (!p) { setStatus(mode === 'hex' ? 'Enter an even number of hex digits' : 'Enter search text'); return; }
    const from = sel ? (back ? sel.from - 1 : sel.from + 1) : (back ? bytes.length - 1 : 0);
    let hit = findIn(bytes, p, from, back);
    let wrapped = false;
    if (hit < 0) { hit = findIn(bytes, p, back ? bytes.length - 1 : 0, back); wrapped = hit >= 0; }
    if (hit < 0) { setStatus('Not found'); return; }
    setStatus(`Match at 0x${hit.toString(16)}${wrapped ? ' (wrapped)' : ''}`);
    scrollTo(hit, p.length);
  };
  const pick = (off, e) => {
    if (e.shiftKey && anchor != null) setSel({ from: Math.min(anchor, off), to: Math.max(anchor, off) + 1 });
    else { setSel({ from: off, to: off + 1 }); setAnchor(off); }
  };
  const selLen = sel ? sel.to - sel.from : 0;
  // large selections: a warning with Continue (copy anyway) or Save as file, never a refusal
  const [bigCopy, setBigCopy] = useState(null);
  const copy = async (fmt, force = false) => {
    if (!sel) return;
    if (selLen > COPY_LIMIT && !force) { setBigCopy(fmt); return; }
    setBigCopy(null);
    try { await navigator.clipboard.writeText(formatSel(bytes.subarray(sel.from, sel.to), fmt)); setStatus(`Copied ${selLen} bytes as ${fmt === 'c' ? 'C array' : fmt}`); } catch { setStatus('Copy failed'); }
  };
  const toggleMark = () => {
    if (!sel) return;
    setMarks((m) => (m.some((x) => x.offset === sel.from) ? m.filter((x) => x.offset !== sel.from) : [...m, { offset: sel.from, len: selLen }].sort((a, b) => a.offset - b.offset)));
  };

  const legend = useMemo(() => {
    const seen = new Map();
    for (const r of sorted) { const l = r.kindLabel || r.kind; if (![...seen.values()].includes(l)) seen.set(r.kind, l); }
    return [...seen.entries()];
  }, [sorted]);
  const markSet = useMemo(() => new Set(marks.map((m) => m.offset)), [marks]);

  const lines = [];
  for (let r = first; r < last; r++) {
    const base = r * PER_ROW;
    const hexCells = [];
    const asc = [];
    for (let k = 0; k < PER_ROW; k++) {
      const off = base + k;
      if (off >= bytes.length) { hexCells.push(<span key={k} className="hx-b empty">{'  '}</span>); asc.push(<span key={k} className="hx-a empty"> </span>); continue; }
      const v = bytes[off];
      const reg = regionAt(off);
      const selected = sel && off >= sel.from && off < sel.to;
      const cls = `${reg ? `rg-${reg.kind}` : ''} ${selected ? 'sel' : ''} ${v === 0 ? 'zero' : ''} ${markSet.has(off) ? 'mark' : ''}`;
      hexCells.push(<span key={k} className={`hx-b ${cls}`} title={reg ? `${reg.label} - 0x${off.toString(16)}` : `0x${off.toString(16)}`} onMouseDown={(e) => pick(off, e)}>{v.toString(16).padStart(2, '0')}</span>);
      asc.push(<span key={k} className={`hx-a ${cls}`} onMouseDown={(e) => pick(off, e)}>{v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : '.'}</span>);
    }
    lines.push(
      <div key={r} className="hx-row" style={{ top: yOf(r) }}>
        <span className="hx-off">{base.toString(16).padStart(8, '0')}</span>
        <span className="hx-hex">{hexCells}</span>
        <span className="hx-asc">{asc}</span>
      </div>,
    );
  }
  const curReg = sel ? regionAt(sel.from) : null;
  const insp = sel ? inspect(bytes, sel.from) : [];

  return (
    <div className="hx">
      <div className="fa-toolbar">
        <input className="fa-input narrow" placeholder="Go to offset (hex; d:123 for decimal)" value={goto} onChange={(e) => setGoto(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && doGoto()} aria-label="Go to offset" />
        <button type="button" className="fa-copy" onClick={doGoto}>Go</button>
        <span className="fa-tool-sep" />
        <input className="fa-input" placeholder={mode === 'hex' ? 'Search hex bytes, e.g. 4d 5a 90' : 'Search text'} value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && doFind(e.shiftKey)} aria-label="Search" />
        <select className="fa-input pio-phone-only hx-mode" value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Search as">
          {[['text', 'Text'], ['utf16', 'UTF-16'], ['hex', 'Hex']].map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
        <div className="fa-seg">
          {[['text', 'Text'], ['utf16', 'UTF-16'], ['hex', 'Hex']].map(([k, l]) => <button key={k} type="button" className={mode === k ? 'active' : ''} onClick={() => setMode(k)}>{l}</button>)}
        </div>
        <button type="button" className="fa-copy" onClick={() => doFind(true)} title="Previous match (Shift+Enter)"><ChevronUp size={12} /></button>
        <button type="button" className="fa-copy" onClick={() => doFind(false)} title="Next match (Enter)"><ChevronDown size={12} /></button>
        <span className="fa-count">{status || `${formatSize(bytes.length)} - ${rows.toLocaleString('en-US')} rows`}</span>
        {bigCopy && sel && (
          <span className="fa-warnline">{`Copying ${formatSize(selLen)} as ${bigCopy === 'c' ? 'a C array' : bigCopy} may take a while and use a lot of memory`}
            <button type="button" className="fa-copy" onClick={() => copy(bigCopy, true)}>Continue</button>
            <button type="button" className="fa-copy" onClick={() => { download(`selection-0x${sel.from.toString(16)}-0x${sel.to.toString(16)}.bin`, bytes.slice(sel.from, sel.to), 'application/octet-stream'); setBigCopy(null); }}>Save as file</button>
            <button type="button" className="fa-copy" onClick={() => setBigCopy(null)}>Cancel</button>
          </span>
        )}
      </div>
      {sel && (
        <div className="fa-toolbar hx-seltools">
          <span className="mono">{selLen > 1 ? `0x${sel.from.toString(16)} - 0x${(sel.to - 1).toString(16)} (${selLen} bytes)` : `0x${sel.from.toString(16)}`}</span>
          <span className="fa-dim">Copy as</span>
          {[['hex', 'Hex'], ['c', 'C array'], ['base64', 'Base64'], ['text', 'Text']].map(([k, l]) => <button key={k} type="button" className="fa-copy" onClick={() => copy(k)}>{l}</button>)}
          {onAnalyse && selLen > 1 && <button type="button" className="fa-copy" onClick={() => onAnalyse(bytes.slice(sel.from, sel.to), sel.from)} title="Open the selected bytes as a nested file"><FolderOpen size={11} /> Analyze selection</button>}
          {selLen > 0 && <SendToMenu getValue={() => bytes.slice(sel.from, sel.to)} meta={{ name: 'selection.bin', type: 'application/octet-stream' }} title="Send the selected bytes to another view" />}
          <button type="button" className="fa-copy" onClick={toggleMark} title="Bookmark this offset"><Bookmark size={11} /> {markSet.has(sel.from) ? 'Remove bookmark' : 'Bookmark'}</button>
          <span className="fa-dim">Shift-click extends the selection</span>
        </div>
      )}
      {(legend.length > 0 || marks.length > 0) && (
        <div className="hx-legend">
          {legend.map(([k, l]) => <span key={k} className={`hx-key rg-${k}`}>{l}</span>)}
          {marks.map((m) => <span key={m.offset} className="hx-markchip"><button type="button" className="fa-dz-link mono" onClick={() => scrollTo(m.offset, m.len || 1)}>{`0x${m.offset.toString(16)}`}</button><button type="button" className="fa-copy" title="Remove bookmark" onClick={() => setMarks((x) => x.filter((y) => y.offset !== m.offset))}><X size={10} /></button></span>)}
          {curReg && <span className="hx-cur">{`0x${sel.from.toString(16)} in ${curReg.label}`}</span>}
        </div>
      )}
      <div className="hx-body">
        <div className="hx-scroll" ref={scroller} style={{ height: viewH }} onScroll={(e) => setTop(e.currentTarget.scrollTop)} tabIndex={0} aria-label="Hex view">
          <div style={{ height: spacer, position: 'relative' }}>{lines}</div>
        </div>
        {sel && (
          <table className="hx-insp" aria-label="Data inspector">
            <tbody>{insp.map(([k, v]) => <tr key={k}><th>{k}</th><td className="mono">{v}</td></tr>)}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}
