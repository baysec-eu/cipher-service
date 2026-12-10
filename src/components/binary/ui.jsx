// Shared presentational pieces for the File analyzer.
import React, { useState, useMemo, useRef, useEffect, useCallback } from 'react';
import { Copy, Check, ArrowUp, ArrowDown } from 'lucide-react';

/** Names and text with control or bidirectional-override characters made visible (<U+202E>), so a disguise cannot render live. */
const UNSAFE_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
export function safeText(s) {
  return s == null ? s : String(s).replace(UNSAFE_CHARS, (c) => `<U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
}

export function formatSize(n) {
  if (n == null || isNaN(n)) return '-';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export const hexOf = (v) => {
  try { return `0x${BigInt(v).toString(16)}`; } catch { return String(v); }
};
export const num = (v) => {
  if (typeof v === 'bigint') return Number(v);
  if (typeof v === 'string' && /^0x/i.test(v)) return parseInt(v, 16);
  return Number(v) || 0;
};

export function download(name, data, mime = 'text/plain;charset=utf-8') {
  const blob = data instanceof Uint8Array ? new Blob([data], { type: 'application/octet-stream' }) : new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export const CopyBtn = ({ text, label = 'Copy', small, title, icon = true }) => {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className={small ? 'fa-copy' : 'fa-btn'}
      title={title || label}
      onClick={async (e) => {
        e.stopPropagation();
        try { await navigator.clipboard.writeText(typeof text === 'function' ? text() : text); setDone(true); setTimeout(() => setDone(false), 1200); } catch { /* clipboard unavailable */ }
      }}
    >
      {icon && (done ? <Check size={small ? 11 : 13} /> : <Copy size={small ? 11 : 13} />)}{label ? ` ${label}` : ''}
    </button>
  );
};

export const Offset = ({ value, onGo, children }) => {
  const n = num(value);
  if (!onGo) return <code>{children || hexOf(n)}</code>;
  return <button type="button" className="fa-off" title="Show in hex view" onClick={(e) => { e.stopPropagation(); onGo(n); }}>{children || hexOf(n)}</button>;
};

export const EntropyBar = ({ value }) => {
  const v = Number(value) || 0;
  const pct = Math.max(0, Math.min(100, (v / 8) * 100));
  const level = v >= 7.2 ? 'high' : v >= 6.5 ? 'mid' : 'low';
  return (
    <span className="fa-ebar" title={`${v.toFixed(3)} bits per byte`}>
      <span className={`fa-ebar-fill ${level}`} style={{ width: `${pct}%` }} />
      <span className="fa-ebar-num">{v.toFixed(2)}</span>
    </span>
  );
};

export const Perm = ({ value }) => (
  <span className={`fa-perm ${/W/.test(value) && /X/.test(value) ? 'danger' : ''}`}>{value}</span>
);

export const KV = ({ rows, compact }) => {
  const shown = rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== '');
  if (!shown.length) return null;
  return (
    <div className={`fa-kv ${compact ? 'compact' : ''}`}>
      {shown.map(([k, v], i) => (
        <React.Fragment key={`${k}-${i}`}>
          <span>{k}</span>
          <div>{typeof v === 'string' || typeof v === 'number' ? <code>{v}</code> : v}</div>
        </React.Fragment>
      ))}
    </div>
  );
};

export const Section = ({ title, count, actions, children }) => (
  <section className="fa-sec">
    {(title || actions) && (
      <header className="fa-sec-head">
        <h3>{title}{count !== undefined && <span className="fa-count-badge">{count}</span>}</h3>
        {actions && <div className="fa-sec-actions">{actions}</div>}
      </header>
    )}
    {children}
  </section>
);

export const Note = ({ children }) => <p className="fa-note">{children}</p>;
export const Pending = ({ label = 'Analyzing' }) => <p className="fa-pending"><span className="fa-spin" />{label}</p>;
export const ErrorBox = ({ children }) => <div className="fa-errbox">{children}</div>;

export const Chip = ({ children, tone, title }) => <span className={`fa-chip ${tone || ''}`} title={title}>{children}</span>;

// Virtualised rows inside a fixed-height scroller. Every row stays reachable.
const VIRTUAL_MAXH = 8e6; // px; browsers cap element height near 33.5M px

/**
 * Virtual list window. Past VIRTUAL_MAXH the scroll position maps to rows proportionally,
 * so every row stays reachable. Position rows with y(i).
 */
export function useVirtual(count, rowHeight, height) {
  const ref = useRef(null);
  const [top, setTop] = useState(0);
  const onScroll = useCallback((e) => setTop(e.currentTarget.scrollTop), []);
  const full = count * rowHeight;
  const vis = Math.max(1, Math.ceil(height / rowHeight));
  if (full <= VIRTUAL_MAXH) {
    const start = Math.max(0, Math.floor(top / rowHeight) - 10);
    const end = Math.min(count, Math.ceil((top + height) / rowHeight) + 10);
    return { ref, onScroll, start, end, total: full, y: (i) => i * rowHeight, scrollToIndex: (i) => { if (ref.current) ref.current.scrollTop = i * rowHeight; } };
  }
  const span = Math.max(1, VIRTUAL_MAXH - height);
  const first = Math.min(count - 1, Math.round((top / span) * Math.max(0, count - vis)));
  return {
    ref, onScroll, start: first, end: Math.min(count, first + vis + 1), total: VIRTUAL_MAXH,
    y: (i) => top + (i - first) * rowHeight,
    scrollToIndex: (i) => { if (ref.current) ref.current.scrollTop = (i / Math.max(1, count - vis)) * span; },
  };
}

/** Risk level as shown: sentence case High / Medium / Low / Info (critical counts as High). */
export const sevLabel = (v) => { const s = String(v || 'info').toLowerCase(); const k = s === 'critical' ? 'high' : s; return k.charAt(0).toUpperCase() + k.slice(1); };

/** Long name cut in the middle (start and end stay readable); the full text is in the tooltip. */
export function MidCell({ text, tail = 16 }) {
  const t = text == null ? '' : String(text);
  const n = Math.min(tail, Math.floor(t.length / 2));
  return <span className="fa-ellip-m" title={t}><span className="fa-ellip-m-head">{t.slice(0, t.length - n)}</span><span className="fa-ellip-m-tail">{t.slice(t.length - n)}</span></span>;
}

/** Long path cut on the left so the file name stays visible; the full text is in the tooltip. */
export function PathCell({ text }) {
  const t = text == null ? '' : String(text);
  return <span className="fa-ellip fa-ellip-l" title={t}><bdi>{t}</bdi></span>;
}

/** Window width while the phone layout (<= 760 px, mobile-files.css) applies, else 0. */
export function usePhoneWidth() {
  const get = () => (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(max-width: 760px)').matches ? window.innerWidth : 0);
  const [w, setW] = useState(get);
  useEffect(() => {
    const f = () => setW(get());
    window.addEventListener('resize', f);
    return () => window.removeEventListener('resize', f);
  }, []);
  return w;
}

/**
 * Minimum width (rem) of one DataTable column: fixed widths as given, minmax() lower bound,
 * 8rem for flexible ones (18rem when it is the table's only flexible column, the main value).
 */
function colMinRem(w, only) {
  const s = String(w || '');
  const fixed = /^(\d+(?:\.\d+)?)rem$/.exec(s);
  if (fixed) return Number(fixed[1]);
  const lo = /^minmax\((\d+(?:\.\d+)?)rem/.exec(s);
  if (lo) return Math.max(6, Number(lo[1]));
  const px = /^(\d+(?:\.\d+)?)px$/.exec(s);
  if (px) return Number(px[1]) / 16;
  return only ? 18 : 8;
}

/**
 * Sortable, filterable table. columns: [{ key, label, render?(row), sort?(row),
 * width?, align?, mono?, title? }]. Virtualises when rows > 300.
 */
export function DataTable({ columns: allColumns, rows, filterable = true, placeholder = 'Filter...', rowKey, onRowClick, rowClass, initialSort, toolbar, emptyText = 'Nothing to show.', maxHeight = 560, exportName, columnToggle = false, columnFilters = false, detail = null }) {
  // per-column filters (substring, case-insensitive) and the row detail drawer
  const [colQ, setColQ] = useState({});
  const [picked, setPicked] = useState(null);
  const [q, setQ] = useState('');
  const [sort, setSort] = useState(initialSort || null);
  // columns with `hidden: true` start switched off when the table offers a column toggle
  const [off, setOff] = useState(() => new Set(columnToggle ? allColumns.filter((c) => c.hidden).map((c) => c.key) : []));
  const [on, setOn] = useState(() => new Set()); // switched on by the user: shown even where `hideBelow` would drop it
  // Columns with `hideBelow` (px) are dropped when the table is narrower than that.
  const wrapRef = useRef(null);
  const [width, setWidth] = useState(Infinity);
  const responsive = allColumns.some((c) => c.hideBelow);
  useEffect(() => {
    if (!responsive || !wrapRef.current || typeof ResizeObserver === 'undefined') return undefined;
    // phone layout (mobile-files.css): the table scrolls sideways, so no column is dropped
    const phone = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(max-width: 760px)') : null;
    const ro = new ResizeObserver(([e]) => setWidth(phone && phone.matches ? Infinity : e.contentRect.width));
    ro.observe(wrapRef.current);
    return () => ro.disconnect();
  }, [responsive]);
  const columns = useMemo(() => allColumns.filter((c) => (!c.hideBelow || width >= c.hideBelow || on.has(c.key)) && !off.has(c.key)), [allColumns, width, off, on]);
  const shown = (c) => !off.has(c.key) && (!c.hideBelow || width >= c.hideBelow || on.has(c.key));
  const toggle = (c) => { const vis = shown(c); setOff((o) => { const x = new Set(o); if (vis) x.add(c.key); else x.delete(c.key); return x; }); setOn((o) => { const x = new Set(o); if (vis) x.delete(c.key); else x.add(c.key); return x; }); };
  // search text per row, built once per rows / columns (not per keystroke)
  const hay = useMemo(() => {
    if (!q.trim()) return null;
    return rows.map((row) => columns.map((c) => { const v = c.sort ? c.sort(row) : row[c.key]; return v == null ? '' : String(v); }).join('\u0001').toLowerCase());
  }, [rows, columns, q !== '']); // eslint-disable-line react-hooks/exhaustive-deps
  // sort keys precomputed once per column into typed arrays; the comparator only compares primitives
  const order = useMemo(() => {
    if (!sort) return null;
    const col = columns.find((c) => c.key === sort.key);
    if (!col) return null;
    const n = rows.length, num = new Float64Array(n), str = new Array(n);
    for (let i = 0; i < n; i++) {
      const k = col.sort ? col.sort(rows[i]) : rows[i][col.key];
      if (typeof k === 'number') { num[i] = k; str[i] = ''; continue; }
      if (typeof k === 'bigint') { num[i] = Number(k); str[i] = ''; continue; }
      const t = k == null ? '' : String(k);
      num[i] = /^-?\d+(\.\d+)?$/.test(t) ? Number(t) : /^0x[0-9a-f]+$/i.test(t) ? parseInt(t, 16) : NaN;
      str[i] = t;
    }
    const idx = new Uint32Array(n);
    for (let i = 0; i < n; i++) idx[i] = i;
    idx.sort((a, b) => {
      const x = num[a], y = num[b];
      if (x === x) return y === y ? (x - y || a - b) : -1; // numbers before text
      if (y === y) return 1;
      const s1 = str[a], s2 = str[b];
      return s1 < s2 ? -1 : s1 > s2 ? 1 : a - b;
    });
    if (sort.dir === 'desc') idx.reverse();
    return idx;
  }, [rows, sort, columns]);
  const colActive = useMemo(() => Object.entries(colQ).filter(([, v]) => v && v.trim()).map(([k, v]) => [columns.find((c) => c.key === k), v.trim().toLowerCase()]).filter(([c]) => c), [colQ, columns]);
  const filtered = useMemo(() => {
    const qq = q.trim().toLowerCase();
    const colOk = (row) => colActive.every(([c, v]) => { const x = c.sort ? c.sort(row) : row[c.key]; return x != null && String(x).toLowerCase().includes(v); });
    const keepQ = qq && hay ? (i) => hay[i].includes(qq) : null;
    const keep = keepQ || colActive.length ? (i) => (!keepQ || keepQ(i)) && (!colActive.length || colOk(rows[i])) : null;
    if (!order) return keep ? rows.filter((_, i) => keep(i)) : rows;
    const out = [];
    for (let j = 0; j < order.length; j++) { const i = order[j]; if (!keep || keep(i)) out.push(rows[i]); }
    return out;
  }, [rows, q, hay, order, colActive]);
  const ROW = 32;
  const virtual = filtered.length > 300;
  const v = useVirtual(filtered.length, ROW, maxHeight);
  const slice = virtual ? filtered.slice(v.start, v.end) : filtered;
  const tsv = () => [columns.map((c) => c.label).join('\t'), ...filtered.map((row) => columns.map((c) => { const x = c.sort ? c.sort(row) : row[c.key]; return x == null ? '' : String(x); }).join('\t'))].join('\n');
  const grid = columns.map((c) => c.width || 'minmax(0, 1fr)').join(' ');
  // smallest readable width of the whole row; only the phone layout (mobile-files.css) uses it
  const flexCols = columns.filter((c) => !c.width || c.width === 'minmax(0, 1fr)').length;
  const gridMin = columns.reduce((s, c) => s + colMinRem(c.width, flexCols === 1), 0);
  return (
    <div className="fa-table-wrap" ref={wrapRef}>
      {(filterable || toolbar) && (
        <div className="fa-toolbar">
          {filterable && <input className="fa-input" placeholder={placeholder} value={q} onChange={(e) => setQ(e.target.value)} aria-label={placeholder} />}
          {toolbar}
          {columnToggle && (
            <details className="fa-colmenu">
              <summary className="fa-copy">Columns</summary>
              <div className="fa-colmenu-list">
                {allColumns.filter((c) => c.label).map((c) => (
                  <label key={c.key}><input type="checkbox" checked={shown(c)} onChange={() => toggle(c)} /> {c.label}</label>
                ))}
              </div>
            </details>
          )}
          <span className="fa-count">{filtered.length === rows.length ? `${rows.length} row${rows.length === 1 ? '' : 's'}` : `${filtered.length} of ${rows.length}`}</span>
          <CopyBtn small text={tsv} label="Copy TSV" title="Copy the shown rows as tab-separated text" />
        </div>
      )}
      <div className="fa-grid" role="table" style={{ '--fa-grid-min': `${gridMin}rem` }}>
        <div className="fa-grid-head" role="row" style={{ gridTemplateColumns: grid }}>
          {columns.map((c) => (
            <button
              type="button"
              role="columnheader"
              key={c.key}
              className={`fa-th ${c.align === 'right' ? 'right' : ''}`}
              title={c.title || `Sort by ${c.label}`}
              onClick={() => setSort((s) => (s && s.key === c.key ? (s.dir === 'asc' ? { key: c.key, dir: 'desc' } : null) : { key: c.key, dir: 'asc' }))}
            >
              {c.label}
              {sort && sort.key === c.key && (sort.dir === 'asc' ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
            </button>
          ))}
        </div>
        {columnFilters && (
          <div className="fa-grid-head fa-grid-filters" role="row" style={{ gridTemplateColumns: grid }}>
            {columns.map((c) => (
              <div key={c.key} role="cell" className="fa-th-filter">
                {c.label && c.key !== 'act' ? <input className="fa-input tiny" value={colQ[c.key] || ''} onChange={(e) => setColQ((x) => ({ ...x, [c.key]: e.target.value }))} placeholder={c.label} aria-label={`Filter ${c.label}`} /> : null}
              </div>
            ))}
          </div>
        )}
        <div
          className="fa-grid-body"
          ref={v.ref}
          onScroll={virtual ? v.onScroll : undefined}
          style={virtual ? { height: maxHeight, overflowY: 'auto' } : undefined}
        >
          {filtered.length === 0 && <div className="fa-grid-empty">{emptyText}</div>}
          <div style={virtual ? { height: v.total, position: 'relative' } : undefined}>
            {slice.map((row, i) => {
              const idx = virtual ? v.start + i : i;
              return (
                <div
                  role="row"
                  key={rowKey ? rowKey(row) : idx}
                  className={`fa-tr ${onRowClick || detail ? 'click' : ''} ${rowClass ? rowClass(row) || '' : ''} ${detail && picked === row ? 'flag' : ''}`}
                  style={{ gridTemplateColumns: grid, ...(virtual ? { position: 'absolute', top: v.y(idx), left: 0, right: 0, height: ROW } : {}) }}
                  onClick={onRowClick || detail ? () => { if (detail) setPicked(row); if (onRowClick) onRowClick(row); } : undefined}
                  tabIndex={onRowClick || detail ? 0 : undefined}
                  onKeyDown={onRowClick || detail ? (e) => { if (e.key === 'Enter') { if (detail) setPicked(row); if (onRowClick) onRowClick(row); } } : undefined}
                >
                  {columns.map((c) => (
                    <div role="cell" key={c.key} className={`fa-td ${c.mono ? 'mono' : ''} ${c.align === 'right' ? 'right' : ''} ${virtual ? 'nowrap' : ''}`} title={virtual ? String((c.sort ? c.sort(row) : row[c.key]) ?? '') : undefined}>
                      {c.render ? c.render(row) : (row[c.key] ?? '')}
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
      </div>
      {detail && picked && rows.includes(picked) && (
        <div className="fa-drawer" role="region" aria-label="Row detail">
          <div className="fa-drawer-head"><strong>Row detail</strong><button type="button" className="fa-copy" onClick={() => setPicked(null)}>Close</button></div>
          {detail(picked)}
        </div>
      )}
    </div>
  );
}

// Long text shown as virtualised lines (wrap off) or plain wrapped block.
export function TextBlock({ text, wrap = true, maxHeight = 600, lineNumbers = false, highlightLines }) {
  // a final newline ends the last line; it does not start an empty one
  const lines = useMemo(() => String(text ?? '').replace(/\r?\n$/, '').split('\n'), [text]);
  if (wrap || lines.length < 2000) {
    return (
      <pre className={`fa-pre ${wrap ? 'wrap' : ''}`} style={{ maxHeight }}>
        {lineNumbers
          ? lines.map((l, i) => <div key={i} className={`fa-line ${highlightLines && highlightLines.has(i + 1) ? 'hl' : ''}`}><span className="fa-ln">{i + 1}</span><span>{l || ' '}</span></div>)
          : text}
      </pre>
    );
  }
  return <VirtualLines lines={lines} maxHeight={maxHeight} lineNumbers={lineNumbers} />;
}

function VirtualLines({ lines, maxHeight, lineNumbers }) {
  const ROW = 21;
  const v = useVirtual(lines.length, ROW, maxHeight);
  return (
    <div className="fa-pre fa-vlines" ref={v.ref} onScroll={v.onScroll} style={{ height: Math.min(maxHeight, lines.length * ROW + 16) }}>
      <div style={{ height: v.total, position: 'relative' }}>
        {lines.slice(v.start, v.end).map((l, i) => (
          <div key={v.start + i} className="fa-line" style={{ position: 'absolute', top: v.y(v.start + i), height: ROW }}>
            {lineNumbers && <span className="fa-ln">{v.start + i + 1}</span>}<span>{l || ' '}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function Tabs({ tabs, active, onChange, right }) {
  const refs = useRef({});
  const keys = tabs.map((t) => t.key);
  useEffect(() => { if (!keys.includes(active) && keys.length) onChange(keys[0]); }, [keys.join('|'), active]); // eslint-disable-line react-hooks/exhaustive-deps
  // phone layout: the tab row scrolls sideways; keep the active tab in view (no-op when the row wraps)
  useEffect(() => {
    const el = refs.current[active];
    const row = el && el.parentElement;
    if (!row || row.scrollWidth <= row.clientWidth) return;
    const l = el.getBoundingClientRect().left - row.getBoundingClientRect().left + row.scrollLeft, r = l + el.offsetWidth;
    if (l < row.scrollLeft) row.scrollLeft = l - 24;
    else if (r > row.scrollLeft + row.clientWidth) row.scrollLeft = r - row.clientWidth + 24;
  }, [active]);
  const onKey = (e) => {
    const i = keys.indexOf(active);
    let n = null;
    if (e.key === 'ArrowRight') n = keys[(i + 1) % keys.length];
    if (e.key === 'ArrowLeft') n = keys[(i - 1 + keys.length) % keys.length];
    if (e.key === 'Home') n = keys[0];
    if (e.key === 'End') n = keys[keys.length - 1];
    if (n) { e.preventDefault(); onChange(n); refs.current[n] && refs.current[n].focus(); }
  };
  return (
    <div className="fa-tabs" role="tablist" onKeyDown={onKey}>
      {tabs.map((t) => (
        <button
          key={t.key}
          ref={(el) => { refs.current[t.key] = el; }}
          type="button"
          role="tab"
          id={`fa-tab-${t.key}`}
          aria-selected={active === t.key}
          aria-controls="fa-tabpanel"
          tabIndex={active === t.key ? 0 : -1}
          className={`${active === t.key ? 'active' : ''} ${t.dim ? 'dim' : ''}`}
          title={t.title}
          onClick={() => onChange(t.key)}
        >
          {t.label}
          {t.badge !== undefined && t.badge !== null && <span className={`fa-tab-badge ${t.badgeTone || ''}`}>{t.badge}</span>}
          {t.loading && <span className="fa-spin small" />}
        </button>
      ))}
      {right && <div className="fa-tabs-right">{right}</div>}
    </div>
  );
}

// Generic renderer for any structured analyzer result: scalars as key/value,
// arrays of objects as tables, nested objects as sub-sections.
// explanatory text fields are not shown as rows (they are available in the copied report / JSON)
const EXPLAIN_KEYS = /^(note|notes|explanation|description|meaning|caveat|hint|about|rationale|why)$/i;

export function GenericValue({ value, name, depth = 0, onGo }) {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'object') return <code>{String(value)}</code>;
  if (ArrayBuffer.isView(value)) return <code>{`${value.length} bytes`}</code>;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="fa-dim">none</span>;
    if (value.every((x) => x === null || typeof x !== 'object')) {
      return <div className="fa-chips">{value.map((x, i) => <span key={i} className="fa-chip">{String(x)}</span>)}</div>;
    }
    if (value.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
      const keys = [];
      for (const r of value) for (const k of Object.keys(r)) if (!keys.includes(k)) keys.push(k);
      const scalarKeys = keys.filter((k) => value.some((r) => r[k] !== null && r[k] !== undefined && typeof r[k] !== 'object'));
      const nestedKeys = keys.filter((k) => !scalarKeys.includes(k) && value.some((r) => r[k] && typeof r[k] === 'object'));
      const cols = scalarKeys.map((k) => ({
        key: k, label: humanKey(k), mono: true,
        render: (r) => (/offset$/i.test(k) && onGo && typeof r[k] === 'number' ? <Offset value={r[k]} onGo={onGo} /> : (r[k] === undefined || r[k] === null ? '' : isAddressKey(k) && typeof r[k] === 'number' ? `0x${r[k].toString(16)}` : String(r[k]))),
        sort: (r) => r[k],
      }));
      if (nestedKeys.length) {
        cols.push({ key: '__nested', label: nestedKeys.length === 1 ? humanKey(nestedKeys[0]) : 'Details', title: nestedKeys.map(humanKey).join(' / '), render: (r) => <div className="fa-nested">{nestedKeys.map((k) => r[k] && (Array.isArray(r[k]) ? r[k].length : Object.keys(r[k]).length) ? <details key={k}><summary>{humanKey(k)}</summary><GenericValue value={r[k]} depth={depth + 1} onGo={onGo} /></details> : null)}</div>, sort: () => '' });
      }
      return <DataTable columns={cols} rows={value} filterable={value.length > 8} maxHeight={480} />;
    }
    return <pre className="fa-pre wrap">{JSON.stringify(value, jsonReplacer, 2)}</pre>;
  }
  const entries = Object.entries(value).filter(([, v]) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length) && !(typeof v === 'object' && !Array.isArray(v) && !ArrayBuffer.isView(v) && !Object.keys(v).length));
  const scalars = entries.filter(([, v]) => typeof v !== 'object' || ArrayBuffer.isView(v) || (Array.isArray(v) && v.every((x) => x === null || typeof x !== 'object')));
  const nested = entries.filter((e) => !scalars.includes(e));
  return (
    <div className="fa-generic">
      {scalars.length > 0 && <KV rows={scalars.filter(([k]) => !EXPLAIN_KEYS.test(k)).map(([k, v]) => [humanKey(k), typeof v === 'object' ? <GenericValue value={v} onGo={onGo} /> : (/offset$/i.test(k) && onGo && typeof v === 'number' ? <Offset value={v} onGo={onGo} /> : isAddressKey(k) && typeof v === 'number' ? `0x${v.toString(16)}` : String(v))])} />}
      {scalars.some(([k]) => EXPLAIN_KEYS.test(k)) && <details className="fa-pdbgroup"><summary>Notes</summary>{scalars.filter(([k]) => EXPLAIN_KEYS.test(k)).map(([k, v]) => <p key={k} className="fa-note">{String(v)}</p>)}</details>}
      {nested.map(([k, v]) => (
        <div key={k} className="fa-generic-sub">
          <h4>{humanKey(k)}{Array.isArray(v) ? <span className="fa-count-badge">{v.length}</span> : null}</h4>
          <GenericValue value={v} name={k} depth={depth + 1} onGo={onGo} />
        </div>
      ))}
    </div>
  );
}

const ACRONYMS = /\b(Aslr|Dep|Cfg|Rva|Va|Pe|Tls|Guid|Id|Pdb|Clr|Crc|Utc|Url|Ip|Dll|Exe|Api|Iat|Cet|Seh|Gs|Nx|Uuid|Sha\d*|Md5|Rsa|Os|Cpu|Elf|Abi)\b/g;
export function humanKey(k) {
  const s = String(k).replace(/_/g, ' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
  const t = s.charAt(0).toUpperCase() + s.slice(1);
  return t.replace(ACRONYMS, (m) => m.toUpperCase());
}
/** Keys whose numeric values are addresses / offsets: shown in hex. */
export const isAddressKey = (k) => /(^|[a-z])(rva|va|offset|address|addr|base|entry|pointer|ptr)$/i.test(String(k)) || /^(rva|va|offset)/i.test(String(k));

export function jsonReplacer(k, v) {
  if (typeof v === 'bigint') return `0x${v.toString(16)}`;
  if (v && typeof v === 'object' && ArrayBuffer.isView(v)) return `(${v.length} bytes)`;
  return v;
}

export const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
