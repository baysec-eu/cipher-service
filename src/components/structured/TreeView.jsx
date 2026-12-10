// Virtualised, collapsible tree over a flat model (see treeModel.js).
import React, { useEffect, useRef, useState, useCallback } from 'react';
import { ChevronRight, ChevronDown, Copy, Link2, Braces, Layers, Send } from 'lucide-react';
import { hasKids } from './treeModel.js';
import { vscroll, scrollFor } from './vscroll.js';

export const ROW_H = 26;
const PREVIEW = 240;

const typeTone = (t) => {
  const s = String(t || '').toLowerCase();
  if (/^(object|map|dict|struct|record|element|section|table|header|message|class)/.test(s)) return 'obj';
  if (/^(array|list|seq|tuple|set|items)/.test(s)) return 'arr';
  if (/^(str|text|string|char|utf)/.test(s)) return 'str';
  if (/^(int|uint|float|double|num|long|short|byte|big|var|real|dec)/.test(s)) return 'num';
  if (/^(bool|null|nil|none)/.test(s)) return 'kw';
  if (/(time|date)/.test(s)) return 'time';
  if (/(bytes|binary|blob|hex|base64|oid|der)/.test(s)) return 'bin';
  return '';
};

function preview(v) {
  if (v === undefined) return null;
  const one = v.length > PREVIEW ? v.slice(0, PREVIEW) : v;
  return one.replace(/\r?\n/g, ' ↵ ').replace(/\t/g, ' ');
}

export default function TreeView({ model, rows, expanded, selected, matches, current, onToggle, onSelect, onAction, scrollKey, onSlash }) {
  const ref = useRef(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(400);

  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setHeight(el.clientHeight || 400));
    ro.observe(el);
    setHeight(el.clientHeight || 400);
    return () => ro.disconnect();
  }, []);

  // index of the selected id inside rows (binary search: rows are ascending)
  const indexOf = useCallback((id) => {
    let lo = 0, hi = rows.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (rows[mid] === id) return mid;
      if (rows[mid] < id) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
  }, [rows]);

  // keep the selection in view when it is set from outside (search, hex, findings)
  useEffect(() => {
    if (selected < 0 || !ref.current) return;
    const idx = indexOf(selected);
    if (idx < 0) return;
    const el = ref.current;
    const y = idx * ROW_H;
    const v = vscroll(rows.length * ROW_H, el.clientHeight, el.scrollTop);
    if (y < v.top || y + ROW_H > v.top + el.clientHeight) el.scrollTop = scrollFor(rows.length * ROW_H, el.clientHeight, y - el.clientHeight / 3);
  }, [scrollKey, selected, indexOf]); // eslint-disable-line react-hooks/exhaustive-deps

  const onKey = (e) => {
    if (e.key === '/') { e.preventDefault(); if (onSlash) onSlash(); return; }
    if (!rows.length) return;
    let idx = indexOf(selected);
    const page = Math.max(1, Math.floor(height / ROW_H) - 1);
    const go = (i) => { e.preventDefault(); const j = Math.max(0, Math.min(rows.length - 1, i)); onSelect(rows[j], true); };
    if (e.key === 'ArrowDown') return go(idx < 0 ? 0 : idx + 1);
    if (e.key === 'ArrowUp') return go(idx < 0 ? 0 : idx - 1);
    if (e.key === 'PageDown') return go(idx + page);
    if (e.key === 'PageUp') return go(idx - page);
    if (e.key === 'Home') return go(0);
    if (e.key === 'End') return go(rows.length - 1);
    if (idx < 0) return;
    const id = rows[idx];
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      if (hasKids(model, id) && !expanded[id]) onToggle(id);
      else if (hasKids(model, id)) go(idx + 1);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      if (hasKids(model, id) && expanded[id]) onToggle(id);
      else if (model.parent[id] > 0) onSelect(model.parent[id], true);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (hasKids(model, id)) onToggle(id);
      else onAction('detail', id);
    }
  };

  const vs = vscroll(rows.length * ROW_H, height, top);
  const first = Math.max(0, Math.floor(vs.top / ROW_H) - 8);
  const last = Math.min(rows.length, Math.ceil((vs.top + height) / ROW_H) + 8);
  const items = [];
  for (let k = first; k < last; k++) {
    const id = rows[k];
    const n = model.nodes[id];
    const kids = hasKids(model, id);
    const open = kids && expanded[id];
    const isSel = id === selected;
    const isMatch = matches && matches.has(id);
    const childCount = kids ? countKids(model, id) : 0;
    const tone = typeTone(n.type);
    items.push(
      <div
        key={id}
        className={`sv-row ${isSel ? 'sel' : ''} ${isMatch ? 'match' : ''} ${id === current ? 'cur' : ''} ${n.flag ? `flag-${n.flag}` : ''}`}
        style={{ top: k * ROW_H + vs.offset, paddingLeft: 6 + model.depth[id] * 16 }}
        onClick={() => onSelect(id, false)}
        onDoubleClick={() => kids && onToggle(id)}
        role="treeitem"
        aria-level={model.depth[id] + 1}
        aria-expanded={kids ? !!open : undefined}
        aria-selected={isSel}
      >
        <span className="sv-tog" onClick={(e) => { e.stopPropagation(); if (kids) onToggle(id); }}>
          {kids ? (open ? <ChevronDown size={13} /> : <ChevronRight size={13} />) : null}
        </span>
        <span className="sv-key" title={n.help || undefined}>{n.key}</span>
        {n.type && <span className={`sv-type ${tone}`}>{n.type}</span>}
        {kids && !open && <span className="sv-count">{childCount}</span>}
        {n.value !== undefined && <span className={`sv-val ${tone}`}>{preview(n.value)}{n.value.length > PREVIEW && <span className="sv-more">{`+${(n.value.length - PREVIEW).toLocaleString()}`}</span>}</span>}
        {n.note && <span className="sv-note" title={n.help ? `${n.note}\n${n.help}` : n.note}>{n.note}</span>}
        {n.flag && n.flag !== 'info' && <span className={`sv-flag ${n.flag}`}>{n.flag}</span>}
        {isSel && (
          <span className="sv-acts" onClick={(e) => e.stopPropagation()}>
            {n.value !== undefined && <button type="button" title="Copy value" onClick={() => onAction('copyValue', id)}><Copy size={12} /></button>}
            <button type="button" title="Copy path" onClick={() => onAction('copyPath', id)}><Link2 size={12} /></button>
            <button type="button" title="Copy subtree as JSON" onClick={() => onAction('copyJson', id)}><Braces size={12} /></button>
            {n.value !== undefined && <button type="button" title="Open as... (detect the format of this value and open it as a nested level)" onClick={() => onAction('openAs', id)}><Layers size={12} /></button>}
            {n.value !== undefined && <button type="button" title="Send to Workbench input" onClick={() => onAction('send', id)}><Send size={12} /></button>}
          </span>
        )}
      </div>,
    );
  }
  return (
    <div
      className="sv-tree"
      ref={ref}
      tabIndex={0}
      role="tree"
      aria-label="Decoded structure"
      onScroll={(e) => setTop(e.currentTarget.scrollTop)}
      onKeyDown={onKey}
    >
      <div style={{ height: vs.height, position: 'relative', minWidth: '100%' }}>{items}</div>
    </div>
  );
}

function countKids(m, id) {
  let c = 0;
  for (let k = id + 1; k < m.end[id]; k = m.end[k]) c++;
  return c;
}
