import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Copy, CopyPlus, Replace, Trash2, X, Maximize2, Minimize2, LocateFixed } from 'lucide-react';
import { buildSearchIndex, searchOperations } from '../lib/opSearch.js';
import { renderValue, defaultView, compareValues, compareSummary, hexWindow, valueBytes } from '../lib/valueView.js';
import { SendToMenu } from './shared/index.js';
import './GraphInspector.css';

/**
 * Operation picker (search + list): "add at cursor", "add from a dropped
 * wire" and "Replace operation". Enter picks the highlighted entry, Esc closes.
 */
export const OpPicker = ({ operations, onPick, onClose, placeholder = 'Search operations', style, preferIds = null, title = '' }) => {
  const [q, setQ] = useState('');
  const [hi, setHi] = useState(0);
  const inputRef = useRef(null);
  const rootRef = useRef(null);
  const index = useMemo(() => buildSearchIndex(operations || []), [operations]);
  const list = useMemo(() => {
    let res = q.trim() ? searchOperations(index, q, { limit: 40 }).map((r) => r.op || r) : (operations || []).slice(0, 0);
    if (!q.trim() && preferIds) res = (operations || []).filter((o) => preferIds.has(o.id)).slice(0, 12);
    return res.filter((o) => o && o.id).slice(0, 40);
  }, [q, index, operations, preferIds]);
  useEffect(() => { inputRef.current && inputRef.current.focus(); }, []);
  useEffect(() => { setHi(0); }, [q]);
  useEffect(() => {
    const onDown = (e) => { if (rootRef.current && !rootRef.current.contains(e.target)) onClose(); };
    document.addEventListener('mousedown', onDown, true);
    return () => document.removeEventListener('mousedown', onDown, true);
  }, [onClose]);
  return (
    <div className="op-picker" style={style} ref={rootRef} role="dialog" aria-label={title || 'Pick an operation'}
      onMouseDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()} onWheel={(e) => e.stopPropagation()}>
      {title && <div className="op-picker-title">{title}</div>}
      <input ref={inputRef} className="op-picker-input" value={q} placeholder={placeholder} aria-label={placeholder} spellCheck={false}
        onChange={(e) => setQ(e.target.value)}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === 'Escape') { e.preventDefault(); onClose(); }
          else if (e.key === 'ArrowDown') { e.preventDefault(); setHi((h) => Math.min(list.length - 1, h + 1)); }
          else if (e.key === 'ArrowUp') { e.preventDefault(); setHi((h) => Math.max(0, h - 1)); }
          else if (e.key === 'Enter' && list[hi]) { e.preventDefault(); onPick(list[hi]); }
        }} />
      <ul className="op-picker-list" role="listbox">
        {list.map((o, i) => (
          <li key={o.id} role="option" aria-selected={i === hi}>
            <button type="button" className={i === hi ? 'is-hi' : ''} onMouseEnter={() => setHi(i)} onClick={() => onPick(o)}>
              <span className="op-picker-name">{o.name}</span>
              {o.category && <span className="op-picker-cat">{o.category}</span>}
            </button>
          </li>
        ))}
        {!list.length && q.trim() && <li className="op-picker-empty">No operation matches</li>}
      </ul>
    </div>
  );
};

const VIEWS = [['text', 'Text'], ['hex', 'Hex'], ['base64', 'Base64'], ['hexdump', 'Hexdump']];

/** Full value of a node / wire with Text / Hex / Base64 / Hexdump and Copy. */
export const ValueView = ({ value, label = 'Value', error = '', onExpand, expanded = false }) => {
  const [view, setView] = useState(() => defaultView(value));
  const [copied, setCopied] = useState(false);
  const has = value !== undefined && value !== null && !(typeof value === 'string' && value === '');
  const text = has ? renderValue(value, view) : '';
  const size = has ? valueBytes(value).length : 0;
  return (
    <section className={`gi-section gi-value${expanded ? ' is-expanded' : ''}`}>
      <div className="gi-section-head">
        <span className="gi-section-title">{label}</span>
        {has && <span className="gi-meta">{size.toLocaleString('en-US')} bytes{typeof value === 'string' ? `, ${value.length.toLocaleString('en-US')} chars` : ''}</span>}
        <div className="gi-seg" role="radiogroup" aria-label="Value view">
          {VIEWS.map(([k, l]) => <button key={k} type="button" role="radio" aria-checked={view === k} className={view === k ? 'on' : ''} onClick={() => setView(k)}>{l}</button>)}
        </div>
        <button type="button" className="gi-icon" disabled={!has} title={copied ? 'Copied' : 'Copy what is shown'} aria-label="Copy the value"
          onClick={() => { try { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1200); } catch { /* ignore */ } }}><Copy size={13} /></button>
        <SendToMenu className="gi-send" getValue={() => value} disabled={!has} meta={{ name: `${String(label).toLowerCase().replace(/[^a-z0-9]+/g, '-')}.bin` }} targets={['workbench', 'files', 'data', 'steganography']} />
        {onExpand && <button type="button" className="gi-icon" title={expanded ? 'Restore (Esc)' : 'Maximise the value view'} aria-label={expanded ? 'Restore the value view' : 'Maximise the value view'} onClick={onExpand}>{expanded ? <Minimize2 size={13} /> : <Maximize2 size={13} />}</button>}
      </div>
      {error ? <pre className="gi-error">{error}</pre> : has ? <textarea className="gi-value-text" readOnly value={text} spellCheck={false} aria-label={`${label} (${view})`} /> : <div className="gi-empty">No value yet</div>}
    </section>
  );
};

/** Compare two values byte for byte. */
export const CompareView = ({ a, b, nameA, nameB }) => {
  const r = compareValues(a, b);
  const wa = r.equal ? null : hexWindow(a, r.offset);
  const wb = r.equal ? null : hexWindow(b, r.offset);
  return (
    <div className={`gi-compare ${r.equal ? 'is-equal' : 'is-diff'}`} role="status">
      <div className="gi-compare-sum">{compareSummary(r)}</div>
      {!r.equal && (
        <div className="gi-compare-cols">
          <div><div className="gi-meta">{nameA} @ {wa.start}</div><code>{wa.hex || '(end)'}</code></div>
          <div><div className="gi-meta">{nameB} @ {wb.start}</div><code>{wb.hex || '(end)'}</code></div>
        </div>
      )}
    </div>
  );
};

/**
 * Inspector for the selected node (or wire): actions, every parameter with
 * the full field, the full value (Text / Hex / Base64 / Hexdump) and Compare.
 */
const GraphInspector = ({
  node, wire, nodes, operations, getValue, getError, renderParams, storeAsControl,
  onClose, onDuplicate, onDelete, onReplace, onShow, expandedOnCanvas, onToggleExpand, locked,
}) => {
  const [replacing, setReplacing] = useState(false);
  const [compareId, setCompareId] = useState('');
  const [maxValue, setMaxValue] = useState(false);
  useEffect(() => { setReplacing(false); setMaxValue(false); }, [node && node.id, wire && wire.id]);
  useEffect(() => {
    if (!maxValue) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); setMaxValue(false); } };
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, [maxValue]);

  if (wire) {
    const from = nodes.find((n) => n.id === wire.from);
    const to = nodes.find((n) => n.id === wire.to);
    return (
      <div className="graph-inspector" aria-label="Inspector" onKeyDown={(e) => { if (e.key === 'Escape' && !maxValue) { e.stopPropagation(); onClose(); } }}>
        <div className="gi-head">
          <span className="gi-title">Wire</span>
          <span className="gi-sub">{from ? from.name : wire.from} to {to ? to.name : wire.to}{wire.toPort && wire.toPort !== 'input' ? ` (${wire.toPort})` : ''}</span>
          <button type="button" className="gi-icon" onClick={onClose} title="Close (Esc)" aria-label="Close the inspector"><X size={14} /></button>
        </div>
        <ValueView key={`w-${wire.id}`} value={getValue(wire.from)} label="Value on this wire" error={getError(wire.from)} expanded={maxValue} onExpand={() => setMaxValue((m) => !m)} />
      </div>
    );
  }
  if (!node) return null;
  const op = node.operation || {};
  const canEdit = !locked && node.type !== 'input' && node.type !== 'output';
  const others = nodes.filter((n) => n.id !== node.id && getValue(n.id) !== undefined);
  const other = others.find((n) => n.id === compareId);
  return (
    <div className={`graph-inspector${maxValue ? ' has-max' : ''}`} aria-label={`Inspector: ${node.name}`}
      onKeyDown={(e) => { if (e.key === 'Escape' && !maxValue && !replacing && !e.defaultPrevented && !(e.target && e.target.tagName === 'SELECT')) { e.stopPropagation(); onClose(); } }}>
      <div className="gi-head">
        <span className="gi-title" title={node.name}>{node.name}</span>
        {op.id && op.name && op.name !== node.name && <span className="gi-sub">{op.name}</span>}
        <div className="gi-actions">
          {onShow && <button type="button" className="gi-icon" onClick={onShow} title="Show on the canvas" aria-label="Show the node on the canvas"><LocateFixed size={13} /></button>}
          {onToggleExpand && node.type !== 'input' && node.type !== 'output' && <button type="button" className="gi-icon" onClick={onToggleExpand} title={expandedOnCanvas ? 'Compact node on the canvas' : 'Expand the node on the canvas (edit there)'} aria-pressed={expandedOnCanvas} aria-label="Expand the node on the canvas">{expandedOnCanvas ? <Minimize2 size={13} /> : <Maximize2 size={13} />}</button>}
          {canEdit && node.type === 'operation' && !node.loop && <button type="button" className="gi-btn" onClick={() => setReplacing((r) => !r)} title="Replace the operation, keep the wires and same-named parameters"><Replace size={13} /> Replace</button>}
          {canEdit && <button type="button" className="gi-btn" onClick={onDuplicate} title="Duplicate (Ctrl/Cmd+D)"><CopyPlus size={13} /> Duplicate</button>}
          {canEdit && <button type="button" className="gi-icon danger" onClick={onDelete} title="Delete node (Del)" aria-label={`Delete ${node.name}`}><Trash2 size={13} /></button>}
          <button type="button" className="gi-icon" onClick={onClose} title="Close (Esc)" aria-label="Close the inspector"><X size={14} /></button>
        </div>
      </div>
      {replacing && (
        <OpPicker operations={(operations || []).filter((o) => o.type !== 'variable' && o.type !== 'sink')} title={`Replace ${node.name} with`} placeholder="Search the new operation"
          onPick={(o) => { setReplacing(false); onReplace(o); }} onClose={() => setReplacing(false)} style={{ position: 'relative' }} />
      )}
      {storeAsControl && <div className="gi-row">{storeAsControl}</div>}
      {!maxValue && renderParams && <section className="gi-section gi-params">{renderParams()}</section>}
      <ValueView key={node.id} value={getValue(node.id)} label={node.type === 'output' ? 'Output' : 'Output of this node'} error={getError(node.id)} expanded={maxValue} onExpand={() => setMaxValue((m) => !m)} />
      {!maxValue && others.length > 0 && (
        <section className="gi-section">
          <div className="gi-section-head">
            <span className="gi-section-title">Compare with</span>
            <select className="gi-select" value={compareId} onChange={(e) => setCompareId(e.target.value)} aria-label="Node to compare with">
              <option value="">choose a node</option>
              {others.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
            </select>
          </div>
          {other && <CompareView a={getValue(node.id)} b={getValue(other.id)} nameA={node.name} nameB={other.name} />}
        </section>
      )}
    </div>
  );
};

export default GraphInspector;
