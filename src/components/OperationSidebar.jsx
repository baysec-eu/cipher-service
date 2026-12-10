import React, { useState, useMemo, useRef, useEffect, useCallback } from 'react';
import { Search, ArrowRight, ArrowLeft, ChevronRight, ChevronDown, X } from 'lucide-react';
import { buildSearchIndex, searchOperations } from '../lib/opSearch.js';
import { groupOperations, categoryLabel } from '../lib/opCategories.js';
import './OperationSidebar.css';

const GROUP_STATE_KEY = 'cipher-op-groups-open';

const readOpenGroups = () => {
  try {
    const raw = localStorage.getItem(GROUP_STATE_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(arr) ? arr : []);
  } catch { return new Set(); }
};
const writeOpenGroups = (set) => {
  try { localStorage.setItem(GROUP_STATE_KEY, JSON.stringify([...set])); } catch { /* storage unavailable */ }
};

// Operation catalogue: search with ranking, grouped and collapsible category
// tree, and a keyboard-navigable listbox. Arrow keys move the highlight, Enter
// adds the highlighted operation (to the recipe in Linear, as a node in
// Graph), Escape clears the search. Items stay draggable onto the recipe,
// into loops and onto the graph canvas.
const OperationSidebar = ({ operations, viewMode, onAdd }) => {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(-1);
  const [openGroups, setOpenGroups] = useState(readOpenGroups);
  const listRef = useRef(null);
  const inputRef = useRef(null);

  const index = useMemo(() => buildSearchIndex(operations), [operations]);
  const tree = useMemo(() => groupOperations(operations), [operations]);
  const results = useMemo(() => (query.trim() ? searchOperations(index, query) : null), [index, query]);

  // Flat list of the options currently visible, in display order.
  const visible = useMemo(() => {
    if (results) return results;
    const out = [];
    for (const g of tree) {
      if (!openGroups.has(g.id)) continue;
      for (const sg of g.subgroups) out.push(...sg.ops);
    }
    return out;
  }, [results, tree, openGroups]);

  // Map op object -> visible position (an id can exist twice in the catalogue).
  const positionOf = useMemo(() => {
    const m = new Map();
    visible.forEach((op, i) => m.set(op, i));
    return m;
  }, [visible]);

  useEffect(() => { setActive(results && results.length ? 0 : -1); }, [query]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (active < 0 || !listRef.current) return;
    const el = listRef.current.querySelector(`[data-opt="${active}"]`);
    if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest' });
  }, [active]);

  const toggleGroup = useCallback((id) => {
    setOpenGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      writeOpenGroups(next);
      return next;
    });
  }, []);

  const add = useCallback((op) => { if (op && onAdd) onAdd(op); }, [onAdd]);

  const onKeyDown = (e, fromInput) => {
    const n = visible.length;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (n) setActive((a) => (a < 0 ? 0 : Math.min(n - 1, a + 1)));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (n) setActive((a) => (a <= 0 ? 0 : a - 1));
    } else if (!fromInput && e.key === 'Home') {
      e.preventDefault(); if (n) setActive(0);
    } else if (!fromInput && e.key === 'End') {
      e.preventDefault(); if (n) setActive(n - 1);
    } else if (e.key === 'Enter') {
      if (e.target !== e.currentTarget && !fromInput) return; // a focused group header button
      e.preventDefault();
      const op = active >= 0 ? visible[active] : (results && results[0]);
      add(op);
    } else if (e.key === 'Escape') {
      if (query) { e.preventDefault(); setQuery(''); setActive(-1); if (!fromInput && inputRef.current) inputRef.current.focus(); }
      else if (active >= 0) { e.preventDefault(); setActive(-1); }
    }
  };

  const activeId = active >= 0 && visible[active] ? `op-opt-${active}` : undefined;

  const renderItem = (op, showCategory) => {
    const pos = positionOf.get(op);
    return (
      <li
        key={`${op.category}-${op.id}`}
        id={`op-opt-${pos}`}
        data-opt={pos}
        role="option"
        aria-selected={pos === active}
        className={`operation-item ${op.type}${pos === active ? ' is-active' : ''}`}
        draggable
        onDragStart={(e) => {
          e.dataTransfer.setData('application/json', JSON.stringify(op));
          e.dataTransfer.effectAllowed = 'copy';
          try { window.getSelection().removeAllRanges(); } catch { /* ignore */ }
          document.body.classList.add('is-dragging-op');
        }}
        onDragEnd={() => document.body.classList.remove('is-dragging-op')}
        onClick={() => { setActive(pos); add(op); }}
        title={viewMode === 'graph' ? `Add ${op.name} to the graph (or drag it onto the canvas)` : `Add ${op.name} to the recipe (or drag it into a loop)`}
      >
        <span className="op-name">{op.name}</span>
        {showCategory && <span className="op-cat">{categoryLabel(op.category)}</span>}
        {op.type === 'encode' && <ArrowRight size={13} className="op-dir op-dir-encode" aria-label="encodes" />}
        {op.type === 'decode' && <ArrowLeft size={13} className="op-dir op-dir-decode" aria-label="decodes" />}
      </li>
    );
  };

  return (
    <div className="op-sidebar">
      <div className="op-search">
        <Search size={16} className="op-search-icon" aria-hidden="true" />
        <input
          ref={inputRef}
          type="text"
          placeholder="Search operations..."
          className="search-box"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => onKeyDown(e, true)}
          role="combobox"
          aria-expanded={visible.length > 0}
          aria-controls="op-listbox"
          aria-activedescendant={activeId}
          aria-autocomplete="list"
          aria-label="Search operations"
          title={viewMode === 'graph' ? 'Click, Enter or drag to add a node' : 'Click or Enter to add, drag into a loop'}
          spellCheck={false}
          autoComplete="off"
        />
        {query && (
          <button className="op-search-clear" onClick={() => { setQuery(''); setActive(-1); inputRef.current && inputRef.current.focus(); }} title="Clear search (Esc)" aria-label="Clear search">
            <X size={14} />
          </button>
        )}
      </div>

      <div
        ref={listRef}
        id="op-listbox"
        role="listbox"
        aria-label="Operations"
        tabIndex={0}
        aria-activedescendant={activeId}
        className="op-listbox"
        onKeyDown={(e) => onKeyDown(e, false)}
        onFocus={() => { if (active < 0 && visible.length) setActive(0); }}
      >
        {results ? (
          results.length ? (
            <>
              <div className="op-results-count">{results.length} match{results.length === 1 ? '' : 'es'}</div>
              <ul className="operation-list" role="presentation">
                {results.map((op) => renderItem(op, true))}
              </ul>
            </>
          ) : (
            <div className="op-no-matches">No matches for "{query.trim()}"</div>
          )
        ) : (
          tree.map((g) => {
            const open = openGroups.has(g.id);
            return (
              <div key={g.id} className="operation-category op-group" role="group" aria-labelledby={`op-g-${g.id}`}>
                <button
                  id={`op-g-${g.id}`}
                  className="op-group-header"
                  aria-expanded={open}
                  onClick={() => toggleGroup(g.id)}
                  onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') e.stopPropagation(); }}
                >
                  {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                  <span className="op-group-label">{g.label}</span>
                  <span className="op-group-count">{g.count}</span>
                </button>
                {open && g.subgroups.map((sg) => (
                  <div key={sg.category} className="op-subgroup">
                    {g.subgroups.length > 1 && <div className="op-subgroup-label">{sg.label}</div>}
                    <ul className="operation-list" role="presentation">
                      {sg.ops.map((op) => renderItem(op, false))}
                    </ul>
                  </div>
                ))}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};

export default OperationSidebar;
