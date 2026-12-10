// Grouped, searchable list of every decoder; forces the chosen one.
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, Search } from 'lucide-react';

const GROUP_ORDER = ['Text formats', 'Tokens', 'Network auth', 'PKI and keys', 'Serialized objects', 'Binary formats'];

export default function FormatPicker({ formats, ranked, current, onPick }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [hi, setHi] = useState(0);
  const box = useRef(null);
  const input = useRef(null);
  const conf = useMemo(() => new Map((ranked || []).map((r) => [r.id, r.confidence])), [ranked]);

  useEffect(() => {
    if (!open) return undefined;
    const off = (e) => { if (box.current && !box.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', off);
    setTimeout(() => input.current && input.current.focus(), 0);
    return () => document.removeEventListener('mousedown', off);
  }, [open]);

  const groups = useMemo(() => {
    const qq = q.trim().toLowerCase();
    const list = (formats || []).filter((f) => !qq || f.label.toLowerCase().includes(qq) || f.id.includes(qq) || String(f.group || '').toLowerCase().includes(qq));
    const by = new Map();
    for (const f of list) {
      const g = f.group || 'Other';
      if (!by.has(g)) by.set(g, []);
      by.get(g).push(f);
    }
    for (const arr of by.values()) arr.sort((a, b) => (conf.get(b.id) || 0) - (conf.get(a.id) || 0) || a.label.localeCompare(b.label));
    return [...by.entries()].sort((a, b) => {
      const ia = GROUP_ORDER.indexOf(a[0]); const ib = GROUP_ORDER.indexOf(b[0]);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a[0].localeCompare(b[0]);
    });
  }, [formats, q, conf]);
  const flat = useMemo(() => groups.flatMap(([, l]) => l), [groups]);
  useEffect(() => setHi(0), [q]);

  const choose = (f) => { setOpen(false); setQ(''); onPick(f); };
  const onKey = (e) => {
    if (e.key === 'Escape') { setOpen(false); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); setHi((h) => Math.min(flat.length - 1, h + 1)); }
    if (e.key === 'ArrowUp') { e.preventDefault(); setHi((h) => Math.max(0, h - 1)); }
    if (e.key === 'Enter' && flat[hi]) { e.preventDefault(); choose(flat[hi]); }
  };
  const cur = (formats || []).find((f) => f.id === current);
  let idx = -1;
  return (
    <div className="sv-picker" ref={box}>
      <button type="button" className={`sv-btn ${open ? 'on' : ''}`} onClick={() => setOpen((o) => !o)} title="Force a decoder" aria-haspopup="listbox" aria-expanded={open}>
        {cur ? cur.label : 'Choose format'} <ChevronDown size={13} />
      </button>
      {open && (
        <div className="sv-pop" onKeyDown={onKey}>
          <div className="sv-pop-search"><Search size={13} /><input ref={input} value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${formats.length} formats`} aria-label="Search formats" /></div>
          <div className="sv-pop-list" role="listbox">
            {!flat.length && <div className="sv-pop-empty">No format matches</div>}
            {groups.map(([g, list]) => (
              <div key={g} className="sv-pop-group">
                <div className="sv-pop-gl">{g}</div>
                {list.map((f) => {
                  idx++;
                  const c = conf.get(f.id);
                  const my = idx;
                  return (
                    <button key={f.id} type="button" role="option" aria-selected={f.id === current} className={`sv-pop-item ${f.id === current ? 'cur' : ''} ${my === hi ? 'hi' : ''}`} onMouseEnter={() => setHi(my)} onClick={() => choose(f)}>
                      <span>{f.label}</span>
                      {c ? <span className="sv-pop-conf">{`${Math.round(c * 100)}%`}</span> : null}
                    </button>
                  );
                })}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
