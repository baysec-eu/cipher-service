// Compare: a second input decoded with the same format, diffed against the
// current tree by key path.
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Upload, X } from 'lucide-react';
import { diffTrees, unpackModel } from './treeModel.js';

const ROW_H = 24;
const PREV = 160;
const cut = (v) => (v === undefined ? '' : v.length > PREV ? `${v.slice(0, PREV)}...` : v).replace(/\r?\n/g, ' ↵ ');

export default function ComparePane({ client, base, viewerId, viewerLabel, readFile, onClose, onSelectPath }) {
  const [text, setText] = useState('');
  const [blob, setBlob] = useState(null); // { name, input }
  const [other, setOther] = useState(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [onlyChanged, setOnlyChanged] = useState(true);
  const [arrays, setArrays] = useState('index');
  const fileRef = useRef(null);
  const scroller = useRef(null);
  const [top, setTop] = useState(0);
  const input = blob ? blob.input : text;

  useEffect(() => {
    let live = true;
    if (!input || (typeof input === 'string' && !input.trim())) { setOther(null); setErr(''); return undefined; }
    const t = setTimeout(async () => {
      setBusy(true);
      try {
        const r = await client.call('parse', { input, viewer: viewerId });
        const m = await unpackModel(r.result.packed);
        if (live) { setOther(m.root); setErr(r.result.ok || m.size > 1 ? '' : (r.result.warnings || []).join(' ') || `Not ${viewerLabel}`); }
      } catch (e) { if (live) setErr(e.message || String(e)); }
      if (live) setBusy(false);
    }, 250);
    return () => { live = false; clearTimeout(t); };
  }, [input, viewerId, viewerLabel, client]);

  const diff = useMemo(() => (other && base ? diffTrees(base, other, { arrays }) : null), [base, other, arrays]);
  const rows = useMemo(() => {
    if (!diff) return [];
    return onlyChanged ? diff.rows.filter((r) => r.status !== 'same' || r.sub) : diff.rows;
  }, [diff, onlyChanged]);

  const h = 360;
  const first = Math.max(0, Math.floor(top / ROW_H) - 6);
  const last = Math.min(rows.length, Math.ceil((top + h) / ROW_H) + 6);
  const items = [];
  for (let i = first; i < last; i++) {
    const r = rows[i];
    items.push(
      <div key={i} className={`sv-drow ${r.status}`} style={{ top: i * ROW_H }} onClick={() => r.a && onSelectPath && onSelectPath(r.path)} title={r.path}>
        <span className="sv-dmark">{r.status === 'added' ? '+' : r.status === 'removed' ? '-' : r.status === 'changed' ? '~' : r.sub ? '.' : ' '}</span>
        <span className="sv-dkey" style={{ paddingLeft: r.depth * 14 }}>{r.key}</span>
        <span className="sv-da">{r.a ? cut(r.a.value) : ''}{r.a && r.typeChanged && <em className="sv-dtype">{r.a.type}</em>}</span>
        <span className="sv-db">{r.b ? cut(r.b.value) : ''}{r.b && r.typeChanged && <em className="sv-dtype">{r.b.type}</em>}</span>
      </div>,
    );
  }
  return (
    <section className="sv-compare">
      <div className="sv-sec-head">
        <h3>Compare</h3>
        <span className="sv-dim">{`decoded as ${viewerLabel}`}</span>
        {diff && (
          <span className="sv-dcounts">
            <span className="added">{`+${diff.counts.added}`}</span>
            <span className="removed">{`-${diff.counts.removed}`}</span>
            <span className="changed">{`~${diff.counts.changed}`}</span>
          </span>
        )}
        <label className="sv-check"><input type="checkbox" checked={onlyChanged} onChange={(e) => setOnlyChanged(e.target.checked)} /> Changed only</label>
        <div className="sv-seg" title="How list elements are paired">
          <button type="button" className={arrays === 'index' ? 'on' : ''} onClick={() => setArrays('index')} title="Pair list elements by position">By index</button>
          <button type="button" className={arrays === 'content' ? 'on' : ''} onClick={() => setArrays('content')} title="Pair list elements by an id / key / name member or by content, so an insertion does not shift everything after it">By content</button>
        </div>
        <button type="button" className="sv-ibtn" onClick={onClose} title="Close compare"><X size={14} /></button>
      </div>
      <div className="sv-cmp-in">
        {blob ? (
          <div className="sv-blob">{blob.name}<button type="button" className="sv-ibtn" onClick={() => setBlob(null)} title="Clear" aria-label="Clear"><X size={12} /></button></div>
        ) : (
          <textarea
            className="sv-cmp-area"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Second input to compare"
            spellCheck={false}
            onDragOver={(e) => e.preventDefault()}
            onDrop={async (e) => { e.preventDefault(); const f = e.dataTransfer.files && e.dataTransfer.files[0]; if (f) setBlob({ name: f.name, input: await readFile(f) }); }}
          />
        )}
        <input ref={fileRef} type="file" hidden onChange={async (e) => { const f = e.target.files && e.target.files[0]; e.target.value = ''; if (f) setBlob({ name: f.name, input: await readFile(f) }); }} />
        <button type="button" className="sv-btn" onClick={() => fileRef.current && fileRef.current.click()}><Upload size={13} /> Open file</button>
        {busy && <span className="sv-spin" />}
      </div>
      {err && <div className="sv-warn">{err}</div>}
      {diff && (
        <>
          <div className="sv-dhead"><span /><span>Key</span><span>Current</span><span>Second</span></div>
          <div className="sv-diff" ref={scroller} style={{ height: Math.min(h, rows.length * ROW_H + 4) }} onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
            <div style={{ height: rows.length * ROW_H, position: 'relative' }}>{items}</div>
            {!rows.length && <div className="sv-dim sv-pad">Identical</div>}
          </div>
        </>
      )}
    </section>
  );
}
