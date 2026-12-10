// Disassembly tab of the File analyzer. The listing lives in a worker
// (lib/disasmCore.js) as a compact index; this view fetches windows of decoded
// rows on scroll, runs searches and the observation scan in bounded steps
// (with progress and Stop), and shows cross-references on demand.
import React, { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import { ArrowLeft, Copy, ChevronUp, ChevronDown, ChevronRight, X, Maximize2, Minimize2, Link2, Search, AlertTriangle, List } from 'lucide-react';
import { Note, ErrorBox } from './ui.jsx';
import { ApiDetail } from './WinApi.jsx';
import { midEllipsis } from '../../lib/disasm/names.js';
import { useActiveKeydown, useViewActive } from '../shared/index.js';

const ROW = 22;
const BLOCK = 400;
const MAXH = 6e6; // tallest scroll area; longer listings map scroll position to rows proportionally
const hex = (n) => `0x${Number(n).toString(16)}`;
const RAW_ARCHES = [
  { key: 'x64', label: 'x64', opts: { arch: 'x86', mode: '64' } },
  { key: 'x86', label: 'x86', opts: { arch: 'x86', mode: '32' } },
  { key: 'arm64', label: 'ARM64', opts: { arch: 'arm64', mode: 'arm' } },
];
const SERVED_GOTO = { has: (g) => SERVED.has(g), add: (g) => SERVED.add(g) };
const SERVED = new WeakSet();
const kindLabel = (k) => String(k || '').replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
const store = {
  get(k, d) { try { const v = window.localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { window.localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage unavailable */ } },
};
// label of a function start: demangled name, "entry" for the entry point
const fnLabel = (f) => {
  if (!f) return '';
  const nm = f.display || f.name || '';
  if (f.entry) return nm ? `${nm} (entry)` : 'entry';
  return nm || `sub_${f.address.toString(16)}`;
};


export function DisasmTab({ r, cx }) {
  const d = cx.disasm.state || { status: 'idle' };
  const raw = !(r.exe && !r.exe.error);
  const [arch, setArch] = useState((d.opts && d.opts.rawKey) || 'x64');
  const [base, setBase] = useState((d.opts && d.opts.base != null) ? hex(d.opts.base) : '0x0');
  const [baseErr, setBaseErr] = useState('');
  // focus mode: the tab covers the whole window (one-row toolbar, panels as a
  // drawer); the page's own focus mode (cx.setFocusMode) is switched with it
  // so nothing of the file header is laid out underneath
  // binaries disassemble as soon as the tab is opened; raw data waits for the architecture choice
  useEffect(() => { if (!raw && d.status === 'idle') cx.disasm.run({}); }, [raw, d.status]); // eslint-disable-line react-hooks/exhaustive-deps
  const [focus, setFocusState] = useState(false);
  // external jumps (cx.showAddress -> d.goto = { address, at }): each request is
  // served once (also across tab switches), by the listing mounted when or after it arrives
  const gotoDone = SERVED_GOTO;
  const setFocus = (on) => { setFocusState(!!on); if (typeof cx.setFocusMode === 'function') cx.setFocusMode(!!on); };
  useEffect(() => () => { if (typeof cx.setFocusMode === 'function' && cx.focusMode) cx.setFocusMode(false); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  // focus mode: Esc leaves it and the page does not scroll, only while this view is visible
  const viewActive = useViewActive();
  useActiveKeydown((e) => { if (e.key === 'Escape' && !(e.target && e.target.closest && e.target.closest('.fa-dz-list'))) setFocus(false); }, { enabled: focus });
  useEffect(() => {
    if (!focus || !viewActive) return undefined;
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => { document.body.style.overflow = prev; };
  }, [focus, viewActive]);
  const runRaw = () => {
    const b = /^(0x)?[0-9a-f]+$/i.test(base.trim()) ? parseInt(base.trim().replace(/^0x/i, ''), 16) : NaN;
    if (!Number.isFinite(b) || b < 0) { setBaseErr('Base address must be a hex number.'); return; }
    setBaseErr('');
    const a = RAW_ARCHES.find((x) => x.key === arch);
    cx.disasm.run({ raw: true, ...a.opts, base: b, rawKey: arch });
  };
  const slices = d.summary && d.summary.slices;
  return (
    <div className={`fa-dz ${focus ? 'focus' : ''}`}>
      {raw && (
        <div className="fa-toolbar fa-dz-raw">
          <span className="fa-dim">Treat as shellcode</span>
          <select className="fa-input narrow" value={arch} onChange={(e) => setArch(e.target.value)} aria-label="Architecture">
            {RAW_ARCHES.map((a) => <option key={a.key} value={a.key}>{a.label}</option>)}
          </select>
          <label className="fa-dz-field">Base <input className="fa-input narrow mono" value={base} onChange={(e) => setBase(e.target.value)} aria-label="Base address" onKeyDown={(e) => { if (e.key === 'Enter') runRaw(); }} /></label>
          <button type="button" className="fa-btn small primary" onClick={runRaw} disabled={d.status === 'running'}>Disassemble</button>
          {baseErr && <span className="fa-danger">{baseErr}</span>}
        </div>
      )}
      {d.status === 'running' && (
        <div className="fa-slow">
          <div className="fa-slow-head"><strong>Disassembling</strong><span className="fa-dim">{[d.progress && d.progress.phase, d.progress && d.progress.fraction != null ? `${Math.floor(d.progress.fraction * 100)}%` : null].filter(Boolean).join(' - ')}</span></div>
          <div className={`fa-progress ${d.progress && d.progress.fraction != null ? '' : 'indeterminate'}`} role="progressbar" aria-label="Disassembling" aria-valuemin={0} aria-valuemax={100} aria-valuenow={d.progress && d.progress.fraction != null ? Math.floor(d.progress.fraction * 100) : undefined}>
            <span style={d.progress && d.progress.fraction != null ? { width: `${Math.floor(d.progress.fraction * 100)}%` } : undefined} />
          </div>
          <div className="fa-row-actions"><button type="button" className="fa-btn small" onClick={cx.disasm.cancel}>Cancel</button></div>
        </div>
      )}
      {d.status === 'unavailable' && <Note>Disassembler unavailable.</Note>}
      {d.status === 'canceled' && <div className="fa-slow"><span className="fa-dim">Canceled.</span><div className="fa-row-actions"><button type="button" className="fa-btn small" onClick={() => (raw ? runRaw() : cx.disasm.run(d.opts || {}))}>Analyze again</button></div></div>}
      {d.status === 'error' && <ErrorBox>{`Disassembly failed: ${d.error}`}</ErrorBox>}
      {d.status === 'done' && d.summary && !d.summary.ok && <ErrorBox>{d.summary.error || 'This file could not be disassembled.'}</ErrorBox>}
      {d.status === 'done' && d.summary && d.summary.ok && (
        <Listing key={d.key} s={d.summary} listKey={d.key} cx={cx} callSites={d.callSites} focus={focus} setFocus={setFocus}
          gotoReq={d.goto} gotoDone={gotoDone}
          sliceSelect={slices && slices.length > 1 ? (
            <select className="fa-input narrow" value={d.summary.slice || ''} onChange={(e) => cx.disasm.run({ sliceCpu: e.target.value })} aria-label="Mach-O slice">
              {slices.map((x) => { const v = typeof x === 'string' ? x : x.value; return <option key={v} value={v}>{typeof x === 'string' ? x : x.label}</option>; })}
            </select>
          ) : null} />
      )}
    </div>
  );
}

function Listing({ s, listKey, cx, callSites, sliceSelect, focus, setFocus, gotoReq, gotoDone }) {
  const call = cx.disasm.call;
  const total = s.total;
  const scrollRef = useRef(null);
  const [viewH, setViewH] = useState(600);
  const [top, setTop] = useState(0);
  const [cur, setCur] = useState(s.entryIndex);
  const [sel, setSel] = useState(null); // [a, b]
  const [back, setBack] = useState([]);
  const [msg, setMsg] = useState('');
  const [q, setQ] = useState('');
  const [go, setGo] = useState('');
  const [api, setApi] = useState(null); // { name, module }
  const [fnq, setFnq] = useState('');
  const [sites, setSites] = useState(null); // { name, list }
  const [xref, setXref] = useState(null); // { title, data }
  const [searching, setSearching] = useState(null); // { fraction }
  const searchStop = useRef(false);
  const [obs, setObs] = useState(s.findings || []);
  const [scan, setScan] = useState(s.scanDone ? null : { fraction: 0 });
  const [stubsOpen, setStubsOpen] = useState(false);
  const [obsOpen, setObsOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const searchRef = useRef(null);
  const [winW, setWinW] = useState(typeof window !== 'undefined' ? window.innerWidth : 1500);
  const listActive = useViewActive();
  useEffect(() => { if (!listActive) return undefined; const f = () => setWinW(window.innerWidth); f(); window.addEventListener('resize', f); return () => window.removeEventListener('resize', f); }, [listActive]);
  // rail: characters that fit (monospace), for the middle ellipsis
  const [charW, setCharW] = useState(8);
  useEffect(() => {
    try {
      const el = railRef.current; if (!el) return;
      const c = document.createElement('canvas').getContext('2d');
      const st = getComputedStyle(el.querySelector('.fa-dz-fnitem') || el);
      c.font = `${st.fontWeight} ${st.fontSize} ${st.fontFamily}`;
      const w = c.measureText('0123456789').width / 10;
      if (w > 3) setCharW(w);
    } catch { /* keep the estimate */ }
  }, []);
  const [railW, setRailW] = useState(() => store.get('cipher.dz.railW', 260));
  const [railCur, setRailCur] = useState(0);
  const [railOpen, setRailOpen] = useState(false); // phone layout only: the function list as a full-screen sheet
  const cache = useRef(new Map());
  const pending = useRef(new Set());
  const bodyRef = useRef(null);
  const [, bump] = useState(0);
  const scaled = total * ROW > MAXH;
  const height = scaled ? MAXH : total * ROW;
  const inView = Math.ceil(viewH / ROW) + 1;
  const first = scaled ? Math.round((top / Math.max(1, height - viewH)) * Math.max(0, total - inView + 1)) : Math.floor(top / ROW);
  const last = Math.min(total, first + inView + 2);
  const fnAt = useMemo(() => new Map(s.functions.map((f) => [f.address, f])), [s.functions]);
  const secOf = useCallback((i) => s.sections.find((x) => i >= x.start && i < x.start + x.count) || s.sections[0], [s.sections]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return undefined;
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => setViewH(el.clientHeight)) : null;
    if (ro) ro.observe(el);
    setViewH(el.clientHeight);
    return () => ro && ro.disconnect();
  }, []);
  // fetch the row blocks that cover the visible window
  useEffect(() => {
    for (let b = Math.floor(first / BLOCK); b <= Math.floor(Math.max(first, last - 1) / BLOCK); b++) {
      if (cache.current.has(b) || pending.current.has(b)) continue;
      pending.current.add(b);
      call('dis.rows', { key: listKey, from: b * BLOCK, to: (b + 1) * BLOCK }).then((rows) => {
        cache.current.set(b, rows);
        if (cache.current.size > 24) cache.current.delete(cache.current.keys().next().value);
        pending.current.delete(b);
        bump((x) => x + 1);
      }).catch(() => { pending.current.delete(b); });
    }
  }, [first, last, listKey, call]);
  // observation / data-reference scan for large listings, in steps
  useEffect(() => {
    if (s.scanDone) return undefined;
    let alive = true;
    (async () => {
      for (;;) {
        let r;
        try { r = await call('dis.callers', { key: listKey, name: { op: 'scan' } }); } catch { break; }
        if (!alive || !r) break;
        if (r.findings && r.findings.length) setObs((o) => [...o, ...r.findings]);
        if (r.done) { setScan(null); break; }
        setScan({ fraction: r.fraction });
      }
    })();
    return () => { alive = false; };
  }, [listKey, call, s.scanDone]);
  const rowAt = (i) => { const b = cache.current.get(Math.floor(i / BLOCK)); return b ? b[i % BLOCK] : null; };

  const scrollTo = useCallback((i, push = true, focusList = true) => {
    if (i < 0 || i >= total) return;
    if (push) setBack((b) => [...b.slice(-200), cur]);
    setCur(i); setSel(null); setMsg('');
    const el = scrollRef.current;
    if (!el) return;
    const want = Math.max(0, i - Math.floor(inView / 3));
    el.scrollTop = scaled ? (want / Math.max(1, total - inView + 1)) * (height - viewH) : want * ROW;
    setTop(el.scrollTop);
    if (focusList) el.focus({ preventScroll: true });
  }, [total, cur, inView, scaled, height, viewH]);
  // open on the entry point, unless an external jump is waiting
  useEffect(() => {
    if (gotoReq && gotoReq.at && !gotoDone.has(gotoReq)) return undefined;
    const t = setTimeout(() => scrollTo(s.entryIndex, false, false), 0);
    return () => clearTimeout(t);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  // external jump (a finding's address): select the instruction; at a data /
  // string reference site open the references of that data
  useEffect(() => {
    if (!gotoReq || !gotoReq.at || gotoDone.has(gotoReq)) return undefined;
    let alive = true;
    (async () => {
      const a = Number(gotoReq.address);
      const i = await call('dis.find', { key: listKey, address: a });
      if (!alive) return; // served by the next mount (development double mount)
      gotoDone.add(gotoReq);
      if (i < 0) { setMsg(`${hex(a)} is outside the disassembled sections.`); return; }
      setTimeout(() => scrollTo(i, cur !== i, true), 0);
      const r = (await call('dis.rows', { key: listKey, from: i, to: i + 1 }))[0];
      if (alive && r && r.d != null) showXrefs(r.d, r.c && !/^data 0x/.test(r.c) ? `${hex(r.d)} ${r.cd || r.c}` : hex(r.d));
    })().catch(() => {});
    return () => { alive = false; };
  }, [gotoReq && gotoReq.at]); // eslint-disable-line react-hooks/exhaustive-deps
  const goBack = () => setBack((b) => { if (!b.length) return b; const i = b[b.length - 1]; scrollTo(i, false); return b.slice(0, -1); });
  const jumpAddr = async (a) => {
    const i = await call('dis.find', { key: listKey, address: a });
    if (i >= 0) scrollTo(i); else setMsg(`${hex(a)} is outside the disassembled sections.`);
  };
  const hexOf = (row) => {
    const sec = secOf(row.i);
    if (!sec) return;
    cx.goHex(sec.off + (row.a - sec.va), Math.max(1, row.s));
  };
  const find = async (backwards) => {
    const t = q.trim();
    if (!t || searching) return;
    searchStop.current = false;
    setSearching({ fraction: 0 }); setMsg('');
    let from = cur, scanned = 0;
    try {
      for (;;) {
        // the worker passes `backwards` through: it carries the step state as well
        const r = await call('dis.search', { key: listKey, q: t, from, backwards: { back: backwards, scanned } });
        if (typeof r === 'number') { if (r >= 0) scrollTo(r); else setMsg(`No instruction matches "${t}".`); break; }
        if (r.i >= 0) { scrollTo(r.i); break; }
        if (r.done) { setMsg(`No instruction matches "${t}".`); break; }
        if (searchStop.current) { setMsg('Search stopped.'); break; }
        from = r.next; scanned = r.scanned;
        setSearching({ fraction: r.fraction });
      }
    } catch { setMsg('Search failed.'); }
    setSearching(null);
  };
  const goto = () => {
    const t = go.trim().replace(/^0x/i, '');
    if (!/^[0-9a-f]+$/i.test(t)) { setMsg('Enter a hex address.'); return; }
    jumpAddr(parseInt(t, 16));
  };
  const copySel = async () => {
    const [a, b] = sel ? [Math.min(...sel), Math.max(...sel)] : [cur, cur];
    const txt = await call('dis.text', { key: listKey, from: a, to: Math.min(b, a + 20000) });
    try { await navigator.clipboard.writeText(txt); setMsg(`Copied ${Math.min(b, a + 20000) - a + 1} lines.`); } catch { setMsg('Copy failed.'); }
  };
  const showXrefs = async (address, title) => {
    try {
      const data = await call('dis.callers', { key: listKey, name: { op: 'xref', address } });
      setXref({ title: title || hex(address), address, data });
    } catch { setMsg('Cross-references unavailable.'); }
  };
  // references to the function starting here, else to the data this row uses, else to this address
  const refsOf = (row) => {
    const f = fnAt.get(row.a);
    if (f) showXrefs(row.a, fnLabel(f));
    else if (row.d != null) showXrefs(row.d, row.c && !/^data 0x/.test(row.c) ? `${hex(row.d)} ${row.cd || row.c}` : hex(row.d));
    else showXrefs(row.a, hex(row.a));
  };
  const onKey = (e) => {
    if (e.target !== scrollRef.current) return;
    if (e.key === 'Escape' || e.key === 'Backspace') { e.preventDefault(); goBack(); }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'PageDown' || e.key === 'PageUp') {
      e.preventDefault();
      const step = e.key.startsWith('Page') ? Math.max(1, inView - 2) : 1;
      const n = Math.max(0, Math.min(total - 1, cur + (e.key === 'ArrowDown' || e.key === 'PageDown' ? step : -step)));
      if (e.shiftKey) setSel((x) => [x ? x[0] : cur, n]); else setSel(null);
      setCur(n);
      if (n < first + 1 || n >= first + inView - 2) scrollTo(n, false);
    } else if (e.key === 'Enter') {
      const row = rowAt(cur);
      if (row && row.t != null && (row.f & 3)) { e.preventDefault(); jumpAddr(row.t); }
    } else if (e.key.toLowerCase() === 'x' && !e.ctrlKey && !e.metaKey) {
      const row = rowAt(cur);
      if (row) { e.preventDefault(); refsOf(row); }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') { e.preventDefault(); copySel(); }
  };
  // call sites requested from the Capabilities / Suspicious APIs tabs
  useEffect(() => {
    if (!callSites || !callSites.name) return;
    call('dis.callers', { key: listKey, name: callSites.name }).then((list) => {
      setSites({ name: callSites.name, list });
      if (list.length) scrollTo(list[0].i);
    }).catch(() => {});
  }, [callSites && callSites.at, listKey]); // eslint-disable-line react-hooks/exhaustive-deps

  // rail: entry first, then functions by address, import stubs grouped at the end
  const railItems = useMemo(() => {
    const t = fnq.trim().toLowerCase();
    const hit = (f) => !t || (f.display || '').toLowerCase().includes(t) || (f.name || '').toLowerCase().includes(t) || `sub_${f.address.toString(16)}`.includes(t) || f.address.toString(16).includes(t.replace(/^0x/, '')) || (f.entry && 'entry'.includes(t));
    const all = s.functions.filter(hit);
    const entry = all.filter((f) => f.entry);
    const stubs = all.filter((f) => f.stub && !f.entry);
    const rest = all.filter((f) => !f.stub && !f.entry).sort((a, b) => a.address - b.address);
    const items = [...entry.map((f) => ({ f })), ...rest.map((f) => ({ f }))];
    if (stubs.length) {
      items.push({ group: 'stubs', count: stubs.length });
      if (stubsOpen || t) for (const f of stubs.sort((a, b) => a.address - b.address)) items.push({ f, inGroup: true });
    }
    return items;
  }, [fnq, s.functions, stubsOpen]);
  const railRef = useRef(null);
  const [railTop, setRailTop] = useState(0);
  const RROW = railOpen ? 40 : ROW; // phone sheet: taller rows to tap
  const railH = railOpen ? Math.max(100, window.innerHeight - 100) : Math.max(100, viewH - 34);
  const railStart = Math.max(0, Math.floor(railTop / RROW) - 5);
  const railEnd = Math.min(railItems.length, Math.ceil((railTop + railH) / RROW) + 5);
  const railActivate = (k) => {
    const it = railItems[k];
    if (!it) return;
    if (it.group) setStubsOpen((o) => !o);
    else { scrollTo(it.f.index, true, false); setRailOpen(false); }
  };
  const railKey = (e) => {
    const n = railItems.length;
    if (!n) return;
    let k = Math.min(railCur, n - 1);
    if (e.key === 'ArrowDown') k = Math.min(n - 1, k + 1);
    else if (e.key === 'ArrowUp') k = Math.max(0, k - 1);
    else if (e.key === 'PageDown') k = Math.min(n - 1, k + Math.floor(railH / RROW));
    else if (e.key === 'PageUp') k = Math.max(0, k - Math.floor(railH / RROW));
    else if (e.key === 'Home') k = 0;
    else if (e.key === 'End') k = n - 1;
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); railActivate(k); return; }
    else if (e.key === 'ArrowRight' && railItems[k].group && !stubsOpen) { setStubsOpen(true); return; }
    else if (e.key === 'ArrowLeft' && railItems[k].group && stubsOpen) { setStubsOpen(false); return; }
    else return;
    e.preventDefault();
    setRailCur(k);
    const el = railRef.current;
    if (el) { if (k * RROW < el.scrollTop) el.scrollTop = k * RROW; else if ((k + 1) * RROW > el.scrollTop + el.clientHeight) el.scrollTop = (k + 1) * RROW - el.clientHeight; }
  };
  // rail splitter
  const drag = useRef(null);
  const onSplitDown = (e) => {
    drag.current = { x: e.clientX, w: railW };
    const mv = (ev) => { if (drag.current) setRailW(Math.max(140, Math.min(700, drag.current.w + ev.clientX - drag.current.x))); };
    const up = () => { drag.current = null; window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up); };
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up);
  };
  useEffect(() => { store.set('cipher.dz.railW', railW); }, [railW]);
  const onSplitKey = (e) => {
    if (e.key === 'ArrowLeft') { e.preventDefault(); setRailW((w) => Math.max(140, w - 20)); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); setRailW((w) => Math.min(700, w + 20)); }
  };

  const inSel = (i) => sel && i >= Math.min(...sel) && i <= Math.max(...sel);
  const rowsOut = [];
  for (let i = first; i < last; i++) {
    const row = rowAt(i);
    const y = scaled ? top + (i - first) * ROW : i * ROW;
    if (!row) { rowsOut.push(<div key={i} className="fa-dz-row loading" style={{ top: y }} />); continue; }
    const fn = fnAt.get(row.a) || null;
    const impName = row.imp ? row.imp.replace(/^.*!/, '') : '';
    const impMod = row.imp ? row.imp.replace(/!.*$/, '') : '';
    const note = row.c || '';
    const sameAsFn = !!(fn && impName && (fn.name === impName || fn.name === row.imp));
    const isStr = /^"/.test(note);
    rowsOut.push(
      <div key={i} role="row" className={`fa-dz-row ${i === cur ? 'cur' : ''} ${inSel(i) ? 'sel' : ''} ${fn ? 'fn' : ''}`} style={{ top: y }}
        onClick={(e) => { if (e.shiftKey) setSel([cur, i]); else { setSel(null); setCur(i); } }}>
        <button type="button" tabIndex={-1} className="fa-off fa-dz-a" title="Show in hex view" onClick={(e) => { e.stopPropagation(); hexOf(row); }}>{row.a.toString(16).padStart(8, '0')}</button>
        <span className="fa-dz-b" title={row.b}>{row.b.length > 20 ? `${row.b.slice(0, 18)}..` : row.b}</span>
        <span className="fa-dz-i"><span className={`fa-dz-m ${row.f & 8 ? 'data' : row.f & 1 ? 'call' : row.f & 2 ? 'jmp' : row.f & 4 ? 'ret' : ''}`} title={row.f & 8 ? 'Not decodable as an instruction: shown as data' : undefined}>{row.m}</span>{' '}
          {row.t != null && (row.f & 3)
            ? <button type="button" tabIndex={-1} className="fa-dz-link" title={`Go to ${hex(row.t)} (Enter; Esc goes back)`} onClick={(e) => { e.stopPropagation(); jumpAddr(row.t); }}>{row.o}</button>
            : <span>{row.o}</span>}
        </span>
        <span className="fa-dz-c">
          {fn && <span className={`fa-dz-fn ${fn.entry ? 'entry' : ''}`} title={`${fn.name || fnLabel(fn)} - function start: ${fn.sourceLabel || fn.reason || 'detected'}`}>{fnLabel(fn)}</span>}
          {fn && fn.calls > 0 && ' '}
          {fn && fn.calls > 0 && <button type="button" tabIndex={-1} className="fa-dz-xr" title="Show the callers" onClick={(e) => { e.stopPropagation(); showXrefs(fn.address, fnLabel(fn)); }}>{`called from ${fn.calls}`}</button>}
          {fn && ((impName && !sameAsFn) || row.tn || note) ? <span className="fa-dim">{' - '}</span> : null}
          {impName && sameAsFn ? null : impName ? <button type="button" tabIndex={-1} className="fa-dz-imp" title={`${row.imp}: WinAPI details`} onClick={(e) => { e.stopPropagation(); setApi({ name: impName, module: impMod }); }}>{row.imp}</button>
            : row.tn ? (row.t != null ? <button type="button" tabIndex={-1} className="fa-dz-link" title={row.tnd !== row.tn ? row.tn : undefined} onClick={(e) => { e.stopPropagation(); jumpAddr(row.t); }}>{`-> ${row.tnd || row.tn}`}</button> : <span>{row.tnd || row.tn}</span>)
              : note ? <span className={isStr ? 'fa-dz-str' : 'fa-dim'} title={row.cd && row.cd !== note ? note : undefined}>{row.cd || note}</span> : null}
        </span>
      </div>,
    );
  }

  const curRow = rowAt(cur);

  const obsList = (
    <ul>{obs.slice(0, 300).map((o, k) => (
      <li key={k}><button type="button" className="fa-dz-link mono" onClick={() => (o.index >= 0 ? scrollTo(o.index) : jumpAddr(o.address))}>{hex(o.address)}</button> <span className="fa-dim">{kindLabel(o.kind)}:</span> {o.text ? <span className="mono">{JSON.stringify(o.text)}</span> : null} {o.detail}</li>
    ))}</ul>
  );
  const obsTitle = `Observations (${obs.length})${obs.length ? `: ${[...new Set(obs.map((o) => kindLabel(o.kind)))].join(', ')}` : ''}${scan ? ` - scanning ${Math.floor(scan.fraction * 100)}%` : ''}`;
  const panels = (
    <>
      {sites && (
        <div className="fa-dz-sites">
          <div className="fa-dz-sites-head"><strong>{`Call sites of ${sites.name}`}</strong><span className="fa-dim">{sites.list.length ? `${sites.list.length}` : 'none found in the disassembled code'}</span><button type="button" className="fa-copy" title="Close" aria-label="Close call sites" onClick={() => setSites(null)}><X size={11} /></button></div>
          {sites.list.length > 0 && <div className="fa-chips flat">{sites.list.slice(0, 200).map((c) => (
            <button key={c.i} type="button" className={`fa-chip fa-chip-btn mono ${c.i === cur ? 'active' : ''}`} title={c.text} onClick={() => scrollTo(c.i)}>{hex(c.a)}</button>
          ))}</div>}
        </div>
      )}
      {xref && (
        <div className="fa-dz-sites">
          <div className="fa-dz-sites-head"><strong>{`References to ${xref.title}`}</strong><span className="fa-dim">{`${xref.data.calls.length} call(s), ${xref.data.jumps.length} jump(s), ${xref.data.data.length} data reference(s)${xref.data.scanDone ? '' : ' (data references: scan still running)'}`}</span><button type="button" className="fa-copy" title="Close" aria-label="Close references" onClick={() => setXref(null)}><X size={11} /></button></div>
          {[['Called from', xref.data.calls], ['Jumped to from', xref.data.jumps], ['Referenced from', xref.data.data]].filter(([, l]) => l.length).map(([label, l]) => (
            <div key={label} className="fa-dz-xrefs"><span className="fa-dim">{label}</span>
              <div className="fa-chips flat">{l.slice(0, 200).map((c) => (
                <button key={c.i} type="button" className={`fa-chip fa-chip-btn mono ${c.i === cur ? 'active' : ''}`} title={c.fn ? `${hex(c.a)} in ${c.fn}` : hex(c.a)} onClick={() => scrollTo(c.i)}>{c.fn ? `${c.fn} ${hex(c.a)}` : hex(c.a)}</button>
              ))}</div>
            </div>
          ))}
        </div>
      )}
      {focus && obsOpen && (obs.length > 0 || scan) && (
        <div className="fa-dz-sites">
          <div className="fa-dz-sites-head"><strong>{obsTitle}</strong><button type="button" className="fa-copy" title="Close" aria-label="Close observations" onClick={() => setObsOpen(false)}><X size={11} /></button></div>
          {obsList}
        </div>
      )}
      {api && <div className="fa-dz-api"><ApiDetail name={api.name} module={api.module} onClose={() => setApi(null)} onCallSites={() => cx.showCallSites(api.name)} /></div>}
    </>
  );
  const anyPanel = !!(sites || xref || api || (focus && obsOpen && (obs.length > 0 || scan)));
  const narrow = focus && winW < 1200;
  const showSearchInput = !narrow || searchOpen || !!q || !!searching;

  return (
    <>
      {!focus && (obs.length > 0 || scan) && (
        <details className="fa-dz-obs">
          <summary>{obsTitle}</summary>
          {obsList}
        </details>
      )}
      {!focus && panels}
      <div className="fa-toolbar fa-dz-tools" title={focus ? `${s.archLabel}, ${total.toLocaleString('en-US')} instructions` : undefined}>
        <span className="pio-phone-only fa-dz-fnbtn"><button type="button" className="fa-copy" onClick={() => setRailOpen(true)} aria-expanded={railOpen}><List size={11} /> Functions</button></span>
        <button type="button" className="fa-copy" disabled={!back.length} onClick={goBack} title="Back (Esc / Backspace)"><ArrowLeft size={11} /> Back</button>
        {s.sections.length > 1 && (
          <select className="fa-input narrow" aria-label="Section" value={secOf(cur) ? secOf(cur).name : ''} onChange={(e) => { const x = s.sections.find((y) => y.name === e.target.value); if (x && x.count) scrollTo(x.start); }}>
            {s.sections.map((x) => <option key={x.name} value={x.name} disabled={!x.count}>{x.name}</option>)}
          </select>
        )}
        {sliceSelect}
        <input className="fa-input narrow mono" placeholder="Go to address" value={go} onChange={(e) => setGo(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') goto(); }} aria-label="Go to address" />
        <span className="fa-dz-search">
          {showSearchInput
            ? <input ref={searchRef} className="fa-input narrow" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') find(e.shiftKey); else if (e.key === 'Escape' && narrow && !q) { e.stopPropagation(); setSearchOpen(false); } }} onBlur={() => { if (!q) setSearchOpen(false); }} aria-label="Search instructions" />
            : <button type="button" className="fa-copy" onClick={() => { setSearchOpen(true); setTimeout(() => searchRef.current && searchRef.current.focus(), 0); }} title="Search code, names and strings" aria-label="Search"><Search size={11} /></button>}
          <button type="button" className="fa-copy" onClick={() => find(true)} title="Previous match (Shift+Enter)" aria-label="Previous match" disabled={!!searching}><ChevronUp size={11} /></button>
          <button type="button" className="fa-copy" onClick={() => find(false)} title="Next match (Enter)" aria-label="Next match" disabled={!!searching}><ChevronDown size={11} /></button>
          {searching && <span className="fa-dz-prog" role="status">{`Searching ${Math.floor(searching.fraction * 100)}%`} <button type="button" className="fa-copy" onClick={() => { searchStop.current = true; }}>Cancel</button></span>}
        </span>
        <button type="button" className="fa-copy" onClick={() => curRow && refsOf(curRow)} title="References to the selected function, or to the data the selected instruction uses (X)" disabled={!curRow}><Link2 size={11} /> Refs</button>
        <button type="button" className="fa-copy" onClick={copySel} title="Copy the selected lines (shift-click or shift+arrows to select)"><Copy size={11} /> Copy</button>
        <button type="button" className="fa-copy" onClick={() => setFocus(!focus)} title={focus ? 'Leave focus mode (Esc)' : 'Show the listing in the whole window'} aria-pressed={focus}>{focus ? <Minimize2 size={11} /> : <Maximize2 size={11} />} {focus ? 'Exit focus' : 'Focus'}</button>
        {focus && (obs.length > 0 || scan) && <button type="button" className={`fa-copy ${obsOpen ? 'active' : ''}`} onClick={() => setObsOpen((o) => !o)} title={obsTitle} aria-pressed={obsOpen}><AlertTriangle size={11} /> {obs.length}</button>}
        {!focus && <span className="fa-count">{`${s.archLabel}, ${total.toLocaleString('en-US')} instructions`}</span>}
        {msg && <span className="fa-dz-msg" role="status">{msg}</span>}
      </div>
      {curRow && (
        <div className="fa-dz-curline pio-phone-only" aria-label="Selected instruction">
          <span className="mono">{curRow.a.toString(16).padStart(8, '0')}</span>
          <span className="mono"><strong>{curRow.m}</strong>{` ${curRow.o || ''}`}</span>
          {(curRow.imp || curRow.tnd || curRow.tn || curRow.cd || curRow.c) && <span className="mono fa-dim">{curRow.imp || curRow.tnd || curRow.tn || curRow.cd || curRow.c}</span>}
          <span className="mono fa-dim">{curRow.b}</span>
        </div>
      )}
      <div className="fa-dz-body" ref={bodyRef} data-mrail={railOpen ? 'open' : undefined} style={{ gridTemplateColumns: `${railW}px 6px minmax(0, 1fr)`, }}>
        <div className="fa-dz-rail">
          <div className="mobile-sheet-head">
            <span>Functions</span>
            <button type="button" className="fa-btn" onClick={() => setRailOpen(false)}>Close</button>
          </div>
          <input className="fa-input" placeholder={`Filter ${s.functions.length} functions`} value={fnq} onChange={(e) => { setFnq(e.target.value); setRailCur(0); }} aria-label="Filter functions" />
          <div className="fa-dz-fns" ref={railRef} role="listbox" tabIndex={0} aria-label="Functions" aria-activedescendant={railItems[railCur] ? `dzfn-${railCur}` : undefined}
            onKeyDown={railKey} onScroll={(e) => setRailTop(e.currentTarget.scrollTop)}>
            <div style={{ height: railItems.length * RROW, position: 'relative' }}>
              {railItems.slice(railStart, railEnd).map((it, k) => {
                const idx = railStart + k;
                if (it.group) {
                  return (
                    <div key="grp-stubs" id={`dzfn-${idx}`} role="option" aria-selected={idx === railCur} aria-expanded={stubsOpen} className={`fa-dz-fngroup ${idx === railCur ? 'active' : ''}`} style={{ top: idx * RROW }} onClick={() => { setRailCur(idx); setStubsOpen((o) => !o); }}>
                      {stubsOpen ? <ChevronDown size={11} /> : <ChevronRight size={11} />} {`Import stubs (${it.count})`}
                    </div>
                  );
                }
                const f = it.f;
                return (
                  <div key={f.address} id={`dzfn-${idx}`} role="option" aria-selected={idx === railCur}
                    className={`fa-dz-fnitem ${f.name ? '' : 'anon'} ${f.entry ? 'entry' : ''} ${it.inGroup ? 'ingroup' : ''} ${idx === railCur ? 'active' : ''}`} style={{ top: idx * RROW }}
                    title={`${fnLabel(f)}\n${hex(f.address)}${f.name && f.display !== f.name ? `\n${f.name}` : ''}\n${f.sourceLabel || f.reason}${f.calls ? `\ncalled from ${f.calls}` : ''}`}
                    onClick={() => { setRailCur(idx); scrollTo(f.index, true, false); setRailOpen(false); }}>
                    {midEllipsis(fnLabel(f), Math.max(8, Math.floor(((railOpen ? window.innerWidth - 24 : railW) - (it.inGroup ? 30 : 18)) / charW)))}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        <div className="fa-dz-split" role="separator" aria-orientation="vertical" aria-label="Resize the function list" aria-valuenow={railW} aria-valuemin={140} aria-valuemax={700} tabIndex={0} onPointerDown={onSplitDown} onKeyDown={onSplitKey} />
        {focus && anyPanel && <div className="fa-dz-drawer" role="complementary" aria-label="Details">{panels}</div>}
        <div className="fa-dz-list" role="table" aria-label="Disassembly" tabIndex={0} ref={scrollRef} onKeyDown={onKey} onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
          <div style={{ height, position: 'relative' }}>{rowsOut}</div>
        </div>
      </div>
    </>
  );
}
