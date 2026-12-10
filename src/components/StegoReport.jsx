/**
 * One-click "Run everything" report, the shared password / wordlist panel, and
 * the generic renderer + "More analysers" tab for library analysers declared in
 * StegoRegistry. Analysers run in parallel in a small pool of module workers.
 */

import { useActiveKeydown, useViewActive, useViewShortcuts, CopySaveSend } from './shared/index.js';
import React, { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Play, Square, KeyRound, Download, ChevronDown, ChevronRight, Upload, SlidersHorizontal } from 'lucide-react';
import { applicableLibAnalyzers, LIB_ANALYZERS } from './StegoRegistry.js';
import { findFlags } from '../lib/stegformats/sniff.js';
import { neutralText } from '../lib/stegformats/toolLabels.js';
import { encodeAudioCarrier } from '../lib/steganography/mediaOps.js';
import {
  ToolCard, Verdict, TextResult, BytesResult, DataTable, Progress, downloadBytes, downloadText, fmtInt, CopyButton, yieldUI, useStegMobile,
} from './StegoShared.jsx';

// ---------------------------------------------------------------------------
// Worker pool
// ---------------------------------------------------------------------------
function makePool(size) {
  const workers = [];
  const queue = [];
  const busy = new Map();
  let nextId = 1;
  let closed = false;
  const spawn = () => {
    const w = new Worker(new URL('./stego.worker.js', import.meta.url), { type: 'module' });
    w.onmessage = (e) => { const job = busy.get(w); if (e.data && e.data.progress != null) { if (job && job.onProgress) job.onProgress(e.data.progress, e.data.partial); return; } busy.delete(w); if (job) job.resolve(e.data); pump(); };
    w.onerror = (e) => { if (/location\.reload/.test(e.message || '')) { e.preventDefault(); return; } const job = busy.get(w); busy.delete(w); if (job) job.resolve({ ok: false, error: e.message || 'worker error' }); pump(); };
    workers.push(w);
  };
  const pump = () => {
    if (closed) return;
    for (const w of workers) {
      if (busy.has(w) || !queue.length) continue;
      const job = queue.shift();
      busy.set(w, job);
      w.postMessage({ id: job.id, modules: job.modules, fns: job.fns, args: job.args });
    }
  };
  for (let i = 0; i < size; i++) spawn();
  return {
    run: (modules, fns, args, onProgress) => new Promise((resolve) => { queue.push({ id: nextId++, modules, fns, args, resolve, onProgress }); pump(); }),
    close: () => { closed = true; workers.forEach((w) => w.terminate()); queue.splice(0).forEach((j) => j.resolve({ ok: false, cancelled: true })); },
  };
}

function inputFor(spec, ctx) {
  switch (spec.input) {
    case 'img': return ctx.img ? { width: ctx.img.width, height: ctx.img.height, data: ctx.img.data } : null;
    case 'wav': return ctx.wavBytes || null;
    case 'swav': return ctx.wavBytes ? encodeAudioCarrier(ctx.wavBytes) : null;
    case 'text': return ctx.text != null ? ctx.text : null;
    // the File handle is posted (no copy); the worker reads its bytes
    default: return ctx.file && ctx.bytes && ctx.file.size === ctx.bytes.length && !globalThis.__stegCopyBytes ? { __blob: ctx.file } : ctx.bytes || null;
  }
}

// ---------------------------------------------------------------------------
// Passwords / wordlist (shared by any extractor)
// ---------------------------------------------------------------------------
const COMMON = ('password 123456 12345678 qwerty abc123 password1 111111 123123 letmein welcome admin monkey dragon master sunshine '
  + 'iloveyou princess football shadow secret hunter2 changeme passw0rd trustno1 superman batman test guest root toor default '
  + 'stego steg steganography hidden flag ctf ctf2024 ctf2025 ctf2026 key pass secret123 infected 1234 0000 asdf qwerty123 '
  + 'P@ssw0rd Password1 baseball whatever freedom login hello starwars access zaq12wsx').split(/\s+/);

const PasswordContext = createContext({ list: [], setList: () => {}, source: '' });
export const usePasswords = () => useContext(PasswordContext);

/** One password list for the whole session (kept across file loads and modes). */
export function PasswordProvider({ children }) {
  const [list, setListRaw] = useState(['']);
  const [source, setSource] = useState('empty password only');
  const setList = (l, src) => { setListRaw(l.length ? l : ['']); setSource(src); };
  const clear = () => { setListRaw(['']); setSource('empty password only'); };
  return <PasswordContext.Provider value={{ list, setList, source, clear }}>{children}</PasswordContext.Provider>;
}
import { plural, HowTo } from './StegoShared.jsx';
import { verdictOf, ev, EVIDENCE as E } from '../lib/stegformats/verdict.js';
export { plural };

/**
 * Iterate the shared wordlist with progress and cancel. attempt(pw) returns a
 * result (stop) or null (continue). Resolves to { password, result } or null.
 */
export function useWordlistRun() {
  const { list } = usePasswords();
  const [state, setState] = useState(null); // { done, total, found?, running }
  const cancel = useRef(false);
  const run = async (attempt) => {
    cancel.current = false;
    setState({ done: 0, total: list.length, running: true });
    let t0 = performance.now();
    for (let i = 0; i < list.length; i++) {
      if (cancel.current) { setState((s) => ({ ...s, running: false, cancelled: true })); return null; }
      let r = null;
      try { r = await attempt(list[i]); } catch (e) { r = null; }
      if (r != null) { setState({ done: i + 1, total: list.length, running: false, found: list[i] }); return { password: list[i], result: r }; }
      if (performance.now() - t0 > 30) { setState({ done: i + 1, total: list.length, running: true }); await yieldUI(); t0 = performance.now(); }
    }
    setState({ done: list.length, total: list.length, running: false, notFound: true });
    return null;
  };
  return { run, state, cancel: () => { cancel.current = true; }, size: list.length };
}

export function PasswordPanel({ onClose }) {
  const { list, setList, source, clear } = usePasswords();
  const [text, setText] = useState(list.filter(Boolean).join('\n'));
  const fileRef = useRef(null);
  const apply = (l, src) => { const clean = [...new Set(l.map((x) => x.replace(/\r$/, '')).filter((x, i, a) => x !== '' || i === 0))]; setList(['', ...clean.filter(Boolean)], src); setText(clean.filter(Boolean).join('\n')); };
  return (
    <ToolCard title="Passwords for extractors" actions={onClose && <button type="button" className="sa-btn sm" onClick={onClose}>Close</button>}
      desc="Extractors that need a password (encrypted payloads, password-seeded embedders) try every entry of this list, always starting with the empty password. Paste one password per line, attach a wordlist file, or use the built-in list of common passwords.">
      <div className="sa-row">
        <input ref={fileRef} type="file" accept=".txt,.lst,.dic,text/*" style={{ display: 'none' }}
          onChange={async (e) => { const f = e.target.files[0]; e.target.value = ''; if (f) apply((await f.text()).split('\n'), `${f.name}`); }} />
        <button type="button" className="sa-btn" onClick={() => fileRef.current?.click()}>Attach wordlist file</button>
        <button type="button" className="sa-btn" onClick={() => apply(COMMON, 'built-in common list')}>Use built-in list ({COMMON.length})</button>
        <button type="button" className="sa-btn" onClick={() => apply(text.split('\n'), 'typed list')}>Use typed list</button>
        <button type="button" className="sa-btn" onClick={() => { clear(); setText(''); }} disabled={list.length <= 1}>Clear</button>
        <span className="sa-muted">Active: {plural(list.length, 'entry', 'entries')} ({source}), kept for this session</span>
      </div>
      <textarea className="sa-pre sa-mt" rows={4} value={text} onChange={(e) => setText(e.target.value)} placeholder="one password per line" spellCheck={false} />
    </ToolCard>
  );
}

export function WordlistProgress({ state, onCancel }) {
  if (!state) return null;
  return (
    <div className="sa-detect-line">
      {state.running && <Progress busy progress={{ done: state.done, total: state.total, label: `Trying passwords ${fmtInt(state.done)} / ${fmtInt(state.total)}` }} />}
      {state.running && <button type="button" className="sa-btn sm" onClick={onCancel}><Square size={12} /> Cancel</button>}
      {state.found != null && <Verdict level="detected">Password found: {state.found === '' ? '(empty)' : state.found}</Verdict>}
      {state.notFound && <Verdict level="clean">No password in the list ({fmtInt(state.total)} tried)</Verdict>}
      {state.cancelled && <span className="sa-muted">Canceled after {fmtInt(state.done)}</span>}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Generic result renderer for library analysers
// ---------------------------------------------------------------------------
// Internal / product-specific fields that are not shown in result details.
const KEY_NAMES = { f5: 'F5', jsteg: 'JSteg', jsteg_magic: 'JSteg (jsteg header)', outguess: 'OutGuess', steghide: 'Steghide', deepsound: 'DeepSound' };
const HIDDEN_KEYS = new Set(['tool', 'compat', 'config', 'sameAs', 'rgba', 'grid', 'raw', 'samples', 'rows', 'ok', 'id', 'curve', 'chiCurve', 'control', 'bits']);
// Readable labels: camelCase / snake_case keys become words.
const humanKey = (k) => String(k).replace(/_/g, ' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase());

/** Stacked key / value layout for narrow places (the results drawer): no wide tables, no mid-word breaks. */
function Stacked({ value, name, depth = 0 }) {
  if (value == null) return null;
  if (typeof value === 'string') return <span className="sa-kv-v">{neutralText(value)}</span>;
  if (typeof value !== 'object' || value instanceof Uint8Array) return <span className="sa-kv-v">{fmtCell(value)}</span>;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="sa-muted">none</span>;
    if (value.every((x) => x == null || typeof x !== 'object')) return <span className="sa-kv-v">{value.slice(0, 50).join(', ')}</span>;
    // Lists of flat records (segments, chunks, frames): one table, not a stack of cards.
    const flat = value.length >= 2 && value.every((x) => x && typeof x === 'object' && !Array.isArray(x) && Object.values(x).every((v) => v == null || typeof v !== 'object' || (Array.isArray(v) && v.every((y) => typeof y !== 'object'))));
    if (flat) {
      const keys = [...new Set(value.slice(0, 50).flatMap((r) => Object.keys(r)))].filter((k) => !HIDDEN_KEYS.has(k)).slice(0, 8);
      return <DataTable maxHeight={300} columns={keys.map((k) => ({ key: k, label: KEY_NAMES[k] || humanKey(neutralText(k)), render: (r) => (typeof r[k] === 'string' ? <span className="sa-wrap">{neutralText(r[k])}</span> : fmtCell(r[k])) }))} rows={value} />;
    }
    return <div className="sa-kv-list">{value.slice(0, 25).map((x, i) => <div key={i} className="sa-kv-item"><Stacked value={x} name={`${name}_${i}`} depth={depth + 1} /></div>)}{value.length > 25 && <span className="sa-muted">+ {fmtInt(value.length - 25)} more</span>}</div>;
  }
  const entries = Object.entries(value).filter(([k, v]) => !HIDDEN_KEYS.has(k) && v !== undefined && v !== '' && !(typeof v === 'function'));
  return (
    <div className="sa-kv">
      {entries.map(([k, v]) => (v instanceof Uint8Array && v.length > 64
        ? <div key={k} className="sa-kv-row"><span className="sa-kv-k">{KEY_NAMES[k] || humanKey(neutralText(k))}</span><BytesResult bytes={v} name={`${name}_${k}`} /></div>
        : <div key={k} className="sa-kv-row"><span className="sa-kv-k">{KEY_NAMES[k] || humanKey(neutralText(k))}</span>{depth < 3 ? <Stacked value={v} name={`${name}_${k}`} depth={depth + 1} /> : <span className="sa-kv-v">{fmtCell(v)}</span>}</div>))}
    </div>
  );
}

export function GenericResult({ value, name = 'result', stacked = false }) {
  if (stacked) return <Stacked value={value} name={name} />;
  if (value == null) return <p className="sa-muted">No result.</p>;
  if (typeof value === 'string') return <TextResult text={value} filename={`${name}.txt`} rows={6} />;
  if (value instanceof Uint8Array) return <BytesResult bytes={value} name={name} />;
  if (Array.isArray(value)) {
    if (value.length && typeof value[0] === 'object' && value[0] && !Array.isArray(value[0])) {
      const keys = [...new Set(value.slice(0, 50).flatMap((r) => Object.keys(r)))].slice(0, 8);
      return <DataTable maxHeight={300} columns={keys.map((k) => ({ key: k, label: k, render: (r) => fmtCell(r[k]) }))} rows={value} />;
    }
    return <TextResult text={value.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join('\n')} filename={`${name}.txt`} rows={6} />;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value);
    const scalar = entries.filter(([, v]) => v == null || typeof v !== 'object' || v instanceof Uint8Array);
    const nested = entries.filter(([, v]) => v != null && typeof v === 'object' && !(v instanceof Uint8Array));
    return (
      <div className="sa-stack">
        {scalar.length > 0 && <DataTable maxHeight={260} columns={[{ key: 0, label: 'Field', mono: true }, { key: 1, label: 'Value', render: (r) => fmtCell(r[1]) }]} rows={scalar} />}
        {nested.map(([k, v]) => (
          <details key={k} className="sa-details" open={nested.length <= 2}>
            <summary>{k}</summary>
            <GenericResult value={v} name={`${name}_${k}`} />
          </details>
        ))}
      </div>
    );
  }
  return <span className="sa-mono">{String(value)}</span>;
}

function fmtCell(v) {
  if (v == null) return '';
  if (v instanceof Uint8Array) return `${plural(v.length, 'byte')}`;
  if (Array.isArray(v) && v.every((x) => x == null || typeof x !== 'object')) return <span className="sa-wrap">{v.join(', ')}</span>;
  if (typeof v === 'object') return <span className="sa-wrap sa-mono">{JSON.stringify(v).slice(0, 300)}</span>;
  return <span className="sa-wrap">{String(v)}</span>;
}

// Custom renderers for library analysers: declaration { render: 'key' } -> RENDERERS[key].
const RENDERERS = {};
/** Register a React component ({ value, name, ctx }) as the renderer for a declaration's render key. */
export function registerRenderer(key, Component) { RENDERERS[key] = Component; }

/** Tab listing library analysers declared with lib: true (hidden when none is installed). */
export function libTabFor(ctx) {
  const specs = applicableLibAnalyzers(ctx, { lib: true });
  if (!specs.length) return [];
  return [{ id: 'more', label: 'More analysers', render: () => <LibAnalyzers specs={specs} ctx={ctx} /> }];
}

function LibAnalyzers({ specs, ctx }) {
  return <div className="sa-stack">{specs.map((s) => <LibCard key={s.id} spec={s} ctx={ctx} />)}</div>;
}

function LibCard({ spec, ctx }) {
  const { list } = usePasswords();
  const [state, setState] = useState(null);
  const run = async () => {
    setState({ busy: true });
    const input = inputFor(spec, ctx);
    const pool = makePool(1);
    const args = [input, ...(spec.args || []), ...(spec.needsPasswords ? [list] : [])];
    const r = await pool.run(spec.modules, spec.fns, args);
    pool.close();
    setState({ busy: false, ...r });
  };
  useEffect(() => { if (spec.auto) run(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title={spec.title} desc={spec.label}
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={state && state.busy}><Play size={13} /> Run</button>}>
      {state && state.busy && <Progress busy progress={{ label: 'Running' }} />}
      {state && !state.busy && !state.ok && <div className="sa-error">{state.error}</div>}
      {state && state.ok && (() => { const R = (spec.render && RENDERERS[spec.render]) || GenericResult; return <R value={state.result} name={`${ctx.name}_${spec.id}`} ctx={ctx} />; })()}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// Run everything
// ---------------------------------------------------------------------------
// Hit = verified payload; Worth a look = statistically unusual; everything else is Nothing.
const levelOf = (score) => (score >= 80 ? 'detected' : score >= 40 ? 'possible' : 'clean');
const LEVEL_WORD = { detected: 'Hit', possible: 'Worth a look', clean: 'Nothing' };
const LARGE = 64 * 1048576;

async function digest(alg, bytes) {
  try { const h = await crypto.subtle.digest(alg, bytes); return Array.from(new Uint8Array(h), (x) => x.toString(16).padStart(2, '0')).join(''); } catch (e) { return 'unavailable'; }
}

// Remembers that the user closed the results drawer (for this session).
let drawerClosedByUser = false;

export function RunEverything({ ctx, onDrawer }) {
  const { list } = usePasswords();
  const [rows, setRows] = useState(null);
  const [running, setRunning] = useState(false);
  const [open, setOpen] = useState({});
  const [showPw, setShowPw] = useState(false);
  const [drawer, setDrawerRaw] = useState(!drawerClosedByUser);
  const setDrawer = (v) => setDrawerRaw((cur) => { const n = typeof v === 'function' ? v(cur) : v; drawerClosedByUser = !n; return n; });
  const [confirmLarge, setConfirmLarge] = useState(false);
  const [meta, setMeta] = useState(null); // { started, finished }
  const poolRef = useRef(null);
  const viewActive = useViewActive();
  const barRef = useRef(null);
  const [drawerTop, setDrawerTop] = useState(64);
  useEffect(() => () => poolRef.current && poolRef.current.close(), []);
  useEffect(() => { setRows(null); setOpen({}); setConfirmLarge(false); }, [ctx.bytes]);
  // The drawer sits just below the bar (never over its buttons) and follows it while scrolling.
  useEffect(() => {
    const place = () => { const r = barRef.current && barRef.current.getBoundingClientRect(); if (r) setDrawerTop(Math.max(8, Math.round(r.bottom + 8))); };
    place();
    if (!viewActive) return undefined;
    window.addEventListener('scroll', place, { passive: true }); window.addEventListener('resize', place);
    return () => { window.removeEventListener('scroll', place); window.removeEventListener('resize', place); };
  }, [rows, showPw, drawer, viewActive]);

  // Escape closes the top-most thing: the passwords panel / confirmation first, then the results (visible view only).
  useActiveKeydown((e) => {
    if (e.key !== 'Escape') return;
    const st = escRef.current;
    if (st.showPw) setShowPw(false); else if (st.confirmLarge) setConfirmLarge(false); else setDrawerRaw(false);
  });
  // Ctrl/Cmd+Enter runs everything (registered with the shell's shortcut list)
  useViewShortcuts({ run: () => { if (runningRef.current) return false; start(false); return true; }, runLabel: 'Run everything' });
  const runningRef = useRef(false);
  runningRef.current = running;
  const escRef = useRef({});
  escRef.current = { showPw, confirmLarge };
  const start = async (force) => {
    if (ctx.bytes && ctx.bytes.length > LARGE && !force) { setConfirmLarge(true); return; }
    setConfirmLarge(false); setCancelled(false);
    const specs = applicableLibAnalyzers(ctx, { report: true });
    const size = Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 4) - 1));
    const pool = makePool(ctx.bytes && ctx.bytes.length > LARGE ? 1 : size);
    poolRef.current = pool;
    setRunning(true); setDrawerRaw(true); // the user asked for results: show them
    setMeta({ started: new Date() });
    setRows(specs.map((s) => ({ spec: s, status: 'running' })));
    await Promise.all(specs.map(async (s, i) => {
      const input = inputFor(s, ctx);
      let row;
      if (input == null) row = { spec: s, status: 'skipped', score: -1, headline: 'input not available for this file' };
      else {
        const t0 = performance.now();
        const r = await pool.run(s.modules, s.fns, [input, ...(s.args || []), ...(s.needsPasswords ? [list] : [])], (f) => setRows((cur) => (cur && cur[i] && cur[i].status === 'running' ? Object.assign([...cur], { [i]: { ...cur[i], progress: f } }) : cur)));
        const ms = Math.round(performance.now() - t0);
        if (r.cancelled) row = { spec: s, status: 'canceled', score: -1, headline: 'canceled' };
        else if (!r.ok) row = s.errorIsClean ? { spec: s, status: 'done', score: 0, headline: 'not present', ms } : { spec: s, status: r.missing ? 'skipped' : 'error', score: -1, headline: r.error, ms };
        else {
          let sum;
          try { sum = s.summarize ? s.summarize(r.result, ctx) : { evidence: [], headline: 'done' }; } catch (e) { sum = { evidence: [], headline: `result received (${e.message})` }; }
          // Rows computed from a partial view of a long recording say so (never a bare "Nothing").
          if (ctx.coverage && s.input === 'wav') sum = { ...sum, headline: `${ctx.coverage.label}: ${sum.headline || ''}` };
          // Any text or metadata any analyser extracted goes through the shared flag check.
          { const fl = findFlags(r.result); if (fl.length) sum = { ...sum, evidence: [...(sum.evidence || []), ev(E.FLAG, `flag found: ${fl.join(', ')}`)], headline: (sum.evidence || []).some((x) => x.kind === E.FLAG) ? sum.headline : `flag found: ${fl.join(', ')} - ${sum.headline || ''}` }; }
          // The verdict comes from the evidence only (lib/stegformats/verdict.js).
          const v = verdictOf(sum.evidence);
          row = { spec: s, status: 'done', result: r.result, ms, ...sum, score: v.score, verdict: v.level };
        }
      }
      setRows((cur) => { const n = [...cur]; n[i] = row; return n; });
    }));
    pool.close();
    poolRef.current = null;
    setRunning(false);
    setMeta((m) => ({ ...m, finished: new Date() }));
  };
  const [cancelled, setCancelled] = useState(false);
  const cancel = () => {
    if (poolRef.current) poolRef.current.close(); poolRef.current = null; setRunning(false); setCancelled(true);
    setRows((cur) => (cur ? cur.map((r) => (r.status === 'running' ? { ...r, status: 'canceled', score: -1, headline: 'canceled' } : r)) : cur));
  };

  const mob = useStegMobile();
  const drawerOpen = !!(showPw || confirmLarge || (rows && drawer));
  useEffect(() => { if (onDrawer) onDrawer(drawerOpen); }, [drawerOpen]); // eslint-disable-line react-hooks/exhaustive-deps
  const sorted = useMemo(() => (rows ? [...rows].sort((a, b) => (b.score ?? 0) - (a.score ?? 0)) : []), [rows]);
  const done = rows ? rows.filter((r) => r.status !== 'running').length : 0;
  const hits = sorted.filter((r) => r.score >= 80).length;
  const worth = sorted.filter((r) => r.score >= 40 && r.score < 80).length;

  const downloadReport = async () => {
    const b = ctx.bytes || new Uint8Array(0);
    const [sha1, sha256] = b.length <= 512 * 1048576 ? await Promise.all([digest('SHA-1', b), digest('SHA-256', b)]) : ['skipped (file > 512 MB)', 'skipped (file > 512 MB)'];
    const L = [
      'Steganography analysis report',
      '='.repeat(30),
      `File:      ${ctx.fileName || ctx.name}`,
      `Size:      ${plural(b.length, 'byte')}`,
      `Type:      ${ctx.format || ctx.kind}`,
      `SHA-1:     ${sha1}`,
      `SHA-256:   ${sha256}`,
      `Started:   ${meta && meta.started ? meta.started.toISOString() : ''}`,
      `Finished:  ${meta && meta.finished ? meta.finished.toISOString() : ''}`,
      `Passwords: ${list.length > 1 ? `${list.length - 1} tried by password-based analysers` : 'empty password only'}`,
      `Summary:   ${hits} hit(s), ${worth} worth a look, ${sorted.length - hits - worth} nothing`,
      '',
    ];
    for (const r of sorted) {
      const word = r.score >= 0 ? LEVEL_WORD[levelOf(r.score)] : r.status;
      L.push(`[${word}] ${r.spec.title}${r.ms != null ? ` (${r.ms} ms)` : ''}`);
      L.push(`    ${r.headline || r.status}`);
      if (r.result !== undefined && r.score >= 40) {
        let detail = '';
        try { detail = JSON.stringify(r.result, (k, v) => (v instanceof Uint8Array ? `<${v.length} bytes>` : v)); } catch (e) { detail = ''; }
        if (detail) L.push(`    details: ${detail.slice(0, 2000)}`);
      }
      L.push('');
    }
    downloadText(L.join('\n'), `${ctx.name}_report.txt`);
  };

  const summary = rows ? (running ? `${done} / ${rows.length} analysers finished` : `${plural(rows.length, 'analyser')}${cancelled ? ' (canceled)' : ''}: ${hits} hit${hits === 1 ? '' : 's'}, ${worth} worth a look`) : '';
  // Phone bar: second button opens the workspace's sheet (switching to its tab first).
  const openSecondary = () => {
    const sec = mob.secondary;
    if (!sec) return;
    if (sec.tab) { const t = [...document.querySelectorAll('.steg-panel .sa-tabs button')].find((x) => x.textContent.trim() === sec.tab); if (t && !t.classList.contains('active')) t.click(); }
    mob.setSheet(sec.sheet);
  };
  return (
    <div className="sa-report">
      <div className="mobile-bar steg-mbar">
        {!rows
          ? <button type="button" className="mobile-bar-btn primary" onClick={() => start(false)}><Play size={15} aria-hidden="true" /> Run everything</button>
          : <button type="button" className="mobile-bar-btn primary" onClick={() => setDrawer(true)}>{running ? `Running ${done} / ${rows.length}` : `Results - ${hits} hit${hits === 1 ? '' : 's'}`}</button>}
        {mob.secondary && <button type="button" className="mobile-bar-btn" onClick={openSecondary}><SlidersHorizontal size={15} aria-hidden="true" /> {mob.secondary.label}</button>}
        {mob.replaceFile && <button type="button" className="mobile-bar-btn" onClick={mob.replaceFile}><Upload size={15} aria-hidden="true" /> Replace file</button>}
      </div>
      <div className="sa-report-bar" ref={barRef}>
        <button type="button" className="sa-btn primary" data-primary-action onClick={() => start(false)} disabled={running}><Play size={13} /> Run everything</button>
        {running && <button type="button" className="sa-btn" onClick={cancel}><Square size={12} /> Cancel</button>}
        <button type="button" className={`sa-btn ${showPw ? 'active' : ''}`} onClick={() => setShowPw((v) => !v)}><KeyRound size={13} /> Passwords ({fmtInt(list.length)})</button>
        {rows && <span className="sa-muted">{running ? `${done} / ${rows.length} analysers finished` : `${plural(rows.length, 'analyser')}${cancelled ? ' (canceled)' : ''}: ${hits} hit${hits === 1 ? '' : 's'}, ${worth} worth a look`}</span>}
        {rows && <button type="button" className="sa-btn sm" onClick={() => setDrawer((v) => !v)}>{drawer ? 'Hide results' : 'Show results'}</button>}
        <span className="sa-gap" />
        {rows && !running && <button type="button" className="sa-btn sm" onClick={downloadReport}><Download size={13} /> Save report</button>}
      </div>
      {(showPw || confirmLarge || (rows && drawer)) && (
      <aside className="sa-report-drawer" aria-label="Run everything results" style={{ top: drawerTop, maxHeight: `calc(100vh - ${drawerTop + 16}px)` }}>
        <div className="sa-row sa-drawer-head">
          <strong>{rows ? (running ? `Running - ${done} / ${rows.length}` : `${hits} hit${hits === 1 ? '' : 's'}, ${worth} worth a look`) : 'Passwords'}</strong>
          <span className="pio-phone-only steg-msum">{rows ? summary : 'Passwords'}</span>
          <span className="sa-gap" />
          {rows && !running && <button type="button" className="sa-btn sm pio-phone-only" onClick={() => start(false)}><Play size={13} /> Run again</button>}
          {running && <button type="button" className="sa-btn sm pio-phone-only" onClick={cancel}><Square size={12} /> Cancel</button>}
          <button type="button" className={`sa-btn sm pio-phone-only ${showPw ? 'active' : ''}`} onClick={() => setShowPw((v) => !v)}><KeyRound size={13} /> Passwords ({fmtInt(list.length)})</button>
          {rows && !running && <button type="button" className="sa-btn sm" onClick={downloadReport}><Download size={13} /> Save report</button>}
          {ctx.kind === 'audio' && <button type="button" className="sa-btn sm" title="Text and images drawn into the spectrum are found by eye: open the spectrogram (try the Side channel too)" onClick={() => { setDrawer(false); const t = [...document.querySelectorAll('.sa-tabs button')].find((x) => /^\s*Spectrogram\s*$/.test(x.textContent)); if (t) { t.click(); t.scrollIntoView({ block: 'start', behavior: 'smooth' }); } }}>Spectrogram</button>}
          <button type="button" className="sa-btn sm" onClick={() => { setDrawer(false); setShowPw(false); setConfirmLarge(false); }}>Close</button>
        </div>
      {confirmLarge && (
        <div className="sa-note sa-confirm">
          <span>This file is {(ctx.bytes.length / 1048576).toFixed(0)} MB. Byte-level analysers read the whole file{ctx.coverage ? `; audio analysers use the ${ctx.coverage.label}` : ''}. That can take minutes and a lot of memory.</span>
          <span className="sa-gap" />
          <button type="button" className="sa-btn primary" onClick={() => start(true)}>Run anyway</button>
          <button type="button" className="sa-btn" onClick={() => setConfirmLarge(false)}>Cancel</button>
        </div>
      )}
      {showPw && <PasswordPanel />}
      {rows && drawer && (
        <HowTo label="How to read this">
          <ul className="sa-limits">
            <li>Detected in lossless images: sequential LSB replacement from about 5% of capacity, and LSB replacement at random positions from about 25%.</li>
            <li>Not reliably detected in lossless images: +-1 (LSB matching) embedding below full capacity, and content-adaptive embedding at any rate.</li>
            <li>Detected in JPEG: sequential DCT LSB from about 8% of capacity, and seeded random-walk DCT embedding from about half capacity.</li>
            <li>Not reliably detected in JPEG: graph-based exchange (Steghide; about half of files near full capacity, none at half), matrix encoding (F5; found only by extraction with the right password), content-adaptive DCT embedding, and small payloads of any scheme.</li>
            <li>"Nothing" is not proof that a file is clean.</li>
          </ul>
        </HowTo>
      )}
      {rows && drawer && (
        <div className="sa-report-list">
          {sorted.map((r) => (
            <div key={r.spec.id} className={`sa-report-row ${r.score >= 0 ? levelOf(r.score) : ''}`}>
              <button type="button" className="sa-report-head" onClick={() => r.result !== undefined && setOpen((o) => ({ ...o, [r.spec.id]: !o[r.spec.id] }))}>
                {r.result !== undefined ? (open[r.spec.id] ? <ChevronDown size={14} /> : <ChevronRight size={14} />) : <span style={{ width: 14 }} />}
                <span className="sa-report-title" title={r.spec.tip || undefined}>{r.spec.title}</span>
                {r.status === 'running' ? <span className="sa-muted">{r.progress != null ? `running... ${Math.round(r.progress * 100)}%` : 'running...'}</span>
                  : r.score >= 0 ? <Verdict level={levelOf(r.score)}>{LEVEL_WORD[levelOf(r.score)]}</Verdict>
                    : <span className="sa-muted">{r.status}</span>}
                <span className="sa-report-headline">{neutralText(r.headline || '')}</span>
                {r.ms != null && <span className="sa-muted sa-small">{r.ms} ms</span>}
              </button>
              {r.openAt && ctx.openAt && r.openAt.slice(0, 6).map((sec) => <button key={sec} type="button" className="sa-btn sm" title="Open a window of the audio at this time in the audio tools" onClick={() => ctx.openAt(sec)}>Open {Math.floor(sec / 60)}:{String(Math.floor(sec % 60)).padStart(2, '0')}</button>)}
              {r.artefact2 && <button type="button" className="sa-btn sm" title="Payload without its length prefix / framing" onClick={() => downloadBytes(r.artefact2.bytes, `${ctx.name}_${r.artefact2.name}`)}><Download size={13} /> Save payload only</button>}
              {(() => {
                const art = r.artefact || (r.artefactRange && ctx.bytes ? { bytes: ctx.bytes.subarray(r.artefactRange.offset, r.artefactRange.offset + r.artefactRange.length), name: r.artefactRange.name } : null);
                if (!art) return null;
                const fname = art.name.includes('.') && !/\.bin$/.test(art.name) ? art.name : `${ctx.name}_${art.name}`;
                // decoded text goes to Workbench / Data; carved files to Files
                const txt = (() => { try { const t = new TextDecoder('utf-8', { fatal: true }).decode(art.bytes.subarray(0, 65536)); return /[\x00-\x08\x0e-\x1f]/.test(t) ? null : t; } catch (e) { return null; } })();
                return <span className="sa-row-actions" title={fname}><CopySaveSend compact copy={txt != null ? () => new TextDecoder().decode(art.bytes) : undefined} save={{ name: fname, data: art.bytes }} send={{ getValue: () => (txt != null ? new TextDecoder().decode(art.bytes) : new File([art.bytes], fname)), meta: { name: fname }, targets: txt != null ? ['workbench', 'data', 'files'] : ['files', 'steganography', 'workbench'] }} /></span>;
              })()}
              {open[r.spec.id] && r.spec.howto && <div className="sa-report-body"><HowTo>{r.spec.howto}</HowTo></div>}
              {open[r.spec.id] && <div className="sa-report-body">{(() => { const R = (r.spec.render && RENDERERS[r.spec.render]) || GenericResult; return <R value={r.result} name={`${ctx.name}_${r.spec.id}`} ctx={ctx} stacked />; })()}</div>}
            </div>
          ))}
        </div>
      )}
      </aside>
      )}
    </div>
  );
}

/** Run one library function in a worker (for heavy PCM / pixel work). */
export function workerCall(modules, fns, args, onProgress) {
  const pool = makePool(1);
  const p = pool.run(modules, fns, args, onProgress).then((r) => { pool.close(); if (r.cancelled) throw new Error('cancelled'); if (!r.ok) throw new Error(r.error || 'failed'); return r.result; });
  p.cancel = () => pool.close();
  return p;
}

export { LIB_ANALYZERS };
