/**
 * File analyzer
 *
 * Static analysis of any file in the browser. The file is identified from its
 * bytes and routed to the analyzers that apply: executables (PE / ELF /
 * Mach-O), archives (unpacked in memory, entries open recursively), images,
 * scripts and text, documents, shortcuts, email and unknown data. Heavy work
 * runs in a Web Worker (binary/analysis.worker.js). Nothing is executed or
 * uploaded, and nothing is truncated.
 */

import React, { useState, useCallback, useRef, useMemo, useReducer, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { useViewActive, useViewShortcuts } from './shared/index.js';
import { Upload, Download, AlertTriangle, ChevronRight, ArrowLeft, FileText, ExternalLink, ListChecks } from 'lucide-react';
import * as fileIdentifyModule from '../lib/binary/fileIdentify.js';
import { AnalysisClient } from './binary/workerClient.js';
import { ANALYZERS } from './binary/lib/analyzerSpecs.js';
import { buildFindings } from './binary/findings.js';
import { AnalyzerBody, analyzerHasContent, analyzerBadge, SlowScan } from './binary/analyzers.jsx';
import HexView from './binary/HexView.jsx';
import { DisasmTab } from './binary/DisasmView.jsx';
import {
  FxStatus, PcapOverview, PcapConversations, PcapDns, PcapHttp, PcapTls, PcapFiles, PcapProtocols, PcapFilter, PcapUsb,
  SqliteTables, SqliteFree, RegistryView, EvtxView, OpReport,
} from './binary/ForensicViews.jsx';

// file types with a dedicated forensic view (parsed in the forensic worker)
const FX_KIND = { pcap: 'pcap', pcapng: 'pcap', snoop: 'pcap', sqlite: 'sqlite', regf: 'regf', evtx: 'evtx', prefetch: 'op', prefetch_mam: 'op', ntfs_mft: 'op', jumplist_auto: 'op', jumplist_custom: 'op', minidump: 'op', sqlite_wal: 'op', utmp: 'op' };
// artifact operations run through their OPS entry (identification id -> operation id)
const FX_OP = { prefetch: 'prefetch_parse', prefetch_mam: 'prefetch_parse', ntfs_mft: 'mft_parse', jumplist_auto: 'jumplist_parse', jumplist_custom: 'jumplist_parse', minidump: 'minidump_parse', sqlite_wal: 'sqlite_wal', utmp: 'utmp_parse' };
const FX_OP_LABEL = { prefetch_parse: 'Prefetch', mft_parse: 'MFT records', jumplist_parse: 'Jump list', minidump_parse: 'Minidump', utmp_parse: 'Logins (utmp)', sqlite_wal: 'WAL frames' };
const FX_OPEN = { pcap: 'pcapRun', sqlite: 'sqliteOpen', regf: 'regOpen', evtx: 'evtxOpen', op: 'runOp' };
const FX_LABEL = { pcap: 'Analyzing the capture', sqlite: 'Reading the database', regf: 'Reading the hive', evtx: 'Reading the event log', op: 'Parsing the artifact' };
const PCAP_CONFIRM_BYTES = 100 * 1024 * 1024;
import { CallSitesContext } from './binary/WinApi.jsx';
import {
  OverviewTab, SectionsTab, ImportsTab, CapsTab, SuspiciousTab, StringsTab, EntropyTab, EmbeddedTab, ContentsTab,
  ImageTab, ContentTab, YaraTab, RawTab, sectionsOf,
} from './binary/views.jsx';
import { Tabs, CopyBtn, Chip, formatSize, download, Pending, SEV_ORDER, safeText, sevLabel } from './binary/ui.jsx';
import './BinaryAnalysis.css';

const MODULE_KEYS = Object.keys({ ...import.meta.glob('../lib/binary/*.js'), ...import.meta.glob('../lib/docs/*.js') }).map((k) => k.replace('../lib/', ''));
const AUTO_IDENTIFY_ENTRY_LIMIT = 64 * 1024 * 1024;
const AUTO_IDENTIFY_BUDGET = 512 * 1024 * 1024;
const CONFIRM_SIZE = 100 * 1024 * 1024;

const REPUTATION = [
  { key: 'VT', name: 'VirusTotal', url: (h) => `https://www.virustotal.com/gui/file/${h}` },
  { key: 'MB', name: 'MalwareBazaar', url: (h) => `https://bazaar.abuse.ch/browse.php?search=sha256%3A${h}` },
  { key: 'HA', name: 'Hybrid Analysis', url: (h) => `https://www.hybrid-analysis.com/search?query=${h}` },
  { key: 'OTX', name: 'AlienVault OTX', url: (h) => `https://otx.alienvault.com/indicator/file/${h}` },
];

// Supported formats, generated from the identification table and the analyzer
// registry so the list cannot drift from what is implemented.
function SupportedFormats() {
  const types = Array.isArray(fileIdentifyModule.FILE_TYPES) ? fileIdentifyModule.FILE_TYPES : [];
  const byFamily = new Map();
  for (const t of types) {
    if (!byFamily.has(t.family)) byFamily.set(t.family, []);
    byFamily.get(t.family).push(t.type);
  }
  const deep = [...new Set(ANALYZERS.filter((a) => a.modules.some((m) => MODULE_KEYS.includes(m))).map((a) => a.label))];
  return (
    <details className="fa-supported">
      <summary>Supported formats</summary>
      <dl>
        <dt>Unpacks</dt><dd>ZIP (ZipCrypto, AES), TAR, gzip, Zstandard</dd>
        <dt>Deep analysis</dt><dd>PE, ELF, Mach-O, images, scripts{deep.length ? `, ${deep.join(', ')}` : ''}</dd>
        {[...byFamily.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([fam, list]) => (
          <React.Fragment key={fam}><dt>{fam} ({list.length})</dt><dd>{list.join(', ')}</dd></React.Fragment>
        ))}
      </dl>
    </details>
  );
}

// --- results store ----------------------------------------------------------

function resultsReducer(state, a) {
  if (a.type === 'reset') return { ...state, [a.id]: { analyzers: {}, entryInfo: {} } };
  const cur = state[a.id] || { analyzers: {}, entryInfo: {} };
  if (a.type === 'set') {
    if (a.key.startsWith('an:')) return { ...state, [a.id]: { ...cur, analyzers: { ...cur.analyzers, [a.key.slice(3)]: a.value } } };
    return { ...state, [a.id]: { ...cur, [a.key]: a.value } };
  }
  if (a.type === 'entries') {
    const ei = { ...cur.entryInfo };
    for (const x of a.value) ei[x.index] = x;
    return { ...state, [a.id]: { ...cur, entryInfo: ei } };
  }
  if (a.type === 'drop') { const n = { ...state }; for (const id of a.ids) delete n[id]; return n; }
  return state;
}

let nodeSeq = 0;

// Contains a rendering failure to the tab it happened in.
class TabBoundary extends React.Component {
  constructor(props) { super(props); this.state = { error: null }; }
  static getDerivedStateFromError(error) { return { error }; }
  componentDidUpdate(prev) { if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null }); }
  render() {
    if (this.state.error) return <div className="fa-errbox">{`This tab failed to render: ${this.state.error.message || this.state.error}`}</div>;
    return this.props.children;
  }
}

// --- report text ------------------------------------------------------------

function buildReport(node, r, findings, md) {
  const L = [];
  const h = (t) => L.push(md ? `\n## ${t}\n` : `\n${t}\n${'-'.repeat(60)}`);
  const id = r.ident || {};
  L.push(md ? `# File analysis: ${safeText(node.name)}` : `File analysis: ${safeText(node.name)}\n${'='.repeat(60)}`);
  if (node.trail.length > 1) L.push(`${md ? '**Path:** ' : 'Path:      '}${node.trail.join(' > ')}`);
  const kv = (k, v) => { if (v !== undefined && v !== null && v !== '') L.push(md ? `- **${k}:** ${md && /^[0-9a-f]{32,}$/i.test(String(v)) ? `\`${v}\`` : v}` : `${(`${k}:`).padEnd(11)}${v}`); };
  kv('Type', id.type); kv('Family', id.family); kv('MIME', id.mime); kv('Size', r.hashes ? `${r.hashes.size} bytes` : '');
  if (r.hashes) { kv('MD5', r.hashes.md5); kv('SHA-1', r.hashes.sha1); kv('SHA-256', r.hashes.sha256); kv('ssdeep', r.hashes.ssdeep); }
  kv('Imphash', r.imphash); kv('TLSH', r.tlsh);
  L.push(md ? '' : `Generated: ${new Date().toISOString()} (static analysis, nothing executed)`);
  h('Findings');
  if (!findings.length) L.push(md ? '_None._' : '(none)');
  for (const f of findings) L.push(md ? `- **${f.severity.toUpperCase()}** ${f.title}${f.detail ? ` - ${f.detail}` : ''}` : `[${f.severity.toUpperCase()}] ${f.title}${f.detail ? ` - ${f.detail}` : ''}`);
  if (r.detection && r.detection.findings && r.detection.findings.length) {
    h('Toolchain');
    for (const d of r.detection.findings) L.push(`${md ? '- ' : ''}${d.name} [${d.confidence}] - ${d.evidence}`);
  }
  if (r.exe && r.exe.kind === 'pe' && r.exe.model.sections) {
    h('Sections');
    if (md) { L.push('| Name | Raw offset | Raw size | Access | Entropy |'); L.push('|---|---|---|---|---|'); }
    for (const s of r.exe.model.sections) L.push(md ? `| ${s.name} | 0x${s.rawPointer.toString(16)} | ${s.rawSize} | ${s.perm} | ${s.entropy.toFixed(2)} |` : `${(s.name || '').padEnd(10)} 0x${s.rawPointer.toString(16).padEnd(8)} ${String(s.rawSize).padStart(9)}  ${s.perm}  ${s.entropy.toFixed(2)}`);
  }
  if (r.winCaps && (r.winCaps.capabilities || []).length) {
    h('Capabilities');
    for (const c of r.winCaps.capabilities) L.push(`${md ? '- **' : ''}${c.capability}${md ? '**' : ''}${c.completeness ? ` (${c.completeness})` : ''} [${c.signal}${c.technique ? `, ${c.technique.id}` : ''}]: ${[...new Set((c.evidence || []).map((e) => e.name))].join(', ')}`);
  } else if (r.caps && r.caps.groups && r.caps.groups.length) {
    h('Capabilities');
    for (const g of r.caps.groups) L.push(`${md ? '- **' : ''}${g.tag}${md ? '**' : ''}: ${g.items.map((x) => x.api).join(', ')}`);
  }
  if (r.archive && r.archive.entries) {
    h(`Archive entries (${r.archive.entries.length})`);
    if (md) { L.push('| Name | Size | Packed | Encrypted | Detected | SHA-256 |'); L.push('|---|---|---|---|---|---|'); }
    for (const e of r.archive.entries) {
      const i = r.entryInfo[e.index] || {};
      L.push(md ? `| ${e.path} | ${e.size} | ${e.csize} | ${e.encryption || ''} | ${i.type || ''} | ${i.sha256 || ''} |` : `${e.path}  ${e.size}  ${e.encryption || ''}  ${i.type || ''}  ${i.sha256 || ''}`);
    }
  }
  const iocs = r.analyzers && r.analyzers.iocs && r.analyzers.iocs.result;
  if (iocs && iocs.indicators && iocs.indicators.length) {
    h(`Indicators (${iocs.indicators.length})`);
    for (const x of iocs.indicators) L.push(`${md ? '- ' : ''}${x.category}: ${md ? `\`${x.value}\`` : x.value}`);
  }
  if (r.carve && r.carve.items && r.carve.items.length) {
    h('Embedded content');
    for (const it of r.carve.items) L.push(`${md ? '- ' : ''}${it.type} at 0x${it.offset.toString(16)}, ${it.length} bytes - ${it.info}`);
  }
  return L.join('\n');
}

// --- component --------------------------------------------------------------

// Dev server only: an edit to a shared module full-reloads the page and drops the open file.
// The last opened file is kept in IndexedDB (dev builds only) and reopened after such a reload.
// Production never stores files.
const DEV_RESUME = !!(import.meta.env && import.meta.env.DEV);
const DEV_RESUME_MAX = 256 * 1024 * 1024;
const DEV_RESUME_TTL = 15 * 60 * 1000;
function devResumeDb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('fa-dev-resume', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('last');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function devResumeSave(name, bytes) {
  if (!DEV_RESUME || bytes.length > DEV_RESUME_MAX) return;
  try { const db = await devResumeDb(); db.transaction('last', 'readwrite').objectStore('last').put({ name, bytes, ts: Date.now() }, 'file'); } catch { /* storage unavailable */ }
}
async function devResumeLoad() {
  if (!DEV_RESUME) return null;
  try {
    const db = await devResumeDb();
    const v = await new Promise((res) => { const q = db.transaction('last').objectStore('last').get('file'); q.onsuccess = () => res(q.result || null); q.onerror = () => res(null); });
    return v && Date.now() - v.ts < DEV_RESUME_TTL ? v : null;
  } catch { return null; }
}

const BinaryAnalysis = ({ initialFile = null } = {}) => {
  const [stack, setStack] = useState([]); // nodes from the root file to the current one
  const [results, dispatch] = useReducer(resultsReducer, {});
  const [reports, setReports] = useState({});
  const [tabs, setTabs] = useState({});
  const [running, setRunning] = useState({});
  const [error, setError] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const [hexTarget, setHexTarget] = useState(null);
  const [pendingEntry, setPendingEntry] = useState(null);
  const [entryError, setEntryError] = useState('');
  const [identifying, setIdentifying] = useState({});
  const [openFindings, setOpenFindings] = useState({}); // finding title -> rationale expanded
  const [stage, setStage] = useState({}); // nodeId -> current analysis step
  const [shellcodeOn, setShellcodeOn] = useState({}); // nodeId -> user asked to disassemble unrecognised data
  const [allHashes, setAllHashes] = useState(false); // header shows SHA-256 only until expanded
  const [allFindings, setAllFindings] = useState(false); // findings bar shows its summary and the top finding until expanded
  const [msheet, setMsheet] = useState(null); // phone layout only: full-screen sheet 'file' / 'findings' (mobile-files.css)
  const [focus, setFocus] = useState(false); // focus mode: header hidden, the active tab gets the screen (cx.setFocusMode)
  // the skip link lives at the start of <body> so it is the first focusable element of the page
  const [skipHost, setSkipHost] = useState(null);
  const viewActive = useViewActive();
  // only while this view is visible: a hidden view must not add focusable elements to the page
  useEffect(() => { if (viewActive === false) return undefined; const d = document.createElement('div'); d.className = 'fa-skip-host'; document.body.prepend(d); setSkipHost(d); return () => { d.remove(); setSkipHost(null); }; }, [viewActive]);
  const [canceled, setCancelled] = useState({}); // nodeId -> true when the user canceled the fast phase
  const [fallbackHold, setFallbackHold] = useState(null); // { n, o }: large file waiting for a go-ahead (no worker)
  const [opts, setOpts] = useState({ minLen: 6, encoding: 'ascii' });
  const clientRef = useRef(null);
  const fileInputRef = useRef(null);
  if (!clientRef.current && typeof window !== 'undefined') clientRef.current = new AnalysisClient();
  const client = clientRef.current;
  // Slow scans (analyzer specs with slow: true) run one at a time in their own worker,
  // after the fast results or as soon as their tab is opened; Cancel terminates that worker.
  const slowClientRef = useRef(null);
  const slowQueue = useRef([]); // [{ node, id }]
  const slowCurrent = useRef(null); // { node, id }
  const [slow, setSlow] = useState({}); // nodeId -> analyzerId -> { status, phase, fraction, started, ended, error }
  const slowRef = useRef(slow);
  slowRef.current = slow;
  useEffect(() => () => {
    if (clientRef.current && clientRef.current.worker) clientRef.current.worker.terminate();
    if (slowClientRef.current && slowClientRef.current.worker) slowClientRef.current.worker.terminate();
  }, []);
  const slowClient = () => { if (!slowClientRef.current) slowClientRef.current = new AnalysisClient(); return slowClientRef.current; };
  const patchSlow = useCallback((nid, aid, patch) => setSlow((s) => {
    const cur = s[nid] || {};
    const next = { ...s, [nid]: { ...cur, [aid]: { ...(cur[aid] || {}), ...patch } } };
    slowRef.current = next;
    return next;
  }), []);
  const pumpSlow = useCallback(async () => {
    if (slowCurrent.current) return;
    const job = slowQueue.current.shift();
    if (!job) return;
    slowCurrent.current = job;
    const { node: n, id: aid } = job;
    const started = Date.now();
    patchSlow(n.id, aid, { status: 'running', phase: '', fraction: null, started, error: null });
    try {
      const value = await slowClient().call('analyzer', { bytes: n.file || n.bytes, analyzer: aid }, (k, p) => {
        if (k === 'progress' && p) patchSlow(n.id, aid, { phase: p.phase, fraction: p.fraction });
      });
      dispatch({ type: 'set', id: n.id, key: `an:${aid}`, value });
      patchSlow(n.id, aid, { status: 'done', ended: Date.now() });
    } catch (e) {
      if (e && e.code === 'CANCELLED') patchSlow(n.id, aid, { status: 'canceled', ended: Date.now() });
      else patchSlow(n.id, aid, { status: 'error', ended: Date.now(), error: String(e && e.message ? e.message : e) });
    }
    slowCurrent.current = null;
    pumpSlow();
  }, [patchSlow]); // eslint-disable-line react-hooks/exhaustive-deps
  /** Queue slow scans for a node; `front` puts them first and re-runs canceled or failed ones. */
  const queueSlow = useCallback((n, ids, front = false) => {
    const add = [];
    for (const aid of ids) {
      const st = slowRef.current[n.id] && slowRef.current[n.id][aid];
      const status = st && st.status;
      if (status === 'running' || status === 'done') continue;
      if (!front && (status === 'canceled' || status === 'error')) continue;
      slowQueue.current = slowQueue.current.filter((j) => !(j.node.id === n.id && j.id === aid));
      add.push({ node: n, id: aid });
      patchSlow(n.id, aid, { status: 'queued', error: null });
    }
    slowQueue.current = front ? [...add, ...slowQueue.current] : [...slowQueue.current, ...add];
    pumpSlow();
  }, [patchSlow, pumpSlow]);
  const cancelSlow = useCallback((nid, aid) => {
    const cur = slowCurrent.current;
    if (cur && cur.node.id === nid && cur.id === aid) { if (slowClientRef.current) slowClientRef.current.reset(); return; }
    slowQueue.current = slowQueue.current.filter((j) => !(j.node.id === nid && j.id === aid));
    patchSlow(nid, aid, { status: 'canceled', ended: Date.now() });
  }, [patchSlow]);
  // Disassembly: its own worker (holds the listing), started when the tab is opened; Cancel terminates it.
  // "Compute now": cross-references without the time budget, on their own worker so Cancel can stop them
  const xrClientRef = useRef(null);
  const [xrRun, setXrRun] = useState({}); // nodeId -> 'running' | 'canceled' | 'error'
  const computeXrefs = async (n) => {
    if (!xrClientRef.current) xrClientRef.current = new AnalysisClient();
    setXrRun((x) => ({ ...x, [n.id]: 'running' }));
    try {
      const wc = await xrClientRef.current.call('winCapsFull', { bytes: n.file || n.bytes });
      if (wc && !wc.error) {
        dispatch({ type: 'set', id: n.id, key: 'winCaps', value: wc });
        dispatch({ type: 'set', id: n.id, key: 'shellXrefs', value: wc.shellXrefs || {} });
        dispatch({ type: 'set', id: n.id, key: 'xrefStatus', value: wc.xrefStatus || 'ok' });
      }
      setXrRun((x) => { const y = { ...x }; delete y[n.id]; return y; });
    } catch (e) {
      setXrRun((x) => ({ ...x, [n.id]: e && e.code === 'CANCELLED' ? 'canceled' : 'error' }));
    }
  };
  const cancelXrefs = () => { if (xrClientRef.current) xrClientRef.current.reset(); };
  const disClientRef = useRef(null);
  const disClient = () => { if (!disClientRef.current) disClientRef.current = new AnalysisClient(); return disClientRef.current; };
  const [disasm, setDisasm] = useState({}); // nodeId -> { status, progress, summary, key, opts, callSites, error }
  const patchDis = useCallback((nid, patch) => setDisasm((s) => ({ ...s, [nid]: { ...(s[nid] || { status: 'idle' }), ...patch } })), []);
  const runDisasm = useCallback(async (n, o = {}) => {
    const key = `${n.id}:${JSON.stringify(o)}`;
    patchDis(n.id, { status: 'running', progress: null, opts: o, key, error: null });
    try {
      const summary = await disClient().call('dis.run', { key, bytes: n.file || n.bytes, opts: o }, (k, p) => { if (k === 'progress') patchDis(n.id, { progress: p }); });
      if (summary && summary.unavailable) { patchDis(n.id, { status: 'unavailable' }); return; }
      patchDis(n.id, { status: 'done', summary });
      if (summary && summary.ok) dispatch({ type: 'set', id: n.id, key: 'disasm', value: { findings: summary.findings, archLabel: summary.archLabel, total: summary.total } });
    } catch (e) {
      if (e && e.code === 'CANCELLED') patchDis(n.id, { status: 'canceled' });
      else patchDis(n.id, { status: 'error', error: String(e && e.message ? e.message : e) });
    }
  }, [patchDis]); // eslint-disable-line react-hooks/exhaustive-deps
  const cancelDisasm = useCallback((nid) => { if (disClientRef.current) disClientRef.current.reset(); patchDis(nid, { status: 'canceled' }); }, [patchDis]);
  useEffect(() => () => { if (disClientRef.current && disClientRef.current.worker) disClientRef.current.worker.terminate(); }, []);

  // Forensic views (captures, SQLite, registry hives, EVTX): own worker, parsed state stays there.
  const fxClientRef = useRef(null);
  const fxClient = () => { if (!fxClientRef.current) fxClientRef.current = new AnalysisClient(); return fxClientRef.current; };
  const [fx, setFx] = useState({}); // nodeId -> { status, kind, summary, error, size }
  const patchFx = useCallback((nid, patch) => setFx((s) => ({ ...s, [nid]: { ...(s[nid] || {}), ...patch } })), []);
  const runFx = useCallback(async (n, kind) => {
    patchFx(n.id, { status: 'running', kind, error: null, size: n.bytes.length });
    try {
      const opId = kind === 'op' ? (FX_OP[n.fxId] || FX_OP.utmp) : null;
      const summary = await fxClient().call(`fx.${FX_OPEN[kind]}`, { args: kind === 'op' ? [String(n.id), n.file || n.bytes, opId, {}] : [String(n.id), n.file || n.bytes, {}] });
      if (summary && summary.error) { patchFx(n.id, { status: 'error', error: summary.error }); return; }
      patchFx(n.id, { status: 'done', summary });
      if (kind === 'pcap') dispatch({ type: 'set', id: n.id, key: 'pcap', value: { findings: summary.findings || [] } });
    } catch (e) {
      if (e && e.code === 'CANCELLED') patchFx(n.id, { status: 'canceled' });
      else patchFx(n.id, { status: 'error', error: String(e && e.message ? e.message : e) });
    }
  }, [patchFx]); // eslint-disable-line react-hooks/exhaustive-deps
  const cancelFx = useCallback((nid) => { if (fxClientRef.current) fxClientRef.current.reset(); patchFx(nid, { status: 'canceled' }); }, [patchFx]);
  useEffect(() => () => { if (fxClientRef.current && fxClientRef.current.worker) fxClientRef.current.worker.terminate(); }, []);

  /** Drop queued and running slow scans (of one node, or all when nid is null). */
  const dropSlow = useCallback((nid) => {
    slowQueue.current = nid == null ? [] : slowQueue.current.filter((j) => j.node.id !== nid);
    const cur = slowCurrent.current;
    if (cur && (nid == null || cur.node.id === nid) && slowClientRef.current) slowClientRef.current.reset();
    setSlow((s) => { const next = nid == null ? {} : { ...s, [nid]: {} }; slowRef.current = next; return next; });
  }, []);

  const node = stack[stack.length - 1] || null;
  const r = node ? results[node.id] || { analyzers: {}, entryInfo: {} } : null;
  useEffect(() => { setMsheet(null); }, [node && node.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const identifyEntries = useCallback(async (n, listing) => {
    let budget = AUTO_IDENTIFY_BUDGET;
    const idx = [];
    for (const e of listing.entries) {
      if (e.isDir || !e.supported || e.encrypted || e.error) continue;
      const size = e.size || 0;
      if (size > AUTO_IDENTIFY_ENTRY_LIMIT || size > budget) continue;
      budget -= size;
      idx.push(e.index);
    }
    if (!idx.length) return;
    setIdentifying((s) => ({ ...s, [n.id]: true }));
    try {
      await client.call('entryInfo', { nodeId: n.id, indices: idx, limit: AUTO_IDENTIFY_ENTRY_LIMIT }, (k, v) => { if (k === 'entries') dispatch({ type: 'entries', id: n.id, value: v }); });
    } catch { /* canceled or worker restarted; entries stay unidentified */ }
    setIdentifying((s) => ({ ...s, [n.id]: false }));
  }, [client]);

  const analyzeNode = useCallback(async (n, o) => {
    dispatch({ type: 'reset', id: n.id });
    dropSlow(n.id);
    setReports((x) => ({ ...x, [n.id]: undefined }));
    setRunning((x) => ({ ...x, [n.id]: true }));
    let listing = null;
    let slowIds = [];
    let ok = false;
    try {
      await client.call('analyze', { nodeId: n.id, bytes: n.file || n.bytes, name: n.name, opts: { ...o, deferSlow: true } }, (key, value) => {
        if (key === 'stage') { setStage((x) => ({ ...x, [n.id]: value })); return; }
        if (key === 'archive' && value && !value.error) listing = value;
        if (key === 'analyzerList' && Array.isArray(value)) {
          slowIds = value.filter((a) => a.slow).map((a) => a.id);
          for (const aid of slowIds) patchSlow(n.id, aid, { status: 'waiting' });
        }
        dispatch({ type: 'set', id: n.id, key, value });
      });
      ok = true;
    } catch (e) {
      if (e && e.code === 'FALLBACK_BIG') setFallbackHold({ n, o });
      else if (!e || e.code !== 'CANCELLED') setError(`Analysis failed: ${e && e.message ? e.message : e}`);
    }
    setRunning((x) => ({ ...x, [n.id]: false }));
    if (listing) identifyEntries(n, listing);
    if (ok && slowIds.length) queueSlow(n, slowIds);
  }, [client, identifyEntries, dropSlow, patchSlow, queueSlow]);

  // shell shortcuts: "/" focuses the active tab's filter, Ctrl/Cmd+Enter analyzes the current file again
  useViewShortcuts({
    search: () => document.querySelector('[data-view-pane] .fa-tabbody input.fa-input, .fa-tabbody input.fa-input'),
    run: () => { const n = stack[stack.length - 1]; if (!n) return false; analyzeNode(n, opts); return true; },
    runLabel: 'Analyze',
  });

  const pushNode = useCallback((bytes, name, label, source, parentTrail) => {
    const n = { id: ++nodeSeq, name, bytes, source, trail: [...(parentTrail || []), label || name] };
    setStack((s) => [...s, n]);
    setHexTarget(null);
    setPendingEntry(null);
    setEntryError('');
    analyzeNode(n, opts);
    return n;
  }, [analyzeNode, opts]);

  // Only the latest load may commit: a slow arrayBuffer() of a superseded file is dropped.
  const loadSeq = useRef(0);
  const loadFile = useCallback(async (f) => {
    if (!f) return;
    const token = ++loadSeq.current;
    setError('');
    client.reset();
    dropSlow(null);
    if (disClientRef.current) disClientRef.current.reset();
    setDisasm({});
    if (fxClientRef.current) fxClientRef.current.reset();
    setFx({});
    dispatch({ type: 'drop', ids: Object.keys(results).map(Number) });
    setStack([]);
    setTabs({});
    try {
      const bytes = f.resumedBytes || new Uint8Array(await f.arrayBuffer());
      if (token !== loadSeq.current) return;
      if (!f.resumedBytes) devResumeSave(f.name, bytes);
      const n = { id: ++nodeSeq, name: f.name, bytes, file: f.resumedBytes ? null : f, source: { kind: 'file' }, trail: [f.name] };
      if (!f.resumedBytes) setResumed(false);
      setStack([n]);
      setHexTarget(null);
      analyzeNode(n, opts);
    } catch (e) {
      if (token === loadSeq.current) setError(`The file could not be read: ${e && e.message ? e.message : e}`);
    }
  }, [client, analyzeNode, opts, results, dropSlow]);
  // File handed over from another view (Steganography > Open in Files view).
  useEffect(() => { if (initialFile && initialFile.file) loadFile(initialFile.file); }, [initialFile]); // eslint-disable-line react-hooks/exhaustive-deps
  // dev only: reopen the file that was open before a dev-server reload
  const [resumed, setResumed] = useState(false);
  useEffect(() => {
    if (!DEV_RESUME || (initialFile && initialFile.file)) return;
    devResumeLoad().then((v) => { if (v && loadSeq.current === 0) { setResumed(true); loadFile({ name: v.name, resumedBytes: v.bytes }); } });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const goCrumb = (i) => { setStack((s) => s.slice(0, i + 1)); setPendingEntry(null); setEntryError(''); setHexTarget(null); };

  const ensureCached = useCallback(async (n) => { await client.call('load', { nodeId: n.id, bytes: n.bytes }); }, [client]);

  const extract = useCallback(async (entry, password, force) => {
    const ar = r.archive;
    const args = { nodeId: node.id, index: entry.index, password, limit: force ? 4 * 1024 * 1024 * 1024 : 1024 * 1024 * 1024, kind: ar.kind, name: node.name };
    try {
      return await client.call('extract', args);
    } catch (e) {
      if (e && e.code === 'MISSING') { await ensureCached(node); return client.call('extract', args); }
      throw e;
    }
  }, [client, node, r, ensureCached]);

  const openEntry = useCallback(async (entry, password, force) => {
    setEntryError('');
    const ratio = entry.csize ? entry.size / entry.csize : 0;
    if (!force && (entry.size > CONFIRM_SIZE || (ratio > 100 && entry.size > 20 * 1024 * 1024))) { setPendingEntry({ entry, confirm: true }); return; }
    setPendingEntry({ entry, confirm: false });
    try {
      const res = await extract(entry, password, force);
      setPendingEntry(null);
      pushNode(res.bytes, entry.name, entry.path, { kind: 'entry', parent: node.id, index: entry.index, warnings: res.warnings }, node.trail);
    } catch (e) {
      setPendingEntry(null);
      const msg = e && e.message ? e.message : String(e);
      if (e && e.code === 'PASSWORD') setEntryError(`${entry.path} is encrypted: enter the password above the table and open it again.`);
      else if (e && e.code === 'BAD_PASSWORD') setEntryError(`Wrong password for ${entry.path}.`);
      else if (e && e.code === 'TOO_BIG') setPendingEntry({ entry, confirm: true });
      else setEntryError(`${entry.path}: ${msg}`);
    }
  }, [extract, pushNode, node]);

  const downloadEntry = useCallback(async (entry, password) => {
    try {
      const res = await extract(entry, password, false);
      download(entry.name || 'entry.bin', res.bytes);
    } catch (e) {
      setEntryError(`${entry.path}: ${e && e.message ? e.message : e}`);
    }
  }, [extract]);

  const loadReports = useCallback(async () => {
    if (!node || reports[node.id] !== undefined) return;
    setReports((x) => ({ ...x, [node.id]: null }));
    const modules = ANALYZERS.filter((a) => r && r.analyzers[a.id] && r.analyzers[a.id].module).map((a) => r.analyzers[a.id].module);
    try {
      const list = await client.call('reports', { nodeId: node.id, bytes: node.bytes, name: node.name, opts, modules: [...new Set(modules)] });
      setReports((x) => ({ ...x, [node.id]: list }));
    } catch (e) {
      setReports((x) => ({ ...x, [node.id]: [{ title: 'Error', text: `Error: ${e && e.message ? e.message : e}` }] }));
    }
  }, [client, node, reports, r, opts]);

  const goHex = useCallback((offset, length) => {
    if (!node) return;
    setTabs((t) => ({ ...t, [node.id]: 'hex' }));
    setHexTarget({ offset, length: length || 1, t: Date.now() });
  }, [node]);

  const decodePayload = useCallback(async (hit) => {
    try {
      let out;
      try { out = await client.call('decodePayload', { nodeId: node.id, hit }); } catch (e) { if (e && e.code === 'MISSING') { await ensureCached(node); out = await client.call('decodePayload', { nodeId: node.id, hit }); } else throw e; }
      pushNode(out, `${node.name}.${hit.method}_${hit.offset.toString(16)}.bin`, `decoded ${hit.method} @0x${hit.offset.toString(16)}`, { kind: 'decoded' }, node.trail);
    } catch (e) { setError(`Decoding failed: ${e && e.message ? e.message : e}`); }
  }, [client, node, pushNode, ensureCached]);

  // --- derived --------------------------------------------------------------
  const findings = useMemo(() => (r && r.ident ? buildFindings(r) : []), [r]);
  // findings grouped for the bar; groups ordered by their most severe finding
  const groupedFindings = useMemo(() => {
    const m = new Map();
    for (const x of findings) { const g = x.group || 'structure'; if (!m.has(g)) m.set(g, []); m.get(g).push(x); }
    return [...m.entries()].sort((a, b) => SEV_ORDER[a[1][0].severity] - SEV_ORDER[b[1][0].severity]);
  }, [findings]);
  const busy = node ? !!running[node.id] : false;
  const id = r && r.ident;
  const slowHere = (node && slow[node.id]) || {};
  // PE / ELF / Mach-O, or unrecognised binary data (disassembled as shellcode on request)
  const fxKind = id ? FX_KIND[id.id] || null : null;
  if (node && fxKind === 'op') node.fxId = id.id;
  const fxHere = node ? fx[node.id] : null;
  const fxDone = fxHere && fxHere.status === 'done' && fxHere.summary ? fxHere.summary : null;
  // forensic files are parsed as soon as they are identified (large captures ask first)
  useEffect(() => {
    if (!node || !fxKind || fxHere) return;
    if (fxKind === 'pcap' && node.bytes.length > PCAP_CONFIRM_BYTES) patchFx(node.id, { status: 'confirm', kind: fxKind, size: node.bytes.length });
    else runFx(node, fxKind);
  }, [node, fxKind, fxHere, runFx, patchFx]);
  // unrecognised data is disassembled (as shellcode) only on request
  const disasmable = !!(node && r && id && node.bytes.length && ((r.exe && !r.exe.error) || (id.family === 'unknown' && shellcodeOn[node.id])));
  const slowActive = ANALYZERS.filter((a) => slowHere[a.id] && (slowHere[a.id].status === 'running' || slowHere[a.id].status === 'queued' || slowHere[a.id].status === 'waiting'));
  const slowRunning = slowActive.find((a) => slowHere[a.id].status === 'running');

  const cx = node ? {
    bytes: node.bytes, node, goHex, client, opts,
    openChild: (bytes, name, source) => pushNode(bytes, name, name, source, node.trail),
    openEntry, downloadEntry, cancelEntry: () => setPendingEntry(null), pendingEntry, entryError,
    identifying: identifying[node.id], decodePayload,
    carveNow: () => analyzeNode(node, { ...opts, carve: true }),
    scanAllCells: () => analyzeNode(node, { ...opts, sqliteAllCells: true }),
    setFocusMode: (on) => setFocus(!!on),
    focusMode: focus,
    disassembleAsShellcode: id && id.family === 'unknown' && !shellcodeOn[node.id] ? () => { setShellcodeOn((x) => ({ ...x, [node.id]: true })); setTabs((t) => ({ ...t, [node.id]: 'disasm' })); } : null,
    disasm: {
      state: disasm[node.id],
      run: (o) => runDisasm(node, o),
      cancel: () => cancelDisasm(node.id),
      call: (cmd, args) => disClient().call(cmd, args),
    },
    fx: { call: (fn, ...args) => fxClient().call(`fx.${fn}`, { args: [String(node.id), ...args] }) },
    // bytes of an archive entry (Send to), and code references to a string (Strings tab)
    entryBytes: async (entry, password) => (await extract(entry, password, false)).bytes,
    stringRefs: disasmable ? (needle) => client.call('strRefs', { nodeId: node.id, needle }) : null,
    // archive entries over the auto-identify size: identified on request, without the size cap
    identifyEntry: (index) => client.call('entryInfo', { nodeId: node.id, indices: [index], limit: Number.MAX_SAFE_INTEGER }, (k, v) => { if (k === 'entries') dispatch({ type: 'entries', id: node.id, value: v }); }).catch(() => {}),
    computeXrefs: () => computeXrefs(node),
    cancelXrefs,
    xrefRun: xrRun[node.id] || null,
    // open the Disassembly at a virtual address (the listing reads `goto` from its state)
    showAddress: disasmable ? (address) => {
      const st = disasm[node.id];
      patchDis(node.id, { goto: { address, at: Date.now() } });
      if (!st || st.status === 'idle' || st.status === 'canceled' || st.status === 'error') runDisasm(node, (st && st.opts) || {});
      setTabs((t) => ({ ...t, [node.id]: 'disasm' }));
    } : null,
    showCallSites: disasmable ? (name) => {
      const st = disasm[node.id];
      patchDis(node.id, { callSites: { name, at: Date.now() } });
      if (!st || st.status === 'idle' || st.status === 'canceled' || st.status === 'error') runDisasm(node, (st && st.opts) || {});
      setTabs((t) => ({ ...t, [node.id]: 'disasm' }));
    } : null,
  } : null;

  const tabList = useMemo(() => {
    if (!r || !id) return [];
    const t = [];
    const fam = id.family;
    const exe = r.exe && !r.exe.error ? r.exe : null;
    if (fxKind) {
      const v = fxDone;
      if (!v) t.push({ key: 'fx-status', label: { pcap: 'Capture', sqlite: 'Tables', regf: 'Registry', evtx: 'Events' }[fxKind], loading: !fxHere || fxHere.status === 'running' });
      else if (fxKind === 'pcap') {
        const n = (a) => (Array.isArray(a) ? a.length : 0);
        t.push({ key: 'pc-overview', label: 'Capture' });
        t.push({ key: 'pc-conv', label: 'Conversations', badge: n(v.streams) + n(v.udpFlows) });
        if (n(v.dns)) t.push({ key: 'pc-dns', label: 'DNS', badge: n(v.dns) });
        if (n(v.http)) t.push({ key: 'pc-http', label: 'HTTP', badge: n(v.http) });
        if (n(v.tls)) t.push({ key: 'pc-tls', label: 'TLS', badge: n(v.tls) });
        if (n(v.files)) t.push({ key: 'pc-files', label: 'Files', badge: n(v.files), badgeTone: 'warn' });
        t.push({ key: 'pc-proto', label: 'Protocols' });
        t.push({ key: 'pc-filter', label: 'Filter' });
        if (n(v.usbKeyboards)) t.push({ key: 'pc-usb', label: 'USB keystrokes', badge: n(v.usbKeyboards) });
      } else if (fxKind === 'sqlite') {
        t.push({ key: 'sq-tables', label: 'Tables', badge: (v.objects || []).filter((o) => o.type === 'table').length });
        t.push({ key: 'sq-free', label: 'Deleted records' });
      } else if (fxKind === 'regf') t.push({ key: 'reg', label: 'Registry' });
      else if (fxKind === 'op') t.push({ key: 'op', label: FX_OP_LABEL[v.opId] || v.name || 'Artifact' });
      else if (fxKind === 'evtx') t.push({ key: 'evtx', label: 'Events', badge: (v.rows || []).length, title: 'Limited verification: the event log parser was checked on synthetic logs only.' });
    }
    if (r.archive) t.push({ key: 'contents', label: 'Contents', badge: r.archive.entries ? r.archive.entries.filter((e) => !e.isDir).length : undefined, title: 'Files in the archive (directories not counted)' });
    if (fam === 'image' || r.image) t.push({ key: 'image', label: 'Image' });
    if (r.script && !r.script.error) t.push({ key: 'content', label: fam === 'script' ? 'Script' : 'Content', badge: r.script.indicators && r.script.indicators.filter((x) => x.severity !== 'low').length || undefined, badgeTone: 'warn' });
    t.push({ key: 'overview', label: 'Overview' });
    if (exe) {
      t.push({ key: 'sections', label: exe.kind === 'macho' ? 'Segments' : 'Sections' });
      t.push({ key: 'imports', label: exe.kind === 'pe' ? 'Imports' : exe.kind === 'elf' ? 'Symbols' : 'Libraries' });
      if (exe.kind === 'pe') {
        const wc = r.winCaps;
        if (!wc || wc.error || (wc.capabilities || []).length) t.push({ key: 'caps', label: 'Capabilities', badge: wc && wc.capabilities ? wc.capabilities.length : undefined, loading: !wc && busy });
      } else if (!r.caps || r.caps.error || (r.caps.groups && r.caps.groups.length)) t.push({ key: 'caps', label: 'Capabilities', badge: r.caps && r.caps.groups ? r.caps.groups.length : undefined, loading: !r.caps && busy });
      if (r.suspicious && (r.suspicious.error || (r.suspicious.apis || []).length)) t.push({ key: 'susp', label: 'Suspicious APIs', badge: r.suspicious.apis ? r.suspicious.apis.length : undefined });
    }
    for (const a of ANALYZERS) {
      const st = r.analyzers[a.id];
      const ss = slowHere[a.id];
      const key = `an:${a.id}`;
      if (st === undefined) {
        // slow scan not finished: show its tab with progress, so it can be opened, watched or canceled
        if (!ss || ss.status === 'done') continue;
        const pct = ss.status === 'running' && ss.fraction != null ? `${Math.floor(ss.fraction * 100)}%` : undefined;
        t.push({ key, label: a.title, badge: pct, loading: ss.status === 'running', dim: ss.status !== 'running' });
        continue;
      }
      // an empty result stays hidden, unless its tab is open (a slow scan that just finished)
      const has = analyzerHasContent(a.id, st);
      if (!has && !(ss && tabs[node.id] === key)) continue;
      t.push({ key, label: a.title, badge: has ? analyzerBadge(a.id, st) ?? undefined : undefined, loading: false });
    }
    if (Array.isArray(r.strings) && (r.strings.length || exe)) t.push({ key: 'strings', label: 'Strings', badge: r.strings.length });
    if (r.entropy && node.bytes.length && (exe || fam === 'unknown' || (!r.script && !r.archive && ['data', 'document', 'disk', 'database'].includes(fam)))) t.push({ key: 'entropy', label: 'Entropy' });
    const tail = (r.image && r.image.trailing) || (r.carve && r.carve.trailing) || (exe && exe.kind === 'pe' && exe.model.overlaySize > 0);
    if (r.carve && r.carve.skipped) t.push({ key: 'embedded', label: 'Embedded', dim: true });
    else if (r.carve && ((r.carve.items && r.carve.items.length) || tail)) t.push({ key: 'embedded', label: 'Embedded', badge: (r.carve.items ? r.carve.items.length : 0) + (tail && !(r.carve.items || []).some((x) => x.offset === (r.carve.trailing && r.carve.trailing.offset)) ? 1 : 0), badgeTone: 'warn' });
    if (disasmable) t.push({ key: 'disasm', label: 'Disassembly', loading: !!(disasm[node.id] && disasm[node.id].status === 'running') });
    if (node.bytes.length) t.push({ key: 'hex', label: 'Hex' });
    if (exe) t.push({ key: 'yara', label: 'YARA' });
    t.push({ key: 'raw', label: 'Raw' });
    return t;
  }, [r, id, node, busy, slowHere, tabs, disasmable, disasm, fxKind, fxDone, fxHere]);

  const defaultTab = tabList.length ? tabList[0].key : 'overview';
  const tab = node && tabs[node.id] && tabList.some((t) => t.key === tabs[node.id]) ? tabs[node.id] : defaultTab;
  const setTab = (k) => {
    if (!node) return;
    setTabs((t) => ({ ...t, [node.id]: k }));
    // opening a slow scan's tab starts it now instead of after the fast analyzers
    const aid = k.startsWith('an:') ? k.slice(3) : null;
    if (aid && slowHere[aid] && slowHere[aid].status === 'waiting') queueSlow(node, [aid], true);
  };

  const regions = useMemo(() => {
    if (!r) return [];
    const out = [];
    const secs = sectionsOf(r);
    if (secs.length) {
      const first = Math.min(...secs.map((s) => s.from));
      if (first > 0) out.push({ from: 0, to: first, label: 'headers', kind: 'hdr', kindLabel: 'headers' });
      secs.forEach((s, i) => out.push({ from: s.from, to: s.to, label: `section ${s.name}`, kind: i % 2 ? 'secb' : 'seca', kindLabel: 'sections' }));
    }
    const pe = r.exe && r.exe.kind === 'pe' ? r.exe.model : null;
    // certificate table and COFF symbol / string table after the sections are their own regions; overlay is what follows them
    if (pe) for (const t of pe.trailingRegions || []) out.push({ from: t.offset, to: t.offset + t.size, label: t.kind === 'symbols' ? 'COFF symbol / string table' : t.kind === 'certificate' ? 'certificate table' : t.kind, kind: 'trail', kindLabel: t.kind === 'symbols' ? 'COFF symbols' : t.kind === 'certificate' ? 'certificate table' : t.kind });
    if (pe && pe.overlaySize > 0) out.push({ from: pe.overlayOffset, to: pe.overlayOffset + pe.overlaySize, label: 'overlay', kind: 'ovl', kindLabel: 'overlay' });
    if (r.image && r.image.items) r.image.items.forEach((c, i) => out.push({ from: c.offset, to: c.offset + c.length + 12, label: `${c.type} chunk`, kind: i % 2 ? 'secb' : 'seca', kindLabel: 'chunks' }));
    if (r.carve && r.carve.items) for (const it of r.carve.items) out.push({ from: it.offset, to: it.offset + it.length, label: `embedded ${it.type}`, kind: 'emb', kindLabel: 'embedded' });
    const tr = (r.image && r.image.trailing) || (r.carve && r.carve.trailing);
    const inTrailing = (o) => pe && (pe.trailingRegions || []).some((t) => o >= t.offset && o < t.offset + t.size);
    if (tr && !(pe && pe.overlaySize > 0) && !inTrailing(tr.offset)) out.push({ from: tr.offset, to: tr.offset + tr.length, label: 'appended data', kind: 'ovl', kindLabel: 'appended data' });
    if (r.archive && r.archive.entries && r.archive.kind === 'zip') {
      r.archive.entries.forEach((e, i) => { if (e.dataOffset > 0) out.push({ from: e.dataOffset, to: e.dataOffset + (e.csize || 0), label: `entry ${e.path}`, kind: i % 2 ? 'secb' : 'seca', kindLabel: 'entry data' }); });
    }
    return out;
  }, [r]);

  const structured = useCallback(() => ({ file: node && { name: node.name, path: node.trail, size: node.bytes.length }, ...r, findings }), [node, r, findings]);

  // --- render ---------------------------------------------------------------
  const renderTab = () => {
    if (!r || !id) return <Pending label="Identifying" />;
    if (tab.startsWith('an:')) {
      const aid = tab.slice(3);
      const ss = slowHere[aid];
      if (ss && r.analyzers[aid] === undefined) {
        const a = ANALYZERS.find((x) => x.id === aid);
        const ahead = slowCurrent.current && slowCurrent.current.id !== aid ? ANALYZERS.find((x) => x.id === slowCurrent.current.id) : null;
        return <SlowScan state={ss} title={a ? a.label || a.title : aid} ahead={ahead && slowCurrent.current.node.id === node.id ? ahead.title : ahead ? 'a scan of another file' : null} onCancel={() => cancelSlow(node.id, aid)} onRun={() => queueSlow(node, [aid], true)} />;
      }
      if (ss && !analyzerHasContent(aid, r.analyzers[aid])) return <SlowScan state={ss} title={aid} empty />; // finished, nothing found
      return <AnalyzerBody id={aid} state={r.analyzers[aid]} cx={cx} />;
    }
    switch (tab) {
      case 'overview': return <OverviewTab r={r} cx={cx} />;
      case 'sections': return <SectionsTab r={r} cx={cx} />;
      case 'imports': return <ImportsTab r={r} cx={cx} />;
      case 'caps': return <CapsTab r={r} cx={cx} />;
      case 'susp': return <SuspiciousTab r={r} cx={cx} />;
      case 'disasm': return <DisasmTab r={r} cx={cx} />;
      case 'fx-status': return <FxStatus fx={fxHere} label={FX_LABEL[fxKind] || 'Reading'} onRun={() => runFx(node, fxKind)} onCancel={() => cancelFx(node.id)} />;
      case 'pc-overview': return <PcapOverview v={fxDone} cx={cx} />;
      case 'pc-conv': return <PcapConversations v={fxDone} cx={cx} />;
      case 'pc-dns': return <PcapDns v={fxDone} cx={cx} />;
      case 'pc-http': return <PcapHttp v={fxDone} cx={cx} />;
      case 'pc-tls': return <PcapTls v={fxDone} cx={cx} />;
      case 'pc-files': return <PcapFiles v={fxDone} cx={cx} />;
      case 'pc-proto': return <PcapProtocols v={fxDone} cx={cx} />;
      case 'pc-filter': return <PcapFilter v={fxDone} cx={cx} />;
      case 'pc-usb': return <PcapUsb v={fxDone} cx={cx} />;
      case 'sq-tables': return <SqliteTables s={fxDone} cx={cx} />;
      case 'sq-free': return <SqliteFree cx={cx} />;
      case 'reg': return fxDone.structured ? <RegistryView h={fxDone} cx={cx} /> : <p className="fa-note">Key tree unavailable in this build.</p>;
      case 'evtx': return <EvtxView e={fxDone} cx={cx} />;
      case 'op': return <OpReport v={fxDone} cx={cx} onRerun={(o) => fxClient().call('fx.rerunOp', { args: [String(node.id), o] }).then((summary) => patchFx(node.id, { summary }))} />;
      case 'strings': return (
        <>
          <div className="fa-toolbar fa-opts">
            <label>Minimum length <input type="number" min="3" max="64" value={opts.minLen} onChange={(e) => setOpts((o) => ({ ...o, minLen: Math.max(3, parseInt(e.target.value, 10) || 3) }))} /></label>
            <label>Encoding <select value={opts.encoding} onChange={(e) => setOpts((o) => ({ ...o, encoding: e.target.value }))}><option value="ascii">ASCII</option><option value="unicode">UTF-16LE</option><option value="all">Both</option></select></label>
            <button type="button" className="fa-copy" onClick={() => { setReports((x) => ({ ...x, [node.id]: undefined })); analyzeNode(node, opts); }} disabled={busy}>Apply</button>
          </div>
          <StringsTab r={r} cx={cx} />
        </>
      );
      case 'entropy': return <EntropyTab r={r} cx={cx} />;
      case 'embedded': return <EmbeddedTab r={r} cx={cx} />;
      case 'contents': return <ContentsTab r={r} cx={cx} />;
      case 'image': return <ImageTab r={r} cx={cx} />;
      case 'content': return <ContentTab r={r} cx={cx} />;
      case 'hex': return <HexView bytes={node.bytes} regions={regions} target={hexTarget} onAnalyse={(b, off) => pushNode(b, `${node.name}@0x${off.toString(16)}`, `0x${off.toString(16)}+${b.length}`, { kind: 'selection', offset: off }, node.trail)} />;
      case 'yara': return <YaraTab reports={reports[node.id]} loadReports={loadReports} cx={cx} />;
      case 'raw': return <RawTab r={r} reports={reports[node.id]} loadReports={loadReports} cx={cx} structured={structured} />;
      default: return null;
    }
  };

  const chips = [];
  if (r && id) {
    const exe = r.exe && !r.exe.error ? r.exe : null;
    if (exe && exe.kind === 'pe') {
      const m = exe.model;
      const flags = (m.dllCharFlags || []).join(' ');
      if (m.isDotNet) chips.push(['.NET', '']);
      // ASLR / DEP flags are user-mode mitigations: not shown for kernel drivers (native subsystem)
      const native = m.subsystem === 1 || m.subsystemName === 'NATIVE' || m.dllChars == null || !!m.truncated; // unknown when the optional header is cut
      if (!native) chips.push([`ASLR ${/ASLR|DYNAMIC_BASE/.test(flags) ? 'on' : 'off'}`, /ASLR|DYNAMIC_BASE/.test(flags) ? 'ok' : 'warn']);
      if (!native) chips.push([`DEP ${/DEP|NX_COMPAT/.test(flags) ? 'on' : 'off'}`, /DEP|NX_COMPAT/.test(flags) ? 'ok' : 'warn']);
      if (m.dllChars != null && !m.truncated) chips.push([`CFG ${/GUARD_CF|CFG/.test(flags) ? 'on' : 'off'}`, /GUARD_CF|CFG/.test(flags) ? 'ok' : '']);
      if (m.truncated) chips.push(['truncated', 'danger']);
      else chips.push([`${(m.imports || []).reduce((a, i) => a + i.funcs.length, 0)} imports`, '']);
      if (m.overlaySize > 0 && !m.truncated && m.overlayOffset > 0) chips.push([`overlay ${formatSize(m.overlaySize)}`, 'warn']);
    }
    if (r.detection && r.detection.findings) {
      r.detection.findings.filter((p) => p.kind === 'packer' && !(r.exe && r.exe.kind === 'pe' && (r.exe.model.numSections > 96 || (r.exe.model.sections || []).length < (r.exe.model.numSections || 0)))).forEach((p) => chips.push([`packed: ${p.name}`, 'danger']));
      r.detection.findings.filter((p) => p.kind === 'compiler' && p.confidence === 'high').forEach((p) => chips.push([p.name.replace(/\s*\(.*$/, ''), '']));
    }
    if (r.archive && r.archive.entries) {
      { const nf = r.archive.entries.filter((e) => !e.isDir).length; chips.push([`${nf} file${nf === 1 ? '' : 's'}`, '']); }
      const enc = r.archive.entries.filter((e) => e.encrypted).length;
      if (enc) chips.push([`${enc} encrypted`, 'warn']);
    }
    if (r.image && r.image.dims) chips.push([`${r.image.dims.width} x ${r.image.dims.height}`, '']);
    if (id.macros) chips.push(['macros', 'danger']);
    if (r.entropy && (exe || id.family === 'unknown')) chips.push([`entropy ${r.entropy.overall.toFixed(2)}`, r.entropy.overall >= 7.2 ? 'warn' : '']);
  }
  const highest = findings.length ? findings[0].severity : null;

  return (
    <div className="fa-panel" data-msheet={msheet || undefined} data-loaded={node ? '' : undefined} onDragOver={node ? (e) => { e.preventDefault(); } : undefined} onDrop={node ? (e) => { e.preventDefault(); loadFile(e.dataTransfer.files && e.dataTransfer.files[0]); } : undefined}>
      <div className="fa-head" hidden={!!node}>
        <h2>File analyzer</h2>
        <p className="fa-sub">Any file. Analyzed in your browser, nothing is executed or uploaded.</p>
      </div>

      {skipHost && !(focus && node) && createPortal(<a className="fa-skip" href="#fa-tabpanel" onClick={(e) => { e.preventDefault(); const t = document.querySelector('.fa-tabs [aria-selected="true"]'); if (t) t.focus(); }}>Skip to the analysis tabs</a>, skipHost)}
      <div
        hidden={!!node}
        className={`fa-drop ${dragOver ? 'over' : ''} ${node ? 'compact' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(e) => { e.preventDefault(); setDragOver(false); loadFile(e.dataTransfer.files && e.dataTransfer.files[0]); }}
      >
        <input ref={fileInputRef} type="file" className="bin-file-input" onChange={(e) => { loadFile(e.target.files && e.target.files[0]); e.target.value = ''; }} />
        <button type="button" className="fa-btn primary" onClick={() => fileInputRef.current && fileInputRef.current.click()}>
          <Upload size={14} /> {node ? 'Replace' : 'Open file'}
        </button>
        <span className="fa-drop-hint">or drop a file here</span>
        {!node && <SupportedFormats />}
      </div>

      {error && <div className="fa-error"><AlertTriangle size={14} /> {error}</div>}

      {node && (
        <>
          {stack.length > 1 && (
            <nav className="fa-crumbs" aria-label="Location inside the file">
              <button type="button" className="fa-copy" onClick={() => goCrumb(stack.length - 2)} title="Back to the containing file"><ArrowLeft size={12} /> Back</button>
              {stack.map((n, i) => (
                <React.Fragment key={n.id}>
                  {i > 0 && <ChevronRight size={12} className="fa-crumb-sep" />}
                  {i < stack.length - 1
                    ? <button type="button" className="fa-crumb" onClick={() => goCrumb(i)}>{safeText(n.trail[n.trail.length - 1])}</button>
                    : <span className="fa-crumb current">{safeText(n.trail[n.trail.length - 1])}</span>}
                </React.Fragment>
              ))}
            </nav>
          )}

          {!focus && (
            <div className="fa-mtop pio-phone-only">
              <button type="button" className="fa-mtop-file" onClick={() => setMsheet('file')} aria-label="File details">
                <span className="fa-mtop-name mono">{safeText(node.name)}</span>
                <span className="fa-mtop-type">{id ? `${id.type} - ${formatSize(node.bytes.length)}` : 'Identifying...'}{busy && <span className="fa-spin small" />}</span>
              </button>
              <button type="button" className={`fa-mtop-find ${highest ? `sev-${highest}` : ''}`} onClick={() => setMsheet('findings')} disabled={!findings.length}>
                {findings.length ? `${findings.length} finding${findings.length === 1 ? '' : 's'}` : busy ? 'Analyzing' : 'No findings'}
                {['high', 'medium', 'low'].map((sv) => { const n = findings.filter((f) => f.severity === sv).length; return n ? <span key={sv} className={`fa-sev-count ${sv}`}>{` - ${n} ${sv}`}</span> : null; })}
              </button>
            </div>
          )}
          {focus && (
            <div className="fa-focusbar"><strong className="mono">{safeText(node.name)}</strong><span className="fa-dim">{id ? id.type : ''}</span><button type="button" className="fa-copy" onClick={() => setFocus(false)}>Show file details</button></div>
          )}
          {!focus && <div className={`fa-summary ${highest ? `sev-${highest}` : ''}`}>
            <div className="mobile-sheet-head">
              <span>File</span>
              <button type="button" className="fa-btn" onClick={() => setMsheet(null)}>Close</button>
            </div>
            <div className="fa-summary-top">
              <div className="fa-title">
                <FileText size={18} />
                <div>
                  <div className="fa-filename">{safeText(node.name)}</div>
                  <div className="fa-typeline">
                    {id ? <><strong>{id.type}</strong><span>{id.family}</span><span className="fa-typeline-mime">{id.mime}</span></> : <span>Identifying...</span>}
                    <span>{formatSize(node.bytes.length)}{node.bytes.length >= 1024 ? ` (${node.bytes.length} bytes)` : ''}</span>
                  </div>
                </div>
              </div>
              <div className="fa-summary-actions">
                <button type="button" className="fa-btn" onClick={() => fileInputRef.current && fileInputRef.current.click()} title="Replace with another file (or drop one anywhere on this view)"><Upload size={13} /> Replace</button>
                {busy && <span className="fa-running"><span className="fa-spin small" />{stage[node.id] ? `Analyzing: ${stage[node.id]}` : 'Analyzing'}</span>}
                {busy && <button type="button" className="fa-copy" onClick={() => { client.reset(); setRunning((x) => ({ ...x, [node.id]: false })); setCancelled((x) => ({ ...x, [node.id]: true })); }} title="Stop the analysis of this file">Cancel</button>}
                {!busy && canceled[node.id] && <button type="button" className="fa-copy" onClick={() => { setCancelled((x) => ({ ...x, [node.id]: false })); analyzeNode(node, opts); }}>Canceled - run again</button>}
                {!busy && slowActive.length > 0 && (
                  <button type="button" className="fa-running link" onClick={() => setTab(`an:${(slowRunning || slowActive[0]).id}`)} title="Slow scans run after the other analyzers. Open the tab to watch or cancel.">
                    <span className="fa-spin small" />{slowRunning ? `${slowRunning.title}${slowHere[slowRunning.id].fraction != null ? ` ${Math.floor(slowHere[slowRunning.id].fraction * 100)}%` : ''}` : slowActive[0].title}{slowActive.length > 1 ? `, ${slowActive.length - 1} more queued` : ''}
                  </button>
                )}
                <CopyBtn text={() => buildReport(node, r, findings, true)} label="Copy report" title="Copy a Markdown report" />
                <button type="button" className="fa-btn" onClick={() => download(`${node.name}.analysis.txt`, buildReport(node, r, findings, false))}><Download size={13} /> Report</button>
                <button type="button" className="fa-btn" onClick={() => download(`${node.name}.analysis.json`, JSON.stringify(structured(), (k, v) => (typeof v === 'bigint' ? `0x${v.toString(16)}` : v && typeof v === 'object' && ArrayBuffer.isView(v) ? (v instanceof Float32Array ? Array.from(v, (x) => Math.round(x * 1000) / 1000) : `(${v.length} bytes)`) : v), 2), 'application/json')}><Download size={13} /> JSON</button>
                {stack.length > 1 && <button type="button" className="fa-btn" onClick={() => download(node.name, node.bytes)} title="Save this extracted file"><Download size={13} /> Save</button>}
              </div>
            </div>
            {chips.length > 0 && <div className="fa-chiprow">{chips.filter(([label], i) => chips.findIndex(([l]) => l.toLowerCase() === label.toLowerCase()) === i).map(([label, cls], i) => <Chip key={i} tone={cls}>{label}</Chip>)}</div>}
            {node.source && node.source.warnings && node.source.warnings.length > 0 && <div className="fa-warnline">{node.source.warnings.join(' ')}</div>}
            {r && r.hashes && (
              <div className="fa-hashes">
                {[['MD5', r.hashes.md5], ['SHA-1', r.hashes.sha1], ['SHA-256', r.hashes.sha256], ['Imphash', r.imphash], ['TLSH', r.tlsh], ['ssdeep', r.hashes.ssdeep]].filter(([k, v]) => v && (allHashes || k === 'SHA-256')).map(([k, v]) => (
                  <React.Fragment key={k}>
                    <span>{k}</span>
                    <code>{v}</code>
                    <div className="fa-hash-actions">
                      <CopyBtn small text={v} label="" title={`Copy ${k}`} />
                      {k === 'SHA-256' && <button type="button" className="fa-copy fa-hash-more" onClick={() => setAllHashes((x) => !x)} aria-expanded={allHashes} title={allHashes ? 'Show SHA-256 only' : 'Show MD5, SHA-1, imphash, TLSH, ssdeep'}>{allHashes ? 'Fewer' : 'All'}</button>}
                      {(k === 'SHA-256' || k === 'MD5' || k === 'SHA-1') && REPUTATION.filter((s) => k === 'SHA-256' || s.key === 'VT').map((s) => (
                        <a key={s.key} className="fa-rep" href={s.url(v)} target="_blank" rel="noopener noreferrer" title={`Search ${s.name} for this ${k}. Only the hash is in the link; the file itself is never sent.`}>{s.key}<ExternalLink size={9} /></a>
                      ))}
                    </div>
                  </React.Fragment>
                ))}
              </div>
            )}
          </div>}

          {resumed && stack.length === 1 && <div className="fa-warnline" title="Dev server only: the page reloaded after a source edit">Reopened after a dev-server reload.</div>}
          {client && client.fallback && <div className="fa-warnline">Running without a background worker: analysis blocks the page while it runs.</div>}
          {fallbackHold && fallbackHold.n === node && (
            <div className="fa-slow">
              <div className="fa-slow-head"><strong>{`${formatSize(node.bytes.length)} without a background worker`}</strong><span className="fa-dim">The page will not respond until the analysis finishes.</span></div>
              <div className="fa-row-actions"><button type="button" className="fa-btn small primary" onClick={() => { const h = fallbackHold; setFallbackHold(null); analyzeNode(h.n, { ...h.o, forceMainThread: true }); }}>Analyze anyway</button></div>
            </div>
          )}
          {!focus && findings.length > 0 && (
            <div className="fa-findings">
              <div className="mobile-sheet-head">
                <span>Findings</span>
                <button type="button" className="fa-btn" onClick={() => setMsheet(null)}>Close</button>
              </div>
              <div className="fa-findings-head">Findings <span>{findings.length}</span>
                {['high', 'medium', 'low'].map((s) => { const n = findings.filter((f) => f.severity === s).length; return n ? <span key={s} className={`fa-sev-count ${s}`}>{n} {sevLabel(s)}</span> : null; })}
                {findings.length > 1 && <button type="button" className="fa-copy fa-findings-toggle" onClick={() => setAllFindings((x) => !x)} aria-expanded={allFindings}>{allFindings ? 'Top finding only' : `Show all ${findings.length}`}</button>}
              </div>
              {(allFindings || msheet === 'findings' || findings.length <= 1 ? groupedFindings : [[groupedFindings[0][0], groupedFindings[0][1].slice(0, 1)]]).map(([grp, list]) => (
                <React.Fragment key={grp}>
                  {groupedFindings.length > 1 && (allFindings || msheet === 'findings') && <div className="fa-findings-group">{`${grp} (${list.length})`}</div>}
                  {list.map((x, i) => {
                const go = () => { setMsheet(null); if (typeof x.offset === 'number' && x.tab === 'hex') goHex(x.offset); else if (x.tab && tabList.some((t) => t.key === x.tab)) setTab(x.tab); else if (typeof x.offset === 'number') goHex(x.offset); };
                const detail = x.detail ? String(x.detail) : '';
                const long = detail.length > 50;
                const open = !!openFindings[x.title];
                return (
                  <div key={i} className={`fa-finding ${x.severity} ${open ? 'open' : ''}`} onClick={go}>
                    <span className="fa-sev">{sevLabel(x.severity)}</span>
                    <div>
                      <button type="button" className="fa-finding-title" onClick={(e) => { e.stopPropagation(); go(); }} title="Show the evidence">{x.title}</button>
                      {x.unverified && <span className="fa-chip warn fa-finding-mark">unverified</span>}
                      {detail && <span className="fa-finding-detail">{detail}</span>}
                      {x.unverified && x.reason === 'not-computed' && cx && (
                        <span className="fa-unverified-refs">{cx.xrefRun === 'running'
                          ? <><span className="fa-dim">Computing cross-references...</span><button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.cancelXrefs(); }}>Cancel</button></>
                          : <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.computeXrefs(); }} title="Compute the cross-references without the time budget">Compute now</button>}{cx.xrefRun === 'canceled' && <span className="fa-dim">canceled</span>}</span>
                      )}
                      {x.unverified && (x.addresses || []).length > 0 && cx && cx.showAddress && (
                        <span className="fa-unverified-refs">{x.addresses.map((a) => <button key={a} type="button" className="fa-copy mono" onClick={(e) => { e.stopPropagation(); cx.showAddress(a); }} title="Open the Disassembly at this address">{`0x${Number(a).toString(16)}`}</button>)}</span>
                      )}
                    </div>
                    {long && <button type="button" className="fa-finding-more" aria-expanded={open} onClick={(e) => { e.stopPropagation(); setOpenFindings((o) => ({ ...o, [x.title]: !open })); }}>{open ? 'less' : 'more'}</button>}
                  </div>
                );
                  })}
                </React.Fragment>
              ))}
            </div>
          )}

          <Tabs tabs={tabList} active={tab} onChange={setTab} />
          <div className="fa-tabbody" role="tabpanel" id="fa-tabpanel" aria-labelledby={`fa-tab-${tab}`}><TabBoundary resetKey={`${node.id}:${tab}`}><CallSitesContext.Provider value={cx && cx.showCallSites}>{renderTab()}</CallSitesContext.Provider></TabBoundary></div>
        </>
      )}
      {!focus && (
        <div className="mobile-bar">
          {node && <button type="button" className={`mobile-bar-btn ${['critical', 'high', 'medium'].includes(highest) ? 'primary' : ''}`} onClick={() => setMsheet('findings')} disabled={!findings.length}><ListChecks size={15} aria-hidden="true" /> {`Findings ${findings.length}`}</button>}
          {node && <button type="button" className="mobile-bar-btn" onClick={() => setMsheet('file')}><FileText size={15} aria-hidden="true" /> File</button>}
          <button type="button" className={`mobile-bar-btn ${node ? '' : 'primary'}`} onClick={() => fileInputRef.current && fileInputRef.current.click()}><Upload size={15} aria-hidden="true" /> Open file</button>
        </div>
      )}
    </div>
  );
};

export { SEV_ORDER };
export default BinaryAnalysis;
