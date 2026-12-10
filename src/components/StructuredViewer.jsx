/**
 * Structured data viewer (the Data view)
 *
 * Paste, type or drop anything: wrappers are peeled (base64, hex, gzip, PEM,
 * URL-encoding ...) and every decoder in src/lib/viewers/ scores the result.
 * The best reading opens at once; any decoder can be forced. Decoding runs in
 * a module worker (structured/structured.worker.js). The workspace is a
 * virtualised tree linked to a hex view of the decoded bytes and to the
 * canonical text, with search, JSONPath / XPath query, compare, drill-down
 * into nested values and exports. JWT / JWS get a token layout on top.
 *
 * Shell integration: stays mounted while hidden (state survives view
 * switches), receives Send to values through `incoming`, registers "/" and
 * Ctrl/Cmd+Enter (Parse) with the shortcut registry, drop / paste anywhere.
 */

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  X, ChevronRight, ArrowLeft, Search, ChevronUp, ChevronDown, Download, GitCompare,
  TerminalSquare, Filter, Regex, CaseSensitive, Layers, AlertTriangle, ListTree,
  Copy, ClipboardPaste, Upload, SlidersHorizontal,
} from 'lucide-react';
import { StructuredClient } from './structured/client.js';
import {
  unpackModel, visibleRows, expandToDepth, expandAncestors, pathOf, findByPath, search, keepMask,
  nodeAtOffset, toCsv, textReport, findingsMarkdown, sortFindings, hasKids,
} from './structured/treeModel.js';
import TreeView from './structured/TreeView.jsx';
import HexPane from './structured/HexPane.jsx';
import TextPane from './structured/TextPane.jsx';
import FormatPicker from './structured/FormatPicker.jsx';
import ComparePane from './structured/ComparePane.jsx';
import QueryPane from './structured/QueryPane.jsx';
import JwtLayout from './structured/JwtLayout.jsx';
import { looksLikeJws, splitToken } from './structured/jwtTools.js';
import FormatInputs, { inputsFor } from './structured/FormatInputs.jsx';
import { jsonText, isExact, projectionReady } from './structured/projection.js';
import { observe, observeNote, limitOptions, applyLimit, usSpelling } from './structured/observations.js';
import FileSource from './shared/FileSource.jsx';
import EmptyState from './shared/EmptyState.jsx';
import ResultRow, { VerdictChip } from './shared/ResultRow.jsx';
import Splitter, { usePersistedSize, usePaneMaximize, MaximizeButton } from './shared/Splitter.jsx';
import SendToMenu from './shared/SendToMenu.jsx';
import { CopyButton } from './shared/CopySaveSend.jsx';
import useViewShortcuts from './shared/useViewShortcuts.js';
import { useActiveInterval, useViewActive } from './shared/ViewContext.js';
import { announce } from '../lib/shared/announce.js';
import { sendFile, sendTo } from '../lib/shared/sendTo.js';
import { saveFile } from '../lib/shared/fileUtils.js';
import './StructuredViewer.css';

const INLINE_LIMIT = 256 * 1024; // larger inputs are held as a blob, not in the textarea
const CONFIRM_SIZE = 32 * 1024 * 1024; // ask before decoding inputs above this
const FOLD = 4000;
const SPLIT_DEFAULT = [0.5, 0.33, 0.25];
const SAMPLES = [
  { label: 'JSON', text: '{\n  "user": { "id": 42, "name": "alice", "roles": ["admin", "ops"] },\n  "token": "aGVsbG8gd29ybGQ=",\n  "created": "2026-12-01T10:00:00Z"\n}' },
  { label: 'JWT', text: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c' },
  { label: 'Base64 + gzip', text: 'H4sIAAAAAAAAExXHQQqAIBBA0bv8tYQKKsxVokWQC6FUmk0g3r3ird6gHEgy3O3Miqzsx1UqhtaVzaBZtbSKDPLTEZdi8j5Eaw3lO84uv8CcLxdrxylNAAAA' },
  { label: 'HTTP request', text: 'GET /api/orders?id=7 HTTP/1.1\r\nHost: shop.example\r\nCookie: session=eyJ1aWQiOjd9; theme=dark\r\nAuthorization: Basic YWxpY2U6czNjcmV0\r\n\r\n' },
];
const PANE_KEYS = { tree: 0, hex: 1, text: 2 };

let levelSeq = 0;

function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

const download = (name, data, mime) => saveFile(name, data, data instanceof Uint8Array ? 'application/octet-stream' : mime || 'text/plain;charset=utf-8');

async function copyText(t) {
  try { await navigator.clipboard.writeText(t); return true; } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta);
      return true;
    } catch { return false; }
  }
}

/** Text when the file is clean UTF-8, else its bytes. */
async function readFile(f) {
  const bytes = new Uint8Array(await f.arrayBuffer());
  if (!bytes.includes(0)) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { /* binary */ }
  }
  return bytes;
}

const inputSize = (x) => (x instanceof Uint8Array ? x.length : x ? x.length : 0);
const pct = (c) => `${Math.round(c * 100)}%`;
const isPhone = () => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(max-width: 760px)').matches;
const isTokenViewer = (id) => /jwt|jws/i.test(id || '') && !/jwe|jwks|jwk$/i.test(id || '');

function Elapsed({ since }) {
  const [, tick] = useState(0);
  useActiveInterval(() => tick((x) => x + 1), 500, !!since); // paused while the view is hidden
  if (!since) return null;
  const s = (Date.now() - since) / 1000;
  return s < 1 ? null : <span>{`${s.toFixed(0)} s`}</span>;
}

/** Collapsible summary section: one line when closed (title + summary). */
function Section({ id, title, summary, open, onToggle, actions, children }) {
  return (
    <section className={`sv-sec ${open ? 'open' : ''}`} aria-labelledby={`sv-sec-h-${id}`}>
      <div className="sv-sec-head">
        <button type="button" className="sv-sec-tog" id={`sv-sec-h-${id}`} aria-expanded={open} aria-controls={`sv-sec-${id}`} onClick={onToggle}>
          <ChevronRight size={14} className="sv-sec-chev" aria-hidden="true" />
          <span className="sv-sec-title">{title}</span>
          {!open && summary ? <span className="sv-sec-sum">{summary}</span> : null}
        </button>
        {actions}
      </div>
      {open && <div className="sv-sec-body" id={`sv-sec-${id}`}>{children}</div>}
    </section>
  );
}

/** A limit was reached: plain wording plus the control that changes it. */
function LimitBanner({ kind, title, detail, limits, defaults, onApply }) {
  const { current, options } = limitOptions(kind, limits, defaults);
  const higher = options.find((o) => o.value > current);
  const [choice, setChoice] = useState(higher ? higher.value : current);
  useEffect(() => { setChoice(higher ? higher.value : current); }, [current]); // eslint-disable-line react-hooks/exhaustive-deps
  const label = kind === 'depth' ? 'Nesting depth' : kind === 'time' ? 'Detection time' : 'Size limit';
  const id = `sv-limit-${kind}`;
  return (
    <div className="sv-fbanner bomb" role="status">
      <span className="sv-fb-text"><b>{title}</b>{detail ? ` - ${detail}` : ''}</span>
      <label className="sv-limit" htmlFor={id}>
        <span>{label}</span>
        <select id={id} value={choice} onChange={(e) => setChoice(Number(e.target.value))}>
          {options.map((o) => <option key={o.value} value={o.value}>{`${o.label}${o.value === current ? ' (current)' : ''}`}</option>)}
        </select>
      </label>
      <button type="button" className="sv-btn" disabled={choice === current} onClick={() => onApply(applyLimit(kind, choice, limits, defaults))}>Retry</button>
    </div>
  );
}

export default function StructuredViewer({ incoming = null }) {
  const clientRef = useRef(null);
  if (!clientRef.current && typeof window !== 'undefined') clientRef.current = new StructuredClient();
  const client = clientRef.current;
  useEffect(() => () => clientRef.current && clientRef.current.terminate(), []);
  const viewActive = useViewActive();

  const [text, setText] = useState('');
  const [blob, setBlob] = useState(null); // { name, size, input }
  const [levels, setLevels] = useState([]);
  const [formats, setFormats] = useState([]);
  const [loadErrors, setLoadErrors] = useState([]);
  const [defLimits, setDefLimits] = useState(null);
  const [pending, setPending] = useState(null); // large input waiting for confirmation
  const [error, setError] = useState('');
  const reqSeq = useRef(0);

  const rootInput = blob ? blob.input : text;
  const level = levels[levels.length - 1] || null;

  const formatIds = useRef([]);
  const refreshFormats = useCallback(async () => {
    try { const r = await client.call('list', {}); setFormats(r.formats || []); if (r.limits) setDefLimits(r.limits); formatIds.current = (r.formats || []).map((f) => f.id); setLoadErrors(r.errors || []); } catch { /* keep the last list */ }
  }, [client]);
  useEffect(() => { refreshFormats(); }, [refreshFormats]);

  // --- running a level -------------------------------------------------------
  const runLevel = useCallback(async (lv, forced) => {
    const my = ++reqSeq.current;
    const t0 = performance.now();
    setLevels((ls) => ls.map((x) => (x.id === lv.id ? { ...x, busy: true, error: '', forced: forced || null, notRecognised: false, t0: Date.now() } : x)));
    try {
      let ranked = lv.ranked;
      let parsed;
      let notRecognised = false;
      let limitHits = [];
      let detNotes = lv.detNotes || [];
      // key material is always shown (nothing is hidden in this tool)
      const opts = { showKeys: true, ...(lv.opts || {}), ...(lv.limits ? { limits: lv.limits } : {}) };
      if (forced) {
        parsed = await client.call('parse', { input: lv.input, viewer: forced.id, layers: forced.layers, opts });
      } else {
        // an embedded payload's hint names its viewer; use it when that decoder is loaded
        const hinted = lv.hint && lv.hint !== 'auto' && lv.knownIds && lv.knownIds.includes(lv.hint) ? { id: lv.hint } : undefined;
        const r = await client.call('detectParse', { input: lv.input, forced: hinted, opts });
        ranked = r.ranked;
        parsed = r.parsed;
        notRecognised = !!r.notRecognised;
        limitHits = r.limitEvents || [];
        detNotes = r.notes || [];
      }
      if (my !== reqSeq.current) return;
      const ms = Math.round(performance.now() - t0);
      setLevels((ls) => ls.map((x) => (x.id === lv.id ? { ...x, busy: false, ranked, parsed, ms, notRecognised, limitHits, detNotes, viewerId: parsed ? parsed.result.viewer : null } : x)));
    } catch (e) {
      if (my !== reqSeq.current || (e && e.code === 'CANCELLED')) return;
      setLevels((ls) => ls.map((x) => (x.id === lv.id ? { ...x, busy: false, error: (e && e.message) || String(e) } : x)));
    }
    refreshFormats();
  }, [client, refreshFormats]);

  // root input -> level 0 (debounced while typing; Ctrl/Cmd+Enter parses at once)
  const rootTimer = useRef(null);
  const startRoot = useCallback(() => {
    clearTimeout(rootTimer.current);
    if (!rootInput || (typeof rootInput === 'string' && !rootInput.trim())) { setLevels([]); return false; }
    const lv = { id: ++levelSeq, input: rootInput, trail: [blob ? blob.name : 'Input'], ranked: [], parsed: null, busy: true };
    if (inputSize(rootInput) > CONFIRM_SIZE) { setLevels([]); setPending(lv); return true; }
    setPending(null);
    setLevels([lv]);
    runLevel(lv, null);
    return true;
  }, [rootInput, blob, runLevel]);
  useEffect(() => {
    if (!rootInput || (typeof rootInput === 'string' && !rootInput.trim())) { setLevels([]); setPending(null); return undefined; }
    const delay = blob ? 0 : inputSize(rootInput) > 20000 ? 120 : 280;
    rootTimer.current = setTimeout(startRoot, delay);
    return () => clearTimeout(rootTimer.current);
  }, [rootInput, blob, startRoot]);
  const startPending = () => { const lv = pending; setPending(null); if (lv) { setLevels([lv]); runLevel(lv, null); } };

  // format inputs (key, password, challenge ...): re-parse with them, never stored
  const setLevelOpts = useCallback((lv, opts) => {
    const next = { ...lv, opts };
    setLevels((ls) => ls.map((x) => (x.id === lv.id ? next : x)));
    if (lv.viewerId) runLevel(next, lv.forced || { id: lv.viewerId, layers: lv.parsed ? lv.parsed.result.layers : undefined });
  }, [runLevel]);
  const setLimits = (lv, limits) => {
    const next = { ...lv, limits };
    setLevels((ls) => ls.map((x) => (x.id === lv.id ? next : x)));
    runLevel(next, lv.forced || null);
  };

  const pushLevel = useCallback((input, label, hint) => {
    const lv = { id: ++levelSeq, input, trail: [], ranked: [], parsed: null, busy: true, hint, knownIds: formatIds.current };
    setLevels((ls) => { lv.trail = [...(ls[ls.length - 1] ? ls[ls.length - 1].trail : []), label]; return [...ls, lv]; });
    runLevel(lv, null);
  }, [runLevel]);

  const goCrumb = (i) => setLevels((ls) => ls.slice(0, i + 1));

  const loadFileObj = useCallback(async (f) => {
    if (!f) return;
    setError('');
    try {
      const input = await readFile(f);
      if (typeof input === 'string' && input.length <= INLINE_LIMIT) { setBlob(null); setText(input); return; }
      setText('');
      setBlob({ name: f.name, size: f.size, input });
    } catch (e) { setError(`The file could not be read: ${e.message || e}`); }
  }, []);

  const loadText = useCallback((t, name = 'Pasted text') => {
    setError('');
    if (t.length > INLINE_LIMIT) { setText(''); setBlob({ name, size: t.length, input: t }); } else { setBlob(null); setText(t); }
  }, []);

  const onPaste = (e) => {
    const t = e.clipboardData && e.clipboardData.getData('text');
    if (t && t.length > INLINE_LIMIT) {
      e.preventDefault();
      setText('');
      setBlob({ name: 'Pasted text', size: t.length, input: t });
    }
  };

  // Send to: a value from another view becomes the input
  useEffect(() => {
    if (!incoming) return;
    if (incoming.kind === 'text') loadText(incoming.text, incoming.name || 'Sent text');
    else loadFileObj(sendFile(incoming));
  }, [incoming]); // eslint-disable-line react-hooks/exhaustive-deps

  const clearAll = () => { setText(''); setBlob(null); setLevels([]); setError(''); setPending(null); setMEdit(false); setMDetail(false); setMTools(false); };
  const areaRef = useRef(null);
  // keep the start of pasted text in view
  useEffect(() => { if (areaRef.current && document.activeElement !== areaRef.current) areaRef.current.scrollTop = 0; }, [text]);

  // --- model and per-level UI state --------------------------------------------
  const result = level && level.parsed ? level.parsed.result : null;
  // the worker sends the tree packed; rebuild it in slices so the page stays responsive
  const [modelFor, setModelFor] = useState({ result: null, model: null });
  const [buildPct, setBuildPct] = useState(null);
  useEffect(() => {
    let live = true;
    if (!result || !result.packed) { setModelFor({ result, model: null }); return undefined; }
    const big = result.packed.kids.length > 50000;
    if (big) setBuildPct(0);
    let last = 0;
    unpackModel(result.packed, 15000, big ? (f) => { if (live && f - last > 0.03) { last = f; setBuildPct(f); } } : undefined)
      .then((m) => { if (live) { setModelFor({ result, model: m }); setBuildPct(null); } });
    return () => { live = false; };
  }, [result]);
  const model = modelFor.result === result ? modelFor.model : null;
  const treeRoot = model ? model.root : null;
  const uiStore = useRef(new Map()); // level id -> { expanded, selected }
  const [expVer, setExpVer] = useState(0);
  const [selected, setSelectedState] = useState(-1);
  const [scrollKey, setScrollKey] = useState(0);

  const ui = useMemo(() => {
    if (!level || !model) return null;
    let s = uiStore.current.get(level.id);
    if (!s || s.model !== model) {
      // open as many levels as fit in roughly 400 rows
      let hist = model.depthHist;
      if (!hist) { hist = new Array(model.maxDepth + 2).fill(0); for (let i = 1; i < model.size; i++) hist[model.depth[i]]++; }
      let d = 1;
      let total = hist[0];
      while (d <= model.maxDepth && total + hist[d] <= 400) { total += hist[d]; d++; }
      s = { model, expanded: expandToDepth(model, d), selected: model.size > 1 ? 1 : -1 };
      uiStore.current.set(level.id, s);
    }
    return s;
  }, [level, model]);
  useEffect(() => { if (ui) setSelectedState(ui.selected); }, [ui]);

  const select = useCallback((id, scroll = true) => {
    if (!ui) return;
    ui.selected = id;
    if (id > 0 && expandAncestors(ui.model, ui.expanded, id)) setExpVer((v) => v + 1);
    setSelectedState(id);
    if (scroll) setScrollKey((k) => k + 1);
  }, [ui]);

  const toggle = useCallback((id) => {
    if (!ui) return;
    ui.expanded[id] = ui.expanded[id] ? 0 : 1;
    setExpVer((v) => v + 1);
  }, [ui]);

  const setDepth = (d) => {
    if (!ui) return;
    ui.expanded = d === Infinity ? new Uint8Array(ui.model.size).fill(1) : expandToDepth(ui.model, d);
    setExpVer((v) => v + 1);
  };

  // --- search ---------------------------------------------------------------
  const [q, setQ] = useState('');
  const [rx, setRx] = useState(false);
  const [cs, setCs] = useState(false);
  const [filterOn, setFilterOn] = useState(false);
  const [hits, setHits] = useState({ ids: new Int32Array(0), error: '' });
  const [hitIdx, setHitIdx] = useState(-1);
  const searchRef = useRef(null);
  useEffect(() => {
    if (!model || !q) { setHits({ ids: new Int32Array(0), error: '' }); setHitIdx(-1); return undefined; }
    const t = setTimeout(() => {
      const r = search(model, q, { regex: rx, caseSensitive: cs });
      if (r && r.error) setHits({ ids: new Int32Array(0), error: r.error });
      else setHits({ ids: r, error: '' });
      setHitIdx(-1);
    }, model.size > 50000 ? 250 : 120);
    return () => clearTimeout(t);
  }, [model, q, rx, cs]);
  const hitSet = useMemo(() => new Set(hits.ids), [hits]);
  const keep = useMemo(() => (filterOn && q && model && !hits.error ? keepMask(model, hits.ids) : null), [filterOn, q, model, hits]);
  const step = (dir) => {
    const n = hits.ids.length;
    if (!n) return;
    let i;
    if (hitIdx < 0) {
      // first hit after the selection
      i = dir > 0 ? hits.ids.findIndex((x) => x > selected) : (() => { let k = -1; hits.ids.forEach((x, j) => { if (x < selected) k = j; }); return k; })();
      if (i < 0) i = dir > 0 ? 0 : n - 1;
    } else i = (hitIdx + dir + n) % n;
    setHitIdx(i);
    select(hits.ids[i]);
  };

  const rows = useMemo(() => (ui ? visibleRows(ui.model, ui.expanded, keep) : new Int32Array(0)), [ui, keep, expVer]); // eslint-disable-line react-hooks/exhaustive-deps

  // --- panes ------------------------------------------------------------------
  const [show, setShow] = useState(() => ({ tree: true, hex: true, text: typeof window === 'undefined' || window.innerWidth >= 1280 }));
  const [splitStored, setSplit] = usePersistedSize('panes-split', SPLIT_DEFAULT);
  const split = Array.isArray(splitStored) && splitStored.length === 3 ? splitStored : SPLIT_DEFAULT;
  const [paneHUser, setPaneHUser] = usePersistedSize('panes-height', null);
  const [autoH, setAutoH] = useState(460);
  const paneH = paneHUser || autoH;
  const panesRef = useRef(null);
  const visible = ['tree', 'hex', 'text'].filter((k) => show[k]);
  const visSum = visible.reduce((a, v) => a + split[PANE_KEYS[v]], 0) || 1;
  const widthOf = (k) => split[PANE_KEYS[k]] / visSum;
  const panesW = () => (panesRef.current ? panesRef.current.clientWidth - 6 * (visible.length - 1) : 900) || 900;
  const setColPx = (a, b) => (px) => {
    const W = panesW();
    const ia = PANE_KEYS[a];
    const ib = PANE_KEYS[b];
    const pair = split[ia] + split[ib];
    const min = 0.12 * visSum;
    const na = Math.max(min, Math.min(pair - min, (px / W) * visSum));
    const next = split.slice();
    next[ia] = na;
    next[ib] = pair - na;
    setSplit(next);
  };
  const maxTree = usePaneMaximize();
  const maxHex = usePaneMaximize();
  const maxText = usePaneMaximize();
  const maxOf = { tree: maxTree, hex: maxHex, text: maxText };

  // panes fill the rest of the first screen (until the height is dragged)
  const measurePanes = useCallback(() => {
    const el = panesRef.current;
    if (!el) return;
    const scroller = el.closest('.structured-content');
    const top = el.getBoundingClientRect().top + (scroller ? scroller.scrollTop : 0);
    setAutoH(Math.max(260, Math.min(1400, Math.round(window.innerHeight - top - 20))));
  }, []);
  const modelLevelId = model && level ? level.id : null;
  useLayoutEffect(() => { if (modelLevelId != null && viewActive) measurePanes(); }, [modelLevelId, viewActive, measurePanes]);
  useEffect(() => {
    if (!viewActive) return undefined;
    window.addEventListener('resize', measurePanes);
    return () => window.removeEventListener('resize', measurePanes);
  }, [viewActive, measurePanes]);

  // --- panels toggles ------------------------------------------------------------
  const [cmpOpen, setCmpOpen] = useState(false);
  const [qOpen, setQOpen] = useState(false);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => setShowAll(false), [selected]);
  const [secOpen, setSecOpen] = useState({}); // section id -> open (default: only the first is open)

  // --- phone layout (<= 760 px, mobile-data.css): Tools sheet, details sheet, one pane at a time.
  // The phone-only elements are display: none on wider screens, so desktop is unchanged.
  const [mTools, setMTools] = useState(false);
  const [mDetail, setMDetail] = useState(false);
  const [mEdit, setMEdit] = useState(false);
  const [mPane, setMPane] = useState('tree');
  const panelRef = useRef(null);

  // --- node actions ------------------------------------------------------------
  const flash = useRef(null);
  const [toast, setToast] = useState('');
  const [exactProj, setExactProj] = useState(isExact());
  useEffect(() => { projectionReady.then((x) => setExactProj(!!x)); }, []);
  const say = (t) => { setToast(t); announce(t); clearTimeout(flash.current); flash.current = setTimeout(() => setToast(''), 1400); };
  const detailRef = useRef(null);
  const sendValue = (id, target) => {
    const n = ui && ui.model.nodes[id];
    if (!n || n.value === undefined) return;
    sendTo(target, n.value, { name: `${String(n.key || 'value').replace(/[^\w.-]+/g, '_')}.txt`, source: 'data' });
  };
  const onAction = async (act, id) => {
    if (!ui) return;
    const n = ui.model.nodes[id];
    if (act === 'copyValue') { if (await copyText(n.value ?? '')) say('Value copied'); }
    else if (act === 'copyPath') { if (await copyText(pathOf(ui.model, id))) say('Path copied'); }
    else if (act === 'copyJson') { if (await copyText(jsonText(n))) say(isExact() ? 'Subtree copied as JSON' : 'Subtree copied as JSON (approximate)'); }
    else if (act === 'openAs') { if (n.value !== undefined) pushLevel(n.value, n.key); }
    else if (act === 'send') sendValue(id, 'workbench');
    else if (act === 'detail' && detailRef.current) detailRef.current.scrollIntoView({ block: 'nearest' });
  };

  const focusFinding = (f) => {
    if (!ui || !f.path) return;
    const id = findByPath(ui.model, f.path);
    if (id > 0) select(id);
  };

  const onHexPick = (off) => {
    if (!ui) return;
    const id = nodeAtOffset(ui.model, off);
    if (id > 0) select(id);
  };

  // the verify key also goes to the JWT decoder (opts.key) so the tree carries its verdict
  const onTokenKey = useCallback((material) => {
    if (!level || !level.viewerId) return;
    const m = String(material || '');
    const key = m.trim() && !/^\s*[{[]/.test(m) ? m : undefined;
    if ((level.opts && level.opts.key) === key) return;
    const lv = { ...level, opts: key ? { key } : null };
    setLevels((ls) => ls.map((x) => (x.id === level.id ? lv : x)));
    runLevel(lv, level.forced || { id: level.viewerId, layers: level.parsed ? level.parsed.result.layers : undefined });
  }, [level, runLevel]);

  const focusSegment = (seg) => {
    if (!ui) return;
    const re = seg === 'header' ? /^(header|protected|jose header)$/i : seg === 'payload' ? /^(payload|claims)$/i : /^signature$/i;
    for (let i = 1; i < ui.model.size; i++) if (ui.model.depth[i] <= 1 && re.test(String(ui.model.nodes[i].key))) { select(i); return; }
  };

  // global shortcuts: "/" = search (the input while there is no tree), Ctrl/Cmd+Enter = Parse
  useViewShortcuts({
    search: () => searchRef.current || areaRef.current,
    run: () => (pending ? (startPending(), true) : startRoot()),
    runLabel: 'Parse now',
    shortcuts: [
      { keys: 'Enter', label: 'Next match (in search)' },
      { keys: 'Shift+Enter', label: 'Previous match (in search)' },
      { keys: 'Esc', label: 'Clear search / restore a maximized pane' },
      { keys: 'Arrow keys', label: 'Move in the tree; Left / Right collapse and expand' },
    ],
  });

  // --- derived display ---------------------------------------------------------
  const selNode = ui && selected > 0 ? ui.model.nodes[selected] : null;
  const selRange = selNode && selNode.raw && typeof selNode.raw.offset === 'number' ? selNode.raw : null;
  const bytes = level && level.parsed ? level.parsed.bytes : null;
  const canonical = result ? (typeof result.pretty === 'string' ? result.pretty : typeof result.text === 'string' ? result.text : level.parsed.text) : null;
  const originalText = result ? (typeof result.text === 'string' ? result.text : level.parsed.text) : null;
  const viewerLabel = (formats.find((f) => f.id === (level && level.viewerId)) || {}).label || (result && result.format) || '';
  const tokenText = level && level.parsed && typeof level.parsed.text === 'string' ? level.parsed.text.trim() : (level && typeof level.input === 'string' ? level.input.trim() : '');
  const showToken = level && looksLikeJws(tokenText) && (isTokenViewer(level.viewerId) || (!level.busy && !level.parsed));
  // the token is already visible in the input box: do not repeat it
  const tokenInInput = !!showToken && levels.length === 1 && !blob && typeof text === 'string' && text.trim() === tokenText;
  const allFindings = useMemo(() => sortFindings(result && result.findings).map(observe), [result]);
  const findings = allFindings.filter((f) => !f.limit);
  const xmlText = result && /xml|svg|saml|plist|html/i.test(`${result.format} ${level.viewerId}`) && typeof originalText === 'string' ? originalText : null;
  const empty = !rootInput || (typeof rootInput === 'string' && !rootInput.trim());
  const noDecoders = !formats.length;
  const nodeCount = model ? model.size - 1 : 0;

  const forcedFailed = !!(level && level.forced && !level.busy && level.parsed && !result.ok);
  const forcedReason = result ? [...(result.warnings || []), ...((result.findings || []).filter((f) => f.severity === 'high').map((f) => observe(f).title))].join('; ') : '';
  // limits reached: from the result, the detection events, or the detection notes
  const notes = level && !level.busy ? (level.detNotes || []).map(observeNote) : [];
  const limitHit = (() => {
    if (!level || level.busy) return null;
    const f = allFindings.find((x) => x.limit);
    if (f) return { kind: f.limit, title: f.title, detail: f.detail };
    if (level.limitHits && level.limitHits.length) return { kind: 'size', title: 'Decoding stopped at the size limit', detail: usSpelling(level.limitHits.map((e) => `${e.message}${e.layer ? ` at ${e.layer}` : ''}`).join('; ')) };
    const n = notes.find((x) => x.limit);
    if (n) return { kind: n.limit, title: n.limit === 'time' ? 'Detection stopped at the time limit' : 'A limit was reached', detail: n.text };
    return null;
  })();
  const shownNotes = notes.filter((n) => !(limitHit && n.limit));
  const fmtInputs = level && level.viewerId ? inputsFor(level.viewerId, formats) : [];
  const exportBase = () => (viewerLabel || 'data').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'data';

  // announce each finished parse (aria-live region in the shell)
  const announced = useRef(null);
  useEffect(() => {
    if (!level || level.busy || !viewActive || announced.current === level.id) return;
    if (result && result.packed && !model) return; // wait for the tree
    announced.current = level.id;
    if (result) announce(`Parsed as ${viewerLabel || 'data'}: ${nodeCount.toLocaleString('en-US')} nodes, ${findings.length} finding${findings.length === 1 ? '' : 's'}`);
    else if (level.error) announce(`Parse failed: ${level.error}`);
    else if (!level.parsed) announce('Format not recognized');
  }, [level, result, model]); // eslint-disable-line react-hooks/exhaustive-deps

  // --- summary sections (collapsible; only the first is open by default) -------
  const sp = useMemo(() => (showToken ? splitToken(tokenText) : null), [showToken, tokenText]);
  const sections = [];
  if (result) {
    sections.push({
      id: 'summary',
      title: <>{result.format || viewerLabel}{!result.ok && <span className="sv-flag medium" title={(result.warnings || []).join('\n')}>Partial</span>}</>,
      summary: (result.summary || []).slice(0, 4).map((s) => `${s.label} ${s.value}`).join(' - '),
      body: (
        <div className="sv-facts">
          {(result.summary || []).map((s, i) => (
            <div key={i} className="sv-fact" title={s.help || (String(s.value).length > 40 ? s.value : undefined)}><span>{usSpelling(s.label)}</span><b>{s.value}</b></div>
          ))}
          {!(result.summary || []).length && <div className="sv-fact"><span>Format</span><b>{result.format || viewerLabel}</b></div>}
        </div>
      ),
    });
  }
  if (result && findings.length) {
    const counts = ['high', 'medium', 'low', 'info'].map((s) => [s, findings.filter((f) => f.severity === s).length]).filter(([, n]) => n);
    sections.push({
      id: 'findings',
      title: `Findings (${findings.length})`,
      summary: <>{counts.map(([s, n]) => <span key={s} className="sv-sum-chip"><VerdictChip verdict={s} /> {n}</span>)}<span className="sv-sum-text">{findings[0].title}</span></>,
      body: (
        <div className="sv-findings">
          {findings.map((f, i) => (
            <ResultRow
              key={i}
              verdict={f.severity}
              title={f.title}
              observation={f.detail}
              onSelect={f.path ? () => focusFinding(f) : undefined}
              selectLabel={f.path ? `Go to ${f.path} in the tree` : undefined}
              copy={() => `${f.title}${f.detail ? ` - ${f.detail}` : ''}`}
            />
          ))}
        </div>
      ),
    });
  }
  if (showToken && sp) {
    const alg = sp.header && sp.header.json && sp.header.json.alg;
    const nClaims = sp.payload && sp.payload.json && typeof sp.payload.json === 'object' ? Object.keys(sp.payload.json).length : 0;
    sections.push({
      id: 'token',
      title: 'Token',
      summary: `${alg != null ? `alg ${alg} - ` : ''}${nClaims} claims - ${sp.sig ? `signature ${sp.sig.length} bytes` : 'no signature'} - verify, edit and sign`,
      actions: <CopyButton text={tokenText} title="Copy token" />,
      body: <JwtLayout token={tokenText} hideToken={tokenInInput} onKey={onTokenKey} onFocusSegment={focusSegment} onOpenToken={(t, label) => pushLevel(t, label)} />,
    });
  }
  if (level && level.viewerId && fmtInputs.length > 0 && !isTokenViewer(level.viewerId)) {
    sections.push({
      id: 'inputs',
      title: 'Decoder inputs',
      summary: fmtInputs.map((i) => i.label).join(', '),
      body: <FormatInputs key={level.id} inputs={fmtInputs} values={level.opts || {}} onChange={(o) => setLevelOpts(level, o)} />,
    });
  }
  if (result && result.embedded && result.embedded.length > 0) {
    sections.push({
      id: 'embedded',
      title: `Embedded (${result.embedded.length})`,
      summary: result.embedded.slice(0, 4).map((e) => e.label).join(', '),
      body: (
        <div className="sv-embedded">
          {result.embedded.map((e, i) => (
            <button key={i} type="button" className="sv-btn" onClick={() => pushLevel(e.bytes || e.text || '', e.label, e.hint)} title={e.hint ? `Open (${e.hint})` : 'Open as a nested level'}>
              <Layers size={13} /> {e.label}{e.bytes ? ` (${formatSize(e.bytes.length)})` : ''}
            </button>
          ))}
        </div>
      ),
    });
  }
  const firstSec = sections.length ? sections[0].id : null;
  const isSecOpen = (id) => (secOpen[id] !== undefined ? secOpen[id] : id === firstSec || (id === 'findings' && isPhone()));

  const jumpToTree = (e) => {
    e.preventDefault(); // keep the URL hash
    if (!panesRef.current) return;
    panesRef.current.scrollIntoView({ block: 'start', behavior: 'auto' });
    const tree = panesRef.current.querySelector('.sv-tree');
    if (tree) tree.focus({ preventScroll: true });
  };

  // blob as a file descriptor for the loaded-file bar (SHA-256 of what is decoded)
  const blobFile = useMemo(() => (blob ? {
    name: blob.name,
    size: blob.size,
    kind: blob.input instanceof Uint8Array ? 'BINARY' : 'TEXT',
    data: blob.input instanceof Uint8Array ? blob.input : new TextEncoder().encode(blob.input),
  } : null), [blob]);

  // phone helpers
  const mPaneShown = visible.includes(mPane) ? mPane : visible[0];
  const pickPane = (k) => { setMPane(k); setShow((sh) => (sh[k] ? sh : { ...sh, [k]: true })); };
  const curRank = level ? level.ranked.find((r) => r.id === level.viewerId) : null;
  const copyMobile = async () => {
    const t = selNode ? (selNode.value !== undefined ? selNode.value : jsonText(selNode)) : (canonical != null ? canonical : (typeof text === 'string' ? text : ''));
    if (await copyText(t)) say(selNode ? (selNode.value !== undefined ? 'Value copied' : 'Subtree copied as JSON') : 'Copied');
  };
  const pasteMobile = async () => { try { const t = await navigator.clipboard.readText(); if (t) loadText(t); } catch { /* clipboard not available: the box still takes a paste */ } };
  const openFileMobile = () => { const f = panelRef.current && panelRef.current.querySelector('.sv-src input[type=file]'); if (f) f.click(); };
  // taps that act and leave the Tools sheet: format chips and menu items, and [data-mclose] buttons
  const onToolsClick = (e) => { if (e.target.closest && e.target.closest('[data-mclose], .sv-chip, .sv-pop-item')) setMTools(false); };
  const detectRow = level ? (
    <div className="sv-detect">
      <div className="sv-chips" role="list" aria-label="Detected formats">
        {!level.busy && (level.notRecognised || !level.ranked.length) && !level.parsed && <span className="sv-dim" title={level.ranked.length ? 'The dashed chips are weak guesses; click one to try it' : ''}>{noDecoders ? 'No decoders' : level.ranked.length ? 'Not recognized; possible:' : 'Format not recognized'}</span>}
        {level.ranked.slice(0, 6).map((r) => {
          const cur = level.viewerId === r.id && (!level.forced || level.forced.id === r.id);
          return (
            <button
              key={r.id}
              type="button"
              role="listitem"
              className={`sv-chip ${cur ? 'cur' : ''} ${r.weak ? 'weak' : ''}`}
              onClick={() => runLevel(level, { id: r.id, layers: r.layers })}
              title={`${r.weak ? 'Possible: ' : ''}${r.label}${r.layers.length ? ` after ${r.layers.join(' -> ')}` : ''}${r.parsed === false ? ' (does not parse)' : ''}`}
            >
              {r.label} <b>{pct(r.confidence)}</b>
            </button>
          );
        })}
      </div>
      {result && result.layers && result.layers.length > 0 && (
        <div className="sv-chain" title="Wrappers removed before decoding">
          {[...result.layers, viewerLabel].map((l, i) => <React.Fragment key={i}>{i > 0 && <span className="sv-arrow">{'->'}</span>}<span>{l}</span></React.Fragment>)}
        </div>
      )}
      <FormatPicker formats={formats} ranked={level.ranked} current={level.viewerId} onPick={(f) => runLevel(level, { id: f.id })} />
    </div>
  ) : null;
  const exportProps = {
    onTree: () => download(`${exportBase()}.tree.json`, JSON.stringify(treeRoot, null, 2), 'application/json'),
    onPlain: () => download(`${exportBase()}.json`, jsonText(treeRoot), 'application/json'),
    exact: exactProj,
    onCsv: () => download(`${exportBase()}.csv`, toCsv(model), 'text/csv;charset=utf-8'),
    onReport: () => download(`${exportBase()}.report.txt`, textReport({ ...level, viewerLabel }, model)),
    onFindings: () => download(`${exportBase()}.findings.md`, findingsMarkdown(level), 'text/markdown;charset=utf-8'),
    onBytes: bytes && bytes.length ? () => download(`${exportBase()}.bin`, bytes) : null,
  };
  const hasTree = !!(model && ui);

  return (
    <div className="sv-panel" data-main-region tabIndex={-1} ref={panelRef} data-mtree={hasTree ? '' : undefined} data-medit={mEdit ? '' : undefined}>
      <div className="sv-head">
        <h1>Structured data</h1>
        {level && level.busy && <span className="sv-busy"><span className="sv-spin" />Parsing <Elapsed since={level.t0} /></span>}
        {buildPct != null && !(level && level.busy) && <span className="sv-busy">Building tree <span className="sv-progress"><span style={{ width: `${Math.round(buildPct * 100)}%` }} /></span> {`${Math.round(buildPct * 100)}%`}</span>}
        {level && !level.busy && result && model && <span className="sv-dim">{`${nodeCount.toLocaleString('en-US')} nodes${level.ms != null ? ` - ${level.ms} ms` : ''}`}</span>}
        {model && ui && <a href="#sv-panes" className="sv-jump" onClick={jumpToTree}>Jump to tree</a>}
      </div>

      {hasTree && !blob && (
        <div className="sv-mline pio-phone-only">
          <span className="sv-mline-fmt">{viewerLabel}{curRank && <b>{pct(curRank.confidence)}</b>}</span>
          <span className="sv-dim">{`${formatSize(inputSize(rootInput))} - ${nodeCount.toLocaleString('en-US')} nodes`}</span>
          {level && level.busy && <span className="sv-spin" />}
          <span className="sv-grow" />
          <button type="button" className={`sv-btn ${mEdit ? 'on' : ''}`} aria-expanded={mEdit} onClick={() => setMEdit((v) => !v)}>{mEdit ? 'Done' : 'Edit'}</button>
        </div>
      )}
      <FileSource
        className="sv-src"
        file={blobFile}
        onFile={loadFileObj}
        onText={(t) => loadText(t)}
        onClear={clearAll}
        send={blobFile ? { getValue: () => blob.input, meta: { name: blob.name } } : undefined}
        extra={!blob && !empty ? (
          <>
            <button type="button" className="sv-btn" onClick={clearAll}><X size={13} /> Clear</button>
            <span className="sv-dim">{formatSize(inputSize(rootInput))}</span>
            <SendToMenu getValue={() => text} meta={{ name: 'data.txt', type: 'text/plain' }} />
          </>
        ) : null}
      >
        <div className={`sv-input ${empty ? 'empty' : ''} ${!empty && level ? 'compact' : ''}`}>
          <textarea
            className="sv-area"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onPaste={(e) => { onPaste(e); requestAnimationFrame(() => { if (areaRef.current) { areaRef.current.scrollTop = 0; areaRef.current.setSelectionRange(0, 0); } }); }}
            ref={areaRef}
            placeholder="Paste, type or drop data: JSON, XML, JWT, certificates, cookies, HTTP, base64 / hex / gzip wrapped ..."
            spellCheck={false}
            autoComplete="off"
            aria-label="Input"
          />
        </div>
      </FileSource>
      {empty && !blob && (
        <EmptyState
          className="sv-emptystate"
          samples={SAMPLES.map((x) => ({ label: x.label, onClick: () => loadText(x.text) }))}
          capabilitiesLabel="What it reads"
          capabilities={formats.length ? formats.map((f) => f.label) : undefined}
        />
      )}
      {error && <div className="sv-err"><AlertTriangle size={14} /> {error}</div>}
      {pending && (
        <div className="sv-confirm">
          <span>{`${formatSize(inputSize(pending.input))} input - parsing takes a while and uses a lot of memory`}</span>
          <button type="button" className="sv-btn primary" onClick={startPending}>Parse</button>
          <button type="button" className="sv-btn" onClick={clearAll}>Cancel</button>
        </div>
      )}
      {noDecoders && !empty && <div className="sv-warn" title={loadErrors.join('\n')}>No decoders are loaded yet{loadErrors.length ? ` (${loadErrors.length} failed to load)` : ''}</div>}

      {level && (
        <>
          {levels.length > 1 && (
            <nav className="sv-crumbs" aria-label="Nested levels">
              <button type="button" className="sv-btn" onClick={() => goCrumb(levels.length - 2)} title="Back one level"><ArrowLeft size={13} /> Back</button>
              {levels.map((l, i) => (
                <React.Fragment key={l.id}>
                  {i > 0 && <ChevronRight size={13} className="sv-crumb-sep" />}
                  {i < levels.length - 1
                    ? <button type="button" className="sv-crumb" onClick={() => goCrumb(i)}>{l.trail[l.trail.length - 1]}</button>
                    : <span className="sv-crumb cur">{l.trail[l.trail.length - 1]}</span>}
                </React.Fragment>
              ))}
            </nav>
          )}

          {detectRow}

          {level.error && <div className="sv-err"><AlertTriangle size={14} /> {usSpelling(level.error)}</div>}
          {shownNotes.length > 0 && <div className="sv-notes">{shownNotes.map((n, i) => <span key={i}>{n.text}</span>)}</div>}

          {forcedFailed && (
            <div className="sv-fbanner">
              <span><b>{viewerLabel || 'This decoder'}</b>{` could not decode this input${forcedReason ? `: ${forcedReason}` : ''}`}</span>
              {level.ranked.length > 0 && !level.ranked[0].weak && level.ranked[0].id !== level.viewerId && <button type="button" className="sv-btn" onClick={() => runLevel(level, null)}>{`Back to ${level.ranked[0].label}`}</button>}
            </div>
          )}

          {limitHit && (
            <LimitBanner kind={limitHit.kind} title={limitHit.title} detail={limitHit.detail} limits={level.limits} defaults={defLimits} onApply={(l) => setLimits(level, l)} />
          )}

          {result && !forcedFailed && result.warnings && result.warnings.length > 0 && <div className="sv-warn">{usSpelling(result.warnings.join(' '))}</div>}

          {sections.length > 0 && (
            <div className="sv-sections">
              {sections.map((s) => (
                <Section key={s.id} id={s.id} title={s.title} summary={s.summary} actions={s.actions} open={isSecOpen(s.id)} onToggle={() => setSecOpen((m) => ({ ...m, [s.id]: !isSecOpen(s.id) }))}>
                  {s.body}
                </Section>
              ))}
            </div>
          )}

          {model && ui && (
            <>
              <div className="sv-toolbar">
                <div className="sv-search">
                  <Search size={13} aria-hidden="true" />
                  <input
                    ref={searchRef}
                    type="search"
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); step(e.shiftKey ? -1 : 1); } if (e.key === 'Escape' && q) { e.preventDefault(); setQ(''); } }}
                    placeholder="Search keys and values  ( / )"
                    aria-label="Search keys and values"
                    spellCheck={false}
                  />
                </div>
                <button type="button" className={`sv-ibtn sv-tbx ${rx ? 'on' : ''}`} onClick={() => setRx((v) => !v)} aria-pressed={rx} aria-label="Regular expression" title="Regular expression"><Regex size={14} /></button>
                <button type="button" className={`sv-ibtn sv-tbx ${cs ? 'on' : ''}`} onClick={() => setCs((v) => !v)} aria-pressed={cs} aria-label="Match case" title="Match case"><CaseSensitive size={14} /></button>
                <button type="button" className="sv-ibtn" onClick={() => step(-1)} disabled={!hits.ids.length} aria-label="Previous match" title="Previous match (Shift+Enter)"><ChevronUp size={14} /></button>
                <button type="button" className="sv-ibtn" onClick={() => step(1)} disabled={!hits.ids.length} aria-label="Next match" title="Next match (Enter)"><ChevronDown size={14} /></button>
                <span className={`sv-count ${hits.error ? 'bad' : ''}`} aria-live="polite">{hits.error ? hits.error : q ? `${hitIdx >= 0 ? `${hitIdx + 1} / ` : ''}${hits.ids.length.toLocaleString('en-US')}` : ''}</span>
                <button type="button" className={`sv-ibtn sv-tbx ${filterOn ? 'on' : ''}`} onClick={() => setFilterOn((v) => !v)} aria-pressed={filterOn} aria-label="Show only matches" title="Show only matches and their parents"><Filter size={14} /></button>
                <span className="sv-sep sv-tbx" />
                <span className="sv-seglab sv-tbx" id="sv-depth-lab">Expand</span>
                <div className="sv-seg sv-tbx" role="group" aria-labelledby="sv-depth-lab">
                  <button type="button" onClick={() => setDepth(0)} aria-label="Collapse all" title="Collapse all">-</button>
                  {[1, 2, 3].filter((d) => d <= model.maxDepth + 1).map((d) => <button key={d} type="button" onClick={() => setDepth(d)} aria-label={`Expand to depth ${d}`} title={`Expand to depth ${d}`}>{d}</button>)}
                  <button type="button" onClick={() => setDepth(Infinity)} aria-label="Expand all" title="Expand all">+</button>
                </div>
                <span className="sv-sep sv-tbx" />
                <span className="sv-seglab sv-tbx" id="sv-panes-lab">Panes</span>
                <div className="sv-seg sv-tbx" role="group" aria-labelledby="sv-panes-lab">
                  {[['tree', 'Tree'], ['hex', 'Hex'], ['text', 'Text']].map(([k, l]) => (
                    <button key={k} type="button" className={show[k] ? 'on' : ''} aria-pressed={!!show[k]} onClick={() => setShow((s) => { const n = { ...s, [k]: !s[k] }; return n.tree || n.hex || n.text ? n : s; })}>{l}</button>
                  ))}
                </div>
                <span className="sv-sep sv-tbx" />
                <button type="button" className={`sv-btn sv-tbx ${qOpen ? 'on' : ''}`} onClick={() => setQOpen((v) => !v)} aria-pressed={qOpen} title="JSONPath / XPath query"><TerminalSquare size={13} /> Query</button>
                <button type="button" className={`sv-btn sv-tbx ${cmpOpen ? 'on' : ''}`} onClick={() => setCmpOpen((v) => !v)} aria-pressed={cmpOpen} title="Compare with a second input"><GitCompare size={13} /> Compare</button>
                <ExportMenu {...exportProps} />
                <div className="sv-mpanes pio-phone-only">
                  <div className="sv-seg" role="group" aria-label="Pane">
                    {[['tree', 'Tree'], ['hex', 'Hex'], ['text', 'Text']].map(([k, l]) => <button key={k} type="button" className={mPaneShown === k ? 'on' : ''} aria-pressed={mPaneShown === k} onClick={() => pickPane(k)}>{l}</button>)}
                  </div>
                </div>
              </div>

              {qOpen && <QueryPane model={model} tree={treeRoot} xmlText={xmlText} onSelect={(id) => { select(id); if (isPhone()) setMDetail(true); }} onClose={() => setQOpen(false)} />}
              {cmpOpen && (
                <ComparePane
                  client={client}
                  base={treeRoot}
                  viewerId={level.viewerId}
                  viewerLabel={viewerLabel}
                  readFile={readFile}
                  onClose={() => setCmpOpen(false)}
                  onSelectPath={(p) => { const id = findByPath(model, p); if (id > 0) select(id); }}
                />
              )}

              <div className="sv-panes" id="sv-panes" ref={panesRef} style={{ height: paneH }} data-mpane={mPaneShown}>
                {visible.map((k, i) => (
                  <React.Fragment key={k}>
                    {i > 0 && (
                      <Splitter
                        orientation="vertical"
                        label={`Resize ${visible[i - 1]} and ${k}`}
                        value={widthOf(visible[i - 1]) * panesW()}
                        min={0}
                        max={panesW()}
                        defaultValue={(SPLIT_DEFAULT[PANE_KEYS[visible[i - 1]]] / visible.reduce((a, v) => a + SPLIT_DEFAULT[PANE_KEYS[v]], 0)) * panesW()}
                        onChange={setColPx(visible[i - 1], k)}
                      />
                    )}
                    <div className={`sv-pane ${k} ${maxOf[k].maximized ? 'sh-maximized' : ''}`} style={{ flexBasis: `${widthOf(k) * 100}%` }} role="region" aria-label={k === 'tree' ? 'Tree' : k === 'hex' ? 'Hex' : 'Text'}>
                      {k === 'tree' && (
                        <>
                          <div className="sv-pane-head"><ListTree size={13} aria-hidden="true" /> Tree<span className="sv-dim">{keep ? `${rows.length.toLocaleString('en-US')} shown` : `${rows.length.toLocaleString('en-US')} rows`}</span><span className="sv-grow" /><MaximizeButton {...maxTree} label="tree" /></div>
                          <TreeView
                            model={model}
                            rows={rows}
                            expanded={ui.expanded}
                            selected={selected}
                            matches={q ? hitSet : null}
                            current={hitIdx >= 0 ? hits.ids[hitIdx] : -1}
                            onToggle={toggle}
                            onSelect={(id, scroll) => { select(id, scroll); if (!scroll && isPhone()) setMDetail(true); }}
                            onAction={onAction}
                            scrollKey={scrollKey}
                            onSlash={() => searchRef.current && searchRef.current.focus()}
                          />
                        </>
                      )}
                      {k === 'hex' && (
                        <>
                          <div className="sv-pane-head">Hex<span className="sv-dim">{bytes ? `${formatSize(bytes.length)}${selRange ? ` - 0x${selRange.offset.toString(16)} +${selRange.length}` : ''}` : ''}</span>{model.rawCount === 0 && <span className="sv-dim" title="This decoder does not report byte ranges">no ranges</span>}<span className="sv-grow" /><MaximizeButton {...maxHex} label="hex" /></div>
                          {bytes ? <HexPane bytes={bytes} range={selRange} rangeKey={`${selected}:${scrollKey}`} onPick={onHexPick} /> : <div className="sv-dim sv-pad">No bytes</div>}
                        </>
                      )}
                      {k === 'text' && (
                        <>
                          <div className="sv-pane-head">Text<span className="sv-dim">{canonical != null ? `${canonical.length.toLocaleString('en-US')} chars` : ''}</span><span className="sv-grow" />{canonical != null && <CopyButton text={() => canonical} iconOnly title="Copy the full text" />}{canonical != null && <button type="button" className="sv-ibtn" aria-label="Save" title="Save the full text" onClick={() => download(`${exportBase()}.txt`, canonical)}><Download size={13} /></button>}<MaximizeButton {...maxText} label="text" /></div>
                          {canonical != null ? <TextPane text={canonical} format={`${result.format} ${level.viewerId}`} /> : <div className="sv-dim sv-pad">No text form</div>}
                        </>
                      )}
                    </div>
                  </React.Fragment>
                ))}
              </div>
              <Splitter orientation="horizontal" className="sv-rowsplit" label="Resize the panes height" value={paneH} min={220} max={1400} defaultValue={autoH} onChange={(h) => setPaneHUser(h === autoH ? null : h)} />

              <div className="sv-detail" ref={detailRef} data-mopen={mDetail && selNode ? '' : undefined}>
                <div className="mobile-sheet-head">
                  <span>Details</span>
                  <button type="button" className="sv-btn" onClick={() => setMDetail(false)}>Close</button>
                </div>
                <div className="sv-pathbar">
                  <code title="Path of the selected node">{selNode ? pathOf(model, selected) : '$'}</code>
                  {selNode && (
                    <span className="sv-pathacts">
                      <CopyButton text={() => pathOf(model, selected)} label="Copy path" />
                      {selNode.value !== undefined && <CopyButton text={() => selNode.value} label="Copy value" />}
                      <CopyButton text={() => jsonText(selNode)} label={exactProj ? 'Copy JSON' : 'Copy JSON (approx.)'} title={exactProj ? 'Copy subtree as JSON (number lexemes kept; numbers JSON cannot hold become {"$number": "..."})' : 'Copy subtree as JSON. Approximate: numbers are re-encoded, duplicate keys get a #n suffix.'} />
                      {selNode.value !== undefined && <button type="button" className="sv-btn" onClick={() => onAction('openAs', selected)} title="Detect the format of this value and open it as a nested level"><Layers size={13} /> Open as...</button>}
                      {selNode.value !== undefined && <SendToMenu getValue={() => selNode.value} meta={{ name: `${String(selNode.key || 'value').replace(/[^\w.-]+/g, '_')}.txt`, type: 'text/plain' }} />}
                    </span>
                  )}
                </div>
                {selNode && (
                  <div className="sv-dvals">
                    <div className="sv-dmeta">
                      {selNode.type && <span className="sv-type">{selNode.type}</span>}
                      {selRange && <span>{`bytes 0x${selRange.offset.toString(16)} - 0x${(selRange.offset + selRange.length).toString(16)} (${selRange.length})`}</span>}
                      {selNode.value !== undefined && <span>{`${selNode.value.length.toLocaleString('en-US')} chars`}</span>}
                      {hasKids(model, selected) && <span>{`${(model.end[selected] - selected - 1).toLocaleString('en-US')} descendants`}</span>}
                      {selNode.flag && <VerdictChip verdict={selNode.flag} />}
                    </div>
                    {selNode.note && <div className="sv-dnote" title={selNode.help || undefined}>{selNode.note}</div>}
                    {selNode.help && <div className="sv-dhelp">{usSpelling(selNode.help)}</div>}
                    {selNode.value !== undefined && (
                      <pre className="sv-dvalue">
                        {showAll || selNode.value.length <= FOLD ? selNode.value : selNode.value.slice(0, FOLD)}
                        {!showAll && selNode.value.length > FOLD && <button type="button" className="sv-more-btn" onClick={() => setShowAll(true)}>{`Show all (${(selNode.value.length - FOLD).toLocaleString('en-US')} more chars)`}</button>}
                      </pre>
                    )}
                  </div>
                )}
              </div>

              <div className="sv-msheet pio-phone-only" data-open={mTools ? '' : undefined} role="dialog" aria-label="Tools" onClick={onToolsClick}>
                <div className="mobile-sheet-head">
                  <span>Tools</span>
                  <button type="button" className="sv-btn" onClick={() => setMTools(false)}>Close</button>
                </div>
                <div className="sv-mgroup"><span className="sv-seglab">Format</span>{detectRow}</div>
                <div className="sv-mgroup">
                  <span className="sv-seglab">Pane</span>
                  <div className="sv-seg" role="group" aria-label="Pane">
                    {[['tree', 'Tree'], ['hex', 'Hex'], ['text', 'Text']].map(([k, l]) => <button key={k} type="button" data-mclose className={mPaneShown === k ? 'on' : ''} aria-pressed={mPaneShown === k} onClick={() => pickPane(k)}>{l}</button>)}
                  </div>
                </div>
                <div className="sv-mgroup">
                  <span className="sv-seglab">Expand</span>
                  <div className="sv-seg" role="group" aria-label="Expand">
                    <button type="button" data-mclose onClick={() => setDepth(0)} aria-label="Collapse all" title="Collapse all">-</button>
                    {[1, 2, 3].filter((d) => d <= model.maxDepth + 1).map((d) => <button key={d} type="button" data-mclose onClick={() => setDepth(d)} aria-label={`Expand to depth ${d}`} title={`Expand to depth ${d}`}>{d}</button>)}
                    <button type="button" data-mclose onClick={() => setDepth(Infinity)} aria-label="Expand all" title="Expand all">+</button>
                  </div>
                </div>
                <div className="sv-mgroup">
                  <span className="sv-seglab">Search</span>
                  <button type="button" className={`sv-btn ${rx ? 'on' : ''}`} onClick={() => setRx((v) => !v)} aria-pressed={rx}><Regex size={14} /> Regular expression</button>
                  <button type="button" className={`sv-btn ${cs ? 'on' : ''}`} onClick={() => setCs((v) => !v)} aria-pressed={cs}><CaseSensitive size={14} /> Match case</button>
                  <button type="button" className={`sv-btn ${filterOn ? 'on' : ''}`} onClick={() => setFilterOn((v) => !v)} aria-pressed={filterOn}><Filter size={14} /> Only matches</button>
                </div>
                <div className="sv-mgroup">
                  <button type="button" data-mclose className={`sv-btn ${qOpen ? 'on' : ''}`} onClick={() => setQOpen((v) => !v)} aria-pressed={qOpen}><TerminalSquare size={13} /> Query</button>
                  <button type="button" data-mclose className={`sv-btn ${cmpOpen ? 'on' : ''}`} onClick={() => setCmpOpen((v) => !v)} aria-pressed={cmpOpen}><GitCompare size={13} /> Compare</button>
                  <ExportMenu {...exportProps} />
                </div>
              </div>
            </>
          )}
          {level.parsed && !model && !level.busy && (result && result.packed ? <div className="sv-busy sv-pad"><span className="sv-spin" />Building tree</div> : <div className="sv-dim sv-pad">The decoder returned no structure</div>)}
        </>
      )}
      <div className="mobile-bar sv-mbar">
        {hasTree ? (
          <>
            <button type="button" className="mobile-bar-btn" onClick={() => setMTools(true)}><SlidersHorizontal size={15} aria-hidden="true" /> Tools</button>
            <button type="button" className="mobile-bar-btn primary" onClick={copyMobile}><Copy size={15} aria-hidden="true" /> {selNode ? 'Copy value' : 'Copy all'}</button>
            <button type="button" className="mobile-bar-btn" onClick={clearAll}><X size={15} aria-hidden="true" /> Clear</button>
          </>
        ) : (
          <>
            <button type="button" className="mobile-bar-btn primary" onClick={pasteMobile}><ClipboardPaste size={15} aria-hidden="true" /> Paste</button>
            <button type="button" className="mobile-bar-btn" onClick={openFileMobile}><Upload size={15} aria-hidden="true" /> Open file</button>
            {!empty && <button type="button" className="mobile-bar-btn" onClick={clearAll}><X size={15} aria-hidden="true" /> Clear</button>}
          </>
        )}
      </div>
      {toast && <div className="sv-toast" aria-hidden="true">{toast}</div>}
    </div>
  );
}

function ExportMenu({ onTree, onPlain, onCsv, onReport, onFindings, onBytes, exact }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const off = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', off);
    return () => document.removeEventListener('mousedown', off);
  }, [open]);
  const item = (label, fn, title) => fn && <button type="button" role="menuitem" className="sv-pop-item" title={title} onClick={() => { setOpen(false); fn(); }}><span>{label}</span></button>;
  return (
    <div className="sv-picker" ref={ref} onKeyDown={(e) => { if (e.key === 'Escape' && open) { e.preventDefault(); e.stopPropagation(); setOpen(false); } }}>
      <button type="button" className={`sv-btn ${open ? 'on' : ''}`} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)}><Download size={13} /> Export</button>
      {open && (
        <div className="sv-pop right sv-pop-menu" role="menu">
          {item('Tree (JSON)', onTree, 'Every node with key, type, value, note and byte range')}
          {exact
            ? item('Values (JSON)', onPlain, 'The data as JSON: number lexemes kept as written; numbers JSON cannot hold become {"$number": "..."}')
            : item('Values (JSON, approximate)', onPlain, 'The data as plain JSON. Approximate: numbers are re-encoded, duplicate keys get a #n suffix. Use Tree (JSON) for the exact decoded values.')}
          {item('Flattened (CSV)', onCsv, 'path, type, value, note for every node. Cells starting with = + - @ tab or CR get a leading single quote so spreadsheets do not run them as formulas.')}
          {item('Text report', onReport)}
          {item('Findings (Markdown)', onFindings)}
          {item('Decoded bytes', onBytes)}
        </div>
      )}
    </div>
  );
}
