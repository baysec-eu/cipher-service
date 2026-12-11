import React, { useState, useEffect, useMemo, useRef, Suspense, lazy } from 'react';
import { operations, getOperation as getCatalogOp } from './lib/opCatalog.js';
import { execute } from './lib/pipeline/execution.js';
import { setTypedInput } from './lib/pipeline/runtimeRef.js';
import { dropBytesReplacer } from './lib/paramBytes.js';
import { isBytesValue, analyseRecipe, valueByteLength, makeBytesValue, hexToBytes, base64ToBytes, estimateRecipeCost, READ_AS_HEX_NOTE } from './lib/pipeline/pipeline.js';
import { InputPanel, OutputPanel, RunStatus, readFileAsInput } from './components/PipelineIO.jsx';
import { defaultParamsFor, stripSecretsFromSteps, emptySecretFields } from './lib/paramSchema.js';
import { confirmShareLink } from './components/SecretsDialog.jsx';
import { GitBranch, List, KeyRound, EyeOff, FileSearch, Braces, Plus, Copy, Library, HelpCircle } from 'lucide-react';
import Recipe from './components/Recipe.jsx';
import RecipeCodePanel from './components/RecipeCodePanel.jsx';
import RecipeLibrary from './components/RecipeLibrary.jsx';
import { lazyView } from './lib/lazyLoad.js';
// Views other than Linear load on first use (their code is not in the first download).
const SubstitutionSolver = lazy(lazyView(() => import('./components/SubstitutionSolver.jsx'), 'the Substitution view'));
const MediaSteganography = lazy(lazyView(() => import('./components/MediaSteganography.jsx'), 'the Steganography view'));
const BinaryAnalysis = lazy(lazyView(() => import('./components/BinaryAnalysis.jsx'), 'the Files view'));
const StructuredViewer = lazy(lazyView(() => import('./components/StructuredViewer.jsx'), 'the Data view'));
import { useTheme } from './contexts/ThemeContext.jsx';
const CircuitCanvas = lazy(lazyView(() => import('./components/CircuitCanvas.jsx'), 'the Graph view'));
// Graph "execute": the catalogue loads on demand.
const chainOperations = async (...a) => (await import('./lib/index.js')).chainOperations(...a);
import OperationSidebar from './components/OperationSidebar.jsx';
import useRecipeHistory, { useUndoKeys } from './hooks/useRecipeHistory.js';
import { appendIntoOpenLoop, recipeRunsWithoutInput } from './lib/recipes.js';
import VariablesPanel, { VariablesContext } from './components/VariablesPanel.jsx';
import { toRunVariables, persistableVars, restoreVars, variableUsage, varSummary, renameInSteps, renameInNodes, mergeVarLists } from './lib/variablesModel.js';
import './uifix-type.css';
import './mobile.css';
import './mobile-steg.css';
import './mobile-files.css';
import './mobile-data.css';
// Shell: view switching (URL + Back), Send to bus, global shortcuts, landmarks.
import { initialView, createViewHistory, viewName } from './lib/shared/viewState.js';
import { onSend, consumed, sendFile, toSendValue, sendTo } from './lib/shared/sendTo.js';
import { classifyKey, viewEntry, registerView } from './lib/shared/shortcuts.js';
import { announce } from './lib/shared/announce.js';
import { ViewContext } from './components/shared/ViewContext.js';
import ShortcutsOverlay from './components/shared/ShortcutsOverlay.jsx';
const SHELL_VIEW_ID = { encoder: 'workbench', substitution: 'substitution', steganography: 'steganography', binary: 'files', structured: 'data' };
// Ctrl/Cmd+Enter fallback for views that have not registered a primary action.
const PRIMARY_ACTION_RE = /^(run everything|auto-solve|solve the rest|analy[sz]e|run|parse|decode)$/i;

// Dark-only app: always use the dark-mode wordmark for the header.
// relative to the page (the app may be served under a sub-path); public/ files are copied as is
const HEADER_LOGO = `${import.meta.env.BASE_URL}logo-darkmode.svg`;
// The handbook on baysec.eu (Polish for Polish browsers, English otherwise).
const HANDBOOK_URL = typeof navigator !== 'undefined' && /^pl\b/i.test(navigator.language || '')
  ? 'https://www.baysec.eu/pl/baza-wiedzy/kryptoanaliza-w-przegladarce-podrecznik-cipher'
  : 'https://www.baysec.eu/en/guides/cryptanalysis-in-the-browser-cipher-handbook';
// Soft advisory threshold only. There is no hard cap on input/output size;
// very large files are allowed, we just warn that the UI may be slow.
const LARGE_FILE_WARN = 256 * 1024 * 1024; // 256MB

function App() {
  // Keep the theme provider wired. Theme is permanently dark.
  useTheme();
  const [input, setInput] = useState('');
  // How typed input is read: Text (its UTF-8 bytes / the string) or an
  // explicit Hex / Base64 encoding of bytes. Uploads are always their bytes.
  const [inputMode, setInputModeRaw] = useState('text');
  const [inputModeTouched, setInputModeTouched] = useState(false); // Input mode chosen explicitly
  const setInputMode = (m) => { setInputModeRaw(m); setInputModeTouched(true); };
  const runInput = useMemo(() => {
    if (typeof input !== 'string' || inputMode === 'text') return input;
    const t = input.replace(/\s+/g, '');
    if (inputMode === 'hex') {
      const h = t.replace(/^0x/i, '');
      return /^([0-9a-fA-F]{2})*$/.test(h) ? makeBytesValue(hexToBytes(h)) : { invalid: 'Input is set to Hex but the text is not valid hex (even number of 0-9 a-f digits)' };
    }
    try { return makeBytesValue(base64ToBytes(t)); } catch { return { invalid: 'Input is set to Base64 but the text is not valid Base64' }; }
  }, [input, inputMode]);
  const runInputValid = !(runInput && runInput.invalid);
  const effectiveInput = runInputValid ? runInput : '';
  useEffect(() => { setTypedInput(effectiveInput); }, [effectiveInput]);
  const [output, setOutput] = useState('');
  const [recipe, setRecipe, recipeHistory] = useRecipeHistory([]);
  const graphApiRef = useRef(null); // { addOperation } from the Graph view
  // Full graph model kept across view switches. While the graph has branches,
  // sinks or extra nodes, Linear shows the main chain read-only (D6).
  const graphStoreRef = useRef(null);
  const [graphShape, setGraphShape] = useState({ linear: true, reason: '', extra: 0 });
  // Last Graph run: { output, connected, errors: [{ id, node, message }], at }.
  const [graphResult, setGraphResult] = useState(null);
  // Run variables panel (both views). User values persist (secret values do
  // not); computed variables (stored from outputs) are runtime only.
  const [panelVars, setPanelVarsState] = useState(() => {
    try { return restoreVars(JSON.parse(localStorage.getItem('cipher-variables') || '[]')); } catch { return []; }
  });
  const panelVarsRef = useRef(panelVars);
  const setPanelVars = (next) => {
    panelVarsRef.current = next;
    setPanelVarsState(next);
    try { localStorage.setItem('cipher-variables', JSON.stringify(persistableVars(next))); } catch { /* ignore */ }
  };
  const [linearComputed, setLinearComputed] = useState([]);
  // Collapsed state per view (remembered). Graph starts collapsed on smaller
  // screens so the canvas keeps its height.
  const readCollapsed = (view) => {
    try { const v = localStorage.getItem(`cipher-variables-collapsed-${view}`); if (v === '1' || v === '0') return v === '1'; } catch { /* ignore */ }
    if (typeof window === 'undefined') return false;
    return view === 'graph' ? (window.innerWidth < 1300 || window.innerHeight < 900) : window.innerHeight < 820;
  };
  const [varsCollapsedMap, setVarsCollapsedMap] = useState(() => ({ linear: readCollapsed('linear'), graph: readCollapsed('graph') }));
  const toggleVarsCollapsed = (view) => setVarsCollapsedMap((m) => { const next = { ...m, [view]: !m[view] }; try { localStorage.setItem(`cipher-variables-collapsed-${view}`, next[view] ? '1' : '0'); } catch { /* ignore */ } return next; });
  const runVariables = useMemo(() => toRunVariables(panelVars), [panelVars]);
  // Shape is reported by the Graph and reset by dropGraphExtras / library load.
  const linearLocked = !graphShape.linear;
  const dropGraphExtras = () => { graphStoreRef.current = null; setGraphShape({ linear: true, reason: '', extra: 0 }); };
  // Library: a branched graph is saved and loaded as a whole graph.
  const getGraphForSave = () => {
    if (graphApiRef.current && graphApiRef.current.getGraph) return graphApiRef.current.getGraph();
    const st = graphStoreRef.current;
    return st && Array.isArray(st.nodes) ? { nodes: st.nodes, connections: st.connections || [], steps: recipe } : null;
  };
  const loadGraphFromLibrary = (graph, steps) => {
    const list = Array.isArray(steps) ? steps : [];
    if (viewMode === 'graph' && activeTab === 'encoder' && graphApiRef.current && graphApiRef.current.loadGraph) {
      graphApiRef.current.loadGraph(graph, list);
      setRecipe(list);
      return;
    }
    graphStoreRef.current = { nodes: graph.nodes, connections: graph.connections || [], recipeSig: JSON.stringify(list), past: [], future: [] };
    setRecipe(list);
    setActiveTab('encoder');
    setViewMode('graph');
  };
  const [notice, setNotice] = useState(''); // advisory (large file, read failure)
  const [inputFileInfo, setInputFileInfo] = useState(null); // {name, size, type}
  // Last recipe run: { ok, error, lastGood, notes, cancelled } and the busy state.
  const [runInfo, setRunInfo] = useState(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(null);
  const [stillRunning, setStillRunning] = useState(null); // { seconds, opName } after 10 s
  // Typed / pasted text above this size becomes a text file input (see InputPanel).
  const BIG_TEXT_INPUT = 1024 * 1024;
  // Soft limits confirmed with "Continue" apply to this recipe + input only.
  const [allowLargeKey, setAllowLargeKey] = useState(null);
  // What the shown Linear output was computed for: anything else is out of date.
  const [resultFor, setResultFor] = useState(null);
  const allowLargeNow = !!allowLargeKey && allowLargeKey.recipe === recipe && allowLargeKey.input === effectiveInput;
  const runAbortRef = useRef(null);
  const runIdRef = useRef(0);
  // Deep link: /?view=linear|graph|files|data|steganography|substitution opens that view (shell: lib/shared/viewState.js).
  const urlView = useMemo(() => { try { return initialView(window.location.search); } catch { return { tab: 'encoder', mode: 'linear' }; } }, []);
  const [activeTab, setActiveTab] = useState(urlView.tab);
  const [filesHandoff, setFilesHandoff] = useState(null); // { file, at } from the Steganography view
  const [viewMode, setViewMode] = useState(urlView.mode || 'linear'); // 'linear' or 'graph'
  const [runNonce, setRunNonce] = useState(0); // shell: Ctrl/Cmd+Enter re-runs the Linear recipe
  // For parameter fields: "$" menu / autocomplete (ParamField can read VariablesContext).
  // Merge variables arriving with a recipe / graph / library entry / link.
  const mergeVars = (incoming) => {
    const { vars, toFill } = mergeVarLists(panelVarsRef.current, incoming);
    setPanelVars(vars);
    return toFill;
  };
  const mergeVarsRef = useRef(mergeVars);
  mergeVarsRef.current = mergeVars;
  const variablesCtx = useMemo(() => ({ panel: panelVars, mergeVars: (l) => mergeVarsRef.current(l), variables: [...panelVars.map((v) => ({ name: v.name, secret: !!v.secret, computed: false, summary: varSummary(v) })), ...(viewMode === 'graph' ? ((graphResult && graphResult.variables) || []) : linearComputed).filter((c) => !panelVars.some((v) => v.name === c.name)).map((c) => ({ name: c.name, secret: false, computed: true }))] }), [panelVars, linearComputed, graphResult, viewMode]);
  // Graph reports who reads / writes variables (only when that changes).
  const [graphUsage, setGraphUsage] = useState(() => new Map());
  // Graph Inspector renders into the right column (>= 1300 px) through this slot.
  const [inspectorSlot, setInspectorSlot] = useState(null);
  const varsUsage = useMemo(() => {
    if (viewMode !== 'graph') return variableUsage(recipe, []);
    return graphUsage;
  }, [viewMode, recipe, graphUsage]);
  // One consistent place per view: Linear = sticky at the top of the recipe
  // column; Graph = dock at the top of the right column (>= 1300 px) or a
  // chip bar under the canvas toolbar with an overlay drawer (narrower).
  // Rename a variable everywhere: panel row, recipe steps, graph nodes
  // (graph and recipe renames are undoable with their own Undo).
  const renameVariable = (from, to, { fromGraph = false } = {}) => {
    if (!from || !to || from === to) return;
    setPanelVars(panelVarsRef.current.map((v) => (v.name === from ? { ...v, name: to } : v)));
    if (fromGraph) return;
    if (viewMode === 'graph' && activeTab === 'encoder' && graphApiRef.current && graphApiRef.current.renameVariable) { graphApiRef.current.renameVariable(from, to); return; }
    const nextRecipe = renameInSteps(recipe, from, to);
    if (JSON.stringify(nextRecipe) !== JSON.stringify(recipe)) setRecipe(nextRecipe);
    const st = graphStoreRef.current;
    if (st && Array.isArray(st.nodes)) graphStoreRef.current = { ...st, nodes: renameInNodes(st.nodes, from, to), recipeSig: JSON.stringify(nextRecipe) };
  };
  const renderVariablesPanel = (variant) => (
    <VariablesPanel
      variant={variant}
      vars={panelVars}
      onChange={setPanelVars}
      onRename={(from, to) => renameVariable(from, to)}
      onPlaceNode={viewMode === 'graph' ? (name) => { if (graphApiRef.current && graphApiRef.current.placeVariable) graphApiRef.current.placeVariable(name); } : null}
      computed={viewMode === 'graph' ? ((graphResult && graphResult.variables) || []) : linearComputed}
      usage={varsUsage}
      collapsed={!!varsCollapsedMap[viewMode]}
      onToggleCollapsed={() => toggleVarsCollapsed(viewMode)}
    />
  );
  const [sidebarWidth, setSidebarWidth] = useState(300);
  // Panel heights are owned by React state and set via drag splitters, NOT by
  // CSS resize (which is unreliable on flex items). Same pattern as the sidebar.
  // Recipe step list: sizes to its content up to 55vh (CSS); dragging the
  // splitter sets an explicit cap in px instead.
  const [recipeHeight, setRecipeHeight] = useState(null);
  const recipeWrapRef = useRef(null);

  // Draggable splitter for the operation sidebar width.
  const startSidebarResize = (e) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = sidebarWidth;
    const onMove = (ev) => {
      const w = Math.min(560, Math.max(200, startW + (ev.clientX - startX)));
      setSidebarWidth(w);
    };
    const onUp = () => {
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
  };

  // Factory for vertical drag splitters: pointer Y drives a height state value.
  const makeVResize = (startH, setter, min, max) => (e) => {
    e.preventDefault();
    const startY = e.clientY;
    const onMove = (ev) => {
      const h = Math.min(max, Math.max(min, startH + (ev.clientY - startY)));
      setter(h);
    };
    const onUp = () => {
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
    document.body.style.cursor = 'row-resize';
    document.body.style.userSelect = 'none';
  };

  // Recipe undo / redo in Linear (the Graph view keeps its own graph history).
  useUndoKeys(activeTab === 'encoder' && viewMode === 'linear' && !linearLocked, recipeHistory.undo, recipeHistory.redo);

  // Apply recipe whenever input or recipe changes (linear mode only; in graph
  // mode the CircuitCanvas owns execution and drives the output). The run is
  // chunked between steps; a newer run or Cancel aborts the previous one.
  useEffect(() => {
    if (viewMode === 'graph') return undefined;
    // Read-only Linear of a non-linear graph: never run the main chain alone
    // (it would ignore parameter wires / branches). The Output keeps the
    // graph's last result (`graphResult`, reported by CircuitCanvas).
    if (!graphShape.linear) { setRunInfo(null); setBusy(false); return undefined; }
    if (runAbortRef.current) runAbortRef.current.abort();
    const id = ++runIdRef.current;
    const input = effectiveInput;
    // generators (keygens, random data, UUIDs ...) run on an empty Input
    const hasInput = isBytesValue(input) || !!input || recipeRunsWithoutInput(recipe);
    const runFor = { recipe, input, variables: runVariables };
    if (!hasInput || recipe.length === 0) {
      setOutput(input);
      setRunInfo(null);
      setBusy(false);
      setResultFor(runFor);
      return undefined;
    }
    const ctrl = new AbortController();
    runAbortRef.current = ctrl;
    // Runs execute in a Web Worker (pipeline/execution.js): the page never
    // blocks and Cancel terminates the worker. Typing is debounced; a newer
    // run cancels the previous one.
    const large = (isBytesValue(input) ? input.bytes.length : input.length) > 1024 * 1024;
    let busyTimer = null;
    const debounce = setTimeout(() => {
      if (ctrl.signal.aborted) return;
      if (large) setBusy(true);
      busyTimer = setTimeout(() => { if (runIdRef.current === id) setBusy(true); }, 150);
      setProgress(null);
      setStillRunning(null);
      execute(input, recipe, {
        variables: runVariables,
        allowLarge: allowLargeNow,
        yieldFirst: large,
        inputTextExplicit: inputModeTouched && inputMode === 'text',
        signal: ctrl.signal,
        onProgress: (p) => { if (runIdRef.current === id) setProgress(p); },
        onStep: (st) => { if (runIdRef.current === id) setProgress((p) => ({ ...(p || {}), opName: st.opName })); },
        // Watchdog: after 10 s without finishing, say so (Cancel stays available).
        onTick: (t) => { if (runIdRef.current === id && t.elapsedMs > 10000) setStillRunning({ seconds: Math.round(t.elapsedMs / 1000), opName: t.current && t.current.opName }); },
      }).then(handleResult, handleError).finally(() => {
        clearTimeout(busyTimer);
        if (runIdRef.current === id) { setBusy(false); setStillRunning(null); }
      });
    }, typeof input === 'string' ? 200 : 0);
    function handleResult(r) {
      if (runIdRef.current !== id) return;
      setResultFor(runFor);
      setOutput(r.ok ? r.value : (r.lastGood ? r.lastGood.value : ''));
      setRunInfo({ ok: r.ok, error: r.error || null, lastGood: r.lastGood, notes: r.notes });
      setLinearComputed(Array.isArray(r.variables) ? r.variables : []);
    }
    function handleError(e) {
      if (runIdRef.current !== id) return;
      setResultFor(runFor);
      if (e && e.name === 'CancelledError') {
        setOutput('');
        setRunInfo({ ok: false, cancelled: true, notes: [] });
      } else {
        setOutput('');
        setRunInfo({ ok: false, error: { path: [], opName: '', message: (e && e.message) || String(e), details: '' }, notes: [] });
      }
    }
    return () => { clearTimeout(debounce); clearTimeout(busyTimer); ctrl.abort(); };
  }, [effectiveInput, recipe, viewMode, graphShape.linear, inputModeTouched, runVariables, allowLargeNow, runNonce]); // runNonce: Ctrl/Cmd+Enter re-runs (shell)

  // Keep the recipe structure (never input, never secret values) across a
  // reload; a share link carries it in the URL hash, only on request.
  const restoredRef = useRef(false);
  useEffect(() => {
    if (restoredRef.current) return;
    restoredRef.current = true;
    try {
      const m = /[#&]recipe=([A-Za-z0-9_-]+)/.exec(window.location.hash || '');
      let steps = null;
      let linkToFill = [];
      if (m) {
        const b64 = m[1].replace(/-/g, '+').replace(/_/g, '/');
        steps = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0))));
        // { steps, variables } (links with variables) or a bare steps array.
        if (steps && !Array.isArray(steps) && Array.isArray(steps.steps)) {
          const lv = Array.isArray(steps.variables) ? steps.variables : [];
          steps = steps.steps;
          if (lv.length) { const toFill = mergeVars(lv); if (toFill.length) linkToFill = toFill; }
        }
      } else {
        const saved = sessionStorage.getItem('cipher.recipe');
        if (saved) steps = JSON.parse(saved);
      }
      if (Array.isArray(steps) && steps.length && recipe.length === 0) {
        // links and saved state carry ids only: show each step under its name
        const named = (list) => list.map((st) => (!st || typeof st !== 'object' ? st
          : Array.isArray(st.steps) ? { ...st, steps: named(st.steps) }
          : st.name ? st : { ...st, ...(getCatalogOp(st.id) ? { name: getCatalogOp(st.id).name, type: getCatalogOp(st.id).type } : {}) }));
        steps = named(steps);
        setRecipe(steps);
        // a share link never carries secrets: list the fields to fill in
        const missing = m ? emptySecretFields(steps) : [];
        if (linkToFill.length) missing.push(...linkToFill.map((n) => ({ label: `$${n}`, variable: true })));
        if (missing.length) setNotice(`${missing.length} secret value${missing.length === 1 ? ' was' : 's were'} not included: ${missing.slice(0, 6).map((f) => (f.variable ? `variable ${f.label}` : `${f.label} (step ${f.path})`)).join(', ')}${missing.length > 6 ? ', ...' : ''} - fill them in`);
      }
    } catch { /* ignore unreadable saved state */ }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!restoredRef.current) return;
    try { sessionStorage.setItem('cipher.recipe', JSON.stringify(stripSecretsFromSteps(recipe), dropBytesReplacer)); } catch { /* storage unavailable */ }
  }, [recipe]);
  // A run error that offers a fix (e.g. "Use the first 128 MB" on a
  // decompression bomb): set that parameter on the failed step.
  const applyErrorFix = (fix, path) => {
    // "Continue" on a soft limit (memory estimate, 30 MP image, bomb ratio):
    // run this recipe on this input again without those warnings.
    if (fix && fix.action === 'continue') { setAllowLargeKey({ recipe, input: effectiveInput }); return; }
    if (!fix || !Array.isArray(path) || !path.length) return;
    const setAt = (steps, [i, ...rest]) => steps.map((s, k) => {
      if (k !== i) return s;
      if (rest.length) return { ...s, steps: setAt(Array.isArray(s.steps) ? s.steps : [], rest) };
      return { ...s, params: { ...(s.params || {}), [fix.param]: fix.value } };
    });
    setRecipe((r) => setAt(r, path));
  };
  const shareLink = async () => {
    // asks with / without secrets (default without) and shows what the link carries
    const choice = await confirmShareLink(recipe);
    if (!choice) { setNotice('Link not copied'); return; }
    const linkSteps = choice.withSecrets ? recipe : stripSecretsFromSteps(recipe);
    // Locked variables are left out ("to fill in" on open); computed ones never travel.
    const shareVars = persistableVars(panelVarsRef.current, { stripLocked: true }).filter((v) => !v.file).map(({ id, ...v }) => v);
    const json = JSON.stringify(shareVars.length ? { steps: linkSteps, variables: shareVars } : linkSteps, dropBytesReplacer); // attached files stay local
    const bytes = new TextEncoder().encode(json);
    let bin = ''; for (const x of bytes) bin += String.fromCharCode(x);
    const b64 = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const url = `${window.location.origin}${window.location.pathname}${window.location.search}#recipe=${b64}`;
    try { await navigator.clipboard.writeText(url); setNotice(choice.withSecrets ? 'Link copied (recipe with its secret values - no input)' : 'Link copied (recipe only - no input, no secret values)'); } catch { setNotice(url); }
  };

  // Graph result (reported by CircuitCanvas): failing nodes, an unconnected or
  // secret-fed output. Read-only Linear of a branched graph shows exactly the
  // value the graph computed.
  const usesGraphResult = viewMode === 'graph' || linearLocked;
  const gr = usesGraphResult ? graphResult : null;
  const graphError = gr && gr.errors && gr.errors.length
    ? { path: [], opName: `Node ${gr.errors[0].node}`, message: gr.errors.length > 1 ? `${gr.errors[0].message} (+${gr.errors.length - 1} more failing node${gr.errors.length > 2 ? 's' : ''})` : gr.errors[0].message, details: gr.errors.map((e) => `${e.node}: ${e.message}`).join('\n') }
    : null;
  // Nothing computed is hidden: the Output always shows the result.
  const graphNotice = !gr ? '' : gr.connected === false && recipe.length ? 'Output is not connected' : '';
  // An empty graph (no steps, Output not wired yet) passes the input through, as Linear does.
  const shownOutput = usesGraphResult && gr
    ? (gr.connected === false && recipe.length === 0 ? effectiveInput : gr.output)
    : output;

  // Graph view, narrow or short screens: the Input / Output strip collapses to
  // a one-line summary so the canvas keeps its height (choice remembered).
  const [graphIoOpen, setGraphIoOpen] = useState(() => {
    try { const v = localStorage.getItem('cipher-graph-io-open'); if (v === '1' || v === '0') return v === '1'; } catch { /* ignore */ }
    return typeof window !== 'undefined' ? (window.innerWidth >= 1300 && window.innerHeight >= 800) : true;
  });
  const toggleGraphIo = () => setGraphIoOpen((o) => { try { localStorage.setItem('cipher-graph-io-open', o ? '0' : '1'); } catch { /* ignore */ } return !o; });
  const sizeOf = (v) => (v && v.bytes ? `${v.bytes.length.toLocaleString('en-US')} bytes` : `${String(v || '').length.toLocaleString('en-US')} chars`);
  const graphIoSummary = `Input ${sizeOf(input)} - Output ${sizeOf(shownOutput)}${graphError ? ` - ${graphError.opName} failed` : graphNotice ? ` - ${graphNotice.split(' - ')[0]}` : ''}`;

  const cancelRun = () => { if (runAbortRef.current) runAbortRef.current.abort(); };
  const recipePlan = useMemo(() => analyseRecipe(recipe, effectiveInput), [recipe, effectiveInput]);
  const costNotes = useMemo(() => estimateRecipeCost(recipe), [recipe]);

  const addToRecipe = (operation) => {
    // Every declared parameter starts at its declared default (one source of
    // truth: paramSchema.js), so the field, the recipe JSON and the run agree.
    const step = { id: operation.id, name: operation.name, type: operation.type, params: defaultParamsFor(operation) };
    // A Loop / ForEach that is the last block takes new steps INSIDE it (the
    // loop card has "Add next steps after this loop" to close it).
    setRecipe(appendIntoOpenLoop(recipe, step));
  };

  // Identify chip (Input panel): one click applies the suggested next step.
  const onIdentifySuggest = (next) => {
    if (!next) return;
    const stepOf = (id, params) => {
      const op = getCatalogOp(id);
      return op ? { id: op.id, name: op.name, type: op.type, params: { ...defaultParamsFor(op), ...(params || {}) } } : null;
    };
    const FORMAT_MODE = { text: 'text', hex: 'hex', base64: 'base64' };
    if (next.kind === 'op') {
      const st = stepOf(next.id, next.params);
      if (!st) { setNotice(`Unknown operation "${next.id}"`); return; }
      const f = String(next.inputFormat || '').toLowerCase();
      if (typeof input === 'string') {
        if (FORMAT_MODE[f]) setInputMode(FORMAT_MODE[f]);
        // Identify looked at the typed text: a suggestion with no format of its own runs on that
        // text, so a Hex / Base64 mode left over from earlier must not re-read it as bytes.
        else if (inputMode !== 'text') { setInputModeRaw('text'); setInputModeTouched(false); }
      }
      setRecipe(appendIntoOpenLoop(recipe, st));
    } else if (next.kind === 'recipe') {
      const steps = (next.ops || []).map((o) => (typeof o === 'string' ? stepOf(o) : stepOf(o.id, o.params))).filter(Boolean);
      if (typeof input === 'string' && inputMode !== 'text') { setInputModeRaw('text'); setInputModeTouched(false); }
      let r = recipe;
      for (const st of steps) r = appendIntoOpenLoop(r, st);
      setRecipe(r);
    } else if (next.kind === 'view') {
      const tab = { substitution: 'substitution', binary: 'binary', structured: 'structured' }[next.id];
      if (!tab) return;
      const value = typeof input === 'string' ? input : effectiveInput; // what Identify looked at
      if (tab === 'structured') {
        setDataIncoming({ ...toSendValue(value, { source: 'workbench', label: 'Identify' }), viewer: next.viewer || null, at: Date.now() });
      } else if (tab === 'binary') {
        setFilesHandoff({ file: sendFile(toSendValue(value, { source: 'workbench' })), at: Date.now() });
      } else {
        // Substitution takes the current input as its ciphertext (Send to bus, text only)
        try { sendTo('substitution', value, { source: 'workbench', label: 'Identify' }); return; } catch (e) { setNotice(e.message); }
      }
      setActiveTab(tab);
    }
  };

  const clearInput = () => {
    setInput('');
    setInputFileInfo(null);
    setNotice('');
  };

  // Header mode switch: Linear / Graph live in the encoder; selecting either
  // from the Substitution Solver returns to the encoder in that mode.
  const selectMode = (mode) => {
    if (activeTab !== 'encoder') {
      setActiveTab('encoder');
      setViewMode(mode);
      return;
    }
    if (mode === viewMode) return;
    // Carry the recipe across modes: the linear recipe and the graph are two
    // views of the same sequence, kept in sync (loops are unrolled in graph).
    setViewMode(mode);
  };

  // Load a preset / saved recipe into the editor. Updating `recipe` drives the
  // linear view, the graph (CircuitCanvas rebuilds from the recipe prop) and the
  // code panel (which previews the recipe) in one shot. A preset may also carry
  // a sample `input` to pre-fill, so it runs immediately.
  const loadRecipeIntoEditor = (steps, sample) => {
    setInputModeRaw('text');
    // Loading replaces the whole recipe, and with it any graph-only extras.
    dropGraphExtras();
    setRecipe(Array.isArray(steps) ? steps : []);
    if (sample !== undefined) {
      setInput(sample);
      setInputFileInfo(null);
    }
    setNotice('');
  };

  // Shared file reader for upload and drag-drop. No hard size cap; large
  // files are allowed with a non-blocking advisory for very large ones.
  const readInputFile = (file) => {
    if (!file) return;
    setInputFileInfo({ name: file.name, size: file.size, type: file.type || 'unknown' });
    setNotice(file.size > LARGE_FILE_WARN ? `Large file (${Math.round(file.size / 1024 / 1024).toLocaleString('en-US')} MB) loaded. Processing may be slow.` : '');
    // Text files stay text; anything else (executables, archives, images,
    // audio, ...) becomes a bytes value so every operation sees the real bytes.
    readFileAsInput(file).then(setInput).catch(() => setNotice('Failed to read file'));
  };

  // Mark the failing step's card in the recipe (cards carry data-steppath).
  const failedPath = runInfo && runInfo.error && runInfo.error.path && runInfo.error.path.length ? runInfo.error.path.join('-') : null;
  const checkPaths = runInfo && runInfo.notes ? runInfo.notes.filter((n) => /^check failed/.test(n.text) && n.path && n.path.length).map((n) => n.path.join('-')) : [];

  // ---- shell: views stay mounted, URL + Back follow, Send to, shortcuts -------
  // Every visited view stays mounted (hidden when inactive) so switching never
  // loses work; views load on their first visit.
  const [visited, setVisited] = useState(() => new Set([activeTab]));
  useEffect(() => { setVisited((v) => (v.has(activeTab) ? v : new Set([...v, activeTab]))); }, [activeTab]);
  const isOn = (tab) => activeTab === tab;
  const seen = (tab) => activeTab === tab || visited.has(tab);
  // ?view= follows every switch (pushState); Back / Forward switch views.
  const viewHistoryRef = useRef(null);
  const firstUrlSync = useRef(true);
  useEffect(() => {
    const h = createViewHistory(window, (v) => { setActiveTab(v.tab); if (v.mode) setViewMode(v.mode); });
    viewHistoryRef.current = h;
    return () => { h.dispose(); viewHistoryRef.current = null; };
  }, []);
  useEffect(() => {
    const h = viewHistoryRef.current;
    if (!h) return;
    if (firstUrlSync.current) { firstUrlSync.current = false; h.replace(activeTab, viewMode); } else h.push(activeTab, viewMode);
  }, [activeTab, viewMode]);
  // Send to bus: the target view becomes active and receives the value.
  const [dataIncoming, setDataIncoming] = useState(null);
  const [stegoIncoming, setStegoIncoming] = useState(null);
  const [substIncoming, setSubstIncoming] = useState(null); // { text, at }
  const shellRef = useRef({});
  shellRef.current = { readInputFile };
  useEffect(() => onSend((msg) => {
    if (msg.target === 'workbench') {
      setInputModeRaw('text');
      if (msg.kind === 'text') { setInput(msg.text); setInputFileInfo(null); setNotice(''); }
      else shellRef.current.readInputFile(sendFile(msg));
      setActiveTab('encoder');
    } else if (msg.target === 'files') {
      setFilesHandoff({ file: sendFile(msg), at: msg.at });
      setActiveTab('binary');
    } else if (msg.target === 'data') {
      setDataIncoming(msg);
      setActiveTab('structured');
    } else if (msg.target === 'steganography') {
      setStegoIncoming({ ...msg, file: sendFile(msg) });
      setActiveTab('steganography');
    } else if (msg.target === 'substitution') {
      setSubstIncoming({ text: msg.text, name: msg.name, at: msg.at });
      setActiveTab('substitution');
    }
    consumed(msg);
  }), []);
  // Workbench registers its search (operation search) and primary action (re-run).
  useEffect(() => registerView('workbench', {
    search: () => { const el = document.querySelector('#view-workbench .search-box'); if (el) { el.focus(); return true; } return false; },
    run: () => {
      if (viewModeRef.current === 'linear') { setRunNonce((n) => n + 1); return true; }
      // Graph: run the whole graph now.
      return !!(graphApiRef.current && graphApiRef.current.run && graphApiRef.current.run() !== false);
    },
    runLabel: 'Run the recipe again',
    shortcuts: [{ keys: 'Ctrl+Z', label: 'Undo recipe change' }, { keys: 'Ctrl+Shift+Z', label: 'Redo' }],
  }), []);
  const viewModeRef = useRef(viewMode);
  viewModeRef.current = viewMode;
  // Global keys: / search, Ctrl/Cmd+Enter primary action, ? shortcut list.
  const [keysOpen, setKeysOpen] = useState(false);
  const activePane = () => document.getElementById(`view-${SHELL_VIEW_ID[activeTabRef.current]}`);
  const activeTabRef = useRef(activeTab);
  activeTabRef.current = activeTab;
  useEffect(() => {
    const visible = (el) => !!el && !el.disabled && el.getClientRects().length > 0;
    const onKey = (e) => {
      const act = classifyKey(e);
      if (!act) return;
      const id = SHELL_VIEW_ID[activeTabRef.current];
      const entry = viewEntry(id);
      const pane = activePane();
      if (act === 'help') { e.preventDefault(); setKeysOpen(true); return; }
      if (act === 'escape') { return; } // menus and dialogs close themselves
      if (act === 'search') {
        if (entry.search && entry.search() !== false) { e.preventDefault(); return; }
        const el = pane && [...pane.querySelectorAll('input[type="search"], input[aria-label*="earch" i], input[placeholder*="earch" i]')].find(visible);
        if (el) { e.preventDefault(); el.focus(); }
        return;
      }
      if (act === 'run') {
        if (entry.run && entry.run() !== false) { e.preventDefault(); return; }
        const btn = pane && ([...pane.querySelectorAll('[data-primary-action]')].find(visible)
          || [...pane.querySelectorAll('button')].find((b) => visible(b) && PRIMARY_ACTION_RE.test((b.textContent || '').trim())));
        if (btn) { e.preventDefault(); btn.click(); }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  // Run results go to the aria-live region.
  useEffect(() => {
    if (activeTabRef.current !== 'encoder' || !runInfo) return;
    if (runInfo.cancelled) announce('Run canceled');
    else if (runInfo.error) announce(`Run failed${runInfo.error.opName ? ` at ${runInfo.error.opName}` : ''}: ${runInfo.error.message || ''}`);
    else if (runInfo.ok) announce(`Run finished: output ${sizeOf(output)}`);
  }, [runInfo]); // eslint-disable-line react-hooks/exhaustive-deps
  const skipToMain = (e) => {
    e.preventDefault(); // keep the URL hash (#recipe= share links)
    const pane = activePane();
    if (!pane) return;
    const target = pane.querySelector('[data-main-region]') || pane;
    if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
    target.focus();
  };
  const goTab = (tab) => setActiveTab(tab);
  // Phones: the header row of views scrolls sideways - keep the current view's button in sight.
  useEffect(() => {
    const el = document.querySelector('.header-right [aria-current="page"]');
    if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest', inline: 'center' });
  }, [activeTab, viewMode]);
  // Phones (<= 760 px, see mobile.css): the workbench is one page in working order (Input, steps,
  // Output); the operation list is a full-screen picker opened from the bottom bar.
  const [opsOpen, setOpsOpen] = useState(false);
  useEffect(() => {
    if (!opsOpen) return undefined;
    const box = document.querySelector('.view-pane-workbench > .sidebar .search-box');
    if (box) box.focus();
    const onKey = (e) => { if (e.key === 'Escape') setOpsOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [opsOpen]);
  const [moreOpen, setMoreOpen] = useState(false); // phones: recipe library, code and variables in a full-screen sheet
  const copyOutputMobile = () => { const btn = document.querySelector('.view-pane-workbench [data-copy-output]'); if (btn) btn.click(); };
  const paneProps = (tab) => ({
    id: `view-${SHELL_VIEW_ID[tab]}`,
    className: `view-pane view-pane-${SHELL_VIEW_ID[tab]}`,
    'data-view-pane': SHELL_VIEW_ID[tab],
    hidden: !isOn(tab),
    inert: isOn(tab) ? undefined : '',
    tabIndex: -1,
    'aria-label': viewName(tab, viewMode),
  });
  const viewCtx = useMemo(() => Object.fromEntries(Object.keys(SHELL_VIEW_ID).map((tab) => [tab, { id: SHELL_VIEW_ID[tab], tab, active: activeTab === tab }])), [activeTab]);

  return (
    <div className="app">
      <a href="#cipher-main" className="skip-link" onClick={skipToMain}>Skip to main content</a>
      <div id="cipher-live" className="sr-only" aria-live="polite" role="status" />
      <ShortcutsOverlay open={keysOpen} onClose={() => setKeysOpen(false)} viewId={SHELL_VIEW_ID[activeTab]} viewName={viewName(activeTab, viewMode)} />
      <header className="header">
        <div className="header-left">
          <a
            href="https://www.baysec.eu"
            target="_blank"
            rel="noopener noreferrer"
            title="Visit Baysec"
          >
            <img src={HEADER_LOGO} alt="Baysec" className="header-logo" />
          </a>
          <div className="header-text">
            <span className="cipher-service">Cipher</span>
            <span className="version">{__APP_VERSION__}</span>
          </div>
          <a
            className="header-help"
            href={HANDBOOK_URL}
            target="_blank"
            rel="noopener noreferrer"
            title="Cipher handbook: every view and function, with labs"
            aria-label="Open the Cipher handbook"
          >
            <HelpCircle size={16} aria-hidden="true" />
          </a>
        </div>

        <nav className="header-right" aria-label="Views">
          <div className={`nav-group ${activeTab === 'encoder' ? 'is-current' : ''}`} role="group" aria-labelledby="nav-workbench-label">
            <span className="nav-group-label" id="nav-workbench-label">Workbench</span>
            <div className="mode-switch">
              <button
                type="button"
                className={`mode-switch-btn ${activeTab === 'encoder' && viewMode === 'linear' ? 'active' : ''}`}
                onClick={() => selectMode('linear')}
                aria-current={activeTab === 'encoder' && viewMode === 'linear' ? 'page' : undefined}
                title="Workbench: linear recipe"
              >
                <List size={14} aria-hidden="true" />
                Linear
              </button>
              <button
                type="button"
                className={`mode-switch-btn ${activeTab === 'encoder' && viewMode === 'graph' ? 'active' : ''}`}
                onClick={() => selectMode('graph')}
                aria-current={activeTab === 'encoder' && viewMode === 'graph' ? 'page' : undefined}
                title="Workbench: graph editor"
              >
                <GitBranch size={14} aria-hidden="true" />
                Graph
              </button>
            </div>
          </div>
          {[
            ['substitution', KeyRound, 'Substitution', 'Substitution cipher solver'],
            ['steganography', EyeOff, 'Steganography', 'Hide and extract data in images, audio and any file'],
            ['binary', FileSearch, 'Files', 'Analyze any file: executables, documents, archives, scripts, images'],
            ['structured', Braces, 'Data', 'Structured data viewer: JSON, XML, JWT, certificates, HTTP, cookies and more'],
          ].map(([tab, Icon, label, title]) => (
            <button
              key={tab}
              type="button"
              className={`secondary-nav-btn ${activeTab === tab ? 'active' : ''}`}
              onClick={() => goTab(tab)}
              aria-current={activeTab === tab ? 'page' : undefined}
              title={title}
            >
              <Icon size={14} aria-hidden="true" />
              {label}
            </button>
          ))}
        </nav>
      </header>

      <VariablesContext.Provider value={variablesCtx}><main id="cipher-main" className="main-content" tabIndex={-1}>
        <ViewContext.Provider value={viewCtx.encoder}><div {...paneProps('encoder')} data-mops={opsOpen ? 'open' : undefined} data-mmore={moreOpen ? 'open' : undefined}>
        <h1 className="sr-only">{viewName('encoder', viewMode)}</h1>
        {seen('encoder') && (
          <>
            <div className="sidebar" style={{ width: `${sidebarWidth}px` }}>
              <div className="mobile-sheet-head">
                <span>Add operation</span>
                <button type="button" className="recipe-button" onClick={() => setOpsOpen(false)}>Close</button>
              </div>
              <OperationSidebar
                operations={operations}
                viewMode={viewMode}
                onAdd={(op) => {
                  if (viewMode === 'graph') { if (graphApiRef.current) graphApiRef.current.addOperation(op); }
                  else addToRecipe(op);
                  setOpsOpen(false);
                }}
              />
            </div>

            <div
              className="sidebar-resizer"
              onMouseDown={startSidebarResize}
              role="separator"
              aria-orientation="vertical"
              title="Drag to resize"
            />

            <div className={`content pio-layout ${viewMode === 'graph' ? 'pio-graph' : 'pio-split'}`}>
              <div className="pio-main">
              <div className="mobile-sheet-head">
                <span>Recipes, code and variables</span>
                <button type="button" className="recipe-button" onClick={() => setMoreOpen(false)}>Close</button>
              </div>
              {viewMode !== 'graph' && renderVariablesPanel('sticky')}
              {checkPaths.length > 0 && viewMode !== 'graph' && (
                <style>{checkPaths.map((pth) => `.recipe-wrap .recipe-item[data-steppath="${pth}"] > .recipe-step { outline: 1px solid var(--orange); outline-offset: -1px; }`).join('\n')}</style>
              )}
              {failedPath && viewMode !== 'graph' && (
                <style>{`.recipe-wrap .recipe-item[data-steppath="${failedPath}"] > .recipe-step, .recipe-wrap .recipe-item[data-steppath="${failedPath}"] > .recipe-loop { outline: 1px solid var(--danger); outline-offset: -1px; }`}</style>
              )}
              {viewMode === 'graph' ? ( /* stays mounted while another view is shown: its keys go through useActiveKeydown */
                <Suspense fallback={<div className="view-loading">Loading</div>}>
                <CircuitCanvas
                  operations={operations}
                  recipe={recipe}
                  onUpdateRecipe={setRecipe}
                  input={effectiveInput}
                  output={output}
                  onInputChange={setInput}
                  onOutputChange={setOutput}
                  onExecute={chainOperations}
                  apiRef={graphApiRef}
                  store={graphStoreRef}
                  onShapeChange={setGraphShape}
                  onGraphResult={setGraphResult}
                  runVariables={runVariables}
                  toolbarExtra={renderVariablesPanel('bar')}
                  panelVars={panelVars}
                  onPanelVarsChange={setPanelVars}
                  onRenameVariable={(from, to) => renameVariable(from, to, { fromGraph: true })}
                  onVariableUsage={setGraphUsage}
                  inspectorSlot={inspectorSlot}
                />
                </Suspense>
              ) : (
                <>
                  {linearLocked && (
                    <div className="graph-lock-banner" role="status">
                      <span>This graph has {graphShape.reason} - edit it in Graph.</span>
                      <button className="recipe-button" onClick={() => selectMode('graph')}>Open Graph</button>
                      <button className="recipe-button" onClick={dropGraphExtras} title={`Drop ${graphShape.extra} graph-only node(s) and edit the main chain here`}>Use main chain only</button>
                    </div>
                  )}
                  <div
                    ref={recipeWrapRef}
                    className={`recipe-wrap${linearLocked ? ' is-readonly' : ''}`}
                    style={recipeHeight ? { maxHeight: `${recipeHeight}px` } : undefined}
                    inert={linearLocked ? '' : undefined}
                    onClick={(e) => {
                      // Keep an expanded / edited step card fully in view in the step list.
                      const item = e.target.closest && e.target.closest('.recipe-item');
                      if (item) requestAnimationFrame(() => item.scrollIntoView({ block: 'nearest' }));
                    }}
                    onFocus={(e) => {
                      // Keyboard focus only: scrolling on a mouse-down focus moves the
                      // card under the pointer and the click is lost.
                      let kbd = true;
                      try { kbd = e.target.matches(':focus-visible'); } catch { kbd = true; }
                      if (!kbd) return;
                      const item = e.target.closest && e.target.closest('.recipe-item');
                      if (item) item.scrollIntoView({ block: 'nearest' });
                    }}
                  >
                    <Recipe
                      recipe={recipe}
                      onUpdateRecipe={setRecipe}
                      history={recipeHistory}
                    />
                  </div>
                  <div
                    className="v-resizer recipe-resizer"
                    onMouseDown={(e) => makeVResize(recipeWrapRef.current ? recipeWrapRef.current.getBoundingClientRect().height : 300, setRecipeHeight, 140, 2000)(e)}
                    role="separator"
                    aria-orientation="horizontal"
                    title="Drag to resize the recipe"
                  />
                </>
              )}

              <RecipeLibrary recipe={recipe} onLoad={(...args) => { setMoreOpen(false); return loadRecipeIntoEditor(...args); }} getGraph={graphShape.linear ? null : getGraphForSave} onLoadGraph={loadGraphFromLibrary} />

              <RecipeCodePanel recipe={recipe} onApply={setRecipe} readOnly={viewMode !== 'graph' && linearLocked} />


              </div>

              <div className={`pio-io-col${viewMode === 'graph' && !graphIoOpen ? ' is-collapsed' : ''}`}>
              {viewMode === 'graph' && <div className="graph-inspector-slot" ref={setInspectorSlot} />}
              {viewMode === 'graph' && renderVariablesPanel('dock')}
              {viewMode === 'graph' && (
                <button type="button" className="graph-io-summary" onClick={toggleGraphIo} aria-expanded={graphIoOpen} title={graphIoOpen ? 'Collapse Input / Output' : 'Show Input / Output'}>
                  <span className="graph-io-chevron" aria-hidden="true">{graphIoOpen ? '\u25BE' : '\u25B4'}</span>
                  <span className="graph-io-text">{graphIoSummary}</span>
                </button>
              )}
              <RunStatus
                plan={viewMode === 'graph' ? null : recipePlan}
                busy={busy}
                progress={progress}
                stillRunning={stillRunning}
                onCancel={cancelRun}
                error={viewMode === 'graph' ? graphError : runInfo && runInfo.error}
                notes={viewMode === 'graph' ? null : runInfo && runInfo.notes}
                cancelled={viewMode !== 'graph' && !!(runInfo && runInfo.cancelled)}
                notice={notice || graphNotice || (viewMode !== 'graph' && costNotes.length ? `${costNotes.join('; ')} - it runs in the background and can be canceled` : '') || (viewMode !== 'graph' && linearLocked ? 'Output is the Graph result (branched graph - run and edit it in Graph)' : '')}
                onShare={viewMode !== 'graph' && recipe.length ? shareLink : null}
                onLocate={viewMode === 'graph' && gr && gr.errors && gr.errors.length ? () => { if (graphApiRef.current && graphApiRef.current.showNode) graphApiRef.current.showNode(gr.errors[0].id); } : null}
                onFix={viewMode !== 'graph' ? applyErrorFix : null}
              />
              <div className="io-panel">
                <InputPanel
                  value={input}
                  fileInfo={inputFileInfo}
                  onChange={(v) => {
                    // Above 1 MB typed / pasted text is held as a text file (bytes): no
                    // per-keystroke work on the giant string, the box shows a preview.
                    if (typeof v === 'string' && v.length > BIG_TEXT_INPUT) {
                      setInput(makeBytesValue(new TextEncoder().encode(v), { text: true, name: 'pasted text', mime: 'text/plain' }));
                      setInputFileInfo({ name: `pasted text (${v.length.toLocaleString('en-US')} characters)` });
                    } else { setInput(v); setInputFileInfo(null); }
                  }}
                  onFile={readInputFile}
                  onClear={clearInput}
                  mode={inputMode}
                  onModeChange={setInputMode}
                  modeError={runInputValid ? '' : runInput.invalid}
                  readAsHex={viewMode !== 'graph' && !!(runInfo && runInfo.notes && runInfo.notes.some((n) => n.text === READ_AS_HEX_NOTE))}
                  onIdentifySuggest={viewMode !== 'graph' && !linearLocked ? onIdentifySuggest : null}
                />
                <OutputPanel
                  value={shownOutput}
                  stale={viewMode === 'graph' || linearLocked ? '' : (busy ? 'Running' : (!resultFor || resultFor.recipe !== recipe || resultFor.input !== effectiveInput || resultFor.variables !== runVariables) ? 'Out of date' : '')}
                  failed={viewMode !== 'graph' && !!(runInfo && runInfo.error)}
                  lastGood={runInfo && runInfo.lastGood}
                  checkFailed={viewMode !== 'graph' && !!(runInfo && runInfo.ok && runInfo.notes && runInfo.notes.some((n) => /^check failed/.test(n.text)))}
                />
              </div>
              </div>
            </div>
            <div className="mobile-bar">
              <button type="button" className="mobile-bar-btn primary" onClick={() => setOpsOpen(true)}><Plus size={16} aria-hidden="true" /> Add operation</button>
              <button type="button" className="mobile-bar-btn" onClick={() => setMoreOpen(true)}><Library size={15} aria-hidden="true" /> Recipes</button>
              <button type="button" className="mobile-bar-btn" onClick={copyOutputMobile} disabled={!shownOutput || (typeof shownOutput === 'string' && !shownOutput.length)}><Copy size={15} aria-hidden="true" /> Copy result</button>
            </div>
          </>
        )}
        </div></ViewContext.Provider>
        {/* Other views: mounted on first visit, then kept (hidden + inert while inactive). `incoming` = Send to value. */}
        <ViewContext.Provider value={viewCtx.steganography}><div {...paneProps('steganography')}>
          <h1 className="sr-only">Steganography</h1>
          {seen('steganography') && (
            <div className="steganography-content">
              <Suspense fallback={<div className="view-loading">Loading</div>}><MediaSteganography incoming={stegoIncoming} onOpenInFiles={(f) => { setFilesHandoff({ file: f, at: Date.now() }); setActiveTab('binary'); }} /></Suspense>
            </div>
          )}
        </div></ViewContext.Provider>
        <ViewContext.Provider value={viewCtx.structured}><div {...paneProps('structured')}>
          {seen('structured') && (
            <div className="structured-content">
              <Suspense fallback={<div className="view-loading">Loading</div>}><StructuredViewer incoming={dataIncoming} /></Suspense>
            </div>
          )}
        </div></ViewContext.Provider>
        <ViewContext.Provider value={viewCtx.binary}><div {...paneProps('binary')}>
          <h1 className="sr-only">Files</h1>
          {seen('binary') && (
            <div className="binary-content">
              <Suspense fallback={<div className="view-loading">Loading</div>}><BinaryAnalysis initialFile={filesHandoff} /></Suspense>
            </div>
          )}
        </div></ViewContext.Provider>
        <ViewContext.Provider value={viewCtx.substitution}><div {...paneProps('substitution')}>
          <h1 className="sr-only">Substitution</h1>
          {seen('substitution') && (
            <div className="substitution-content">
              <Suspense fallback={<div className="view-loading">Loading</div>}><SubstitutionSolver incoming={substIncoming} /></Suspense>
            </div>
          )}
        </div></ViewContext.Provider>
      </main></VariablesContext.Provider>
    </div>
  );
}

export default App;