import React, { useState, useRef, useCallback, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import GraphInspector, { OpPicker } from './GraphInspector.jsx';
import { POPULAR_OPS } from '../lib/opSearch.js';
import { useActiveKeydown, SendToMenu } from './shared/index.js';
import { Plus, Settings, X, Play, Square, Download, Upload, Save, Variable, Database, Undo2, Redo2, LayoutGrid, Maximize2, Repeat, Rows, Link2, Info, RotateCcw, Minus, Home, LocateFixed } from 'lucide-react';
import { applyStep, runRecipeValue, runStepWithVariables, VariableManager } from '../lib/index.js';
import { isBytesValue, valuePreview } from '../lib/pipeline/pipeline.js';
import { executeGraph, serializeGraph, deserializeGraph, resultToString } from '../lib/circuit.js';
import { recipeToGraph, graphToRecipe } from '../lib/recipes.js';
import {
  replaceNodeOperation, duplicateNode, insertNodeOnWire, connectFromWire, primaryParams,
  isLoopNode, loopNodeSummary, makeLoopAwareApply, layoutNodes, columnsForWidth,
  findFreePosition, removeNodeReconnect, fitView, chainOrder, nodeWidth, bestColumns, estimateNodeHeight, analyzeGraphShape, nodesOverlap, uniqueSinkLabel, sinkLabelClash, planAdd, neighbourInDirection, historyCommit, historyUndo, historyRedo, makeGraphRunner, NODE_WIDTH, NODE_GAP_X, NODE_GAP_Y
} from '../lib/graphModel.js';
import './CircuitCanvas.css';
import './GraphLayout.css';
import ParamField from './ParamField.jsx';
import { defaultParamsFor, paramDef, secretMode, paramDefault, isRequiredParam } from '../lib/paramSchema.js';
import { findGraphSecrets, stripGraphSecrets, structuralNodes, structuralVariables, variableOrderEdges } from '../lib/graphSecrets.js';
import { askAboutSecrets } from './SecretsDialog.jsx';
import { VAR_NAME_RE, newVarId, nextVarName, variableUsage, renameInNodes, lockedWithValue, persistableVars, mergeVarLists } from '../lib/variablesModel.js';
import { StoreAsControl, InputFromControl } from './VariablesPanel.jsx';
import './notifications.css';

const HISTORY_LIMIT = 100;
// Below this zoom a compact node shows its title and status only (overview).
const OVERVIEW_ZOOM = 0.7;
// Parameters that are commonly fed by a wire (keys, IV / nonce, salt, AAD,
// tag): only these show a port by default; the rest via "+ ports".
function isCommonPort(opId, name) {
  if (!isFreeTextField(opId, name)) return false;
  if (secretMode(opId, name)) return true;
  return /(^|[a-z])(key|iv|nonce|salt|aad|tag|associated|secret)/i.test(name);
}
// Ops whose output is usually a key / key material (KDFs, keygen, ECDH ...).
const isKeyProducer = (node) => {
  const id = (node && node.operation && node.operation.id) || '';
  const cat = (node && node.operation && node.operation.category) || '';
  return cat === 'kdf' || cat === 'rng' || /keygen|derive|kdf|pbkdf2|hkdf|scrypt|argon2|key_from_password|_generate$|random_bytes|x25519|x448|ecdh|decapsulate|unwrap/.test(id);
};
// Free-text fields (not numbers, selects, booleans) can take a wire.
function isFreeTextField(opId, name) {
  const def = paramDef(opId, name) || {};
  return !(def.options || ['select', 'number', 'boolean'].includes(def.type));
}
// Variable name field on a Variable node: edits a draft, renames on Enter / blur.
const VarNameInput = ({ id, value, onCommit, disabled }) => {
  const [draft, setDraft] = useState(value);
  useEffect(() => { setDraft(value); }, [value]);
  const name = draft.trim().replace(/^\$/, '');
  const bad = !VAR_NAME_RE.test(name);
  const commitDraft = () => { if (!bad && name !== value.replace(/^\$/, '')) onCommit(name); else setDraft(value); };
  return (
    <input id={id} className={`pf-compact var-node-name${bad ? ' is-bad' : ''}`} value={draft} disabled={disabled} spellCheck={false}
      aria-label="Variable name (renames it everywhere)" title={bad ? 'letters, digits and _ only; not starting with a digit' : 'Enter renames the variable everywhere'}
      onClick={(e) => e.stopPropagation()} onMouseDown={(e) => e.stopPropagation()}
      onChange={(e) => setDraft(e.target.value)} onBlur={commitDraft}
      onKeyDown={(e) => { e.stopPropagation(); if (e.key === 'Enter') { e.preventDefault(); commitDraft(); } if (e.key === 'Escape') setDraft(value); }} />
  );
};
const isTextTarget = (el) => !!el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));

const CircuitCanvas = ({ operations, onExecute, input, output, onInputChange, onOutputChange, recipe, onUpdateRecipe, apiRef, store, onShapeChange, onGraphResult, runVariables = {}, toolbarExtra = null, onVariableUsage = null, panelVars = null, onPanelVarsChange = null, onRenameVariable = null, inspectorSlot = null }) => {
  const canvasRef = useRef(null);
  const [nodes, setNodes] = useState([]);
  const [connections, setConnections] = useState([]);
  const [dragState, setDragState] = useState({
    isDragging: false,
    nodeId: null,
    offset: { x: 0, y: 0 }
  });
  const [selectedNode, setSelectedNode] = useState(null);
  const selectedRef = useRef(null);
  selectedRef.current = selectedNode;
  const [connectionState, setConnectionState] = useState({
    isConnecting: false,
    fromNode: null,
    fromPort: null,
    mousePos: { x: 0, y: 0 }
  });
  const [panOffset, setPanOffset] = useState({ x: 0, y: 0 });
  const [zoom, setZoom] = useState(1);
  const [isPanning, setIsPanning] = useState(false);
  const [panStart, setPanStart] = useState({ x: 0, y: 0 });
  const [variableManager] = useState(() => new VariableManager());
  const [variables, setVariables] = useState(new Map());
  const [isExecuting, setIsExecuting] = useState(false);
  const [executionResults, setExecutionResults] = useState(new Map());
  const [executionErrors, setExecutionErrors] = useState(new Map());
  const [executionErrorsSafe, setExecutionErrorsSafe] = useState(new Map());
  const [executionSkipped, setExecutionSkipped] = useState(new Map()); // id -> failing upstream node name
  const [executionNeeds, setExecutionNeeds] = useState(new Map());     // id -> missing parameter label
  const runAbortRef = useRef(null);
  const runIdRef = useRef(0);
  const editedRef = useRef(new Set()); // nodes the user edited (ends the neutral "needs ..." state)
  const [outputSinks, setOutputSinks] = useState(new Map());
  const [expandedSink, setExpandedSink] = useState(null);
  const [wireChooser, setWireChooser] = useState(null); // { from, nodeId, ports, intoOutputId }
  // Per node: show every parameter port ("+ ports") / every option ("More options").
  const [allPorts, setAllPorts] = useState(() => new Set());
  const [allOptions, setAllOptions] = useState(() => new Set());
  const toggleIn = (setter, id) => setter((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  // Keyboard: roving focus between nodes, and the "Connect to..." dialog.
  const [focusId, setFocusId] = useState(null);
  const [connectFrom, setConnectFromState] = useState(null); // { nodeId, port }
  const [connectFilter, setConnectFilter] = useState('');
  const [connectAll, setConnectAll] = useState(false);
  const setConnectFrom = (v) => { setConnectFromState(v); if (!v) { setConnectFilter(''); setConnectAll(false); } };
  const nodeElRefs = useRef(new Map());
  // Node sizes change (previews, errors, options): a ResizeObserver flags it.
  const sizeDirtyRef = useRef(true);
  const measuredIdsRef = useRef('');
  const [, setSizeTick] = useState(0);
  const resizeObsRef = useRef(null);
  if (!resizeObsRef.current && typeof ResizeObserver !== 'undefined') {
    resizeObsRef.current = new ResizeObserver(() => { sizeDirtyRef.current = true; setSizeTick((t) => t + 1); });
  }
  useEffect(() => () => { if (resizeObsRef.current) resizeObsRef.current.disconnect(); }, []);
  const [graphNotice, setGraphNotice] = useState('');
  const isExecutingRef = useRef(false);
  const runVariablesRef = useRef(runVariables);
  runVariablesRef.current = runVariables;
  const panelVarsRef = useRef(panelVars || []);
  panelVarsRef.current = panelVars || [];
  // Tier II: compact nodes (expanded ones edit inline), selected wire,
  // add-at-cursor picker, wire under a dragged node (insert on wire).
  const [expandedNodes, setExpandedNodes] = useState(() => new Set());
  const [selectedWire, setSelectedWire] = useState(null);
  const [picker, setPicker] = useState(null); // { x, y, gx, gy, fromNode?, fromPort? }
  const [wireHover, setWireHover] = useState(null);
  // Narrow layout: the Inspector drawer opens on an explicit click / Enter only
  // (a node selected by adding it does not cover the canvas).
  const [inspectOpen, setInspectOpen] = useState(false);
  const wireHoverRef = useRef(null);
  const lastPointerRef = useRef(null);
  const [wideInspector, setWideInspector] = useState(() => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(min-width: 1300px)').matches : true));
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const mq = window.matchMedia('(min-width: 1300px)');
    const on = () => setWideInspector(mq.matches);
    mq.addEventListener ? mq.addEventListener('change', on) : mq.addListener(on);
    return () => { mq.removeEventListener ? mq.removeEventListener('change', on) : mq.removeListener(on); };
  }, []);
  // Space held = pan mode (like most node editors).
  const spaceRef = useRef(false);
  // Global keys only while the Workbench view is visible (the shell keeps it mounted).
  useActiveKeydown((e) => { if (e.code === 'Space' && !isTextTarget(e.target) && !(e.target.closest && e.target.closest('button, select, [role="listbox"]'))) { if (!spaceRef.current && canvasRef.current && canvasRef.current.matches(':hover')) { spaceRef.current = true; e.preventDefault(); } else if (spaceRef.current) e.preventDefault(); } });
  useActiveKeydown((e) => { if (e.code === 'Space') spaceRef.current = false; }, { type: 'keyup' });
  const dragStartSnapRef = useRef(null);
  const [toolbarNote, setToolbarNoteState] = useState('');
  const noteTimer = useRef(null);
  const setToolbarNote = (t) => { setToolbarNoteState(t); clearTimeout(noteTimer.current); noteTimer.current = setTimeout(() => setToolbarNoteState(''), 8000); };
  const zoomRef = useRef(1);
  const panRef = useRef({ x: 0, y: 0 });
  const sizesRef = useRef({}); // last measured node sizes (for wire endpoints)
  // Narrow layout: the drawer covers the right of the canvas - keep the
  // selected node visible to its left (pan only, never zoom).
  useEffect(() => {
    if (wideInspector || !inspectOpen || !selectedNode) return;
    const el = canvasRef.current; const n = nodesRef.current.find((x) => x.id === selectedNode);
    if (!el || !n) return;
    const drawerW = Math.min(380, el.clientWidth * 0.6) + 16;
    const z = zoomRef.current; const p = panRef.current;
    const w = ((sizesRef.current[n.id] && sizesRef.current[n.id].w) || NODE_WIDTH) * z;
    const left = n.position.x * z + p.x; const right = left + w;
    const limit = el.clientWidth - drawerW;
    if (right <= limit) return;
    const dx = Math.max(right - limit, 0);
    const nx = left - dx < 12 ? p.x - (left - 12) : p.x - dx;
    setPanOffset({ x: nx, y: p.y });
  }, [inspectOpen, selectedNode, wideInspector]); // eslint-disable-line react-hooks/exhaustive-deps

  // Operation lookup for recipe -> graph conversion.
  const opsMap = useRef(new Map());
  useEffect(() => {
    opsMap.current = new Map((operations || []).map(o => [o.id, o]));
  }, [operations]);

  // Two signatures keep the recipe (linear, loop-aware) and the graph in sync
  // without an update war. `sourceRecipeSig` is the exact recipe we last built
  // the graph FROM; `graphRecipeSig` is the FLAT recipe the current graph
  // represents (loops are unrolled in the graph). See the two effects below.
  const sourceRecipeSig = useRef(null);
  const graphRecipeSig = useRef(null);

  // recipe -> graph: rebuild the node chain when the recipe changes from the
  // outside (code panel edit, preset load, mode carry-over). An echo coming
  // back from our own graph -> recipe push is ignored. Loops (repeat, forEach,
  // nested) become one loop group node that runs the loop step unchanged.
  // `lockedRef`: the recipe could not be shown as a graph. The graph is then
  // read-only and NEVER writes back, so switching views can not wipe a recipe.
  const lockedRef = useRef(false);
  const [locked, setLocked] = useState(false);

  // --- Graph edit history (undo / redo) ------------------------------------
  const nodesRef = useRef(nodes);
  const connectionsRef = useRef(connections);
  nodesRef.current = nodes;
  zoomRef.current = zoom;
  panRef.current = panOffset;
  connectionsRef.current = connections;
  const pastRef = useRef([]);
  const futureRef = useRef([]);
  const lastCommitRef = useRef({ key: null, at: 0 });
  const [, setHistoryTick] = useState(0);
  // History keeps structure only: Input content and outputs are not held in
  // undo snapshots (they are recomputed from the current input).
  const snapshot = () => ({ nodes: nodesRef.current.map((n) => (n.value !== undefined ? (({ value, ...rest }) => rest)(n) : n)), connections: connectionsRef.current });
  // Record the current graph before a change. Successive changes with the same
  // `coalesceKey` within a second (typing in one field) form one undo step.
  const histObj = () => ({ past: pastRef.current, future: futureRef.current, last: lastCommitRef.current });
  const commit = useCallback((coalesceKey = null) => {
    if (historyCommit(histObj(), snapshot(), coalesceKey, Date.now(), HISTORY_LIMIT)) setHistoryTick((t) => t + 1);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const restore = (snap) => {
    setNodes(snap.nodes);
    setConnections(snap.connections);
    lastCommitRef.current = { key: null, at: 0 };
    setHistoryTick((t) => t + 1);
  };
  const undoGraph = useCallback(() => {
    if (lockedRef.current) return;
    const snap = historyUndo(histObj(), snapshot());
    if (snap) restore(snap);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const redoGraph = useCallback(() => {
    if (lockedRef.current) return;
    const snap = historyRedo(histObj(), snapshot());
    if (snap) restore(snap);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Columns that fit the canvas, for auto-layout of a rebuilt chain.
  const perRow = (ns = nodesRef.current, cs = connectionsRef.current, sizes = null) => {
    const el = canvasRef.current;
    if (!el) return 4;
    return bestColumns(ns, cs, el.clientWidth, el.clientHeight, sizes);
  };
  // While no edit happened since the graph was (re)built from the recipe, the
  // layout keeps re-flowing as node sizes settle (previews appear after the
  // first run). `autoFlowRef` holds the edit count at rebuild time.
  const autoFlowRef = useRef(null);
  const lastFlowSizesRef = useRef('');
  const autoFlowIdsRef = useRef('');
  const importCheckRef = useRef(null);

  // Rendered (unscaled) node heights, so layout and drop placement use the
  // real size of each node rather than an estimate.
  const measureHeights = () => {
    const out = {};
    const el = canvasRef.current;
    if (!el) return out;
    // Hidden view (another tab is shown): keep the last real sizes.
    if (!el.getClientRects().length) return sizesRef.current || out;
    const z = zoomRef.current || 1;
    el.querySelectorAll('.circuit-node[data-node-id]').forEach((d) => {
      const r = d.getBoundingClientRect();
      const rel = (dot) => { if (!dot) return null; const q = dot.getBoundingClientRect(); return (q.top + q.height / 2 - r.top) / z; };
      const params = {};
      d.querySelectorAll('.parameter-row').forEach((row) => {
        const port = row.querySelector('.parameter-port');
        const key = row.getAttribute('data-param');
        if (port && key) params[key] = rel(port);
      });
      out[d.getAttribute('data-node-id')] = {
        w: d.offsetWidth, h: d.offsetHeight,
        outY: rel(d.querySelector('.node-ports.outputs .port-dot')),
        inY: rel(d.querySelector('.node-ports.inputs .port-dot')),
        params,
      };
    });
    sizesRef.current = out;
    return out;
  };

  const fitToView = useCallback((list) => {
    const el = canvasRef.current;
    const ns = list || nodesRef.current;
    if (!el || !ns.length) return;
    // Never shrink below 80%: node text must stay readable; the canvas pans
    // (drag the background or scroll) when the graph is larger.
    const { zoom: z, pan } = fitView(ns, el.clientWidth, el.clientHeight, { heights: measureHeights(), minZoom: 0.8 });
    setZoom(z);
    setPanOffset(pan);
  }, []);

  const rebuildFromRecipe = useCallback((rcp, { record = false } = {}) => {
    try {
      const built = recipeToGraph(rcp || [], opsMap.current, { perRow: 4 });
      const n = built.nodes;
      // Empty graph: Input wired straight to Output (the input passes through).
      const c = (rcp || []).length ? built.connections : [{ id: 'conn-input-output', from: 'input', fromPort: 'output', to: 'output', toPort: 'input', kind: 'data' }];
      if (record) commit();
      setNodes(n);
      setConnections(c);
            sourceRecipeSig.current = JSON.stringify(rcp || []);
      graphRecipeSig.current = JSON.stringify(graphToRecipe(n, c));
      lockedRef.current = false;
      setLocked(false);
      setGraphNotice('');
      // Second pass once rendered: re-flow rows with measured heights, then fit.
      autoFlowRef.current = pastRef.current.length;
      autoFlowIdsRef.current = n.map((x) => x.id).join('|');
      lastFlowSizesRef.current = '';
    } catch (e) {
      sourceRecipeSig.current = JSON.stringify(rcp || []);
      lockedRef.current = true;
      setLocked(true);
      setGraphNotice(`Read-only: ${e.message}. The recipe is unchanged - edit it in Linear.`);
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const sig = JSON.stringify(recipe || []);
    // Returning from Linear with an unchanged recipe: restore the full graph
    // (branches, sinks, positions, history) instead of rebuilding the chain.
    if (sourceRecipeSig.current === null && store && store.current && store.current.recipeSig === sig) {
      const saved = store.current;
      setNodes(saved.nodes);
      setConnections(saved.connections);
      pastRef.current = saved.past || [];
      futureRef.current = saved.future || [];
      sourceRecipeSig.current = sig;
      graphRecipeSig.current = sig;
      setHistoryTick((t) => t + 1);
      if (saved.view) { setZoom(saved.view.zoom); setPanOffset(saved.view.pan); }
      return;
    }
    if (sig === sourceRecipeSig.current) return;      // already built from this
    if (sig === graphRecipeSig.current) {             // flat echo from graph->recipe
      sourceRecipeSig.current = sig;
      return;
    }
    rebuildFromRecipe(recipe);
  }, [recipe, rebuildFromRecipe]);

  // graph -> recipe: when the user edits the circuit (adds/connects/removes
  // nodes, changes params), reflect the main data path back into the recipe so
  // the code panel previews it. Debounced; node drags (position only) do not
  // change the linearised recipe and so never push.
  useEffect(() => {
    if (!onUpdateRecipe || lockedRef.current) return;
    const id = setTimeout(() => {
      if (lockedRef.current) return;
      const flat = graphToRecipe(nodes, connections);
      const sig = JSON.stringify(flat);
      if (sig === graphRecipeSig.current) return;
      graphRecipeSig.current = sig;
      sourceRecipeSig.current = sig;
      onUpdateRecipe(flat);
    }, 250);
    return () => clearTimeout(id);
  }, [nodes, connections, onUpdateRecipe]);

  // Report whether the graph can be shown as a linear recipe (App makes
  // Linear read-only otherwise) and keep the full model for the way back.
  const lastShapeRef = useRef('');
  useEffect(() => {
    if (!onShapeChange) return;
    const shape = analyzeGraphShape(nodes, connections);
    const key = `${shape.linear}|${shape.reason}|${shape.extra}`;
    if (key !== lastShapeRef.current) { lastShapeRef.current = key; onShapeChange(shape); }
  }, [nodes, connections, onShapeChange]);

  useEffect(() => () => {
    // Unmount (switch to Linear): flush a pending graph -> recipe push so the
    // recipe matches the graph, then keep the whole graph for the return.
    if (!store || lockedRef.current) return;
    const ns = nodesRef.current; const cs = connectionsRef.current;
    // Not built yet (e.g. React StrictMode's mount/unmount probe): nothing to
    // keep, and pushing an empty graph would wipe the recipe.
    if (!ns.some((n) => n.id === 'input')) return;
    const flat = graphToRecipe(ns, cs);
    const sig = JSON.stringify(flat);
    if (onUpdateRecipe && sig !== graphRecipeSig.current) onUpdateRecipe(flat);
    store.current = { nodes: ns.map((n) => (n.value !== undefined ? (({ value, ...rest }) => rest)(n) : n)), connections: cs, recipeSig: sig, past: pastRef.current, future: futureRef.current, view: { zoom: zoomRef.current, pan: panRef.current } };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Subscribe to variable changes
  useEffect(() => {
    const handleVariableChange = (vars) => {
      setVariables(new Map(vars.map(v => [v.name, v.value])));
    };
    
    variableManager.subscribe(handleVariableChange);
    return () => variableManager.unsubscribe(handleVariableChange);
  }, [variableManager]);

  // Update input node value when input changes (with variable substitution)
  useEffect(() => {
    try {
      // Bytes values (uploaded files) pass through untouched; text gets variables substituted.
      const processedInput = isBytesValue(input) ? input : variableManager.substituteVariables(input || '');
      setNodes(prev => prev.map(node => 
        node.id === 'input' ? { ...node, value: processedInput } : node
      ));
    } catch (error) {
      console.warn('Variable substitution error:', error);
      // Fallback to original input if substitution fails
      setNodes(prev => prev.map(node => 
        node.id === 'input' ? { ...node, value: input || '' } : node
      ));
    }
  }, [input, variableManager, variables]);

  // Update output node value when output changes
  useEffect(() => {
    setNodes(prev => prev.map(node => 
      node.id === 'output' ? { ...node, value: output || '' } : node
    ));
  }, [output]);

  // Execute circuit function definition (moved up to avoid reference issues).
  // All ordering, routing and parameter resolution is delegated to the pure
  // engine in src/lib/circuit.js so behaviour matches the unit tests exactly.
  const executeCircuit = useCallback(async () => {
    // A newer run supersedes (and cancels) the running one.
    if (runAbortRef.current) runAbortRef.current.abort();
    const ctrl = new AbortController();
    runAbortRef.current = ctrl;
    const runId = ++runIdRef.current;
    const stale = () => runIdRef.current !== runId;

    isExecutingRef.current = true;
    setIsExecuting(true);

    try {
      // Nothing wired up yet: clear results/output.
      if (connections.length === 0) {
        const seeded = new Map([['input', input || '']]);
        setExecutionResults(seeded);
        setExecutionErrors(new Map());
        setOutputSinks(new Map(nodes.filter((n) => n.operation?.id === 'output_sink').map((n) => [n.id, { label: n.parameters?.label || 'Output', text: '', connected: false, nodeId: n.id }])));
        if (onOutputChange) onOutputChange('');
        if (onGraphResult) onGraphResult({ output: '', errors: [], connected: false, at: Date.now() });
        return;
      }

      // Run variables (plain data sent to the worker): Variable nodes and
      // variable sinks set them in graph order; "$name" parameters are
      // resolved by the engine. Nothing is hidden: every value is shown.
      const runner = makeGraphRunner({ nodes, runStep: runStepWithVariables, runChain: runRecipeValue, initialVars: runVariablesRef.current || {} });
      const { results, errors, errorsSafe = new Map(), skipped = new Map(), cancelled = false } = await executeGraph({
        nodes,
        connections,
        inputValue: input || '',
        // Every node runs through the typed pipeline (bytes stay bytes);
        // loop group nodes run their loop through the recipe engine.
        applyOperation: runner.apply,
        onNodeResult: runner.onNodeResult,
        orderEdges: variableOrderEdges(nodes),
        readVariable: runner.read,
        variableManager: null, // no live objects in step parameters (worker)
        inputNodeId: 'input',
        signal: ctrl.signal
      });
      setVariables(new Map(Object.entries(runner.vars).map(([k, v]) => [k, v.value])));
      if (stale()) return;
      if (cancelled) { setToolbarNote('Run canceled'); setExecutionSkipped(new Map()); return; }
      // Fresh nodes with an empty required parameter are "needs ..." (neutral),
      // not failures, until the user edits that node.
      const needs = new Map();
      for (const [id] of errors) {
        const n = nodes.find((x) => x.id === id);
        if (!n || editedRef.current.has(id) || !n.operation) continue;
        const missing = Object.entries(n.parameters || {}).find(([k, v]) => k !== 'variableManager' && isRequiredParam(n.operation.id, k) && (v === undefined || v === null || String(v).trim() === '') && !connections.some((c) => c.to === id && c.toPort === k));
        if (missing) needs.set(id, (paramDef(n.operation.id, missing[0]) || {}).label || missing[0]);
      }

      // Apply sink side effects (output panel, variable sinks, main output).
      let mainOutput = '';
      let mainOutputSet = false;
      const sinkMap = new Map(); // rebuilt every run: stale sinks never linger
      for (const node of nodes) {
        if (node.type === 'sink') {
          const sinkValue = results.get(node.id);
          const sinkData = resultToString(sinkValue);
          if (node.operation?.id === 'output_sink') {
            const label = node.parameters?.label || 'Output';
            const connected = connections.some((c) => c.to === node.id && c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input'));
            sinkMap.set(node.id, { label, text: connected ? sinkData : '', connected, nodeId: node.id });
            if (label === 'Output') {
              mainOutput = sinkValue === undefined ? '' : sinkValue; // exact value (text or bytes)
              mainOutputSet = true;
            }
          } else if (node.operation?.id === 'variable_sink' && node.parameters?.variable) {
            // stored in graph order by the run (makeGraphRunner.onNodeResult)
          }
        } else if (node.type === 'output') {
          const v = results.get(node.id);
          mainOutput = v === undefined || v === null ? '' : (isBytesValue(v) || typeof v === 'string' ? v : resultToString(v));
          mainOutputSet = true;
        }
      }

      setOutputSinks(sinkMap);
      setExecutionResults(results);
      setExecutionErrors(errors);
      setExecutionErrorsSafe(errorsSafe);
      setExecutionSkipped(skipped);
      setExecutionNeeds(needs);
      if (onOutputChange) {
        onOutputChange(mainOutputSet ? mainOutput : '');
      }
      // Last graph result for App (Output panel / status, read-only Linear).
      if (onGraphResult) {
        onGraphResult({
          output: mainOutputSet ? mainOutput : '',
          connected: mainOutputSet,
          skipped: [...skipped].map(([id, src]) => ({ id, node: (nodes.find((n) => n.id === id) || {}).name || id, upstream: src })),
          // Variables stored from node outputs (sinks / "store as"): runtime only.
          variables: [...runner.computed].map(([name, c]) => {
            const v = c.value; const isB = v && v.kind === 'bytes';
            const size = isB ? v.bytes.length : String(v == null ? '' : v).length;
            return { name, type: isB ? 'bytes' : 'text', size, value: isB ? v : String(v == null ? '' : v) };
          }),
          needs: [...needs].map(([id, label]) => ({ id, node: (nodes.find((n) => n.id === id) || {}).name || id, label })),
          errors: [...errors].filter(([id]) => !needs.has(id)).map(([id, message]) => {
            const nm = (nodes.find((n) => n.id === id) || {}).name || id;
            return { id, node: nm, message };
          }),
          at: Date.now(),
        });
      }
    } catch (error) {
      console.error('Circuit execution error:', error);
    } finally {
      if (!stale()) {
        isExecutingRef.current = false;
        setIsExecuting(false);
      }
    }
  }, [connections, input, onOutputChange, nodes, variableManager]);
  const executeRef = useRef(executeCircuit);
  executeRef.current = executeCircuit;
  const cancelRun = () => {
    if (runAbortRef.current) runAbortRef.current.abort();
    runIdRef.current++;
    isExecutingRef.current = false;
    setIsExecuting(false);
    setToolbarNote('Run canceled');
  };

  // Auto-execute when what is computed changes (debounced). The signature
  // leaves out positions, selection and displayed values: moving a node never
  // re-runs the graph.
  const execSignature = useMemo(() => {
    try {
      return JSON.stringify([
        nodes.map((n) => [n.id, n.type, n.operation && n.operation.id, n.parameters ? Object.fromEntries(Object.entries(n.parameters).filter(([k]) => k !== 'variableManager')) : null, n.loop || null, n.secretParams || null]),
        connections.map((c) => [c.from, c.fromPort, c.to, c.toPort, c.kind]),
        nodes.map((n) => (n.storeAs || n.inputFrom ? [n.storeAs || null, !!n.passThrough, n.inputFrom || null] : null)),
        runVariables,
      ]);
    } catch { return String(Math.random()); }
  }, [nodes, connections, runVariables]);
  useEffect(() => {
    const timeoutId = setTimeout(() => {
      if (nodesRef.current.length > 0) executeRef.current();
    }, 300);
    return () => clearTimeout(timeoutId);
  }, [execSignature, input]);

  // Build a graph node for an operation dropped / added from the sidebar.
  const createNode = (operation, position) => {
    const suffix = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`;
    if (operation.type === 'variable') {
      return {
        id: `var-${suffix}`, type: 'variable', operation, name: operation.name, position,
        inputs: operation.id === 'get_variable' ? [] : (operation.inputs || ['input']),
        outputs: operation.outputs || ['output'],
        // A new Variable node is a view of a new panel variable.
        parameters: { ...getDefaultParameters(operation), ...(onPanelVarsChange ? { name: nextVarName([...panelVarsRef.current, ...nodesRef.current.filter((n) => n.type === 'variable').map((n) => ({ name: String((n.parameters || {}).name || '') }))]), value: '' } : {}) }
      };
    }
    if (operation.type === 'sink') {
      const parameters = getDefaultParameters(operation);
      // Each Output Sink gets its own label ("sink 1", "sink 2" ...): equal
      // labels would collapse into one entry and clash with the main Output.
      if (operation.id === 'output_sink') parameters.label = uniqueSinkLabel(nodesRef.current);
      return {
        id: `sink-${suffix}`, type: 'sink', operation, name: operation.name, position,
        inputs: operation.inputs || ['input'],
        outputs: operation.outputs || [],
        parameters
      };
    }
    return {
      id: `op-${suffix}`, type: 'operation', operation, name: operation.name, position,
      inputs: operation.inputs || ['input'],
      // Honor multi-output operations (object results routed per port).
      outputs: operation.outputs || ['output'],
      parameters: getDefaultParameters(operation)
    };
  };

  // Handle drag and drop from sidebar: the node lands at the pointer (in graph
  // coordinates, so zoom and pan are respected), moved down when it would
  // overlap another node.
  const handleDrop = useCallback((e) => {
    e.preventDefault();
    if (lockedRef.current) return;
    const varName = e.dataTransfer.getData('application/x-cipher-variable');
    if (varName) {
      const r0 = canvasRef.current.getBoundingClientRect();
      placeVariable(varName, { x: (e.clientX - r0.left - panOffset.x) / zoom - NODE_WIDTH / 2, y: (e.clientY - r0.top - panOffset.y) / zoom - 20 });
      return;
    }
    const operationData = e.dataTransfer.getData('application/json');
    if (!operationData) return;

    let operation;
    try { operation = JSON.parse(operationData); } catch { return; }
    const rect = canvasRef.current.getBoundingClientRect();
    const gx = (e.clientX - rect.left - panOffset.x) / zoom;
    const gy = (e.clientY - rect.top - panOffset.y) / zoom;
    const pos = findFreePosition(nodesRef.current, gx - NODE_WIDTH / 2, gy - 20, 170, measureHeights());
    commit();
    const dropped = createNode(operation, pos);
    setNodes(prev => [...prev, dropped]);
    placeAndReveal(dropped.id);
  }, [panOffset, zoom, commit]); // eslint-disable-line react-hooks/exhaustive-deps

  // Keyboard / click path from the sidebar: append the operation to the end of
  // the main chain (just before Output) and wire it in.
  const addOperation = useCallback((operation) => {
    if (lockedRef.current || !operation) return;
    const ns = nodesRef.current;
    const cs = connectionsRef.current;
    const isData = (c) => c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
    const intoOutput = cs.find((c) => c.to === 'output' && isData(c));
    const hs = measureHeights();
    // Provisional node (position fixed below once the plan is known).
    const node = createNode(operation, { x: 0, y: 0 });
    // After the SELECTED node (insert or branch), else at the chain end.
    const plan = planAdd(ns, cs, node, selectedRef.current);
    const prev = ns.find((n) => n.id === plan.prevId);
    const base = prev ? { x: prev.position.x + nodeWidth(prev, hs) + NODE_GAP_X, y: prev.position.y } : { x: 40, y: 40 };
    node.position = findFreePosition(ns.filter((n) => n.id !== 'output'), base.x, base.y, 170, hs);
    commit();
    // After a key-producing node, a node with key / IV ports is NOT chained
    // into the data path automatically: the user picks where the output goes.
    const wirePorts = Object.keys(node.parameters || {}).filter((k) => isCommonPort(operation.id, k));
    if (prev && prev.type !== 'input' && isKeyProducer(prev) && wirePorts.length) {
      setNodes([...ns, node]);
      setSelectedNode(node.id);
      setWireChooser({ from: plan.prevId, nodeId: node.id, ports: wirePorts, intoOutputId: intoOutput ? intoOutput.id : null });
      placeAndReveal(node.id);
      return;
    }
    let nextNodes = [...ns, node];
    // Inserted after the selected node: the rest of that row moves right to make room.
    if (plan.mode === 'insert' && prev) {
      node.position = { x: base.x, y: base.y };
      const shift = NODE_WIDTH + NODE_GAP_X;
      nextNodes = nextNodes.map((n) => (n.id !== node.id && n.position && n.position.x >= base.x - 10 && Math.abs(n.position.y - base.y) < 80 ? { ...n, position: { x: n.position.x + shift, y: n.position.y } } : n));
    }
    // Keep Output after the new node when it was appended in front of it.
    const out = nextNodes.find((n) => n.id === 'output');
    if (out && plan.mode === 'append') {
      const p = findFreePosition(nextNodes.filter((n) => n.id !== 'output'), node.position.x + NODE_WIDTH + NODE_GAP_X, node.position.y, 170, hs);
      nextNodes = nextNodes.map((n) => (n.id === 'output' ? { ...n, position: p } : n));
    }
    setNodes(nextNodes);
    setConnections(plan.connections);
    setSelectedNode(node.id);
    setInspectOpen(false);
    placeAndReveal(node.id);
  }, [commit]); // eslint-disable-line react-hooks/exhaustive-deps

  // After a node appears: once its real size is known, move it off any node it
  // overlaps, then pan (not zoom) so it is fully visible.
  const placeAndReveal = (id) => {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const sizes = measureHeights();
      const ns = nodesRef.current;
      const n = ns.find((x) => x.id === id);
      if (!n) return;
      let pos = n.position;
      const others = ns.filter((x) => x.id !== id);
      const me = sizes[id] || {};
      const w = Math.max(NODE_WIDTH, me.w || 0); const h = me.h || 160;
      const hit = others.some((o) => { const so = sizes[o.id] || {}; const ow = Math.max(NODE_WIDTH, so.w || 0); const oh = so.h || 160; return pos.x < o.position.x + ow && o.position.x < pos.x + w && pos.y < o.position.y + oh && o.position.y < pos.y + h; });
      if (hit) {
        pos = findFreePosition(others, pos.x, pos.y, h, sizes);
        setNodes((prev) => prev.map((x) => (x.id === id ? { ...x, position: pos } : x)));
      }
      const el = canvasRef.current;
      if (!el) return;
      const z = zoomRef.current; const p = panRef.current;
      const left = pos.x * z + p.x; const top = pos.y * z + p.y; const right = left + w * z; const bottom = top + h * z;
      let nx = p.x; let ny = p.y;
      if (right > el.clientWidth - 12) nx -= right - (el.clientWidth - 12);
      if (left + (nx - p.x) < 12) nx += 12 - (left + (nx - p.x));
      if (bottom > el.clientHeight - 12) ny -= bottom - (el.clientHeight - 12);
      if (top + (ny - p.y) < 12) ny += 12 - (top + (ny - p.y));
      if (nx !== p.x || ny !== p.y) setPanOffset({ x: nx, y: ny });
    }));
  };

  // Wire chooser after adding a node behind a key-producing node.
  const chooseWire = (choice) => {
    const wc = wireChooser;
    setWireChooser(null);
    if (!wc || choice === 'none') return;
    commit();
    const node = nodesRef.current.find((n) => n.id === wc.nodeId);
    if (!node) return;
    if (choice === 'input') {
      setConnections((prev) => {
        let next = wc.intoOutputId ? prev.filter((c) => c.id !== wc.intoOutputId) : prev;
        next = [...next, { id: `conn-${wc.from}-${node.id}`, from: wc.from, fromPort: 'output', to: node.id, toPort: 'input', kind: 'data' }];
        if (node.outputs && node.outputs.length && nodesRef.current.some((n) => n.id === 'output')) next = [...next, { id: `conn-${node.id}-output`, from: node.id, fromPort: node.outputs[0], to: 'output', toPort: 'input', kind: 'data' }];
        return next;
      });
      return;
    }
    setConnections((prev) => [...prev.filter((c) => !(c.to === node.id && c.toPort === choice)), { id: `conn-${wc.from}-${node.id}-${choice}`, from: wc.from, fromPort: 'output', to: node.id, toPort: choice, kind: 'parameter' }]);
    try { variableManager.connectParameter(node.id, choice, wc.from, 'output'); } catch { /* ignore */ }
  };

  const autoLayout = () => {
    if (lockedRef.current) return;
    commit();
    const hs = measureHeights();
    const laid = layoutNodes(nodesRef.current, connectionsRef.current, { perRow: perRow(nodesRef.current, connectionsRef.current, hs), heights: hs });
    setNodes(laid);
    requestAnimationFrame(() => fitToView(laid));
  };

  // Library save / load of a whole graph (branched graphs are never saved as a chain).
  const getGraph = () => ({ nodes: structuralNodes(nodesRef.current), connections: connectionsRef.current, steps: graphToRecipe(nodesRef.current, connectionsRef.current) });
  const loadGraph = (graph, steps) => {
    if (!graph || !Array.isArray(graph.nodes)) return;
    commit();
        const ns = graph.nodes.map((n) => (n.value !== undefined ? (({ value, ...rest }) => rest)(n) : n));
    sourceRecipeSig.current = JSON.stringify(steps || []);
    graphRecipeSig.current = JSON.stringify(graphToRecipe(ns, graph.connections || []));
    lockedRef.current = false;
    setLocked(false);
    setNodes(ns);
    setConnections(graph.connections || []);
    importCheckRef.current = ns.map((x) => x.id).join('|');
    requestAnimationFrame(() => requestAnimationFrame(() => fitToView()));
  };
  // Rename a variable in every node (Variable nodes, sinks, storeAs, $refs), undoable.
  const renameVariableInGraph = (from, to) => {
    if (!from || !to || from === to) return;
    commit();
    setNodes((prev) => renameInNodes(prev, from, to));
  };
  // Tier II editing: replace, duplicate, add at cursor (optionally from a wire).
  const replaceOperation = (nodeId, op) => {
    if (lockedRef.current || !op) return;
    commit();
    const r = replaceNodeOperation(nodesRef.current, connectionsRef.current, nodeId, op, getDefaultParameters(op));
    setNodes(r.nodes);
    setConnections(r.connections);
    editedRef.current.add(nodeId);
    setToolbarNote(`Replaced with ${op.name}`);
  };
  const duplicateSelected = () => {
    const id = selectedRef.current;
    if (lockedRef.current || !id) return;
    const suffix = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`;
    const src = nodesRef.current.find((n) => n.id === id);
    if (!src || src.type === 'input' || src.type === 'output') return;
    const r = duplicateNode(nodesRef.current, id, `${src.type === 'variable' ? 'var' : src.type === 'sink' ? 'sink' : 'op'}-${suffix}`);
    if (!r.node) return;
    if (r.node.operation && r.node.operation.id === 'output_sink') r.node.parameters = { ...r.node.parameters, label: uniqueSinkLabel(nodesRef.current) };
    commit();
    setNodes(r.nodes);
    setSelectedNode(r.node.id);
    placeAndReveal(r.node.id);
    setToolbarNote(`Duplicated ${src.name}`);
  };
  const addAtCursor = (op) => {
    const pk = picker;
    setPicker(null);
    if (!pk || !op || lockedRef.current) return;
    const node = createNode(op, { x: Math.max(0, pk.gx - 20), y: Math.max(0, pk.gy - 20) });
    commit();
    setNodes((prev) => [...prev, node]);
    if (pk.fromNode && node.inputs && node.inputs.length) setConnections((prev) => connectFromWire(prev, pk.fromNode, pk.fromPort, node.id));
    setSelectedNode(node.id);
    setSelectedWire(null);
    setInspectOpen(false);
    placeAndReveal(node.id);
  };
  const toggleExpanded = (id) => setExpandedNodes((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  // Place a panel variable on the canvas as a Variable node (a view of it).
  const placeVariable = (name, at = null) => {
    if (lockedRef.current || !VAR_NAME_RE.test(String(name || ''))) return;
    const op = (operations || []).find((o) => o.id === 'variable') || { id: 'variable', name: 'Variable', type: 'variable', inputs: ['input'], outputs: ['output'] };
    const hs = measureHeights();
    const el = canvasRef.current;
    const z = zoomRef.current; const p = panRef.current;
    const base = at || { x: el ? (el.clientWidth / 2 - p.x) / z - NODE_WIDTH / 2 : 40, y: el ? (40 - p.y) / z : 40 };
    const node = createNode({ ...op, type: 'variable' }, findFreePosition(nodesRef.current, base.x, base.y, 120, hs));
    node.parameters = { ...node.parameters, name, value: '' };
    commit();
    setNodes((prev) => [...prev, node]);
    setSelectedNode(node.id);
    placeAndReveal(node.id);
  };
  if (apiRef) apiRef.current = { addOperation, getGraph, loadGraph, showNode: (id) => showNode(id), cancel: () => cancelRun(), renameVariable: renameVariableInGraph, placeVariable, run: () => { if (!nodesRef.current.length) return false; executeRef.current(); return true; } };
  // Keep measured node sizes current so wires start at each node's real right edge.
  useEffect(() => {
    // Measure only when a node resized (ResizeObserver) or the node set
    // changed - not on every render (pan / zoom / unrelated state).
    const idsKey = nodesRef.current.map((n) => n.id).join('|');
    const needMeasure = sizeDirtyRef.current || idsKey !== measuredIdsRef.current;
    const sizes = needMeasure ? measureHeights() : sizesRef.current;
    if (needMeasure) { sizeDirtyRef.current = false; measuredIdsRef.current = idsKey; }
    // After an import: once real sizes are known, spread nodes that overlap.
    if (importCheckRef.current && importCheckRef.current === nodesRef.current.map((n) => n.id).join('|') && Object.keys(sizes).length) {
      importCheckRef.current = null;
      if (nodesOverlap(nodesRef.current, sizes)) {
        autoFlowRef.current = pastRef.current.length;
        autoFlowIdsRef.current = nodesRef.current.map((x) => x.id).join('|');
        lastFlowSizesRef.current = '';
        setToolbarNote('Overlapping nodes spread out (Undo to keep the file layout)');
      }
    }
    if (autoFlowRef.current == null || lockedRef.current) return;
    if (pastRef.current.length !== autoFlowRef.current || dragStartSnapRef.current) { autoFlowRef.current = null; return; }
    // Only re-flow the graph that was just rebuilt: in the commit where the
    // rebuild is queued this render still shows the previous nodes, and
    // laying those out would overwrite the rebuilt graph (D5).
    const ids = nodesRef.current.map((n) => n.id).join('|');
    if (ids !== autoFlowIdsRef.current) return;
    const key = nodesRef.current.map((n) => `${n.id}:${sizes[n.id] ? `${sizes[n.id].w}x${sizes[n.id].h}` : '?'}`).join('|');
    if (key === lastFlowSizesRef.current) return;
    lastFlowSizesRef.current = key;
    const laid = layoutNodes(nodesRef.current, connectionsRef.current, { perRow: perRow(nodesRef.current, connectionsRef.current, sizes), heights: sizes });
    const moved = laid.some((n, i) => n.position.x !== nodesRef.current[i].position.x || n.position.y !== nodesRef.current[i].position.y);
    if (moved) {
      const pos = new Map(laid.map((n) => [n.id, n.position]));
      setNodes((prev) => (prev.map((n) => n.id).join('|') === ids ? prev.map((n) => ({ ...n, position: pos.get(n.id) || n.position })) : prev));
    }
    requestAnimationFrame(() => fitToView(laid));
  });
  useEffect(() => () => { if (apiRef) apiRef.current = null; }, [apiRef]);
  // Variable nodes are views of panel variables: a node whose name has no
  // panel row adds one; a value typed / imported on an unwired node moves
  // into the panel row (the node then shows the panel value).
  useEffect(() => {
    if (!onPanelVarsChange) return;
    const pv = panelVarsRef.current;
    let next = pv;
    const moved = new Set();
    for (const n of nodes) {
      if (n.type !== 'variable') continue;
      const nm = String((n.parameters || {}).name || '').replace(/^\$/, '');
      if (!VAR_NAME_RE.test(nm)) continue;
      const fed = connections.some((c) => c.to === n.id && (!c.toPort || c.toPort === 'input'));
      const val = (n.parameters || {}).value;
      const movable = !fed && typeof val === 'string' && val !== '';
      const row = next.find((v) => v.name === nm);
      if (!row) next = [...next, { id: newVarId(), name: nm, value: movable ? val : '', format: 'text', secret: Array.isArray(n.secretParams) && n.secretParams.includes('value') }];
      else if (movable) next = next.map((v) => (v.name === nm ? { ...v, value: val, format: v.format === 'file' ? 'text' : v.format } : v));
      if (movable) moved.add(n.id);
    }
    if (next !== pv) onPanelVarsChange(next);
    if (moved.size) setNodes((prev) => prev.map((n) => (moved.has(n.id) ? { ...n, parameters: { ...n.parameters, value: '' } } : n)));
  }, [nodes, connections]); // eslint-disable-line react-hooks/exhaustive-deps
  // Who reads / writes which variable, reported to the panel when it changes.
  const usageSigRef = useRef('');
  useEffect(() => {
    if (!onVariableUsage) return;
    const u = variableUsage([], nodes, connections);
    const sig = JSON.stringify([...u]);
    if (sig === usageSigRef.current) return;
    usageSigRef.current = sig;
    onVariableUsage(u);
  }, [nodes, connections, onVariableUsage]);

  // Ctrl/Cmd+Z, Ctrl/Cmd+Shift+Z / Ctrl+Y, Delete for the selected node -
  // only while the Workbench view is visible.
  useActiveKeydown((e) => {
    {
      if (isTextTarget(e.target) || (e.target.closest && e.target.closest('.wire'))) return;
      const k = e.key.toLowerCase();
      if ((e.ctrlKey || e.metaKey) && !e.altKey) {
        if (k === 'z' && !e.shiftKey) { e.preventDefault(); undoGraph(); }
        else if ((k === 'z' && e.shiftKey) || k === 'y') { e.preventDefault(); redoGraph(); }
        else if (k === 'd' && selectedNode) { e.preventDefault(); duplicateSelected(); }
        return;
      }
      if (k === 'escape' && (selectedNode || selectedWire) && !picker) { setSelectedNode(null); setSelectedWire(null); return; }
      if (k === '/' && !locked && lastPointerRef.current) {
        e.preventDefault();
        const { x, y } = lastPointerRef.current;
        setPicker({ x, y, gx: (x - panRef.current.x) / zoomRef.current, gy: (y - panRef.current.y) / zoomRef.current });
        return;
      }
      if ((k === 'delete' || k === 'backspace') && selectedNode) {
        e.preventDefault();
        deleteNode(selectedNode);
      }
    }
  }, { target: typeof document !== 'undefined' ? document : undefined }); // handler ref sees the current selection

  const handleDragOver = useCallback((e) => {
    e.preventDefault();
  }, []);

  // Get default parameters for operation
  const getDefaultParameters = (operation) => {
    // Same defaults as the linear recipe (paramSchema.js).
    return defaultParamsFor(operation);
  };

  // Node dragging
  const handleMouseDown = (e, nodeId) => {
    if (e.target.classList.contains('port')) return;
    if (e.button === 1 || spaceRef.current) return; // pan gesture (handled by the canvas)
    // Do not start a node drag from a form control inside the node.
    if (e.target.closest && e.target.closest('input, textarea, select, button, label')) return;

    const rect = canvasRef.current.getBoundingClientRect();
    const node = nodes.find(n => n.id === nodeId);
    dragStartSnapRef.current = { snap: snapshot(), pos: { ...node.position }, id: nodeId };

    setDragState({
      isDragging: true,
      nodeId: nodeId,
      offset: {
        x: e.clientX - rect.left - (node.position.x * zoom + panOffset.x),
        y: e.clientY - rect.top - (node.position.y * zoom + panOffset.y)
      }
    });
  };

  const handleMouseMove = useCallback((e) => {
    if (dragState.isDragging) {
      const rect = canvasRef.current.getBoundingClientRect();
      const x = (e.clientX - rect.left - dragState.offset.x - panOffset.x) / zoom;
      const y = (e.clientY - rect.top - dragState.offset.y - panOffset.y) / zoom;

      setNodes(prev => prev.map(node => 
        node.id === dragState.nodeId 
          ? { ...node, position: { x: Math.max(0, x), y: Math.max(0, y) } }
          : node
      ));
      // Insert on wire: a node without data wires dragged over a data wire.
      const dn = nodesRef.current.find((n) => n.id === dragState.nodeId);
      const free = dn && dn.type === 'operation' && !connectionsRef.current.some((c) => (c.to === dn.id || c.from === dn.id) && c.kind !== 'parameter');
      let hit = null;
      if (free && document.elementsFromPoint) {
        for (const el of document.elementsFromPoint(e.clientX, e.clientY)) {
          const g = el.closest && el.closest('.wire[data-conn-id]');
          if (g) { const c = connectionsRef.current.find((x) => x.id === g.getAttribute('data-conn-id')); if (c && c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input')) { hit = c.id; break; } }
        }
      }
      if (hit !== wireHoverRef.current) { wireHoverRef.current = hit; setWireHover(hit); }
    }

    if (isPanning) {
      const deltaX = e.clientX - panStart.x;
      const deltaY = e.clientY - panStart.y;
      setPanOffset(prev => ({
        x: prev.x + deltaX,
        y: prev.y + deltaY
      }));
      setPanStart({ x: e.clientX, y: e.clientY });
    }

    if (connectionState.isConnecting) {
      const rect = canvasRef.current.getBoundingClientRect();
      // Auto-pan while dragging a wire near the canvas edge.
      const EDGE = 36; const STEP = 18;
      let dx = 0; let dy = 0;
      if (e.clientX < rect.left + EDGE) dx = STEP; else if (e.clientX > rect.right - EDGE) dx = -STEP;
      if (e.clientY < rect.top + EDGE) dy = STEP; else if (e.clientY > rect.bottom - EDGE) dy = -STEP;
      const pan = (dx || dy) ? { x: panOffset.x + dx, y: panOffset.y + dy } : panOffset;
      if (dx || dy) setPanOffset(pan);
      setConnectionState(prev => ({
        ...prev,
        mousePos: {
          x: (e.clientX - rect.left - pan.x) / zoom,
          y: (e.clientY - rect.top - pan.y) / zoom
        }
      }));
    }
  }, [dragState, connectionState, panOffset, zoom, isPanning, panStart]);

  const handleMouseUp = useCallback((e) => {
    // A finished node drag that actually moved the node is one undo step.
    const ds = dragStartSnapRef.current;
    if (ds && wireHoverRef.current) {
      // Dropped on a wire: A -> node -> B, in the same undo step as the move.
      const connId = wireHoverRef.current;
      wireHoverRef.current = null; setWireHover(null);
      const dn = nodesRef.current.find((n) => n.id === ds.id);
      setConnections((prev) => insertNodeOnWire(prev, connId, ds.id, (dn && dn.outputs && dn.outputs[0]) || 'output'));
      setToolbarNote(`Inserted ${dn ? dn.name : 'the node'} on the wire`);
      placeAndReveal(ds.id); // off any node it was dropped onto
    }
    if (ds) {
      dragStartSnapRef.current = null;
      const moved = nodesRef.current.find(n => n.id === ds.id);
      if (moved && (moved.position.x !== ds.pos.x || moved.position.y !== ds.pos.y)) {
        pastRef.current.push(ds.snap);
        if (pastRef.current.length > HISTORY_LIMIT) pastRef.current.shift();
        futureRef.current = [];
        lastCommitRef.current = { key: null, at: 0 };
        setHistoryTick((t) => t + 1);
      }
    }
    setDragState({ isDragging: false, nodeId: null, offset: { x: 0, y: 0 } });
    setIsPanning(false);
    if (connectionState.isConnecting && e && canvasRef.current && !lockedRef.current) {
      // A wire dropped on empty canvas: pick an operation there, wired from the source.
      const t = e.target;
      const onEmpty = t && canvasRef.current.contains(t) && !(t.closest && t.closest('.circuit-node, .wire'));
      if (onEmpty) {
        const r = canvasRef.current.getBoundingClientRect();
        const x = e.clientX - r.left; const y = e.clientY - r.top;
        setPicker({ x, y, gx: (x - panRef.current.x) / zoomRef.current, gy: (y - panRef.current.y) / zoomRef.current, fromNode: connectionState.fromNode, fromPort: connectionState.fromPort });
      }
    }
    if (connectionState.isConnecting) {
      setConnectionState({
        isConnecting: false,
        fromNode: null,
        fromPort: null,
        mousePos: { x: 0, y: 0 }
      });
    }
  }, [connectionState]);

  useEffect(() => {
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
  }, [handleMouseMove, handleMouseUp]);

  // Canvas panning
  const handleCanvasMouseDown = (e) => {
    // Don't start panning if clicking on disconnect buttons
    if (e.target.classList.contains('connection-disconnect-btn')) {
      return;
    }
    
    // Pan: empty background, middle mouse button anywhere, or Space held.
    if (e.button === 1 || spaceRef.current) {
      e.preventDefault();
      setIsPanning(true);
      setPanStart({ x: e.clientX, y: e.clientY });
      return;
    }
    if (e.target === e.currentTarget) {
      setSelectedNode(null); // background click: new nodes append at the chain end again
      setSelectedWire(null);
      setIsPanning(true);
      setPanStart({ x: e.clientX, y: e.clientY });
    }
  };

  // Zoom functionality
  const handleWheel = useCallback((e) => {
    if (e.ctrlKey || e.metaKey) {
      e.preventDefault();
      // Zoom at the cursor: the graph point under the pointer stays put.
      const delta = e.deltaY > 0 ? 0.9 : 1.1;
      const el = canvasRef.current;
      const rect = el ? el.getBoundingClientRect() : { left: 0, top: 0 };
      const cx = e.clientX - rect.left; const cy = e.clientY - rect.top;
      const z0 = zoomRef.current;
      const z1 = Math.max(0.1, Math.min(3, z0 * delta));
      const p0 = panRef.current;
      setZoom(z1);
      setPanOffset({ x: cx - (cx - p0.x) * (z1 / z0), y: cy - (cy - p0.y) * (z1 / z0) });
      return;
    }
    // Plain wheel / trackpad scroll pans the canvas.
    e.preventDefault();
    setPanOffset(prev => ({ x: prev.x - (e.shiftKey ? e.deltaY : e.deltaX), y: prev.y - (e.shiftKey ? 0 : e.deltaY) }));
  }, []);

  // Zoom buttons zoom about the canvas centre (the graph point there stays put).
  const zoomAboutCentre = (factor) => {
    const el = canvasRef.current;
    const z0 = zoomRef.current;
    const z1 = Math.max(0.1, Math.min(3, z0 * factor));
    if (!el) { setZoom(z1); return; }
    const cx = el.clientWidth / 2; const cy = el.clientHeight / 2; const p0 = panRef.current;
    setZoom(z1);
    setPanOffset({ x: cx - (cx - p0.x) * (z1 / z0), y: cy - (cy - p0.y) * (z1 / z0) });
  };
  const handleZoomIn = () => zoomAboutCentre(1.2);
  const handleZoomOut = () => zoomAboutCentre(1 / 1.2);

  const handleResetZoom = () => {
    setZoom(1);
    setPanOffset({ x: 0, y: 0 });
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas) {
      canvas.addEventListener('wheel', handleWheel, { passive: false });
      return () => {
        canvas.removeEventListener('wheel', handleWheel);
      };
    }
  }, [handleWheel]);

  // Connection handling
  const handlePortMouseDown = (e, nodeId, portName, portType) => {
    e.stopPropagation();
    
    if (portType === 'output') {
      setConnectionState({
        isConnecting: true,
        fromNode: nodeId,
        fromPort: portName,
        mousePos: { x: 0, y: 0 }
      });
    }
  };

  const handlePortMouseUp = (e, nodeId, portName, portType) => {
    e.stopPropagation();
    
    if (connectionState.isConnecting && nodeId !== connectionState.fromNode && !lockedRef.current) {
      if (portType === 'input' || portType === 'parameter') commit();
      if (portType === 'input') {
        // Regular node-to-node (main data) connection.
        const newConnection = {
          id: `conn-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          from: connectionState.fromNode,
          fromPort: connectionState.fromPort,
          to: nodeId,
          toPort: portName,
          kind: 'data'
        };

        // A data input takes ONE wire: a second one replaces the first.
        const replaced = connectionsRef.current.some((c) => c.to === nodeId && (c.toPort || 'input') === (portName || 'input') && c.kind !== 'parameter');
        setConnections(prev => [...prev.filter((c) => !(c.to === nodeId && (c.toPort || 'input') === (portName || 'input') && c.kind !== 'parameter')), newConnection]);
        if (replaced) setToolbarNote(`Replaced the wire into ${(nodesRef.current.find((n) => n.id === nodeId) || {}).name || nodeId} (one wire per input)`);
      } else if (portType === 'parameter') {
        // Parameter-port connection. Store it in the SAME connections array so
        // it participates in topological ordering (the source must execute
        // before this node) and in export/import. Keep the variable manager in
        // sync for the connected-state indicator and backward-compatible export.
        setConnections(prev => {
          // Only one wire per parameter port; replace any existing one.
          const filtered = prev.filter(c => !(c.to === nodeId && c.toPort === portName));
          return [...filtered, {
            id: `conn-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            from: connectionState.fromNode,
            fromPort: connectionState.fromPort,
            to: nodeId,
            toPort: portName,
            kind: 'parameter'
          }];
        });
        variableManager.connectParameter(nodeId, portName, connectionState.fromNode, connectionState.fromPort);

        setSelectedNode(prev => prev === nodeId ? null : prev);
        setSelectedNode(nodeId);
      }
    }
    
    setConnectionState({
      isConnecting: false,
      fromNode: null,
      fromPort: null,
      mousePos: { x: 0, y: 0 }
    });
  };

  // Delete node
  const deleteNode = (nodeId) => {
    if (nodeId === 'input' || nodeId === 'output' || lockedRef.current) return;
    // In a simple chain the predecessor is reconnected to the successor, so
    // nothing after the deleted node is lost.
    const next = removeNodeReconnect(nodesRef.current, connectionsRef.current, nodeId);
    commit();
    setNodes(next.nodes);
    setConnections(next.connections);
    const removed = nodesRef.current.find(n => n.id === nodeId);
    Object.keys((removed && removed.parameters) || {}).forEach((k) => {
      try { variableManager.disconnectParameter(nodeId, k); } catch { /* not connected */ }
    });
    if (selectedNode === nodeId) setSelectedNode(null);
  };

  // Update several node parameters at once (file attach + its format select)
  const updateNodeParameters = (nodeId, patch) => {
    editedRef.current.add(nodeId);
    commit(`params-${nodeId}-${Object.keys(patch || {}).join(',')}`);
    setNodes(prev => prev.map(node =>
      node.id === nodeId ? { ...node, parameters: { ...node.parameters, ...patch } } : node
    ));
  };

  // Update node parameters
  // Per-node "treat as secret" flag (node.secretParams), undoable.
  const toggleNodeSecret = (nodeId, paramName, on) => {
    commit();
    setNodes(prev => prev.map((node) => {
      if (node.id !== nodeId) return node;
      const cur = Array.isArray(node.secretParams) ? node.secretParams.filter((k) => k !== paramName) : [];
      const next = on ? [...cur, paramName] : cur;
      const { secretParams, ...rest } = node; // eslint-disable-line no-unused-vars
      return next.length ? { ...rest, secretParams: next } : rest;
    }));
  };

  const updateNodeParameter = (nodeId, paramName, value) => {
    editedRef.current.add(nodeId);
    const target = nodesRef.current.find((n) => n.id === nodeId);
    if (target && target.operation && target.operation.id === 'output_sink' && paramName === 'label') {
      const clash = sinkLabelClash(nodesRef.current, nodeId, value);
      // Typing passes through intermediate values, so a clash is flagged (note +
      // sink strip mark) rather than blocking the keystroke.
      if (clash) setToolbarNote(`Sink ${clash} - pick another label`);
    }
    commit(`param-${nodeId}-${paramName}`);
    setNodes(prev => prev.map(node =>
      node.id === nodeId 
        ? { ...node, parameters: { ...node.parameters, [paramName]: value } }
        : node
    ));
  };


  // Execution order and cycle detection are handled by the pure engine
  // (buildTopologicalOrder) inside executeGraph; see src/lib/circuit.js.

  // Export circuit as JSON file
  // Export goes through the same secrets choice as recipe Export / Save
  // (with / without / cancel, remembered for the session), over the
  // parameters of every node, including off-chain ones.
  const exportCircuit = async () => {
    // Structure only: no Input content, outputs, previews or runtime
    // variable values ever leave in the file.
    // Panel variables (user values) travel with the file; locked ones follow
    // the secrets choice; computed ones never.
    const pv = panelVarsRef.current;
    const found = [...findGraphSecrets(nodes, connections), ...lockedWithValue(pv).map((v) => ({ variable: v.name, label: `$${v.name}` }))];
    let outNodes = structuralNodes(nodes);
    let meta = {};
    let stripVars = false;
    if (found.length) {
      const choice = await askAboutSecrets(found, 'export');
      if (choice === 'cancel') return;
      if (choice === 'without') {
        stripVars = true;
        outNodes = structuralNodes(stripGraphSecrets(nodes, connections));
        setToolbarNote(`Saved without secrets (${found.length} field${found.length === 1 ? '' : 's'} left empty)`);
      } else {
        meta = { containsSecrets: found.length };
        setToolbarNote(`Saved with ${found.length} secret${found.length === 1 ? '' : 's'} in clear`);
      }
    }
    const circuitState = serializeGraph({
      nodes: outNodes,
      connections,
      variables: structuralVariables(Object.fromEntries(variables)),
      parameterConnections: Object.fromEntries(variableManager.getParameterConnections()),
      metadata: meta
    });
    const panelOut = persistableVars(pv, { stripLocked: stripVars }).map(({ id, ...v }) => v);
    if (panelOut.length) circuitState.panelVariables = panelOut;

    const blob = new Blob([JSON.stringify(circuitState, null, 2)], {
      type: 'application/json'
    });
    
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `circuit_${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Import circuit from JSON file
  const importCircuit = (event) => {
    const file = event.target.files[0];
    // Allow importing the same file again (re-import resets the graph).
    try { event.target.value = ''; } catch { /* ignore */ }
    if (!file) return;
    
    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const parsed = JSON.parse(e.target.result);
        const circuitState = deserializeGraph(parsed);

        {
          commit();
          lockedRef.current = false;
          setLocked(false);
          setGraphNotice('');
          // Nodes come back empty and are recomputed from the current input.
                    let importedNodes = (circuitState.nodes || []).map((n) => (n.value !== undefined ? (({ value, ...rest }) => rest)(n) : n));
          // Overlapping positions in the file: spread the nodes out.
          const tidied = nodesOverlap(importedNodes);
          if (tidied) importedNodes = layoutNodes(importedNodes, circuitState.connections || [], { perRow: perRow(importedNodes, circuitState.connections || []) });
          setNodes(importedNodes);
          importCheckRef.current = importedNodes.map((x) => x.id).join('|');
          if (tidied) {
            // Re-flow again once real node sizes are measured (as after a rebuild).
            autoFlowRef.current = pastRef.current.length;
            autoFlowIdsRef.current = importedNodes.map((x) => x.id).join('|');
            lastFlowSizesRef.current = '';
          }
          setConnections(circuitState.connections);
          // Panel variables from the file join the Variables panel.
          let toFillImport = [];
          if (Array.isArray(parsed.panelVariables) && parsed.panelVariables.length && onPanelVarsChange) {
            const merged = mergeVarLists(panelVarsRef.current, parsed.panelVariables);
            panelVarsRef.current = merged.vars;
            onPanelVarsChange(merged.vars);
            toFillImport = merged.toFill;
          }

          // Restore variables to variable manager
          if (circuitState.variables) {
            const varsMap = new Map(Object.entries(circuitState.variables));
            setVariables(varsMap);
            for (const [name, value] of varsMap.entries()) {
              variableManager.setVariable(name, value);
            }
          }

          // Keep the variable manager's parameter-connection index in sync with
          // the imported wires (used only for the connected-state indicator;
          // the connections array is the execution source of truth).
          for (const conn of circuitState.connections) {
            if (conn.kind === 'parameter' || (conn.toPort && conn.toPort !== 'input')) {
              variableManager.connectParameter(conn.to, conn.toPort, conn.from, conn.fromPort || 'output');
            }
          }

          const varNames = new Set([...Object.keys(circuitState.variables || {}), ...(circuitState.nodes || []).filter((n) => n.type === 'variable' && n.parameters && n.parameters.name).map((n) => n.parameters.name)]);
          const nn = (circuitState.nodes || []).length; const nc = (circuitState.connections || []).length;
          setToolbarNote(`Imported ${nn} node${nn === 1 ? '' : 's'}, ${nc} connection${nc === 1 ? '' : 's'}, ${varNames.size} variable${varNames.size === 1 ? '' : 's'}${tidied ? ' - overlapping nodes spread out (Undo to keep the file layout)' : ''}${toFillImport.length ? ` - fill in ${toFillImport.map((n) => `$${n}`).join(', ')}` : ''}`);
        }
      } catch (error) {
        setToolbarNote(`Import failed: ${error.message}`);
      }
    };
    reader.readAsText(file);
  };

  // Get connection path
  // Port anchor (graph coordinates). Uses the measured port position inside
  // the rendered node when available (output port sits at the bottom).
  const portAnchor = (node, kind, portName) => {
    const m = sizesRef.current[node.id];
    if (kind === 'out') {
      const x = node.position.x + nodeWidth(node, sizesRef.current);
      const y = node.position.y + (m && m.outY != null ? m.outY : 44);
      return { x, y };
    }
    let y = node.position.y + (m && m.inY != null ? m.inY : 44);
    if (portName && portName !== 'input') {
      const py = m && m.params ? m.params[portName] : null;
      if (py != null) y = node.position.y + py;
      else {
        const paramKeys = Object.keys(node.parameters || {}).filter(k => k !== 'variableManager');
        const i = Math.max(0, paramKeys.indexOf(portName));
        y = node.position.y + 86 + i * 24 + 12;
      }
    }
    return { x: node.position.x, y };
  };

  // Bottom edge of the row a node sits in (nodes sharing its top y).
  const rowBottom = (node) => {
    let b = node.position.y + estimateNodeHeight(node, sizesRef.current);
    for (const n of nodes) {
      if (Math.abs(n.position.y - node.position.y) < 2) b = Math.max(b, n.position.y + estimateNodeHeight(n, sizesRef.current));
    }
    return b;
  };

  // Does a horizontal segment at y from x1 to x2 pass through another node?
  const segmentHitsNode = (x1, x2, y, skip) => {
    const lo = Math.min(x1, x2); const hi = Math.max(x1, x2);
    return nodes.some((n) => {
      if (skip.includes(n.id)) return false;
      const w = nodeWidth(n, sizesRef.current); const h = estimateNodeHeight(n, sizesRef.current);
      return n.position.x < hi && n.position.x + w > lo && y > n.position.y - 4 && y < n.position.y + h + 4;
    });
  };

  // Wire geometry: { d, mid }. Direct S-curve when the target is to the
  // right and nothing is in the way; otherwise an orthogonal route out to
  // the right, through the channel between rows, back to the left of the
  // target and into its port, so no wire crosses a node body.
  // Node rectangles (graph coordinates) for wire routing.
  const nodeRect = (n) => ({ l: n.position.x, t: n.position.y, r: n.position.x + nodeWidth(n, sizesRef.current), b: n.position.y + estimateNodeHeight(n, sizesRef.current) });
  const hitsAnyNode = (pts, skip) => {
    // Bounding box first: most nodes are nowhere near the wire.
    let l = Infinity; let r = -Infinity; let t = Infinity; let btm = -Infinity;
    for (const p of pts) { if (p.x < l) l = p.x; if (p.x > r) r = p.x; if (p.y < t) t = p.y; if (p.y > btm) btm = p.y; }
    return nodes.some((n) => {
      if (skip.includes(n.id)) return false;
      const R = nodeRect(n);
      if (R.r + 4 < l || R.l - 4 > r || R.b + 4 < t || R.t - 4 > btm) return false;
      return pts.some((p) => p.x > R.l - 4 && p.x < R.r + 4 && p.y > R.t - 4 && p.y < R.b + 4);
    });
  };
  // Shift a vertical segment at x (from y1 to y2) sideways until it is clear.
  const clearVerticalX = (x, y1, y2, dir, skip) => {
    const lo = Math.min(y1, y2); const hi = Math.max(y1, y2);
    for (let k = 0; k < 16; k++) {
      const hit = nodes.find((n) => { if (skip.includes(n.id)) return false; const R = nodeRect(n); return x > R.l - 6 && x < R.r + 6 && hi > R.t && lo < R.b; });
      if (!hit) return x;
      const R = nodeRect(hit);
      x = dir > 0 ? R.r + 10 : R.l - 10;
    }
    return x;
  };
  const clearHorizontalY = (y, x1, x2, skip) => {
    const lo = Math.min(x1, x2); const hi = Math.max(x1, x2);
    for (let k = 0; k < 16; k++) {
      const hit = nodes.find((n) => { if (skip.includes(n.id)) return false; const R = nodeRect(n); return y > R.t - 6 && y < R.b + 6 && hi > R.l && lo < R.r; });
      if (!hit) return y;
      y = nodeRect(hit).b + 12;
    }
    return y;
  };

  // Wire geometry: { d, mid }. Direct S-curve when the target is to the
  // right and the curve crosses no node; otherwise an orthogonal route out to
  // the right, through the channel between rows, back to the left of the
  // target and into its port. Every routed wire gets its own lane (offsets
  // per source, per target and per channel) and each segment is pushed clear
  // of node rectangles, so wires neither share bus lines nor run under nodes.
  const getConnectionGeometry = (fromNode, fromPort, toNode, toPort, lane = { out: 0, in: 0, ch: 0 }) => {
    const from = nodes.find(n => n.id === fromNode);
    const to = nodes.find(n => n.id === toNode);
    if (!from || !to) return { d: '', mid: { x: 0, y: 0 }, routed: false };
    const a = portAnchor(from, 'out', fromPort);
    const b = portAnchor(to, 'in', toPort);
    // A node being dragged is not an obstacle (wires stay put, so it can be dropped on one).
    const skip = [from.id, to.id, ...(dragState.isDragging && dragState.nodeId ? [dragState.nodeId] : [])];
    if (b.x > a.x + 24) {
      const midX = (a.x + b.x) / 2;
      const pts = [];
      for (let t = 0.05; t < 1; t += 0.05) {
        const u = 1 - t;
        pts.push({ x: u * u * u * a.x + 3 * u * u * t * midX + 3 * u * t * t * midX + t * t * t * b.x, y: u * u * u * a.y + 3 * u * u * t * a.y + 3 * u * t * t * b.y + t * t * t * b.y });
      }
      if (!hitsAnyNode(pts, skip)) {
        return { d: `M ${a.x} ${a.y} C ${midX} ${a.y} ${midX} ${b.y} ${b.x} ${b.y}`, mid: { x: midX, y: (a.y + b.y) / 2 }, routed: false };
      }
    }
    const fromBottom = rowBottom(from);
    let channelY = to.position.y > fromBottom + 8
      ? (fromBottom + to.position.y) / 2
      : Math.max(fromBottom, rowBottom(to)) + NODE_GAP_Y / 2;
    channelY += (lane.ch || 0) * 7;
    let outX = a.x + 14 + (lane.out || 0) * 8;
    let inX = b.x - 14 - (lane.in || 0) * 8;
    outX = clearVerticalX(outX, a.y, channelY, +1, [from.id]);
    inX = clearVerticalX(inX, channelY, b.y, -1, [to.id]);
    channelY = clearHorizontalY(channelY, outX, inX, []);
    outX = clearVerticalX(outX, a.y, channelY, +1, [from.id]);
    inX = clearVerticalX(inX, channelY, b.y, -1, [to.id]);
    return {
      d: `M ${a.x} ${a.y} L ${outX} ${a.y} L ${outX} ${channelY} L ${inX} ${channelY} L ${inX} ${b.y} L ${b.x} ${b.y}`,
      mid: { x: (outX + inX) / 2, y: channelY },
      routed: true
    };
  };

  // Lane numbers for routed wires: index among wires from the same source,
  // into the same target, and sharing a channel.
  const wireLanes = () => {
    const lanes = new Map();
    const bySrc = new Map(); const byDst = new Map(); const byCh = new Map();
    firstGeo = new Map();
    for (const c of connections) {
      const g = getConnectionGeometry(c.from, c.fromPort, c.to, c.toPort);
      firstGeo.set(c.id, g);
      if (!g.routed) continue;
      const o = bySrc.get(c.from) || 0; bySrc.set(c.from, o + 1);
      const iKey = c.to; const ii = byDst.get(iKey) || 0; byDst.set(iKey, ii + 1);
      const chKey = Math.round(g.mid.y / 20); const ch = byCh.get(chKey) || 0; byCh.set(chKey, ch + 1);
      lanes.set(c.id, { out: o, in: ii, ch });
    }
    return lanes;
  };

  const removeConnection = (connId) => {
    if (lockedRef.current) return;
    commit();
    setConnections(prev => prev.filter(c => c.id !== connId));
  };

  // Essentials shown by default: wired / commonly wired parameters, required
  // ones, values that differ from the default and user-flagged secrets.
  const isEssentialParam = (node, key, value) => {
    const opId = node.operation && node.operation.id;
    if (connections.some((c) => c.to === node.id && c.toPort === key)) return true;
    if (node.type !== 'operation' || node.loop) return true;
    if (isCommonPort(opId, key) || isRequiredParam(opId, key)) return true;
    if (Array.isArray(node.secretParams) && node.secretParams.includes(key)) return true;
    const dflt = paramDefault(opId, key);
    const v = value === undefined || value === null ? '' : String(value);
    return v !== '' && v !== String(dflt === undefined || dflt === null ? '' : dflt);
  };

  // One parameter row: port (wired / common / all ports), label, field.
  // compact: the field inside an expanded node; inInspector: the full field.
  const renderParamRow = (node, key, value, { inInspector = false } = {}) => {
    // A parameter port is "connected" when a wire in the
    // connections array targets it (single source of truth).
    const paramConn = connections.find(c => c.to === node.id && c.toPort === key);
    const isConnected = !!paramConn;

    return (
      <div key={key} className="parameter-row" data-param={key}>
        <div className="parameter-input-port">
          {!inInspector && (isConnected || allPorts.has(node.id) || isCommonPort(node.operation?.id, key) || (connectionState.isConnecting && connectionState.fromNode !== node.id)) ? <div
            className={`port input-port parameter-port ${isConnected ? 'connected' : ''}`}
            onMouseDown={(e) => handlePortMouseDown(e, node.id, key, 'parameter')}
            onMouseUp={(e) => handlePortMouseUp(e, node.id, key, 'parameter')}
            title={`Connect data to ${key} parameter`}
          >
            <div className="port-dot"></div>
          </div> : <span className="parameter-port-spacer" aria-hidden="true" />}
          <label title={paramDef(node.operation?.id, key)?.description}>{paramDef(node.operation?.id, key)?.label || key}</label>
        </div>
        {isConnected ? (
          <input
            type="text"
            value={`from ${(nodes.find((n) => n.id === paramConn.from) || {}).name || paramConn.from}${paramConn.fromPort && paramConn.fromPort !== 'output' ? ` (${paramConn.fromPort})` : ''}`}
            onChange={() => {}}
            onClick={(e) => e.stopPropagation()}
            disabled
            className="parameter-connected"
            placeholder="Parameter value from connection"
          />
        ) : node.type === 'variable' && key === 'name' && onPanelVarsChange ? (
          <VarNameInput
            id={`${inInspector ? 'gi' : 'pf'}-${node.id}-${key}`}
            value={String(value || '')}
            disabled={locked}
            onCommit={(nv) => {
              const from = String(value || '').replace(/^\$/, '');
              const taken = panelVarsRef.current.some((v) => v.name === nv);
              if (!taken && from && panelVarsRef.current.some((v) => v.name === from)) {
                // Rename the variable everywhere: panel row, every node, the recipe.
                renameVariableInGraph(from, nv);
                if (onRenameVariable) onRenameVariable(from, nv);
              } else {
                // Point this node at another (existing or new) variable.
                updateNodeParameter(node.id, 'name', nv);
              }
            }}
          />
        ) : node.type === 'variable' && key === 'value' && onPanelVarsChange && !connections.some((c) => c.to === node.id && (!c.toPort || c.toPort === 'input')) ? (() => {
          const nm = String((node.parameters || {}).name || '').replace(/^\$/, '');
          const row = panelVarsRef.current.find((v) => v.name === nm);
          if (row && (row.value instanceof Uint8Array || row.format === 'file')) return <span className="var-node-file" title="Set in the Variables panel">file{row.fileName ? ` ${row.fileName}` : ''} ({(row.value && row.value.length) || 0} bytes)</span>;
          return (
            <span className="var-node-value">
              <ParamField
                compact
                id={`${inInspector ? 'gi' : 'pf'}-${node.id}-${key}`}
                name={key}
                value={row ? String(row.value == null ? '' : row.value) : ''}
                operation={node.operation}
                params={node.parameters || {}}
                onChange={(v) => onPanelVarsChange(panelVarsRef.current.map((x) => (x.name === nm ? { ...x, value: v } : x)))}
              />
              {row && row.format && row.format !== 'text' && <span className="var-node-fmt" title="Format set in the Variables panel">{row.format}</span>}
            </span>
          );
        })() : (
          <ParamField
            compact
            id={`${inInspector ? 'gi' : 'pf'}-${node.id}-${key}`}
            name={key}
            value={value}
            operation={node.operation}
            params={node.parameters || {}}
            onChange={(v) => updateNodeParameter(node.id, key, v)}
            onSetParams={(patch) => updateNodeParameters(node.id, patch)}
            userSecret={Array.isArray(node.secretParams) && node.secretParams.includes(key)}
            onToggleSecret={locked ? null : (on) => toggleNodeSecret(node.id, key, on)}
          />
        )}
        {isConnected && (
          <button
            className="disconnect-parameter-btn"
            onClick={(e) => {
              e.stopPropagation();
              commit();
              setConnections(prev => prev.filter(c => !(c.to === node.id && c.toPort === key)));
              variableManager.disconnectParameter(node.id, key);
            }}
            title="Disconnect parameter"
          >
            <X size={10} />
          </button>
        )}
      </div>
    );
  };

  // Select, pan to and focus a node (e.g. the failing one); reveals nothing.
  const showNode = (id) => {
    const n = nodesRef.current.find((x) => x.id === id);
    const el = canvasRef.current;
    if (!n || !el) return;
    const sz = sizesRef.current[id] || {};
    const w = (sz.w || NODE_WIDTH) * zoomRef.current; const h = (sz.h || 150) * zoomRef.current;
    setPanOffset({ x: el.clientWidth / 2 - n.position.x * zoomRef.current - w / 2, y: Math.max(16, el.clientHeight / 2 - n.position.y * zoomRef.current - h / 2) });
    setSelectedNode(id);
    focusNode(id);
  };
  const focusNode = (id) => {
    setFocusId(id);
    requestAnimationFrame(() => { const el = nodeElRefs.current.get(id); if (el) el.focus(); });
  };
  // Nearest node in a direction (by position) for arrow-key navigation.
  const neighbour = (node, key) => neighbourInDirection(nodes, node, key);
  const onNodeKeyDown = (e, node) => {
    if (e.target !== e.currentTarget) {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); focusNode(node.id); }
      return;
    }
    const k = e.key;
    if (k.startsWith('Arrow')) {
      e.preventDefault(); e.stopPropagation();
      if (e.altKey) {
        if (locked) return;
        const d = e.shiftKey ? 40 : 10;
        commit(`kbd-move-${node.id}`);
        const dx = k === 'ArrowRight' ? d : k === 'ArrowLeft' ? -d : 0;
        const dy = k === 'ArrowDown' ? d : k === 'ArrowUp' ? -d : 0;
        setNodes((prev) => prev.map((n) => (n.id === node.id ? { ...n, position: { x: Math.max(0, n.position.x + dx), y: Math.max(0, n.position.y + dy) } } : n)));
        return;
      }
      const nb = neighbour(node, k);
      if (nb) focusNode(nb.id);
    } else if (k === 'Enter' || k === 'F2') {
      e.preventDefault(); e.stopPropagation();
      setSelectedNode(node.id);
      setInspectOpen(true);
      requestAnimationFrame(() => {
        const insp = document.querySelector('.graph-inspector .gi-params');
        const el = nodeElRefs.current.get(node.id);
        const q = 'input:not([disabled]), select, textarea, [tabindex="0"]';
        const field = (expandedNodes.has(node.id) && el && el.querySelector(`.node-parameters ${q.split(', ').join(', .node-parameters ')}`)) || (insp && insp.querySelector(q)) || (el && el.querySelector('.node-parameters input:not([disabled]), .node-parameters select, .node-parameters textarea'));
        if (field) field.focus();
      });
    } else if (k === 'Delete' || k === 'Backspace') {
      e.preventDefault(); e.stopPropagation();
      if (node.id === 'input' || node.id === 'output' || locked) return;
      const nb = neighbour(node, 'ArrowLeft') || neighbour(node, 'ArrowUp') || nodes.find((n) => n.id === 'input');
      deleteNode(node.id);
      if (nb) focusNode(nb.id);
    } else if ((k === 'c' || k === 'C') && !e.ctrlKey && !e.metaKey && !locked) {
      e.preventDefault(); e.stopPropagation();
      setConnectFrom({ nodeId: node.id, port: (node.outputs && node.outputs[0]) || null });
    }
  };
  // Valid targets for "Connect to...": other nodes' data inputs and parameter ports.
  const connectTargets = (fromId) => {
    const out = [];
    for (const n of nodes) {
      if (n.id === fromId) continue;
      for (const inp of n.inputs || []) out.push({ value: `${n.id}|${inp}|input`, label: `${n.name} - ${inp}` });
      for (const k of Object.keys(n.parameters || {})) {
        if (k === 'variableManager') continue;
        out.push({ value: `${n.id}|${k}|parameter`, label: `${n.name} - ${(paramDef(n.operation?.id, k) || {}).label || k} (parameter)` });
      }
    }
    return out;
  };
  const connectByKeyboard = (fromId, fromPort, targetValue) => {
    const [toId, toPort, kind] = targetValue.split('|');
    commit();
    setConnections((prev) => {
      const filtered = prev.filter((c) => !(c.to === toId && c.toPort === toPort));
      return [...filtered, { id: `conn-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, from: fromId, fromPort, to: toId, toPort, kind: kind === 'parameter' ? 'parameter' : 'data' }];
    });
    if (kind === 'parameter') variableManager.connectParameter(toId, toPort, fromId, fromPort);
    setConnectFrom(null);
    setToolbarNote(`Connected ${(nodes.find((n) => n.id === fromId) || {}).name} to ${(nodes.find((n) => n.id === toId) || {}).name}`);
    focusNode(fromId);
  };
  let lanes = new Map();
  let firstGeo = new Map();
  return (
    <div className="circuit-canvas-container">
      <div className="circuit-toolbar">
        <div className="circuit-controls">
          <button 
            className="circuit-button"
            onClick={exportCircuit}
            title="Save the graph as a JSON file"
            aria-label="Save"
          >
            <Download size={16} />
            <span className="btn-label">Save</span>
          </button>
          <label className="circuit-button file-input-label" title="Import a graph (JSON file)">
            <Upload size={16} />
            <span className="btn-label">Import</span>
            <input
              type="file"
              accept=".json"
              onChange={importCircuit}
              style={{ display: 'none' }}
            />
          </label>
          <button
            className="circuit-button"
            onClick={() => rebuildFromRecipe(recipe, { record: true })}
            title="Rebuild the graph from the current recipe / code"
            aria-label="From recipe"
          >
            <RotateCcw size={16} className="btn-icon-only" />
            <span className="btn-label">From recipe</span>
          </button>
          <button className="circuit-button" onClick={undoGraph} disabled={locked || !pastRef.current.length} title="Undo (Ctrl+Z)" aria-label="Undo">
            <Undo2 size={16} />
          </button>
          <button className="circuit-button" onClick={redoGraph} disabled={locked || !futureRef.current.length} title="Redo (Ctrl+Shift+Z)" aria-label="Redo">
            <Redo2 size={16} />
          </button>
          <button className="circuit-button" onClick={autoLayout} disabled={locked} title="Auto layout" aria-label="Auto layout">
            <LayoutGrid size={16} />
          </button>
          <button className="circuit-button" onClick={() => fitToView()} title="Zoom to fit" aria-label="Zoom to fit">
            <Maximize2 size={16} />
          </button>
        </div>
        {graphNotice && <div className="circuit-notice" role="status" title={graphNotice}>{graphNotice}</div>}
        <div className="zoom-controls">
          <button 
            className="circuit-button"
            onClick={handleZoomIn}
            title="Zoom In (Ctrl+Scroll)"
          >
            <Plus size={16} />
          </button>
          <span className="zoom-level">{Math.round(zoom * 100)}%</span>
          <button 
            className="circuit-button"
            onClick={handleZoomOut}
            title="Zoom out (Ctrl+scroll)"
            aria-label="Zoom out"
          >
            <Minus size={16} />
          </button>
          <button 
            className="circuit-button"
            onClick={handleResetZoom}
            title="Reset zoom and pan"
            aria-label="Reset zoom and pan"
          >
            <Home size={16} />
          </button>
        </div>
        {isExecuting && <button type="button" className="circuit-button circuit-cancel circuit-cancel-compact" onClick={cancelRun} title="Cancel the running graph" aria-label="Cancel run">Cancel</button>}
        <button
          type="button"
          className="circuit-button circuit-info-btn"
          title={`Nodes: ${nodes.length}, connections: ${connections.length}, variables: ${variables.size}, sinks: ${outputSinks.size}${isExecuting ? ', running' : ''}${toolbarNote ? ` - ${toolbarNote}` : ''}`}
          aria-label="Graph info"
        >
          <Info size={16} />
          {isExecuting && <span className="info-running" aria-hidden="true" />}
        </button>
        <div className="circuit-stats">
          <span>Nodes: {nodes.length}</span>
          <span>Connections: {connections.length}</span>
          <span>Variables: {variables.size}</span>
          <span>Sinks: {outputSinks.size}</span>
          {isExecuting && <span className="executing-indicator">Running</span>}
          {isExecuting && <button type="button" className="circuit-button circuit-cancel" onClick={cancelRun} title="Cancel the running graph">Cancel</button>}
          {(() => { const fail = [...executionErrors.keys()].find((id) => !executionNeeds.has(id)); return fail ? <button type="button" className="circuit-button" onClick={() => showNode(fail)} title="Select and show the failing node"><LocateFixed size={14} /> Show failing node</button> : null; })()}
          {toolbarNote && <span className="circuit-toolbar-note" role="status">{toolbarNote}</span>}
        </div>
      </div>
      {toolbarExtra}
      <div 
        ref={canvasRef}
        className="circuit-canvas"
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onMouseDown={handleCanvasMouseDown}
        onMouseMove={(e) => { const r = canvasRef.current && canvasRef.current.getBoundingClientRect(); if (r) lastPointerRef.current = { x: e.clientX - r.left, y: e.clientY - r.top }; }}
        onMouseLeave={() => { lastPointerRef.current = null; }}
        onDoubleClick={(e) => {
          if (locked || e.target !== e.currentTarget) return;
          const r = canvasRef.current.getBoundingClientRect();
          const x = e.clientX - r.left; const y = e.clientY - r.top;
          setPicker({ x, y, gx: (x - panOffset.x) / zoom, gy: (y - panOffset.y) / zoom });
        }}
        style={{ cursor: isPanning ? 'grabbing' : 'grab' }}
      >
        <svg className="connections-layer">
          <g transform={`translate(${panOffset.x}, ${panOffset.y}) scale(${zoom})`}>
            {(() => { lanes = wireLanes(); return null; })()}
            {connections.map(conn => {
              const fromNode = nodes.find(n => n.id === conn.from);
              const toNode = nodes.find(n => n.id === conn.to);
              if (!fromNode || !toNode) return null;
              // Direct wires reuse the first pass; only routed wires get their lane.
              const g0 = firstGeo.get(conn.id);
              const { d, mid } = g0 && !g0.routed ? g0 : getConnectionGeometry(conn.from, conn.fromPort, conn.to, conn.toPort, lanes.get(conn.id));
              const label = `Connection ${fromNode.name} to ${toNode.name}${conn.toPort && conn.toPort !== 'input' ? ` (${conn.toPort})` : ''}`;
              return (
                <g
                  key={conn.id}
                  data-conn-id={conn.id}
                  className={`wire${wireHover === conn.id ? ' is-insert-target' : ''}${selectedWire === conn.id ? ' is-selected' : ''}`}
                  onClick={(e) => { e.stopPropagation(); setSelectedWire(conn.id); setSelectedNode(null); setInspectOpen(true); }}
                  tabIndex={-1}
                  role="button"
                  aria-label={`${label}. Press Delete to remove.`}
                  onKeyDown={(e) => {
                    if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); e.stopPropagation(); removeConnection(conn.id); }
                  }}
                  onMouseDown={(e) => { e.stopPropagation(); }}
                >
                  <title>{label}</title>
                  <path d={d} className="connection-hit" fill="none" />
                  <path d={d} className="connection-path" fill="none" stroke="#8b6cc1" strokeWidth="2" />
                  {/* Delete handle: shown on hover / focus of this wire only */}
                  <g
                    className="connection-disconnect-btn"
                    onMouseDown={(e) => { e.stopPropagation(); e.preventDefault(); removeConnection(conn.id); }}
                  >
                    <rect x={mid.x - 9} y={mid.y - 9} width="18" height="18" />
                    <path d={`M ${mid.x - 4} ${mid.y - 4} L ${mid.x + 4} ${mid.y + 4} M ${mid.x + 4} ${mid.y - 4} L ${mid.x - 4} ${mid.y + 4}`} />
                  </g>
                </g>
              );
            })}
            
            {connectionState.isConnecting && nodes.find(n => n.id === connectionState.fromNode) && (() => {
              const a = portAnchor(nodes.find(n => n.id === connectionState.fromNode), 'out', connectionState.fromPort);
              return (
                <path
                  d={`M ${a.x} ${a.y} L ${connectionState.mousePos.x} ${connectionState.mousePos.y}`}
                  className="connection-preview"
                  fill="none"
                  stroke="#8b6cc1"
                  strokeWidth="2"
                  strokeDasharray="5,5"
                />
              );
            })()}
          </g>
        </svg>


        {nodes.map(node => (
          <div
            key={node.id}
            data-node-id={node.id}
            ref={(el) => {
              const prevEl = nodeElRefs.current.get(node.id);
              if (prevEl && prevEl !== el && resizeObsRef.current) resizeObsRef.current.unobserve(prevEl);
              if (el) { nodeElRefs.current.set(node.id, el); if (resizeObsRef.current && prevEl !== el) resizeObsRef.current.observe(el); }
              else nodeElRefs.current.delete(node.id);
            }}
            tabIndex={(focusId && nodes.some((n) => n.id === focusId) ? focusId : (nodes[0] && nodes[0].id)) === node.id ? 0 : -1}
            role="group"
            aria-roledescription="node"
            aria-label={`${node.name} node${executionErrors.has(node.id) ? ', failed' : ''}. Arrows: move focus, Alt+arrows: move node, Enter: parameters, C: connections, Delete: remove`}
            onFocus={(e) => { if (e.target === e.currentTarget) { setFocusId(node.id); setSelectedNode(node.id); } }}
            onKeyDown={(e) => onNodeKeyDown(e, node)}
            className={`circuit-node ${node.type} ${selectedNode === node.id ? 'selected' : ''}${expandedNodes.has(node.id) ? ' is-expanded' : ' is-compact'}${(node.inputs || []).length <= 1 && (node.outputs || []).length <= 1 ? ' is-simple-ports' : ''}${zoom < OVERVIEW_ZOOM && !expandedNodes.has(node.id) ? ' is-overview' : ''}`}
            style={{
              left: node.position.x * zoom + panOffset.x,
              top: node.position.y * zoom + panOffset.y,
              transform: `scale(${zoom})`,
              transformOrigin: '0 0',
              // Semantic zoom: below 100% text is counter-scaled so it never drops under the floors.
              '--zi': zoom < 1 ? (1 / zoom).toFixed(4) : 1
            }}
            onMouseDown={(e) => handleMouseDown(e, node.id)}
            onClick={() => { setSelectedNode(node.id); setSelectedWire(null); setInspectOpen(true); }}
          >
            <div className="node-header">
              <div className="node-title-section">
                {isLoopNode(node) && ((node.loop.mode || 'repeat') === 'forEach' ? <Rows size={13} /> : <Repeat size={13} />)}
                <span className="node-title">{node.name}</span>
              </div>
              {node.inputFrom && <span className="node-chip node-input-from" title={`Input from $${node.inputFrom} (set in the Inspector)`}>in ${node.inputFrom}</span>}
              {node.type === 'operation' && node.outputs && node.outputs.length > 0 && !locked && (
                <StoreAsControl value={node.storeAs || ''} title="Store this node's output as a variable" passThrough={!!node.passThrough} onPassThrough onChange={(name, pass) => { commit(); setNodes((prev) => prev.map((x) => { if (x.id !== node.id) return x; const { storeAs, passThrough, ...rest } = x; return name ? { ...rest, storeAs: name, ...(pass ? { passThrough: true } : {}) } : rest; })); }} />
              )}
              {node.outputs && node.outputs.length > 0 && !locked && (
                <button
                  className="node-connect"
                  tabIndex={-1}
                  title="Connect to... (C)"
                  aria-label={`Connect ${node.name} to another node`}
                  onClick={(e) => { e.stopPropagation(); setConnectFrom({ nodeId: node.id, port: node.outputs[0] }); }}
                >
                  <Link2 size={12} />
                </button>
              )}
              {(node.type === 'operation' || node.type === 'variable' || node.type === 'sink') && !locked && (
                <button
                  className="node-delete"
                  title="Delete node (Del)"
                  aria-label={`Delete ${node.name}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    deleteNode(node.id);
                  }}
                >
                  <X size={12} />
                </button>
              )}
            </div>

            <div className="node-body">
              {node.inputs && (
                <div className="node-ports inputs">
                  {node.inputs.map(input => (
                    <div
                      key={input}
                      className="port input-port"
                      onMouseDown={(e) => handlePortMouseDown(e, node.id, input, 'input')}
                      onMouseUp={(e) => handlePortMouseUp(e, node.id, input, 'input')}
                    >
                      <div className="port-dot"></div>
                      <span className="port-label">{input}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* Per-node error surfacing (unconnected input, cycle, throw) */}
              {executionNeeds.has(node.id) && (
                <div className="node-state needs" title="Set this parameter (or wire it) to run the node">Needs {executionNeeds.get(node.id)}</div>
              )}
              {executionSkipped.has(node.id) && (
                <div className="node-state skipped">skipped: upstream {executionSkipped.get(node.id)} failed</div>
              )}
              {executionErrors.has(node.id) && !executionNeeds.has(node.id) && (/^(Main input|Input) not connected$/.test(executionErrors.get(node.id)) ? (
                // A node that is simply not wired yet is a neutral state, not a failure.
                <div className="node-state needs" title="Drag a wire into this node (or drop it on a wire)">not connected</div>
              ) : (
                <div className="node-error" title={executionErrors.get(node.id)}>
                  {executionErrors.get(node.id)}
                </div>
              ))}

              {/* Show value preview for all nodes (any result type coerced safely) */}
              {(() => {
                const raw = executionResults.has(node.id) ? executionResults.get(node.id) : node.value;
                const nodeValue = isBytesValue(raw) ? valuePreview(raw) : resultToString(raw);
                return nodeValue && !executionErrors.has(node.id) && (
                  <div className="node-value-preview" title={nodeValue.length > 4000 ? `${nodeValue.slice(0, 4000)}...` : nodeValue}>
                    {nodeValue.length > 300 ? nodeValue.slice(0, 300) : nodeValue}
                  </div>
                );
              })()}

              {/* Loop group node: what runs inside; edited in Linear. */}
              {isLoopNode(node) && (
                <div className="node-loop-summary">
                  <ol>
                    {loopNodeSummary(node.loop, opsMap.current).slice(0, 6).map((line, i) => <li key={i}>{line}</li>)}
                  </ol>
                  <small>Edit loop steps in Linear</small>
                </div>
              )}

              {/* Show execution status */}

              {node.parameters && Object.keys(node.parameters).length > 0 && (expandedNodes.has(node.id) ? (
                <div className="node-parameters">
                  {Object.entries(node.parameters)
                    .filter(([key]) => key !== 'variableManager') // Hide variableManager parameter
                    .filter(([key, value]) => allOptions.has(node.id) || isEssentialParam(node, key, value))
                    .map(([key, value]) => renderParamRow(node, key, value))}
                  {(() => {
                    const keys = Object.keys(node.parameters).filter((k) => k !== 'variableManager');
                    const hiddenOpts = keys.filter((k) => !isEssentialParam(node, k, node.parameters[k])).length;
                    const hiddenPorts = keys.filter((k) => !isCommonPort(node.operation?.id, k) && !connections.some((c) => c.to === node.id && c.toPort === k)).length;
                    if (!hiddenOpts && !hiddenPorts) return null;
                    return (
                      <div className="node-param-more">
                        {hiddenOpts > 0 && <button type="button" className="node-reveal-btn" onClick={(e) => { e.stopPropagation(); toggleIn(setAllOptions, node.id); }}>{allOptions.has(node.id) ? 'Fewer options' : `More options (${hiddenOpts})`}</button>}
                        {hiddenPorts > 0 && <button type="button" className="node-reveal-btn" title="Show a port for every parameter" onClick={(e) => { e.stopPropagation(); toggleIn(setAllPorts, node.id); }}>{allPorts.has(node.id) ? '- ports' : '+ ports'}</button>}
                      </div>
                    );
                  })()}
                </div>
              ) : (() => {
                // Compact node: wired parameters keep their port row; while a wire
                // is dragged every wireable parameter shows a port; up to two
                // parameter chips; all editing happens in the Inspector.
                const keys = Object.keys(node.parameters).filter((k) => k !== 'variableManager');
                const wired = new Set(connections.filter((c) => c.to === node.id && c.toPort && c.toPort !== 'input').map((c) => c.toPort));
                const dragging = connectionState.isConnecting && connectionState.fromNode !== node.id && !locked;
                const portKeys = keys.filter((k) => wired.has(k) || (dragging && (allPorts.has(node.id) || isCommonPort(node.operation?.id, k))));
                const chipKeys = node.type === 'variable' ? ['name', 'value'].filter((k) => keys.includes(k) && !wired.has(k))
                  : primaryParams(node, { isRequired: isRequiredParam, defaultOf: paramDefault, wired }).filter((k) => !portKeys.includes(k)).slice(0, 2);
                const chipValue = (k) => {
                  if (node.type === 'variable' && k === 'value') {
                    const nm = String((node.parameters || {}).name || '').replace(/^\$/, '');
                    const row = panelVarsRef.current.find((v) => v.name === nm);
                    const v = row ? row.value : node.parameters.value;
                    return v instanceof Uint8Array ? `file (${v.length} bytes)` : String(v == null ? '' : v);
                  }
                  const v = node.parameters[k];
                  return v && typeof v === 'object' ? (v.name || 'file') : String(v == null ? '' : v);
                };
                if (!portKeys.length && !chipKeys.length) return null;
                return (
                  <div className={`node-parameters is-compact${dragging ? ' is-dropping' : ''}`}>
                    {portKeys.map((k) => (wired.has(k) ? renderParamRow(node, k, node.parameters[k]) : (
                      <div key={k} className="parameter-row is-port-only" data-param={k}>
                        <div className="parameter-input-port">
                          <div className="port input-port parameter-port" onMouseDown={(e) => handlePortMouseDown(e, node.id, k, 'parameter')} onMouseUp={(e) => handlePortMouseUp(e, node.id, k, 'parameter')} title={`Connect data to ${k} parameter`}><div className="port-dot"></div></div>
                          <label>{paramDef(node.operation?.id, k)?.label || k}</label>
                        </div>
                      </div>
                    )))}
                    {chipKeys.length > 0 && (
                      <div className="node-chips">
                        {chipKeys.map((k) => { const v = chipValue(k); return <span key={k} className="node-chip" title={`${paramDef(node.operation?.id, k)?.label || k}: ${v.length > 300 ? `${v.slice(0, 300)}...` : v}`}>{node.type === 'variable' && k === 'name' ? `$${v}` : `${paramDef(node.operation?.id, k)?.label || k}: ${v.length > 22 ? `${v.slice(0, 20)}...` : v || '-'}`}</span>; })}
                      </div>
                    )}
                  </div>
                );
              })())}

              {node.outputs && (
                <div className="node-ports outputs">
                  {node.outputs.map(output => (
                    <div
                      key={output}
                      className="port output-port"
                      onMouseDown={(e) => handlePortMouseDown(e, node.id, output, 'output')}
                      onMouseUp={(e) => handlePortMouseUp(e, node.id, output, 'output')}
                    >
                      <span className="port-label">{output}</span>
                      <div className="port-dot"></div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ))}

        {/* {nodes.length === 2 && ( */}
          {/* <div className="canvas-overlay"> */}
            {/* <div className="canvas-info"> */}
              {/* <span>Drag operations from sidebar to create circuit nodes</span> */}
              {/* <br /> */}
              {/* <small>Connect the Input node to operations, then to the Output node</small> */}
            {/* </div> */}
          {/* </div> */}
        {/* )} */}
      </div>
        {wireChooser && (() => {
          const fromNode = nodes.find((n) => n.id === wireChooser.from);
          const toNode = nodes.find((n) => n.id === wireChooser.nodeId);
          if (!fromNode || !toNode) return null;
          return (
            <div className="connect-dialog wire-chooser" role="dialog" aria-label={`Connect ${fromNode.name} output to`} onKeyDown={(e) => { if (e.key === 'Escape') { e.preventDefault(); setWireChooser(null); } }}>
              <div className="connect-dialog-title">Connect {fromNode.name} output to {toNode.name}:</div>
              <div className="wire-chooser-options">
                <button type="button" className="circuit-button" autoFocus onClick={() => chooseWire('input')}>Input</button>
                {wireChooser.ports.map((p) => (
                  <button type="button" key={p} className="circuit-button" onClick={() => chooseWire(p)}>{(paramDef(toNode.operation?.id, p) || {}).label || p}</button>
                ))}
                <button type="button" className="circuit-button" onClick={() => chooseWire('none')}>Leave unconnected</button>
              </div>
            </div>
          );
        })()}
        {nodes.length <= 2 && !nodes.some((n) => n.type === 'operation') && <div className="canvas-empty-hint">Search or drag an operation</div>}
        {connectFrom && (() => {
          const fromNode = nodes.find((n) => n.id === connectFrom.nodeId);
          const q = connectFilter.trim().toLowerCase();
          const targets = (connectFrom.port ? connectTargets(connectFrom.nodeId) : [])
            .filter((t) => connectAll || !/\|[A-Za-z]*Format\|parameter$/.test(t.value))
            .filter((t) => !q || t.label.toLowerCase().includes(q));
          return (
            <div className="connect-dialog" role="dialog" aria-modal="true" aria-label={`Connections of ${fromNode ? fromNode.name : ''}`} onKeyDown={(e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setConnectFrom(null); focusNode(connectFrom.nodeId); } }}>
              <div className="connect-dialog-title">Connect {fromNode ? fromNode.name : ''} to</div>
              {!(fromNode && fromNode.outputs && fromNode.outputs.length) && <div className="connect-dialog-subtitle">This node has no outputs</div>}
              {fromNode && fromNode.outputs && fromNode.outputs.length > 1 && (
                <select aria-label="From output" value={connectFrom.port} onChange={(e) => setConnectFrom({ ...connectFrom, port: e.target.value })}>
                  {fromNode.outputs.map((o) => <option key={o} value={o}>{o}</option>)}
                </select>
              )}
              {connectFrom.port && (
                <div className="connect-filter-row">
                  <input type="text" autoFocus className="connect-filter" placeholder="Filter targets" aria-label="Filter targets" value={connectFilter} onChange={(e) => setConnectFilter(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'ArrowDown') { e.preventDefault(); const sel = document.getElementById('connect-target-select'); if (sel) sel.focus(); } if (e.key === 'Enter' && targets[0]) { e.preventDefault(); connectByKeyboard(connectFrom.nodeId, connectFrom.port, targets[0].value); } }} />
                  <label className="connect-all"><input type="checkbox" checked={connectAll} onChange={(e) => setConnectAll(e.target.checked)} /> All parameters</label>
                </div>
              )}
              {targets.length > 0 && (
              <select
                key={`sel-${q}-${connectAll}`}
                size={Math.min(8, Math.max(2, targets.length))}
                aria-label="Target port"
                defaultValue={targets[0] ? targets[0].value : ''}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && e.currentTarget.value) { e.preventDefault(); connectByKeyboard(connectFrom.nodeId, connectFrom.port, e.currentTarget.value); }
                  if (e.key === 'Escape') { e.preventDefault(); setConnectFrom(null); focusNode(connectFrom.nodeId); }
                }}
                onDoubleClick={(e) => { if (e.currentTarget.value) connectByKeyboard(connectFrom.nodeId, connectFrom.port, e.currentTarget.value); }}
                id="connect-target-select"
              >
                {targets.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
              </select>
              )}
              {(() => {
                const mine = connections.filter((c) => c.from === connectFrom.nodeId || c.to === connectFrom.nodeId);
                if (!mine.length) return null;
                const nm = (id) => (nodes.find((n) => n.id === id) || {}).name || id;
                return (
                  <div className="connect-existing">
                    <div className="connect-dialog-subtitle">Connections</div>
                    <ul>
                      {mine.map((c) => (
                        <li key={c.id}>
                          <span>{nm(c.from)} {c.fromPort && c.fromPort !== 'output' ? `(${c.fromPort}) ` : ''}to {nm(c.to)}{c.toPort && c.toPort !== 'input' ? ` - ${(paramDef((nodes.find((n) => n.id === c.to) || {}).operation?.id, c.toPort) || {}).label || c.toPort}` : ''}</span>
                          <button type="button" className="circuit-button" aria-label={`Remove connection ${nm(c.from)} to ${nm(c.to)}`} onClick={() => { removeConnection(c.id); if (c.kind === 'parameter') { try { variableManager.disconnectParameter(c.to, c.toPort); } catch { /* ignore */ } } setToolbarNote(`Removed connection ${nm(c.from)} to ${nm(c.to)}`); requestAnimationFrame(() => { const d = document.querySelector('.connect-dialog'); const nxt = d && (d.querySelector('.connect-existing li button') || d.querySelector('.connect-dialog-actions button:last-child')); if (nxt) nxt.focus(); }); }}>Remove</button>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })()}
              <div className="connect-dialog-actions">
                {targets.length > 0 && <button type="button" className="circuit-button primary" onClick={() => { const el = document.getElementById('connect-target-select'); if (el && el.value) connectByKeyboard(connectFrom.nodeId, connectFrom.port, el.value); }}>Connect</button>}
                <button type="button" className="circuit-button" autoFocus={targets.length === 0} onClick={() => { setConnectFrom(null); focusNode(connectFrom.nodeId); }}>Close</button>
              </div>
            </div>
          );
        })()}
        {/* Output Sinks Panel */}
        {outputSinks.size > 0 && (
          <div className="sinks-panel">
            <div className="sinks-panel-header">
              <h4>Output sinks</h4>
            </div>
            <div className="sinks-list">
              {Array.from(outputSinks.entries()).map(([sinkKey, sink]) => {
                const label = sink.label || sinkKey;
                const text = sink.text || '';
                const oneLine = text.replace(/\r\n|\n|\r/g, ' \u21b5 ');
                const open = expandedSink === sinkKey;
                return (
                  <div key={sinkKey} className={`sink-item${open ? ' is-open' : ''}`}>
                    <button type="button" className="sink-label" onClick={() => setExpandedSink(open ? null : sinkKey)} aria-expanded={open} title={open ? 'Collapse' : 'Show the full value'}>{label}</button>
                    {!sink.connected ? <span className="sink-value is-muted">not connected</span>
                      : <span className="sink-value" title={oneLine.length > 400 ? `${oneLine.slice(0, 400)}...` : oneLine}>{oneLine.slice(0, 200)}</span>}
                    {sink.connected && <span className="sink-size">{text.length.toLocaleString('en-US')} chars</span>}
                    {sinkLabelClash(nodes, sink.nodeId, label) && <span className="sink-dup" title={sinkLabelClash(nodes, sink.nodeId, label)}>duplicate label</span>}
                  </div>
                );
              })}
            </div>
            {expandedSink && outputSinks.get(expandedSink) && outputSinks.get(expandedSink).connected && (
              <div className="sink-full-wrap">
                <div className="sink-full-actions">
                  <SendToMenu getValue={() => { const sk = outputSinks.get(expandedSink); const v = sk && executionResults.get(sk.nodeId); return v !== undefined ? v : (sk ? sk.text : ''); }} meta={{ name: `${(outputSinks.get(expandedSink).label || 'sink').replace(/[^A-Za-z0-9]+/g, '-')}.bin` }} targets={['workbench', 'files', 'data', 'steganography']} />
                </div>
                <pre className="sink-full">{(outputSinks.get(expandedSink).text || '').slice(0, 20000)}</pre>
              </div>
            )}
          </div>
        )}
      {picker && (
        <OpPicker operations={operations} preferIds={POPULAR_OPS} title={picker.fromNode ? `Add after ${(nodes.find((n) => n.id === picker.fromNode) || {}).name || 'node'}` : 'Add here'}
          placeholder="Search an operation" onPick={addAtCursor} onClose={() => setPicker(null)}
          style={{ left: Math.max(8, Math.min(picker.x, ((canvasRef.current && canvasRef.current.clientWidth) || 600) - 310)), top: Math.max(8, picker.y + ((canvasRef.current && canvasRef.current.offsetTop) || 0)) }} />
      )}
      {(() => {
        const selNode = selectedNode ? nodes.find((n) => n.id === selectedNode) : null;
        const selWire = !selNode && selectedWire ? connections.find((c) => c.id === selectedWire) : null;
        if (!selNode && !selWire) return null;
        const el = (
          <GraphInspector
            node={selNode}
            wire={selWire}
            nodes={nodes}
            operations={operations}
            locked={locked}
            getValue={(id) => (executionResults.has(id) ? executionResults.get(id) : undefined)}
            getError={(id) => (executionErrors.has(id) && !executionNeeds.has(id) ? executionErrors.get(id) : '')}
            renderParams={selNode && selNode.parameters && Object.keys(selNode.parameters).filter((k) => k !== 'variableManager').length ? () => Object.entries(selNode.parameters).filter(([k]) => k !== 'variableManager').map(([k, v]) => renderParamRow(selNode, k, v, { inInspector: true })) : null}
            storeAsControl={selNode && selNode.type === 'operation' && !locked ? <><InputFromControl value={selNode.inputFrom || ''} title="Take this node's input from a variable" onChange={(name) => { commit(); setNodes((prev) => prev.map((x) => { if (x.id !== selNode.id) return x; const { inputFrom, ...rest } = x; return name ? { ...rest, inputFrom: name } : rest; })); }} /><StoreAsControl value={selNode.storeAs || ''} title="Store this node's output as a variable" passThrough={!!selNode.passThrough} onPassThrough onChange={(name, pass) => { commit(); setNodes((prev) => prev.map((x) => { if (x.id !== selNode.id) return x; const { storeAs, passThrough, ...rest } = x; return name ? { ...rest, storeAs: name, ...(pass ? { passThrough: true } : {}) } : rest; })); }} /></> : null}
            onClose={() => { setSelectedNode(null); setSelectedWire(null); }}
            onDuplicate={duplicateSelected}
            onDelete={() => selNode && deleteNode(selNode.id)}
            onReplace={(op) => selNode && replaceOperation(selNode.id, op)}
            onShow={selNode ? () => showNode(selNode.id) : null}
            expandedOnCanvas={!!selNode && expandedNodes.has(selNode.id)}
            onToggleExpand={selNode ? () => toggleExpanded(selNode.id) : null}
          />
        );
        if (wideInspector && inspectorSlot) return createPortal(el, inspectorSlot);
        if (!inspectOpen) return null;
        return <div className="graph-inspector-overlay">{React.cloneElement(el, {})}</div>;
      })()}
    </div>
  );
};

export default CircuitCanvas;