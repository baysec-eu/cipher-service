// Pure helpers for the Graph view (CircuitCanvas): loop group nodes, chain
// auto-layout, drop placement without overlap and node removal that keeps a
// simple chain connected. No React, no DOM, no JSON imports: loadable in plain
// Node for unit tests.

export const NODE_WIDTH = 220; // compact node width (Tier II)
export const NODE_GAP_X = 70;
export const NODE_GAP_Y = 50;

// Operation id prefix of a loop group node. The full id is unique per node
// (`__loop__:<nodeId>`) so the executor can find the loop step it stands for.
export const LOOP_OP_PREFIX = '__loop__:';

export const isLoopNode = (node) => !!(node && node.loop && node.loop.kind === 'loop');

const clone = (v) => JSON.parse(JSON.stringify(v));

// Short label for a loop group node, e.g. "For each line (1 step)".
export function loopNodeLabel(loop) {
  const n = countLoopOps(loop);
  const inner = `${n} step${n === 1 ? '' : 's'}`;
  if ((loop.mode || 'repeat') === 'forEach') {
    const d = loop.delimiter === '' ? 'char' : (loop.delimiter === '\n' || loop.delimiter === undefined ? 'line' : JSON.stringify(loop.delimiter));
    return `For each ${d} (${inner})`;
  }
  return `Repeat x${loop.times != null ? loop.times : '?'} (${inner})`;
}

function countLoopOps(loop) {
  let n = 0;
  for (const s of (loop.steps || [])) n += (s && s.kind === 'loop') ? countLoopOps(s) : 1;
  return n;
}

// Names of the operations inside a loop, for the node summary.
export function loopNodeSummary(loop, opsIndex = null, depth = 0) {
  const out = [];
  for (const s of (loop.steps || [])) {
    if (s && s.kind === 'loop') {
      out.push(`${'  '.repeat(depth)}${loopNodeLabel(s)}`);
      out.push(...loopNodeSummary(s, opsIndex, depth + 1));
    } else if (s) {
      const op = opsIndex && opsIndex.get ? opsIndex.get(s.id) : null;
      out.push(`${'  '.repeat(depth)}${s.name || (op && op.name) || s.id}`);
    }
  }
  return out;
}

export function makeLoopNode(loopStep, nodeId, position = { x: 0, y: 0 }) {
  const loop = clone(loopStep);
  return {
    id: nodeId,
    type: 'operation',
    name: loopNodeLabel(loop),
    operation: { id: `${LOOP_OP_PREFIX}${nodeId}`, name: loopNodeLabel(loop), type: 'loop', params: [] },
    loop,
    position,
    inputs: ['input'],
    outputs: ['output'],
    parameters: {}
  };
}

// Wrap applyOperation so loop group nodes run their loop through the recipe
// engine (chainOperations), and every other node dispatches as before.
// "$name" parameter values of loop child steps, resolved like normal node
// parameters (variableManager.getVariable). Unknown names stay literal.
export function resolveLoopVariables(loop, getVariable) {
  if (!getVariable) return loop;
  const walk = (st) => {
    if (!st || typeof st !== 'object') return st;
    if (st.kind === 'loop') return { ...st, steps: (st.steps || []).map(walk) };
    if (!st.params) return st;
    const params = {};
    for (const [k, v] of Object.entries(st.params)) {
      if (typeof v === 'string' && /^\$[A-Za-z_][\w-]*$/.test(v.trim())) {
        const val = getVariable(v.trim().slice(1));
        params[k] = val !== undefined ? val : v;
      } else params[k] = v;
    }
    return { ...st, params };
  };
  return walk(loop);
}

export function makeLoopAwareApply(nodes, applyOperation, chainOperations, variableManager = null) {
  const loops = new Map();
  for (const n of (nodes || [])) {
    if (isLoopNode(n) && n.operation && n.operation.id) loops.set(n.operation.id, n.loop);
  }
  const getVar = variableManager && typeof variableManager.getVariable === 'function' ? (name) => variableManager.getVariable(name) : null;
  return async (opId, input, params, opts) => {
    if (typeof opId === 'string' && opId.startsWith(LOOP_OP_PREFIX)) {
      const loop = loops.get(opId);
      if (!loop) throw new Error('Loop definition missing');
      return chainOperations(input, [resolveLoopVariables(loop, getVar)], opts);
    }
    return applyOperation(opId, input, params, opts);
  };
}

// Approximate rendered height of a node (header + port + preview + params).
// `sizes` (optional { nodeId: px height | { w, h } }) holds measured DOM
// sizes and wins over the estimate.
const measured = (sizes, id) => (sizes ? sizes[id] : null);
export function nodeWidth(node, sizes = null) {
  const m = node ? measured(sizes, node.id) : null;
  return (m && typeof m === 'object' && m.w) ? Math.max(NODE_WIDTH, m.w) : NODE_WIDTH;
}
export function estimateNodeHeight(node, heights = null) {
  if (!node) return 150;
  const m = measured(heights, node.id);
  if (m) return typeof m === 'object' ? m.h : m;
  // Unmeasured: compact node sizes (header + preview + chips).
  if (node.type === 'input' || node.type === 'output') return 100;
  if (isLoopNode(node)) return 120 + Math.min(6, countLoopOps(node.loop)) * 20;
  const params = Object.keys(node.parameters || {}).filter((k) => k !== 'variableManager').length;
  return 100 + (params ? 26 : 0);
}

// Order nodes along the main data chain starting at `input`; nodes that are not
// on the chain follow in their original order.
export function chainOrder(nodes, connections) {
  const byId = new Map((nodes || []).map((n) => [n.id, n]));
  const next = new Map();
  for (const c of (connections || [])) {
    if (c.kind === 'parameter' || (c.toPort && c.toPort !== 'input')) continue;
    if (!next.has(c.from)) next.set(c.from, c.to);
  }
  const order = [];
  const seen = new Set();
  let cur = byId.has('input') ? 'input' : null;
  while (cur && byId.has(cur) && !seen.has(cur)) {
    if (cur === 'output') break;
    seen.add(cur);
    order.push(cur);
    cur = next.get(cur);
  }
  for (const n of (nodes || [])) {
    if (!seen.has(n.id) && n.id !== 'output') { seen.add(n.id); order.push(n.id); }
  }
  if (byId.has('output')) order.push('output');
  return order;
}

// Lay nodes out left to right in chain order, wrapping into rows of `perRow`
// so a long recipe grows downwards instead of running off-canvas.
export function layoutNodes(nodes, connections, { perRow = 4, originX = 40, originY = 40, heights = null } = {}) {
  const cols = Math.max(2, Math.floor(perRow) || 4);
  const order = chainOrder(nodes, connections);
  const byId = new Map((nodes || []).map((n) => [n.id, n]));
  const pos = new Map();
  // Column widths: the widest node that lands in each column.
  const colW = Array.from({ length: cols }, () => NODE_WIDTH);
  order.forEach((id, i) => { colW[i % cols] = Math.max(colW[i % cols], nodeWidth(byId.get(id), heights)); });
  const colX = [];
  colW.reduce((x, w, c) => { colX[c] = x; return x + w + NODE_GAP_X; }, originX);
  let y = originY;
  for (let r = 0; r * cols < order.length; r++) {
    const row = order.slice(r * cols, (r + 1) * cols);
    let rowH = 0;
    row.forEach((id, c) => {
      pos.set(id, { x: colX[c], y });
      rowH = Math.max(rowH, estimateNodeHeight(byId.get(id), heights));
    });
    y += rowH + NODE_GAP_Y;
  }
  return (nodes || []).map((n) => (pos.has(n.id) ? { ...n, position: pos.get(n.id) } : n));
}

// How many node columns fit a canvas of the given pixel width.
export function columnsForWidth(width, zoom = 1) {
  const w = Math.max(0, (Number(width) || 0) / (zoom || 1) - 40);
  return Math.max(2, Math.floor((w + NODE_GAP_X) / (NODE_WIDTH + NODE_GAP_X)));
}

const overlaps = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

// First free spot at (or near) the requested position: if the new node would
// overlap another node, step down (then right) until it does not.
export function findFreePosition(nodes, x, y, height = 160, heights = null) {
  const boxes = (nodes || []).map((n) => ({ x: n.position.x, y: n.position.y, w: nodeWidth(n, heights), h: estimateNodeHeight(n, heights) }));
  const start = { x: Math.max(0, Math.round(x)), y: Math.max(0, Math.round(y)) };
  for (let col = 0; col < 8; col++) {
    let cand = { x: start.x + col * (NODE_WIDTH + NODE_GAP_X), y: start.y, w: NODE_WIDTH, h: height };
    for (let tries = 0; tries < 40; tries++) {
      const hit = boxes.find((b) => overlaps(cand, { x: b.x - 10, y: b.y - 10, w: b.w + 20, h: b.h + 20 }));
      if (!hit) return { x: cand.x, y: cand.y };
      cand = { ...cand, y: hit.y + hit.h + 20 };
    }
  }
  return start;
}

// Remove a node. When it sits in a simple chain (one main-data wire in, one or
// more out) its predecessor is reconnected to each successor so later steps
// keep their input. Parameter wires from the removed node are dropped.
export function removeNodeReconnect(nodes, connections, nodeId) {
  const isData = (c) => c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
  const inbound = (connections || []).filter((c) => c.to === nodeId && isData(c));
  const outbound = (connections || []).filter((c) => c.from === nodeId && isData(c));
  let rest = (connections || []).filter((c) => c.from !== nodeId && c.to !== nodeId);
  if (inbound.length === 1) {
    const src = inbound[0];
    const byId = new Map((nodes || []).map((n) => [n.id, n]));
    for (const o of outbound) {
      // Never re-wire a sink: it would show another node's value under its
      // label (e.g. plaintext under "sha"). It stays "not connected".
      const target = byId.get(o.to);
      if (target && target.type === 'sink') continue;
      const exists = rest.some((c) => c.from === src.from && c.to === o.to && (c.toPort || 'input') === (o.toPort || 'input'));
      if (exists || src.from === o.to) continue;
      rest = [...rest, {
        id: `conn-${src.from}-${o.to}-${Math.random().toString(36).slice(2, 7)}`,
        from: src.from, fromPort: src.fromPort || 'output', to: o.to, toPort: o.toPort || 'input', kind: 'data'
      }];
    }
  }
  return { nodes: (nodes || []).filter((n) => n.id !== nodeId), connections: rest };
}

// Bounding box of all nodes (graph coordinates).
export function graphBounds(nodes, heights = null) {
  if (!nodes || !nodes.length) return { x: 0, y: 0, w: 0, h: 0 };
  let minX = Infinity; let minY = Infinity; let maxX = -Infinity; let maxY = -Infinity;
  for (const n of nodes) {
    minX = Math.min(minX, n.position.x);
    minY = Math.min(minY, n.position.y);
    maxX = Math.max(maxX, n.position.x + nodeWidth(n, heights));
    maxY = Math.max(maxY, n.position.y + estimateNodeHeight(n, heights));
  }
  return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

// Zoom and pan that fit every node into a viewport of the given size.
export function fitView(nodes, width, height, { pad = 24, maxZoom = 1, minZoom = 0.3, heights = null } = {}) {
  const b = graphBounds(nodes, heights);
  if (!b.w || !b.h || !width || !height) return { zoom: 1, pan: { x: 0, y: 0 } };
  const zoom = Math.max(minZoom, Math.min(maxZoom, (width - pad * 2) / b.w, (height - pad * 2) / b.h));
  return { zoom, pan: { x: pad - b.x * zoom, y: pad - b.y * zoom } };
}

// Column count whose wrapped layout fits the viewport at the largest zoom
// (so a long chain uses the canvas width instead of one tall column).
export function bestColumns(nodes, connections, width, height, sizes = null, minZoom = 0.8) {
  const n = (nodes || []).length;
  if (!width || !height || n < 3) return columnsForWidth(width || 1000);
  // One row when the whole chain fits the width at 100%.
  const oneRow = layoutNodes(nodes, connections, { perRow: n, heights: sizes });
  if (graphBounds(oneRow, sizes).w + 48 <= width) return n;
  let best = { cols: 2, zoom: -1 };
  let widestFitting = 2;
  for (let cols = 2; cols <= Math.min(n, 10); cols++) {
    const laid = layoutNodes(nodes, connections, { perRow: cols, heights: sizes });
    const { zoom } = fitView(laid, width, height, { heights: sizes, maxZoom: 1, minZoom: 0 });
    if (zoom > best.zoom + 0.01) best = { cols, zoom };
    // Widest layout whose width still fits at the readable zoom floor.
    if (graphBounds(laid, sizes).w * minZoom + 48 <= width) widestFitting = cols;
  }
  // When nothing fits at the floor, overflow only downwards (vertical pan /
  // wheel scroll) instead of off to the right.
  return best.zoom >= minZoom ? best.cols : widestFitting;
}

// Can this graph be expressed as a linear recipe without losing anything?
// Linear = one chain input -> ... (-> output), no other nodes, no branches,
// no parameter wires, no sinks or variable nodes. Returns
// { linear, reason, extra } where `extra` counts nodes off the main chain.
export function analyzeGraphShape(nodes, connections) {
  const ns = nodes || [];
  const cs = connections || [];
  const isData = (c) => c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
  const reasons = [];
  if (ns.some((n) => n.type === 'sink' || n.type === 'variable')) reasons.push('output sinks or variables');
  if (cs.some((c) => !isData(c))) reasons.push('parameter wires');
  const outCount = new Map(); const inCount = new Map();
  for (const c of cs.filter(isData)) {
    outCount.set(c.from, (outCount.get(c.from) || 0) + 1);
    inCount.set(c.to, (inCount.get(c.to) || 0) + 1);
  }
  if ([...outCount.values()].some((v) => v > 1) || [...inCount.values()].some((v) => v > 1)) reasons.push('branches');
  // Main chain from input.
  const next = new Map();
  for (const c of cs.filter(isData)) if (!next.has(c.from)) next.set(c.from, c.to);
  const onChain = new Set(['input', 'output']);
  let cur = 'input';
  while (next.has(cur) && !onChain.has(next.get(cur))) { cur = next.get(cur); onChain.add(cur); }
  const off = ns.filter((n) => !onChain.has(n.id));
  if (off.length) reasons.push(`${off.length} node${off.length === 1 ? '' : 's'} off the main chain`);
  const extra = off.length + ns.filter((n) => onChain.has(n.id) && (n.type === 'sink' || n.type === 'variable')).length;
  return { linear: reasons.length === 0, reason: reasons.join(', '), extra };
}

// Do any two nodes overlap (estimated or measured sizes)?
export function nodesOverlap(nodes, sizes = null) {
  const boxes = (nodes || []).map((n) => ({ id: n.id, x: n.position.x, y: n.position.y, w: nodeWidth(n, sizes), h: estimateNodeHeight(n, sizes) }));
  for (let i = 0; i < boxes.length; i++) {
    for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i]; const b = boxes[j];
      if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) return true;
    }
  }
  return false;
}

// Next free Output Sink label: "sink 1", "sink 2" ... (never "Output").
export function uniqueSinkLabel(nodes) {
  const used = new Set((nodes || []).filter((n) => n.operation && n.operation.id === 'output_sink').map((n) => String((n.parameters && n.parameters.label) || 'Output').trim().toLowerCase()));
  for (let i = 1; i < 10000; i++) if (!used.has(`sink ${i}`)) return `sink ${i}`;
  return `sink ${Date.now()}`;
}

// Is `label` already used by another Output Sink (case-insensitive)? "Output"
// is reserved for the sink that feeds the main Output.
export function sinkLabelClash(nodes, nodeId, label) {
  const want = String(label || '').trim().toLowerCase();
  if (!want) return 'a sink needs a label';
  const other = (nodes || []).find((n) => n.id !== nodeId && n.operation && n.operation.id === 'output_sink' && String((n.parameters && n.parameters.label) || 'Output').trim().toLowerCase() === want);
  return other ? `label "${label}" is already used by another sink` : '';
}

// Nodes on the main data chain (input -> ... following the first data wire).
export function mainChainIds(nodes, connections) {
  const isData = (c) => c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
  const next = new Map();
  for (const c of connections || []) if (isData(c) && !next.has(c.from)) next.set(c.from, c.to);
  const out = new Set(['input']);
  let cur = 'input';
  while (next.has(cur) && !out.has(next.get(cur))) { cur = next.get(cur); out.add(cur); }
  return out;
}

/**
 * Where a node added from the sidebar goes. With a selected node: wire it
 * from the selection - INSERT after it when the selection is on the main chain
 * and already feeds something (and the new node has an output), else BRANCH
 * off it (never stealing its downstream wire). Without a selection: append at
 * the chain end in front of Output (a node without outputs branches off).
 * Returns { prevId, connections, mode: 'insert'|'branch'|'append' }.
 */
export function planAdd(nodes, connections, newNode, selectedId = null) {
  const ns = nodes || []; const cs = connections || [];
  const byId = new Map(ns.map((n) => [n.id, n]));
  const isData = (c) => c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
  const hasOut = !!(newNode.outputs && newNode.outputs.length);
  const hasIn = !!(newNode.inputs && newNode.inputs.length);
  const wire = (from, to, toPort = 'input', fromPort = 'output') => ({ id: `conn-${from}-${to}-${Math.random().toString(36).slice(2, 7)}`, from, fromPort, to, toPort, kind: 'data' });
  const outputHasInput = (list) => list.some((c) => c.to === 'output' && isData(c));
  const sel = selectedId ? byId.get(selectedId) : null;
  const selOk = sel && sel.id !== 'output' && sel.type !== 'sink' && ((sel.outputs && sel.outputs.length) || sel.type === 'input');
  if (selOk) {
    const outs = cs.filter((c) => c.from === sel.id && isData(c));
    const onMain = mainChainIds(ns, cs).has(sel.id);
    if (hasOut && hasIn && outs.length && onMain) {
      const rest = cs.filter((c) => !outs.includes(c));
      return { prevId: sel.id, mode: 'insert', connections: [...rest, wire(sel.id, newNode.id), ...outs.map((o) => wire(newNode.id, o.to, o.toPort || 'input', newNode.outputs[0]))] };
    }
    let next = hasIn ? [...cs, wire(sel.id, newNode.id)] : cs;
    if (hasOut && !outs.length && byId.has('output') && !outputHasInput(next)) next = [...next, wire(newNode.id, 'output', 'input', newNode.outputs[0])];
    return { prevId: sel.id, mode: 'branch', connections: next };
  }
  const intoOutput = cs.find((c) => c.to === 'output' && isData(c));
  let prevId = intoOutput ? intoOutput.from : null;
  if (!prevId) {
    const order = chainOrder(ns, cs).filter((id) => id !== 'output');
    prevId = [...order].reverse().find((id) => { const n = byId.get(id); return n && (n.type === 'input' || (n.outputs && n.outputs.length)); }) || 'input';
  }
  if (!hasOut) return { prevId, mode: 'branch', connections: hasIn && byId.has(prevId) ? [...cs, wire(prevId, newNode.id)] : cs };
  let next = cs.filter((c) => c !== intoOutput);
  if (hasIn && byId.has(prevId)) next = [...next, wire(prevId, newNode.id)];
  if (byId.has('output')) next = [...next, wire(newNode.id, 'output', 'input', newNode.outputs[0])];
  return { prevId, mode: 'append', connections: next };
}

/** Nearest node in an arrow-key direction (keyboard focus model). */
export function neighbourInDirection(nodes, node, key) {
  if (!node) return null;
  const cx = node.position.x; const cy = node.position.y;
  let best = null; let bestScore = Infinity;
  for (const n of nodes || []) {
    if (n.id === node.id) continue;
    const dx = n.position.x - cx; const dy = n.position.y - cy;
    const along = key === 'ArrowRight' ? dx : key === 'ArrowLeft' ? -dx : key === 'ArrowDown' ? dy : -dy;
    const across = key === 'ArrowRight' || key === 'ArrowLeft' ? Math.abs(dy) : Math.abs(dx);
    if (along <= 4) continue;
    const score = along + across * 2;
    if (score < bestScore) { bestScore = score; best = n; }
  }
  return best;
}

// ---- Graph edit history (undo / redo), shared by the canvas and tests ----
// h = { past: [], future: [], last: { key, at } }; arrays are mutated in place.
export const HISTORY_LIMIT_DEFAULT = 100;
/** Record `snap` before a change; same `key` within 1 s merges (typing). Returns true when a step was added. */
export function historyCommit(h, snap, key = null, now = Date.now(), limit = HISTORY_LIMIT_DEFAULT) {
  if (key && h.last.key === key && now - h.last.at < 1000) { h.last.at = now; return false; }
  h.last.key = key; h.last.at = now;
  h.past.push(snap);
  if (h.past.length > limit) h.past.shift();
  h.future.length = 0;
  return true;
}
/** Undo: returns the snapshot to restore (current goes to future), or null. */
export function historyUndo(h, current) {
  if (!h.past.length) return null;
  h.future.push(current);
  h.last.key = null; h.last.at = 0;
  return h.past.pop();
}
/** Redo: returns the snapshot to restore (current goes to past), or null. */
export function historyRedo(h, current) {
  if (!h.future.length) return null;
  h.past.push(current);
  h.last.key = null; h.last.at = 0;
  return h.future.pop();
}

/**
 * Graph run with run variables (plain data, sent to the worker):
 * - Variable node: its value = input wire, else its typed value, else the
 *   current value of that name; it (re)sets the variable;
 * - variable sink (via onNodeResult): stores the wired value under its name;
 * - any other node runs through runStep(opId, value, params, { variables })
 *   ("$name" parameters are resolved by the engine);
 * - loop group nodes run through runChain(value, [loop], { variables }).
 * `secretNames`: variables that are secret (user flag / taint) - passed with
 * secret: true so the engine taints their readers.
 */
export function makeGraphRunner({ nodes, runStep, runChain, initialVars = {}, secretNames = new Set(), taintedIds = new Set() }) {
  const vars = { ...initialVars };
  const loops = new Map();
  for (const n of (nodes || [])) if (isLoopNode(n) && n.operation && n.operation.id) loops.set(n.operation.id, n.loop);
  const isEmpty = (v) => v === undefined || v === null || v === '' || (v && v.kind === 'bytes' && v.bytes && v.bytes.length === 0);
  const setVar = (name, value, secret = false) => { vars[name] = { value: value === undefined || value === null ? '' : value, ...(secret || secretNames.has(name) ? { secret: true } : {}) }; };
  const computed = new Map(); // name -> stored from a node output (not persisted)
  const apply = async (opId, input, params = {}, opts = {}) => {
    const signal = opts && opts.signal;
    if (typeof opId === 'string' && opId.startsWith(LOOP_OP_PREFIX)) {
      const loop = loops.get(opId);
      if (!loop) throw new Error('Loop definition missing');
      return runChain(input, [loop], { variables: { ...vars }, ...(signal ? { signal } : {}) });
    }
    if (opId === 'variable') {
      const name = String(params.name || 'myVar').replace(/^\$/, '');
      let data = !isEmpty(input) ? input : (!isEmpty(params.value) ? params.value : (vars[name] ? vars[name].value : ''));
      // A panel variable declared Hex / Base64 is bytes when it flows on a wire.
      if (isEmpty(input) && isEmpty(params.value) && vars[name] && typeof data === 'string' && (vars[name].format === 'hex' || vars[name].format === 'base64')) {
        const b = vars[name].format === 'hex' ? hexBytes(data) : b64Bytes(data);
        if (b) { data = { kind: 'bytes', bytes: b }; setVar(name, data, !!vars[name].secret); return data; }
      }
      if (data instanceof Uint8Array) data = { kind: 'bytes', bytes: data };
      setVar(name, data);
      return data;
    }
    const clean = {};
    for (const [k, v] of Object.entries(params || {})) if (k !== 'variableManager') clean[k] = v;
    const r = await runStep(opId, input, clean, { variables: { ...vars }, ...(signal ? { signal } : {}) });
    return r && typeof r === 'object' && 'value' in r ? r.value : r;
  };
  const onNodeResult = (node, value) => {
    if (node && node.operation && node.operation.id === 'variable_sink' && node.parameters && node.parameters.variable) {
      const nm = String(node.parameters.variable).replace(/^\$/, '');
      setVar(nm, value, taintedIds.has(node.id));
      computed.set(nm, { value, tainted: taintedIds.has(node.id) || secretNames.has(nm) });
    }
    // "Store output as $name" on any node.
    if (node && node.storeAs) {
      const nm = String(node.storeAs).replace(/^\$/, '');
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(nm)) { setVar(nm, value, taintedIds.has(node.id)); computed.set(nm, { value, tainted: taintedIds.has(node.id) || secretNames.has(nm) }); }
    }
  };
  // For executeGraph's readVariable (inputFrom): the value as a wire carries it
  // (a Hex / Base64 panel variable is bytes).
  const read = (name) => {
    const v = vars[name];
    if (!v) return undefined;
    if (typeof v.value === 'string' && (v.format === 'hex' || v.format === 'base64')) { const b = v.format === 'hex' ? hexBytes(v.value) : b64Bytes(v.value); if (b) return { value: { kind: 'bytes', bytes: b } }; }
    if (v.value instanceof Uint8Array) return { value: { kind: 'bytes', bytes: v.value } };
    return { value: v.value };
  };
  return { apply, onNodeResult, vars, computed, read };
}

function hexBytes(h) { const t = String(h || '').replace(/\s+/g, ''); if (t.length % 2 || /[^0-9a-fA-F]/.test(t)) return null; const o = new Uint8Array(t.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(t.slice(i * 2, i * 2 + 2), 16); return o; }
function b64Bytes(b) { try { const t = String(b || '').replace(/\s+/g, ''); const bin = typeof atob === 'function' ? atob(t) : Buffer.from(t, 'base64').toString('binary'); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; } catch { return null; } }

// ---------------------------------------------------------------------------
// Tier II editing operations (pure; each is one undo step in the canvas).
// ---------------------------------------------------------------------------
const isDataConn = (c) => c && c.kind !== 'parameter' && (!c.toPort || c.toPort === 'input');
const newConnId = () => `conn-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;

/**
 * Replace a node's operation: wires are kept (data wires always; parameter
 * wires only when the new operation has that parameter); parameters with the
 * same name keep their values, the rest take the new defaults.
 */
export function replaceNodeOperation(nodes, connections, nodeId, operation, defaults = {}) {
  const node = (nodes || []).find((n) => n.id === nodeId);
  if (!node || !operation) return { nodes, connections };
  const newParams = new Set(operation.params || Object.keys(defaults || {}));
  const parameters = { ...(defaults || {}) };
  for (const [k, v] of Object.entries(node.parameters || {})) if (newParams.has(k) && v !== undefined) parameters[k] = v;
  const secretParams = Array.isArray(node.secretParams) ? node.secretParams.filter((k) => newParams.has(k)) : [];
  const { secretParams: _s, loop: _l, ...rest } = node; // eslint-disable-line no-unused-vars
  const next = { ...rest, operation, name: operation.name || operation.id, parameters, inputs: operation.inputs || ['input'], outputs: operation.outputs || ['output'], ...(secretParams.length ? { secretParams } : {}) };
  return {
    nodes: nodes.map((n) => (n.id === nodeId ? next : n)),
    connections: (connections || []).filter((c) => c.to !== nodeId || isDataConn(c) || newParams.has(c.toPort)),
  };
}

/** Copy of a node with a new id, offset; no wires. */
export function duplicateNode(nodes, nodeId, newId, offset = { x: 40, y: 40 }) {
  const node = (nodes || []).find((n) => n.id === nodeId);
  if (!node || node.type === 'input' || node.type === 'output') return { nodes, node: null };
  const copy = JSON.parse(JSON.stringify(node));
  copy.id = newId;
  copy.position = { x: node.position.x + offset.x, y: node.position.y + offset.y };
  if (copy.storeAs) delete copy.storeAs; // two writers of one name would race; the copy starts without
  if (copy.passThrough) delete copy.passThrough;
  if (copy.loop && copy.operation && String(copy.operation.id).startsWith(LOOP_OP_PREFIX)) copy.operation = { ...copy.operation, id: `${LOOP_OP_PREFIX}${newId}` };
  return { nodes: [...nodes, copy], node: copy };
}

/** Insert a node on a data wire A -> B: A -> node -> B (one wire per input kept). */
export function insertNodeOnWire(connections, connId, nodeId, outPort = 'output') {
  const c = (connections || []).find((x) => x.id === connId);
  if (!c || c.from === nodeId || c.to === nodeId) return connections;
  const rest = connections.filter((x) => x.id !== connId && !(x.to === nodeId && isDataConn(x)));
  return [
    ...rest,
    { id: newConnId(), from: c.from, fromPort: c.fromPort || 'output', to: nodeId, toPort: 'input', kind: 'data' },
    { id: newConnId(), from: nodeId, fromPort: outPort, to: c.to, toPort: c.toPort || 'input', kind: c.kind || 'data' },
  ];
}

/** A node added from a wire dropped on empty canvas: source -> node (data input). */
export function connectFromWire(connections, fromId, fromPort, nodeId) {
  return [...(connections || []).filter((x) => !(x.to === nodeId && isDataConn(x))), { id: newConnId(), from: fromId, fromPort: fromPort || 'output', to: nodeId, toPort: 'input', kind: 'data' }];
}

/** Up to `max` parameters worth showing on a compact node: wired / set / required first. */
export function primaryParams(node, { isRequired = () => false, defaultOf = () => undefined, wired = new Set() } = {}) {
  const keys = Object.keys((node && node.parameters) || {}).filter((k) => k !== 'variableManager');
  const opId = node && node.operation && node.operation.id;
  const score = (k) => {
    const v = node.parameters[k];
    const set = !(v === undefined || v === null || v === '') && String(v) !== String(defaultOf(opId, k) ?? '');
    return (wired.has(k) ? 4 : 0) + (set ? 2 : 0) + (isRequired(opId, k) ? 1 : 0);
  };
  return keys.map((k) => [k, score(k)]).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]).map(([k]) => k);
}

