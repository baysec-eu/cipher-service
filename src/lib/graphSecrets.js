// Graph (circuit) export hygiene:
//  - structure only: no computed node outputs / previews, no Input content,
//    no runtime variable values (names and wiring are kept);
//  - secrets: the same rules as recipe Save / Export (paramSchema secret
//    flags), over the parameters of EVERY node - main chain, off-chain
//    branches, sinks, variables and loop group nodes. A Variable node's typed
//    value counts as a secret when it feeds a secret parameter (wired into a
//    secret parameter port, or referenced as "$name" from a secret field).

import { findSecrets, stripSecretsFromSteps, secretMode, paramDef, isUserSecret } from './paramSchema.js';

// A parameter port is secret by schema or by the per-step "treat as secret" flag.
const portIsSecret = (node, port) => !!(node && ((node.operation && node.operation.id && secretMode(node.operation.id, port)) || isUserSecret(node, port)));

const NODE_FIELDS = ['id', 'type', 'name', 'operation', 'position', 'inputs', 'outputs', 'parameters', 'loop', 'secretParams', 'storeAs', 'passThrough', 'inputFrom'];

/** Structure-only copy of the nodes: drops value / previews / results. */
export function structuralNodes(nodes) {
  return (nodes || []).map((n) => {
    const out = {};
    for (const k of NODE_FIELDS) if (n[k] !== undefined) out[k] = n[k];
    if (out.parameters && 'variableManager' in out.parameters) {
      const { variableManager, ...rest } = out.parameters; // eslint-disable-line no-unused-vars
      out.parameters = rest;
    }
    return out;
  });
}

/** Variable names only, values left empty (runtime values are data). */
export function structuralVariables(variables) {
  const out = {};
  for (const name of Object.keys(variables || {})) out[name] = '';
  return out;
}

const isVarRef = (v) => typeof v === 'string' && /^\$[A-Za-z_][\w-]*$/.test(v.trim());

// A node as a recipe step, so the recipe helpers can inspect it. "$var"
// references are not secret values themselves (the variable is checked).
function nodeAsStep(node) {
  if (!node) return null;
  if (node.loop && node.loop.kind === 'loop') return node.loop;
  const opId = node.operation && node.operation.id;
  if (!opId || !node.parameters) return null;
  const params = {};
  for (const [k, v] of Object.entries(node.parameters)) if (k !== 'variableManager' && !isVarRef(v)) params[k] = v;
  return Array.isArray(node.secretParams) && node.secretParams.length ? { id: opId, params, secretParams: node.secretParams } : { id: opId, params };
}

// Variable writers / readers by name: Variable nodes named N and variable
// sinks writing N are writers; nodes with a "$N" parameter and other Variable
// nodes named N (they read the stored value) are readers.
// Every "$name" reference of a node: its own parameters and, for loop group
// nodes, the parameters of every child step. `secret` = the field that reads
// it is a secret (schema or per-step flag).
function varRefs(node) {
  const out = [];
  if (!node) return out;
  for (const [k, v] of Object.entries(node.parameters || {})) if (isVarRef(v)) out.push({ name: v.trim().slice(1), param: k, secret: portIsSecret(node, k) });
  const walk = (steps) => (steps || []).forEach((st) => {
    if (!st) return;
    if (st.kind === 'loop') { walk(st.steps); return; }
    for (const [k, v] of Object.entries(st.params || {})) {
      if (isVarRef(v)) out.push({ name: v.trim().slice(1), param: `${st.id}.${k}`, secret: !!(secretMode(st.id, k) || isUserSecret(st, k)) });
    }
  });
  if (node.loop && node.loop.kind === 'loop') walk(node.loop.steps);
  return out;
}

function variableIndex(ns) {
  const writers = new Map(); const readers = new Map();
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, []); m.get(k).push(v); };
  for (const n of ns) {
    const p = n.parameters || {};
    if (n.type === 'variable' && p.name) { add(writers, p.name, n.id); add(readers, p.name, { id: n.id, param: null }); }
    if (n.operation && n.operation.id === 'variable_sink' && p.variable) add(writers, p.variable, n.id);
    if (n.storeAs) add(writers, String(n.storeAs).replace(/^\$/, ''), n.id);
    if (n.inputFrom) add(readers, String(n.inputFrom).replace(/^\$/, ''), { id: n.id, param: null });
    for (const r of varRefs(n)) add(readers, r.name, { id: n.id, param: r.param, secret: r.secret });
  }
  return { writers, readers };
}
const writtenName = (n) => (n && n.type === 'variable' && n.parameters && n.parameters.name) || (n && n.operation && n.operation.id === 'variable_sink' && n.parameters && n.parameters.variable) || (n && n.storeAs ? String(n.storeAs).replace(/^\$/, '') : null);

const isParamWire = (c) => c.kind === 'parameter' || (c.toPort && c.toPort !== 'input');
const portLabel = (node, port) => `${(node && node.name) || (node && node.operation && node.operation.id) || '?'} ${(paramDef(node && node.operation && node.operation.id, port) || {}).label || port}`;

/**
 * Data-flow taint. A node is tainted when any path from it reaches a secret
 * parameter (a wire into a secret parameter port, or a "$var" reference in a
 * secret field). Walks backwards from every secret port through every
 * intermediate node to its sources (Variables, the Input, constants), over
 * data and parameter wires; cycles are safe.
 * Returns Map nodeId -> reason ("feeds HMAC-SHA512 Key").
 */
export function computeGraphTaint(nodes, connections) {
  const ns = nodes || [];
  const cs = connections || [];
  const byId = new Map(ns.map((n) => [n.id, n]));
  const incoming = new Map();
  for (const c of cs) { if (!incoming.has(c.to)) incoming.set(c.to, []); incoming.get(c.to).push(c); }
  const tainted = new Map();
  const queue = [];
  const seed = (id, reason) => { if (byId.has(id) && !tainted.has(id)) { tainted.set(id, reason); queue.push(id); } };
  const vix = variableIndex(ns);
  // Every writer of a variable read by a tainted node determines the value.
  const seedVarRefs = (node, reason) => {
    for (const r of varRefs(node)) for (const w of vix.writers.get(r.name) || []) seed(w, reason);
    // A tainted Variable node reading a stored value: its other writers too.
    const nm = node && node.type === 'variable' && node.parameters && node.parameters.name;
    if (nm) for (const w of vix.writers.get(nm) || []) seed(w, reason);
  };
  for (const c of cs) {
    if (!isParamWire(c)) continue;
    const to = byId.get(c.to);
    const opId = to && to.operation && to.operation.id;
    if (portIsSecret(to, c.toPort)) seed(c.from, `feeds ${portLabel(to, c.toPort)}`);
  }
  for (const n of ns) {
    for (const r of varRefs(n)) {
      if (!r.secret) continue;
      for (const w of vix.writers.get(r.name) || []) seed(w, `feeds ${n.loop ? `${n.name || n.id} ${r.param}` : portLabel(n, r.param)}`);
    }
  }
  while (queue.length) {
    const id = queue.shift();
    const reason = tainted.get(id);
    for (const c of incoming.get(id) || []) seed(c.from, reason);
    // Variable references in the parameters of a tainted node also determine the value.
    seedVarRefs(byId.get(id), reason);
  }
  return tainted;
}

// Free-text parameters (not selects / numbers / booleans) of a tainted node
// determine the secret value (e.g. the key of an XOR on the way to a key port).
function isFreeTextParam(opId, name, value) {
  if (typeof value !== 'string' || !value.trim() || isVarRef(value)) return false;
  if (name === 'variableManager') return false;
  const def = paramDef(opId, name) || {};
  if (def.options || ['select', 'number', 'boolean'].includes(def.type)) return false;
  return true;
}
function taintStepParams(step, cb) {
  if (!step) return;
  if (step.kind === 'loop') { (step.steps || []).forEach((s) => taintStepParams(s, cb)); return; }
  for (const [k, v] of Object.entries(step.params || {})) if (isFreeTextParam(step.id, k, v)) cb(step, k);
}

/** Every secret value in the graph: [{ path, nodeId, opId, name, label }]. */
export function findGraphSecrets(nodes, connections = []) {
  const out = [];
  const seen = new Set();
  const push = (e) => { const key = `${e.nodeId}|${e.name}|${e.path}`; if (!seen.has(key)) { seen.add(key); out.push(e); } };
  for (const node of nodes || []) {
    const step = nodeAsStep(node);
    if (!step) continue;
    for (const s of findSecrets([step])) {
      const inner = s.path.includes('.') ? ` > step ${s.path.split('.').slice(1).join('.')}` : '';
      push({ ...s, nodeId: node.id, path: `${node.name || node.id}${inner}` });
    }
  }
  const taint = computeGraphTaint(nodes, connections);
  for (const node of nodes || []) {
    if (!taint.has(node.id)) continue;
    const why = taint.get(node.id);
    if (node.type === 'variable') {
      const v = node.parameters && node.parameters.value;
      if (typeof v === 'string' && v.trim()) push({ path: node.name || node.id, nodeId: node.id, opId: 'variable', name: 'value', label: `Variable value (${why})` });
      continue;
    }
    if (node.loop && node.loop.kind === 'loop') {
      taintStepParams(node.loop, (st, k) => push({ path: `${node.name || node.id} > ${st.name || st.id}`, nodeId: node.id, opId: st.id, name: k, label: `${(paramDef(st.id, k) || {}).label || k} (${why})` }));
      continue;
    }
    const opId = node.operation && node.operation.id;
    for (const [k, v] of Object.entries(node.parameters || {})) {
      if (isFreeTextParam(opId, k, v)) push({ path: node.name || node.id, nodeId: node.id, opId, name: k, label: `${(paramDef(opId, k) || {}).label || k} (${why})` });
    }
  }
  return out;
}

/** Copy of the nodes with every secret (and secret-tainted) value left empty (''). */
export function stripGraphSecrets(nodes, connections = []) {
  const taint = computeGraphTaint(nodes, connections);
  return (nodes || []).map((node) => {
    let next = node;
    const step = nodeAsStep(node);
    if (step && findSecrets([step]).length) {
      const [clean] = stripSecretsFromSteps([step]);
      if (node.loop && node.loop.kind === 'loop') next = { ...node, loop: clean };
      else {
        const parameters = { ...node.parameters };
        for (const [k, v] of Object.entries(clean.params || {})) parameters[k] = v;
        next = { ...node, parameters };
      }
    }
    if (!taint.has(node.id)) return next;
    if (next.loop && next.loop.kind === 'loop') {
      const loop = JSON.parse(JSON.stringify(next.loop));
      taintStepParams(loop, (st, k) => { st.params[k] = ''; });
      return { ...next, loop };
    }
    const opId = next.operation && next.operation.id;
    const parameters = { ...(next.parameters || {}) };
    let changed = false;
    for (const [k, v] of Object.entries(parameters)) {
      if (next.type === 'variable' ? (k === 'value' && typeof v === 'string' && v.trim()) : isFreeTextParam(opId, k, v)) { parameters[k] = ''; changed = true; }
    }
    return changed ? { ...next, parameters } : next;
  });
}

/** Ordering edges writer -> reader for every variable name (graph order for $name). */
export function variableOrderEdges(nodes) {
  const ix = variableIndex(nodes || []);
  const out = [];
  for (const [name, writers] of ix.writers) {
    for (const w of writers) for (const r of ix.readers.get(name) || []) if (r.id !== w) out.push({ from: w, to: r.id });
  }
  return out;
}
