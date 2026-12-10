// Run variables panel model (pure; loadable in plain Node).
//
// A panel variable: { id, name, value, format: 'text'|'hex'|'base64'|'file',
//   secret: boolean, fileName? }. `value` is a string (text / hex / base64) or,
// for format 'file', a Uint8Array. Computed variables come from the engine
// (`r.variables`: { name, type, size, fingerprint, tainted, value? }) and are
// shown read-only, never persisted.

export const VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function newVarId() {
  return `v-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

/** Name problem or '' (empty, invalid, duplicate - case-sensitive like the engine). */
export function varNameProblem(vars, id, name) {
  const n = String(name || '').replace(/^\$/, '');
  if (!n) return 'name required';
  if (!VAR_NAME_RE.test(n)) return 'letters, digits and _ only; not starting with a digit';
  if ((vars || []).some((v) => v.id !== id && v.name === n)) return `$${n} already exists`;
  return '';
}

/** Next free name: var1, var2 ... */
export function nextVarName(vars, base = 'var') {
  const used = new Set((vars || []).map((v) => v.name));
  for (let i = 1; i < 10000; i++) if (!used.has(`${base}${i}`)) return `${base}${i}`;
  return `${base}${Date.now()}`;
}

/** "name=value" lines -> new variables (skips invalid lines and taken names). */
export function parseVarLines(text, existing = []) {
  const out = [];
  const taken = new Set((existing || []).map((v) => v.name));
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^\$?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]*)$/.exec(line);
    if (!m || taken.has(m[1])) continue;
    taken.add(m[1]);
    const value = m[2];
    out.push({ id: newVarId(), name: m[1], value, format: looksLikeHex(value) ? 'hex' : 'text', secret: false });
  }
  return out;
}

export function looksLikeHex(s) {
  const t = String(s || '').replace(/\s+/g, '');
  return t.length >= 8 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t);
}
export function looksLikeBase64(s) {
  if (/[ \t]/.test(String(s || '').trim())) return false; // prose, not Base64
  const t = String(s || '').replace(/\s+/g, '');
  return t.length >= 8 && t.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(t) && !looksLikeHex(t);
}

function hexToBytes(h) {
  const t = String(h || '').replace(/\s+/g, '');
  if (t.length % 2 || /[^0-9a-fA-F]/.test(t)) return null;
  const out = new Uint8Array(t.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(t.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function base64ToBytes(b) {
  try {
    const t = String(b || '').replace(/\s+/g, '');
    const bin = typeof atob === 'function' ? atob(t) : Buffer.from(t, 'base64').toString('binary');
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

/** The bytes a panel variable stands for (null when the text is not valid for its format). */
export function varBytes(v) {
  if (!v) return null;
  if (v.value instanceof Uint8Array) return v.value;
  if (v.format === 'hex') return hexToBytes(v.value);
  if (v.format === 'base64') return base64ToBytes(v.value);
  return new TextEncoder().encode(String(v.value == null ? '' : v.value));
}

/** Short fingerprint (16 hex) of the bytes: FNV-1a 64 (display only). */
export function fingerprint(bytes) {
  if (!bytes) return '';
  let h = 0xcbf29ce484222325n;
  const p = 0x100000001b3n;
  for (let i = 0; i < bytes.length; i++) { h ^= BigInt(bytes[i]); h = (h * p) & 0xffffffffffffffffn; }
  return h.toString(16).padStart(16, '0');
}

/** "32 bytes - 1a2b3c4d5e6f7a8b" or the problem with the value. */
export function varSummary(v) {
  const b = varBytes(v);
  if (!b) return v.format === 'hex' ? 'not valid hex' : v.format === 'base64' ? 'not valid Base64' : 'no value';
  return `${b.length.toLocaleString('en-US')} byte${b.length === 1 ? '' : 's'} - ${fingerprint(b)}`;
}

/** Engine input: { name: { value, format? } } (plain, structured-cloneable). */
export function toRunVariables(vars) {
  const out = {};
  for (const v of vars || []) {
    if (!v || !VAR_NAME_RE.test(String(v.name || ''))) continue;
    // The lock only keeps a value out of exports / share links; it never
    // hides anything at run time, so no `secret` flag goes to the engine.
    if (v.value instanceof Uint8Array) out[v.name] = { value: v.value };
    else out[v.name] = { value: String(v.value == null ? '' : v.value), ...(v.format === 'hex' || v.format === 'base64' ? { format: v.format } : {}) };
  }
  return out;
}

// "$name" (whole value) and "${name}" (inside text) references in a value.
export function refsInValue(value) {
  const out = new Set();
  if (typeof value !== 'string') return out;
  const whole = /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(value);
  if (whole) out.add(whole[1]);
  const re = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let m;
  while ((m = re.exec(value))) out.add(m[1]);
  return out;
}

/**
 * Who reads / writes each variable. Steps (Linear, nested loops) and graph
 * nodes (incl. loop children, Variable nodes, variable sinks, storeAs).
 * Returns Map name -> [{ where, label, kind: 'reads'|'writes' }].
 */
export function variableUsage(steps = [], nodes = [], connections = []) {
  const usage = new Map();
  const add = (name, entry) => { if (!usage.has(name)) usage.set(name, []); usage.get(name).push(entry); };
  const walk = (list, prefix) => (list || []).forEach((st, i) => {
    if (!st) return;
    const path = `${prefix}${i + 1}`;
    if (st.kind === 'loop') { walk(st.steps, `${path}.`); return; }
    for (const [k, v] of Object.entries(st.params || {})) for (const n of refsInValue(v)) add(n, { where: `step ${path}`, label: `${st.name || st.id} - ${k}`, kind: 'reads' });
    if (st.storeAs) add(String(st.storeAs).replace(/^\$/, ''), { where: `step ${path}`, label: `${st.name || st.id} stores`, kind: 'writes' });
    if (st.inputFrom) add(String(st.inputFrom).replace(/^\$/, ''), { where: `step ${path}`, label: `${st.name || st.id} input`, kind: 'reads' });
  });
  walk(steps, '');
  for (const n of nodes || []) {
    const p = n.parameters || {};
    // A Variable node with a wired input stores that value (writes); without
    // one it is a view of the panel variable (reads).
    if (n.type === 'variable' && p.name) {
      const fed = (connections || []).some((c) => c.to === n.id && (!c.toPort || c.toPort === 'input'));
      add(String(p.name).replace(/^\$/, ''), { where: `node ${n.name || n.id}`, label: 'Variable node', kind: fed ? 'writes' : 'reads' });
    }
    if (n.operation && n.operation.id === 'variable_sink' && p.variable) add(String(p.variable).replace(/^\$/, ''), { where: `node ${n.name || n.id}`, label: 'stores', kind: 'writes' });
    if (n.storeAs) add(String(n.storeAs).replace(/^\$/, ''), { where: `node ${n.name || n.id}`, label: 'stores', kind: 'writes' });
    if (n.inputFrom) add(String(n.inputFrom).replace(/^\$/, ''), { where: `node ${n.name || n.id}`, label: 'input', kind: 'reads' });
    for (const [k, v] of Object.entries(p)) if (k !== 'name') for (const nm of refsInValue(v)) add(nm, { where: `node ${n.name || n.id}`, label: k, kind: 'reads' });
    if (n.loop) walk(n.loop.steps, `${n.name || n.id} > `);
  }
  return usage;
}

/**
 * Serialisable copy. Local storage keeps every value (the lock only means
 * "exclude from export and share"); exports / share links without secrets
 * pass { stripLocked: true } and locked values are left empty ("to fill in").
 */
export function persistableVars(vars, { stripLocked = false } = {}) {
  return (vars || []).map((v) => ({
    id: v.id, name: v.name, format: v.format || 'text', secret: !!v.secret,
    value: v.secret && stripLocked ? '' : (v.value instanceof Uint8Array ? bytesToB64(v.value) : String(v.value == null ? '' : v.value)),
    ...(v.value instanceof Uint8Array ? { file: true, fileName: v.fileName || '' } : {}),
  }));
}
export function restoreVars(list) {
  return (Array.isArray(list) ? list : []).filter((v) => v && VAR_NAME_RE.test(String(v.name || ''))).map((v) => ({
    id: v.id || newVarId(), name: v.name, secret: !!v.secret, fileName: v.fileName || '',
    format: v.file ? 'file' : (v.format || 'text'),
    value: v.file ? (base64ToBytes(v.value) || new Uint8Array()) : String(v.value == null ? '' : v.value),
  }));
}
function bytesToB64(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return typeof btoa === 'function' ? btoa(s) : Buffer.from(s, 'binary').toString('base64');
}

// ---- renaming a variable everywhere (panel row, steps, graph nodes) ----
const escRe = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** "$old" (whole value) and "${old}" (inside text) -> the new name. */
export function renameInValue(value, from, to) {
  if (typeof value !== 'string' || !from || !to || from === to) return value;
  const whole = new RegExp(`^(\\s*)\\$${escRe(from)}(\\s*)$`);
  if (whole.test(value)) return value.replace(whole, (m, a, b) => `${a}$${to}${b}`);
  return value.split('${' + from + '}').join('${' + to + '}');
}
const renameParams = (params, from, to) => {
  if (!params || typeof params !== 'object') return params;
  let changed = false;
  const out = {};
  for (const [k, v] of Object.entries(params)) { const nv = renameInValue(v, from, to); if (nv !== v) changed = true; out[k] = nv; }
  return changed ? out : params;
};
const renameName = (v, from, to) => (v != null && String(v).replace(/^\$/, '') === from ? to : v);
/** Steps tree (nested loops): params, storeAs, inputFrom. */
export function renameInSteps(steps, from, to) {
  return (steps || []).map((st) => {
    if (!st) return st;
    if (st.kind === 'loop') return { ...st, steps: renameInSteps(st.steps, from, to) };
    const next = { ...st };
    if (st.params) next.params = renameParams(st.params, from, to);
    if (st.storeAs) next.storeAs = renameName(st.storeAs, from, to);
    if (st.inputFrom) next.inputFrom = renameName(st.inputFrom, from, to);
    return next;
  });
}
/** Graph nodes: Variable node names, variable sinks, storeAs, $refs, loop children. */
export function renameInNodes(nodes, from, to) {
  return (nodes || []).map((n) => {
    if (!n) return n;
    let params = renameParams(n.parameters, from, to);
    if (n.type === 'variable' && params && params.name != null && String(params.name).replace(/^\$/, '') === from) params = { ...params, name: to };
    if (n.operation && n.operation.id === 'variable_sink' && params && String(params.variable || '').replace(/^\$/, '') === from) params = { ...params, variable: to };
    const next = params === n.parameters ? { ...n } : { ...n, parameters: params };
    if (n.storeAs) next.storeAs = renameName(n.storeAs, from, to);
    if (n.inputFrom) next.inputFrom = renameName(n.inputFrom, from, to);
    if (n.loop) next.loop = { ...n.loop, steps: renameInSteps(n.loop.steps, from, to) };
    return next;
  });
}

/**
 * Variables coming in with a recipe / graph / library entry / share link,
 * merged into the panel: same name -> the incoming value replaces the row's
 * value (an empty locked value keeps what the row has); new names are added.
 * Returns { vars, toFill } - toFill = locked names that arrived without a value.
 */
export function mergeVarLists(existing, incoming) {
  const rows = restoreVars(incoming);
  let vars = [...(existing || [])];
  const toFill = [];
  for (const r of rows) {
    const at = vars.findIndex((v) => v.name === r.name);
    const empty = r.value === '' || (r.value instanceof Uint8Array && !r.value.length);
    if (at >= 0) {
      const cur = vars[at];
      if (!empty) vars[at] = { ...cur, value: r.value, format: r.format, fileName: r.fileName || '', secret: r.secret || cur.secret };
      else if (r.secret) vars[at] = { ...cur, secret: true };
      if (empty && r.secret && (cur.value === '' || cur.value == null)) toFill.push(r.name);
    } else {
      vars = [...vars, r];
      if (empty && r.secret) toFill.push(r.name);
    }
  }
  return { vars, toFill };
}
/** Locked rows that hold a value (asked about on export / save). */
export function lockedWithValue(vars) {
  return (vars || []).filter((v) => v && v.secret && !(v.value === '' || v.value == null || (v.value instanceof Uint8Array && !v.value.length)));
}
