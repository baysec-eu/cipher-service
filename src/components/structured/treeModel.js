// Flat, preorder index over a decoder Node tree. Every node gets an id (its
// preorder position); a subtree is the contiguous id range [id, end[id]).
// Visible rows, search, paths and exports all work on these arrays, which
// keeps a 200k-node tree cheap to expand, collapse and filter.

const ARRAYISH = /^(array|list|sequence|seq|tuple|set|items)$/i;

export function buildModel(tree) {
  const nodes = [];
  const parent = [];
  const depth = [];
  const end = [];
  if (!tree) return finish(nodes, parent, depth, end);
  // iterative DFS, root is id 0 at depth -1
  const stack = [[tree, -1, -1]];
  const open = []; // ids whose end is pending, with their depth
  while (stack.length) {
    const [n, p, d] = stack.pop();
    const id = nodes.length;
    while (open.length && depth[open[open.length - 1]] >= d) end[open.pop()] = id;
    nodes.push(n);
    parent.push(p);
    depth.push(d);
    end.push(id + 1);
    const kids = n && n.children;
    if (kids && kids.length) {
      open.push(id);
      for (let i = kids.length - 1; i >= 0; i--) stack.push([kids[i], id, d + 1]);
    }
  }
  while (open.length) end[open.pop()] = nodes.length;
  return finish(nodes, parent, depth, end);
}

function finish(nodes, parent, depth, end, ix) {
  const N = nodes.length;
  const m = {
    nodes, size: N,
    parent: ix ? ix.parent : Int32Array.from(parent), depth: ix ? ix.depth : Int32Array.from(depth), end: ix ? ix.end : Int32Array.from(end),
    maxDepth: 0, rawCount: 0, root: nodes[0] || null, depthHist: ix && ix.depthHist ? ix.depthHist : null,
  };
  if (ix && ix.maxDepth !== undefined) { m.maxDepth = ix.maxDepth; m.rawCount = ix.rawCount || 0; return m; }
  for (let i = 1; i < N; i++) {
    if (m.depth[i] > m.maxDepth) m.maxDepth = m.depth[i];
    if (nodes[i] && nodes[i].raw && typeof nodes[i].raw.offset === 'number') m.rawCount++;
  }
  return m;
}

export const hasKids = (m, i) => m.end[i] > i + 1;

/** Ids of the rows to render, honouring expansion and an optional keep-mask. */
export function visibleRows(m, expanded, keep) {
  const N = m.size;
  let out = new Int32Array(Math.min(N, 1 << 16));
  let n = 0;
  const end = m.end;
  let i = 1;
  while (i < N) {
    if (keep && !keep[i]) { i = end[i]; continue; }
    if (n === out.length) { const g = new Int32Array(Math.min(N, out.length * 2)); g.set(out); out = g; }
    out[n++] = i;
    if (end[i] > i + 1 && (keep ? true : expanded[i])) i++;
    else i = end[i];
  }
  return out.subarray(0, n);
}

export function expandToDepth(m, levels) {
  const e = new Uint8Array(m.size);
  for (let i = 1; i < m.size; i++) if (m.depth[i] < levels) e[i] = 1;
  return e;
}

export function expandAncestors(m, expanded, id) {
  let p = m.parent[id];
  let changed = false;
  while (p > 0) { if (!expanded[p]) { expanded[p] = 1; changed = true; } p = m.parent[p]; }
  return changed;
}

function isIndexKey(k) { return /^\[?\d+\]?$/.test(k); }

function pathSegment(m, id) {
  const n = m.nodes[id];
  const k = String(n.key);
  const p = m.parent[id];
  const pn = p >= 0 ? m.nodes[p] : null;
  if (isIndexKey(k) && (!pn || ARRAYISH.test(pn.type || '') || /^\[\d+\]$/.test(k))) return `[${k.replace(/[[\]]/g, '')}]`;
  if (/^[A-Za-z_$][\w$-]*$/.test(k)) return `.${k}`;
  return `['${k.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']`;
}

export function pathOf(m, id) {
  const segs = [];
  let i = id;
  while (i > 0) { segs.push(pathSegment(m, i)); i = m.parent[i]; }
  return `$${segs.reverse().join('')}`;
}

/** Ids whose path matches a decoder finding path (exact, or by key suffix). */
export function findByPath(m, path) {
  if (!path) return -1;
  const want = String(path).trim();
  for (let i = 1; i < m.size; i++) if (pathOf(m, i) === want) return i;
  // tolerant: compare the key chain ignoring notation differences
  const norm = (s) => s.replace(/^\$/, '').replace(/\[['"]?([^'"\]]*)['"]?\]/g, '.$1').replace(/^[./]+/, '').split(/[./]/).filter(Boolean).join('.');
  const w = norm(want);
  if (!w) return -1;
  let best = -1;
  for (let i = 1; i < m.size; i++) {
    const p = norm(pathOf(m, i));
    if (p === w) return i;
    if (best < 0 && (p.endsWith(`.${w}`) || p === w)) best = i;
  }
  if (best < 0) {
    const last = w.split('.').pop();
    for (let i = 1; i < m.size; i++) if (String(m.nodes[i].key) === last) return i;
  }
  return best;
}

/** Search keys, values and notes. Returns an Int32Array of matching ids. */
export function search(m, q, { regex = false, caseSensitive = false } = {}) {
  if (!q) return new Int32Array(0);
  let test;
  if (regex) {
    let re;
    try { re = new RegExp(q, caseSensitive ? '' : 'i'); } catch (e) { return { error: e.message }; }
    test = (s) => re.test(s);
  } else {
    const needle = caseSensitive ? q : q.toLowerCase();
    test = caseSensitive ? (s) => s.includes(needle) : (s) => s.toLowerCase().includes(needle);
  }
  const out = [];
  for (let i = 1; i < m.size; i++) {
    const n = m.nodes[i];
    if (test(String(n.key)) || (n.value !== undefined && test(n.value)) || (n.note && test(n.note))) out.push(i);
  }
  return Int32Array.from(out);
}

export function keepMask(m, ids) {
  const k = new Uint8Array(m.size);
  for (const id of ids) {
    let i = id;
    while (i > 0 && !k[i]) { k[i] = 1; i = m.parent[i]; }
  }
  return k;
}

/** Deepest node whose raw byte range contains offset. */
export function nodeAtOffset(m, off) {
  let best = -1;
  let bestLen = Infinity;
  for (let i = 1; i < m.size; i++) {
    const r = m.nodes[i].raw;
    if (!r || typeof r.offset !== 'number') continue;
    const len = Math.max(1, r.length || 0);
    if (off >= r.offset && off < r.offset + len && (len < bestLen || (len === bestLen && m.depth[i] > m.depth[best]))) { best = i; bestLen = len; }
  }
  return best;
}

// --- plain JSON conversion --------------------------------------------------

const NUM = /^(int|integer|uint|float|double|number|long|short|byte|bigint|varint|real|decimal)/i;

function scalar(n) {
  const t = String(n.type || '').toLowerCase();
  const v = n.value;
  if (v === undefined) return null;
  if (t === 'null' || t === 'nil' || t === 'none') return null;
  if (/^bool/.test(t)) { if (v === 'true') return true; if (v === 'false') return false; }
  if (NUM.test(t) && /^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(v)) {
    const x = Number(v);
    if (Number.isFinite(x) && (Math.abs(x) <= Number.MAX_SAFE_INTEGER || !/^-?\d+$/.test(v))) return x;
  }
  return v;
}

/**
 * Turn a Node into a plain JSON value: arrays for list-like nodes, objects
 * otherwise (duplicate keys get a #n suffix), scalars from typed values.
 * A container that also carries a value keeps it under "#value".
 */
export function toPlain(n) {
  if (!n) return null;
  const kids = n.children || [];
  if (!kids.length) return scalar(n);
  const listy = ARRAYISH.test(n.type || '') || kids.every((c, i) => String(c.key) === String(i) || String(c.key) === `[${i}]`);
  if (listy) return kids.map(toPlain);
  const o = {};
  if (n.value !== undefined) o['#value'] = scalar(n);
  for (const c of kids) {
    let k = String(c.key);
    if (Object.prototype.hasOwnProperty.call(o, k)) { let j = 2; while (Object.prototype.hasOwnProperty.call(o, `${k}#${j}`)) j++; k = `${k}#${j}`; }
    o[k] = toPlain(c);
  }
  return o;
}

/** Same walk as toPlain, mapping JSON pointer segments back to node ids. */
export function idFromPointer(m, pointer) {
  if (pointer === '' || pointer === '/') return 1 < m.size ? 0 : -1;
  const segs = String(pointer).split('/').slice(1).map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
  let id = 0;
  for (const seg of segs) {
    const n = m.nodes[id];
    const kids = [];
    for (let c = id + 1; c < m.end[id]; c = m.end[c]) kids.push(c);
    const listy = ARRAYISH.test(n.type || '') || kids.every((c, i) => String(m.nodes[c].key) === String(i) || String(m.nodes[c].key) === `[${i}]`);
    let next = -1;
    if (listy) next = kids[Number(seg)] ?? -1;
    else {
      const seen = new Map();
      for (const c of kids) {
        let k = String(m.nodes[c].key);
        const cnt = (seen.get(k) || 0) + 1;
        seen.set(k, cnt);
        if (cnt > 1) k = `${k}#${cnt}`;
        if (k === seg) { next = c; break; }
      }
    }
    if (next < 0) return -1;
    id = next;
  }
  return id;
}

// --- exports ----------------------------------------------------------------

// Cells that a spreadsheet would run as a formula get a leading quote.
const csvCell = (s) => {
  let v = s == null ? '' : String(s);
  if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;
  return /[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
};

export function toCsv(m) {
  const L = ['path,type,value,note'];
  for (let i = 1; i < m.size; i++) {
    const n = m.nodes[i];
    L.push([pathOf(m, i), n.type || '', n.value ?? '', n.note || ''].map(csvCell).join(','));
  }
  return L.join('\r\n');
}

const SEV = { high: 0, medium: 1, low: 2, info: 3 };
export const sortFindings = (f) => (f || []).slice().sort((a, b) => (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9));

export function textReport(level, m) {
  const r = level.parsed.result;
  const L = [];
  L.push(`Structured data: ${r.format || level.viewerLabel || ''}`);
  L.push('='.repeat(60));
  if (level.trail.length > 1) L.push(`Location:  ${level.trail.join(' > ')}`);
  if (r.layers && r.layers.length) L.push(`Wrappers:  ${r.layers.join(' -> ')}`);
  for (const s of r.summary || []) L.push(`${`${s.label}:`.padEnd(24)} ${s.value}`);
  L.push(`Generated: ${new Date().toISOString()}`);
  const f = sortFindings(r.findings);
  if (f.length) {
    L.push('', 'Findings', '-'.repeat(60));
    for (const x of f) {
      L.push(`[${x.severity.toUpperCase()}] ${x.title}${x.path ? `  (at ${x.path})` : ''}`);
      if (x.detail) for (const d of String(x.detail).split('\n')) L.push(`    ${d}`);
    }
  }
  if (r.warnings && r.warnings.length) { L.push('', 'Warnings', '-'.repeat(60)); for (const w of r.warnings) L.push(w); }
  L.push('', 'Structure', '-'.repeat(60));
  for (let i = 1; i < m.size; i++) {
    const n = m.nodes[i];
    const ind = '  '.repeat(m.depth[i]);
    let s = `${ind}${n.key}${n.type ? ` <${n.type}>` : ''}`;
    if (n.value !== undefined && !String(n.value).includes('\n')) s += `: ${n.value}`;
    if (n.note) s += `   (${n.note})`;
    if (n.flag && n.flag !== 'info') s += `  [${n.flag}]`;
    L.push(s);
    if (n.value !== undefined && String(n.value).includes('\n')) for (const line of String(n.value).split('\n')) L.push(`${ind}    | ${line}`);
  }
  return L.join('\n');
}

export function findingsMarkdown(level) {
  const r = level.parsed.result;
  const L = [`# Findings: ${r.format || ''}`, ''];
  if (r.layers && r.layers.length) L.push(`**Wrappers:** ${r.layers.join(' -> ')}`, '');
  const f = sortFindings(r.findings);
  if (!f.length) L.push('_None._');
  for (const x of f) {
    L.push(`- **${x.severity.toUpperCase()}** ${x.title}${x.path ? ` (\`${x.path}\`)` : ''}`);
    if (x.detail) L.push(`  ${String(x.detail).replace(/\n/g, '\n  ')}`);
  }
  return L.join('\n');
}

// --- diff -------------------------------------------------------------------

function keyed(kids) {
  const out = new Map();
  const seen = new Map();
  for (const c of kids || []) {
    const k = String(c.key);
    const n = (seen.get(k) || 0) + 1;
    seen.set(k, n);
    out.set(n > 1 ? `${k}#${n}` : k, c);
  }
  return out;
}

const isListy = (n) => !!n && !!n.children && n.children.length > 0 && (ARRAYISH.test(n.type || '') || n.children.every((c, i) => String(c.key) === String(i) || String(c.key) === `[${i}]`));

// Identity of an array element for content matching: an id-like member when
// the element has one, else its whole content.
const ID_KEYS = ['id', 'key', 'name', 'uid', 'uuid', '_id'];
function signature(n) {
  if (n.children && n.children.length) {
    const idk = n.children.find((c) => ID_KEYS.includes(String(c.key)) && c.value !== undefined);
    if (idk) return `#${idk.key}=${idk.value}`;
  }
  return JSON.stringify(n, ['key', 'type', 'value', 'children']).replace(/"key":"[^"]*",/, '');
}

/** LCS alignment of two arrays of signatures -> [[ia|-1, ib|-1], ...] */
function align(sa, sb) {
  const n = sa.length, m = sb.length;
  if (n * m > 4e6) return null;
  const L = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = sa[i] === sb[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (sa[i] === sb[j]) { out.push([i++, j++]); }
    else if (L[i + 1][j] >= L[i][j + 1]) out.push([i++, -1]);
    else out.push([-1, j++]);
  }
  while (i < n) out.push([i++, -1]);
  while (j < m) out.push([-1, j++]);
  return out;
}

/**
 * Merge two trees into preorder diff rows:
 * { depth, key, status: 'same'|'changed'|'added'|'removed', a, b, path, sub, typeChanged }
 * opts.arrays: 'index' (default) or 'content' (align list elements by id or content).
 */
export function diffTrees(ta, tb, opts = {}) {
  const rows = [];
  const byContent = opts.arrays === 'content';
  const seg = (k) => (/^[A-Za-z_$][\w$-]*$/.test(k) ? `.${k}` : /^\d+$/.test(k) ? `[${k}]` : `['${k}']`);
  const pairsOf = (a, b) => {
    if (byContent && (isListy(a) || isListy(b))) {
      const ka = (a && a.children) || [];
      const kb = (b && b.children) || [];
      const al = align(ka.map(signature), kb.map(signature));
      if (al) return al.map(([i, j]) => [i >= 0 ? String(i) : String(j), i >= 0 ? ka[i] : undefined, j >= 0 ? kb[j] : undefined]);
    }
    const ka = keyed(a ? a.children : []);
    const kb = keyed(b ? b.children : []);
    const keys = [...ka.keys()];
    for (const k of kb.keys()) if (!ka.has(k)) keys.push(k);
    return keys.map((k) => [k, ka.get(k), kb.get(k)]);
  };
  const walk = (a, b, depth, path) => {
    let any = false;
    for (const [k, x, y] of pairsOf(a, b)) {
      const p = path + seg(k);
      const row = { depth, key: k, a: x, b: y, path: p, status: 'same', sub: false, typeChanged: false };
      rows.push(row);
      if (!x) row.status = 'added';
      else if (!y) row.status = 'removed';
      else {
        row.typeChanged = (x.type || '') !== (y.type || '');
        if ((x.value ?? null) !== (y.value ?? null) || row.typeChanged) row.status = 'changed';
      }
      const deeper = (x && x.children && x.children.length) || (y && y.children && y.children.length);
      if (deeper) row.sub = walk(row.status === 'added' ? null : x, row.status === 'removed' ? null : y, depth + 1, p);
      if (row.status !== 'same' || row.sub) any = true;
    }
    return any;
  };
  walk(ta, tb, 0, '$');
  const counts = { added: 0, removed: 0, changed: 0 };
  for (const r of rows) if (r.status !== 'same') counts[r.status]++;
  return { rows, counts };
}

// --- transfer encoding ------------------------------------------------------
// A tree with a million nodes is far cheaper to post between threads as one
// string plus typed arrays than as nested objects. Fields per node, preorder:
// key, type, value, note, flag; each stored as a length (-1 = absent) and the
// characters appended to a single string.

const FIELDS = ['key', 'type', 'value', 'note', 'flag', 'help'];

export function packTree(tree) {
  if (!tree) return null;
  const parts = [];
  const lens = [];
  const kids = [];
  const off = [];
  const len = [];
  const stack = [tree];
  while (stack.length) {
    const n = stack.pop();
    for (const f of FIELDS) {
      const v = n[f];
      if (v === undefined || v === null || (f !== 'key' && f !== 'value' && v === '')) lens.push(-1);
      else { const sv = String(v); lens.push(sv.length); parts.push(sv); }
    }
    const r = n.raw;
    if (r && typeof r.offset === 'number') { off.push(r.offset); len.push(r.length || 0); } else { off.push(-1); len.push(0); }
    const c = n.children;
    kids.push(c ? c.length : -1);
    if (c) for (let i = c.length - 1; i >= 0; i--) stack.push(c[i]);
  }
  return { packed: true, str: parts.join(''), lens: Int32Array.from(lens), kids: Int32Array.from(kids), off: Float64Array.from(off), len: Float64Array.from(len) };
}

/** parent / depth / subtree end of every preorder id, from child counts. */
export function indexFromKids(kids) {
  const N = kids.length;
  const parent = new Int32Array(N);
  const depth = new Int32Array(N);
  const end = new Int32Array(N);
  const open = [];
  const left = [];
  for (let i = 0; i < N; i++) {
    const top = open.length - 1;
    if (top >= 0) { parent[i] = open[top]; depth[i] = depth[open[top]] + 1; left[top]--; } else { parent[i] = -1; depth[i] = -1; }
    end[i] = i + 1;
    if (kids[i] > 0) { open.push(i); left.push(kids[i]); }
    while (open.length && left[left.length - 1] === 0) { end[open.pop()] = i + 1; left.pop(); }
  }
  while (open.length) { end[open.pop()] = N; left.pop(); }
  let maxDepth = 0;
  for (let i = 1; i < N; i++) if (depth[i] > maxDepth) maxDepth = depth[i];
  const depthHist = new Array(maxDepth + 2).fill(0);
  for (let i = 1; i < N; i++) depthHist[depth[i]]++;
  return { parent, depth, end, maxDepth, depthHist };
}

/**
 * Rebuild node objects from a packed tree, yielding to the event loop every
 * slice so the page stays responsive. Returns a ready model (index computed in
 * the worker when present).
 */
export async function unpackModel(p, slice = 15000, onProgress) {
  if (!p) return buildModel(null);
  if (!p.packed) return buildModel(p);
  const N = p.kids.length;
  const nodes = new Array(N);
  const { str, lens, kids } = p;
  let pos = 0;
  let li = 0;
  const pause = () => new Promise((r) => setTimeout(r, 0));
  for (let i = 0; i < N; i++) {
    const n = {};
    for (let f = 0; f < FIELDS.length; f++) {
      const l = lens[li++];
      if (l < 0) continue;
      n[FIELDS[f]] = str.substr(pos, l);
      pos += l;
    }
    if (n.key === undefined) n.key = '';
    if (p.off[i] >= 0) n.raw = { offset: p.off[i], length: p.len[i] };
    if (kids[i] >= 0) n.children = [];
    nodes[i] = n;
    if (i % slice === slice - 1) { if (onProgress) onProgress(i / N * 0.85); await pause(); }
  }
  const ix = p.index || indexFromKids(kids);
  for (let i = 1; i < N; i++) {
    nodes[ix.parent[i]].children.push(nodes[i]);
    if (i % (slice * 6) === 0) { if (onProgress) onProgress(0.85 + i / N * 0.15); await pause(); }
  }
  return finish(nodes, null, null, null, ix);
}

export function unpackTree(p) {
  if (!p) return null;
  if (!p.packed) return p; // already a plain tree
  const N = p.kids.length;
  const nodes = new Array(N);
  const { str, lens } = p;
  let pos = 0;
  let li = 0;
  for (let i = 0; i < N; i++) {
    const n = {};
    for (let f = 0; f < FIELDS.length; f++) {
      const l = lens[li++];
      if (l < 0) continue;
      n[FIELDS[f]] = str.substr(pos, l);
      pos += l;
    }
    if (n.key === undefined) n.key = '';
    if (p.off[i] >= 0) n.raw = { offset: p.off[i], length: p.len[i] };
    if (p.kids[i] >= 0) n.children = [];
    nodes[i] = n;
  }
  // preorder with child counts: a stack of open parents rebuilds the links
  const open = [];
  const left = [];
  for (let i = 0; i < N; i++) {
    if (open.length) {
      const top = open.length - 1;
      nodes[open[top]].children.push(nodes[i]);
      left[top]--;
    }
    if (p.kids[i] > 0) { open.push(i); left.push(p.kids[i]); }
    while (open.length && left[left.length - 1] === 0) { open.pop(); left.pop(); }
  }
  return nodes[0];
}
