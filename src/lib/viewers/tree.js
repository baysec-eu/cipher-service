/**
 * Tree / result helpers shared by every VIEWERS entry, plus the text renderer
 * the OPS reports use so the view and the text output never disagree.
 *
 * node(key, type, value?, extra?)  -> Node { key, type, value?, raw?, note?, help?, flag?, children? }
 *                                    note = short label (shown inline), help = longer explanation (tooltip)
 * result(format)                   -> mutable Result skeleton (ok=false until set)
 * renderTree(node)                 -> array of text lines
 * renderResult(result, title?)     -> full text report (summary, findings, tree, embedded, warnings)
 * viewerOp(viewer, title)          -> catalogue op function: input string -> text report
 */

import { unwrap } from './unwrap.js';
import { makeBudget, applyBudget } from './common.js';

export function node(key, type, value, extra) {
  const n = { key: String(key), type };
  if (value !== undefined && value !== null) n.value = String(value);
  if (extra) {
    if (extra.raw) n.raw = extra.raw;
    if (extra.note) n.note = extra.note;
    if (extra.flag) n.flag = extra.flag;
    if (extra.help) n.help = extra.help;
    if (extra.children) n.children = extra.children;
  }
  return n;
}

export function rng(offset, length) {
  return { offset, length };
}

export function result(format) {
  return { ok: false, format, summary: [], tree: node('root', 'root', undefined, { children: [] }), findings: [], embedded: [], warnings: [] };
}

export function sum(res, label, value) {
  if (value === undefined || value === null || value === '') return;
  res.summary.push({ label, value: String(value) });
}

export function finding(res, severity, title, detail, path) {
  const f = { severity, title, detail: detail || '' };
  if (path) f.path = path;
  res.findings.push(f);
}

const SEV = { high: 0, medium: 1, low: 2, info: 3 };

export function renderTree(n, indent = '', out = []) {
  if (!n) return out;
  let s = indent + n.key;
  if (n.type && n.type !== 'root') s += ' <' + n.type + '>';
  if (n.value !== undefined) {
    const v = n.value;
    if (v.includes('\n')) {
      out.push(s + ':' + (n.note ? '   (' + n.note + ')' : '') + (n.flag && n.flag !== 'info' ? '  [' + n.flag + ']' : ''));
      for (const line of v.split('\n')) out.push(indent + '    | ' + line);
    } else {
      s += ': ' + v;
      if (n.note) s += '   (' + n.note + ')';
      if (n.flag && n.flag !== 'info') s += '  [' + n.flag + ']';
      out.push(s);
    }
  } else {
    if (n.note) s += '   (' + n.note + ')';
    if (n.flag && n.flag !== 'info') s += '  [' + n.flag + ']';
    out.push(s);
  }
  for (const c of n.children || []) renderTree(c, indent + '  ', out);
  return out;
}

export function renderResult(res, title) {
  const L = [];
  const t = title || res.format || 'Structured data';
  L.push(t);
  L.push('='.repeat(60));
  if (res.layers && res.layers.length) L.push('Wrappers removed:       ' + res.layers.join(' -> '));
  if (res.format && title && res.format !== title) L.push('Format:                 ' + res.format);
  for (const s of res.summary || []) L.push((s.label + ':').padEnd(24) + ' ' + s.value);
  const f = (res.findings || []).slice().sort((a, b) => (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9));
  if (f.length) {
    L.push('');
    L.push('Findings');
    L.push('-'.repeat(60));
    for (const x of f) {
      L.push('  [' + x.severity.toUpperCase() + '] ' + x.title + (x.path ? '  (at ' + x.path + ')' : ''));
      if (x.detail) for (const d of String(x.detail).split('\n')) L.push('         ' + d);
    }
  }
  if (res.text) {
    L.push('');
    L.push('Rendering');
    L.push('-'.repeat(60));
    L.push(res.text);
  }
  if (res.tree && ((res.tree.children && res.tree.children.length) || res.tree.value !== undefined)) {
    L.push('');
    L.push('Structure');
    L.push('-'.repeat(60));
    const kids = res.tree.type === 'root' && res.tree.value === undefined ? res.tree.children : [res.tree];
    for (const c of kids) renderTree(c, '', L);
  }
  if (res.embedded && res.embedded.length) {
    L.push('');
    L.push('Embedded payloads');
    L.push('-'.repeat(60));
    res.embedded.forEach((e, i) => {
      const size = e.bytes ? e.bytes.length + ' bytes' : (e.text != null ? e.text.length + ' chars' : '');
      L.push('  #' + (i + 1) + ' ' + e.label + (size ? ' (' + size + ')' : '') + (e.hint ? ' - open with: ' + e.hint : ''));
    });
  }
  if (res.warnings && res.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of res.warnings) L.push('  ' + w);
  }
  return L.join('\n');
}

/**
 * Pick the unwrap candidate the viewer is most confident about.
 * Returns { cand, confidence } (cand null when nothing scores above 0).
 */
export function bestCandidate(viewer, input, budget) {
  const cands = unwrap(input, budget);
  let best = null;
  let bestC = 0;
  for (const c of cands) {
    let conf = 0;
    try { conf = Number(viewer.detect(c.bytes, c.text)) || 0; } catch { conf = 0; }
    if (conf > bestC) { best = c; bestC = conf; }
  }
  return { cand: best, confidence: bestC, cands };
}

/**
 * Build a catalogue op from a viewer: auto-unwraps, parses, renders text.
 * strictWhat (e.g. 'certificate'): input the viewer did not recognise is an
 * "Error: not a <what>: ..." result instead of a generic ASN.1 tree.
 */
export function viewerOp(viewer, title, optsFromArgs, strictWhat) {
  return async function (input, ...args) {
    try {
      const s = input == null ? '' : String(input);
      if (!s.trim()) return 'Error: empty input; expected ' + viewer.label + ' data (raw, hex, base64 or wrapped).';
      const opts = optsFromArgs ? optsFromArgs(...args) : {};
      const budget = makeBudget(opts.limits);
      opts.budget = budget;
      const { cand, cands } = bestCandidate(viewer, s, budget);
      const use = cand || cands.find((c) => c.layers.length && c.text == null) || cands[0];
      const res = await viewer.parse(use.bytes, use.text, opts);
      if (!res) return 'Error: no result from the ' + viewer.label + ' decoder.';
      res.layers = use.layers;
      if (use.layerLimit || use.limited) res.warnings.push('Unwrapping stopped at a limit; layers reached: ' + use.layers.join(' -> '));
      applyBudget(res, budget, use.layers);
      const out = renderResult(res, title);
      if (!res.ok && strictWhat) return 'Error: not a ' + strictWhat + ': expected PEM, DER or Base64 DER\n\n' + out;
      if (!res.ok && !(res.tree && res.tree.children && res.tree.children.length)) {
        return 'Error: ' + (res.warnings && res.warnings.length ? res.warnings.join('; ') : 'input is not ' + viewer.label) + '\n\n' + out;
      }
      return out;
    } catch (e) {
      return 'Error: unexpected failure in the ' + viewer.label + ' decoder (' + (e && e.message ? e.message : e) + ').';
    }
  };
}

/** Wrap a parse function so exceptions become a failed Result instead of throwing. */
export function safeParse(format, fn) {
  return async function (bytes, text, opts) {
    try {
      if (!(bytes instanceof Uint8Array)) bytes = new TextEncoder().encode(text == null ? '' : String(text));
      return await fn(bytes, text, opts || {});
    } catch (e) {
      const r = result(format);
      r.warnings.push('Decoder failure: ' + (e && e.message ? e.message : String(e)));
      return r;
    }
  };
}

// ---------------------------------------------------------------------------
// Exact plain-data projection of a tree (for query, copy subtree, "values as JSON")
// ---------------------------------------------------------------------------
// Rules
//  - Containers keep their kind: array-like types -> [], everything else -> {}; empties stay.
//  - Repeated sibling keys never overwrite each other:
//      * where repetition is normal (XML elements, HTTP headers, query parameters,
//        multipart parts, INI keys, any non-JSON/YAML/TOML container) the values are
//        collected into an array under that key, in document order;
//      * in JSON objects / YAML mappings / TOML tables, where a repeated key is an error
//        that parsers resolve differently, the key maps to { "$duplicates": [v1, v2, ...] }
//        so nothing is dropped and the duplication stays visible.
//  - XML: attributes are "@name", text is "#text" (an array when the element has several
//    text nodes), CDATA "#cdata", comments "#comment", processing instructions "#pi",
//    entity references "&name;"; whitespace-only text nodes are left out. An element with
//    only one text node and nothing else projects to that string (so $..price -> "9.99").
//  - Numbers: a JS number when the lexeme round-trips, else { "$number": "lexeme" }
//    (projectJson writes the lexeme itself). YAML aliases -> { "$alias": name }.
//  - A leaf that also has children -> { "$value": value, ...children }.
const ARRAY_TYPES = new Set(['array', 'sequence', 'array of tables', 'list', 'set', 'tuple', 'frozenset', 'items']);
const OBJECT_TYPES = new Set(['object', 'mapping', 'table', 'inline table', 'section', 'dict', 'map', 'document', 'root', 'hash', 'element', 'headers', 'query', 'request header']);
const STRICT_MAP_TYPES = new Set(['object', 'mapping', 'table', 'inline table', 'dict', 'map', 'hash']);
const NUM_TYPES = new Set(['number', 'integer', 'float', 'int', 'double', 'uint', 'sint']);
const JSON_NUMBER = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/;

function isArrayNode(n) { return ARRAY_TYPES.has(n.type); }

function projKids(n) {
  // XML: drop whitespace-only text nodes from the projection
  return (n.children || []).filter((c) => c.type !== 'whitespace');
}

function leafValue(n) {
  if (NUM_TYPES.has(n.type)) {
    const raw = String(n.value).replace(/_/g, '');
    const num = Number(raw);
    return JSON_NUMBER.test(raw) && isFinite(num) && String(num) === raw && Math.abs(num) <= Number.MAX_SAFE_INTEGER ? num : { $number: String(n.value) };
  }
  if (n.type === 'boolean' || n.type === 'bool') return /^(true|yes|on|1)$/i.test(n.value);
  if (n.type === 'null' || n.type === 'nil' || n.type === 'none') return null;
  if (n.type === 'alias') return { $alias: n.alias || String(n.value).replace(/^\*/, '') };
  return n.value;
}

/** Group children by key following the rules above -> [[key, [nodes]]] in first-seen order. */
function groupKids(n, kids) {
  const order = [];
  const map = new Map();
  for (const c of kids) {
    if (!map.has(c.key)) { map.set(c.key, []); order.push(c.key); }
    map.get(c.key).push(c);
  }
  return order.map((k) => [k, map.get(k)]);
}

function isXmlTextOnly(n, kids) {
  return n.type === 'element' && kids.length === 1 && kids[0].type === 'text';
}

export function projectValue(n) {
  if (!n) return null;
  const kids = projKids(n);
  if (isArrayNode(n)) return kids.map(projectValue);
  if (isXmlTextOnly(n, kids)) return kids[0].value;
  if (OBJECT_TYPES.has(n.type) || (n.value === undefined && kids.length) || (n.value !== undefined && kids.length)) {
    const o = {};
    if (n.value !== undefined && !OBJECT_TYPES.has(n.type)) o.$value = leafValue(n);
    for (const [k, group] of groupKids(n, kids)) {
      if (group.length === 1) o[k] = projectValue(group[0]);
      else if (STRICT_MAP_TYPES.has(n.type)) o[k] = { $duplicates: group.map(projectValue) };
      else o[k] = group.map(projectValue);
    }
    return o;
  }
  if (n.value === undefined) return null;
  return leafValue(n);
}

/** projectJson(node, indent = 2) -> JSON text, same rules, exact number lexemes. */
export function projectJson(n, indent = 2) {
  const out = [];
  const pad = (d) => (indent ? '\n' + ' '.repeat(indent * d) : '');
  const sep = indent ? ' ' : '';
  function leaf(x) {
    if (x.value === undefined) { out.push('null'); return; }
    if (NUM_TYPES.has(x.type)) { const raw = String(x.value); out.push(JSON_NUMBER.test(raw) ? raw : JSON.stringify(raw)); return; }
    out.push(JSON.stringify(leafValue(x)));
  }
  function list(items, d, fn) {
    if (!items.length) { out.push('[]'); return; }
    out.push('[');
    items.forEach((c, i) => { out.push(pad(d + 1)); fn(c, d + 1); if (i < items.length - 1) out.push(','); });
    out.push(pad(d) + ']');
  }
  function w(x, d) {
    const kids = projKids(x);
    if (isArrayNode(x)) { list(kids, d, w); return; }
    if (isXmlTextOnly(x, kids)) { out.push(JSON.stringify(kids[0].value)); return; }
    if (OBJECT_TYPES.has(x.type) || kids.length) {
      const entries = groupKids(x, kids);
      const hasValue = x.value !== undefined && !OBJECT_TYPES.has(x.type);
      if (!entries.length && !hasValue) { out.push('{}'); return; }
      out.push('{');
      const total = entries.length + (hasValue ? 1 : 0);
      let i = 0;
      if (hasValue) { out.push(pad(d + 1) + '"$value":' + sep); leaf(x); if (++i < total) out.push(','); }
      for (const [k, group] of entries) {
        out.push(pad(d + 1) + JSON.stringify(k) + ':' + sep);
        if (group.length === 1) w(group[0], d + 1);
        else if (STRICT_MAP_TYPES.has(x.type)) { out.push('{' + pad(d + 2) + '"$duplicates":' + sep); list(group, d + 2, w); out.push(pad(d + 1) + '}'); }
        else list(group, d + 1, w);
        if (++i < total) out.push(',');
      }
      out.push(pad(d) + '}');
      return;
    }
    leaf(x);
  }
  w(n, 0);
  return out.join('');
}
