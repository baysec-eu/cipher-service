// Query / extract operations (CyberChef gap).
//
// All operations are string-in / string-out and NEVER throw on a bad query or
// bad input: they return a clear "Error: ..." string instead, so a broken query
// does not blow up the recipe chain.
//
// JSON ops use the installed, pure-JS libraries jsonpath-plus and jsonata.
// XPath and CSS ops use a small, self-contained tolerant markup parser defined
// below so they work identically in the browser and in the Node SSR test loader
// (no dependency on DOMParser, which is unavailable under SSR).

import { jsonErrorDetail } from '../utils/jsonError.js';
import { JSONPath } from 'jsonpath-plus';
import jsonata from 'jsonata';

// ---------------------------------------------------------------------------
// JSON: JSONPath
// ---------------------------------------------------------------------------

// jsonpath_query: full JSONPath (Goessner syntax) via jsonpath-plus.
// Input is a JSON document, `jsonPath` is the expression (e.g.
// $.store.book[*].author). Returns the matched values as a JSON array.
export function jsonpathQuery(input, jsonPath) {
  let json;
  try {
    json = JSON.parse(input);
  } catch (e) {
    return `Error: invalid JSON input: ${jsonErrorDetail(input) || e.message}`;
  }
  const path = (jsonPath != null && String(jsonPath).trim()) || '$';
  try {
    // wrap:true => always an array of matches, stable and predictable output.
    const result = JSONPath({ path, json, wrap: true });
    return JSON.stringify(result, null, 2);
  } catch (e) {
    return `Error: invalid JSONPath expression (${e.message})`;
  }
}

// ---------------------------------------------------------------------------
// JSON: JSONata / jq-style query (async)
// ---------------------------------------------------------------------------

// jq_query: a JSONata expression evaluated against the input JSON. JSONata is a
// rich query/transform language (jq-style) and its evaluate() is asynchronous.
// If the input is not valid JSON it is passed through as a raw string so simple
// string expressions (e.g. $uppercase($)) still work.
export async function jqQuery(input, jqExpr) {
  if (jqExpr == null || String(jqExpr).trim() === '') {
    return 'Error: empty query expression';
  }
  let data;
  try {
    data = JSON.parse(input);
  } catch {
    data = input; // lenient: operate on the raw string
  }
  let expr;
  try {
    expr = jsonata(String(jqExpr));
  } catch (e) {
    return `Error: invalid query expression (${e.message})`;
  }
  try {
    const result = await expr.evaluate(data);
    if (result === undefined) return 'undefined';
    if (result === null) return 'null';
    return typeof result === 'object'
      ? JSON.stringify(result, null, 2)
      : String(result);
  } catch (e) {
    return `Error: query failed (${e.message})`;
  }
}

// ---------------------------------------------------------------------------
// JSON: cheap helpers (one-way extraction, no inverse by nature)
// ---------------------------------------------------------------------------

// json_keys: keys of the top-level object, or indices of a top-level array.
export function jsonKeys(input) {
  let obj;
  try {
    obj = JSON.parse(input);
  } catch (e) {
    return `Error: invalid JSON input: ${jsonErrorDetail(input) || e.message}`;
  }
  if (Array.isArray(obj)) {
    return JSON.stringify(obj.map((_, i) => i), null, 2);
  }
  if (obj !== null && typeof obj === 'object') {
    return JSON.stringify(Object.keys(obj), null, 2);
  }
  return 'Error: input is not a JSON object or array';
}

// json_values: values of the top-level object or array.
export function jsonValues(input) {
  let obj;
  try {
    obj = JSON.parse(input);
  } catch (e) {
    return `Error: invalid JSON input: ${jsonErrorDetail(input) || e.message}`;
  }
  if (Array.isArray(obj)) {
    return JSON.stringify(obj, null, 2);
  }
  if (obj !== null && typeof obj === 'object') {
    return JSON.stringify(Object.values(obj), null, 2);
  }
  return 'Error: input is not a JSON object or array';
}

// ===========================================================================
// Self-contained tolerant markup parser (shared by XPath + CSS)
// ===========================================================================
//
// Produces a node tree. Node kinds:
//   { type:'root',    name:'#root', attrs:{}, children:[], parent }
//   { type:'element', name,         attrs:{}, children:[], parent }
//   { type:'text',    value,                              parent }
//
// Tolerant: ignores comments, CDATA (kept as text), declarations, processing
// instructions; auto-closes unmatched tags; honours HTML void elements and
// self-closing syntax. Case is preserved; CSS matching lower-cases tag names,
// XPath matching is case-sensitive (XML semantics).

const HTML_VOID = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr'
]);

// Elements whose raw text content must not be parsed as markup.
const RAW_TEXT = new Set(['script', 'style']);

const ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' '
};

function decodeEntities(str) {
  return str.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (m, body) => {
    if (body[0] === '#') {
      const code = body[1] === 'x' || body[1] === 'X'
        ? parseInt(body.slice(2), 16)
        : parseInt(body.slice(1), 10);
      if (!Number.isNaN(code)) {
        try { return String.fromCodePoint(code); } catch { return m; }
      }
      return m;
    }
    const v = ENTITIES[body.toLowerCase()];
    return v !== undefined ? v : m;
  });
}

function parseAttributes(str) {
  const attrs = {};
  const re = /([^\s=\/>"']+)(?:\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(str))) {
    const name = m[1];
    if (!name) continue;
    let value = m[3] !== undefined ? m[3]
      : m[4] !== undefined ? m[4]
      : m[5] !== undefined ? m[5]
      : ''; // boolean attribute
    attrs[name] = decodeEntities(value);
  }
  return attrs;
}

export function parseMarkup(src, { html = false } = {}) {
  const root = { type: 'root', name: '#root', attrs: {}, children: [], parent: null };
  let cur = root;
  const src2 = String(src);
  const n = src2.length;
  let i = 0;

  const addText = (node, raw) => {
    if (!raw) return;
    const value = decodeEntities(raw);
    node.children.push({ type: 'text', value, parent: node });
  };

  while (i < n) {
    if (src2[i] === '<') {
      // Comment
      if (src2.startsWith('<!--', i)) {
        const end = src2.indexOf('-->', i + 4);
        i = end === -1 ? n : end + 3;
        continue;
      }
      // CDATA -> keep verbatim as text
      if (src2.startsWith('<![CDATA[', i)) {
        const end = src2.indexOf(']]>', i + 9);
        const text = src2.slice(i + 9, end === -1 ? n : end);
        if (text) cur.children.push({ type: 'text', value: text, parent: cur });
        i = end === -1 ? n : end + 3;
        continue;
      }
      // Doctype / declaration / processing instruction
      if (src2.startsWith('<!', i) || src2.startsWith('<?', i)) {
        const end = src2.indexOf('>', i);
        i = end === -1 ? n : end + 1;
        continue;
      }
      // Closing tag
      if (src2[i + 1] === '/') {
        const end = src2.indexOf('>', i);
        const rawName = src2.slice(i + 2, end === -1 ? n : end).trim();
        const name = html ? rawName.toLowerCase() : rawName;
        // Walk up to the nearest matching open element; auto-close in between.
        let node = cur;
        while (node && node.type !== 'root') {
          const cmp = html ? node.name.toLowerCase() : node.name;
          if (cmp === name) { cur = node.parent; break; }
          node = node.parent;
        }
        i = end === -1 ? n : end + 1;
        continue;
      }
      // Opening tag: find the end '>' (quotes in attrs can't contain '>').
      let end = -1;
      let q = null;
      for (let j = i + 1; j < n; j++) {
        const c = src2[j];
        if (q) { if (c === q) q = null; continue; }
        if (c === '"' || c === "'") { q = c; continue; }
        if (c === '>') { end = j; break; }
      }
      if (end === -1) { // malformed trailing '<...' -> treat rest as text
        addText(cur, src2.slice(i));
        break;
      }
      let inner = src2.slice(i + 1, end);
      let selfClose = false;
      if (inner.endsWith('/')) { selfClose = true; inner = inner.slice(0, -1); }
      const nameMatch = inner.match(/^([^\s/>]+)/);
      const rawName = nameMatch ? nameMatch[1] : '';
      const attrStr = nameMatch ? inner.slice(rawName.length) : inner;
      const el = {
        type: 'element',
        name: rawName,
        attrs: parseAttributes(attrStr),
        children: [],
        parent: cur
      };
      cur.children.push(el);
      i = end + 1;

      const lname = rawName.toLowerCase();
      const isVoid = html && HTML_VOID.has(lname);
      if (selfClose || isVoid) continue; // no descent

      if (RAW_TEXT.has(lname)) {
        // Consume raw text until the matching close tag.
        const closeRe = new RegExp('</' + lname + '\\s*>', 'i');
        const rest = src2.slice(i);
        const cm = rest.match(closeRe);
        const rawEnd = cm ? i + cm.index : n;
        const raw = src2.slice(i, rawEnd);
        if (raw) el.children.push({ type: 'text', value: raw, parent: el });
        i = cm ? rawEnd + cm[0].length : n;
        continue;
      }
      cur = el; // descend
    } else {
      const next = src2.indexOf('<', i);
      const raw = src2.slice(i, next === -1 ? n : next);
      addText(cur, raw);
      i = next === -1 ? n : next;
    }
  }
  return root;
}

// Direct + descendant helpers --------------------------------------------------

function elementChildren(node) {
  return node.children ? node.children.filter(c => c.type === 'element') : [];
}

function textContent(node) {
  if (node.type === 'text') return node.value;
  if (!node.children) return '';
  let out = '';
  for (const c of node.children) out += textContent(c);
  return out;
}

function directText(node) {
  if (!node.children) return '';
  return node.children.filter(c => c.type === 'text').map(c => c.value).join('');
}

function descendantsAll(node) {
  // all descendant nodes (elements + text), document order
  const out = [];
  const walk = (nd) => {
    if (!nd.children) return;
    for (const c of nd.children) { out.push(c); walk(c); }
  };
  walk(node);
  return out;
}

function serializeElement(node) {
  if (node.type === 'text') return node.value;
  const attrs = Object.entries(node.attrs || {})
    .map(([k, v]) => ` ${k}="${v}"`).join('');
  const inner = (node.children || []).map(serializeElement).join('');
  return `<${node.name}${attrs}>${inner}</${node.name}>`;
}

// ===========================================================================
// XPath subset
// ===========================================================================
//
// Supported: absolute (/) and descendant (//) steps, element names, `*`,
// `node()`, terminal `text()` and `@attr` selection, and predicates:
//   [n]  [last()]  [@attr]  [@attr='v']  [name='v']  [name]  [text()='v']
// Output: one match per line. Element matches emit their text content.

function parseStep(seg) {
  const bracket = seg.indexOf('[');
  const test = (bracket === -1 ? seg : seg.slice(0, bracket)).trim();
  const predicates = [];
  const re = /\[([^\]]*)\]/g;
  let m;
  while ((m = re.exec(seg))) predicates.push(m[1].trim());
  return { test, predicates };
}

function xpathTestMatch(node, test) {
  if (test === '*') return node.type === 'element';
  if (test === 'node()') return true;
  if (test === 'text()') return node.type === 'text';
  return node.type === 'element' && node.name === test;
}

function xpathPredicate(node, pred, pos, size) {
  if (/^\d+$/.test(pred)) return pos === parseInt(pred, 10); // 1-based
  if (pred === 'last()') return pos === size;
  let m = pred.match(/^@([\w:.-]+)\s*=\s*(['"])([\s\S]*?)\2$/);
  if (m) return node.attrs && node.attrs[m[1]] === m[3];
  m = pred.match(/^@([\w:.-]+)$/);
  if (m) return !!(node.attrs && node.attrs[m[1]] !== undefined);
  m = pred.match(/^text\(\)\s*=\s*(['"])([\s\S]*?)\1$/);
  if (m) return textContent(node) === m[2];
  m = pred.match(/^([\w:.-]+)\s*=\s*(['"])([\s\S]*?)\2$/);
  if (m) {
    const child = elementChildren(node).find(e => e.name === m[1]);
    return !!child && textContent(child) === m[3];
  }
  m = pred.match(/^([\w:.-]+)$/);
  if (m) return elementChildren(node).some(e => e.name === m[1]);
  return true; // unknown predicate: do not filter out
}

function applyPredicates(nodes, predicates) {
  let current = nodes;
  for (const pred of predicates) {
    // Position is evaluated per parent group (XPath semantics).
    const byParent = new Map();
    for (const nd of current) {
      const key = nd.parent || nd;
      if (!byParent.has(key)) byParent.set(key, []);
      byParent.get(key).push(nd);
    }
    const kept = [];
    for (const group of byParent.values()) {
      group.forEach((nd, idx) => {
        if (xpathPredicate(nd, pred, idx + 1, group.length)) kept.push(nd);
      });
    }
    // Preserve document order of the original `current` list.
    const set = new Set(kept);
    current = current.filter(nd => set.has(nd));
  }
  return current;
}

export function xpathQuery(input, xpath) {
  const expr = (xpath != null ? String(xpath) : '').trim();
  if (!expr) return 'Error: empty XPath expression';
  let root;
  try {
    root = parseMarkup(input, { html: false });
  } catch (e) {
    return `Error: could not parse XML (${e.message})`;
  }

  // Split into location steps, honouring '//' (descendant) markers.
  const segments = expr.split('/');
  let context = [root];
  let pendingDescendant = false;

  try {
    for (let k = 0; k < segments.length; k++) {
      const seg = segments[k];
      if (seg === '') {
        if (k === 0) { /* leading '/': absolute, context stays [root] */ }
        else pendingDescendant = true; // '//' marker
        continue;
      }
      const { test, predicates } = parseStep(seg);

      // Terminal attribute selection: @attr
      if (test.startsWith('@')) {
        const attr = test.slice(1);
        const vals = [];
        for (const node of context) {
          if (node.attrs && node.attrs[attr] !== undefined) vals.push(node.attrs[attr]);
        }
        return vals.length ? vals.join('\n') : '';
      }

      let candidates = [];
      if (pendingDescendant) {
        for (const node of context) candidates.push(...descendantsAll(node));
      } else {
        for (const node of context) {
          if (node.children) candidates.push(...node.children);
        }
      }
      pendingDescendant = false;

      let matched = candidates.filter(c => xpathTestMatch(c, test));
      if (predicates.length) matched = applyPredicates(matched, predicates);
      context = matched;
      if (context.length === 0) return '';
    }
  } catch (e) {
    return `Error: XPath evaluation failed (${e.message})`;
  }

  // Emit results: text nodes -> their value; elements -> text content.
  const out = context.map(nd => (nd.type === 'text' ? nd.value : textContent(nd)));
  return out.join('\n');
}

// ===========================================================================
// CSS selector subset
// ===========================================================================
//
// Supported in a compound selector: tag, .class, #id, [attr], [attr=val],
// [attr^=val], [attr$=val], [attr*=val], and the universal *.
// Combinators between compounds: descendant (space) and child (>).
// Selector groups separated by commas. Output is controlled by `cssExtract`:
// 'text' (default), 'innerHtml', or 'outerHtml'. One match per line.

function parseCompound(str) {
  const sel = { tag: null, id: null, classes: [], attrs: [] };
  const re = /([#.])?([\w-]+)|\[([^\]]*)\]|\*/g;
  let m;
  while ((m = re.exec(str))) {
    if (m[0] === '*') { sel.tag = '*'; continue; }
    if (m[3] !== undefined) {
      // attribute selector
      const am = m[3].match(/^\s*([\w:-]+)\s*(?:([~^$*|]?=)\s*(['"]?)([\s\S]*?)\3\s*)?$/);
      if (am) sel.attrs.push({ name: am[1], op: am[2] || null, value: am[4] != null ? am[4] : null });
      continue;
    }
    const prefix = m[1];
    const name = m[2];
    if (prefix === '#') sel.id = name;
    else if (prefix === '.') sel.classes.push(name);
    else sel.tag = name.toLowerCase();
  }
  return sel;
}

function parseSelector(selector) {
  // returns array of {compound, combinator} where combinator links to the
  // PREVIOUS compound ('descendant' | 'child'); first has combinator null.
  const parts = [];
  const tokens = selector.trim().split(/\s*(>)\s*|\s+/).filter(t => t !== undefined && t !== '');
  let combinator = null;
  for (const tok of tokens) {
    if (tok === '>') { combinator = 'child'; continue; }
    parts.push({ compound: parseCompound(tok), combinator });
    combinator = 'descendant';
  }
  return parts;
}

function compoundMatch(node, c) {
  if (node.type !== 'element') return false;
  const tag = node.name.toLowerCase();
  if (c.tag && c.tag !== '*' && c.tag !== tag) return false;
  const classAttr = (node.attrs.class || '').split(/\s+/).filter(Boolean);
  for (const cls of c.classes) if (!classAttr.includes(cls)) return false;
  if (c.id && node.attrs.id !== c.id) return false;
  for (const a of c.attrs) {
    const v = node.attrs[a.name];
    if (v === undefined) return false;
    if (a.op === null) continue; // presence only
    if (a.op === '=' && v !== a.value) return false;
    if (a.op === '^=' && !v.startsWith(a.value)) return false;
    if (a.op === '$=' && !v.endsWith(a.value)) return false;
    if (a.op === '*=' && !v.includes(a.value)) return false;
    if (a.op === '~=' && !v.split(/\s+/).includes(a.value)) return false;
    if (a.op === '|=' && !(v === a.value || v.startsWith(a.value + '-'))) return false;
  }
  return true;
}

function matchesSelectorChain(node, parts) {
  // parts[last] must match node; walk ancestors for the rest.
  let idx = parts.length - 1;
  if (!compoundMatch(node, parts[idx].compound)) return false;
  let cur = node;
  idx--;
  while (idx >= 0) {
    const { compound, combinator } = parts[idx + 1];
    if (combinator === 'child') {
      cur = cur.parent;
      if (!cur || cur.type !== 'element' || !compoundMatch(cur, parts[idx].compound)) return false;
      cur = cur;
    } else {
      // descendant: find any ancestor matching parts[idx]
      let anc = cur.parent;
      let found = false;
      while (anc && anc.type === 'element') {
        if (compoundMatch(anc, parts[idx].compound)) { cur = anc; found = true; break; }
        anc = anc.parent;
      }
      if (!found) return false;
    }
    idx--;
  }
  return true;
}

export function cssSelect(input, cssSelector, cssExtract) {
  const sel = (cssSelector != null ? String(cssSelector) : '').trim();
  if (!sel) return 'Error: empty CSS selector';
  const mode = (cssExtract && String(cssExtract).trim()) || 'text';
  let root;
  try {
    root = parseMarkup(input, { html: true });
  } catch (e) {
    return `Error: could not parse HTML (${e.message})`;
  }

  let groups;
  try {
    groups = sel.split(',').map(s => parseSelector(s)).filter(p => p.length);
  } catch (e) {
    return `Error: invalid CSS selector (${e.message})`;
  }
  if (!groups.length) return 'Error: invalid CSS selector';

  const allElements = descendantsAll(root).filter(nd => nd.type === 'element');
  const matched = [];
  const seen = new Set();
  for (const node of allElements) {
    for (const parts of groups) {
      if (matchesSelectorChain(node, parts)) {
        if (!seen.has(node)) { seen.add(node); matched.push(node); }
        break;
      }
    }
  }

  const render = (node) => {
    if (mode === 'outerHtml') return serializeElement(node);
    if (mode === 'innerHtml') return (node.children || []).map(serializeElement).join('');
    return textContent(node);
  };
  return matched.map(render).join('\n');
}
