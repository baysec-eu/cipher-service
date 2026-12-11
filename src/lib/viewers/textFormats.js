/**
 * Text format viewers: JSON (tolerant, NDJSON), XML, YAML, TOML, INI, CSV/TSV,
 * URL, query string / form-urlencoded, HTTP message, Cookie / Set-Cookie,
 * multipart, MIME.
 *
 * Each viewer returns the shared Result shape (see tree.js). Byte ranges refer
 * to the UTF-8 bytes of the text. Exported parsers (parseJsonText, parseXmlText,
 * sniffString) are reused by other viewer modules.
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { utf8, utf8Strict, esc, b64urlToBytes, isoFromUnix } from './common.js';
import { parseEml, punyDecodeDomain } from '../docs/eml.js';
import { trimEndSet, trimEndWhitespace } from '../util/trimEnd.js';

const TE = new TextEncoder();

// ---------------------------------------------------------------------------
// char index -> byte offset
// ---------------------------------------------------------------------------
function offsetMap(s) {
  if (/^[\x00-\x7f]*$/.test(s)) return (i) => i;
  const map = new Uint32Array(s.length + 1);
  let b = 0;
  for (let i = 0; i < s.length; i++) {
    map[i] = b;
    const c = s.charCodeAt(i);
    if (c < 0x80) b += 1;
    else if (c < 0x800) b += 2;
    else if (c >= 0xd800 && c < 0xdc00) { b += 4; map[i + 1] = b; i++; continue; }
    else b += 3;
  }
  map[s.length] = b;
  return (i) => map[Math.min(i, s.length)];
}

function textOf(bytes, text) {
  if (text != null) return text;
  return utf8(bytes);
}

// ---------------------------------------------------------------------------
// value sniffing (embedded payloads and notes)
// ---------------------------------------------------------------------------
const JWT_RE = /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/;
const JWE_RE = /^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/;

/** Classify a string value. Returns { note?, hint?, embed? } */
export function sniffString(s) {
  const t = String(s).trim();
  if (!t) return {};
  if (t.length < 16) {
    const c = t.charCodeAt(0);
    // short values can only be a URL, a data URL or a PASETO prefix
    if (c !== 104 && c !== 72 && c !== 102 && c !== 70 && c !== 119 && c !== 87 && c !== 100 && c !== 118) return {};
  }
  if (JWE_RE.test(t)) return { note: 'JWE token', hint: 'jwe', embed: true };
  if (JWT_RE.test(t)) return { note: 'JWT / JWS token', hint: 'jwt', embed: true };
  if (/^v[1-4]\.(local|public)\.[A-Za-z0-9_-]+/.test(t)) return { note: 'PASETO token', hint: 'paseto', embed: true };
  if (/^-----BEGIN [A-Z0-9 ]+-----/.test(t)) return { note: 'PEM block', hint: 'auto', embed: true };
  if (/^data:[^,]*,/.test(t)) return { note: 'data URL', hint: 'auto', embed: true };
  if (/^(https?|ftp|wss?):\/\/\S+$/i.test(t)) return { note: 'URL', hint: 'url' };
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(t)) {
    const d = new Date(t);
    if (!isNaN(d)) return { note: d.toISOString() };
  }
  if (t.length >= 16 && /^[A-Za-z0-9+/]+={0,2}$/.test(t) && t.length % 4 === 0 && /[A-Z]/.test(t) && /[a-z]/.test(t) && /[0-9+/]/.test(t.replace(/^[a-z]+\/[a-z.+-]+$/, ''))) {
    const b = b64urlToBytes(t);
    if (b && b.length >= 8) return { note: 'base64 (' + b.length + ' bytes)', hint: 'auto', embed: true };
  }
  if (t.length >= 22 && /^[A-Za-z0-9_-]+$/.test(t) && /[-_]/.test(t)) {
    const b = b64urlToBytes(t);
    if (b && b.length >= 16) return { note: 'base64url (' + b.length + ' bytes)', hint: 'auto', embed: true };
  }
  if (t.length >= 32 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t)) return { note: 'hex (' + t.length / 2 + ' bytes)', hint: 'auto' };
  return {};
}

function numberNote(raw, key) {
  if (!/^-?\d+$/.test(raw)) return '';
  const n = Number(raw);
  const k = String(key || '').toLowerCase();
  const timey = /(^|_)(exp|iat|nbf|auth_time|time|ts|timestamp|created|updated|expires?|date)(_at)?$/.test(k) || /at$/.test(k);
  if (raw.length === 10 && (timey || (n > 946684800 && n < 4102444800))) return isoFromUnix(n);
  if (raw.length === 13 && (timey || (n > 946684800000 && n < 4102444800000))) return isoFromUnix(n / 1000);
  if (Math.abs(n) > Number.MAX_SAFE_INTEGER) return 'exceeds 2^53: JavaScript parsers lose precision';
  return '';
}

function addEmbedded(res, label, s, sn) {
  if (sn && sn.embed) res.embedded.push({ label, text: String(s).trim(), hint: sn.hint || 'auto' });
}

const SENSITIVE_KEY = /pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth|session|cookie|ssn|card|cvv|iban/i;

// ---------------------------------------------------------------------------
// JSON (strict + tolerant: comments, trailing commas, single quotes,
// unquoted keys, NaN/Infinity, hex numbers) and NDJSON
// ---------------------------------------------------------------------------
export function parseJsonText(s, opts = {}) {
  const off = offsetMap(s);
  const warnings = [];
  const tolerant = { used: [] };
  const dupes = [];
  let i = 0;
  const n = s.length;
  function err(msg) { const e = new Error(msg + ' at offset ' + off(i)); e.pos = i; throw e; }
  // whitespace and (tolerant) comments, char-code based
  function ws() {
    for (;;) {
      let c = s.charCodeAt(i);
      while (c === 32 || c === 10 || c === 13 || c === 9 || c === 0xa0 || c === 0xfeff || c === 0x2028 || c === 0x2029 || c === 11 || c === 12) c = s.charCodeAt(++i);
      if (c === 47) { // '/'
        const d = s.charCodeAt(i + 1);
        if (d === 47) { tolerant.used.push('line comment at ' + off(i)); const e = s.indexOf('\n', i); i = e < 0 ? n : e; continue; }
        if (d === 42) { tolerant.used.push('block comment at ' + off(i)); const e = s.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue; }
      }
      if (c === 35 && opts.hashComments) { const e = s.indexOf('\n', i); i = e < 0 ? n : e; continue; }
      return;
    }
  }
  const ESC = { 110: '\n', 116: '\t', 114: '\r', 98: '\b', 102: '\f' };
  let nextBs = -2; // -2: not computed yet, -1: none left
  let bigNumbers = false;
  const specials = [];
  function str() {
    const q = s.charCodeAt(i);
    if (q === 39) tolerant.used.push('single-quoted string at ' + off(i));
    const qc = q === 39 ? "'" : '"';
    i++;
    // fast path: no escape before the closing quote
    const close = s.indexOf(qc, i);
    if (close < 0) err('unterminated string');
    // next backslash, cached so strings without escapes do not rescan the input
    if (nextBs === -2 || (nextBs !== -1 && nextBs < i)) nextBs = s.indexOf('\\', i);
    if (nextBs === -1 || nextBs > close) {
      const out = s.slice(i, close);
      const nl = out.indexOf('\n');
      if (nl >= 0) warnings.push('raw newline inside string at offset ' + off(i + nl));
      i = close + 1;
      return out;
    }
    const parts = [];
    let start = i;
    for (;;) {
      if (i >= n) err('unterminated string');
      const c = s.charCodeAt(i);
      if (c === q) break;
      if (c === 92) {
        if (i > start) parts.push(s.slice(start, i));
        const e = s.charCodeAt(i + 1);
        if (isNaN(e)) err('unterminated string');
        if (e === 117) {
          const h = s.substr(i + 2, 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) { i += 2; err('bad \\u escape'); }
          parts.push(String.fromCharCode(parseInt(h, 16)));
          i += 6;
        } else { parts.push(ESC[e] !== undefined ? ESC[e] : s[i + 1]); i += 2; }
        start = i;
        continue;
      }
      if (c === 10) warnings.push('raw newline inside string at offset ' + off(i));
      i++;
    }
    if (i > start) parts.push(s.slice(start, i));
    i++;
    return parts.join('');
  }
  function isIdStart(c) { return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36; }
  function isIdChar(c) { return isIdStart(c) || (c >= 48 && c <= 57) || c === 45; }
  // key path kept as a stack; joined only when a duplicate key is reported
  const stack = [];
  const pathNow = () => '$' + stack.map((k) => (typeof k === 'number' ? '[' + k + ']' : '.' + k)).join('');
  const maxDepth = opts.maxDepth || 512;
  let nestLimitHits = 0;
  // skip one value without recursion (used past the nesting limit)
  function skipValue() {
    let d = 0;
    const start = i;
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c === 34 || c === 39) { str(); continue; }
      if (c === 123 || c === 91) d++;
      else if (c === 125 || c === 93) { d--; if (d === 0) { i++; break; } if (d < 0) break; }
      else if (d === 0 && (c === 44)) break;
      i++;
    }
    if (d > 0) err('unterminated value (started at offset ' + off(start) + ')');
  }
  function value(key, depth) {
    if (depth > maxDepth) {
      ws();
      const start = i;
      skipValue();
      nestLimitHits++;
      return { key, type: 'truncated', value: '(not expanded)', note: 'nesting limit ' + maxDepth, raw: { offset: off(start), length: off(i) - off(start) }, flag: 'low' };
    }
    ws();
    const start = i;
    const c = s.charCodeAt(i);
    if (c === 123) { // {
      i++;
      const kids = [];
      let keys = null;
      ws();
      while (s.charCodeAt(i) !== 125) {
        if (i >= n) err('unterminated object');
        let k;
        const kc = s.charCodeAt(i);
        if (kc === 34 || kc === 39) k = str();
        else {
          if (!isIdStart(kc)) err('expected a key');
          let j = i + 1;
          while (j < n && isIdChar(s.charCodeAt(j))) j++;
          tolerant.used.push('unquoted key at ' + off(i));
          k = s.slice(i, j); i = j;
        }
        let dup = false;
        if (kids.length < 16) { for (let q = 0; q < kids.length; q++) if (kids[q].key === k) { dup = true; break; } }
        else {
          if (!keys) { keys = new Set(); for (const kk of kids) keys.add(kk.key); }
          dup = keys.has(k);
          keys.add(k);
        }
        if (dup) dupes.push(pathNow() + '.' + k);
        ws();
        if (s.charCodeAt(i) !== 58) err('expected ":"');
        i++;
        stack.push(k);
        kids.push(value(k, depth + 1));
        stack.pop();
        ws();
        const d = s.charCodeAt(i);
        if (d === 44) {
          i++; ws();
          if (s.charCodeAt(i) === 125) tolerant.used.push('trailing comma at ' + off(i - 1));
        } else if (d !== 125) err('expected "," or "}"');
      }
      i++;
      return { key, type: 'object', raw: { offset: off(start), length: off(i) - off(start) }, note: kids.length + ' keys', children: kids };
    }
    if (c === 91) { // [
      i++;
      const kids = [];
      ws();
      while (s.charCodeAt(i) !== 93) {
        if (i >= n) err('unterminated array');
        stack.push(kids.length);
        kids.push(value(String(kids.length), depth + 1));
        stack.pop();
        ws();
        const d = s.charCodeAt(i);
        if (d === 44) {
          i++; ws();
          if (s.charCodeAt(i) === 93) tolerant.used.push('trailing comma at ' + off(i - 1));
        } else if (d !== 93) err('expected "," or "]"');
      }
      i++;
      return { key, type: 'array', raw: { offset: off(start), length: off(i) - off(start) }, note: kids.length + ' items', children: kids };
    }
    if (c === 34 || c === 39) {
      const v = str();
      const nd = { key, type: 'string', value: v, raw: { offset: off(start), length: off(i) - off(start) } };
      if (/[\u0000\uD800-\uDFFF\uFFFD]/.test(v)) {
        const notes = [];
        if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(v)) notes.push('lone surrogate');
        if (v.includes('\u0000')) notes.push('contains NUL');
        if (v.includes('\uFFFD')) notes.push('replacement character');
        if (notes.length) { nd.note = notes.join(', '); nd.flag = 'low'; specials.push(notes.join(', ') + ' at offset ' + off(start)); }
        return nd;
      }
      if (v.length >= 8) {
        const sn = sniffString(v);
        if (sn.note) nd.note = sn.note;
        if (sn.embed) nd.embed = sn.hint;
      }
      return nd;
    }
    // number / literal: scan the token
    let j = i;
    while (j < n) {
      const d = s.charCodeAt(j);
      if ((d >= 48 && d <= 57) || (d >= 65 && d <= 90) || (d >= 97 && d <= 122) || d === 45 || d === 43 || d === 46) j++;
      else break;
    }
    const raw = s.slice(i, j);
    if (!raw) err('unexpected character ' + JSON.stringify(i >= n ? 'end of input' : s[i]));
    const r = { offset: off(start), length: off(j) - off(start) };
    if (raw === 'true' || raw === 'false') { i = j; return { key, type: 'boolean', value: raw, raw: r }; }
    if (raw === 'null') { i = j; return { key, type: 'null', value: 'null', raw: r }; }
    if (!/^-?(?:0x[0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|Infinity|NaN)$/.test(raw) && raw !== 'undefined') err('unexpected token ' + JSON.stringify(raw.slice(0, 40)));
    i = j;
    const cc = raw.charCodeAt(raw[0] === '-' ? 1 : 0);
    if (raw === 'undefined' || cc === 78 || cc === 73 || cc === 46 || /0x|^-?0\d|\.$/.test(raw)) tolerant.used.push('non-standard literal ' + raw + ' at ' + off(start));
    const nd = { key, type: 'number', value: raw, raw: r };
    if (!isFinite(Number(raw)) && !/NaN|Infinity/.test(raw)) { nd.note = 'overflows to Infinity'; nd.flag = 'low'; specials.push('number ' + raw + ' overflows at offset ' + off(start)); }
    if (raw.length > 15) bigNumbers = true;
    if (raw.length === 10 || raw.length === 13 || raw.length > 15) {
      const note = numberNote(raw, key);
      if (note) nd.note = note;
    }
    return nd;
  }
  const docs = [];
  ws();
  while (i < n) {
    docs.push(value(String(docs.length), 0));
    ws();
    if (i < n && s.charCodeAt(i) === 44 && opts.allowCommaDocs) { i++; ws(); }
  }
  return { docs, warnings, tolerant: tolerant.used, dupes, bigNumbers, nestLimitHits, maxDepth, specials };
}

function jsonPretty(root) {
  const out = [];
  (function w(nd, indent) {
    if (nd.type === 'object' || nd.type === 'array') {
      const obj = nd.type === 'object';
      if (!nd.children.length) { out.push(obj ? '{}' : '[]'); return; }
      const pad = indent + '  ';
      out.push(obj ? '{\n' : '[\n');
      nd.children.forEach((c, k) => {
        out.push(pad);
        if (obj) { out.push(JSON.stringify(c.key)); out.push(': '); }
        w(c, pad);
        out.push(k < nd.children.length - 1 ? ',\n' : '\n');
      });
      out.push(indent + (obj ? '}' : ']'));
      return;
    }
    out.push(nd.type === 'string' ? JSON.stringify(nd.value) : nd.value);
  })(root, '');
  return out.join('');
}

/** Depth-first walk; fn(node, pathFn) where pathFn() builds the dotted path on demand. */
function walk(root, fn) {
  const stack = [];
  const pathFn = () => stack.join('.');
  (function w(nd) {
    fn(nd, pathFn);
    const kids = nd.children;
    if (!kids) return;
    for (let k = 0; k < kids.length; k++) { stack.push(kids[k].key); w(kids[k]); stack.pop(); }
  })(root);
}

function collectStringFindings(res, rootNode) {
  const sens = new Map();
  walk(rootNode, (nd, pathFn) => {
    if (nd.embed) addEmbedded(res, pathFn() + ' (' + (nd.note || 'value') + ')', nd.value, { embed: true, hint: nd.embed });
    if ((nd.type === 'string' || nd.type === 'number') && nd.value && nd.value.length >= 4) {
      let hit = sens.get(nd.key);
      if (hit === undefined) { hit = SENSITIVE_KEY.test(nd.key); sens.set(nd.key, hit); }
      if (hit) {
        nd.flag = nd.flag || 'low';
        finding(res, 'low', 'Sensitive-looking field "' + nd.key + '"', 'Value present (' + nd.value.length + ' chars).', pathFn());
      }
    }
  });
}

const jsonViewer = {
  id: 'json',
  label: 'JSON / NDJSON',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) {
      // invalid UTF-8 (or control chars) but JSON-shaped: still offer it so the error shows
      if (!bytes || bytes.length < 2 || bytes.length > (64 << 20)) return 0;
      let a = 0; while (a < bytes.length && (bytes[a] === 0x20 || bytes[a] === 0x0a || bytes[a] === 0x0d || bytes[a] === 0x09)) a++;
      if (bytes[a] === 0xef && bytes[a + 1] === 0xbb && bytes[a + 2] === 0xbf) a += 3;
      let z = bytes.length - 1; while (z > a && (bytes[z] === 0x20 || bytes[z] === 0x0a || bytes[z] === 0x0d || bytes[z] === 0x09)) z--;
      const ok = (bytes[a] === 0x7b && bytes[z] === 0x7d) || (bytes[a] === 0x5b && bytes[z] === 0x5d);
      if (!ok) return 0;
      let ctl = 0; for (let k = a; k < Math.min(bytes.length, a + 4096); k++) if (bytes[k] < 0x20 && bytes[k] !== 9 && bytes[k] !== 10 && bytes[k] !== 13) ctl++;
      return ctl ? 0 : 0.6;
    }
    const t = text.replace(/^\uFEFF/, '').trim();
    if (!t) return 0;
    if ((t[0] === '{' && t[t.length - 1] === '}') || (t[0] === '[' && t[t.length - 1] === ']')) {
      // large input: structural sniff on the head only (the parse reports any error)
      if (t.length > (1 << 20)) return /^[{[]\s*("|\[|\{|-?\d|true|false|null|\]|\})/.test(t.slice(0, 64)) ? 0.93 : 0.6;
      try { JSON.parse(t); return 0.95; } catch { /* tolerant or NDJSON */ }
      if (/^\{[^\n]*\}\s*\n\s*\{/.test(t)) return 0.85;
      return 0.6;
    }
    // looks like JSON that is broken or truncated: offer it so the error is shown
    if (/^[{[]\s*("|'|[A-Za-z_$]+\s*:|[{[\d-]|true|false|null|\]|\})/.test(t) || /^\{[A-Za-z_]/.test(t)) return 0.4;
    if (/^"(?:[^"\\]|\\.)*"$/.test(t)) return 0.3;
    return 0;
  },
  parse: safeParse('JSON', (bytes, text, opts) => {
    const s = textOf(bytes, text);
    const res = result('JSON');
    let badUtf8 = -1;
    if (text == null && bytes && bytes.length) {
      try { new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch {
        // locate the first invalid byte
        for (let k = 0, lo = 0, hi = bytes.length; k < 40 && lo < hi; k++) { const mid = (lo + hi) >> 1; try { new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, mid)); lo = mid + 1; } catch { hi = mid; } }
        badUtf8 = 0;
        for (let k = 0; k < bytes.length; k++) { const b = bytes[k]; if (b >= 0x80) { const len = b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : b >= 0xc0 ? 2 : 0; let okc = len > 0 && k + len <= bytes.length; for (let q = 1; okc && q < len; q++) if ((bytes[k + q] & 0xc0) !== 0x80) okc = false; if (!okc) { badUtf8 = k; break; } k += len - 1; } }
      }
    }
    const lim = opts && opts.budget && opts.budget.limits ? opts.budget.limits.maxDepth : (opts && opts.limits && opts.limits.maxDepth) || 512;
    let parsed;
    try { parsed = parseJsonText(s, { maxDepth: lim }); } catch (e) {
      res.warnings.push('JSON syntax error: ' + e.message);
      finding(res, 'medium', 'Invalid JSON', e.message + ' (line ' + (s.slice(0, e.pos || 0).split('\n').length) + ', column ' + ((e.pos || 0) - s.lastIndexOf('\n', (e.pos || 0) - 1)) + ').');
      // partial: parse up to the error as tolerant docs is not possible; show the context
      const p = e.pos || 0;
      res.tree.children.push(node('error context', 'text', s.slice(Math.max(0, p - 60), p) + ' <<HERE>> ' + s.slice(p, p + 60), { flag: 'medium' }));
      return res;
    }
    const docs = parsed.docs;
    res.ok = docs.length > 0;
    const nd = docs.length > 1;
    res.format = nd ? 'NDJSON (' + docs.length + ' documents)' : (parsed.tolerant.length ? 'JSON (tolerant: non-standard syntax)' : 'JSON');
    if (nd) res.tree.children = docs.map((d, k) => { d.key = 'document ' + (k + 1); return d; });
    else if (docs[0]) { res.tree = docs[0]; res.tree.key = '$'; }
    let count = 0, depth = 0;
    (function d(x, lv) { count++; if (lv > depth) depth = lv; for (const c of x.children || []) d(c, lv + 1); })(nd ? res.tree : docs[0], 0);
    sum(res, 'Top level', nd ? docs.length + ' documents' : (docs[0] ? docs[0].type : ''));
    sum(res, 'Nodes', count);
    sum(res, 'Max depth', depth);
    sum(res, 'Size', bytes.length + ' bytes');
    for (const t of parsed.tolerant) res.warnings.push('Non-standard JSON: ' + t);
    for (const w of parsed.warnings) res.warnings.push(w);
    if (parsed.nestLimitHits) finding(res, 'low', 'nesting limit reached', 'Values nested deeper than ' + parsed.maxDepth + ' levels are not expanded (' + parsed.nestLimitHits + ' subtree' + (parsed.nestLimitHits === 1 ? '' : 's') + ').');
    for (const sp of parsed.specials) res.warnings.push('Unusual value: ' + sp);
    if (s.charCodeAt(0) === 0xfeff) res.warnings.push('Byte order mark (U+FEFF) at the start; strict parsers reject it.');
    if (badUtf8 >= 0) finding(res, 'medium', 'Invalid UTF-8', 'Byte ' + badUtf8 + ' is not valid UTF-8; shown as U+FFFD.');
    for (const d of parsed.dupes) finding(res, 'medium', 'Duplicate key', 'Key appears more than once; parsers disagree on which value wins.', d);
    for (const d of docs) collectStringFindings(res, d);
    let pretty = null;
    if (docs.length === 1 && !parsed.tolerant.length && !parsed.dupes.length && !parsed.bigNumbers) {
      try { pretty = JSON.stringify(JSON.parse(s), null, 2); } catch { pretty = null; }
    }
    res.text = pretty != null ? pretty : docs.map((d) => jsonPretty(d)).join('\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// XML (tolerant tokenizer; no entity expansion, no network)
// ---------------------------------------------------------------------------
const XML_ENT = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
export function decodeXmlEntities(s) {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[A-Za-z][\w.-]*);/g, (m, e) => {
    if (e[0] === '#') { try { return String.fromCodePoint(e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)); } catch { return m; } }
    return XML_ENT[e] !== undefined ? XML_ENT[e] : m;
  });
}

/**
 * Parse XML text into an element tree.
 * Returns { root: El|null, prolog: [], doctype, warnings, all: [El] }
 * El = { name, attrs: [{ name, value, start, end }], children: [El|{text}|{comment}|{cdata}|{pi}], start, end, parent }
 */
export function parseXmlText(s) {
  const warnings = [];
  const doc = { name: '#document', attrs: [], children: [], start: 0, end: s.length };
  const stack = [doc];
  const all = [];
  let doctype = null;
  let i = 0;
  const n = s.length;
  while (i < n) {
    const lt = s.indexOf('<', i);
    const top = stack[stack.length - 1];
    if (lt < 0 || lt > i) {
      const end = lt < 0 ? n : lt;
      const raw = s.slice(i, end);
      // keep every text node as written (whitespace included); character references and the
      // five predefined entities are decoded, other entity references become their own nodes
      const re = /&([A-Za-z_][\w.:-]*);/g;
      let m, last = 0;
      const pushText = (a, b) => {
        if (b <= a) return;
        const t = raw.slice(a, b);
        top.children.push({ text: decodeXmlEntities(t), start: i + a, end: i + b, ws: !t.trim() });
      };
      while ((m = re.exec(raw))) {
        if (XML_ENT[m[1]] !== undefined) continue;
        pushText(last, m.index);
        top.children.push({ entityRef: m[1], start: i + m.index, end: i + m.index + m[0].length });
        last = m.index + m[0].length;
      }
      pushText(last, raw.length);
      i = end;
      if (lt < 0) break;
    }
    if (s.startsWith('<!--', i)) {
      const e = s.indexOf('-->', i + 4);
      const end = e < 0 ? n : e + 3;
      if (e < 0) warnings.push('Unterminated comment at offset ' + i);
      top.children.push({ comment: s.slice(i + 4, e < 0 ? n : e), start: i, end });
      i = end; continue;
    }
    if (s.startsWith('<![CDATA[', i)) {
      const e = s.indexOf(']]>', i + 9);
      const end = e < 0 ? n : e + 3;
      if (e < 0) warnings.push('Unterminated CDATA at offset ' + i);
      top.children.push({ cdata: s.slice(i + 9, e < 0 ? n : e), start: i, end });
      i = end; continue;
    }
    if (s.startsWith('<?', i)) {
      const e = s.indexOf('?>', i + 2);
      const end = e < 0 ? n : e + 2;
      top.children.push({ pi: s.slice(i + 2, e < 0 ? n : e), start: i, end });
      i = end; continue;
    }
    if (s.startsWith('<!DOCTYPE', i) || s.startsWith('<!doctype', i)) {
      // internal subset may contain '>' inside [ ... ]
      let j = i + 9, depth = 0;
      while (j < n) { if (s[j] === '[') depth++; else if (s[j] === ']') depth--; else if (s[j] === '>' && depth <= 0) break; j++; }
      doctype = { text: s.slice(i, Math.min(n, j + 1)), start: i, end: Math.min(n, j + 1) };
      top.children.push({ doctype: doctype.text, start: i, end: doctype.end });
      i = Math.min(n, j + 1); continue;
    }
    if (s[i + 1] === '/') {
      const e = s.indexOf('>', i);
      const name = s.slice(i + 2, e < 0 ? n : e).trim();
      const end = e < 0 ? n : e + 1;
      let k = stack.length - 1;
      while (k > 0 && stack[k].name !== name) k--;
      if (k === 0) warnings.push('Closing tag </' + name + '> at offset ' + i + ' has no matching open tag.');
      else {
        for (let q = stack.length - 1; q > k; q--) warnings.push('Element <' + stack[q].name + '> opened at offset ' + stack[q].start + ' is not closed.');
        stack[k].end = end;
        stack.length = k;
      }
      i = end; continue;
    }
    // start tag
    const m = /^<([A-Za-z_:][\w:.-]*)/.exec(s.slice(i, i + 512));
    if (!m) { top.children.push({ text: '<', start: i, end: i + 1 }); warnings.push('Stray "<" at offset ' + i); i++; continue; }
    const el = { name: m[1], attrs: [], children: [], start: i, end: n, parent: top };
    let j = i + m[0].length;
    let selfClose = false;
    for (;;) {
      while (j < n && /\s/.test(s[j])) j++;
      if (j >= n) { warnings.push('Unterminated start tag <' + el.name + '> at offset ' + i); break; }
      if (s[j] === '>') { j++; break; }
      if (s[j] === '/' && s[j + 1] === '>') { j += 2; selfClose = true; break; }
      const am = /^([^\s=/>]+)\s*(?:=\s*("([^"]*)"|'([^']*)'|([^\s>]+)))?/.exec(s.slice(j, j + 65536));
      if (!am) { j++; continue; }
      const val = am[3] !== undefined ? am[3] : am[4] !== undefined ? am[4] : am[5] !== undefined ? am[5] : '';
      if (am[5] !== undefined) warnings.push('Unquoted attribute value ' + am[1] + ' at offset ' + j);
      el.attrs.push({ name: am[1], value: decodeXmlEntities(val), start: j, end: j + am[0].length });
      j += am[0].length;
    }
    top.children.push(el);
    all.push(el);
    if (selfClose) el.end = j;
    else stack.push(el);
    i = j;
  }
  for (let q = stack.length - 1; q > 0; q--) warnings.push('Element <' + stack[q].name + '> opened at offset ' + stack[q].start + ' is not closed.');
  const root = doc.children.find((c) => c.name) || null;
  const roots = doc.children.filter((c) => c.name);
  if (roots.length > 1) warnings.push(roots.length + ' top-level elements (a well-formed document has one).');
  return { doc, root, doctype, warnings, all };
}

export function xmlText(el) {
  let t = '';
  for (const c of el.children || []) {
    if (c.text !== undefined) t += c.text;
    else if (c.cdata !== undefined) t += c.cdata;
    else if (c.name) t += xmlText(c);
  }
  return t;
}

export function localName(name) { const k = name.indexOf(':'); return k < 0 ? name : name.slice(k + 1); }

export function xmlFind(el, local, out = []) {
  for (const c of el.children || []) {
    if (c.name) { if (localName(c.name) === local) out.push(c); xmlFind(c, local, out); }
  }
  return out;
}

export function xmlAttr(el, name) {
  const a = el.attrs.find((x) => x.name === name || localName(x.name) === name);
  return a ? a.value : undefined;
}

function xmlEscText(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function xmlEscAttr(s) { return xmlEscText(s).replace(/"/g, '&quot;'); }

export function xmlPretty(el, indent = '') {
  const L = [];
  for (const c of el.children) {
    if (c.name) {
      const attrs = c.attrs.map((a) => ' ' + a.name + '="' + xmlEscAttr(a.value) + '"').join('');
      const onlyText = c.children.length && c.children.every((x) => x.text !== undefined || x.entityRef !== undefined);
      if (!c.children.length) L.push(indent + '<' + c.name + attrs + '/>');
      else if (onlyText) L.push(indent + '<' + c.name + attrs + '>' + c.children.map((x) => (x.entityRef !== undefined ? '&' + x.entityRef + ';' : xmlEscText(x.text))).join('').trim() + '</' + c.name + '>');
      else {
        L.push(indent + '<' + c.name + attrs + '>');
        L.push(xmlPretty(c, indent + '  '));
        L.push(indent + '</' + c.name + '>');
      }
    } else if (c.text !== undefined) { if (!c.ws) L.push(indent + xmlEscText(c.text.trim())); }
    else if (c.entityRef !== undefined) L.push(indent + '&' + c.entityRef + ';');
    else if (c.comment !== undefined) L.push(indent + '<!--' + c.comment + '-->');
    else if (c.cdata !== undefined) L.push(indent + '<![CDATA[' + c.cdata + ']]>');
    else if (c.pi !== undefined) L.push(indent + '<?' + c.pi + '?>');
    else if (c.doctype !== undefined) L.push(indent + c.doctype);
  }
  return L.filter((x) => x.trim() !== '').join('\n');
}

export function xmlToNode(el, off, res, path = '') {
  const kids = [];
  const p = path + '/' + el.name;
  for (const a of el.attrs) {
    const an = node('@' + a.name, 'attribute', a.value, { raw: rng(off(a.start), off(a.end) - off(a.start)) });
    const sn = sniffString(a.value);
    if (sn.note) an.note = sn.note;
    if (res && sn.embed) addEmbedded(res, p + '/@' + a.name, a.value, sn);
    kids.push(an);
  }
  for (const c of el.children) {
    const r = rng(off(c.start), off(c.end) - off(c.start));
    if (c.name) kids.push(xmlToNode(c, off, res, p));
    else if (c.text !== undefined) {
      if (c.ws) { kids.push(node('#text', 'whitespace', c.text, { raw: r, note: 'whitespace' })); continue; }
      const tn = node('#text', 'text', c.text, { raw: r });
      const t = c.text.trim();
      const sn = sniffString(t);
      if (sn.note) tn.note = sn.note;
      if (res && sn.embed) addEmbedded(res, p + '/text()', t, sn);
      kids.push(tn);
    } else if (c.entityRef !== undefined) {
      kids.push(node('&' + c.entityRef + ';', 'entity reference', c.entityRef, { raw: r, note: 'not expanded' }));
    } else if (c.cdata !== undefined) {
      kids.push(node('#cdata', 'cdata', c.cdata, { raw: r }));
      if (res) { const sn = sniffString(c.cdata); if (sn.embed) addEmbedded(res, p + '/cdata', c.cdata, sn); }
    } else if (c.comment !== undefined) kids.push(node('#comment', 'comment', c.comment, { raw: r }));
    else if (c.pi !== undefined) kids.push(node('#pi', 'processing instruction', c.pi, { raw: r }));
    else if (c.doctype !== undefined) kids.push(node('#doctype', 'doctype', c.doctype, { raw: r }));
  }
  return node(el.name, el.name === '#document' ? 'document' : 'element', undefined, { raw: rng(off(el.start), off(el.end) - off(el.start)), children: kids });
}

/** Estimate internal-entity expansion without expanding. Returns null when no entities are used. */
function entityExpansion(x, s) {
  if (!x.doctype) return null;
  const defs = new Map();
  const re = /<!ENTITY\s+(%\s+)?([^\s"']+)\s+(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(x.doctype.text))) if (!m[1]) defs.set(m[2], m[3] !== undefined ? m[3] : m[4]);
  if (!defs.size) return null;
  const memo = new Map();
  const visiting = new Set();
  let cyclic = false;
  function size(name) {
    if (XML_ENT[name] !== undefined) return 1;
    if (!defs.has(name)) return name.length + 2;
    if (memo.has(name)) return memo.get(name);
    if (visiting.has(name)) { cyclic = true; return 0; }
    visiting.add(name);
    const v = defs.get(name);
    let n = 0, last = 0;
    const r2 = /&([A-Za-z_][\w.:-]*);/g;
    let k;
    while ((k = r2.exec(v))) { n += k.index - last + size(k[1]); last = k.index + k[0].length; }
    n += v.length - last;
    visiting.delete(name);
    memo.set(name, n);
    return n;
  }
  let expanded = s.length - x.doctype.text.length;
  let used = false;
  (function w(el) {
    for (const c of el.children || []) {
      if (c.entityRef !== undefined) { used = true; expanded += size(c.entityRef) - (c.entityRef.length + 2); }
      else if (c.name) {
        for (const a of c.attrs) { const r3 = /&([A-Za-z_][\w.:-]*);/g; let q; while ((q = r3.exec(a.value))) { if (defs.has(q[1])) { used = true; expanded += size(q[1]) - q[0].length; } } }
        w(c);
      }
    }
  })(x.doc);
  if (!used && !cyclic) return null;
  return { expanded, factor: expanded / Math.max(1, s.length), cyclic };
}

const xmlViewer = {
  id: 'xml',
  label: 'XML',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (/^<\?xml\b/.test(t)) return 0.95;
    if (/^<([A-Za-z_][\w:.-]*)[\s>/][\s\S]*>$/.test(t)) return /^<(html|!doctype html)/i.test(t) ? 0.5 : 0.8;
    if (/^<!DOCTYPE/i.test(t)) return 0.7;
    return 0;
  },
  parse: safeParse('XML', (bytes, text) => {
    const s = textOf(bytes, text);
    const off = offsetMap(s);
    const res = result('XML');
    const x = parseXmlText(s);
    res.warnings.push(...x.warnings);
    res.ok = !!x.root;
    if (!x.root) res.warnings.push('No XML element found.');
    const docNode = xmlToNode(x.doc, off, res);
    res.tree = docNode;
    res.tree.key = 'document';
    const decl = x.doc.children.find((c) => c.pi !== undefined && /^xml\s/.test(c.pi));
    if (decl) {
      const enc = /encoding\s*=\s*["']([^"']+)/.exec(decl.pi);
      const ver = /version\s*=\s*["']([^"']+)/.exec(decl.pi);
      sum(res, 'XML version', ver && ver[1]);
      sum(res, 'Declared encoding', enc && enc[1]);
    }
    sum(res, 'Root element', x.root && x.root.name);
    const ns = new Set();
    for (const el of x.all) for (const a of el.attrs) if (a.name === 'xmlns' || a.name.startsWith('xmlns:')) ns.add(a.name + '=' + a.value);
    sum(res, 'Elements', x.all.length);
    sum(res, 'Namespaces', ns.size ? [...ns].join(', ') : '');
    const exp = entityExpansion(x, s);
    if (exp) {
      sum(res, 'Entity expansion', exp.expanded > 1e6 ? exp.expanded.toExponential(2) + ' chars' : exp.expanded + ' chars');
      if (exp.cyclic) finding(res, 'high', 'Recursive entity', 'An entity refers to itself; parsers that expand it loop or fail.', '#doctype');
      if (exp.expanded > 10 * 1024 * 1024 || exp.factor > 1000) finding(res, 'high', 'Entity expansion bomb', 'Internal entities expand ' + s.length + ' chars to about ' + exp.expanded.toExponential(2) + ' (factor ' + Math.round(exp.factor).toExponential(1) + '); not expanded here.', '#doctype');
      else if (exp.factor > 20) finding(res, 'medium', 'Large entity expansion', 'Factor ' + Math.round(exp.factor) + ' (' + exp.expanded + ' chars).', '#doctype');
    }
    if (x.doctype) {
      const d = x.doctype.text;
      const ents = d.match(/<!ENTITY[^>]*>/g) || [];
      const ext = ents.filter((e) => /\b(SYSTEM|PUBLIC)\b/.test(e));
      if (ext.length) finding(res, 'high', 'External entity declarations in DOCTYPE', ext.join('\n'), '#doctype');
      else if (ents.length) finding(res, ents.length > 3 ? 'medium' : 'low', 'Entity declarations in DOCTYPE', ents.length + ' internal entities' + (ents.length > 3 ? ' (entity expansion risk)' : ''), '#doctype');
      else finding(res, 'info', 'DOCTYPE present', d.slice(0, 200));
    }
    for (const el of x.all) {
      if (/^xi:include$|^include$/.test(el.name) && xmlAttr(el, 'href')) finding(res, 'medium', 'XInclude reference', xmlAttr(el, 'href'), el.name);
    }
    if (x.all.some((e) => localName(e.name) === 'Signature')) finding(res, 'info', 'XML signature present', 'Signature element found; see the SAML viewer for reference/digest details.');
    // canonical text = the original document (no re-indentation); pretty form separately
    if (x.root) { res.text = s; res.pretty = xmlPretty(x.doc); }
    return res;
  }),
};

// ---------------------------------------------------------------------------
// YAML (block + flow subset, multi-document, anchors/aliases, tags)
// ---------------------------------------------------------------------------
// Language-specific tags that make unsafe loaders build native objects or call functions.
// Standard YAML tags (!!str, !!int, !!binary, !!set, !!omap, !!timestamp ...) are fine.
const UNSAFE_TAG = /^(!!|!|tag:yaml\.org,2002:)(python\/|ruby\/|java\/|javax|java\.|perl\/|php\/|clojure|js\/|jruby|scala)|^!ruby\/|^!!?java[.:]|^!!?(com|org|net)\./;
const STD_TAGS = new Set(['!!str', '!!int', '!!float', '!!bool', '!!null', '!!binary', '!!timestamp', '!!map', '!!seq', '!!set', '!!omap', '!!pairs', '!!merge', '!!value', '!!yaml']);

function yamlScalar(raw) {
  const t = raw.trim();
  if (/^(null|Null|NULL|~|)$/.test(t)) return { type: 'null', value: t || 'null' };
  if (/^(true|True|TRUE|false|False|FALSE|yes|no|on|off|Yes|No|On|Off)$/.test(t)) return { type: 'boolean', value: t, note: /^(yes|no|on|off)$/i.test(t) ? 'boolean in YAML 1.1, string in YAML 1.2' : '' };
  if (/^[-+]?(0|[1-9][\d_]*)$/.test(t)) return { type: 'integer', value: t };
  if (/^[-+]?0x[0-9a-fA-F_]+$/.test(t)) return { type: 'integer', value: t, note: 'hex = ' + parseInt(t.replace(/_/g, ''), 16) };
  if (/^[-+]?0o[0-7_]+$/.test(t)) return { type: 'integer', value: t, note: 'octal = ' + (t[0] === '-' ? -1 : 1) * parseInt(t.replace(/^[-+]?0o/, '').replace(/_/g, ''), 8) };
  if (/^[-+]?0[0-7_]+$/.test(t)) return { type: 'integer', value: t, note: 'YAML 1.1 octal ' + (t[0] === '-' ? -1 : 1) * parseInt(t.replace(/^[-+]?0/, '').replace(/_/g, ''), 8) + ', YAML 1.2 decimal ' + parseInt(t.replace(/_/g, ''), 10) };
  if (/^[-+]?0[0-9_]+$/.test(t)) return { type: 'integer', value: t, note: 'decimal ' + parseInt(t.replace(/_/g, ''), 10) + ' (leading zero)' };
  if (/^[-+]?0b[01_]+$/.test(t)) return { type: 'integer', value: t, note: 'YAML 1.1 binary = ' + parseInt(t.replace(/^[-+]?0b/, '').replace(/_/g, ''), 2) };
  if (/^[-+]?(\d[\d_]*)?\.\d+([eE][-+]?\d+)?$|^[-+]?\.(inf|Inf|INF)$|^\.(nan|NaN|NAN)$/.test(t)) return { type: 'float', value: t };
  if (/^\d{4}-\d{2}-\d{2}([Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?\s*(Z|[-+]\d{2}(:?\d{2})?)?)?$/.test(t)) return { type: 'timestamp', value: t };
  if ((t[0] === '"' && t[t.length - 1] === '"') && t.length >= 2) {
    try { return { type: 'string', value: JSON.parse(t.replace(/\\x([0-9a-fA-F]{2})/g, '\\u00$1')) }; } catch { return { type: 'string', value: t.slice(1, -1) }; }
  }
  if (t[0] === "'" && t[t.length - 1] === "'" && t.length >= 2) return { type: 'string', value: t.slice(1, -1).replace(/''/g, "'") };
  return { type: 'string', value: t };
}

/** YAML flow collection ([a, b], {k: v}) -> node or null. */
function parseYamlFlow(t, key, hooks) {
  let i = 0;
  const n = t.length;
  const ws = () => { while (i < n && /\s/.test(t[i])) i++; };
  function scalar(stop) {
    ws();
    if (t[i] === '"' || t[i] === "'") {
      const q = t[i];
      let j = i + 1;
      while (j < n && !(t[j] === q && !(q === '"' && t[j - 1] === '\\') && !(q === "'" && t[j + 1] === "'"))) j += (q === "'" && t[j] === "'" && t[j + 1] === "'") ? 2 : 1;
      const raw = t.slice(i, j + 1);
      i = j + 1;
      return yamlScalar(raw);
    }
    let j = i;
    while (j < n && !stop.includes(t[j])) j++;
    const raw = t.slice(i, j);
    i = j;
    return yamlScalar(raw);
  }
  function props() {
    // anchor / tag prefixes inside flow collections
    let tag = null, anchor = null, m;
    for (;;) {
      ws();
      const rest = t.slice(i, i + 256);
      if ((m = /^&([^\s,\[\]{}]+)\s*/.exec(rest))) { anchor = m[1]; i += m[0].length; continue; }
      if ((m = /^(![^\s,\[\]{}]*)\s*/.exec(rest))) { tag = m[1]; i += m[0].length; continue; }
      return { tag, anchor };
    }
  }
  function val(k) {
    const pr = props();
    const nd = val0(k);
    if (hooks && (pr.tag || pr.anchor)) hooks.decorate(nd, pr.tag, pr.anchor);
    return nd;
  }
  function val0(k) {
    ws();
    if (t[i] === '*' && hooks) {
      const m = /^\*([^\s,\[\]{}]+)/.exec(t.slice(i, i + 256));
      if (m) { i += m[0].length; return hooks.alias(k, m[1]); }
    }
    if (t[i] === '[') {
      i++;
      const kids = [];
      for (;;) {
        ws();
        if (t[i] === ']') { i++; break; }
        if (i >= n) throw new Error('unterminated');
        kids.push(val(String(kids.length)));
        ws();
        if (t[i] === ',') i++;
        else if (t[i] !== ']') throw new Error('expected , or ]');
      }
      return node(k, 'sequence', undefined, { children: kids, note: kids.length + ' items' });
    }
    if (t[i] === '{') {
      i++;
      const kids = [];
      for (;;) {
        ws();
        if (t[i] === '}') { i++; break; }
        if (i >= n) throw new Error('unterminated');
        const ks = scalar(':,}');
        ws();
        let child;
        if (t[i] === ':') { i++; child = val(String(ks.value)); }
        else child = node(String(ks.value), 'null', 'null');
        kids.push(child);
        ws();
        if (t[i] === ',') i++;
        else if (t[i] !== '}') throw new Error('expected , or }');
      }
      return node(k, 'mapping', undefined, { children: kids, note: kids.length + ' keys' });
    }
    const sc = scalar(',]}');
    const nd = node(k, sc.type, sc.value);
    if (sc.note) nd.note = sc.note;
    return nd;
  }
  try {
    const r = val(key);
    ws();
    return i === n ? r : null;
  } catch { return null; }
}

function stripYamlComment(line) {
  let q = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === q && !(q === '"' && line[i - 1] === '\\')) q = null; continue; }
    if (c === '"' || c === "'") { if (i === 0 || /[\s:[{,-]/.test(line[i - 1])) q = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) return trimEndWhitespace(line.slice(0, i));
  }
  return trimEndWhitespace(line);
}

function parseYamlDoc(lines, startLine, lineOff, ctx) {
  // lines: [{ text, indent, no, off }] (comments stripped, blanks removed except inside block scalars)
  let p = 0;
  const anchors = ctx.anchors;
  function mkScalar(key, raw, rawLine, extraNote) {
    let t = raw.trim();
    let tag = null, anchor = null;
    for (;;) {
      let m;
      if ((m = /^&([^\s]+)\s*/.exec(t))) { anchor = m[1]; t = t.slice(m[0].length); continue; }
      if ((m = /^(![^\s]*)\s*/.exec(t))) { tag = m[1]; t = t.slice(m[0].length); continue; }
      break;
    }
    let nd;
    if (/^\*[^\s]+$/.test(t)) {
      nd = mkAlias(key, t.slice(1), rawLine);
    } else if (t[0] === '[' || t[0] === '{') {
      const fl = parseYamlFlow(t, key, { alias: (k, name) => mkAlias(k, name, rawLine), decorate: (n2, tg, an) => decorate(n2, tg, an, rawLine) });
      if (fl) { nd = fl; nd.note = 'flow collection'; }
      else { nd = node(key, 'flow', t, { note: 'flow collection (not fully parsed)' }); ctx.warnings.push('Flow collection at line ' + (rawLine.no + 1) + ' could not be parsed.'); }
    } else {
      const sc = yamlScalar(t);
      nd = node(key, sc.type, sc.value);
      const sn = sc.type === 'string' ? sniffString(sc.value) : {};
      const note = [sc.note, sn.note, extraNote].filter(Boolean).join('; ');
      if (note) nd.note = note;
      if (sn.embed) ctx.embedded.push({ label: 'YAML ' + key + ' (' + sn.note + ')', text: sc.value, hint: sn.hint });
    }
    nd.raw = rng(rawLine.off, rawLine.len);
    decorate(nd, tag, anchor, rawLine);
    return nd;
  }
  function mkAlias(key, name, rawLine) {
    const nd = node(key, 'alias', '*' + name, { note: anchors.has(name) ? '-> &' + name : 'undefined anchor' });
    if (!anchors.has(name)) ctx.warnings.push('Alias *' + name + ' refers to an undefined anchor (line ' + (rawLine.no + 1) + ').');
    nd.alias = name;
    ctx.aliases++;
    if (key === '<<') { nd.note = 'merge of &' + name; }
    return nd;
  }
  function decorate(nd, tag, anchor, rawLine) {
    const notes = [];
    if (tag) {
      notes.push('tag ' + tag);
      if (UNSAFE_TAG.test(tag) && !STD_TAGS.has(tag)) {
        nd.flag = 'high';
        ctx.findings.push({ severity: 'high', title: 'Language-specific object tag ' + tag, detail: 'An unsafe YAML loader would construct a native object or call a function from this node (line ' + (rawLine.no + 1) + ').', path: nd.key });
      }
    }
    if (anchor) { notes.push('anchor &' + anchor); anchors.add(anchor); ctx.anchorNodes.set(anchor, nd); }
    if (notes.length) nd.note = [nd.note, ...notes].filter(Boolean).join('; ');
  }
  function blockScalar(key, header, indent, rawLine) {
    const style = header[0];
    const chomp = /-/.test(header) ? 'strip' : /\+/.test(header) ? 'keep' : 'clip';
    const body = [];
    let minInd = null;
    let last = rawLine;
    while (p < lines.length && (lines[p].blank || lines[p].indent > indent)) {
      const l = lines[p];
      if (!l.blank && (minInd === null || l.indent < minInd)) minInd = l.indent;
      body.push(l);
      last = l; p++;
    }
    const mi = minInd || 0;
    const parts = body.map((l) => (l.blank ? '' : l.full.slice(mi)));
    let v;
    if (style === '|') v = parts.join('\n');
    else v = parts.reduce((acc, line, k) => (k === 0 ? line : acc + (line === '' || parts[k - 1] === '' ? '\n' : ' ') + line), '');
    if (chomp === 'strip') v = trimEndSet(v, '\n');
    else if (chomp === 'clip') v = trimEndSet(v, '\n') + '\n';
    else v += '\n';
    const nd = node(key, 'string', v, { note: (style === '|' ? 'literal' : 'folded') + ' block scalar', raw: rng(rawLine.off, last.off + last.len - rawLine.off) });
    const sn = sniffString(v);
    if (sn.embed) ctx.embedded.push({ label: 'YAML ' + key + ' (' + sn.note + ')', text: v.trim(), hint: sn.hint });
    return nd;
  }
  function parseBlock(indent, key) {
    // decide mapping vs sequence at this indent
    while (p < lines.length && lines[p].blank) p++;
    if (p >= lines.length) return node(key, 'null', 'null');
    const first = lines[p];
    const ind = first.indent;
    if (/^-(\s|$)/.test(first.text)) {
      const kids = [];
      const start = first;
      while (p < lines.length) {
        while (p < lines.length && lines[p].blank) p++;
        if (p >= lines.length) break;
        const l = lines[p];
        if (l.indent !== ind || !/^-(\s|$)/.test(l.text)) break;
        const rest = l.text.replace(/^-\s*/, '');
        const k = String(kids.length);
        if (!rest) { p++; kids.push(parseBlock(ind, k)); continue; }
        if (/^-(\s|$)/.test(rest)) {
          const vi = ind + (l.text.length - rest.length);
          lines[p] = { ...l, text: rest, indent: vi, full: ' '.repeat(vi) + rest };
          kids.push(parseBlock(vi, k));
          continue;
        }
        // "- key: value" starts an inline mapping
        if (/^[^\s#'"[{][^:]*:(\s|$)|^"[^"]*"\s*:(\s|$)|^'[^']*'\s*:(\s|$)/.test(rest) && !/^\S+:\/\//.test(rest)) {
          const virt = { ...l, text: rest, indent: ind + (l.text.length - rest.length), full: ' '.repeat(ind + (l.text.length - rest.length)) + rest };
          lines[p] = virt;
          kids.push(parseBlock(virt.indent, k));
          continue;
        }
        p++;
        if (/^[|>][-+0-9]*$/.test(rest)) kids.push(blockScalar(k, rest, ind, l));
        else kids.push(mkScalar(k, rest, l));
      }
      const last = lines[Math.max(0, p - 1)];
      return node(key, 'sequence', undefined, { children: kids, note: kids.length + ' items', raw: rng(start.off, last.off + last.len - start.off) });
    }
    const kids = [];
    const start = first;
    const keys = new Set();
    while (p < lines.length) {
      while (p < lines.length && lines[p].blank) p++;
      if (p >= lines.length) break;
      const l = lines[p];
      if (l.indent < ind) break;
      if (l.indent > ind) { ctx.warnings.push('Unexpected indentation at line ' + (l.no + 1) + '.'); p++; continue; }
      const m = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|\?\s*.*?|[^#][^:]*?)\s*:(?:\s+(.*)|$)/.exec(l.text);
      if (!m) {
        if (/^-(\s|$)/.test(l.text)) break;
        ctx.warnings.push('Line ' + (l.no + 1) + ' is not a mapping entry: ' + l.text);
        p++; continue;
      }
      let k = m[1];
      if (k[0] === '"' || k[0] === "'") k = yamlScalar(k).value;
      if (keys.has(k)) ctx.findings.push({ severity: 'medium', title: 'Duplicate key', detail: 'Key "' + k + '" repeated at line ' + (l.no + 1) + '.', path: k });
      keys.add(k);
      const rest = (m[2] || '').trim();
      p++;
      if (k === '<<') ctx.merges++;
      if (!rest || /^(&\S+|!\S+)(\s+(&\S+|!\S+))*$/.test(rest)) {
        // nested block (possibly with anchor / tag before it)
        while (p < lines.length && lines[p].blank) p++;
        if (p < lines.length && (lines[p].indent > ind || (lines[p].indent === ind && /^-(\s|$)/.test(lines[p].text)))) {
          const child = parseBlock(lines[p].indent, k);
          const tag = /!\S+/.exec(rest), anc = /&(\S+)/.exec(rest);
          decorate(child, tag && tag[0], anc && anc[1], l);
          kids.push(child);
        } else kids.push(mkScalar(k, rest, l));
      } else if (/^[|>][-+0-9]*$/.test(rest)) kids.push(blockScalar(k, rest, ind, l));
      else {
        // plain multi-line scalar continuation
        let val = rest;
        while (p < lines.length && !lines[p].blank && lines[p].indent > ind && !/^[^:]+:(\s|$)/.test(lines[p].text) && rest[0] !== '[' && rest[0] !== '{') { val += ' ' + lines[p].text; p++; }
        if ((rest[0] === '[' || rest[0] === '{') && !/[\]}]\s*$/.test(rest)) {
          while (p < lines.length && !lines[p].blank) { val += ' ' + lines[p].text; p++; if (/[\]}]\s*$/.test(lines[p - 1].text)) break; }
        }
        const nd = mkScalar(k, val, l);
        if (SENSITIVE_KEY.test(k) && nd.value && nd.value.length >= 4 && nd.type !== 'null') {
          nd.flag = nd.flag || 'low';
          ctx.findings.push({ severity: 'low', title: 'Sensitive-looking field "' + k + '"', detail: 'Value present (' + nd.value.length + ' chars).', path: k });
        }
        kids.push(nd);
      }
    }
    const last = lines[Math.max(0, p - 1)];
    return node(key, 'mapping', undefined, { children: kids, note: kids.length + ' keys', raw: rng(start.off, last.off + last.len - start.off) });
  }
  // a document consisting of a single scalar
  const nonBlank = lines.filter((l) => !l.blank);
  if (nonBlank.length && !/^-(\s|$)/.test(nonBlank[0].text) && !/^[^#]*?:(\s|$)/.test(nonBlank[0].text) && !/^("[^"]*"|'[^']*')\s*:/.test(nonBlank[0].text)) {
    return mkScalar('document', nonBlank.map((l) => l.text).join(' '), nonBlank[0]);
  }
  return parseBlock(0, 'document');
}

export function parseYamlText(s) {
  const off = offsetMap(s);
  const rawLines = s.split('\n');
  const ctx = { warnings: [], findings: [], embedded: [], anchors: new Set(), anchorNodes: new Map(), aliases: 0, merges: 0, directives: [] };
  const docs = [];
  let cur = [];
  let pos = 0;
  const flush = () => { if (cur.some((l) => !l.blank)) docs.push(cur); cur = []; };
  rawLines.forEach((full0, no) => {
    const full = full0.replace(/\r$/, '');
    const lineStart = pos;
    pos += full0.length + 1;
    if (/^%/.test(full)) { ctx.directives.push(full); return; }
    if (/^---(\s|$)/.test(full)) {
      flush();
      const rest = full.slice(3).trim();
      if (rest && !rest.startsWith('#')) cur.push({ text: rest, full: rest, indent: 0, no, off: off(lineStart + 3), len: off(lineStart + full.length) - off(lineStart + 3) });
      return;
    }
    if (/^\.\.\.(\s|$)/.test(full)) { flush(); return; }
    if (full.includes('\t') && /^\t/.test(full)) ctx.warnings.push('Tab indentation at line ' + (no + 1) + ' (not allowed in YAML).');
    const stripped = stripYamlComment(full);
    const blank = stripped.trim() === '';
    const indent = stripped.length - stripped.replace(/^ +/, '').length;
    cur.push({ text: stripped.trim(), full: blank ? '' : full, indent, no, blank, off: off(lineStart), len: off(lineStart + full.length) - off(lineStart) });
  });
  flush();
  const trees = docs.map((lines) => parseYamlDoc(lines, 0, 0, ctx));
  // alias expansion estimate (computed, never expanded)
  const memo = new Map();
  const visiting = new Set();
  let cyclic = false;
  function size(nd) {
    if (nd.type === 'alias') {
      const tgt = ctx.anchorNodes.get(nd.alias);
      if (!tgt) return 1;
      if (visiting.has(tgt)) { cyclic = true; return 1; }
      return size(tgt);
    }
    if (memo.has(nd)) return memo.get(nd);
    visiting.add(nd);
    let n = 1;
    for (const c of nd.children || []) { n += size(c); if (n > 1e15) break; }
    visiting.delete(nd);
    memo.set(nd, n);
    return n;
  }
  let actual = 0;
  (function count(nd) { actual++; for (const c of nd.children || []) count(c); })({ children: trees });
  const expanded = trees.reduce((a, d) => a + size(d), 1);
  return { docs: trees, ...ctx, actualNodes: actual, expandedNodes: expanded, cyclicAlias: cyclic };
}

function yamlLooksLike(t) {
  const lines = t.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.trim() && !/^\s*#/.test(l));
  if (!lines.length) return 0;
  if (/^%YAML/.test(t) || /^---(\s|$)/m.test(t)) return 0.85;
  let good = 0;
  for (const l of lines) if (/^\s*-\s/.test(l) || /^\s*-$/.test(l) || /^\s*("[^"]*"|'[^']*'|[A-Za-z0-9_.\-/ $@]+|<<)\s*:(\s|$)/.test(l) || /^\s+\S/.test(l)) good++;
  const ratio = good / lines.length;
  if (lines.length >= 2 && ratio > 0.9 && lines.some((l) => /:(\s|$)/.test(l))) return 0.7;
  if (lines.length === 1 && /^[A-Za-z_][\w-]*:\s+\S/.test(lines[0])) return 0.35;
  return 0;
}

function yamlRender(nd, indent = '') {
  const L = [];
  for (const c of nd.children || []) {
    const isSeq = nd.type === 'sequence' || nd.type === 'array';
    const keyPart = isSeq ? '- ' : (/^[\w.\-/ $@]+$/.test(c.key) ? c.key : JSON.stringify(c.key)) + ':';
    if (c.children && c.children.length) {
      if (isSeq && (c.type === 'mapping' || c.type === 'object')) {
        const inner = yamlRender(c, indent + '  ').split('\n');
        inner[0] = indent + '- ' + inner[0].slice(indent.length + 2);
        L.push(inner.join('\n'));
        continue;
      }
      L.push(indent + keyPart);
      L.push(yamlRender(c, indent + '  '));
    } else {
      const v = c.value === undefined ? (c.type === 'sequence' ? '[]' : c.type === 'mapping' || c.type === 'object' ? '{}' : '') : c.value;
      const shown = c.type === 'string' && (v === '' || /^[\s'"&*!|>%@`#]|[:#]\s|\n|\s$|^(true|false|null|yes|no|on|off|~|-?\d[\d._]*)$/i.test(v)) ? JSON.stringify(v) : v;
      L.push(indent + keyPart + (isSeq ? '' : ' ') + shown);
    }
  }
  return L.join('\n');
}

const yamlViewer = {
  id: 'yaml',
  label: 'YAML',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (!t || t[0] === '{' || t[0] === '[' || t[0] === '<') return 0;
    return yamlLooksLike(t);
  },
  parse: safeParse('YAML', (bytes, text) => {
    const s = textOf(bytes, text);
    const res = result('YAML');
    const y = parseYamlText(s);
    res.ok = y.docs.length > 0;
    res.format = 'YAML' + (y.docs.length > 1 ? ' (' + y.docs.length + ' documents)' : '');
    if (y.docs.length === 1) { res.tree = y.docs[0]; res.tree.key = 'document'; }
    else res.tree.children = y.docs.map((d, k) => { d.key = 'document ' + (k + 1); return d; });
    sum(res, 'Documents', y.docs.length);
    sum(res, 'Directives', y.directives.join(', '));
    sum(res, 'Anchors', y.anchors.size || '');
    sum(res, 'Aliases', y.aliases || '');
    sum(res, 'Merge keys', y.merges || '');
    res.findings.push(...y.findings);
    res.embedded.push(...y.embedded);
    res.warnings.push(...y.warnings);
    const factor = y.expandedNodes / Math.max(1, y.actualNodes);
    if (y.aliases) sum(res, 'Expanded size', y.expandedNodes.toLocaleString('en-US') + ' nodes (x' + (factor < 10 ? factor.toFixed(1) : Math.round(factor)) + ')');
    if (y.expandedNodes > 100000 && factor > 1000) finding(res, 'high', 'Alias expansion bomb', 'Aliases expand ' + y.actualNodes + ' nodes to about ' + y.expandedNodes.toExponential(2) + ' (factor ' + Math.round(factor).toExponential(1) + '); not expanded here.');
    else if (y.expandedNodes > 10000 && factor > 20) finding(res, 'medium', 'Large alias expansion', 'Aliases expand ' + y.actualNodes + ' nodes to ' + y.expandedNodes + ' (factor ' + Math.round(factor) + ').');
    if (y.cyclicAlias) finding(res, 'medium', 'Recursive alias', 'An alias refers to an anchor that contains it.');
    res.text = y.docs.map((d) => (d.children ? yamlRender(d) : d.value)).join('\n---\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// TOML
// ---------------------------------------------------------------------------
function tomlValue(src, i, ctx) {
  // returns { node, i }
  const s = src;
  const rest = s.slice(i);
  let m;
  if (rest.startsWith('"""') || rest.startsWith("'''")) {
    const q = rest.slice(0, 3);
    const e = s.indexOf(q, i + 3);
    if (e < 0) throw new Error('unterminated multi-line string');
    let v = s.slice(i + 3, e).replace(/^\r?\n/, '');
    if (q === '"""') v = v.replace(/\\\r?\n\s*/g, '').replace(/\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g, (x, c) => (c[0] === 'u' || c[0] === 'U' ? String.fromCodePoint(parseInt(c.slice(1), 16)) : { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', '\\': '\\' }[c] ?? c));
    return { type: 'string', value: v, i: e + 3 };
  }
  if (rest[0] === '"') {
    m = /^"((?:[^"\\\n]|\\.)*)"/.exec(rest);
    if (!m) throw new Error('unterminated string');
    const v = m[1].replace(/\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g, (x, c) => (c[0] === 'u' || c[0] === 'U' ? String.fromCodePoint(parseInt(c.slice(1), 16)) : { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', '\\': '\\' }[c] ?? c));
    return { type: 'string', value: v, i: i + m[0].length };
  }
  if (rest[0] === "'") {
    m = /^'([^'\n]*)'/.exec(rest);
    if (!m) throw new Error('unterminated literal string');
    return { type: 'string', value: m[1], i: i + m[0].length };
  }
  if (rest[0] === '[') {
    const items = [];
    let j = i + 1;
    for (;;) {
      while (j < s.length && /[\s,]/.test(s[j]) || s[j] === '#') { if (s[j] === '#') { while (j < s.length && s[j] !== '\n') j++; } else j++; }
      if (s[j] === ']') { j++; break; }
      if (j >= s.length) throw new Error('unterminated array');
      const v = tomlValue(s, j, ctx);
      items.push(v);
      j = v.i;
    }
    return { type: 'array', items, i: j };
  }
  if (rest[0] === '{') {
    const pairs = [];
    let j = i + 1;
    for (;;) {
      while (j < s.length && /[ \t,]/.test(s[j])) j++;
      if (s[j] === '}') { j++; break; }
      if (j >= s.length || s[j] === '\n') throw new Error('unterminated inline table');
      const km = /^((?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+)(?:\s*\.\s*(?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+))*)\s*=\s*/.exec(s.slice(j));
      if (!km) throw new Error('bad inline table key');
      j += km[0].length;
      const v = tomlValue(s, j, ctx);
      pairs.push({ key: splitTomlKey(km[1]), v });
      j = v.i;
    }
    return { type: 'inline table', pairs, i: j };
  }
  m = /^(true|false)/.exec(rest);
  if (m) return { type: 'boolean', value: m[1], i: i + m[0].length };
  m = /^(\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|z|[-+]\d{2}:\d{2})?)?|\d{2}:\d{2}:\d{2}(?:\.\d+)?)/.exec(rest);
  if (m) return { type: 'datetime', value: m[1], i: i + m[0].length };
  m = /^([-+]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|inf|nan|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][-+]?\d[\d_]*)?))/.exec(rest);
  if (m) return { type: /[.eEn]|inf/.test(m[1]) && !/^[-+]?0x/.test(m[1]) ? 'float' : 'integer', value: m[1], i: i + m[0].length };
  throw new Error('unrecognised value "' + rest.slice(0, 20) + '"');
}

function splitTomlKey(k) {
  const out = [];
  const re = /\s*("([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(\.|$)/g;
  let m;
  while ((m = re.exec(k)) && m[0]) out.push(m[2] ?? m[3] ?? m[4]);
  return out;
}

function tomlToNode(key, v, raw) {
  if (v.type === 'array') return node(key, 'array', undefined, { raw, children: v.items.map((x, k) => tomlToNode(String(k), x)), note: v.items.length + ' items' });
  if (v.type === 'inline table') {
    const t = node(key, 'table', undefined, { raw, children: [], note: 'inline table' });
    for (const p of v.pairs) tomlInsert(t, p.key, tomlToNode(p.key[p.key.length - 1], p.v));
    return t;
  }
  const nd = node(key, v.type, v.value, { raw });
  if (v.type === 'string') { const sn = sniffString(v.value); if (sn.note) nd.note = sn.note; if (sn.embed) nd.embed = sn.hint; }
  return nd;
}

function tomlChild(parent, name, type) {
  let c = (parent.children || []).find((x) => x.key === name && (x.type === 'table' || x.type === 'array of tables'));
  if (!c) { c = node(name, type || 'table', undefined, { children: [] }); parent.children.push(c); }
  if (c.type === 'array of tables') return c.children[c.children.length - 1];
  return c;
}

function tomlInsert(table, path, nd) {
  let t = table;
  for (let k = 0; k < path.length - 1; k++) t = tomlChild(t, path[k]);
  return t.children.push(nd);
}

export function parseTomlText(s) {
  const off = offsetMap(s);
  const root = node('document', 'table', undefined, { children: [] });
  const warnings = [];
  const dupes = [];
  let cur = root;
  let i = 0;
  const n = s.length;
  const defined = new Set();
  while (i < n) {
    while (i < n && /[ \t\r\n]/.test(s[i])) i++;
    if (i >= n) break;
    if (s[i] === '#') { while (i < n && s[i] !== '\n') i++; continue; }
    const lineEnd = s.indexOf('\n', i) < 0 ? n : s.indexOf('\n', i);
    const lineStart = i;
    let m;
    if ((m = /^\[\[\s*([^\]]+?)\s*\]\]/.exec(s.slice(i, lineEnd)))) {
      const path = splitTomlKey(m[1]);
      let t = root;
      for (let k = 0; k < path.length - 1; k++) t = tomlChild(t, path[k]);
      let arr = t.children.find((x) => x.key === path[path.length - 1] && x.type === 'array of tables');
      if (!arr) { arr = node(path[path.length - 1], 'array of tables', undefined, { children: [] }); t.children.push(arr); }
      cur = node(String(arr.children.length), 'table', undefined, { children: [], raw: rng(off(lineStart), off(lineEnd) - off(lineStart)) });
      arr.children.push(cur);
      arr.note = arr.children.length + ' tables';
      i = lineStart + m[0].length;
    } else if ((m = /^\[\s*([^\]]+?)\s*\]/.exec(s.slice(i, lineEnd)))) {
      const path = splitTomlKey(m[1]);
      const id = path.join('\u0000');
      if (defined.has(id)) dupes.push('[' + m[1] + ']');
      defined.add(id);
      let t = root;
      for (const k of path) t = tomlChild(t, k);
      t.raw = rng(off(lineStart), off(lineEnd) - off(lineStart));
      cur = t;
      i = lineStart + m[0].length;
    } else if ((m = /^((?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+)(?:\s*\.\s*(?:"[^"]*"|'[^']*'|[A-Za-z0-9_-]+))*)\s*=\s*/.exec(s.slice(i, lineEnd)))) {
      const path = splitTomlKey(m[1]);
      const vs = i + m[0].length;
      let v;
      try { v = tomlValue(s, vs, {}); } catch (e) { warnings.push('Line at offset ' + off(lineStart) + ': ' + e.message); i = lineEnd; continue; }
      let t = cur;
      for (let k = 0; k < path.length - 1; k++) t = tomlChild(t, path[k]);
      const last = path[path.length - 1];
      if (t.children.some((x) => x.key === last)) dupes.push(path.join('.'));
      const nd = tomlToNode(last, v, rng(off(lineStart), off(v.i) - off(lineStart)));
      t.children.push(nd);
      i = v.i;
    } else {
      warnings.push('Unparsed line at offset ' + off(lineStart) + ': ' + s.slice(lineStart, lineEnd).trim());
      i = lineEnd;
      continue;
    }
    // rest of line must be blank or comment
    while (i < n && /[ \t]/.test(s[i])) i++;
    if (i < n && s[i] === '#') while (i < n && s[i] !== '\n') i++;
    else if (i < n && s[i] !== '\n' && s[i] !== '\r') { warnings.push('Unexpected text after value at offset ' + off(i) + ': ' + s.slice(i, s.indexOf('\n', i) < 0 ? n : s.indexOf('\n', i))); i = s.indexOf('\n', i) < 0 ? n : s.indexOf('\n', i); }
  }
  return { root, warnings, dupes };
}

const tomlViewer = {
  id: 'toml',
  label: 'TOML',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const lines = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    if (!lines.length) return 0;
    const kv = lines.filter((l) => /^(?:"[^"]*"|'[^']*'|[A-Za-z0-9_.-]+)\s*=\s*("|'|\[|\{|true|false|[-+]?\d|inf|nan)/.test(l)).length;
    const tables = lines.filter((l) => /^\[\[?[A-Za-z0-9_."' -]+\]\]?$/.test(l)).length;
    if ((kv + tables) / lines.length > 0.9 && kv >= 1 && (tables >= 1 || lines.some((l) => /=\s*["'[{]/.test(l)))) return tables ? 0.8 : 0.55;
    return 0;
  },
  parse: safeParse('TOML', (bytes, text) => {
    const s = textOf(bytes, text);
    const res = result('TOML');
    const t = parseTomlText(s);
    res.tree = t.root;
    res.ok = t.root.children.length > 0;
    res.warnings.push(...t.warnings);
    for (const d of t.dupes) finding(res, 'medium', 'Key or table defined twice', d + ' (invalid TOML; parsers disagree).', d);
    sum(res, 'Top-level keys', t.root.children.length);
    sum(res, 'Tables', countType(t.root, 'table') - 1);
    collectStringFindings(res, t.root);
    return res;
  }),
};

function countType(nd, type) { let c = nd.type === type ? 1 : 0; for (const k of nd.children || []) c += countType(k, type); return c; }

// ---------------------------------------------------------------------------
// INI
// ---------------------------------------------------------------------------
const iniViewer = {
  id: 'ini',
  label: 'INI / properties',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const lines = text.split('\n').map((l) => l.trim()).filter((l) => l && !/^[;#!]/.test(l));
    if (lines.length < 1) return 0;
    const sec = lines.filter((l) => /^\[[\w .:/-]+\]$/.test(l)).length;
    const kv = lines.filter((l) => !/^[[{"]/.test(l) && (/^[^=:\s][^=:]*[=:]/.test(l) || /^[^=\s]+\s*=/.test(l))).length;
    if (sec && (sec + kv) / lines.length >= 0.75 && kv >= 1) return 0.6;
    if (!sec && lines.length >= 2 && lines.every((l) => /^[\w.-]+\s*=\s*[^=]*$/.test(l) || /^[\w.-]+\s*=/.test(l) && !/[{<]/.test(l[0]))) return 0.3;
    return 0;
  },
  parse: safeParse('INI', (bytes, text) => {
    const s = textOf(bytes, text);
    const off = offsetMap(s);
    const res = result('INI / properties');
    const rootKids = [];
    let cur = null;
    let pos = 0;
    const seen = new Map();
    s.split('\n').forEach((full, no) => {
      const ls = pos; pos += full.length + 1;
      const line = full.replace(/\r$/, '');
      const t = line.trim();
      const r = rng(off(ls), off(ls + line.length) - off(ls));
      if (!t || /^[;#!]/.test(t)) return;
      let m;
      if ((m = /^\[([^\]]+)\]$/.exec(t))) {
        cur = node(m[1], 'section', undefined, { children: [], raw: r });
        if (seen.has('[' + m[1])) finding(res, 'low', 'Section repeated', '[' + m[1] + '] at line ' + (no + 1));
        seen.set('[' + m[1], 1);
        rootKids.push(cur);
        return;
      }
      if ((m = /^([^=:]+?)\s*[=:]\s*(.*)$/.exec(t))) {
        let v = m[2];
        if (/^".*"$|^'.*'$/.test(v)) v = v.slice(1, -1);
        const nd = node(m[1], 'value', v, { raw: r });
        const sn = sniffString(v);
        if (sn.note) nd.note = sn.note;
        if (sn.embed) addEmbedded(res, (cur ? cur.key + '.' : '') + m[1], v, sn);
        if (SENSITIVE_KEY.test(m[1]) && v.length >= 4) { nd.flag = 'low'; finding(res, 'low', 'Sensitive-looking key "' + m[1] + '"', 'Value present (' + v.length + ' chars).', (cur ? cur.key + '.' : '') + m[1]); }
        const sk = (cur ? cur.key : '') + '\u0000' + m[1];
        if (seen.has(sk)) finding(res, 'low', 'Key repeated', m[1] + (cur ? ' in [' + cur.key + ']' : '') + ' at line ' + (no + 1));
        seen.set(sk, 1);
        (cur ? cur.children : rootKids).push(nd);
        return;
      }
      res.warnings.push('Line ' + (no + 1) + ' is neither a section nor key=value: ' + t);
    });
    res.tree.children = rootKids;
    res.ok = rootKids.length > 0;
    sum(res, 'Sections', rootKids.filter((x) => x.type === 'section').length);
    sum(res, 'Keys', rootKids.reduce((a, x) => a + (x.type === 'section' ? x.children.length : 1), 0));
    return res;
  }),
};

// ---------------------------------------------------------------------------
// CSV / TSV (RFC 4180 quoting, delimiter auto-detect)
// ---------------------------------------------------------------------------
export function parseCsvText(s, delim) {
  const rows = [];
  let row = [];
  let field = '';
  let q = false;
  let i = 0;
  let fieldStart = 0;
  let rowStart = 0;
  const n = s.length;
  const cells = [];
  let rowCells = [];
  for (; i < n; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else q = false; }
      else field += c;
      continue;
    }
    if (c === '"' && field === '') { q = true; continue; }
    if (c === delim) { row.push(field); rowCells.push([fieldStart, i]); field = ''; fieldStart = i + 1; continue; }
    if (c === '\n' || c === '\r') {
      row.push(field); rowCells.push([fieldStart, i]);
      rows.push({ row, start: rowStart, end: i }); cells.push(rowCells);
      row = []; rowCells = []; field = '';
      if (c === '\r' && s[i + 1] === '\n') i++;
      fieldStart = i + 1; rowStart = i + 1;
      continue;
    }
    field += c;
  }
  if (field !== '' || row.length) { row.push(field); rowCells.push([fieldStart, n]); rows.push({ row, start: rowStart, end: n }); cells.push(rowCells); }
  return { rows, cells, unterminated: q };
}

function guessDelim(t) {
  const sample = t.split('\n').slice(0, 20).filter((l) => l.trim());
  let best = null, bestScore = 0;
  for (const d of [',', '\t', ';', '|']) {
    const counts = sample.map((l) => l.split(d).length - 1);
    if (!counts.length || counts[0] === 0) continue;
    const same = counts.filter((c) => c === counts[0]).length / counts.length;
    const score = same * Math.min(counts[0], 10);
    if (score > bestScore) { bestScore = score; best = d; }
  }
  return { delim: best, score: bestScore, lines: sample.length };
}

const csvViewer = {
  id: 'csv',
  label: 'CSV / TSV',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.trim();
    if (!t || /^[{[<]/.test(t)) return 0;
    const g = guessDelim(t);
    if (!g.delim || g.lines < 2) return 0;
    if (g.score >= 2) return g.delim === '\t' ? 0.6 : 0.5;
    return g.score >= 1 && g.lines >= 3 ? 0.45 : 0.25;
  },
  parse: safeParse('CSV', (bytes, text, opts) => {
    const s = textOf(bytes, text);
    const off = offsetMap(s);
    const g = guessDelim(s);
    const delim = opts.delimiter || g.delim || ',';
    const res = result(delim === '\t' ? 'TSV' : 'CSV');
    const p = parseCsvText(s, delim);
    if (p.unterminated) res.warnings.push('Unterminated quoted field at end of input.');
    const header = p.rows.length > 1 ? p.rows[0].row : null;
    const width = header ? header.length : (p.rows[0] ? p.rows[0].row.length : 0);
    p.rows.forEach((r, k) => {
      const kids = r.row.map((v, c) => {
        const [a, b] = p.cells[k][c];
        const nd = node(header && k > 0 && header[c] !== undefined ? header[c] : 'col ' + (c + 1), 'cell', v, { raw: rng(off(a), off(b) - off(a)) });
        if (/^[=+\-@\t\r]/.test(v) && v.length > 1 && !/^-?\d/.test(v)) { nd.flag = 'medium'; finding(res, 'medium', 'Formula-like cell', 'Row ' + (k + 1) + ' column ' + (c + 1) + ': ' + v.slice(0, 120) + ' (spreadsheet apps may evaluate it).'); }
        const sn = sniffString(v);
        if (sn.note) nd.note = sn.note;
        return nd;
      });
      if (r.row.length !== width) res.warnings.push('Row ' + (k + 1) + ' has ' + r.row.length + ' fields (expected ' + width + ').');
      res.tree.children.push(node(k === 0 && header ? 'header' : 'row ' + (k + 1), 'row', undefined, { raw: rng(off(r.start), off(r.end) - off(r.start)), children: kids }));
    });
    res.ok = p.rows.length > 0;
    sum(res, 'Delimiter', delim === '\t' ? 'tab' : JSON.stringify(delim));
    sum(res, 'Rows', p.rows.length + (header ? ' (first is header)' : ''));
    sum(res, 'Columns', width);
    if (header) sum(res, 'Header', header.join(' | '));
    return res;
  }),
};

// ---------------------------------------------------------------------------
// URL and query string / form-urlencoded
// ---------------------------------------------------------------------------
function pctDecode(s, plus) {
  const t = plus ? s.replace(/\+/g, ' ') : s;
  try { return decodeURIComponent(t); } catch {
    // malformed: decode valid %XX runs as UTF-8 bytes, keep anything else literally
    return t.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
      const b = new Uint8Array(run.length / 3);
      for (let k = 0; k < b.length; k++) b[k] = parseInt(run.substr(k * 3 + 1, 2), 16);
      const d = utf8Strict(b);
      return d == null ? run : d;
    });
  }
}

/** Offsets of malformed percent-escapes and of %XX runs that are not valid UTF-8. */
function pctProblems(s) {
  const out = [];
  const re = /%(?![0-9a-fA-F]{2})/g;
  let m;
  while ((m = re.exec(s))) out.push('stray "%" at offset ' + m.index);
  const r2 = /(?:%[0-9a-fA-F]{2})+/g;
  while ((m = r2.exec(s))) {
    const b = new Uint8Array(m[0].length / 3);
    for (let k = 0; k < b.length; k++) b[k] = parseInt(m[0].substr(k * 3 + 1, 2), 16);
    if (b.some((x) => x >= 0x80) && utf8Strict(b) == null) out.push('invalid UTF-8 escape sequence ' + m[0] + ' at offset ' + m.index);
  }
  return out;
}

const SCRIPT_RES = [['Latin', /[A-Za-z\u00C0-\u024F]/], ['Cyrillic', /[\u0400-\u04FF]/], ['Greek', /[\u0370-\u03FF]/], ['Armenian', /[\u0530-\u058F]/], ['Hebrew', /[\u0590-\u05FF]/], ['Arabic', /[\u0600-\u06FF]/], ['CJK', /[\u3040-\u30FF\u4E00-\u9FFF]/], ['Hangul', /[\uAC00-\uD7AF]/], ['Cherokee', /[\u13A0-\u13FF]/]];
function scriptsOf(label) { return SCRIPT_RES.filter(([, re]) => re.test(label)).map(([n]) => n); }

function queryNodes(q, baseOff, res, label) {
  const kids = [];
  let pos = 0;
  const seen = new Map();
  for (const part of q.split(/[&;]/)) {
    const start = pos; pos += part.length + 1;
    if (!part) continue;
    const eq = part.indexOf('=');
    const k = pctDecode(eq < 0 ? part : part.slice(0, eq), true);
    const v = eq < 0 ? '' : pctDecode(part.slice(eq + 1), true);
    const nd = node(k, eq < 0 ? 'flag' : 'parameter', v, { raw: rng(baseOff + start, part.length) });
    if (eq < 0) nd.note = 'no "=" (flag)';
    else if (v === '') nd.note = 'empty value';
    const sn = sniffString(v);
    const notes = [];
    if (sn.note) notes.push(sn.note);
    if (eq >= 0 && /%25[0-9a-fA-F]{2}/.test(part)) notes.push('double URL-encoded');
    if (notes.length) nd.note = notes.join('; ');
    if (sn.embed) addEmbedded(res, label + ' ' + k, v, sn);
    if (sn.hint === 'url' && /redirect|return|next|url|continue|dest|goto|callback/i.test(k)) finding(res, 'low', 'URL in redirect-style parameter', k + '=' + v);
    if (SENSITIVE_KEY.test(k) && v.length >= 4) { nd.flag = 'medium'; finding(res, 'medium', 'Sensitive-looking parameter "' + k + '" in the query string', 'Query strings end up in logs, history and Referer headers.'); }
    if (/<script|javascript:|onerror\s*=|'\s*or\s*'1'\s*=\s*'1|union\s+select|\.\.\/|\$\{jndi:/i.test(v)) { nd.flag = 'medium'; finding(res, 'medium', 'Attack-like content in parameter "' + k + '"', v.slice(0, 200)); }
    if (seen.has(k)) finding(res, 'low', 'Parameter repeated', '"' + k + '" appears more than once (parameter pollution: servers disagree on which value wins).');
    seen.set(k, 1);
    kids.push(nd);
  }
  return kids;
}

const urlViewer = {
  id: 'url',
  label: 'URL',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    if (!/^\s*[a-z][a-z0-9+.-]*:/i.test(text.slice(0, 64))) return 0;
    const t = text.trim();
    if (/\s/.test(t)) return 0;
    if (/^[a-z][a-z0-9+.-]*:\/\/[^\s]+$/i.test(t)) return 0.9;
    if (/^(mailto|javascript|data|file|tel|urn|otpauth|otpauth-migration):/i.test(t)) return /^(otpauth|data)/i.test(t) ? 0.4 : 0.7;
    return 0;
  },
  parse: safeParse('URL', (bytes, text) => {
    const s = textOf(bytes, text).trim();
    const res = result('URL');
    const m = /^([a-z][a-z0-9+.-]*):(\/\/((?:([^@/?#]*)@)?(\[[^\]]*\]|[^:/?#]*)(?::(\d*))?))?([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(s);
    for (const pr of pctProblems(s)) { res.warnings.push('Malformed percent-encoding: ' + pr); }
    if (pctProblems(s).length) finding(res, 'low', 'Malformed percent-encoding', pctProblems(s).join('; '));
    if (!m) { res.warnings.push('Not a URL: expected scheme:[//authority]path[?query][#fragment].'); return res; }
    res.ok = true;
    const [, scheme, , authority, userinfo, host, port, path, query, frag] = m;
    let o = 0;
    const kids = [];
    kids.push(node('scheme', 'scheme', scheme, { raw: rng(0, scheme.length) }));
    o = scheme.length + 1;
    if (authority !== undefined) {
      o += 2;
      if (userinfo !== undefined) {
        const ui = node('userinfo', 'userinfo', pctDecode(userinfo), { raw: rng(o, userinfo.length) });
        const ci = userinfo.indexOf(':');
        ui.children = [node('user', 'string', pctDecode(ci < 0 ? userinfo : userinfo.slice(0, ci)))];
        if (ci >= 0) { ui.children.push(node('password', 'string', pctDecode(userinfo.slice(ci + 1)), { flag: 'high' })); finding(res, 'high', 'Credentials embedded in URL', 'user:password in the authority component.'); }
        else finding(res, 'low', 'User name in URL authority', 'Also used to disguise the real host (http://trusted.example@evil.example/).');
        kids.push(ui);
        o += userinfo.length + 1;
      }
      const hn = node('host', 'host', host, { raw: rng(o, host.length) });
      const notes = [];
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || /^\[/.test(host)) notes.push('IP literal');
      if (/^(0x[0-9a-f]+|\d{8,10}|0\d+(\.\d+){0,3})$/i.test(host)) { notes.push('numeric / octal / hex IPv4 form'); finding(res, 'medium', 'Obfuscated IP host', host); }
      let uni = host, ascii = host;
      if (/(^|\.)xn--/i.test(host)) { try { uni = punyDecodeDomain(host); } catch { uni = host; } }
      if (/[^\x00-\x7f]/.test(host)) { try { ascii = new URL('http://' + host).hostname; } catch { ascii = host; } }
      if (uni !== host) { notes.push('IDN'); hn.children = [node('unicode', 'string', uni)]; }
      if (ascii !== host) { notes.push('IDN'); hn.children = [node('punycode', 'string', ascii)]; }
      if (uni !== ascii || /[^\x00-\x7f]/.test(host)) {
        const mixed = uni.split('.').filter((lb) => scriptsOf(lb).length > 1);
        if (mixed.length) finding(res, 'high', 'Mixed-script domain label', mixed.join(', ') + ' mixes ' + scriptsOf(mixed[0]).join(' + ') + ' (homograph).');
        else finding(res, 'low', 'Internationalised domain', uni + ' = ' + ascii);
      }
      if (notes.length) hn.note = notes.join('; ');
      kids.push(hn);
      o += host.length;
      if (port !== undefined) { kids.push(node('port', 'port', port, { raw: rng(o + 1, port.length) })); o += port.length + 1; }
    }
    if (path) {
      const segs = path.split('/').slice(path.startsWith('/') ? 1 : 0);
      const pn = node('path', 'path', pctDecode(path), { raw: rng(o, path.length), children: segs.map((x, k) => node(String(k), 'segment', pctDecode(x))) });
      if (/(^|\/)\.\.(\/|$)|%2e%2e/i.test(path)) finding(res, 'medium', 'Path traversal sequence', path);
      kids.push(pn);
      o += path.length;
    }
    if (query) {
      kids.push(node('query', 'query', query.slice(1), { raw: rng(o, query.length), children: queryNodes(query.slice(1), o + 1, res, 'query') }));
      o += query.length;
    }
    if (frag) {
      const f = frag.slice(1);
      const fn = node('fragment', 'fragment', pctDecode(f), { raw: rng(o, frag.length) });
      if (/=/.test(f)) {
        fn.children = queryNodes(f, o + 1, res, 'fragment');
        if (/access_token|id_token|code=/.test(f)) finding(res, 'medium', 'OAuth tokens in URL fragment', 'Implicit-flow style response; tokens are visible to scripts on the page.');
      }
      kids.push(fn);
    }
    if (/^javascript$/i.test(scheme)) finding(res, 'high', 'javascript: URL', 'Executes script when followed.');
    if (/^data$/i.test(scheme)) { finding(res, 'medium', 'data: URL', 'Inline content; commonly used to smuggle HTML or scripts.'); res.embedded.push({ label: 'data URL content', text: s, hint: 'auto' }); }
    if (/^otpauth(-migration)?$/i.test(scheme)) res.embedded.push({ label: 'OTP provisioning URI', text: s, hint: 'otpauth' });
    res.tree.children = kids;
    sum(res, 'Scheme', scheme);
    if (authority !== undefined) sum(res, 'Host', host + (port ? ':' + port : ''));
    sum(res, 'Path', path ? pctDecode(path) : '');
    sum(res, 'Parameters', query ? kids.find((k) => k.key === 'query').children.length : '');
    return res;
  }),
};

const formViewer = {
  id: 'form-urlencoded',
  label: 'Query string / form-urlencoded',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    if (text.length > (1 << 20) || /[\s{}"<>[\]]/.test(text.slice(0, 4096).trim())) return 0;
    const t = text.trim().replace(/^\?/, '');
    if (!t || /\s/.test(t) || /:\/\//.test(t.split('&')[0])) return 0;
    if (/^[^=&]+=[^&]*(&[^=&]+=?[^&]*)+$/.test(t)) return 0.7;
    if (/^[\w.%\[\]-]+=[^&=]*$/.test(t)) return 0.25;
    return 0;
  },
  parse: safeParse('Form', (bytes, text) => {
    const s = textOf(bytes, text).trim();
    const res = result('Query string / form-urlencoded');
    const lead = s.startsWith('?') ? 1 : 0;
    res.tree.children = queryNodes(s.slice(lead), lead, res, 'parameter');
    res.ok = res.tree.children.length > 0;
    sum(res, 'Parameters', res.tree.children.length);
    return res;
  }),
};

// ---------------------------------------------------------------------------
// Cookie / Set-Cookie
// ---------------------------------------------------------------------------
const COOKIE_ATTRS = new Set(['expires', 'max-age', 'domain', 'path', 'secure', 'httponly', 'samesite', 'priority', 'partitioned', 'version', 'comment']);

function cookieValueNotes(name, v, res, path) {
  const notes = [];
  const sn = sniffString(v);
  if (sn.note) notes.push(sn.note);
  if (sn.embed) addEmbedded(res, 'cookie ' + name, v, sn);
  if (/^\.?eJ[\w-]+\.[\w-]+\.[\w-]+$/.test(v) || /^[\w-]+\.[\w-]{6}\.[\w-]{27}$/.test(v)) { notes.push('Flask / itsdangerous signed session'); res.embedded.push({ label: 'cookie ' + name + ' (signed session)', text: v, hint: 'signed-cookie' }); }
  else if (/^[A-Za-z0-9+/=%]+--[0-9a-f]{40,64}$/.test(v)) { notes.push('Rails signed cookie (data--digest)'); res.embedded.push({ label: 'cookie ' + name + ' (Rails)', text: v, hint: 'signed-cookie' }); }
  else if (/^s%3A|^s:/.test(v)) { notes.push('Express signed cookie (s:value.signature)'); res.embedded.push({ label: 'cookie ' + name + ' (Express)', text: v, hint: 'signed-cookie' }); }
  else if (/^[\w-]+:[\w-]{6,}:[\w-]{20,}$/.test(v)) notes.push('Django signed value (value:timestamp:signature)');
  if (/^(ASP\.NET_SessionId|PHPSESSID|JSESSIONID|connect\.sid|sessionid|laravel_session)$/i.test(name)) notes.push('session identifier');
  return notes.join('; ');
}

function setCookieFindings(res, name, attrs) {
  const prefix = /^__Host-/.test(name) ? '__Host-' : /^__Secure-/.test(name) ? '__Secure-' : '';
  const sameSite = typeof attrs.samesite === 'string' ? attrs.samesite.toLowerCase() : '';
  if (!attrs.secure) finding(res, prefix ? 'high' : 'medium', 'Cookie "' + name + '" without Secure', prefix ? prefix + ' prefix requires Secure; browsers reject it.' : 'Sent over plain HTTP too.');
  if (!attrs.httponly) finding(res, /sess|auth|token|sid/i.test(name) ? 'medium' : 'low', 'Cookie "' + name + '" without HttpOnly', 'Readable from page scripts.');
  if (!sameSite) finding(res, 'low', 'Cookie "' + name + '" without SameSite', 'Browser default applies (Lax in most current browsers).');
  if (sameSite === 'none' && !attrs.secure) finding(res, 'medium', 'SameSite=None without Secure on "' + name + '"', 'Rejected by current browsers.');
  if (prefix === '__Host-' && (attrs.domain || attrs.path !== '/')) finding(res, 'high', '__Host- cookie with Domain or Path other than /', 'Browsers reject it.');
  if (attrs.domain && /^\./.test(String(attrs.domain))) finding(res, 'info', 'Leading dot in Domain', 'Cookie is shared with all subdomains of ' + attrs.domain + '.');
}

/** Findings for one Set-Cookie header value (name=value; attributes). */
function cookieAttrFindings(res, value) {
  const segs = String(value).split(';');
  const first = segs[0].trim();
  const eq = first.indexOf('=');
  const name = eq < 0 ? first : first.slice(0, eq);
  const attrs = {};
  for (const seg of segs.slice(1)) {
    const t = seg.trim(); if (!t) continue;
    const e = t.indexOf('=');
    attrs[(e < 0 ? t : t.slice(0, e)).trim().toLowerCase()] = e < 0 ? true : t.slice(e + 1).trim();
  }
  setCookieFindings(res, name, attrs);
}

const cookieViewer = {
  id: 'cookie',
  label: 'Cookie / Set-Cookie',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    if (/^\s*[{[<"]/.test(text.slice(0, 16)) || (text.length > 65536 && !/^\s*(set-)?cookie\s*:/i.test(text.slice(0, 32)))) return 0;
    const t = text.trim();
    if (/^(set-)?cookie\s*:/i.test(t)) return 0.95;
    if (/^[^=;\s]+=[^;]*(;\s*[^=;\s]+(=[^;]*)?)+$/.test(t) && /;\s*(path|domain|expires|max-age|secure|httponly|samesite)\b/i.test(t)) return 0.75;
    if (/^[^=;\s]+=[^;\s]*(;\s+[^=;\s]+=[^;]*)+$/.test(t)) return 0.5;
    return 0;
  },
  parse: safeParse('Cookie', (bytes, text) => {
    const s = textOf(bytes, text);
    const res = result('Cookie');
    let pos = 0;
    const kinds = new Set();
    for (const full of s.split('\n')) {
      const ls = pos; pos += full.length + 1;
      const line = full.replace(/\r$/, '');
      if (!line.trim()) continue;
      const hm = /^\s*(set-cookie|cookie)\s*:\s*/i.exec(line);
      const body = hm ? line.slice(hm[0].length) : line.trim();
      const bodyOff = ls + (hm ? hm[0].length : line.indexOf(body));
      const segs = [];
      let so = 0;
      for (const seg of body.split(';')) { segs.push({ seg, start: bodyOff + so }); so += seg.length + 1; }
      const attrsPresent = segs.slice(1).some((x) => COOKIE_ATTRS.has(x.seg.split('=')[0].trim().toLowerCase()));
      const isSet = hm ? /^set/i.test(hm[1]) : attrsPresent;
      kinds.add(isSet ? 'Set-Cookie' : 'Cookie');
      if (!isSet) {
        const hdr = node('Cookie', 'request header', undefined, { children: [], raw: rng(ls, line.length) });
        for (const { seg, start } of segs) {
          const t = seg.trim(); if (!t) continue;
          const eq = t.indexOf('=');
          const name = eq < 0 ? t : t.slice(0, eq);
          let v = eq < 0 ? '' : t.slice(eq + 1);
          if (/^".*"$/.test(v)) v = v.slice(1, -1);
          const nd = node(name, 'cookie', v, { raw: rng(start + seg.indexOf(t), t.length) });
          const note = cookieValueNotes(name, v, res);
          if (note) nd.note = note;
          if (/%[0-9a-f]{2}/i.test(v)) nd.children = [node('URL-decoded', 'string', pctDecode(v))];
          hdr.children.push(nd);
        }
        res.tree.children.push(hdr);
        continue;
      }
      const first = segs[0].seg.trim();
      const eq = first.indexOf('=');
      const name = eq < 0 ? first : first.slice(0, eq);
      const v = eq < 0 ? '' : first.slice(eq + 1);
      const sc = node(name, 'Set-Cookie', v, { children: [], raw: rng(ls, line.length) });
      const note = cookieValueNotes(name, v, res);
      if (note) sc.note = note;
      const attrs = {};
      for (const { seg, start } of segs.slice(1)) {
        const t = seg.trim(); if (!t) continue;
        const e = t.indexOf('=');
        const an = (e < 0 ? t : t.slice(0, e)).trim();
        const av = e < 0 ? '' : t.slice(e + 1).trim();
        attrs[an.toLowerCase()] = av === '' ? true : av;
        const nd = node(an, 'attribute', av === '' ? 'set' : av, { raw: rng(start + seg.indexOf(t), t.length) });
        if (an.toLowerCase() === 'expires') { const d = new Date(av); if (!isNaN(d)) nd.note = d.toISOString() + (d < Date.now() ? ' (in the past: deletes the cookie)' : ''); }
        if (an.toLowerCase() === 'max-age' && /^-?\d+$/.test(av)) nd.note = (+av <= 0 ? 'expires immediately' : Math.round(+av / 86400 * 10) / 10 + ' days');
        sc.children.push(nd);
      }
      setCookieFindings(res, name, attrs);
      res.tree.children.push(sc);
    }
    res.ok = res.tree.children.length > 0;
    res.format = [...kinds].join(' + ') || 'Cookie';
    sum(res, 'Headers', res.tree.children.length);
    sum(res, 'Cookies', res.tree.children.reduce((a, x) => a + (x.type === 'Set-Cookie' ? 1 : x.children.length), 0));
    return res;
  }),
};

// ---------------------------------------------------------------------------
// HTTP message
// ---------------------------------------------------------------------------
function dechunk(body) {
  const out = [];
  let i = 0;
  let chunks = 0;
  for (;;) {
    const e = body.indexOf('\n', i);
    if (e < 0) return null;
    const size = parseInt(body.slice(i, e).trim().split(';')[0], 16);
    if (isNaN(size)) return null;
    if (size === 0) {
      const trailers = [];
      let p = e + 1;
      for (;;) {
        const le = body.indexOf('\n', p);
        const line = body.slice(p, le < 0 ? body.length : le).replace(/\r$/, '');
        if (!line) break;
        const c = line.indexOf(':');
        if (c > 0) trailers.push({ name: line.slice(0, c).trim(), value: line.slice(c + 1).trim() });
        if (le < 0) break;
        p = le + 1;
      }
      return { body: out.join(''), chunks, trailers };
    }
    out.push(body.slice(e + 1, e + 1 + size));
    chunks++;
    i = e + 1 + size;
    if (body[i] === '\r') i++;
    if (body[i] === '\n') i++;
  }
}


// ---------------------------------------------------------------------------
// Single header analysis (shared by the HTTP message and header-line viewers)
// ---------------------------------------------------------------------------
function parseAuthParams(v) {
  const out = [];
  const re = /([A-Za-z0-9_-]+)\s*=\s*("((?:[^"\\]|\\.)*)"|[^,\s]*)/g;
  let m;
  while ((m = re.exec(v))) out.push(node(m[1], 'parameter', m[3] !== undefined ? m[3].replace(/\\(.)/g, '$1') : m[2]));
  return out;
}

function analyseHeader(res, name, value, nd) {
  const ln = name.toLowerCase();
  if (/^(proxy-)?authorization$/.test(ln) || /^(www|proxy)-authenticate$/.test(ln)) {
    const am = /^([A-Za-z0-9_-]+)(?:\s+([\s\S]*))?$/.exec(value.trim());
    const scheme = am ? am[1] : '';
    const cred = am && am[2] ? am[2].trim() : '';
    const challenge = /authenticate$/.test(ln);
    nd.note = scheme + (challenge ? ' challenge' : ' credentials');
    if (/^basic$/i.test(scheme) && !challenge) {
      const dec = b64urlToBytes(cred);
      const t = dec ? utf8(dec) : '';
      const ci = t.indexOf(':');
      nd.flag = 'high';
      nd.children = [node('user', 'string', ci < 0 ? t : t.slice(0, ci)), node('password', 'string', ci < 0 ? '' : t.slice(ci + 1), { flag: 'high' })];
      finding(res, 'high', 'HTTP Basic credentials', 'User "' + (ci < 0 ? t : t.slice(0, ci)) + '", password in clear (base64 only).');
    } else if (/^(bearer|dpop)$/i.test(scheme) && cred && !challenge) {
      const sn = sniffString(cred);
      if (sn.note) nd.note += ' (' + sn.note + ')';
      res.embedded.push({ label: name + ' ' + scheme + ' token', text: cred, hint: sn.hint || 'auto' });
    } else if (/^(ntlm|negotiate|kerberos)$/i.test(scheme) && cred) {
      const isNtlm = /^ntlm$/i.test(scheme) || /^TlRMTVNTUA/.test(cred);
      res.embedded.push({ label: name + ' ' + scheme + ' token', text: cred, hint: isNtlm ? 'ntlm' : 'spnego' });
    } else if (/^AWS4-/i.test(scheme)) {
      res.embedded.push({ label: 'AWS SigV4 authorization', text: value, hint: 'aws-sigv4' });
    } else if (/^digest$/i.test(scheme) || challenge) {
      nd.children = parseAuthParams(cred);
      if (/^digest$/i.test(scheme)) {
        const alg = nd.children.find((c) => /^algorithm$/i.test(c.key));
        if (!alg || /^md5(-sess)?$/i.test(alg.value)) finding(res, 'low', 'Digest with MD5', 'HTTP Digest using MD5' + (alg ? '' : ' (default)') + '.');
      }
    }
    if (/^basic$/i.test(scheme) && challenge) finding(res, 'info', 'Basic authentication offered', value);
    return;
  }
  if (ln === 'cookie' || ln === 'set-cookie') {
    res.embedded.push({ label: name + ' header', text: name + ': ' + value, hint: 'cookie' });
    return;
  }
  const sn = sniffString(value);
  if (sn.note) nd.note = sn.note;
  if (sn.embed) addEmbedded(res, 'header ' + name, value, sn);
}

const AUTH_HEADER_RE = /^\s*((?:proxy-)?authorization|(?:www|proxy)-authenticate)\s*:\s*(\S[^\r\n]*)\s*$/i;

const headerLineViewer = {
  id: 'http-header',
  label: 'HTTP auth header',
  group: 'Network auth',
  detect(bytes, text) {
    if (text == null || text.length > 65536) return 0;
    const lines = text.trim().split(/\r?\n/);
    if (lines.length > 4 || !lines.length) return 0;
    if (!lines.every((l) => AUTH_HEADER_RE.test(l))) return 0;
    return /AWS4-/.test(text) ? 0.9 : 0.96;
  },
  parse: safeParse('HTTP header', (bytes, text) => {
    const s = textOf(bytes, text);
    const off = offsetMap(s);
    const res = result('HTTP auth header');
    let pos = 0;
    for (const line of s.split('\n')) {
      const ls = pos; pos += line.length + 1;
      const m = AUTH_HEADER_RE.exec(line.replace(/\r$/, ''));
      if (!m) { if (line.trim()) res.warnings.push('Not an auth header line: ' + line.trim().slice(0, 80)); continue; }
      const nd = node(m[1], 'header', m[2], { raw: rng(off(ls), off(ls + line.replace(/\r$/, '').length) - off(ls)) });
      analyseHeader(res, m[1], m[2], nd);
      res.tree.children.push(nd);
      sum(res, m[1], (/^(\S+)/.exec(m[2]) || [])[1]);
    }
    res.ok = res.tree.children.length > 0;
    return res;
  }),
};

const httpViewer = {
  id: 'http',
  label: 'HTTP message',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.replace(/^\s+/, '');
    if (/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT|PROPFIND|MKCOL) \S+ HTTP\/\d(\.\d)?\r?\n/.test(t)) return 0.97;
    if (/^HTTP\/\d(\.\d)? \d{3}/.test(t)) return 0.97;
    return 0;
  },
  parse: safeParse('HTTP', (bytes, text) => {
    const s = textOf(bytes, text);
    const off = offsetMap(s);
    const res = result('HTTP message');
    const lead = s.length - s.replace(/^\s+/, '').length;
    const sep = /\r?\n\r?\n/.exec(s.slice(lead));
    const headEnd = sep ? lead + sep.index : s.length;
    const bodyStart = sep ? headEnd + sep[0].length : s.length;
    const headLines = s.slice(lead, headEnd).split(/\r?\n/);
    let p = lead;
    const kids = [];
    const first = headLines[0] || '';
    let rm;
    const headers = [];
    let startLine = true;
    if ((rm = /^([A-Z]+) (\S+) (HTTP\/[\d.]+)$/.exec(first))) {
      res.format = 'HTTP request';
      kids.push(node('request line', 'start line', first, { raw: rng(off(p), off(p + first.length) - off(p)), children: [node('method', 'string', rm[1]), node('target', 'string', rm[2]), node('version', 'string', rm[3])] }));
      sum(res, 'Request', rm[1] + ' ' + rm[2]);
      sum(res, 'Version', rm[3]);
      if (/^(TRACE|CONNECT)$/.test(rm[1])) finding(res, 'low', rm[1] + ' method', 'Uncommon method.');
      const qi = rm[2].indexOf('?');
      if (qi >= 0) kids[0].children[1].children = queryNodes(rm[2].slice(qi + 1), off(p + rm[1].length + 1 + qi + 1), res, 'query');
    } else if ((rm = /^(HTTP\/[\d.]+) (\d{3})\s*(.*)$/.exec(first))) {
      res.format = 'HTTP response';
      kids.push(node('status line', 'start line', first, { raw: rng(off(p), off(p + first.length) - off(p)), children: [node('version', 'string', rm[1]), node('status', 'integer', rm[2], { note: rm[3] })] }));
      sum(res, 'Status', rm[2] + ' ' + rm[3]);
      sum(res, 'Version', rm[1]);
    } else startLine = false;
    p += startLine ? first.length + (s[p + first.length] === '\r' ? 2 : 1) : 0;
    const hdrNode = node('headers', 'headers', undefined, { children: [] });
    for (const l of startLine ? headLines.slice(1) : headLines) {
      const ls = p; p += l.length + (s[p + l.length] === '\r' ? 2 : 1);
      if (/^[ \t]/.test(l) && headers.length) { headers[headers.length - 1].value += ' ' + l.trim(); finding(res, 'medium', 'Obsolete header line folding', l.trim()); continue; }
      const c = l.indexOf(':');
      if (c <= 0) { if (l.trim()) res.warnings.push('Malformed header line: ' + l); continue; }
      const name = l.slice(0, c);
      const value = l.slice(c + 1).trim();
      if (/\s$/.test(name)) finding(res, 'medium', 'Whitespace before colon in header name', JSON.stringify(name) + ' (request smuggling vector).');
      headers.push({ name, value, start: ls, len: l.length });
    }
    const get = (n) => headers.filter((h) => h.name.toLowerCase() === n);
    for (const h of headers) {
      const nd = node(h.name, 'header', h.value, { raw: rng(off(h.start), off(h.start + h.len) - off(h.start)) });
      analyseHeader(res, h.name, h.value, nd);
      hdrNode.children.push(nd);
    }
    if (hdrNode.children.length) kids.push(hdrNode);
    const cl = get('content-length');
    const te = get('transfer-encoding');
    if (cl.length && te.length) finding(res, 'high', 'Both Content-Length and Transfer-Encoding', 'Classic request smuggling ambiguity.');
    if (cl.length > 1 && new Set(cl.map((h) => h.value)).size > 1) finding(res, 'high', 'Conflicting Content-Length headers', cl.map((h) => h.value).join(', '));
    if (te.some((h) => !/^chunked$/i.test(h.value.trim()))) finding(res, 'medium', 'Unusual Transfer-Encoding', te.map((h) => h.value).join(', '));
    if (get('cookie').length > 1) finding(res, 'low', 'Multiple Cookie headers', get('cookie').length + ' Cookie headers (HTTP/1.1 clients send one; servers may read only the first or merge them).');
    for (const sc of get('set-cookie')) {
      const sub = result('Set-Cookie');
      cookieAttrFindings(sub, sc.value);
      for (const f of sub.findings) res.findings.push(f);
    }
    const hosts = get('host');
    if (hosts.length > 1) finding(res, 'medium', 'Multiple Host headers', hosts.map((h) => h.value).join(', '));
    sum(res, 'Host', hosts[0] && hosts[0].value);
    sum(res, 'Headers', headers.length);
    let body = s.slice(bodyStart);
    if (body.length) {
      const ct = (get('content-type')[0] || {}).value || '';
      const bn = node('body', 'body', body, { raw: rng(off(bodyStart), off(s.length) - off(bodyStart)), note: (ct || 'no Content-Type') + ', ' + (off(s.length) - off(bodyStart)) + ' bytes' });
      if (te.some((h) => /chunked/i.test(h.value))) {
        const d = dechunk(body);
        if (d != null) {
          bn.children = [node('de-chunked', 'string', d.body, { note: d.chunks + ' chunks' })];
          if (d.trailers.length) {
            bn.children.push(node('trailers', 'headers', undefined, { children: d.trailers.map((t) => node(t.name, 'trailer', t.value)) }));
            finding(res, 'low', 'Chunked trailer headers', d.trailers.map((t) => t.name).join(', ') + ' (sent after the body; proxies may ignore or forward them).');
          }
          body = d.body;
        } else res.warnings.push('Body is not valid chunked encoding.');
      }
      if (cl.length && /^\d+$/.test(cl[0].value) && +cl[0].value !== TE.encode(s.slice(bodyStart)).length && !te.length) res.warnings.push('Content-Length ' + cl[0].value + ' differs from the body size ' + TE.encode(s.slice(bodyStart)).length + '.');
      kids.push(bn);
      const hint = /json/i.test(ct) ? 'json' : /xml|soap/i.test(ct) ? 'xml' : /x-www-form-urlencoded/i.test(ct) ? 'form-urlencoded' : /multipart\//i.test(ct) ? 'multipart' : 'auto';
      res.embedded.push({ label: 'HTTP body (' + (ct || 'unknown type') + ')', text: /multipart\//i.test(ct) ? 'Content-Type: ' + ct + '\r\n\r\n' + body : body, hint });
      sum(res, 'Body', (ct || 'untyped') + ', ' + TE.encode(body).length + ' bytes');
    }
    res.tree.children = kids;
    res.ok = startLine || headers.length > 0;
    return res;
  }),
};

// ---------------------------------------------------------------------------
// MIME / multipart (built on the email parser in docs/eml.js)
// ---------------------------------------------------------------------------
function mimePartNode(p, res) {
  const kids = [];
  const hn = node('headers', 'headers', undefined, { children: (p.headers || []).map((h) => node(h.name, 'header', h.decoded !== undefined ? h.decoded : h.raw)) });
  if (hn.children.length) kids.push(hn);
  if (p.data && p.data.length && !(p.children && p.children.length)) {
    const text = p.text !== undefined ? p.text : null;
    kids.push(node('content', p.contentType || 'content', text != null ? text : '(' + p.data.length + ' bytes binary)', { note: (p.transferEncoding || '7bit') + ', ' + p.data.length + ' bytes decoded' }));
    const name = p.dispParams && p.dispParams.filename || p.params && p.params.name || '';
    if (text == null || name) res.embedded.push({ label: 'part ' + p.path + (name ? ' ' + name : '') + ' (' + (p.contentType || 'unknown') + ')', bytes: p.data, hint: 'auto' });
  }
  for (const c of p.children || []) kids.push(mimePartNode(c, res));
  if (p.message) kids.push(mimePartNode(p.message.root, res));
  const disp = p.disposition ? p.disposition + (p.dispParams && p.dispParams.name ? ' name=' + p.dispParams.name : '') + (p.dispParams && p.dispParams.filename ? ' filename=' + p.dispParams.filename : '') : '';
  return node('part ' + p.path, p.contentType || 'part', undefined, { note: disp, children: kids });
}

function mimeParse(bytes, label) {
  const res = result(label);
  const e = parseEml(bytes);
  res.warnings.push(...(e.warnings || []));
  const root = e.parts[0];
  if (!root) { res.warnings.push('No MIME entity found.'); return res; }
  res.ok = true;
  res.tree = mimePartNode(root, res);
  res.tree.key = 'message';
  sum(res, 'Content-Type', root.contentType);
  sum(res, 'Parts', e.parts.length);
  sum(res, 'Attachments', e.attachments.length || '');
  for (const a of e.attachments) for (const f of a.flags || []) finding(res, /executable|mismatch/.test(f) ? 'high' : 'low', 'Attachment ' + (a.name || a.path) + ': ' + f, a.declaredType + ', ' + a.size + ' bytes');
  for (const f of e.findings || []) finding(res, f.severity === 'critical' ? 'high' : (f.severity || 'info'), f.message || String(f));
  return res;
}

const mimeViewer = {
  id: 'mime',
  label: 'MIME message',
  group: 'Text formats',
  detect(bytes, text) {
    const t = text != null ? text : null;
    if (t == null) return 0;
    const head = t.slice(0, 4000);
    if (/^(MIME-Version|Content-Type|Received|Return-Path|From|Delivered-To|Message-ID)\s*:/im.test(head) && /^Content-Type\s*:/im.test(head) && /^(MIME-Version|From|Received)\s*:/im.test(head)) return 0.85;
    if (/^Content-Type:\s*multipart\//i.test(head.trim())) return 0.8;
    // a pasted header block without Content-Type: two or more headers only mail transport writes
    // (Received, Return-Path, Delivered-To, Authentication-Results, DKIM-Signature, ARC-*, Received-SPF)
    // plus a From / To / Subject / Message-ID line
    if (/^[A-Za-z][\w-]*:/.test(head.replace(/^\s+/, ''))) {
      const transport = (head.match(/^(Received|Return-Path|Delivered-To|Authentication-Results|DKIM-Signature|ARC-[A-Za-z-]+|Received-SPF|X-Originating-IP)\s*:/gim) || []).length;
      if (transport >= 1 && /^(From|To|Subject|Message-ID)\s*:/im.test(head) && transport + (head.match(/^(From|To|Cc|Subject|Message-ID|Date|Reply-To)\s*:/gim) || []).length >= 3) return 0.85;
    }
    return 0;
  },
  parse: safeParse('MIME', (bytes) => mimeParse(bytes, 'MIME message')),
};

const multipartViewer = {
  id: 'multipart',
  label: 'Multipart body',
  group: 'Text formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const t = text.replace(/^\s+/, '');
    const m = /^--([^\r\n]{1,200})\r?\n/.exec(t);
    if (m && t.includes('--' + m[1] + '--')) return 0.85;
    if (m && /^Content-Disposition:/im.test(t.slice(0, 500))) return 0.6;
    return 0;
  },
  parse: safeParse('Multipart', (bytes, text) => {
    const t = textOf(bytes, text);
    let s = t;
    if (!/^Content-Type\s*:/i.test(t.trim())) {
      const m = /^\s*--([^\r\n]{1,200})\r?\n/.exec(t);
      const type = /Content-Disposition:\s*form-data/i.test(t) ? 'multipart/form-data' : 'multipart/mixed';
      s = 'Content-Type: ' + type + '; boundary="' + (m ? m[1] : 'x') + '"\r\n\r\n' + t;
    }
    const res = mimeParse(TE.encode(s), 'Multipart body');
    return res;
  }),
};

export const VIEWERS = [jsonViewer, xmlViewer, yamlViewer, tomlViewer, iniViewer, csvViewer, urlViewer, formViewer, cookieViewer, httpViewer, headerLineViewer, mimeViewer, multipartViewer];

export const OPS = [
  { id: 'view_json', name: 'JSON Viewer (tolerant)', category: 'dataformat', func: viewerOp(jsonViewer, 'JSON Viewer'), params: [] },
  { id: 'view_xml', name: 'XML Viewer', category: 'dataformat', func: viewerOp(xmlViewer, 'XML Viewer'), params: [] },
  { id: 'view_yaml', name: 'YAML Viewer', category: 'dataformat', func: viewerOp(yamlViewer, 'YAML Viewer'), params: [] },
  { id: 'view_toml', name: 'TOML Viewer', category: 'dataformat', func: viewerOp(tomlViewer, 'TOML Viewer'), params: [] },
  { id: 'view_ini', name: 'INI Viewer', category: 'dataformat', func: viewerOp(iniViewer, 'INI Viewer'), params: [] },
  { id: 'view_csv', name: 'CSV / TSV Viewer', category: 'dataformat', func: viewerOp(csvViewer, 'CSV / TSV Viewer'), params: [] },
  { id: 'view_url', name: 'URL Viewer', category: 'dataformat', func: viewerOp(urlViewer, 'URL Viewer'), params: [] },
  { id: 'view_form_urlencoded', name: 'Query String Viewer', category: 'dataformat', func: viewerOp(formViewer, 'Query String Viewer'), params: [] },
  { id: 'view_cookie', name: 'Cookie Header Viewer', category: 'dataformat', func: viewerOp(cookieViewer, 'Cookie Header Viewer'), params: [] },
  { id: 'view_http_auth_header', name: 'HTTP Auth Header Viewer', category: 'security', func: viewerOp(headerLineViewer, 'HTTP Auth Header Viewer'), params: [] },
  { id: 'view_http', name: 'HTTP Message Viewer', category: 'dataformat', func: viewerOp(httpViewer, 'HTTP Message Viewer'), params: [] },
  { id: 'view_mime', name: 'MIME Message Viewer', category: 'dataformat', func: viewerOp(mimeViewer, 'MIME Message Viewer'), params: [] },
  { id: 'view_multipart', name: 'Multipart Body Viewer', category: 'dataformat', func: viewerOp(multipartViewer, 'Multipart Body Viewer'), params: [] },
];

export { esc };
