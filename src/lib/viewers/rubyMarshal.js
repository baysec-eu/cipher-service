/**
 * Ruby Marshal 4.8 viewer (read-only).
 *
 * nil / true / false, fixnum, bignum, float, string with ivars (E / encoding),
 * symbols and symlinks, object links, arrays, hashes (with default), struct,
 * object, user-defined (u, _dump), user-marshal (U, marshal_dump), extended (e),
 * user class (C), class / module (c m M), regexp, data. Gadget-like classes are
 * flagged as passive indicators.
 *
 * Exports: VIEWERS, OPS, parseRubyMarshal(bytes) -> Result
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { latin1, utf8OrNull, fastHex, printableRange } from './serialUtil.js';

const GADGETS = [
  [/^Gem::(Requirement|StubSpecification|Source::SpecificFile|Package::TarReader(::Entry)?|Installer|RequestSet(::Lockfile)?|Specification|DependencyList|Resolver::\w+|Security::\w+)$/, 'high', 'RubyGems class used in universal deserialization chains'],
  [/^Net::(BufferedIO|WriteAdapter|HTTP)$/, 'high', 'Net::* class used in deserialization chains'],
  [/^ERB$/, 'high', 'ERB template (evaluates Ruby code on result)'],
  [/^ActiveSupport::(Deprecation::DeprecatedInstanceVariableProxy|Deprecation::DeprecatedObjectProxy|Cache::)/, 'high', 'ActiveSupport deprecation proxy (Rails gadget)'],
  [/^(ActiveRecord::|ActiveModel::Attribute|ActionView::|ActionDispatch::)/, 'medium', 'Rails internal class'],
  [/^(Rack::Response|Rack::Session::|Sinatra::|Sequel::|Psych::|Kernel|Process|IO|File|Open3|PTY|DRb::|Logger)$/, 'medium', 'Class with side effects'],
  [/^(OpenStruct|Proc|Method|UnboundMethod|Binding)$/, 'medium', 'Dynamic dispatch / code object'],
];

class RbErr extends Error {}

function packedInt(b, p) {
  if (p >= b.length) return null;
  const c = b[p] > 127 ? b[p] - 256 : b[p];
  if (c === 0) return { v: 0, len: 1 };
  if (c > 0) {
    if (c > 4) return { v: c - 5, len: 1 };
    if (p + 1 + c > b.length) return null;
    let v = 0;
    for (let i = 0; i < c; i++) v += b[p + 1 + i] * 2 ** (8 * i);
    return { v, len: 1 + c };
  }
  if (c < -4) return { v: c + 5, len: 1 };
  const n = -c;
  if (p + 1 + n > b.length) return null;
  let v = 0;
  for (let i = 0; i < n; i++) v += b[p + 1 + i] * 2 ** (8 * i);
  return { v: v - 2 ** (8 * n), len: 1 + n };
}

export function parseRubyMarshal(bytes) {
  const res = result('Ruby Marshal data');
  const b = bytes;
  let p = 0;
  const syms = [];
  const objs = [];
  const classes = new Map();
  let maxDepth = 0;
  const fail = (m) => { throw new RbErr(m + ' at offset ' + p); };
  const int = (what) => {
    const r = packedInt(b, p);
    if (!r) fail('Truncated ' + what + ' (packed integer)');
    p += r.len;
    return r.v;
  };
  const bytesOf = (what) => {
    const n = int(what + ' length');
    if (n < 0) fail('Negative ' + what + ' length ' + n);
    if (p + n > b.length) fail(what + ' length ' + n + ' runs past the end of input (' + (b.length - p) + ' bytes left)');
    const d = b.subarray(p, p + n);
    p += n;
    return d;
  };
  const noteClass = (name, kind, n) => {
    const c = classes.get(name) || { count: 0, kinds: new Set() };
    c.count++; c.kinds.add(kind);
    classes.set(name, c);
    for (const [re, sev, label] of GADGETS) {
      if (re.test(name)) {
        n.flag = sev;
        if (!res.findings.some((f) => f.title === 'Known gadget class: ' + name)) finding(res, sev, 'Known gadget class: ' + name, label + '. Passive indicator only.');
        break;
      }
    }
  };
  const showStr = (d, enc) => {
    if (enc === 'binary' || enc === 'ASCII-8BIT') return printableRange(d) ? { v: latin1(d), note: 'binary' } : { v: fastHex(d), note: 'binary, shown as hex', hex: true };
    const u = utf8OrNull(d);
    if (u != null) return { v: u, note: '' };
    return { v: latin1(d), note: 'invalid ' + (enc || 'UTF-8') + ', shown as Latin-1' };
  };

  const strBytes = new WeakMap();
  function objLabel(o) {
    const v = o.value === undefined ? '' : ' ' + (o.type === 'String' ? JSON.stringify(o.value.length > 40 ? o.value.slice(0, 40) + '...' : o.value) : o.value);
    return o.type + v;
  }

  // reads a symbol (':' or ';'), returns its name; pushes a node when kids given
  function symbol(kids, key) {
    const start = p;
    if (p >= b.length) fail('Truncated: expected a symbol');
    const t = b[p++];
    if (t === 0x3a) {
      const d = bytesOf('symbol');
      const name = utf8OrNull(d) ?? latin1(d);
      syms.push(name);
      if (kids) kids.push(node(key, 'symbol', ':' + name, { raw: rng(start, p - start), note: 'symbol #' + (syms.length - 1) }));
      return name;
    }
    if (t === 0x3b) {
      const i = int('symlink index');
      const name = syms[i];
      if (name === undefined) { res.warnings.push('Symlink to undefined symbol #' + i + ' at offset ' + start + '.'); }
      if (kids) kids.push(node(key, 'symlink', ':' + (name ?? '?'), { raw: rng(start, p - start), note: 'symlink #' + i }));
      return name ?? '?';
    }
    if (t === 0x49 && b[p] === 0x3a) {
      // symbol with encoding ivars
      const name = symbol(null, key);
      const cnt = int('ivar count');
      const iv = [];
      for (let i = 0; i < cnt; i++) { const k = symbol(null); const tmp = []; readObj(tmp, k, 0); iv.push(k + '=' + (tmp[0] && tmp[0].value)); }
      if (kids) kids.push(node(key, 'symbol', ':' + name, { raw: rng(start, p - start), note: 'with ivars ' + iv.join(', ') }));
      return name;
    }
    p = start;
    fail('Expected a symbol (":" or ";") but found ' + JSON.stringify(String.fromCharCode(t)));
  }

  function register(n) {
    objs.push(n);
    n.note = (n.note ? n.note + '; ' : '') + 'object #' + (objs.length - 1);
    return objs.length - 1;
  }

  function readObj(kids, key, depth, ivarCtx) {
    if (depth > maxDepth) maxDepth = depth;
    if (depth > 3000) fail('Nesting deeper than 3000 levels');
    const start = p;
    if (p >= b.length) fail('Unexpected end of input, expected a value');
    const t = String.fromCharCode(b[p]);
    const n = node(key, 'value', undefined, { raw: rng(start, 1) });
    kids.push(n);
    try {
      p++;
      switch (t) {
        case '0': n.type = 'nil'; n.value = 'nil'; break;
        case 'T': n.type = 'true'; n.value = 'true'; break;
        case 'F': n.type = 'false'; n.value = 'false'; break;
        case 'i': n.type = 'Integer'; n.value = String(int('fixnum')); break;
        case 'l': {
          if (p >= b.length) fail('Truncated bignum sign');
          const sign = String.fromCharCode(b[p++]);
          if (sign !== '+' && sign !== '-') fail('Bad bignum sign ' + JSON.stringify(sign));
          const shorts = int('bignum length');
          const nb = shorts * 2;
          if (nb < 0 || p + nb > b.length) fail('Bignum length ' + nb + ' runs past the end of input');
          let v = 0n;
          for (let i = nb - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[p + i]);
          p += nb;
          n.type = 'Integer (bignum)'; n.value = (sign === '-' ? '-' : '') + v.toString();
          register(n);
          break;
        }
        case 'f': {
          const d = bytesOf('float');
          const s = latin1(d).split('\0')[0];
          n.type = 'Float'; n.value = s === 'inf' ? 'Infinity' : s === '-inf' ? '-Infinity' : s === 'nan' ? 'NaN' : s;
          register(n);
          break;
        }
        case '"': {
          const d = bytesOf('string');
          n.type = 'String';
          strBytes.set(n, d);
          const sh = showStr(d, 'binary');
          n.value = utf8OrNull(d) ?? sh.v;
          n.note = d.length + ' bytes' + (utf8OrNull(d) == null ? '; ' + sh.note : '');
          register(n);
          if (/(^|[^\w])(system|exec|spawn|eval|instance_eval|class_eval|`|IO\.popen|Kernel\.)/.test(n.value) && /[(`]/.test(n.value)) { n.flag = 'medium'; finding(res, 'medium', 'Code-like string', n.value.slice(0, 200), 'offset ' + start); }
          if (/^\|/.test(n.value) && /^\|\s*\S/.test(n.value)) { n.flag = 'medium'; finding(res, 'medium', 'String starting with "|" (Kernel#open command pipe)', n.value.slice(0, 200), 'offset ' + start); }
          break;
        }
        case ':': case ';': { p = start; kids.pop(); symbol(kids, key); return kids[kids.length - 1]; }
        case '@': {
          const i = int('object link');
          n.type = 'link';
          n.value = '@' + i;
          n.note = objs[i] !== undefined ? '-> object #' + i + ': ' + objLabel(objs[i]) : 'undefined object #' + i;
          if (objs[i] === undefined) { n.flag = 'medium'; res.warnings.push('Object link @' + i + ' at offset ' + start + ' refers to an object that was not loaded yet.'); }
          break;
        }
        case 'I': {
          kids.pop();
          const inner = [];
          try { readObj(inner, key, depth + 1); } catch (e) { if (inner[0]) kids.push(inner[0]); throw e; }
          const o = inner[0];
          kids.push(o);
          const cnt = int('ivar count');
          const iv = node('ivars', 'ivars', undefined, { children: [], raw: rng(p, 0) });
          const ivs = p;
          let enc = null;
          for (let i = 0; i < cnt; i++) {
            const k = symbol(null);
            const tmp = [];
            const v = readObj(tmp, k, depth + 1);
            if (k === 'E') { enc = v.type === 'true' ? 'UTF-8' : v.type === 'false' ? 'US-ASCII' : '?'; v.note = (v.note ? v.note + '; ' : '') + 'encoding ' + enc; }
            else if (k === 'encoding') { enc = v.value; v.note = (v.note ? v.note + '; ' : '') + 'encoding'; }
            iv.children.push(v);
          }
          iv.raw = rng(ivs, p - ivs);
          if (o.type === 'String' && strBytes.has(o)) {
            const sh = showStr(strBytes.get(o), enc || 'binary');
            o.value = sh.v;
            o.note = o.note.replace(/; .*shown as.*$/, '') + (enc ? '; ' + enc : '') + (sh.note ? '; ' + sh.note : '');
          } else if (enc && o.type === 'Regexp') o.note = (o.note ? o.note + '; ' : '') + enc;
          const meaningful = iv.children.filter((c) => c.key !== 'E' && c.key !== 'encoding');
          if (meaningful.length || !(o.type === 'String' || o.type === 'Regexp')) {
            o.children = (o.children || []).concat(iv);
          }
          o.raw = rng(start, p - start);
          return o;
        }
        case '[': {
          const cnt = int('array length');
          n.type = 'Array'; n.children = [];
          register(n);
          n.note = cnt + ' elements; ' + n.note;
          for (let i = 0; i < cnt; i++) readObj(n.children, String(i), depth + 1);
          break;
        }
        case '{': case '}': {
          const cnt = int('hash size');
          n.type = t === '}' ? 'Hash (with default)' : 'Hash'; n.children = [];
          register(n);
          n.note = cnt + ' pairs; ' + n.note;
          for (let i = 0; i < cnt; i++) {
            const ps = p;
            const kk = [];
            const k = readObj(kk, 'key', depth + 1);
            const label = k.type === 'symbol' || k.type === 'symlink' ? k.value : k.type === 'String' || k.type === 'Integer' ? (k.type === 'String' ? JSON.stringify(k.value) : k.value) : (k.value || k.type);
            const vv = [];
            const v = readObj(vv, label, depth + 1);
            if (!(k.type === 'symbol' || k.type === 'symlink' || k.type === 'String' || k.type === 'Integer' || k.type === 'nil' || k.type === 'true' || k.type === 'false')) {
              const pair = node('pair ' + i, 'pair', undefined, { children: [k, v], raw: rng(ps, p - ps) });
              n.children.push(pair);
            } else { v.raw = rng(ps, p - ps); n.children.push(v); }
          }
          if (t === '}') readObj(n.children, '(default)', depth + 1);
          break;
        }
        case 'S': {
          const cls = symbol(null);
          const cnt = int('struct member count');
          n.type = 'Struct'; n.value = cls; n.children = [];
          register(n);
          noteClass(cls, 'struct', n);
          for (let i = 0; i < cnt; i++) { const k = symbol(null); readObj(n.children, k, depth + 1); }
          break;
        }
        case 'o': {
          const cls = symbol(null);
          const cnt = int('ivar count');
          n.type = 'Object'; n.value = cls; n.children = [];
          register(n);
          noteClass(cls, 'object', n);
          for (let i = 0; i < cnt; i++) { const k = symbol(null); readObj(n.children, k, depth + 1); }
          break;
        }
        case 'u': {
          const cls = symbol(null);
          const ds = p;
          const d = bytesOf('_dump data');
          n.type = 'user-defined (_dump)'; n.value = cls;
          const sh = showStr(d, 'binary');
          n.children = [node('data', sh.hex ? 'bytes (hex)' : 'bytes', sh.v, { raw: rng(ds, p - ds), note: d.length + ' bytes' })];
          noteClass(cls, '_dump', n);
          register(n);
          if (d.length >= 2 && d[0] === 4 && d[1] === 8) res.embedded.push({ label: 'nested Marshal data in ' + cls + '._dump', bytes: d.slice(), hint: 'ruby-marshal' });
          break;
        }
        case 'U': {
          const cls = symbol(null);
          n.type = 'user-marshal (marshal_dump)'; n.value = cls; n.children = [];
          register(n);
          noteClass(cls, 'marshal_dump', n);
          readObj(n.children, 'data', depth + 1);
          break;
        }
        case 'e': {
          const mod = symbol(null);
          kids.pop();
          const inner = [];
          let o;
          try { o = readObj(inner, key, depth + 1); } catch (e) { if (inner[0]) kids.push(inner[0]); throw e; }
          o.note = (o.note ? o.note + '; ' : '') + 'extended with ' + mod;
          noteClass(mod, 'module', o);
          o.raw = rng(start, p - start);
          kids.push(o);
          return o;
        }
        case 'C': {
          const cls = symbol(null);
          kids.pop();
          const inner = [];
          let o;
          try { o = readObj(inner, key, depth + 1); } catch (e) { if (inner[0]) kids.push(inner[0]); throw e; }
          o.type = o.type + ' subclass';
          o.note = (o.note ? o.note + '; ' : '') + 'class ' + cls;
          noteClass(cls, 'user class', o);
          o.raw = rng(start, p - start);
          kids.push(o);
          return o;
        }
        case 'c': case 'm': case 'M': {
          const d = bytesOf('class name');
          n.type = t === 'c' ? 'Class' : t === 'm' ? 'Module' : 'Class or Module (old format)';
          n.value = latin1(d);
          register(n);
          noteClass(n.value, 'class reference', n);
          break;
        }
        case '/': {
          const d = bytesOf('regexp source');
          if (p >= b.length) fail('Truncated regexp options');
          const opt = b[p++];
          const flags = (opt & 1 ? 'i' : '') + (opt & 2 ? 'x' : '') + (opt & 4 ? 'm' : '');
          n.type = 'Regexp'; n.value = '/' + (utf8OrNull(d) ?? latin1(d)) + '/' + flags;
          n.note = 'options 0x' + opt.toString(16);
          register(n);
          break;
        }
        case 'd': {
          const cls = symbol(null);
          n.type = 'Data'; n.value = cls; n.children = [];
          register(n);
          noteClass(cls, 'data', n);
          readObj(n.children, '_load_data', depth + 1);
          break;
        }
        default:
          p = start;
          fail('Unknown type byte ' + JSON.stringify(t) + ' (0x' + b[start].toString(16).padStart(2, '0') + ')');
      }
      return n;
    } finally {
      n.raw = rng(start, p - start);
    }
  }

  let error = null;
  if (b.length < 2 || b[0] !== 4 || b[1] > 8) {
    res.warnings.push('Not Ruby Marshal data: expected version bytes 04 08, found ' + fastHex(b.subarray(0, Math.min(2, b.length))) + '.');
    return res;
  }
  if (b[1] !== 8) res.warnings.push('Marshal minor version ' + b[1] + ' (current is 4.8).');
  p = 2;
  try {
    readObj(res.tree.children, 'value', 0);
    if (p < b.length) {
      res.warnings.push((b.length - p) + ' trailing bytes after the value at offset ' + p + '.');
      res.tree.children.push(node('trailing bytes', 'bytes', fastHex(b.subarray(p)), { raw: rng(p, b.length - p), flag: 'low' }));
      if (b[p] === 4 && b[p + 1] === 8) res.embedded.push({ label: 'second Marshal stream at offset ' + p, bytes: b.slice(p), hint: 'ruby-marshal' });
    }
  } catch (e) {
    if (!(e instanceof RbErr)) throw e;
    error = e.message;
    res.warnings.push(e.message + '.');
  }
  res.ok = res.tree.children.length > 0;
  if (res.tree.children.length === 1) { res.tree = res.tree.children[0]; }
  res.format = 'Ruby Marshal ' + b[0] + '.' + b[1];
  sum(res, 'Version', b[0] + '.' + b[1]);
  sum(res, 'Top-level type', res.tree.type === 'root' ? (res.tree.children[0] ? res.tree.children[0].type : '') : res.tree.type + (res.tree.value && /Object|Struct|user|Data/.test(res.tree.type) ? ' ' + res.tree.value : ''));
  sum(res, 'Objects', objs.length);
  sum(res, 'Symbols', syms.length);
  sum(res, 'Classes', classes.size ? [...classes.keys()].join(', ') : '');
  sum(res, 'Max depth', maxDepth);
  if (error) sum(res, 'Parse status', 'stopped: ' + error);
  for (const [cls, c] of classes) if (!res.findings.some((f) => f.title.endsWith(cls)) && !/^(Struct|Range|Rational|Complex|Time|Date|DateTime|BigDecimal|Set|Symbol)$/.test(cls)) finding(res, 'info', 'Instantiates ' + cls, c.count + ' time(s) as ' + [...c.kinds].join(', ') + '; Marshal.load allocates this class and may call marshal_load / _load / initialize hooks.');
  return res;
}

const rubyViewer = {
  id: 'ruby-marshal',
  label: 'Ruby Marshal data',
  group: 'Serialized objects',
  detect(bytes) {
    if (!bytes || bytes.length < 3 || bytes[0] !== 4 || bytes[1] !== 8) return 0;
    return '0TFil"f:;@I[{}SoUuce/dCmM'.includes(String.fromCharCode(bytes[2])) ? 0.95 : 0.3;
  },
  parse: safeParse('Ruby Marshal data', (bytes) => parseRubyMarshal(bytes)),
};

export const VIEWERS = [rubyViewer];

export const OPS = [
  { id: 'view_ruby_marshal', name: 'Ruby Marshal Viewer', category: 'serialization', func: viewerOp(rubyViewer, 'Ruby Marshal Viewer'), params: [] },
];
