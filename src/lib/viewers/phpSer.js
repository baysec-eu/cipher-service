/**
 * PHP serialize() tree viewer (read-only).
 *
 * Types: N b i d s S a O C E r R, private / protected member name mangling
 * (\0Class\0name, \0*\0name) decoded, references resolved against the value
 * table (1-based, every value except keys and R pushes a slot), PHP session
 * format (name|value...) and nested serialized data inside C: payloads.
 * Errors report the exact byte offset and keep the partial tree.
 *
 * Exports: VIEWERS, OPS, parsePhpSerialized(bytes) -> Result
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { latin1, utf8OrNull } from './serialUtil.js';

const GADGET_RE = [
  [/^Monolog\\Handler\\(SyslogUdpHandler|BufferHandler|FingersCrossedHandler|GroupHandler)$/i, 'Monolog handler (phpggc chains)'],
  [/^GuzzleHttp\\(Cookie\\FileCookieJar|Psr7\\FnStream|HandlerStack)$/i, 'Guzzle class (file write / call chains)'],
  [/^Illuminate\\(Broadcasting\\PendingBroadcast|Events\\Dispatcher|Validation\\Validator|Support\\MessageBag|Bus\\Dispatcher|Queue\\)/i, 'Laravel gadget class'],
  [/^Symfony\\Component\\(Process\\Process|Cache\\Adapter\\|Routing\\Loader\\|Validator\\ConstraintViolationList|Finder\\)/i, 'Symfony gadget class'],
  [/^(Zend|Laminas)\\(Log\\Logger|Http\\Response\\Stream|Cache\\Storage\\)/i, 'Zend / Laminas gadget class'],
  [/^yii\\(db\\BatchQueryResult|rest\\CreateAction|rest\\IndexAction|caching\\)/i, 'Yii gadget class'],
  [/^Swift_(ByteStream_TemporaryFileByteStream|KeyCache_DiskKeyCache)$/i, 'SwiftMailer file gadget'],
  [/^(SplFileObject|SplFileInfo|DirectoryIterator|FilesystemIterator|GlobIterator|SimpleXMLElement|SoapClient|PDO|Phar|ZipArchive)$/i, 'PHP built-in class with side effects'],
  [/^(Doctrine\\Common\\Cache\\|Doctrine\\ORM\\Cache\\)/i, 'Doctrine cache class'],
  [/^(Requests_Utility_FilteredIterator|WP_Theme|WP_Block_List|WP_HTML_Token|PHPMailer)/i, 'WordPress gadget class'],
  [/^(CI_DB_Cache|CI_Session|Smarty_Internal_Template|Twig_|Drupal\\|Magento\\|Pydio\\|Slim\\|ThinkPHP|think\\)/i, 'Framework gadget class'],
];

class PhpErr extends Error {}

export function parsePhpSerialized(bytes) {
  const res = result('PHP serialized data');
  const b = bytes;
  let p = 0;
  const table = []; // value slots for r:/R:
  const classes = new Map();
  let refs = 0, maxDepth = 0;
  const fail = (msg) => { throw new PhpErr(msg + ' at offset ' + p); };
  const expect = (ch, what) => {
    if (p >= b.length) fail('Unexpected end of input, expected ' + JSON.stringify(ch) + ' ' + what);
    if (b[p] !== ch.charCodeAt(0)) fail('Expected ' + JSON.stringify(ch) + ' ' + what + ' but found ' + JSON.stringify(String.fromCharCode(b[p])));
    p++;
  };
  const readUntil = (ch, what, re) => {
    const s = p;
    const e = b.indexOf(ch.charCodeAt(0), p);
    if (e < 0) fail('Unterminated ' + what + ' (no ' + JSON.stringify(ch) + ')');
    const t = latin1(b, s, e);
    if (re && !re.test(t)) { p = s; fail('Invalid ' + what + ' ' + JSON.stringify(t.slice(0, 40))); }
    p = e + 1;
    return t;
  };
  const strBytes = (len, what) => {
    expect('"', 'opening quote of ' + what);
    if (p + len > b.length) fail(what + ' length ' + len + ' runs past the end of input (' + (b.length - p) + ' bytes left)');
    const d = b.subarray(p, p + len);
    p += len;
    if (b[p] !== 0x22) {
      // diagnose length mismatch
      const q = b.indexOf(0x22, p - len);
      const actual = q >= 0 ? q - (p - len) : -1;
      fail('Declared ' + what + ' length ' + len + ' does not match the data' + (actual >= 0 ? ' (closing quote found after ' + actual + ' bytes)' : ''));
    }
    p++;
    return d;
  };
  const show = (d) => {
    const u = utf8OrNull(d);
    if (u != null) return { text: u, note: '' };
    return { text: latin1(d), note: 'not valid UTF-8, shown as Latin-1' };
  };
  const demangle = (d) => {
    // returns { name, vis, cls }
    if (d.length && d[0] === 0) {
      const z = d.indexOf(0, 1);
      if (z > 0) {
        const cls = latin1(d, 1, z);
        const name = show(d.subarray(z + 1)).text;
        return cls === '*' ? { name, vis: 'protected' } : { name, vis: 'private', cls };
      }
    }
    return { name: show(d).text, vis: 'public' };
  };

  function gadget(cls, n) {
    for (const [re, label] of GADGET_RE) {
      if (re.test(cls)) {
        n.flag = 'high';
        finding(res, 'high', 'Known gadget class: ' + cls, label + '. Passive indicator: used in public PHP object injection chains.');
        return;
      }
    }
  }

  function noteClass(cls, kind) {
    const c = classes.get(cls) || { count: 0, kinds: new Set() };
    c.count++; c.kinds.add(kind);
    classes.set(cls, c);
  }

  function readValue(kids, key, isKey, depth) {
    if (depth > maxDepth) maxDepth = depth;
    if (depth > 4096) fail('Nesting deeper than 4096 levels');
    const start = p;
    if (p >= b.length) fail('Unexpected end of input, expected a value');
    const t = String.fromCharCode(b[p]);
    const slot = !isKey && t !== 'R' ? table.length + 1 : null;
    if (slot) table.push(null);
    const n = node(key, 'value', undefined, { raw: rng(start, 0) });
    kids.push(n);
    try {
      p++;
      switch (t) {
        case 'N': expect(';', 'after N'); n.type = 'null'; n.value = 'null'; break;
        case 'b': {
          expect(':', 'after b');
          const v = readUntil(';', 'boolean', /^[01]$/);
          n.type = 'bool'; n.value = v === '1' ? 'true' : 'false';
          break;
        }
        case 'i': {
          expect(':', 'after i');
          const v = readUntil(';', 'integer', /^[-+]?\d+$/);
          n.type = 'int'; n.value = v.replace(/^\+/, '');
          if (BigInt(n.value) > 9223372036854775807n || BigInt(n.value) < -9223372036854775808n) n.note = 'outside int64'; n.help = 'PHP converts integers outside the 64-bit range to float.';
          break;
        }
        case 'd': {
          expect(':', 'after d');
          const v = readUntil(';', 'float', /^([-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?|-?INF|NAN)$/);
          n.type = 'float'; n.value = v;
          break;
        }
        case 's': case 'S': {
          expect(':', 'after ' + t);
          const len = +readUntil(':', 'string length', /^\d+$/);
          let d;
          if (t === 's') d = strBytes(len, 'string');
          else {
            // S: escaped binary string, \hh escapes count as one byte
            expect('"', 'opening quote of escaped string');
            const out = [];
            while (out.length < len) {
              if (p >= b.length) fail('Escaped string runs past the end of input');
              if (b[p] === 0x5c) { const h = latin1(b, p + 1, p + 3); if (!/^[0-9a-fA-F]{2}$/.test(h)) fail('Bad \\hh escape in S: string'); out.push(parseInt(h, 16)); p += 3; }
              else out.push(b[p++]);
            }
            expect('"', 'closing quote of escaped string');
            d = Uint8Array.from(out);
          }
          expect(';', 'after string');
          const sh = show(d);
          n.type = t === 'S' ? 'escaped string' : 'string';
          n.value = sh.text;
          const notes = [len + ' bytes'];
          if (sh.note) notes.push(sh.note);
          if (!isKey && d.length > 3 && /^(a:\d+:\{|O:\d+:"|s:\d+:"|C:\d+:")/.test(latin1(d, 0, Math.min(16, d.length)))) {
            notes.push('nested serialized data');
            res.embedded.push({ label: 'nested serialized string at offset ' + start, bytes: d.slice(), hint: 'php-serialize' });
          }
          if (!isKey && /<\?php|\b(system|exec|passthru|shell_exec|eval|assert|popen|proc_open)\s*\(/i.test(sh.text)) { n.flag = 'medium'; notes.push('code-like content'); finding(res, 'medium', 'Code-like string value', sh.text.slice(0, 200), 'offset ' + start); }
          if (!isKey && /^(phar|php|expect|data|zip|compress\.zlib|glob):\/\//i.test(sh.text)) { n.flag = 'medium'; notes.push('stream wrapper path'); finding(res, 'medium', 'PHP stream wrapper in a string', sh.text.slice(0, 200), 'offset ' + start); }
          n.note = notes.join('; ');
          n.bytes = d;
          break;
        }
        case 'a': {
          expect(':', 'after a');
          const cnt = +readUntil(':', 'array count', /^\d+$/);
          expect('{', 'opening array');
          n.type = 'array'; n.note = cnt + ' elements'; n.children = [];
          for (let i = 0; i < cnt; i++) readPair(n.children, depth, null);
          expect('}', 'closing array (after ' + cnt + ' elements)');
          break;
        }
        case 'O': {
          expect(':', 'after O');
          const len = +readUntil(':', 'class name length', /^\d+$/);
          const cls = latin1(strBytes(len, 'class name'));
          expect(':', 'after class name');
          const cnt = +readUntil(':', 'property count', /^\d+$/);
          expect('{', 'opening object');
          n.type = 'object'; n.value = cls; n.note = cnt + ' properties'; n.children = [];
          noteClass(cls, 'object');
          gadget(cls, n);
          for (let i = 0; i < cnt; i++) readPair(n.children, depth, cls);
          expect('}', 'closing object ' + cls);
          if (/^(stdClass|__PHP_Incomplete_Class)$/i.test(cls)) n.note += cls === 'stdClass' ? '' : '; incomplete class';
          break;
        }
        case 'C': {
          expect(':', 'after C');
          const len = +readUntil(':', 'class name length', /^\d+$/);
          const cls = latin1(strBytes(len, 'class name'));
          expect(':', 'after class name');
          const dlen = +readUntil(':', 'custom data length', /^\d+$/);
          expect('{', 'opening custom data');
          if (p + dlen > b.length) fail('Custom data length ' + dlen + ' runs past the end of input');
          const d = b.subarray(p, p + dlen);
          p += dlen;
          expect('}', 'closing custom data of ' + cls);
          n.type = 'custom object'; n.value = cls; n.note = 'custom payload, ' + dlen + ' bytes'; n.help = 'C: format: the class implements Serializable and wrote its own payload.'; n.children = [];
          noteClass(cls, 'custom');
          gadget(cls, n);
          const sh = show(d);
          n.children.push(node('data', 'string', sh.text, { raw: rng(p - dlen - 1, dlen) }));
          // many built-ins (ArrayObject, SplObjectStorage, SplDoublyLinkedList) write x:i:0;a:...;m:a:... style data
          const inner = tryInner(d, p - dlen - 1);
          if (inner) n.children.push(inner);
          if (dlen) res.embedded.push({ label: 'custom serialized data of ' + cls, bytes: d.slice(), hint: 'php-serialize' });
          break;
        }
        case 'E': {
          expect(':', 'after E');
          const len = +readUntil(':', 'enum length', /^\d+$/);
          const v = latin1(strBytes(len, 'enum name'));
          expect(';', 'after enum');
          n.type = 'enum'; n.value = v;
          const c = v.split(':')[0];
          noteClass(c, 'enum');
          if (!v.includes(':')) n.note = 'missing ":" between enum and case';
          break;
        }
        case 'r': case 'R': {
          expect(':', 'after ' + t);
          const id = +readUntil(';', 'reference id', /^\d+$/);
          refs++;
          n.type = t === 'R' ? 'reference (&)' : 'object reference';
          n.value = String(id);
          const target = table[id - 1];
          if (!id || id > table.length) { n.flag = 'medium'; n.note = 'points to an undefined slot'; res.warnings.push('Reference ' + t + ':' + id + ' at offset ' + start + ' points past the value table (' + table.length + ' slots).'); }
          else n.note = '-> slot ' + id + (target ? ': ' + target : '');
          if (isKey) res.warnings.push('Reference used as an array key at offset ' + start + '.');
          break;
        }
        default:
          p = start;
          fail('Unknown type ' + JSON.stringify(t));
      }
      if (slot) table[slot - 1] = describe(n, key);
      if (slot && !isKey) n.note = (n.note ? n.note + '; ' : '') + 'slot ' + slot;
      return n;
    } finally {
      n.raw = rng(start, p - start);
    }
  }

  function describe(n, key) {
    if (n.type === 'object' || n.type === 'custom object') return n.type + ' ' + n.value;
    if (n.type === 'array') return 'array (' + n.note.split(';')[0] + ')' + (key ? ' at key ' + key : '');
    if (n.type === 'string') return 'string ' + JSON.stringify(n.value.length > 40 ? n.value.slice(0, 40) + '...' : n.value);
    return n.type + ' ' + (n.value || '');
  }

  function readPair(kids, depth, cls) {
    const ks = p;
    const tmp = [];
    const k = readValue(tmp, 'key', true, depth + 1);
    let label;
    let vis = null;
    if (k.type === 'string' || k.type === 'escaped string') {
      const dm = cls ? demangle(k.bytes) : { name: k.value, vis: 'public' };
      label = dm.name;
      vis = cls ? dm : null;
    } else if (k.type === 'int') label = k.value;
    else { label = k.value || k.type; res.warnings.push('Unusual key type ' + k.type + ' at offset ' + ks + '.'); }
    const v = readValue(kids, label, false, depth + 1);
    v.raw = rng(ks, p - ks);
    const notes = [];
    if (vis && vis.vis !== 'public') notes.push(vis.vis + (vis.cls ? ' (declared in ' + vis.cls + ')' : '') + '; raw name ' + JSON.stringify(k.value.replace(/\0/g, '\\0')));
    if (k.type === 'int') notes.push('integer key');
    if (notes.length) v.note = notes.join('; ') + (v.note ? '; ' + v.note : '');
    delete v.bytes;
    return v;
  }

  function tryInner(d, base) {
    // parse sequences like x:i:0;a:0:{};m:a:0:{} (ArrayObject) or a plain serialized value
    try {
      const sub = parseSegments(d);
      if (!sub) return null;
      const nd = node('decoded', 'custom payload', undefined, { children: sub });
      shift(nd, base);
      return nd;
    } catch { return null; }
  }

  function shift(n, base) {
    if (n.raw) n.raw = rng(n.raw.offset + base, n.raw.length);
    if (n.note) { n.note = n.note.replace(/(; )?slot \d+$/, ''); if (!n.note) delete n.note; }
    for (const c of n.children || []) shift(c, base);
  }

  function parseSegments(d) {
    const out = [];
    const inner = parsePhpSerialized.__inner(d);
    if (inner) return inner;
    let q = 0;
    let idx = 0;
    while (q < d.length) {
      let label = 'value ' + idx;
      let pre = 0;
      const m = /^([xmp]):/.exec(latin1(d, q, Math.min(d.length, q + 2)));
      if (m) { label = m[1] === 'x' ? 'flags (x)' : m[1] === 'm' ? 'members (m)' : 'p'; pre = 2; }
      else if (idx === 1 || out.length) label = 'storage';
      const r = parsePhpSerialized.__innerPrefix(d.subarray(q + pre));
      if (!r) return out.length ? out : null;
      out.push(node(label, r.node.type, r.node.value, { raw: rng(q, pre + r.len), children: r.node.children, note: r.node.note }));
      q += pre + r.len;
      if (d[q] === 0x3b) q++;
      idx++;
    }
    return out;
  }

  // ---- main ------------------------------------------------------------------
  let error = null;
  const top = res.tree.children;
  const text = latin1(b, 0, Math.min(b.length, 256));
  const session = /^[A-Za-z0-9_.\-[\]]+\|[NbidsaOCEr]/.test(text);
  try {
    if (session) {
      res.format = 'PHP session data (php serialize handler)';
      while (p < b.length) {
        const bar = b.indexOf(0x7c, p);
        if (bar < 0) fail('Session entry without "|"');
        const name = latin1(b, p, bar);
        p = bar + 1;
        readValue(top, name, false, 0);
      }
    } else {
      readValue(top, 'value', false, 0);
      if (p < b.length) {
        const rest = latin1(b, p, Math.min(b.length, p + 64));
        if (/^\s+$/.test(latin1(b, p))) res.warnings.push('Trailing whitespace after the value.');
        else {
          res.warnings.push((b.length - p) + ' trailing bytes after the value at offset ' + p + ': ' + JSON.stringify(rest));
          top.push(node('trailing data', 'bytes', latin1(b, p), { raw: rng(p, b.length - p), flag: 'low' }));
        }
      }
    }
  } catch (e) {
    if (!(e instanceof PhpErr)) throw e;
    error = e.message;
    res.warnings.push(e.message + '.');
  }
  stripBytes(res.tree);
  res.ok = top.length > 0 && (!error || !!(top[0].children && top[0].children.length) || top.length > 1);
  if (top.length === 1 && !session) { res.tree = top[0]; res.tree.key = 'value'; }
  sum(res, 'Top-level type', session ? top.length + ' session variables' : (top[0] ? top[0].type + (top[0].type.includes('object') ? ' ' + top[0].value : '') : ''));
  sum(res, 'Values', table.length);
  sum(res, 'References', refs || '');
  sum(res, 'Classes', classes.size ? [...classes.keys()].join(', ') : '');
  sum(res, 'Max depth', maxDepth);
  if (error) sum(res, 'Parse status', 'stopped: ' + error);
  for (const [cls, c] of classes) if (!(c.kinds.size === 1 && c.kinds.has('enum')) && !/^(stdClass|ArrayObject|ArrayIterator|SplObjectStorage|DateTime|DateTimeImmutable|DateTimeZone|DateInterval)$/i.test(cls) && !res.findings.some((f) => f.title.endsWith(cls))) finding(res, 'info', 'Object of class ' + cls, c.count + ' instance(s); unserialize() calls __wakeup / __unserialize / __destruct of this class.');
  return res;
}

function stripBytes(n) { delete n.bytes; for (const c of n.children || []) stripBytes(c); }

// inner helpers (used for C: payloads); defined after the main function so they can recurse into it
parsePhpSerialized.__inner = function (d) {
  if (!d.length || !/^[NbidsSaOCErR]:|^N;/.test(latin1(d, 0, Math.min(2, d.length)))) return null;
  const r = parsePhpSerialized(d);
  if (r.warnings.some((w) => /trailing|offset/.test(w))) return null;
  return r.tree.type === 'root' ? r.tree.children : [r.tree];
};
parsePhpSerialized.__innerPrefix = function (d) {
  // parse one value at the start of d, return { node, len }
  const r = parsePhpSerialized(d);
  const t = r.tree.type === 'root' ? r.tree.children[0] : r.tree;
  if (!t || !t.raw) return null;
  const trailing = r.tree.type === 'root' ? r.tree.children.find((c) => c.key === 'trailing data') : null;
  const len = t.raw.length;
  if (r.warnings.some((w) => /at offset/.test(w) && !/trailing/.test(w))) return null;
  void trailing;
  return { node: t, len };
};

const phpViewer = {
  id: 'php-serialize',
  label: 'PHP serialized data',
  group: 'Serialized objects',
  detect(bytes, text) {
    const t = text != null ? text.trim() : (bytes && bytes.length ? latin1(bytes, 0, Math.min(64, bytes.length)) : '');
    if (/^(a:\d+:\{|O:\d+:"[^"]*":\d+:\{|C:\d+:"|E:\d+:")/.test(t)) return 0.95;
    if (/^s:\d+:".*";$/s.test(t) || /^[A-Za-z0-9_]+\|(a:\d+:\{|s:\d+:"|i:-?\d+;|O:\d+:"|b:[01];)/.test(t)) return 0.85;
    if (/^(i:-?\d+;|b:[01];|d:[-\d.eEINFA]+;)$/.test(t)) return 0.6;
    if (t === 'N;') return 0.3;
    return 0;
  },
  parse: safeParse('PHP serialized data', (bytes) => parsePhpSerialized(bytes)),
};

export const VIEWERS = [phpViewer];

export const OPS = [
  { id: 'view_php_serialize', name: 'PHP Serialize Viewer', category: 'serialization', func: viewerOp(phpViewer, 'PHP Serialize Viewer'), params: [] },
];

