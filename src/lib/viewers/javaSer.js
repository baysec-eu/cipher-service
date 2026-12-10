/**
 * Java Object Serialization Stream Protocol viewer (read-only dump).
 *
 * Walks the full TC_* grammar: class descriptors (fields, flags, annotations,
 * superclass chain), proxy class descriptors, objects with per-class data
 * (default field values, writeObject annotations, externalizable block data),
 * strings and long strings (modified UTF-8), arrays, enums, classes, block data,
 * TC_RESET, TC_EXCEPTION and back references through handles (base 0x7e0000).
 * Nested streams (aced0005 inside byte arrays / block data) are reported as
 * embedded payloads. Known gadget classes are flagged as passive indicators.
 *
 * Exports: VIEWERS, OPS, parseJavaSerialization(bytes) -> Result
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { fastHex as toHex } from './serialUtil.js';

const TC = {
  0x70: 'TC_NULL', 0x71: 'TC_REFERENCE', 0x72: 'TC_CLASSDESC', 0x73: 'TC_OBJECT', 0x74: 'TC_STRING',
  0x75: 'TC_ARRAY', 0x76: 'TC_CLASS', 0x77: 'TC_BLOCKDATA', 0x78: 'TC_ENDBLOCKDATA', 0x79: 'TC_RESET',
  0x7a: 'TC_BLOCKDATALONG', 0x7b: 'TC_EXCEPTION', 0x7c: 'TC_LONGSTRING', 0x7d: 'TC_PROXYCLASSDESC', 0x7e: 'TC_ENUM',
};
const BASE_HANDLE = 0x7e0000;
const SC_WRITE_METHOD = 0x01, SC_SERIALIZABLE = 0x02, SC_EXTERNALIZABLE = 0x04, SC_BLOCK_DATA = 0x08, SC_ENUM = 0x10;
const PRIM = { B: 'byte', C: 'char', D: 'double', F: 'float', I: 'int', J: 'long', S: 'short', Z: 'boolean', L: 'object', '[': 'array' };
const PRIM_SIZE = { B: 1, C: 2, D: 8, F: 4, I: 4, J: 8, S: 2, Z: 1 };

// Passive gadget indicators: [regex on class name, severity, label]
const GADGETS = [
  [/^org\.apache\.commons\.collections4?\.functors\.(InvokerTransformer|InstantiateTransformer|InstantiateFactory|PrototypeFactory)/, 'high', 'Commons Collections reflective transformer'],
  [/^org\.apache\.commons\.collections4?\.functors\.(ChainedTransformer|ConstantTransformer|FactoryTransformer)/, 'high', 'Commons Collections transformer chain'],
  [/^org\.apache\.commons\.collections4?\.(map\.(LazyMap|TransformedMap|DefaultedMap)|keyvalue\.TiedMapEntry|comparators\.TransformingComparator|bag\.TreeBag)/, 'high', 'Commons Collections gadget trigger'],
  [/(^com\.sun\.org\.apache\.xalan\.internal|^org\.apache\.xalan)\.xsltc\.trax\.TemplatesImpl$/, 'high', 'TemplatesImpl (bytecode carrier)'],
  [/^sun\.reflect\.annotation\.AnnotationInvocationHandler$/, 'high', 'AnnotationInvocationHandler (proxy trigger)'],
  [/^javax\.management\.BadAttributeValueExpException$/, 'high', 'BadAttributeValueExpException (toString trigger)'],
  [/^org\.apache\.commons\.beanutils\.BeanComparator$/, 'high', 'Commons BeanUtils BeanComparator'],
  [/^org\.springframework\.(beans\.factory\.(ObjectFactory|support\.AutowireUtils)|core\.SerializableTypeWrapper|aop\.framework\.(JdkDynamicAopProxy|AdvisedSupport)|transaction\.jta\.JtaTransactionManager)/, 'high', 'Spring gadget class'],
  [/^org\.codehaus\.groovy\.runtime\.(ConvertedClosure|MethodClosure|ConversionHandler)$/, 'high', 'Groovy closure gadget'],
  [/^(com\.sun\.syndication|com\.rometools\.rome)\.feed\.impl\.(ObjectBean|ToStringBean|EqualsBean)$/, 'high', 'ROME bean gadget'],
  [/^org\.hibernate\.(engine\.spi\.TypedValue|tuple\.component\.AbstractComponentTuplizer|property\.(access\.spi\.)?(Basic|Getter))/, 'high', 'Hibernate gadget class'],
  [/^com\.mchange\.v2\.c3p0\.(impl\.)?(PoolBackedDataSourceBase|JndiRefForwardingDataSource|WrapperConnectionPoolDataSource)/, 'high', 'C3P0 data source gadget'],
  [/^bsh\.(XThis|Interpreter|NameSpace)/, 'high', 'BeanShell gadget'],
  [/^clojure\.(core\$|inspector\$|main\$)/, 'high', 'Clojure gadget'],
  [/^com\.sun\.rowset\.JdbcRowSetImpl$/, 'high', 'JdbcRowSetImpl (JNDI lookup)'],
  [/^org\.mozilla\.javascript\.(NativeJavaObject|NativeError|MemberBox|ScriptableObject)/, 'high', 'Rhino gadget'],
  [/^org\.python\.core\.(PyFunction|PyObject|PyBytecode)/, 'high', 'Jython gadget'],
  [/^(org\.apache\.wicket\.util\.upload|org\.apache\.commons\.fileupload\.disk)\.DiskFileItem$/, 'high', 'DiskFileItem (file write)'],
  [/^(com\.sun\.jndi\.rmi\.registry\.ReferenceWrapper|javax\.naming\.Reference)$/, 'high', 'JNDI reference'],
  [/^(sun\.rmi\.server\.UnicastRef2?|java\.rmi\.server\.(RemoteObjectInvocationHandler|UnicastRemoteObject)|sun\.rmi\.transport\.tcp\.TCPEndpoint)$/, 'medium', 'RMI / JRMP endpoint reference'],
  [/^(net\.sf\.json\.JSONObject|com\.alibaba\.fastjson\.JSON(Array|Object)|com\.fasterxml\.jackson\.databind\.node\.POJONode)$/, 'high', 'JSON library toString gadget'],
  [/^org\.apache\.myfaces\.(el\.CompositeComponentExpressionHolder|view\.facelets\.el\.ValueExpressionMethodExpression)/, 'high', 'MyFaces EL gadget'],
  [/^org\.jboss\.(interceptor|weld)\./, 'medium', 'JBoss interceptor class'],
  [/^javassist\.util\.proxy\./, 'medium', 'Javassist proxy class'],
  [/^com\.vaadin\.data\.util\.(NestedMethodProperty|PropertysetItem)$/, 'high', 'Vaadin property gadget'],
  [/^org\.apache\.click\.control\.(Column|Table)$/, 'high', 'Apache Click gadget'],
  [/^com\.sun\.org\.apache\.xpath\.internal\.objects\.XString$/, 'medium', 'XString (equals trigger)'],
  [/^javax\.swing\.(event\.EventListenerList|UIDefaults)/, 'medium', 'Swing toString/lazy value trigger'],
  [/^java\.beans\.EventHandler$/, 'high', 'java.beans.EventHandler (reflective call)'],
  [/^org\.apache\.commons\.configuration2?\./, 'medium', 'Commons Configuration class'],
  [/^org\.apache\.log4j\.|^org\.apache\.logging\.log4j\./, 'low', 'Logging framework class'],
];

class Trunc extends Error {}

function decodeModifiedUtf8(b, start, end) {
  let s = '';
  let i = start;
  while (i < end) {
    const c = b[i];
    if (c < 0x80) { s += String.fromCharCode(c); i++; }
    else if ((c & 0xe0) === 0xc0 && i + 1 < end) { s += String.fromCharCode(((c & 0x1f) << 6) | (b[i + 1] & 0x3f)); i += 2; }
    else if ((c & 0xf0) === 0xe0 && i + 2 < end) { s += String.fromCharCode(((c & 0x0f) << 12) | ((b[i + 1] & 0x3f) << 6) | (b[i + 2] & 0x3f)); i += 3; }
    else { s += '�'; i++; }
  }
  return s;
}

function findMagic(b, start, end) {
  for (let i = start; i + 3 < end; i++) if (b[i] === 0xac && b[i + 1] === 0xed && b[i + 2] === 0x00 && b[i + 3] === 0x05) return i;
  return -1;
}

function printable(b, start, end) {
  let p = 0;
  for (let i = start; i < end; i++) if ((b[i] >= 0x20 && b[i] < 0x7f) || b[i] === 9 || b[i] === 10 || b[i] === 13) p++;
  return end > start && p / (end - start) > 0.9;
}

function latin1(b, start, end) {
  let s = '';
  for (let i = start; i < end; i += 0x4000) s += String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + 0x4000)));
  return s;
}

function hx(n, w = 2) { return '0x' + (n >>> 0).toString(16).padStart(w, '0'); }

export function parseJavaSerialization(bytes) {
  const res = result('Java serialized object');
  const b = bytes;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let p = 0;
  let handles = [];
  const refStrings = new Map();
  const classes = new Map(); // name -> { count, svuid, flags }
  const ctx = { objects: 0, strings: 0, arrays: 0, depth: 0, maxDepth: 0, streams: 0, path: [] };

  const need = (n, what) => { if (p + n > b.length) throw new Trunc('Truncated at offset ' + p + ' while reading ' + what + ' (needs ' + n + ' bytes, ' + (b.length - p) + ' left)'); };
  const u1 = (w) => { need(1, w); return b[p++]; };
  const u2 = (w) => { need(2, w); const v = dv.getUint16(p); p += 2; return v; };
  const i4 = (w) => { need(4, w); const v = dv.getInt32(p); p += 4; return v; };
  const i8 = (w) => { need(8, w); const v = dv.getBigInt64(p); p += 8; return v; };
  const utf = (w) => { const n = u2(w + ' length'); need(n, w); const s = decodeModifiedUtf8(b, p, p + n); p += n; return s; };
  const longUtf = (w) => {
    const n = i8(w + ' length');
    if (n < 0n || n > BigInt(b.length - p)) throw new Trunc('Long string length ' + n + ' at offset ' + (p - 8) + ' exceeds the remaining ' + (b.length - p) + ' bytes');
    const len = Number(n);
    const s = decodeModifiedUtf8(b, p, p + len); p += len; return s;
  };

  const newHandle = (entry) => { handles.push(entry); return BASE_HANDLE + handles.length - 1; };
  const getHandle = (h) => handles[h - BASE_HANDLE];

  function noteClass(desc) {
    if (!desc || !desc.name) return;
    const c = classes.get(desc.name) || { count: 0, svuid: desc.svuid, flags: desc.flags, proxy: desc.proxy };
    c.count++;
    classes.set(desc.name, c);
  }

  function enter() { ctx.depth++; if (ctx.depth > ctx.maxDepth) ctx.maxDepth = ctx.depth; if (ctx.depth > 2000) throw new Trunc('Nesting deeper than 2000 levels at offset ' + p); }
  function leave() { ctx.depth--; }

  // --- class descriptors ---------------------------------------------------
  // returns desc object (or null); pushes a node into `kids`
  function readClassDesc(kids, key) {
    const start = p;
    const tc = u1('class descriptor tag');
    if (tc === 0x70) { kids.push(node(key, 'null', 'TC_NULL', { raw: rng(start, 1) })); return null; }
    if (tc === 0x71) {
      const h = i4('reference handle');
      const e = getHandle(h);
      const n = node(key, 'reference', hx(h, 6), { raw: rng(start, 5) });
      if (!e) { n.flag = 'medium'; n.note = 'unknown handle'; res.warnings.push('Reference to unassigned handle ' + hx(h, 6) + ' at offset ' + start + '.'); kids.push(n); return null; }
      n.note = '-> ' + e.label;
      kids.push(n);
      if (e.kind !== 'classdesc') { res.warnings.push('Handle ' + hx(h, 6) + ' at offset ' + start + ' is a ' + e.kind + ', expected a class descriptor.'); return null; }
      return e.desc;
    }
    if (tc === 0x72) return readNewClassDesc(kids, key, start);
    if (tc === 0x7d) return readProxyClassDesc(kids, key, start);
    p = start;
    throw new Trunc('Unexpected byte ' + hx(tc) + ' (' + (TC[tc] || 'not a TC code') + ') at offset ' + start + ' where a class descriptor was expected');
  }

  function readNewClassDesc(kids, key, start) {
    const n = node(key, 'classdesc', undefined, { raw: rng(start, 1), children: [] });
    kids.push(n);
    const desc = { name: '', svuid: '', flags: 0, fields: [], super: null };
    try {
      enter();
      const ns = p;
      desc.name = utf('class name');
      n.value = desc.name;
      n.children.push(node('className', 'utf', desc.name, { raw: rng(ns, p - ns) }));
      const vs = p;
      desc.svuid = i8('serialVersionUID').toString();
      n.children.push(node('serialVersionUID', 'long', desc.svuid, { raw: rng(vs, 8), note: '0x' + BigInt.asUintN(64, BigInt(desc.svuid)).toString(16) }));
      const h = newHandle({ kind: 'classdesc', desc, label: 'class ' + desc.name });
      n.note = 'handle ' + hx(h, 6);
      const fs = p;
      desc.flags = u1('class flags');
      const fl = [];
      if (desc.flags & SC_WRITE_METHOD) fl.push('SC_WRITE_METHOD');
      if (desc.flags & SC_SERIALIZABLE) fl.push('SC_SERIALIZABLE');
      if (desc.flags & SC_EXTERNALIZABLE) fl.push('SC_EXTERNALIZABLE');
      if (desc.flags & SC_BLOCK_DATA) fl.push('SC_BLOCK_DATA');
      if (desc.flags & SC_ENUM) fl.push('SC_ENUM');
      n.children.push(node('flags', 'byte', hx(desc.flags), { raw: rng(fs, 1), note: fl.join(' | ') || 'none' }));
      const cs = p;
      const count = u2('field count');
      const fn = node('fields', 'list', undefined, { raw: rng(cs, 2), note: count + ' fields', children: [] });
      n.children.push(fn);
      for (let i = 0; i < count; i++) {
        const fst = p;
        const tcode = String.fromCharCode(u1('field type code'));
        if (!PRIM[tcode]) throw new Trunc('Invalid field type code ' + JSON.stringify(tcode) + ' at offset ' + fst);
        const fname = utf('field name');
        const f = { type: tcode, name: fname, className: null };
        const fnode = node(fname, 'field', PRIM[tcode], { raw: rng(fst, p - fst) });
        if (tcode === 'L' || tcode === '[') {
          const sk = [];
          const cn = readObject(sk, 'className1');
          f.className = typeof cn === 'string' ? cn : null;
          fnode.value = f.className ? jvmTypeName(f.className) : PRIM[tcode];
          fnode.raw = rng(fst, p - fst);
          fnode.note = f.className || '';
        }
        desc.fields.push(f);
        fn.children.push(fnode);
      }
      readAnnotation(n.children, 'classAnnotation');
      const sup = [];
      desc.super = readClassDesc(sup, 'superClassDesc');
      n.children.push(...sup);
      n.raw = rng(start, p - start);
      noteClass(desc);
      checkGadget(desc.name, n);
      return desc;
    } finally { n.raw = rng(start, p - start); leave(); }
  }

  function readProxyClassDesc(kids, key, start) {
    const n = node(key, 'proxyclassdesc', undefined, { raw: rng(start, 1), children: [] });
    kids.push(n);
    const desc = { name: '', svuid: '0', flags: SC_SERIALIZABLE, fields: [], super: null, proxy: true, interfaces: [] };
    try {
      enter();
      const h = newHandle({ kind: 'classdesc', desc, label: 'proxy class' });
      const cs = p;
      const count = i4('proxy interface count');
      if (count < 0 || count > 65535) throw new Trunc('Implausible proxy interface count ' + count + ' at offset ' + cs);
      const ifs = node('interfaces', 'list', undefined, { raw: rng(cs, 4), note: count + ' interfaces', children: [] });
      n.children.push(ifs);
      for (let i = 0; i < count; i++) {
        const s = p;
        const name = utf('proxy interface name');
        desc.interfaces.push(name);
        ifs.children.push(node(String(i), 'utf', name, { raw: rng(s, p - s) }));
        checkGadget(name, ifs.children[ifs.children.length - 1]);
      }
      desc.name = 'Proxy[' + desc.interfaces.join(', ') + ']';
      n.value = desc.name;
      n.note = 'handle ' + hx(h, 6);
      handles[h - BASE_HANDLE].label = 'proxy class ' + desc.name;
      readAnnotation(n.children, 'classAnnotation');
      const sup = [];
      desc.super = readClassDesc(sup, 'superClassDesc');
      n.children.push(...sup);
      noteClass(desc);
      finding(res, 'info', 'Dynamic proxy class descriptor', 'Interfaces: ' + desc.interfaces.join(', ') + '. Proxies route calls to an InvocationHandler, a common gadget building block.');
      return desc;
    } finally { n.raw = rng(start, p - start); leave(); }
  }

  function jvmTypeName(sig) {
    let dims = 0;
    let s = sig;
    while (s[0] === '[') { dims++; s = s.slice(1); }
    const base = s[0] === 'L' ? s.slice(1).replace(/;$/, '').replace(/\//g, '.') : (PRIM[s[0]] || s);
    return base + '[]'.repeat(dims);
  }

  function checkGadget(name, n) {
    for (const [re, sev, label] of GADGETS) {
      if (re.test(name)) {
        n.flag = sev;
        if (!res._gadgets.has(name)) {
          res._gadgets.add(name);
          finding(res, sev, 'Known gadget class: ' + name, label + '. Passive indicator: this class is used in public deserialization exploit chains.');
        }
        return;
      }
    }
  }

  // annotation / objectAnnotation: contents until TC_ENDBLOCKDATA
  function readAnnotation(kids, key) {
    const start = p;
    const an = node(key, 'annotation', undefined, { raw: rng(start, 0), children: [] });
    kids.push(an);
    try {
      for (;;) {
        need(1, key);
        if (b[p] === 0x78) { p++; break; }
        readContent(an.children, String(an.children.length));
      }
      an.note = an.children.length ? an.children.length + ' items' : 'empty';
    } finally { an.raw = rng(start, p - start); }
  }

  // --- content ---------------------------------------------------------------
  function readContent(kids, key) {
    need(1, 'content tag');
    const tc = b[p];
    if (tc === 0x77 || tc === 0x7a) return readBlockData(kids, key);
    return readObject(kids, key);
  }

  function readBlockData(kids, key) {
    const start = p;
    const tc = u1('block data tag');
    const len = tc === 0x77 ? u1('block data length') : i4('block data length');
    if (len < 0) throw new Trunc('Negative block data length at offset ' + start);
    const ds = p;
    need(len, 'block data (' + len + ' bytes)');
    p += len;
    const n = node(key, 'blockdata', toHex(b.subarray(ds, ds + len)), { raw: rng(start, p - start), note: TC[tc] + ', ' + len + ' bytes' + (printable(b, ds, ds + len) ? ', text: ' + JSON.stringify(latin1(b, ds, ds + len)) : '') });
    kids.push(n);
    nestedCheck(ds, ds + len, 'block data at offset ' + start);
    return n;
  }

  function nestedCheck(s, e, label) {
    const m = findMagic(b, s, e);
    if (m >= 0) {
      res.embedded.push({ label: 'nested Java serialization stream in ' + label, bytes: b.slice(m, e), hint: 'java-serialization' });
      finding(res, 'info', 'Nested serialization stream', 'Found aced0005 at offset ' + m + ' inside ' + label + '.');
    }
  }

  // returns string value for strings (for className1), else node
  function readObject(kids, key) {
    const start = p;
    const tc = u1('object tag');
    switch (tc) {
      case 0x70: kids.push(node(key, 'null', 'null', { raw: rng(start, 1) })); return null;
      case 0x71: {
        const h = i4('reference handle');
        const e = getHandle(h);
        const n = node(key, 'reference', hx(h, 6), { raw: rng(start, 5) });
        if (!e) { n.flag = 'medium'; n.note = 'unknown handle'; res.warnings.push('Reference to unassigned handle ' + hx(h, 6) + ' at offset ' + start + '.'); }
        else n.note = '-> ' + e.label;
        kids.push(n);
        if (e && e.kind === 'string') refStrings.set(n, e.value);
        return e && e.kind === 'string' ? e.value : n;
      }
      case 0x72: case 0x7d: { p = start; return readClassDesc(kids, key); }
      case 0x73: return readNewObject(kids, key, start);
      case 0x74: case 0x7c: {
        const h = newHandle(null);
        const s = tc === 0x74 ? utf('string') : longUtf('long string');
        handles[h - BASE_HANDLE] = { kind: 'string', value: s, label: 'string ' + JSON.stringify(s.length > 60 ? s.slice(0, 60) + '...' : s) };
        ctx.strings++;
        const n = node(key, 'string', s, { raw: rng(start, p - start), note: (tc === 0x7c ? 'TC_LONGSTRING, ' : '') + 'handle ' + hx(h, 6) });
        kids.push(n);
        if (s.length > 4 && /^(ldap|rmi|iiop|corba|dns|nis):\/\//i.test(s)) { n.flag = 'medium'; finding(res, 'medium', 'Naming / RMI URL in a string', s); }
        return s;
      }
      case 0x75: return readNewArray(kids, key, start);
      case 0x76: {
        const n = node(key, 'class', undefined, { raw: rng(start, 1), children: [] });
        kids.push(n);
        const d = readClassDesc(n.children, 'classDesc');
        const h = newHandle({ kind: 'class', label: 'class object ' + (d ? d.name : '?') });
        n.value = d ? d.name : '?';
        n.note = 'handle ' + hx(h, 6);
        n.raw = rng(start, p - start);
        return n;
      }
      case 0x7e: {
        const n = node(key, 'enum', undefined, { raw: rng(start, 1), children: [] });
        kids.push(n);
        try {
          const d = readClassDesc(n.children, 'classDesc');
          const h = newHandle({ kind: 'enum', label: 'enum ' + (d ? d.name : '?') });
          const nm = readObject(n.children, 'constantName');
          n.value = (d ? d.name : '?') + '.' + (typeof nm === 'string' ? nm : '?');
          handles[h - BASE_HANDLE].label = 'enum ' + n.value;
          n.note = 'handle ' + hx(h, 6);
        } finally { n.raw = rng(start, p - start); }
        return n;
      }
      case 0x7b: {
        handles = [];
        const n = node(key, 'exception', undefined, { raw: rng(start, 1), children: [], note: 'write aborted', help: 'TC_EXCEPTION: the writer hit an error, wrote the exception and reset all handles.' });
        kids.push(n);
        try { readObject(n.children, 'throwable'); } finally { n.raw = rng(start, p - start); }
        handles = [];
        finding(res, 'info', 'TC_EXCEPTION record', 'The writer hit an exception mid-stream; a Throwable follows.');
        return n;
      }
      case 0x79: {
        handles = [];
        kids.push(node(key, 'reset', 'TC_RESET', { raw: rng(start, 1), note: 'handle table cleared' }));
        return null;
      }
      case 0x77: case 0x7a: { p = start; return readBlockData(kids, key); }
      default:
        p = start;
        throw new Trunc('Unexpected byte ' + hx(tc) + ' (' + (TC[tc] || 'not a TC code') + ') at offset ' + start + ' where an object was expected');
    }
  }

  function hierarchy(desc) {
    const chain = [];
    const seen = new Set();
    for (let d = desc; d && !seen.has(d); d = d.super) { seen.add(d); chain.unshift(d); }
    return chain;
  }

  function readValue(type, kids, key, className) {
    const start = p;
    const nd = (t, v, note) => { const n = node(key, t, v, { raw: rng(start, p - start), note }); kids.push(n); return n; };
    switch (type) {
      case 'B': { const v = u1('byte field'); return nd('byte', String(v > 127 ? v - 256 : v)); }
      case 'C': { const v = u2('char field'); return nd('char', JSON.stringify(String.fromCharCode(v)), 'U+' + v.toString(16).padStart(4, '0')); }
      case 'D': { need(8, 'double field'); const v = dv.getFloat64(p); p += 8; return nd('double', String(v)); }
      case 'F': { need(4, 'float field'); const v = dv.getFloat32(p); p += 4; return nd('float', String(v)); }
      case 'I': { const v = i4('int field'); return nd('int', String(v)); }
      case 'J': { const v = i8('long field'); return nd('long', v.toString()); }
      case 'S': { need(2, 'short field'); const v = dv.getInt16(p); p += 2; return nd('short', String(v)); }
      case 'Z': { const v = u1('boolean field'); return nd('boolean', v ? 'true' : 'false'); }
      default: {
        const before = kids.length;
        readObject(kids, key);
        const n = kids[before];
        if (n && className && !n.note) n.note = jvmTypeName(className);
        return n;
      }
    }
  }

  function readFieldValues(desc, kids) {
    for (const f of desc.fields) readValue(f.type, kids, f.name, f.className);
  }

  function readNewObject(kids, key, start) {
    const n = node(key, 'object', undefined, { raw: rng(start, 1), children: [] });
    kids.push(n);
    try {
      enter();
      const dk = [];
      const desc = readClassDesc(dk, 'classDesc');
      const h = newHandle({ kind: 'object', label: 'object ' + (desc ? desc.name : '?') });
      ctx.objects++;
      n.value = desc ? desc.name : '?';
      n.note = 'handle ' + hx(h, 6);
      if (dk[0] && dk[0].type !== 'reference') n.children.push(...dk);
      else if (dk[0]) n.children.push(dk[0]);
      if (!desc) return n;
      const urlInfo = { isUrl: desc.name === 'java.net.URL' };
      for (const d of hierarchy(desc)) {
        const cn = node(d.name, 'classdata', undefined, { raw: rng(p, 0), children: [] });
        const cs = p;
        n.children.push(cn);
        if (d.flags & SC_SERIALIZABLE) {
          if (d.flags & SC_WRITE_METHOD) {
            // writeObject: assume defaultWriteObject was called; fall back to annotation-only
            const save = p, saveH = handles.length, saveK = cn.children.length;
            let ok = true;
            if (d.fields.length) {
              try {
                const first = d.fields[0];
                if ((first.type === 'L' || first.type === '[') && (b[p] === 0x77 || b[p] === 0x7a || b[p] === 0x78)) ok = false;
                else readFieldValues(d, cn.children);
              } catch (e) { if (!(e instanceof Trunc)) throw e; ok = false; }
              if (!ok) {
                p = save; handles.length = saveH; cn.children.length = saveK;
                res.warnings.push('Class ' + d.name + ' (offset ' + save + '): writeObject did not write default field values; showing annotation only.');
              }
            }
            readAnnotation(cn.children, 'objectAnnotation (writeObject)');
            cn.note = 'SC_WRITE_METHOD' + (d.fields.length && ok ? ': default fields + annotation' : ': annotation');
          } else {
            readFieldValues(d, cn.children);
            cn.note = d.fields.length + ' fields';
          }
        } else if (d.flags & SC_EXTERNALIZABLE) {
          if (d.flags & SC_BLOCK_DATA) { readAnnotation(cn.children, 'objectAnnotation (writeExternal)'); cn.note = 'SC_EXTERNALIZABLE, block data mode'; }
          else {
            cn.note = 'externalizable (protocol 1)'; cn.help = 'SC_EXTERNALIZABLE without BLOCK_DATA: the external contents cannot be delimited without the class.';
            res.warnings.push('Class ' + d.name + ' at offset ' + cs + ' uses PROTOCOL_VERSION_1 externalizable data, which cannot be delimited without the class; parsing stops here.');
            throw new Trunc('Unparseable externalizable (protocol 1) data for ' + d.name + ' at offset ' + cs);
          }
        } else cn.note = 'not serializable: no data';
        cn.raw = rng(cs, p - cs);
        if (urlInfo.isUrl && d.name === 'java.net.URL') {
          const hc = cn.children.find((c) => c.key === 'hashCode');
          const host = cn.children.find((c) => c.key === 'host');
          if (hc && hc.value === '-1') { hc.flag = 'medium'; urlInfo.dns = host ? (refStrings.has(host) ? refStrings.get(host) : host.value) : '?'; }
        }
      }
      if (urlInfo.dns) finding(res, 'medium', 'java.net.URL with cached hashCode -1', 'Host ' + urlInfo.dns + ': hashing this URL during deserialization (for example as a HashMap key) triggers a DNS lookup (URLDNS probe pattern).');
      if (desc.name === 'java.util.PriorityQueue' && n.children.some((c) => c.children && c.children.some((x) => x.key === 'comparator' && x.type !== 'null'))) finding(res, 'medium', 'PriorityQueue with a comparator', 'Comparators run during deserialization (common gadget trigger).');
      return n;
    } finally { n.raw = rng(start, p - start); leave(); }
  }

  function readNewArray(kids, key, start) {
    const n = node(key, 'array', undefined, { raw: rng(start, 1), children: [] });
    kids.push(n);
    try {
      enter();
      const dk = [];
      const desc = readClassDesc(dk, 'classDesc');
      const h = newHandle({ kind: 'array', label: 'array ' + (desc ? jvmTypeName(desc.name) : '?') });
      ctx.arrays++;
      const ls = p;
      const len = i4('array length');
      if (len < 0) throw new Trunc('Negative array length ' + len + ' at offset ' + ls);
      const et = desc && desc.name && desc.name[0] === '[' ? desc.name[1] : 'L';
      n.value = desc ? jvmTypeName(desc.name) : '?';
      n.note = len + ' elements, handle ' + hx(h, 6);
      handles[h - BASE_HANDLE].label = 'array ' + n.value + ' (' + len + ')';
      n.children.push(dk[0] && dk[0].type === 'reference' ? dk[0] : (dk[0] || node('classDesc', 'null', 'null')));
      if (PRIM_SIZE[et]) {
        const sz = PRIM_SIZE[et] * len;
        need(sz, 'array data (' + len + ' x ' + PRIM[et] + ')');
        const ds = p;
        if (et === 'B') {
          const vn = node('data', 'bytes', toHex(b.subarray(ds, ds + len)), { raw: rng(ds, len) });
          if (printable(b, ds, ds + len)) vn.note = 'text: ' + JSON.stringify(latin1(b, ds, ds + len));
          if (len >= 4 && b[ds] === 0xca && b[ds + 1] === 0xfe && b[ds + 2] === 0xba && b[ds + 3] === 0xbe) {
            vn.note = 'Java class file (0xCAFEBABE)';
            vn.flag = 'high';
            finding(res, 'high', 'Java bytecode inside a byte array', len + ' bytes starting 0xCAFEBABE at offset ' + ds + ' (typical TemplatesImpl payload).');
            res.embedded.push({ label: 'class file bytes at offset ' + ds, bytes: b.slice(ds, ds + len), hint: 'auto' });
          }
          n.children.push(vn);
          nestedCheck(ds, ds + len, 'byte[] at offset ' + ds);
          p += len;
        } else {
          const vals = new Array(len);
          for (let i = 0; i < len; i++) {
            switch (et) {
              case 'C': vals[i] = String.fromCharCode(dv.getUint16(p)); p += 2; break;
              case 'D': vals[i] = String(dv.getFloat64(p)); p += 8; break;
              case 'F': vals[i] = String(dv.getFloat32(p)); p += 4; break;
              case 'I': vals[i] = String(dv.getInt32(p)); p += 4; break;
              case 'J': vals[i] = dv.getBigInt64(p).toString(); p += 8; break;
              case 'S': vals[i] = String(dv.getInt16(p)); p += 2; break;
              case 'Z': vals[i] = b[p] ? 'true' : 'false'; p += 1; break;
              default: break;
            }
          }
          const v = et === 'C' ? JSON.stringify(vals.join('')) : '[' + vals.join(', ') + ']';
          n.children.push(node('data', PRIM[et] + '[]', v, { raw: rng(ds, sz) }));
        }
      } else {
        const en = node('elements', 'list', undefined, { raw: rng(p, 0), children: [] });
        n.children.push(en);
        const es = p;
        try { for (let i = 0; i < len; i++) readObject(en.children, String(i)); } finally { en.raw = rng(es, p - es); }
      }
      return n;
    } finally { n.raw = rng(start, p - start); leave(); }
  }

  // --- streams -----------------------------------------------------------------
  res._gadgets = new Set();
  let error = null;
  while (p < b.length) {
    const ss = p;
    if (b.length - p < 4 || b[p] !== 0xac || b[p + 1] !== 0xed) {
      if (ctx.streams === 0) { res.warnings.push('Not a Java serialization stream: expected magic 0xACED 0x0005, found ' + toHex(b.subarray(0, Math.min(4, b.length))) + '.'); break; }
      res.warnings.push((b.length - p) + ' trailing bytes after the stream at offset ' + p + '.');
      res.tree.children.push(node('trailing bytes', 'bytes', toHex(b.subarray(p)), { raw: rng(p, b.length - p), flag: 'low' }));
      break;
    }
    const ver = dv.getUint16(p + 2);
    ctx.streams++;
    handles = [];
    const sn = node(ctx.streams === 1 ? 'stream' : 'stream ' + ctx.streams, 'stream', 'version ' + ver, { raw: rng(ss, 4), children: [] });
    res.tree.children.push(sn);
    if (ver !== 5) res.warnings.push('Unusual stream version ' + ver + ' at offset ' + (p + 2) + ' (expected 5).');
    p += 4;
    try {
      while (p < b.length) {
        if (b[p] === 0xac && b[p + 1] === 0xed && p + 3 < b.length && b[p + 2] === 0 && b[p + 3] === 5) break;
        readContent(sn.children, String(sn.children.length));
      }
    } catch (e) {
      if (!(e instanceof Trunc) && !(e instanceof RangeError)) throw e;
      error = e.message;
      res.warnings.push(e.message + '.');
      sn.raw = rng(ss, p - ss);
      break;
    }
    sn.raw = rng(ss, p - ss);
  }
  delete res._gadgets;
  res.ok = ctx.streams > 0 && !!(res.tree.children[0] && res.tree.children[0].children && res.tree.children[0].children.length > 0);
  if (res.tree.children.length === 1 && ctx.streams === 1) {
    // single stream: show its contents at the top level
    const s = res.tree.children[0];
    res.tree.children = s.children;
    res.tree.note = 'stream ' + s.value;
  }
  sum(res, 'Stream', ctx.streams ? (ctx.streams > 1 ? ctx.streams + ' concatenated streams' : 'version 5') : '');
  sum(res, 'Objects', ctx.objects);
  sum(res, 'Strings', ctx.strings);
  sum(res, 'Arrays', ctx.arrays || '');
  sum(res, 'Classes', classes.size);
  sum(res, 'Max nesting', ctx.maxDepth);
  if (error) sum(res, 'Parse status', 'stopped: ' + error);
  if (classes.size) {
    const cn = node('classes present', 'summary', undefined, { children: [] });
    for (const [name, c] of [...classes.entries()].sort((a, x) => a[0].localeCompare(x[0]))) {
      const fl = [];
      if (c.flags & SC_WRITE_METHOD) fl.push('writeObject');
      if (c.flags & SC_EXTERNALIZABLE) fl.push('externalizable');
      if (c.flags & SC_ENUM) fl.push('enum');
      cn.children.push(node(name, 'class', 'serialVersionUID ' + c.svuid, { note: c.count + ' descriptor(s)' + (fl.length ? ', ' + fl.join(', ') : '') + (c.proxy ? ', proxy' : '') }));
    }
    res.tree.children.push(cn);
    res.classes = [...classes.keys()];
  }
  return res;
}

const javaViewer = {
  id: 'java-serialization',
  label: 'Java serialized object',
  group: 'Serialized objects',
  detect(bytes) {
    if (bytes && bytes.length >= 5 && bytes[0] === 0xac && bytes[1] === 0xed) return bytes[2] === 0 && bytes[3] === 5 ? 0.99 : 0.6;
    return 0;
  },
  parse: safeParse('Java serialized object', (bytes) => parseJavaSerialization(bytes)),
};

export const VIEWERS = [javaViewer];

export const OPS = [
  { id: 'view_java_serialization', name: 'Java Serialization Dump', category: 'serialization', func: viewerOp(javaViewer, 'Java Serialization Dump'), params: [] },
];
