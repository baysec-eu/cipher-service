/**
 * Apple property list viewers: binary plist (bplist00) and XML plist, both with
 * NSKeyedArchiver unflattening ($archiver / $top / $objects / $class resolution
 * into a readable object graph).
 *
 * Exports: parseBplist(bytes) -> { root, trailer, objects, error, warnings },
 *          parseXmlPlist(text) -> { root, error, warnings },
 *          unflattenKeyedArchive(rootValue) -> { node, classes, findings } | null,
 *          VIEWERS, OPS
 * Plist value model: { t: 'dict'|'array'|'set'|'ordset'|'string'|'int'|'real'|'bool'|'date'|'data'|'uid'|'null'|'fill'|'cycle',
 *                      v, raw?: { offset, length }, id? }  dict v = [[keyValue, value], ...]
 */

import { node, rng, result, sum, viewerOp, safeParse } from './tree.js';
import { fromB64, utf8 } from './common.js';
import { parseXmlText, xmlText } from './textFormats.js';
import { diagFloat, pushAll, embeddableHint, toHex } from './cborMsgpack.js';

const MAC_EPOCH = 978307200; // 2001-01-01T00:00:00Z in Unix seconds

function macDate(sec) {
  const ms = (sec + MAC_EPOCH) * 1000;
  if (!isFinite(ms) || Math.abs(ms) > 8.64e15) return '';
  return new Date(ms).toISOString();
}

// ---------------------------------------------------------------------------
// binary plist
// ---------------------------------------------------------------------------
export function parseBplist(b) {
  const out = { root: null, trailer: null, objects: 0, error: null, warnings: [], parsed: 0 };
  if (b.length < 40 || String.fromCharCode(...b.subarray(0, 6)) !== 'bplist') { out.error = 'Missing "bplist" header (or file shorter than 40 bytes)'; return out; }
  const ver = String.fromCharCode(b[6], b[7]);
  out.version = ver;
  if (ver !== '00') { out.error = 'Binary plist version "' + ver + '" is not supported (only bplist00)'; return out; }
  const t = b.length - 32;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const be = (o, n) => { let v = 0; for (let i = 0; i < n; i++) v = v * 256 + b[o + i]; return v; };
  const tr = { sortVersion: b[t + 5], offsetIntSize: b[t + 6], objectRefSize: b[t + 7], numObjects: be(t + 8, 8), topObject: be(t + 16, 8), offsetTableOffset: be(t + 24, 8) };
  out.trailer = tr;
  if (tr.offsetIntSize < 1 || tr.offsetIntSize > 8 || tr.objectRefSize < 1 || tr.objectRefSize > 8) { out.error = 'Invalid trailer: offset size ' + tr.offsetIntSize + ', reference size ' + tr.objectRefSize + ' (each must be 1..8)'; return out; }
  if (tr.offsetTableOffset < 8 || tr.offsetTableOffset + tr.numObjects * tr.offsetIntSize > t) { out.error = 'Invalid trailer: offset table at ' + tr.offsetTableOffset + ' with ' + tr.numObjects + ' entries does not fit before the trailer at ' + t; return out; }
  if (tr.topObject >= tr.numObjects) { out.error = 'Invalid trailer: top object ' + tr.topObject + ' >= object count ' + tr.numObjects; return out; }
  out.objects = tr.numObjects;
  const offs = (i) => be(tr.offsetTableOffset + i * tr.offsetIntSize, tr.offsetIntSize);
  const cache = new Map();
  const building = new Set();
  const limit = tr.offsetTableOffset;
  function lenAt(p, nib, what) {
    if (nib !== 0xf) return { n: nib, p };
    if (p >= limit) throw new Error('truncated length of ' + what + ' at offset ' + p);
    const m = b[p];
    if ((m >> 4) !== 1) throw new Error('length marker 0x' + m.toString(16) + ' of ' + what + ' at offset ' + p + ' is not an integer');
    const sz = 1 << (m & 0xf);
    if (sz > 8 || p + 1 + sz > limit) throw new Error('bad length integer of ' + what + ' at offset ' + p);
    return { n: be(p + 1, sz), p: p + 1 + sz };
  }
  function ref(p) { return be(p, tr.objectRefSize); }
  function obj(i, depth) {
    if (cache.has(i)) return cache.get(i);
    if (building.has(i)) return { t: 'cycle', v: i, id: i };
    if (i >= tr.numObjects) throw new Error('object reference ' + i + ' >= object count ' + tr.numObjects);
    if (depth > 512) throw new Error('nesting deeper than 512');
    const start = offs(i);
    if (start < 8 || start >= limit) throw new Error('object ' + i + ' offset ' + start + ' is outside the object area');
    const m = b[start];
    const hi = m >> 4, lo = m & 0xf;
    let v, tt, end = start + 1;
    building.add(i);
    out.parsed++;
    try {
      switch (hi) {
        case 0x0:
          if (m === 0x00) { tt = 'null'; v = null; } else if (m === 0x08) { tt = 'bool'; v = false; } else if (m === 0x09) { tt = 'bool'; v = true; } else if (m === 0x0f) { tt = 'fill'; v = null; } else throw new Error('unknown marker 0x' + m.toString(16) + ' at offset ' + start);
          break;
        case 0x1: {
          const sz = 1 << lo;
          if (sz > 16 || start + 1 + sz > limit) throw new Error('bad integer at offset ' + start);
          let x = 0n;
          for (let k = 0; k < sz; k++) x = (x << 8n) | BigInt(b[start + 1 + k]);
          if (sz >= 8 && (b[start + 1] & 0x80)) x -= 1n << BigInt(sz * 8);
          tt = 'int'; v = x >= BigInt(Number.MIN_SAFE_INTEGER) && x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x;
          end = start + 1 + sz;
          break;
        }
        case 0x2: {
          const sz = 1 << lo;
          if ((sz !== 4 && sz !== 8) || start + 1 + sz > limit) throw new Error('bad real of ' + sz + ' bytes at offset ' + start);
          tt = 'real'; v = sz === 4 ? dv.getFloat32(start + 1) : dv.getFloat64(start + 1); end = start + 1 + sz;
          break;
        }
        case 0x3:
          if (m !== 0x33 || start + 9 > limit) throw new Error('bad date at offset ' + start);
          tt = 'date'; v = dv.getFloat64(start + 1); end = start + 9;
          break;
        case 0x4: case 0x5: case 0x6: case 0x7: {
          const L = lenAt(start + 1, lo, 'string/data');
          const nb = hi === 0x6 ? L.n * 2 : L.n;
          if (L.p + nb > limit) throw new Error('string/data at offset ' + start + ' declares ' + nb + ' bytes beyond the object area');
          const raw = b.subarray(L.p, L.p + nb);
          if (hi === 0x4) { tt = 'data'; v = raw; }
          else if (hi === 0x5) { tt = 'string'; v = String.fromCharCode(...raw); }
          else if (hi === 0x6) { tt = 'string'; let s = ''; for (let k = 0; k < nb; k += 2) s += String.fromCharCode((raw[k] << 8) | raw[k + 1]); v = s; }
          else { tt = 'string'; v = utf8(raw); }
          end = L.p + nb;
          break;
        }
        case 0x8: {
          const sz = lo + 1;
          if (start + 1 + sz > limit) throw new Error('bad UID at offset ' + start);
          tt = 'uid'; v = be(start + 1, sz); end = start + 1 + sz;
          break;
        }
        case 0xa: case 0xb: case 0xc: case 0xd: {
          const L = lenAt(start + 1, lo, 'container');
          const nrefs = hi === 0xd ? L.n * 2 : L.n;
          if (L.p + nrefs * tr.objectRefSize > limit) throw new Error('container at offset ' + start + ' declares ' + L.n + ' entries beyond the object area');
          end = L.p + nrefs * tr.objectRefSize;
          tt = hi === 0xa ? 'array' : hi === 0xb ? 'ordset' : hi === 0xc ? 'set' : 'dict';
          const holder = { t: tt, v: [], raw: rng(start, end - start), id: i };
          cache.set(i, holder);
          if (hi === 0xd) {
            for (let k = 0; k < L.n; k++) holder.v.push([obj(ref(L.p + k * tr.objectRefSize), depth + 1), obj(ref(L.p + (L.n + k) * tr.objectRefSize), depth + 1)]);
          } else for (let k = 0; k < L.n; k++) holder.v.push(obj(ref(L.p + k * tr.objectRefSize), depth + 1));
          building.delete(i);
          return holder;
        }
        default: throw new Error('unknown marker 0x' + m.toString(16) + ' at offset ' + start);
      }
    } finally { building.delete(i); }
    const r = { t: tt, v, raw: rng(start, end - start), id: i };
    cache.set(i, r);
    return r;
  }
  try { out.root = obj(tr.topObject, 0); }
  catch (e) {
    out.error = e.message;
    out.root = cache.get(tr.topObject) || null;
  }
  return out;
}

// ---------------------------------------------------------------------------
// XML plist
// ---------------------------------------------------------------------------
function offsetMap(s) {
  if (/^[\x00-\x7f]*$/.test(s)) return (i) => i;
  const map = new Uint32Array(s.length + 1);
  let bo = 0;
  for (let i = 0; i < s.length; i++) {
    map[i] = bo;
    const c = s.charCodeAt(i);
    if (c < 0x80) bo += 1; else if (c < 0x800) bo += 2; else if (c >= 0xd800 && c < 0xdc00) { bo += 4; map[i + 1] = bo; i++; } else bo += 3;
  }
  map[s.length] = bo;
  return (i) => map[Math.min(i, s.length)];
}

export function parseXmlPlist(text) {
  const out = { root: null, error: null, warnings: [] };
  const x = parseXmlText(text);
  pushAll(out.warnings, x.warnings);
  const off = offsetMap(text);
  const pl = x.root;
  if (!pl) { out.error = 'No XML element found'; return out; }
  const top = pl.name === 'plist' ? pl.children.find((c) => c.name) : pl;
  if (!top) { out.error = '<plist> has no value element'; return out; }
  function conv(el, depth) {
    if (depth > 512) throw new Error('nesting deeper than 512');
    const raw = rng(off(el.start), off(el.end) - off(el.start));
    const kids = el.children.filter((c) => c.name);
    switch (el.name) {
      case 'dict': {
        const v = [];
        for (let i = 0; i < kids.length; i++) {
          if (kids[i].name !== 'key') { out.warnings.push('Expected <key> in <dict> at offset ' + kids[i].start + ', found <' + kids[i].name + '>.'); continue; }
          const k = { t: 'string', v: xmlText(kids[i]), raw: rng(off(kids[i].start), off(kids[i].end) - off(kids[i].start)) };
          const val = kids[i + 1] ? conv(kids[i + 1], depth + 1) : { t: 'null', v: null };
          if (!kids[i + 1]) out.warnings.push('Key "' + k.v + '" has no value.');
          v.push([k, val]);
          i++;
        }
        return { t: 'dict', v, raw };
      }
      case 'array': return { t: 'array', v: kids.map((c) => conv(c, depth + 1)), raw };
      case 'string': return { t: 'string', v: xmlText(el), raw };
      case 'integer': { const s = xmlText(el).trim(); let v; try { v = BigInt(s); if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) v = Number(v); } catch { v = s; out.warnings.push('Invalid integer "' + s + '".'); } return { t: 'int', v, raw }; }
      case 'real': return { t: 'real', v: Number(xmlText(el).trim()), raw };
      case 'true': return { t: 'bool', v: true, raw };
      case 'false': return { t: 'bool', v: false, raw };
      case 'date': { const d = new Date(xmlText(el).trim()); return { t: 'date', v: isNaN(d) ? NaN : d.getTime() / 1000 - MAC_EPOCH, raw }; }
      case 'data': { let v; try { v = fromB64(xmlText(el).replace(/\s+/g, '')); } catch { v = new Uint8Array(0); out.warnings.push('Invalid base64 in <data>.'); } return { t: 'data', v, raw }; }
      case 'key': return { t: 'string', v: xmlText(el), raw };
      default: out.warnings.push('Unknown plist element <' + el.name + '>.'); return { t: 'string', v: xmlText(el), raw };
    }
  }
  try { out.root = conv(top, 0); } catch (e) { out.error = e.message; }
  // XML plists encode UIDs as <dict><key>CF$UID</key><integer>n</integer></dict>
  (function fix(v) {
    if (!v || typeof v !== 'object') return;
    if (v.t === 'dict' && v.v.length === 1 && v.v[0][0].v === 'CF$UID' && v.v[0][1].t === 'int') { v.t = 'uid'; v.v = Number(v.v[0][1].v); return; }
    if (v.t === 'dict') for (const [, x] of v.v) fix(x);
    else if (v.t === 'array') for (const x of v.v) fix(x);
  })(out.root);
  return out;
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------
function scalarText(v) {
  switch (v.t) {
    case 'string': return v.v;
    case 'int': return String(v.v);
    case 'real': return diagFloat(v.v);
    case 'bool': return String(v.v);
    case 'date': return String(v.v);
    case 'data': return toHex(v.v);
    case 'uid': return String(v.v);
    case 'null': return 'null';
    case 'fill': return 'fill';
    case 'cycle': return '#' + v.v;
    default: return '';
  }
}

export function plistNode(v, key, seen = new Set()) {
  if (!v) return node(key, 'missing', '');
  const raw = v.raw;
  if (v.t === 'dict' || v.t === 'array' || v.t === 'set' || v.t === 'ordset') {
    if (seen.has(v)) return node(key, 'reference', 'object #' + v.id, { raw, note: 'same ' + v.t + ' as shown earlier' });
    seen.add(v);
    const kids = v.t === 'dict' ? v.v.map(([k, x]) => plistNode(x, k.t === 'string' ? k.v : scalarText(k), seen)) : v.v.map((x, i) => plistNode(x, String(i), seen));
    return node(key, v.t, undefined, { raw, children: kids, note: kids.length + (v.t === 'dict' ? ' keys' : ' items') + (v.id !== undefined ? ', object #' + v.id : '') });
  }
  if (v.t === 'cycle') return node(key, 'cycle', 'object #' + v.v, { flag: 'medium', note: 'reference back to an enclosing container' });
  const n = node(key, v.t, scalarText(v), { raw });
  if (v.t === 'date') n.note = macDate(v.v) + ' (seconds since 2001-01-01)';
  else if (v.t === 'data') n.note = v.v.length + ' bytes';
  else if (v.t === 'uid') n.note = 'UID (archive object reference)';
  return n;
}

function plistToText(v, indent = '', seen = new Set()) {
  const pad = indent + '  ';
  if (!v) return '';
  if (v.t === 'dict') {
    if (seen.has(v)) return '<ref #' + v.id + '>';
    seen.add(v);
    return v.v.length ? '{\n' + v.v.map(([k, x]) => pad + JSON.stringify(k.t === 'string' ? k.v : scalarText(k)) + ' = ' + plistToText(x, pad, seen) + ';').join('\n') + '\n' + indent + '}' : '{}';
  }
  if (v.t === 'array' || v.t === 'set' || v.t === 'ordset') {
    if (seen.has(v)) return '<ref #' + v.id + '>';
    seen.add(v);
    const o = v.t === 'array' ? '(' : v.t === 'set' ? '{set (' : '{ordset (';
    const c = v.t === 'array' ? ')' : ')}';
    return v.v.length ? o + '\n' + v.v.map((x) => pad + plistToText(x, pad, seen)).join(',\n') + '\n' + indent + c : o + c;
  }
  if (v.t === 'string') return JSON.stringify(v.v);
  if (v.t === 'data') return '<' + toHex(v.v) + '>';
  if (v.t === 'date') return macDate(v.v);
  if (v.t === 'uid') return 'UID(' + v.v + ')';
  return scalarText(v);
}

// ---------------------------------------------------------------------------
// NSKeyedArchiver
// ---------------------------------------------------------------------------
function dget(d, k) {
  if (!d || d.t !== 'dict') return undefined;
  for (const [kk, v] of d.v) if (kk.t === 'string' && kk.v === k) return v;
  return undefined;
}

const RISKY_CLASSES = /^(NSPredicate|NSComparisonPredicate|NSCompoundPredicate|NSExpression|NSFunctionExpression|NSKeyPathExpression|NSSelfExpression|NSBlockExpression|NSSortDescriptor|NSInvocation|NSScriptCommand|NSAppleScript|NSTask|NSURLRequest|NSFileWrapper)$/;

export function unflattenKeyedArchive(rootV) {
  if (!rootV || rootV.t !== 'dict') return null;
  const archiver = dget(rootV, '$archiver');
  const objects = dget(rootV, '$objects');
  const top = dget(rootV, '$top');
  if (!objects || objects.t !== 'array' || !top || top.t !== 'dict') return null;
  const classes = new Map();
  const findings = [];
  const expanded = new Map();
  const stack = new Set();
  const objs = objects.v;

  function className(cls) {
    if (!cls || cls.t !== 'dict') return '';
    const n = dget(cls, '$classname');
    const chain = dget(cls, '$classes');
    return { name: n && n.t === 'string' ? n.v : '?', chain: chain && chain.t === 'array' ? chain.v.map((x) => x.v).join(' : ') : '' };
  }
  function resolve(v, key, depth) {
    if (!v) return node(key, 'missing', '');
    if (v.t !== 'uid') return plainNode(v, key, depth);
    const idx = v.v;
    if (idx >= objs.length) { findings.push({ severity: 'medium', title: 'UID out of range', detail: 'UID ' + idx + ' >= ' + objs.length + ' archived objects.' }); return node(key, 'invalid UID', String(idx), { flag: 'medium' }); }
    const o = objs[idx];
    if (o.t === 'string' && o.v === '$null' && idx === 0) return node(key, 'nil', 'nil', { raw: o.raw });
    if (stack.has(idx)) return node(key, 'cycle', '$objects[' + idx + ']', { note: 'reference to an enclosing object', flag: 'info' });
    if (expanded.has(idx) && (o.t === 'dict' || o.t === 'array')) return node(key, 'reference', '$objects[' + idx + ']', { note: 'same object as ' + expanded.get(idx) });
    if (depth > 400) return node(key, 'too deep', '$objects[' + idx + ']', { flag: 'medium' });
    expanded.set(idx, key);
    stack.add(idx);
    try {
      return objectNode(o, idx, key, depth);
    } finally { stack.delete(idx); }
  }
  function plainNode(v, key, depth) {
    if (v.t === 'dict' || v.t === 'array') {
      const kids = v.t === 'dict' ? v.v.map(([k, x]) => resolve(x, k.v, depth + 1)) : v.v.map((x, i) => resolve(x, String(i), depth + 1));
      return node(key, v.t, undefined, { raw: v.raw, children: kids });
    }
    return plistNode(v, key);
  }
  function objectNode(o, idx, key, depth) {

    if (o.t !== 'dict') { const n = plistNode(o, key); n.note = (n.note ? n.note + '; ' : '') + '$objects[' + idx + ']'; return n; }
    const clsRef = dget(o, '$class');
    const cls = clsRef && clsRef.t === 'uid' && objs[clsRef.v] ? className(objs[clsRef.v]) : { name: '', chain: '' };
    const cn = cls.name || 'dictionary';
    if (cls.name) {
      classes.set(cls.name, (classes.get(cls.name) || 0) + 1);
    }
    const g = (k) => dget(o, k);
    const base = { raw: o.raw, note: (cls.chain || cn) + '; $objects[' + idx + ']' };
    if (/^NSMutableDictionary$|^NSDictionary$/.test(cn)) {
      const ks = g('NS.keys'), vs = g('NS.objects');
      const kids = [];
      if (ks && vs && ks.t === 'array' && vs.t === 'array') {
        ks.v.forEach((k, i) => {
          const kn = resolve(k, 'key', depth + 1);
          const label = kn.value !== undefined && kn.children === undefined ? kn.value : 'key ' + i;
          const vn = resolve(vs.v[i], label, depth + 1);
          if (kn.value === undefined || kn.children) vn.children = [kn, ...(vn.children || [])];
          kids.push(vn);
        });
      }
      return node(key, cn, undefined, { ...base, children: kids, note: kids.length + ' entries; ' + base.note });
    }
    if (/^NS(Mutable)?(Array|Set|OrderedSet)$/.test(cn)) {
      const vs = g('NS.objects');
      const kids = vs && vs.t === 'array' ? vs.v.map((x, i) => resolve(x, String(i), depth + 1)) : [];
      return node(key, cn, undefined, { ...base, children: kids, note: kids.length + ' items; ' + base.note });
    }
    if (/^NS(Mutable)?String$/.test(cn)) {
      const s = g('NS.string') || g('NS.bytes');
      return node(key, cn, s ? (s.t === 'data' ? utf8(s.v) : scalarText(s)) : '', base);
    }
    if (/^NS(Mutable)?Data$/.test(cn)) {
      const d = g('NS.data') || g('NS.bytes');
      const n = node(key, cn, d && d.t === 'data' ? toHex(d.v) : d ? scalarText(d) : '', { ...base, note: (d && d.t === 'data' ? d.v.length + ' bytes; ' : '') + base.note });
      if (d && d.t === 'data' && embeddableHint(d.v)) embedded.push({ label: 'NSData ' + key, bytes: d.v, hint: embeddableHint(d.v) });
      return n;
    }
    if (cn === 'NSDate') { const tm = g('NS.time'); const sec = tm ? Number(tm.v) : NaN; return node(key, cn, String(sec), { ...base, note: macDate(sec) + '; ' + base.note }); }
    if (cn === 'NSURL') {
      const bs = g('NS.base'), rel = g('NS.relative');
      const bn = bs ? resolve(bs, 'base', depth + 1) : null;
      const rn = rel ? resolve(rel, 'relative', depth + 1) : null;
      const val = (bn && bn.value && bn.type !== 'nil' ? bn.value : '') + (rn && rn.value ? rn.value : '');
      return node(key, cn, val, { ...base, children: [bn, rn].filter(Boolean) });
    }
    if (cn === 'NSUUID') { const u = g('NS.uuidbytes'); const h = u && u.t === 'data' ? toHex(u.v) : ''; return node(key, cn, h.length === 32 ? h.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-').toUpperCase() : h, base); }
    if (cn === 'NSNull') return node(key, cn, 'null', base);
    if (RISKY_CLASSES.test(cn)) findings.push({ severity: 'medium', title: 'Archived ' + cn, detail: 'Class with evaluation / invocation semantics; decoding it outside a secure-coding allow-list is a known attack surface.' });
    const kids = [];
    for (const [k, v] of o.v) { if (k.v === '$class') continue; kids.push(resolve(v, k.v, depth + 1)); }
    const n = node(key, cn, undefined, { ...base, children: kids });
    if (RISKY_CLASSES.test(cn)) n.flag = 'medium';
    return n;
  }
  const embedded = [];
  const topKids = top.v.map(([k, v]) => resolve(v, k.v, 0));
  const ver = dget(rootV, '$version');
  return {
    node: node('archive', 'NSKeyedArchiver', undefined, { children: topKids, note: (archiver ? archiver.v : '') + ' version ' + (ver ? ver.v : '?') + ', ' + objs.length + ' archived objects' }),
    classes, findings, embedded, archiver: archiver ? archiver.v : '', objects: objs.length, version: ver ? ver.v : '',
  };
}

function finish(res, root, kind) {
  if (!root) return;
  const ka = unflattenKeyedArchive(root);
  const rawNode = plistNode(root, 'plist');
  if (ka) {
    res.format = kind + ' (NSKeyedArchiver)';
    rawNode.key = 'raw plist';
    res.tree.children.push(ka.node, rawNode);
    sum(res, 'Archiver', ka.archiver + ' ' + ka.version);
    sum(res, 'Archived objects', ka.objects);
    sum(res, 'Classes', [...ka.classes.entries()].map(([k, v]) => k + (v > 1 ? ' x' + v : '')).join(', '));
    pushAll(res.findings, ka.findings);
    pushAll(res.embedded, ka.embedded);
  } else {
    res.tree = rawNode;
    (function walk(v, path, seen) {
      if (!v || seen.has(v)) return;
      if (v.t === 'dict' || v.t === 'array') { seen.add(v); (v.t === 'dict' ? v.v.map(([k, x]) => [k.v, x]) : v.v.map((x, i) => [String(i), x])).forEach(([k, x]) => walk(x, path + '/' + k, seen)); }
      else if (v.t === 'data') { const h = embeddableHint(v.v); if (h) res.embedded.push({ label: (h === 'bplist' ? 'nested binary plist ' : 'data ') + path, bytes: v.v, hint: h }); }
    })(root, '', new Set());
  }
  res.text = plistToText(root);
}

const bplistViewer = {
  id: 'bplist',
  label: 'Binary plist',
  group: 'Binary formats',
  detect(bytes) {
    if (!bytes || bytes.length < 8) return 0;
    if (bytes[0] === 0x62 && bytes[1] === 0x70 && bytes[2] === 0x6c && bytes[3] === 0x69 && bytes[4] === 0x73 && bytes[5] === 0x74) return bytes[6] === 0x30 && bytes[7] === 0x30 ? 0.99 : 0.7;
    return 0;
  },
  parse: safeParse('Binary plist', (bytes) => {
    const res = result('Binary plist');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const p = parseBplist(bytes);
    pushAll(res.warnings, p.warnings);
    if (p.trailer) {
      const tr = p.trailer;
      res.tree.children.push(node('trailer', 'trailer', undefined, { raw: rng(bytes.length - 32, 32), children: [
        node('offset int size', 'uint', String(tr.offsetIntSize)), node('object ref size', 'uint', String(tr.objectRefSize)),
        node('object count', 'uint', String(tr.numObjects)), node('top object', 'uint', String(tr.topObject)), node('offset table offset', 'uint', String(tr.offsetTableOffset)),
      ] }));
      sum(res, 'Version', 'bplist' + p.version);
      sum(res, 'Objects', tr.numObjects + (p.parsed !== tr.numObjects ? ' (' + p.parsed + ' reachable from the top object)' : ''));
      if (p.parsed < tr.numObjects && !p.error) res.warnings.push((tr.numObjects - p.parsed) + ' object(s) are not reachable from the top object.');
    }
    if (p.error) { res.warnings.push(p.error); res.tree.children.push(node('error', 'error', p.error, { flag: 'high' })); }
    if (p.root) {
      const trailerNode = res.tree.children.shift();
      finish(res, p.root, 'Binary plist');
      if (res.tree.type === 'root') res.tree.children.push(trailerNode);
      else res.tree = node('root', 'root', undefined, { children: [res.tree, trailerNode] });
      if (p.error) res.tree.children.push(node('error', 'error', p.error, { flag: 'high' }));
    }
    res.ok = !!p.root && !p.error;
    sum(res, 'Size', bytes.length + ' bytes');
    return res;
  }),
};

const xmlPlistViewer = {
  id: 'xml-plist',
  label: 'XML plist',
  group: 'Binary formats',
  detect(bytes, text) {
    if (text == null) return 0;
    const head = text.slice(0, 600);
    if (/<!DOCTYPE plist/i.test(head) || /<plist[\s>]/.test(head)) return 0.97;
    return 0;
  },
  parse: safeParse('XML plist', (bytes, text) => {
    const res = result('XML plist');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const p = parseXmlPlist(text != null ? text : utf8(bytes));
    pushAll(res.warnings, p.warnings);
    if (p.error) { res.warnings.push(p.error); res.tree.children.push(node('error', 'error', p.error, { flag: 'high' })); }
    if (p.root) finish(res, p.root, 'XML plist');
    res.ok = !!p.root && !p.error;
    sum(res, 'Size', bytes.length + ' bytes');
    return res;
  }),
};

export const VIEWERS = [bplistViewer, xmlPlistViewer];

export const OPS = [
  { id: 'view_bplist', name: 'Binary Plist Viewer', category: 'serialization', func: viewerOp(bplistViewer, 'Binary Plist Viewer'), params: [] },
  { id: 'view_xml_plist', name: 'XML Plist Viewer', category: 'serialization', func: viewerOp(xmlPlistViewer, 'XML Plist Viewer'), params: [] },
];

