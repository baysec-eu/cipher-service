/**
 * Schemaless Protocol Buffers and Thrift (binary + compact) viewers.
 *
 * Protobuf: field paths (1.3.2), varint shown as uint / int64 / sint (zigzag) / bool,
 * fixed32/64 as uint, int, float and double, strings vs bytes vs sub-messages with a
 * confidence score, packed repeated varint / fixed32 / fixed64 views, groups
 * (wire types 3/4), partial tree with a precise error, optional gRPC frame unwrapping.
 * Thrift: binary (strict and old message headers) and compact protocols without IDL,
 * message header (name, type, seqid), nested structs / lists / sets / maps; the
 * protocol is chosen by trying both.
 *
 * Exports: decodeProtobuf(bytes, opts) -> { fields: [node], error, frames, stats },
 *          decodeThrift(bytes, protocol?) -> { protocol, message, node, error, consumed },
 *          VIEWERS, OPS, PARAMS
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { isoFromUnix, inflateLimited, budgetOf } from './common.js';
import { treePlausibility, isWordy } from './serialUtil.js';
import { diagFloat, utf8Valid, utf8Decode, pushAll, embeddableHint, toHex } from './cborMsgpack.js';

const TD = new TextDecoder('utf-8');
function utf8Printable(b) {
  for (let i = 0; i < b.length; i++) { const c = b[i]; if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13) || c === 0x7f) return null; }
  if (!utf8Valid(b)) return null;
  const s = utf8Decode(b);
  // eslint-disable-next-line no-control-regex
  if (/[\u0080-\u009f]/.test(s)) return null;
  return s;
}

// ---------------------------------------------------------------------------
// Protocol Buffers
// ---------------------------------------------------------------------------
const WIRE = { 0: 'varint', 1: 'fixed64', 2: 'len', 3: 'start group', 4: 'end group', 5: 'fixed32' };
const MAX_FIELD = 536870911;

function readVarint(b, p, end) {
  let v = 0n, shift = 0n;
  const s = p;
  while (p < end) {
    const c = b[p++];
    v |= BigInt(c & 0x7f) << shift;
    if (!(c & 0x80)) return { v, p, n: p - s };
    shift += 7n;
    if (shift >= 70n) return null;
  }
  return null;
}

/** Parse exactly one field at p. Returns { field, p } or { error, errPos }. End-group tags return { endGroup: num, p, fs }. */
function scanField(b, p, end, depth) {
  const fs = p;
  const t = readVarint(b, p, end);
  if (!t) return { error: 'Truncated or overlong field key varint at offset ' + p, errPos: p };
  const num = Number(t.v >> 3n);
  const wire = Number(t.v & 7n);
  if (num < 1 || num > MAX_FIELD) return { error: 'Invalid field number ' + num + ' at offset ' + fs, errPos: fs };
  p = t.p;
  if (wire === 0) {
    const v = readVarint(b, p, end);
    if (!v) return { error: 'Truncated varint value of field ' + num + ' at offset ' + p, errPos: fs };
    return { field: { num, wire, fs, vs: p, ve: v.p, v: v.v }, p: v.p };
  }
  if (wire === 1 || wire === 5) {
    const n = wire === 1 ? 8 : 4;
    if (p + n > end) return { error: 'Truncated ' + WIRE[wire] + ' value of field ' + num + ' at offset ' + p + ' (needs ' + n + ' bytes, ' + (end - p) + ' remain)', errPos: fs };
    return { field: { num, wire, fs, vs: p, ve: p + n }, p: p + n };
  }
  if (wire === 2) {
    const l = readVarint(b, p, end);
    if (!l) return { error: 'Truncated length of field ' + num + ' at offset ' + p, errPos: fs };
    if (l.v > BigInt(end - l.p)) return { error: 'Length ' + l.v + ' of field ' + num + ' at offset ' + fs + ' exceeds the ' + (end - l.p) + ' remaining bytes', errPos: fs };
    return { field: { num, wire, fs, vs: l.p, ve: l.p + Number(l.v) }, p: l.p + Number(l.v) };
  }
  if (wire === 3) {
    if (depth > 100) return { error: 'Group nesting too deep at offset ' + fs, errPos: fs };
    const g = { num, wire, fs, vs: p, children: [] };
    let q = p;
    for (;;) {
      if (q >= end) { g.ve = end; g.partial = true; return { field: g, error: 'Group ' + num + ' starting at offset ' + fs + ' is not closed (no end-group tag)', errPos: fs, p: end }; }
      const r = scanField(b, q, end, depth + 1);
      if (r.endGroup !== undefined) {
        if (r.endGroup !== num) { g.ve = r.fs; g.partial = true; return { field: g, error: 'End group ' + r.endGroup + ' at offset ' + r.fs + ' does not match start group ' + num, errPos: r.fs, p: r.fs }; }
        g.ve = r.fs; g.afterEnd = r.p;
        return { field: g, p: r.p };
      }
      if (r.field) g.children.push(r.field);
      if (r.error) { g.ve = end; g.partial = true; return { field: g, error: r.error, errPos: r.errPos, p: end }; }
      q = r.p;
    }
  }
  if (wire === 4) return { endGroup: num, p, fs };
  return { error: 'Invalid wire type ' + wire + ' (field ' + num + ') at offset ' + fs, errPos: fs };
}

/** Structural parse of one message body; stops at the first defect (fields so far are kept). */
function scanMessage(b, start, end, strict, depth) {
  const fields = [];
  let p = start;
  while (p < end) {
    const r = scanField(b, p, end, depth);
    if (r.endGroup !== undefined) return { fields, error: 'Unexpected end-group tag for field ' + r.endGroup + ' at offset ' + r.fs, errPos: r.fs, p };
    if (r.field) fields.push(r.field);
    if (r.error) return { fields, error: r.error, errPos: r.errPos, p };
    p = r.p;
  }
  return { fields, error: null, errPos: p, p };
}

function findAfterGroup(b, g) {
  if (g.afterEnd !== undefined) return g.afterEnd;
  return g.ve;
}

/** Plausibility of a whole input being one protobuf message (field numbers, wire types, size). */
function protoPlausibility(bytes, nodes) {
  if (bytes.length > (8 << 20)) return 0.6; // large inputs: the scan below would be costly; detect already checked the head
  const sc = scanMessage(bytes, 0, bytes.length, false, 0);
  let s = subMessageScore(sc, bytes.length, false);
  if (!s) return 0;
  const f = sc.fields;
  if (f.every((x) => x.wire === 1 || x.wire === 5)) s -= 0.3;   // only fixed32/fixed64: random bytes look like this
  if (f.length === 1) s -= 0.2;
  if (f.length < 3 && bytes.length < 16) s -= 0.1;
  // evidence from the decoded tree: text fields, field numbers, opaque blobs
  let strings = 0, blobs = 0, total = 0, bigNum = 0;
  (function walk(list) {
    for (const n of list || []) {
      total++;
      if (n.type === 'string' && isWordy(n.value) && n.value.length >= 4) strings++;
      if (n.type === 'bytes' && n.value && n.value.length >= 16) blobs++;
      const last = Number(String(n.key).split('.').pop());
      if (last > 64) bigNum++;
      if (n.children && n.type !== 'packed varint' && !/^packed/.test(n.type)) walk(n.children);
    }
  })(nodes);
  if (!strings) s = Math.min(s, total >= 12 ? 0.6 : 0.45);
  if (!strings && blobs) s = Math.min(s, 0.45);
  if (bigNum > total / 3) s = Math.min(s, 0.4);
  return Math.max(0, Math.round(s * 100) / 100);
}

function subMessageScore(sc, len, printable) {
  if (sc.error || !sc.fields.length) return 0;
  let s = 1;
  let maxNum = 0;
  for (const f of sc.fields) if (f.num > maxNum) maxNum = f.num;
  if (maxNum > 10000) s -= 0.5; else if (maxNum > 1000) s -= 0.3; else if (maxNum > 100) s -= 0.1;
  if (sc.fields.some((f) => f.wire === 3)) s -= 0.2;
  if (len <= 2) s -= 0.3;
  if (printable) s -= 0.4;
  if (sc.fields.length === 1 && sc.fields[0].wire !== 2 && len > 12) s -= 0.2;
  return Math.max(0, Math.min(1, Math.round(s * 100) / 100));
}

function f32(b, p) { return new DataView(b.buffer, b.byteOffset + p, 4).getFloat32(0, true); }
function f64(b, p) { return new DataView(b.buffer, b.byteOffset + p, 8).getFloat64(0, true); }
function u32(b, p) { return new DataView(b.buffer, b.byteOffset + p, 4).getUint32(0, true); }
function u64(b, p) { return new DataView(b.buffer, b.byteOffset + p, 8).getBigUint64(0, true); }

function varintNote(v) {
  const notes = [];
  if (v >= 1n << 63n) notes.push('int64 ' + (v - (1n << 64n)).toString());
  else if (v >= 1n << 31n && v < 1n << 32n) notes.push('int32 ' + (v - (1n << 32n)).toString());
  const zz = (v >> 1n) ^ -(v & 1n);
  if (v > 1n) notes.push('sint ' + zz.toString());
  if (v === 0n || v === 1n) notes.push('bool ' + (v === 1n));
  const n = Number(v);
  if (n > 946684800 && n < 4102444800) notes.push('as Unix time ' + isoFromUnix(n));
  else if (n > 946684800000 && n < 4102444800000) notes.push('as Unix ms ' + isoFromUnix(n / 1000));
  return notes.join('; ');
}

function floatNote(x) {
  if (!Number.isFinite(x)) return String(x);
  return diagFloat(x);
}

function packedVarints(b, s, e) {
  const vals = [];
  let p = s;
  while (p < e) { const v = readVarint(b, p, e); if (!v) return null; vals.push(v.v); p = v.p; }
  return vals;
}

function plausibleFloats(b, s, e, size) {
  const n = (e - s) / size;
  let good = 0;
  for (let i = 0; i < n; i++) {
    const x = size === 4 ? f32(b, s + i * 4) : f64(b, s + i * 8);
    if (x === 0 || (Number.isFinite(x) && Math.abs(x) > 1e-12 && Math.abs(x) < 1e12)) good++;
  }
  return good === n;
}

function buildFields(b, fields, prefix, depth, ctx) {
  const out = [];
  const counts = new Map();
  for (const f of fields) counts.set(f.num, (counts.get(f.num) || 0) + 1);
  const seen = new Map();
  for (const f of fields) {
    const path = prefix ? prefix + '.' + f.num : String(f.num);
    const k = (seen.get(f.num) || 0);
    seen.set(f.num, k + 1);
    const rep = counts.get(f.num) > 1 ? ' #' + (k + 1) : '';
    const raw = rng(f.fs, (f.wire === 3 ? findAfterGroup(b, f, b.length) : f.ve) - f.fs);
    ctx.count++;
    if (depth > ctx.maxDepth) ctx.maxDepth = depth;
    let nd;
    if (f.wire === 0) {
      nd = node(path, 'varint', f.v.toString(), { raw, note: varintNote(f.v) });
    } else if (f.wire === 5) {
      const uv = u32(b, f.vs);
      const iv = uv | 0;
      nd = node(path, 'fixed32', String(uv), { raw, note: (iv !== uv ? 'int32 ' + iv + '; ' : '') + 'float ' + floatNote(f32(b, f.vs)) + '; hex ' + toHex(b.subarray(f.vs, f.ve)) });
    } else if (f.wire === 1) {
      const uv = u64(b, f.vs);
      const iv = uv >= 1n << 63n ? uv - (1n << 64n) : uv;
      nd = node(path, 'fixed64', uv.toString(), { raw, note: (iv !== uv ? 'int64 ' + iv + '; ' : '') + 'double ' + floatNote(f64(b, f.vs)) + '; hex ' + toHex(b.subarray(f.vs, f.ve)) });
    } else if (f.wire === 3) {
      nd = node(path, 'group', undefined, { raw, children: buildFields(b, f.children, path, depth + 1, ctx), note: f.children.length + ' fields, group', help: 'Deprecated group encoding (wire types 3 and 4).' + (f.partial ? '; incomplete' : '') });
    } else {
      nd = interpretLen(b, f, path, raw, depth, ctx);
    }
    if (rep) nd.note = (nd.note ? nd.note + '; ' : '') + 'repeated' + rep;
    out.push(nd);
  }
  return out;
}

function interpretLen(b, f, path, raw, depth, ctx) {
  const len = f.ve - f.vs;
  const data = b.subarray(f.vs, f.ve);
  if (len === 0) return node(path, 'empty', '""', { raw, note: 'zero-length: empty string, bytes or message' });
  const text = utf8Printable(data);
  const sc = depth < 64 ? scanMessage(b, f.vs, f.ve, true, depth + 1) : { error: 'too deep', fields: [] };
  const score = subMessageScore(sc, len, text != null);
  if (text != null && !(score >= 0.8)) {
    const nd = node(path, 'string', text, { raw, note: len + ' bytes' + (score > 0 ? '; also parses as a sub-message (confidence ' + score + ')' : '') });
    if (/^eyJ[\w-]+\.[\w-]*\.[\w-]*$/.test(text)) ctx.embedded.push({ label: 'field ' + path + ' (JWT)', text, hint: 'jwt' });
    return nd;
  }
  if (score >= 0.5) {
    return node(path, 'message', undefined, { raw, children: buildFields(b, sc.fields, path, depth + 1, ctx), note: sc.fields.length + ' fields, ' + len + ' bytes, sub-message confidence ' + score });
  }
  const nd = node(path, 'bytes', toHex(data), { raw, note: len + ' bytes' });
  if (len <= ctx.packedMax) {
    const alts = [];
    const pv = packedVarints(b, f.vs, f.ve);
    if (pv && pv.length >= 2 && pv.length < len) alts.push(node('as packed varint', 'packed varint', pv.map(String).join(', '), { note: pv.length + ' values' }));
    else if (pv && pv.length >= 2 && pv.every((v) => v < 128n)) alts.push(node('as packed varint', 'packed varint', pv.map(String).join(', '), { note: pv.length + ' single-byte values' }));
    if (len % 4 === 0 && len >= 8 && plausibleFloats(b, f.vs, f.ve, 4)) {
      const fl = [], ui = [];
      for (let i = f.vs; i < f.ve; i += 4) { fl.push(floatNote(f32(b, i))); ui.push(u32(b, i)); }
      alts.push(node('as packed fixed32', 'packed fixed32', ui.join(', '), { note: 'float: ' + fl.join(', ') }));
    }
    if (len % 8 === 0 && len >= 16 && plausibleFloats(b, f.vs, f.ve, 8)) {
      const fl = [], ui = [];
      for (let i = f.vs; i < f.ve; i += 8) { fl.push(floatNote(f64(b, i))); ui.push(u64(b, i).toString()); }
      alts.push(node('as packed fixed64', 'packed fixed64', ui.join(', '), { note: 'double: ' + fl.join(', ') }));
    }
    if (alts.length) nd.children = alts;
  } else { nd.note += '; no packed views'; nd.help = 'Packed-array views are computed only up to ' + ctx.packedMax + ' bytes (viewersProtoPackedMax).'; }
  { const h = embeddableHint(data); if (h) ctx.embedded.push({ label: 'field ' + path + ' bytes', bytes: data, hint: h }); }
  return nd;
}

function grpcFrames(b) {
  const frames = [];
  let p = 0;
  while (p < b.length) {
    if (p + 5 > b.length) return null;
    const flag = b[p];
    if (flag > 1) return null;
    const len = ((b[p + 1] << 24) | (b[p + 2] << 16) | (b[p + 3] << 8) | b[p + 4]) >>> 0;
    if (p + 5 + len > b.length) return null;
    frames.push({ flag, start: p, ds: p + 5, de: p + 5 + len });
    p += 5 + len;
  }
  return frames.length ? frames : null;
}

export function decodeProtobuf(bytes, opts = {}) {
  const ctx = { count: 0, maxDepth: 0, embedded: [], packedMax: opts.packedMax != null ? opts.packedMax : 4096 };
  const out = { fields: [], error: null, frames: null, stats: ctx, warnings: [] };
  const mode = opts.grpc || 'auto';
  const frames = mode === 'no' ? null : grpcFrames(bytes);
  if (frames && (mode === 'yes' || (frames.length >= 1 && frames.every((f) => f.de - f.ds > 0) && bytes[0] <= 1 && bytes[1] === 0))) {
    out.frames = frames.length;
    frames.forEach((fr, i) => {
      let body = bytes.subarray(fr.ds, fr.de);
      let base = fr.ds;
      const fn = node('gRPC frame ' + (i + 1), 'grpc frame', undefined, { raw: rng(fr.start, fr.de - fr.start), note: (fr.flag ? 'compressed, ' : '') + (fr.de - fr.ds) + ' bytes', children: [] });
      if (fr.flag) {
        let dec = null;
        const inf = inflateLimited(body, 'auto', budgetOf(opts), 'gRPC frame ' + (i + 1));
        if (inf.bytes.length && (!inf.error || inf.limited)) dec = inf.bytes;
        if (dec) { body = dec; base = -1; fn.note += ', inflated ' + dec.length + ' bytes' + (inf.limited ? ' (limit)' : ''); fn.help = 'Offsets inside this frame are relative to the inflated data.'; }
        else { out.warnings.push('Frame ' + (i + 1) + ' is flagged compressed but is not gzip/zlib/deflate.'); fn.children.push(node('data', 'bytes', toHex(body))); out.fields.push(fn); return; }
      }
      const sc = scanMessage(body, 0, body.length, false, 0);
      const kids = buildFields(body, sc.fields, '', 0, ctx);
      if (base >= 0) shift(kids, base);
      pushAll(fn.children, kids);
      if (sc.error) { out.error = 'Frame ' + (i + 1) + ': ' + sc.error; fn.children.push(node('error', 'error', sc.error, { flag: 'high' })); }
      out.fields.push(fn);
    });
    return out;
  }
  const sc = scanMessage(bytes, 0, bytes.length, false, 0);
  out.fields = buildFields(bytes, sc.fields, '', 0, ctx);
  if (sc.error) {
    out.error = sc.error;
    out.fields.push(node('error', 'error', sc.error, { flag: 'high', raw: rng(sc.errPos, bytes.length - sc.errPos), note: 'parsing stopped here; ' + (bytes.length - sc.errPos) + ' byte(s) not decoded' }));
  }
  return out;
}

function shift(nodes, by) {
  for (const n of nodes) { if (n.raw) n.raw = rng(n.raw.offset + by, n.raw.length); shift(n.children || [], by); }
}

function protoText(nodes, indent = '') {
  const L = [];
  for (const n of nodes) {
    const last = n.key.split('.').pop();
    if (n.type === 'message' || n.type === 'group' || n.type === 'grpc frame') {
      L.push(indent + (n.type === 'grpc frame' ? '# ' + n.key : last) + ' {');
      pushAll(L, protoText(n.children || [], indent + '  '));
      L.push(indent + '}');
    } else if (n.type === 'error') L.push(indent + '# error: ' + n.value);
    else if (n.type === 'string') L.push(indent + last + ': ' + JSON.stringify(n.value));
    else if (n.type === 'bytes') L.push(indent + last + ': 0x' + n.value);
    else if (n.type === 'empty') L.push(indent + last + ': ""');
    else L.push(indent + last + ': ' + n.value + (n.type === 'fixed32' || n.type === 'fixed64' ? '  # ' + n.type : ''));
  }
  return L;
}

const protobufViewer = {
  id: 'protobuf',
  label: 'Protocol Buffers (schemaless)',
  group: 'Binary formats',
  detect(bytes, text) {
    if (!bytes || bytes.length < 2 || text != null) return 0;
    // empty gRPC frames (all-zero prefix) are not evidence; avoids walking millions of them
    const fr = bytes.length >= 5 && (bytes[1] | bytes[2] | bytes[3] | bytes[4]) ? grpcFrames(bytes) : null;
    if (fr && bytes[1] === 0 && fr.every((f) => f.de > f.ds)) {
      const sc = scanMessage(bytes, fr[0].ds, fr[0].de, true, 0);
      if (!sc.error && sc.fields.length) return 0.6;
    }
    const sc = scanMessage(bytes, 0, bytes.length, true, 0);
    if (sc.error || !sc.fields.length) return 0;
    const small = sc.fields.every((f) => f.num <= 64);
    if (sc.fields.length >= 2 && small && bytes.length >= 4) return sc.fields.some((f) => f.wire === 2) ? 0.35 : 0.25;
    return 0.1;
  },
  parse: safeParse('Protobuf', (bytes, text, opts) => {
    const res = result('Protocol Buffers (schemaless)');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeProtobuf(bytes, opts);
    res.tree.children = d.fields;
    res.ok = d.fields.length > 0 && !d.error;
    res.plausibility = d.frames ? 0.9 : protoPlausibility(bytes, d.fields);
    if (d.frames) res.format = 'gRPC message stream (' + d.frames + ' frame' + (d.frames > 1 ? 's' : '') + ', protobuf)';
    if (d.error) res.warnings.push(d.error);
    pushAll(res.warnings, d.warnings);
    sum(res, 'Top-level fields', d.frames ? '' : d.fields.filter((n) => n.type !== 'error').length);
    sum(res, 'Field numbers', d.frames ? '' : [...new Set(d.fields.filter((n) => n.type !== 'error').map((n) => n.key))].join(', '));
    sum(res, 'Fields decoded', d.stats.count);
    sum(res, 'Max depth', d.stats.maxDepth + 1);
    sum(res, 'Size', bytes.length + ' bytes');
    pushAll(res.embedded, d.stats.embedded);
    res.text = protoText(d.fields).join('\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// Thrift
// ---------------------------------------------------------------------------
class TStop extends Error {}
const MSG_TYPES = { 1: 'CALL', 2: 'REPLY', 3: 'EXCEPTION', 4: 'ONEWAY' };
const BIN_T = { 2: 'bool', 3: 'byte', 4: 'double', 6: 'i16', 8: 'i32', 10: 'i64', 11: 'string', 12: 'struct', 13: 'map', 14: 'set', 15: 'list', 16: 'uuid' };
const CMP_T = { 1: 'bool', 2: 'bool', 3: 'byte', 4: 'i16', 5: 'i32', 6: 'i64', 7: 'double', 8: 'string', 9: 'list', 10: 'set', 11: 'map', 12: 'struct', 13: 'uuid' };

function strNode(key, data, raw) {
  const t = utf8Printable(data);
  return t != null ? node(key, 'string', t, { raw, note: data.length + ' bytes' }) : node(key, 'binary', toHex(data), { raw, note: data.length + ' bytes' });
}

function thriftBinary(b, withMessage) {
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const st = { p: 0, error: null, count: 0 };
  const need = (n, what) => { if (!(n >= 0) || st.p < 0 || st.p + n > b.length) { st.error = 'Truncated ' + what + ' at offset ' + st.p + ' (needs ' + n + ' bytes, ' + (b.length - st.p) + ' remain)'; throw new TStop(); } };
  const i32 = () => { need(4, 'i32'); const v = dv.getInt32(st.p); st.p += 4; return v; };
  function value(t, key, depth) {
    if (depth > 200) { st.error = 'Nesting deeper than 200 at offset ' + st.p; throw new TStop(); }
    const s = st.p;
    st.count++;
    const R = () => rng(s, st.p - s);
    switch (t) {
      case 2: { need(1, 'bool'); const v = b[st.p++]; return node(key, 'bool', v ? 'true' : 'false', { raw: R() }); }
      case 3: { need(1, 'byte'); const v = dv.getInt8(st.p); st.p++; return node(key, 'byte', String(v), { raw: R() }); }
      case 4: { need(8, 'double'); const v = dv.getFloat64(st.p); st.p += 8; return node(key, 'double', diagFloat(v), { raw: R() }); }
      case 6: { need(2, 'i16'); const v = dv.getInt16(st.p); st.p += 2; return node(key, 'i16', String(v), { raw: R() }); }
      case 8: { const v = i32(); return node(key, 'i32', String(v), { raw: R() }); }
      case 10: { need(8, 'i64'); const v = dv.getBigInt64(st.p); st.p += 8; const n = node(key, 'i64', v.toString(), { raw: R() }); const x = Number(v); if (x > 946684800000 && x < 4102444800000) n.note = 'as Unix ms ' + isoFromUnix(x / 1000); else if (x > 946684800 && x < 4102444800) n.note = 'as Unix time ' + isoFromUnix(x); return n; }
      case 11: { const l = i32(); if (l < 0 || l > b.length - st.p) { st.error = 'String length ' + l + ' at offset ' + s + ' exceeds the remaining ' + (b.length - st.p) + ' bytes'; throw new TStop(); } const d = b.subarray(st.p, st.p + l); st.p += l; return strNode(key, d, R()); }
      case 16: { need(16, 'uuid'); const h = toHex(b.subarray(st.p, st.p + 16)); st.p += 16; return node(key, 'uuid', h.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-'), { raw: R() }); }
      case 12: return struct(key, depth);
      case 13: {
        need(6, 'map header');
        const kt = b[st.p], vt = b[st.p + 1]; st.p += 2;
        const n = i32();
        if (n < 0 || n > b.length - st.p) { st.error = 'Map size ' + n + ' at offset ' + s + ' is impossible'; throw new TStop(); }
        if (n && (!BIN_T[kt] || !BIN_T[vt])) { st.error = 'Unknown map key/value type ' + kt + '/' + vt + ' at offset ' + s; throw new TStop(); }
        const kids = [];
        const nd = node(key, 'map<' + (BIN_T[kt] || kt) + ',' + (BIN_T[vt] || vt) + '>', undefined, { children: kids, note: n + ' entries' });
        try { for (let i = 0; i < n; i++) { const k = value(kt, 'key', depth + 1); const v = value(vt, k.value !== undefined && !k.children ? k.value : 'value ' + i, depth + 1); if (k.children) v.children = [k, ...(v.children || [])]; kids.push(v); } }
        catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        nd.raw = R();
        return nd;
      }
      case 14: case 15: {
        need(5, 'list header');
        const et = b[st.p]; st.p++;
        const n = i32();
        if (n < 0 || n > b.length - st.p) { st.error = (t === 14 ? 'Set' : 'List') + ' size ' + n + ' at offset ' + s + ' is impossible'; throw new TStop(); }
        if (n && !BIN_T[et]) { st.error = 'Unknown element type ' + et + ' at offset ' + s; throw new TStop(); }
        const kids = [];
        const nd = node(key, (t === 14 ? 'set' : 'list') + '<' + (BIN_T[et] || et) + '>', undefined, { children: kids, note: n + ' elements' });
        try { for (let i = 0; i < n; i++) kids.push(value(et, String(i), depth + 1)); }
        catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        nd.raw = R();
        return nd;
      }
      default: st.error = 'Unknown field type ' + t + ' at offset ' + s; throw new TStop();
    }
  }
  function struct(key, depth) {
    const s = st.p;
    const kids = [];
    const nd = node(key, 'struct', undefined, { children: kids });
    try {
      for (;;) {
        need(1, 'field type');
        const t = b[st.p];
        if (t === 0) { st.p++; break; }
        st.p++;
        need(2, 'field id');
        const id = dv.getInt16(st.p); st.p += 2;
        if (!BIN_T[t]) { st.error = 'Unknown field type ' + t + ' (field ' + id + ') at offset ' + (st.p - 3); throw new TStop(); }
        const v = value(t, 'field ' + id, depth + 1);
        v.raw = rng(v.raw.offset - 3, v.raw.length + 3);
        kids.push(v);
      }
    } catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
    nd.raw = rng(s, st.p - s);
    nd.note = kids.length + ' fields';
    return nd;
  }
  const out = { protocol: 'binary', message: null, node: null, error: null };
  try {
    if (withMessage) {
      const s = st.p;
      const v = i32();
      let name, type, seq;
      if (v < 0) {
        if ((v & 0xffff0000) !== (0x80010000 | 0)) { st.error = 'Bad binary protocol version 0x' + (v >>> 0).toString(16); throw new TStop(); }
        type = v & 0xff;
        const l = i32(); need(l < 0 ? 0 : l, 'method name');
        name = TD.decode(b.subarray(st.p, st.p + l)); st.p += l;
        seq = i32();
        out.protocol = 'binary (strict)';
      } else {
        if (v > b.length - st.p) { st.error = 'Message name length ' + v + ' too large'; throw new TStop(); }
        name = TD.decode(b.subarray(st.p, st.p + v)); st.p += v;
        need(1, 'message type'); type = b[st.p++];
        seq = i32();
        out.protocol = 'binary (old, non-strict)';
      }
      out.message = { name, type, typeName: MSG_TYPES[type] || 'type ' + type, seq, raw: rng(s, st.p - s) };
    }
    out.node = struct('body', 0);
  } catch (e) {
    if (!(e instanceof TStop)) throw e;
    out.error = st.error;
    out.node = e.partial || null;
  }
  out.consumed = st.p;
  out.count = st.count;
  return out;
}

function thriftCompact(b, withMessage) {
  const st = { p: 0, error: null, count: 0 };
  const need = (n, what) => { if (!(n >= 0) || st.p < 0 || st.p + n > b.length) { st.error = 'Truncated ' + what + ' at offset ' + st.p + ' (needs ' + n + ' bytes, ' + (b.length - st.p) + ' remain)'; throw new TStop(); } };
  const uvar = () => {
    let v = 0n, sh = 0n;
    for (;;) {
      need(1, 'varint');
      const c = b[st.p++];
      v |= BigInt(c & 0x7f) << sh;
      if (!(c & 0x80)) return v;
      sh += 7n;
      if (sh > 63n) { st.error = 'Varint too long at offset ' + st.p; throw new TStop(); }
    }
  };
  const zz = () => { const v = uvar(); return (v >> 1n) ^ -(v & 1n); };
  function value(t, key, depth, boolVal) {
    if (depth > 200) { st.error = 'Nesting deeper than 200 at offset ' + st.p; throw new TStop(); }
    const s = st.p;
    st.count++;
    const R = () => rng(s, st.p - s);
    switch (t) {
      case 1: case 2:
        if (boolVal !== undefined) return node(key, 'bool', boolVal ? 'true' : 'false');
        need(1, 'bool'); { const v = b[st.p++]; return node(key, 'bool', v === 1 ? 'true' : 'false', { raw: R() }); }
      case 3: { need(1, 'byte'); const v = b[st.p] > 127 ? b[st.p] - 256 : b[st.p]; st.p++; return node(key, 'byte', String(v), { raw: R() }); }
      case 4: case 5: { const v = zz(); return node(key, t === 4 ? 'i16' : 'i32', v.toString(), { raw: R() }); }
      case 6: { const v = zz(); const n = node(key, 'i64', v.toString(), { raw: R() }); const x = Number(v); if (x > 946684800000 && x < 4102444800000) n.note = 'as Unix ms ' + isoFromUnix(x / 1000); else if (x > 946684800 && x < 4102444800) n.note = 'as Unix time ' + isoFromUnix(x); return n; }
      case 7: { need(8, 'double'); const v = new DataView(b.buffer, b.byteOffset + st.p, 8).getFloat64(0, true); st.p += 8; return node(key, 'double', diagFloat(v), { raw: R() }); }
      case 8: { const l = Number(uvar()); if (l > b.length - st.p) { st.error = 'Binary length ' + l + ' at offset ' + s + ' exceeds the remaining ' + (b.length - st.p) + ' bytes'; throw new TStop(); } const d = b.subarray(st.p, st.p + l); st.p += l; return strNode(key, d, R()); }
      case 13: { need(16, 'uuid'); const h = toHex(b.subarray(st.p, st.p + 16)); st.p += 16; return node(key, 'uuid', h.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-'), { raw: R() }); }
      case 12: return struct(key, depth);
      case 9: case 10: {
        need(1, 'list header');
        const h = b[st.p++];
        let n = h >> 4;
        const et = h & 15;
        if (n === 15) n = Number(uvar());
        if (n > b.length - st.p + (et === 1 || et === 2 ? 0 : 0) && n > 0 && !(et === 1 || et === 2)) { st.error = (t === 10 ? 'Set' : 'List') + ' size ' + n + ' at offset ' + s + ' is impossible'; throw new TStop(); }
        if (n && !CMP_T[et]) { st.error = 'Unknown element type ' + et + ' at offset ' + s; throw new TStop(); }
        const kids = [];
        const nd = node(key, (t === 10 ? 'set' : 'list') + '<' + (CMP_T[et] || et) + '>', undefined, { children: kids, note: n + ' elements' });
        try { for (let i = 0; i < n; i++) kids.push(value(et, String(i), depth + 1)); }
        catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        nd.raw = R();
        return nd;
      }
      case 11: {
        const n = Number(uvar());
        let kt = 0, vt = 0;
        if (n) { need(1, 'map types'); kt = b[st.p] >> 4; vt = b[st.p] & 15; st.p++; }
        if (n > b.length - st.p) { st.error = 'Map size ' + n + ' at offset ' + s + ' is impossible'; throw new TStop(); }
        if (n && (!CMP_T[kt] || !CMP_T[vt])) { st.error = 'Unknown map key/value type ' + kt + '/' + vt + ' at offset ' + s; throw new TStop(); }
        const kids = [];
        const nd = node(key, 'map<' + (CMP_T[kt] || kt) + ',' + (CMP_T[vt] || vt) + '>', undefined, { children: kids, note: n + ' entries' });
        try { for (let i = 0; i < n; i++) { const k = value(kt, 'key', depth + 1); const v = value(vt, k.value !== undefined && !k.children ? k.value : 'value ' + i, depth + 1); if (k.children) v.children = [k, ...(v.children || [])]; kids.push(v); } }
        catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
        nd.raw = R();
        return nd;
      }
      default: st.error = 'Unknown compact type ' + t + ' at offset ' + s; throw new TStop();
    }
  }
  function struct(key, depth) {
    const s = st.p;
    const kids = [];
    const nd = node(key, 'struct', undefined, { children: kids });
    let last = 0;
    try {
      for (;;) {
        need(1, 'field header');
        const fs = st.p;
        const h = b[st.p++];
        if (h === 0) break;
        const t = h & 15;
        const delta = h >> 4;
        let id;
        if (delta) id = last + delta;
        else id = Number(zz());
        if (id < -32768 || id > 32767) { st.error = 'Field id ' + id + ' out of i16 range at offset ' + fs; throw new TStop(); }
        last = id;
        if (!CMP_T[t]) { st.error = 'Unknown compact type ' + t + ' (field ' + id + ') at offset ' + fs; throw new TStop(); }
        const v = value(t, 'field ' + id, depth + 1, t === 1 ? true : t === 2 ? false : undefined);
        v.raw = rng(fs, st.p - fs);
        kids.push(v);
      }
    } catch (e) { nd.raw = rng(s, b.length - s); if (e instanceof TStop) { if (e.partial) kids.push(e.partial); e.partial = nd; } throw e; }
    nd.raw = rng(s, st.p - s);
    nd.note = kids.length + ' fields';
    return nd;
  }
  const out = { protocol: 'compact', message: null, node: null, error: null };
  try {
    if (withMessage) {
      const s = st.p;
      need(2, 'message header');
      if (b[0] !== 0x82) { st.error = 'Compact protocol id 0x82 expected at offset 0'; throw new TStop(); }
      const vt = b[1];
      st.p = 2;
      const seq = Number(uvar());
      const l = Number(uvar());
      need(l, 'method name');
      const name = TD.decode(b.subarray(st.p, st.p + l)); st.p += l;
      const type = vt >> 5;
      out.message = { name, type, typeName: MSG_TYPES[type] || 'type ' + type, seq, version: vt & 0x1f, raw: rng(s, st.p - s) };
    }
    out.node = struct('body', 0);
  } catch (e) {
    if (!(e instanceof TStop)) throw e;
    out.error = st.error;
    out.node = e.partial || null;
  }
  out.consumed = st.p;
  out.count = st.count;
  return out;
}

function thriftScore(r, len) {
  if (!r.node) return -1;
  let s = r.consumed === len && !r.error ? 10 : r.error ? 0 : 5;
  if (r.message) s += 3;
  let bad = 0;
  (function walk(n) { const m = /^field (-?\d+)$/.exec(n.key); if (m && (Number(m[1]) <= 0 || Number(m[1]) > 1000)) bad++; for (const c of n.children || []) walk(c); })(r.node);
  return s - Math.min(5, bad) + Math.min(2, r.count / 10);
}

export function decodeThrift(bytes, protocol = 'auto') {
  const strictBin = bytes.length >= 4 && bytes[0] === 0x80 && bytes[1] === 0x01;
  const cmpMsg = bytes.length >= 2 && bytes[0] === 0x82 && (bytes[1] & 0x1f) === 1;
  const tries = [];
  if (protocol === 'binary' || protocol === 'auto') {
    if (strictBin) tries.push(thriftBinary(bytes, true));
    else { tries.push(thriftBinary(bytes, false)); if (protocol === 'binary') tries.push(thriftBinary(bytes, true)); }
  }
  if (protocol === 'compact' || protocol === 'auto') {
    if (cmpMsg) tries.push(thriftCompact(bytes, true));
    else tries.push(thriftCompact(bytes, false));
  }
  if (protocol === 'auto' && !strictBin && bytes.length > 8) {
    // old non-strict message header: i32 name length + printable name
    const l = (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3];
    if (l > 0 && l < 256 && l + 9 <= bytes.length && utf8Printable(bytes.subarray(4, 4 + l))) tries.push(thriftBinary(bytes, true));
  }
  let best = tries[0];
  for (const t of tries) if (thriftScore(t, bytes.length) > thriftScore(best, bytes.length)) best = t;
  return best;
}

function thriftDetect(bytes, text) {
  if (!bytes || bytes.length < 3 || text != null) return 0;
  if (bytes[0] === 0x80 && bytes[1] === 0x01 && bytes[2] === 0x00 && bytes[3] >= 1 && bytes[3] <= 4) {
    const r = thriftBinary(bytes, true);
    return !r.error && r.consumed === bytes.length ? 0.9 : 0.5;
  }
  if (bytes[0] === 0x82 && (bytes[1] & 0x1f) === 1 && (bytes[1] >> 5) >= 1 && (bytes[1] >> 5) <= 4) {
    const r = thriftCompact(bytes, true);
    return !r.error && r.consumed === bytes.length ? 0.85 : 0.4;
  }
  if (bytes.length > (1 << 20)) return 0;
  const r = decodeThrift(bytes);
  if (r.error || r.consumed !== bytes.length || !r.node || !r.node.children || r.node.children.length < 2) return 0;
  return 0.2;
}

const thriftViewer = {
  id: 'thrift',
  label: 'Thrift (binary / compact)',
  group: 'Binary formats',
  detect(bytes, text) {
    try { return thriftDetect(bytes, text); } catch { return 0; }
  },
  parse: safeParse('Thrift', (bytes, text, opts) => {
    const res = result('Thrift');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const r = decodeThrift(bytes, opts.protocol || 'auto');
    res.format = 'Thrift ' + r.protocol + ' protocol' + (r.message ? ' message' : ' struct');
    if (r.message) {
      const m = r.message;
      res.tree.children.push(node('message', 'message header', m.name, { raw: m.raw, children: [node('name', 'string', m.name), node('type', 'uint', String(m.type), { note: m.typeName }), node('seqid', 'int', String(m.seq))] }));
      sum(res, 'Method', m.name);
      sum(res, 'Message type', m.typeName);
      sum(res, 'Sequence id', m.seq);
      if (m.type === 2 && r.node) for (const c of r.node.children || []) if (c.key === 'field 0') c.note = (c.note ? c.note + '; ' : '') + 'success (return value)'; else if (/^field \d+$/.test(c.key)) c.note = (c.note ? c.note + '; ' : '') + 'declared exception';
      if (m.type === 3) finding(res, 'info', 'Thrift application exception', 'Reply carries a TApplicationException (field 1 message, field 2 type).');
    }
    if (r.node) res.tree.children.push(r.node);
    if (r.error) { res.warnings.push(r.error); res.tree.children.push(node('error', 'error', r.error, { flag: 'high', raw: rng(r.consumed, bytes.length - r.consumed) })); }
    else if (r.consumed < bytes.length) res.warnings.push((bytes.length - r.consumed) + ' trailing byte(s) after the struct at offset ' + r.consumed + '.');
    res.ok = !!r.node && !r.error;
    if (!r.error && r.consumed < bytes.length) res.trailing = bytes.length - r.consumed;
    // a message header is strong evidence; a bare struct is only plausible with structure and text
    res.plausibility = r.message ? 1 : treePlausibility(r.node ? [r.node] : [], { scalarScore: 0.2 });
    sum(res, 'Protocol', r.protocol);
    sum(res, 'Values', r.count);
    sum(res, 'Size', bytes.length + ' bytes');
    return res;
  }),
};

export const VIEWERS = [protobufViewer, thriftViewer];

export const PARAMS = {
  viewersProtoGrpc: { type: 'select', label: 'gRPC framing', description: 'Unwrap 5-byte gRPC length-prefixed frames', default: 'auto', options: [{ value: 'auto', label: 'Auto-detect' }, { value: 'yes', label: 'Always' }, { value: 'no', label: 'Never' }] },
  viewersProtoPackedMax: { type: 'number', label: 'Packed view limit (bytes)', description: 'Longest bytes field for which packed varint / fixed32 / fixed64 alternative views are computed', default: 4096 },
  viewersThriftProtocol: { type: 'select', label: 'Thrift protocol', description: 'Wire protocol; auto tries binary and compact', default: 'auto', options: [{ value: 'auto', label: 'Auto-detect' }, { value: 'binary', label: 'Binary' }, { value: 'compact', label: 'Compact' }] },
};

export const OPS = [
  { id: 'view_protobuf', name: 'Protobuf Viewer (deep, schemaless)', category: 'dataformat', func: viewerOp(protobufViewer, 'Protobuf Viewer', (grpc, packedMax) => ({ grpc: grpc || 'auto', packedMax: packedMax === undefined || packedMax === '' || packedMax === null ? 4096 : Number(packedMax) })), params: ['viewersProtoGrpc', 'viewersProtoPackedMax'] },
  { id: 'view_thrift', name: 'Thrift Viewer (schemaless)', category: 'serialization', func: viewerOp(thriftViewer, 'Thrift Viewer', (protocol) => ({ protocol: protocol || 'auto' })), params: ['viewersThriftProtocol'] },
];
