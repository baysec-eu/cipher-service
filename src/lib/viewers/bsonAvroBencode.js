/**
 * BSON, Bencode and Avro object container viewers.
 *
 * BSON: every element type (incl. deprecated ones), ObjectId timestamp, Decimal128
 * (IEEE 754-2008 BID), binary subtypes, regex, code with scope, timestamps,
 * min/max keys; several concatenated documents (BSON sequence / mongodump file).
 * Bencode: torrent-aware (info hash v1 SHA-1 / v2 SHA-256, pieces as hash list,
 * announce, dates). Avro: container header, metadata, schema, codec, sync marker,
 * blocks, and records decoded with the embedded writer schema (null, deflate,
 * snappy, zstandard codecs).
 *
 * Exports: decodeBson(bytes), decodeBencode(bytes), decodeAvro(bytes), decimal128ToString(bytes16),
 *          snappyDecompress(bytes), VIEWERS, OPS
 */

import { Decompress as ZstdStream } from 'fzstd';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { toB64, isoFromUnix, inflateLimited, budgetOf } from './common.js';
import { diagFloat, utf8Valid, utf8Decode, pushAll, embeddableHint, toHex } from './cborMsgpack.js';

class Stop extends Error {}

function utf8Fatal(bytes) {
  return { s: utf8Decode(bytes), ok: utf8Valid(bytes) };
}

function isoMs(ms) {
  const n = Number(ms);
  if (!isFinite(n) || Math.abs(n) > 8.64e15) return '';
  return new Date(n).toISOString();
}

// ---------------------------------------------------------------------------
// BSON
// ---------------------------------------------------------------------------
const BSON_TYPES = {
  0x01: 'double', 0x02: 'string', 0x03: 'document', 0x04: 'array', 0x05: 'binary', 0x06: 'undefined (deprecated)', 0x07: 'ObjectId', 0x08: 'boolean',
  0x09: 'UTC datetime', 0x0a: 'null', 0x0b: 'regex', 0x0c: 'DBPointer (deprecated)', 0x0d: 'JavaScript code', 0x0e: 'symbol (deprecated)',
  0x0f: 'JavaScript code with scope (deprecated)', 0x10: 'int32', 0x11: 'timestamp', 0x12: 'int64', 0x13: 'decimal128', 0xff: 'min key', 0x7f: 'max key',
};
const BIN_SUBTYPES = { 0: 'generic', 1: 'function', 2: 'binary (old)', 3: 'UUID (old)', 4: 'UUID', 5: 'MD5', 6: 'encrypted (CSFLE)', 7: 'compressed column', 8: 'sensitive', 9: 'vector' };

/** Decimal128 (BID) -> string per the BSON decimal128 specification. */
export function decimal128ToString(b) {
  let lo = 0n, hi = 0n;
  for (let i = 7; i >= 0; i--) lo = (lo << 8n) | BigInt(b[i]);
  for (let i = 15; i >= 8; i--) hi = (hi << 8n) | BigInt(b[i]);
  const neg = (hi >> 63n) & 1n;
  const comb = (hi >> 58n) & 0x1fn;
  if (comb === 0x1en) return (neg ? '-' : '') + 'Infinity';
  if (comb === 0x1fn) return 'NaN';
  let exp, coef;
  if (((hi >> 61n) & 3n) === 3n) { exp = Number((hi >> 47n) & 0x3fffn); coef = 0n; }
  else { exp = Number((hi >> 49n) & 0x3fffn); coef = ((hi & 0x1ffffffffffffn) << 64n) | lo; }
  if (coef > 9999999999999999999999999999999999n) coef = 0n;
  exp -= 6176;
  const digits = coef.toString();
  const adj = exp + digits.length - 1;
  let s;
  if (exp > 0 || adj < -6) {
    s = digits[0] + (digits.length > 1 ? '.' + digits.slice(1) : '') + 'E' + (adj >= 0 ? '+' : '') + adj;
  } else if (exp === 0) s = digits;
  else {
    const k = -exp;
    s = digits.length > k ? digits.slice(0, digits.length - k) + '.' + digits.slice(digits.length - k) : '0.' + '0'.repeat(k - digits.length) + digits;
  }
  return (neg ? '-' : '') + s;
}

function bsonDoc(b, pos, end, key, depth, isArray, ctx, path) {
  const R = (o, n) => rng(o, n);
  if (depth > 200) { ctx.error = 'Nesting deeper than 200 at offset ' + pos; throw new Stop(); }
  if (pos + 5 > end) { ctx.error = 'Truncated document at offset ' + pos + ': needs at least 5 bytes, ' + (end - pos) + ' remain'; throw new Stop(); }
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const len = dv.getInt32(pos, true);
  const kids = [];
  const nd = node(key, isArray ? 'array' : 'document', undefined, { raw: R(pos, Math.max(0, Math.min(len, end - pos))), children: kids });
  const value = isArray ? [] : {};
  if (len < 5 || pos + len > end) {
    ctx.error = 'Document at offset ' + pos + ' declares length ' + len + ' but ' + (end - pos) + ' bytes are available';
    const e = new Stop(); e.partial = nd; throw e;
  }
  const dend = pos + len;
  let p = pos + 4;
  const keys = new Set();
  let idx = 0;
  try {
    while (p < dend - 1) {
      const t = b[p];
      const es = p;
      p++;
      let q = p;
      while (q < dend && b[q] !== 0) q++;
      if (q >= dend) { ctx.error = 'Unterminated element name at offset ' + p; throw new Stop(); }
      const name = utf8Fatal(b.subarray(p, q)).s;
      p = q + 1;
      if (keys.has(name)) ctx.findings.push({ severity: 'medium', title: 'Duplicate key', detail: '"' + name + '" in document at offset ' + pos + ' (drivers disagree which value wins).', path: path + '.' + name });
      keys.add(name);
      if (isArray && name !== String(idx)) ctx.warnings.push('Array at offset ' + pos + ' has key "' + name + '" where "' + idx + '" was expected.');
      idx++;
      const need = (n, what) => { if (p + n > dend) { ctx.error = 'Truncated ' + what + ' "' + name + '" at offset ' + es + ': needs ' + n + ' bytes, ' + (dend - p) + ' remain in the document'; throw new Stop(); } };
      const str = (what) => {
        need(4, what);
        const l = dv.getInt32(p, true);
        if (l < 1 || p + 4 + l > dend) { ctx.error = 'Bad string length ' + l + ' for "' + name + '" at offset ' + p; throw new Stop(); }
        if (b[p + 4 + l - 1] !== 0) ctx.warnings.push('String "' + name + '" at offset ' + p + ' is not NUL-terminated.');
        const t2 = utf8Fatal(b.subarray(p + 4, p + 4 + l - 1));
        if (!t2.ok) ctx.findings.push({ severity: 'medium', title: 'Invalid UTF-8 string', detail: '"' + name + '" at offset ' + p });
        p += 4 + l;
        return t2.s;
      };
      const cstr = () => { let z = p; while (z < dend && b[z] !== 0) z++; if (z >= dend) { ctx.error = 'Unterminated C string at offset ' + p; throw new Stop(); } const s = utf8Fatal(b.subarray(p, z)).s; p = z + 1; return s; };
      ctx.count++;
      let child;
      let v;
      const tname = BSON_TYPES[t];
      switch (t) {
        case 0x01: need(8, 'double'); v = dv.getFloat64(p, true); p += 8; child = node(name, 'double', diagFloat(v)); v = { $f: v }; break;
        case 0x02: v = str('string'); child = node(name, 'string', v); break;
        case 0x03: case 0x04: {
          const r = bsonDoc(b, p, dend, name, depth + 1, t === 0x04, ctx, path + '.' + name);
          p = r.end; child = r.node; v = r.value; break;
        }
        case 0x05: {
          need(5, 'binary');
          const l = dv.getInt32(p, true);
          const st = b[p + 4];
          if (l < 0 || p + 5 + l > dend) { ctx.error = 'Bad binary length ' + l + ' for "' + name + '" at offset ' + p; throw new Stop(); }
          const data = b.subarray(p + 5, p + 5 + l);
          p += 5 + l;
          const stName = BIN_SUBTYPES[st] || (st >= 0x80 ? 'user defined' : 'reserved');
          child = node(name, 'binary', toHex(data), { note: 'subtype ' + st + ' (' + stName + '), ' + l + ' bytes' });
          if ((st === 3 || st === 4) && l === 16) {
            const h = toHex(data);
            child.note += '; UUID ' + h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
            if (st === 3) child.help = 'Legacy UUID subtype 3: the byte order is driver-specific.';
          } else if (st === 3 || st === 4) {
            child.flag = 'medium';
            child.note += '; invalid UUID length';
            ctx.findings.push({ severity: 'medium', title: 'UUID with wrong length', detail: '"' + name + '": subtype ' + st + ' holds ' + l + ' bytes, a UUID has 16.', path: path + '.' + name });
          }
          if (st === 2 && l >= 4) { const inner = new DataView(data.buffer, data.byteOffset, 4).getInt32(0, true); child.note += '; inner length ' + inner + (inner !== l - 4 ? ' (mismatch)' : ''); }
          if (st === 6) ctx.findings.push({ severity: 'info', title: 'Client-side encrypted field', detail: '"' + name + '"', path: path + '.' + name });
          v = { $binary: data, subtype: st };
          { const h = embeddableHint(data); if (h) ctx.embedded.push({ label: 'binary "' + name + '" (subtype ' + st + ')', bytes: data, hint: h }); }
          break;
        }
        case 0x06: child = node(name, 'undefined', 'undefined', { note: 'deprecated' }); v = { $undefined: true }; break;
        case 0x07: {
          need(12, 'ObjectId');
          const oid = b.subarray(p, p + 12);
          const ts = dv.getUint32(p, false);
          p += 12;
          const h = toHex(oid);
          child = node(name, 'ObjectId', h, { note: 'created ' + isoFromUnix(ts) + '; random ' + h.slice(8, 18) + '; counter ' + parseInt(h.slice(18), 16) });
          v = { $oid: h };
          break;
        }
        case 0x08: need(1, 'boolean'); v = b[p] !== 0; if (b[p] > 1) ctx.warnings.push('Boolean "' + name + '" has value ' + b[p] + ' (only 0 and 1 are valid).'); p++; child = node(name, 'boolean', String(v)); break;
        case 0x09: { need(8, 'datetime'); const ms = dv.getBigInt64(p, true); p += 8; child = node(name, 'datetime', ms.toString(), { note: isoMs(ms) || 'out of range' }); v = { $date: ms.toString() }; break; }
        case 0x0a: child = node(name, 'null', 'null'); v = null; break;
        case 0x0b: { const pat = cstr(); const opt = cstr(); child = node(name, 'regex', '/' + pat + '/' + opt); v = { $regex: pat, $options: opt }; if (/[^imlsux]/.test(opt)) ctx.warnings.push('Unusual regex options "' + opt + '" for "' + name + '".'); break; }
        case 0x0c: { const ns = str('DBPointer'); need(12, 'DBPointer id'); const h = toHex(b.subarray(p, p + 12)); p += 12; child = node(name, 'DBPointer', ns + ' / ' + h, { note: 'deprecated' }); v = { $dbPointer: { $ref: ns, $id: h } }; break; }
        case 0x0d: v = str('code'); child = node(name, 'code', v, { flag: 'low' }); ctx.findings.push({ severity: 'low', title: 'JavaScript code element', detail: '"' + name + '"', path: path + '.' + name }); v = { $code: v }; break;
        case 0x0e: v = str('symbol'); child = node(name, 'symbol', v, { note: 'deprecated' }); v = { $symbol: v }; break;
        case 0x0f: {
          need(4, 'code with scope');
          const total = dv.getInt32(p, true);
          const cs = p;
          if (total < 14 || p + total > dend) { ctx.error = 'Bad code-with-scope length ' + total + ' at offset ' + p; throw new Stop(); }
          p += 4;
          const code = str('code');
          const r = bsonDoc(b, p, cs + total, 'scope', depth + 1, false, ctx, path + '.' + name);
          p = r.end;
          if (p !== cs + total) ctx.warnings.push('Code-with-scope "' + name + '" length field disagrees with its content.');
          child = node(name, 'code with scope', undefined, { children: [node('code', 'string', code, { flag: 'low' }), r.node], note: 'deprecated' });
          ctx.findings.push({ severity: 'low', title: 'JavaScript code with scope', detail: '"' + name + '"', path: path + '.' + name });
          v = { $code: code, $scope: r.value };
          break;
        }
        case 0x10: need(4, 'int32'); v = dv.getInt32(p, true); p += 4; child = node(name, 'int32', String(v)); break;
        case 0x11: { need(8, 'timestamp'); const inc = dv.getUint32(p, true); const sec = dv.getUint32(p + 4, true); p += 8; child = node(name, 'timestamp', sec + ':' + inc, { note: isoFromUnix(sec) + ', increment ' + inc }); v = { $timestamp: { t: sec, i: inc } }; break; }
        case 0x12: { need(8, 'int64'); let x = dv.getBigInt64(p, true); p += 8; child = node(name, 'int64', x.toString()); v = x >= BigInt(Number.MIN_SAFE_INTEGER) && x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x; break; }
        case 0x13: { need(16, 'decimal128'); const s = decimal128ToString(b.subarray(p, p + 16)); p += 16; child = node(name, 'decimal128', s); v = { $numberDecimal: s }; break; }
        case 0xff: child = node(name, 'min key', 'MinKey'); v = { $minKey: 1 }; break;
        case 0x7f: child = node(name, 'max key', 'MaxKey'); v = { $maxKey: 1 }; break;
        default:
          ctx.error = 'Unknown element type 0x' + t.toString(16).padStart(2, '0') + ' for "' + name + '" at offset ' + es;
          throw new Stop();
      }
      child.raw = R(es, p - es);
      if (tname && !child.note && /deprecated/.test(tname)) child.note = 'deprecated';
      if (child.type === 'string') {
        if (/pass(word)?|secret|token|api_?key/i.test(name) && v.length >= 4) { child.flag = 'low'; ctx.findings.push({ severity: 'low', title: 'Sensitive-looking field "' + name + '"', detail: 'Value present (' + v.length + ' chars).', path: path + '.' + name }); }
      }
      kids.push(child);
      if (isArray) value.push(v); else value[name] = v;
    }
  } catch (e) {
    if (e instanceof Stop) { if (e.partial) kids.push(e.partial); e.partial = nd; nd.note = kids.length + ' elements before the error'; }
    throw e;
  }
  if (b[dend - 1] !== 0) ctx.warnings.push('Document at offset ' + pos + ' does not end with a NUL byte.');
  if (p !== dend - 1) ctx.warnings.push('Document at offset ' + pos + ' has ' + (dend - 1 - p) + ' unaccounted byte(s) before its terminator.');
  nd.note = kids.length + (isArray ? ' items' : ' elements') + ', ' + len + ' bytes';
  return { node: nd, value, end: dend };
}

export function decodeBson(bytes) {
  const ctx = { error: null, count: 0, findings: [], warnings: [], embedded: [] };
  const docs = [];
  let p = 0;
  try {
    while (p < bytes.length) {
      const r = bsonDoc(bytes, p, bytes.length, 'document ' + (docs.length + 1), 0, false, ctx, '$');
      docs.push(r);
      p = r.end;
    }
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
    if (e.partial) ctx.partial = e.partial;
  }
  return { docs, error: ctx.error, consumed: p, ...ctx };
}

function bsonExtJson(v, indent = '') {
  const pad = indent + '  ';
  if (v === null) return 'null';
  if (typeof v === 'boolean' || typeof v === 'number') return String(v);
  if (typeof v === 'bigint') return '{"$numberLong": "' + v.toString() + '"}';
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return v.length ? '[\n' + v.map((x) => pad + bsonExtJson(x, pad)).join(',\n') + '\n' + indent + ']' : '[]';
  if ('$f' in v) return Number.isFinite(v.$f) ? diagFloat(v.$f) : '{"$numberDouble": "' + String(v.$f) + '"}';
  if ('$binary' in v) return '{"$binary": {"base64": "' + toB64(v.$binary) + '", "subType": "' + v.subtype.toString(16).padStart(2, '0') + '"}}';
  if ('$date' in v) { const iso = isoMs(v.$date); return iso ? '{"$date": "' + iso + '"}' : '{"$date": {"$numberLong": "' + v.$date + '"}}'; }
  const ks = Object.keys(v);
  if (!ks.length) return '{}';
  return '{\n' + ks.map((k) => pad + JSON.stringify(k) + ': ' + bsonExtJson(v[k], pad)).join(',\n') + '\n' + indent + '}';
}

const bsonViewer = {
  id: 'bson',
  label: 'BSON',
  group: 'Binary formats',
  detect(bytes, text) {
    if (!bytes || bytes.length < 5 || text != null) return 0;
    const len = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24);
    if (len < 5 || len > bytes.length || bytes[len - 1] !== 0) return 0;
    if (len === 5) return bytes.length === 5 ? 0.6 : 0;
    const t = bytes[4];
    if (!BSON_TYPES[t]) return 0;
    if (len === bytes.length) return 0.95;
    // sequence of documents: walk the length chain
    let p = 0, n = 0;
    while (p + 5 <= bytes.length && n < 100000) {
      const l = bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24);
      if (l < 5 || p + l > bytes.length || bytes[p + l - 1] !== 0) return 0;
      p += l; n++;
    }
    return p === bytes.length ? 0.9 : 0;
  },
  parse: safeParse('BSON', (bytes) => {
    const res = result('BSON');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeBson(bytes);
    res.ok = d.docs.length > 0 && !d.error;
    res.format = d.docs.length > 1 ? 'BSON sequence (' + d.docs.length + ' documents)' : 'BSON document';
    if (d.docs.length === 1 && !d.error) res.tree = d.docs[0].node;
    else res.tree.children = d.docs.map((x) => x.node);
    if (d.error) {
      res.warnings.push(d.error);
      if (d.partial) { d.partial.flag = 'high'; d.partial.note = (d.partial.note || '') + ' (partial)'; res.tree.children.push(d.partial); }
      res.tree.children.push(node('error', 'error', d.error, { flag: 'high', raw: rng(d.consumed, bytes.length - d.consumed) }));
    }
    sum(res, 'Documents', d.docs.length);
    sum(res, 'Elements', d.count);
    sum(res, 'Size', bytes.length + ' bytes');
    const oids = [];
    (function walk(n) { if (n.type === 'ObjectId') oids.push(n.note.split(';')[0].replace('created ', '')); for (const c of n.children || []) walk(c); })(res.tree);
    if (oids.length) sum(res, 'ObjectId times', oids.length === 1 ? oids[0] : oids.length + ' ids, ' + oids.slice().sort()[0] + ' .. ' + oids.slice().sort()[oids.length - 1]);
    pushAll(res.findings, d.findings);
    pushAll(res.warnings, d.warnings);
    pushAll(res.embedded, d.embedded);
    res.text = d.docs.map((x) => bsonExtJson(x.value)).join('\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// Bencode
// ---------------------------------------------------------------------------
function benDecode(b, ctx) {
  const end = b.length;
  function item(pos, key, depth) {
    if (depth > 500) { ctx.error = 'Nesting deeper than 500 at offset ' + pos; throw new Stop(); }
    if (pos >= end) { ctx.error = 'Truncated input: expected a value at offset ' + pos; throw new Stop(); }
    const c = b[pos];
    ctx.count++;
    if (c === 0x69) { // i
      let q = pos + 1;
      while (q < end && b[q] !== 0x65) q++;
      if (q >= end) { ctx.error = 'Unterminated integer at offset ' + pos; throw new Stop(); }
      const s = String.fromCharCode(...b.subarray(pos + 1, q));
      if (!/^(0|-?[1-9]\d*)$/.test(s)) {
        if (/^-?\d+$/.test(s)) ctx.warnings.push('Non-canonical integer "' + s + '" at offset ' + pos + '.');
        else { ctx.error = 'Invalid integer "' + s + '" at offset ' + pos; throw new Stop(); }
      }
      const v = BigInt(s);
      return { node: node(key, 'integer', v.toString(), { raw: rng(pos, q + 1 - pos) }), value: v, end: q + 1 };
    }
    if (c >= 0x30 && c <= 0x39) {
      let q = pos;
      while (q < end && b[q] >= 0x30 && b[q] <= 0x39) q++;
      if (q >= end || b[q] !== 0x3a) { ctx.error = 'Invalid string length at offset ' + pos + ' (expected digits then ":")'; throw new Stop(); }
      const len = Number(String.fromCharCode(...b.subarray(pos, q)));
      if (q + 1 + len > end) { ctx.error = 'Truncated string at offset ' + pos + ': declares ' + len + ' bytes, ' + (end - q - 1) + ' remain'; throw new Stop(); }
      const data = b.subarray(q + 1, q + 1 + len);
      const t = utf8Fatal(data);
      let printable = t.ok && !/[\u0000-\u0008\u000e-\u001f]/.test(t.s);
      const nd = node(key, printable ? 'string' : 'bytes', printable ? t.s : toHex(data), { raw: rng(pos, q + 1 + len - pos), note: printable ? undefined : len + ' bytes' });
      return { node: nd, value: data, text: printable ? t.s : null, end: q + 1 + len };
    }
    if (c === 0x6c || c === 0x64) { // l / d
      const isDict = c === 0x64;
      const kids = [];
      const nd = node(key, isDict ? 'dictionary' : 'list', undefined, { children: kids });
      const val = isDict ? [] : [];
      let p = pos + 1;
      let prevKey = null;
      try {
        for (;;) {
          if (p >= end) { ctx.error = 'Unterminated ' + (isDict ? 'dictionary' : 'list') + ' starting at offset ' + pos; throw new Stop(); }
          if (b[p] === 0x65) { p++; break; }
          if (isDict) {
            const k = item(p, 'key', depth + 1);
            if (k.text == null && k.node.type !== 'bytes') { ctx.error = 'Dictionary key at offset ' + p + ' is not a string'; throw new Stop(); }
            const kstr = k.text != null ? k.text : toHex(k.value);
            if (prevKey !== null && compareBytes(prevKey, k.value) >= 0) ctx.warnings.push('Dictionary keys not in sorted order at offset ' + p + ' ("' + kstr + '"); info hashes computed by other clients may differ.');
            prevKey = k.value;
            p = k.end;
            const v = item(p, kstr, depth + 1);
            p = v.end;
            v.node.keyRaw = k.node.raw;
            kids.push(v.node);
            val.push([kstr, v]);
          } else {
            const v = item(p, String(kids.length), depth + 1);
            p = v.end;
            kids.push(v.node);
            val.push(v);
          }
        }
      } catch (e) {
        if (e instanceof Stop) { if (e.partial) kids.push(e.partial); e.partial = nd; nd.raw = rng(pos, end - pos); nd.note = kids.length + ' entries before the error'; }
        throw e;
      }
      nd.raw = rng(pos, p - pos);
      nd.note = kids.length + (isDict ? ' keys' : ' items');
      return { node: nd, value: val, isDict, end: p };
    }
    ctx.error = 'Unexpected byte 0x' + c.toString(16).padStart(2, '0') + ' at offset ' + pos + ' (expected i, l, d or a digit)';
    throw new Stop();
  }
  try { const r = item(0, 'root', 0); ctx.consumed = r.end; return r; } catch (e) { if (!(e instanceof Stop)) throw e; ctx.partial = e.partial; ctx.consumed = 0; return null; }
}

function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export function decodeBencode(bytes) {
  const ctx = { error: null, count: 0, warnings: [], consumed: 0 };
  const root = benDecode(bytes, ctx);
  return { root, ...ctx };
}

function dictGet(r, k) {
  if (!r || !r.isDict) return undefined;
  const e = r.value.find(([kk]) => kk === k);
  return e ? e[1] : undefined;
}

function torrentAnnotate(res, root, bytes) {
  const info = dictGet(root, 'info');
  if (!info || !info.isDict) return;
  res.format = 'BitTorrent metainfo (bencode)';
  const raw = bytes.subarray(info.node.raw.offset, info.node.raw.offset + info.node.raw.length);
  const h1 = toHex(sha1(raw));
  const mv = dictGet(info, 'meta version');
  const v2 = mv && mv.value === 2n;
  info.node.note = (info.node.note || '') + '; info hash v1 ' + h1 + (v2 ? ', v2 ' + toHex(sha256(raw)) : '');
  sum(res, 'Info hash (v1, SHA-1)', h1);
  if (v2) sum(res, 'Info hash (v2, SHA-256)', toHex(sha256(raw)));
  const name = dictGet(info, 'name');
  if (name) sum(res, 'Name', name.text != null ? name.text : toHex(name.value));
  const len = dictGet(info, 'length');
  const files = dictGet(info, 'files');
  if (len) sum(res, 'Size', len.value.toString() + ' bytes');
  if (files && Array.isArray(files.value)) {
    let total = 0n;
    for (const f of files.value) { const l = dictGet(f, 'length'); if (l) total += l.value; const pth = dictGet(f, 'path'); if (pth && pth.value) f.node.note = pth.value.map((x) => x.text != null ? x.text : toHex(x.value)).join('/'); }
    sum(res, 'Files', files.value.length + ' (' + total.toString() + ' bytes)');
  }
  const pl = dictGet(info, 'piece length');
  if (pl) sum(res, 'Piece length', pl.value.toString());
  const pieces = dictGet(info, 'pieces');
  if (pieces && pieces.value instanceof Uint8Array) {
    const pb = pieces.value;
    const n = Math.floor(pb.length / 20);
    pieces.node.type = 'piece hashes';
    pieces.node.value = n + ' SHA-1 hashes';
    pieces.node.note = pb.length + ' bytes' + (pb.length % 20 ? ' (not a multiple of 20)' : '');
    const off = pieces.node.raw.offset + pieces.node.raw.length - pb.length;
    pieces.node.children = [];
    for (let i = 0; i < n; i++) pieces.node.children.push(node(String(i), 'sha1', toHex(pb.subarray(i * 20, i * 20 + 20)), { raw: rng(off + i * 20, 20) }));
    sum(res, 'Pieces', n);
    if (pb.length % 20) res.warnings.push('pieces length ' + pb.length + ' is not a multiple of 20.');
  }
  const ann = dictGet(root, 'announce');
  if (ann) sum(res, 'Announce', ann.text);
  const cd = dictGet(root, 'creation date');
  if (cd) { cd.node.note = isoFromUnix(Number(cd.value)); sum(res, 'Created', cd.node.note); }
  const cb = dictGet(root, 'created by');
  if (cb) sum(res, 'Created by', cb.text);
  const priv = dictGet(info, 'private');
  if (priv && priv.value === 1n) finding(res, 'info', 'Private torrent', 'DHT and peer exchange disabled.');
  const al = dictGet(root, 'announce-list');
  if (al) for (const tier of al.value || []) for (const t of tier.value || []) if (t.text && /^http:/.test(t.text)) finding(res, 'info', 'Plain HTTP tracker', t.text);
  for (const k of ['url-list', 'httpseeds']) { const x = dictGet(root, k); if (x) sum(res, k, x.text != null ? x.text : (x.value || []).map((y) => y.text).join(', ')); }
}

function benText(r, indent = '') {
  if (!r) return '';
  if (r.node.type === 'integer') return r.value.toString();
  if (r.node.type === 'string') return JSON.stringify(r.text);
  if (r.node.type === 'bytes' || r.node.type === 'piece hashes') return "h'" + toHex(r.value) + "'";
  const pad = indent + '  ';
  if (r.isDict) return r.value.length ? '{\n' + r.value.map(([k, v]) => pad + JSON.stringify(k) + ': ' + benText(v, pad)).join(',\n') + '\n' + indent + '}' : '{}';
  return r.value.length ? '[\n' + r.value.map((v) => pad + benText(v, pad)).join(',\n') + '\n' + indent + ']' : '[]';
}

const bencodeViewer = {
  id: 'bencode',
  label: 'Bencode / torrent',
  group: 'Binary formats',
  detect(bytes) {
    if (!bytes || bytes.length < 2) return 0;
    const c = bytes[0];
    const last = bytes[bytes.length - 1];
    if (c === 0x64 && last === 0x65) {
      if (/^d\d+:/.test(String.fromCharCode(...bytes.subarray(0, 12)))) {
        const ctx = { error: null, count: 0, warnings: [] };
        const r = bytes.length <= (8 << 20) ? benDecode(bytes, ctx) : null;
        if (r && r.end === bytes.length) return /^d(8:announce|4:info|13:announce-list|7:comment|10:created by|13:creation date)/.test(String.fromCharCode(...bytes.subarray(0, 20))) ? 0.97 : 0.85;
        return bytes.length > (8 << 20) ? 0.6 : 0;
      }
      return 0;
    }
    if (c === 0x6c && last === 0x65) {
      const ctx = { error: null, count: 0, warnings: [] };
      const r = bytes.length <= (1 << 20) ? benDecode(bytes, ctx) : null;
      return r && r.end === bytes.length && bytes.length > 3 ? 0.5 : 0;
    }
    return 0;
  },
  parse: safeParse('Bencode', (bytes) => {
    const res = result('Bencode');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeBencode(bytes);
    pushAll(res.warnings, d.warnings);
    if (!d.root) {
      res.warnings.push(d.error || 'Not bencode.');
      if (d.partial) { d.partial.flag = 'high'; d.partial.note += ' (partial)'; res.tree.children.push(d.partial); }
      res.tree.children.push(node('error', 'error', d.error, { flag: 'high' }));
      return res;
    }
    res.ok = true;
    res.tree = d.root.node;
    if (d.consumed < bytes.length) res.warnings.push((bytes.length - d.consumed) + ' trailing byte(s) after the root value at offset ' + d.consumed + '.');
    torrentAnnotate(res, d.root, bytes);
    sum(res, 'Values', d.count);
    sum(res, 'Encoded size', bytes.length + ' bytes');
    res.text = benText(d.root);
    return res;
  }),
};

// ---------------------------------------------------------------------------
// Avro object container
// ---------------------------------------------------------------------------
/** Raw Snappy block decompression (as used by the Avro snappy codec without its CRC). */
function limitEvent(budget, total, consumed, layer) {
  const ratio = Math.round(total / Math.max(1, consumed));
  budget.events.push({ kind: 'decompression', message: 'decompression limit reached (' + (total / 1048576).toFixed(total < 10485760 ? 1 : 0) + ' MB, ratio ' + ratio + ':1)', layer, bytes: total, ratio });
}

/** Streaming zstd with the budget caps; returns what was decoded up to the limit. */
function zstdLimited(data, budget, layer) {
  const l = budget.limits;
  const cap = Math.min(l.maxLayerBytes, Math.max(0, l.maxTotalBytes - budget.inflated));
  const chunks = [];
  let total = 0, limited = false, consumed = 0;
  const st = new ZstdStream((chunk) => {
    if (limited) return;
    if (total + chunk.length > cap) { chunks.push(chunk.subarray(0, cap - total)); total = cap; limited = true; return; }
    chunks.push(chunk); total += chunk.length;
  });
  for (let p = 0; p < data.length && !limited; p += 1024) {
    const end = Math.min(data.length, p + 1024);
    st.push(data.subarray(p, end), end === data.length);
    consumed = end;
    if (total > l.ratioFloor && total / consumed > l.maxRatio) limited = true;
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  budget.inflated += total;
  if (limited) limitEvent(budget, total, consumed, layer);
  return out;
}

export function snappyDecompress(src, budgetOrOpts, layer) {
  const budget = budgetOf(budgetOrOpts);
  let p = 0;
  let len = 0, shift = 0;
  for (;;) {
    if (p >= src.length) throw new Error('truncated snappy length');
    const c = src[p++];
    len += (c & 0x7f) * Math.pow(2, shift);
    if (!(c & 0x80)) break;
    shift += 7;
    if (shift > 28) throw new Error('bad snappy length');
  }
  // the declared length is checked against the caps before anything is allocated
  const l = budget.limits;
  const cap = Math.min(l.maxLayerBytes, Math.max(0, l.maxTotalBytes - budget.inflated));
  if (len > cap || (len > l.ratioFloor && len / Math.max(1, src.length) > l.maxRatio)) {
    limitEvent(budget, len, src.length, (layer || 'snappy') + ' (declared size, not decoded)');
    throw new Error('declared size ' + len + ' bytes exceeds the decompression limit');
  }
  budget.inflated += len;
  const out = new Uint8Array(len);
  let o = 0;
  while (p < src.length) {
    const tag = src[p++];
    const t = tag & 3;
    if (t === 0) {
      let l = tag >> 2;
      if (l >= 60) { const n = l - 59; l = 0; for (let i = 0; i < n; i++) l |= src[p + i] << (8 * i); p += n; }
      l += 1;
      if (p + l > src.length || o + l > len) throw new Error('snappy literal overruns');
      out.set(src.subarray(p, p + l), o); o += l; p += l;
    } else {
      let l, off;
      if (t === 1) { l = ((tag >> 2) & 7) + 4; off = ((tag >> 5) << 8) | src[p++]; }
      else if (t === 2) { l = (tag >> 2) + 1; off = src[p] | (src[p + 1] << 8); p += 2; }
      else { l = (tag >> 2) + 1; off = (src[p] | (src[p + 1] << 8) | (src[p + 2] << 16) | (src[p + 3] << 24)) >>> 0; p += 4; }
      if (off === 0 || off > o || o + l > len) throw new Error('snappy copy out of range');
      for (let i = 0; i < l; i++) { out[o] = out[o - off]; o++; }
    }
  }
  if (o !== len) throw new Error('snappy output ' + o + ' bytes, header says ' + len);
  return out;
}

class AvroReader {
  constructor(b, base = 0) { this.b = b; this.p = 0; this.base = base; }
  need(n, what) { if (this.p + n > this.b.length) throw new Error('truncated ' + what + ' at offset ' + (this.base + this.p)); }
  long() {
    let v = 0n, shift = 0n, c;
    do {
      this.need(1, 'varint');
      c = this.b[this.p++];
      v |= BigInt(c & 0x7f) << shift;
      shift += 7n;
      if (shift > 70n) throw new Error('varint too long at offset ' + (this.base + this.p));
    } while (c & 0x80);
    const r = (v >> 1n) ^ -(v & 1n);
    return r >= BigInt(Number.MIN_SAFE_INTEGER) && r <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(r) : r;
  }
  bytes() { const n = Number(this.long()); if (n < 0) throw new Error('negative length at offset ' + (this.base + this.p)); this.need(n, 'bytes'); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }
  fixed(n) { this.need(n, 'fixed'); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }
}

function avroTypeName(s) {
  if (typeof s === 'string') return s;
  if (Array.isArray(s)) return 'union';
  return s && (s.name ? s.type + ' ' + s.name : s.type);
}

function avroDatum(r, schema, key, named, ns, depth) {
  if (depth > 200) throw new Error('schema nesting deeper than 200');
  const start = r.base + r.p;
  const mk = (type, value, extra) => { const n = node(key, type, value, extra); n.raw = rng(start, r.base + r.p - start); return n; };
  if (typeof schema === 'string') {
    switch (schema) {
      case 'null': return mk('null', 'null');
      case 'boolean': { r.need(1, 'boolean'); const v = r.b[r.p++]; return mk('boolean', v ? 'true' : 'false'); }
      case 'int': case 'long': { const v = r.long(); return mk(schema, String(v)); }
      case 'float': { r.need(4, 'float'); const v = new DataView(r.b.buffer, r.b.byteOffset + r.p, 4).getFloat32(0, true); r.p += 4; return mk('float', diagFloat(v)); }
      case 'double': { r.need(8, 'double'); const v = new DataView(r.b.buffer, r.b.byteOffset + r.p, 8).getFloat64(0, true); r.p += 8; return mk('double', diagFloat(v)); }
      case 'bytes': { const v = r.bytes(); return mk('bytes', toHex(v), { note: v.length + ' bytes' }); }
      case 'string': { const v = r.bytes(); return mk('string', utf8Fatal(v).s); }
      default: {
        const t = named[schema] || named[(ns ? ns + '.' : '') + schema];
        if (!t) throw new Error('unknown type "' + schema + '"');
        return avroDatum(r, t, key, named, ns, depth + 1);
      }
    }
  }
  if (Array.isArray(schema)) {
    const idx = Number(r.long());
    if (idx < 0 || idx >= schema.length) throw new Error('union index ' + idx + ' out of range at offset ' + start);
    const n = avroDatum(r, schema[idx], key, named, ns, depth + 1);
    n.note = (n.note ? n.note + '; ' : '') + 'union branch ' + idx + ' (' + avroTypeName(schema[idx]) + ')';
    n.raw = rng(start, r.base + r.p - start);
    return n;
  }
  const t = schema.type;
  const lt = schema.logicalType;
  if (t === 'record' || t === 'error') {
    const kids = [];
    const nns = schema.namespace || ns;
    for (const f of schema.fields || []) kids.push(avroDatum(r, f.type, f.name, named, nns, depth + 1));
    return mk('record ' + schema.name, undefined, { children: kids });
  }
  if (t === 'enum') {
    const i = Number(r.long());
    const sym = (schema.symbols || [])[i];
    return mk('enum ' + schema.name, sym !== undefined ? sym : '#' + i, { note: sym === undefined ? 'index out of range' : 'index ' + i });
  }
  if (t === 'array' || t === 'map') {
    const kids = [];
    for (;;) {
      let n = Number(r.long());
      if (n === 0) break;
      if (n < 0) { n = -n; r.long(); }
      if (n > r.b.length - r.p) throw new Error(t + ' block count ' + n + ' exceeds remaining data at offset ' + start);
      for (let i = 0; i < n; i++) {
        if (t === 'map') { const k = utf8Fatal(r.bytes()).s; kids.push(avroDatum(r, schema.values, k, named, ns, depth + 1)); }
        else kids.push(avroDatum(r, schema.items, String(kids.length), named, ns, depth + 1));
      }
    }
    return mk(t, undefined, { children: kids, note: kids.length + (t === 'map' ? ' entries' : ' items') });
  }
  if (t === 'fixed') { const v = r.fixed(schema.size); const n = mk('fixed ' + schema.name, toHex(v)); if (lt === 'duration' && v.length === 12) { const dv = new DataView(v.buffer, v.byteOffset, 12); n.note = dv.getUint32(0, true) + ' months, ' + dv.getUint32(4, true) + ' days, ' + dv.getUint32(8, true) + ' ms'; } return n; }
  const n = avroDatum(r, t, key, named, ns, depth + 1);
  if (lt) {
    const v = n.value;
    let note = lt;
    if (lt === 'date') note += ' ' + new Date(Number(v) * 86400000).toISOString().slice(0, 10);
    else if (lt === 'timestamp-millis' || lt === 'local-timestamp-millis') note += ' ' + isoMs(v);
    else if (lt === 'timestamp-micros' || lt === 'local-timestamp-micros') note += ' ' + isoMs(Number(BigInt(v) / 1000n));
    else if (lt === 'time-millis') note += ' ' + new Date(Number(v)).toISOString().slice(11, 23);
    else if (lt === 'decimal' && n.type === 'bytes') {
      const hex = n.value;
      let big = hex ? BigInt('0x' + hex) : 0n;
      if (hex && parseInt(hex[0], 16) >= 8) big -= 1n << BigInt(hex.length * 4);
      const sc = schema.scale || 0;
      const neg = big < 0n;
      let d = (neg ? -big : big).toString().padStart(sc + 1, '0');
      note += ' ' + (neg ? '-' : '') + (sc ? d.slice(0, d.length - sc) + '.' + d.slice(d.length - sc) : d);
    }
    n.note = note;
  }
  return n;
}

function collectNamed(schema, named, ns) {
  if (!schema || typeof schema !== 'object') return;
  if (Array.isArray(schema)) { for (const s of schema) collectNamed(s, named, ns); return; }
  if (schema.name && /^(record|error|enum|fixed)$/.test(schema.type)) {
    const nns = schema.namespace || (schema.name.includes('.') ? schema.name.slice(0, schema.name.lastIndexOf('.')) : ns);
    const full = schema.name.includes('.') ? schema.name : (nns ? nns + '.' : '') + schema.name;
    named[full] = schema;
    named[schema.name.split('.').pop()] = named[schema.name.split('.').pop()] || schema;
    for (const f of schema.fields || []) collectNamed(f.type, named, nns);
  }
  if (schema.items) collectNamed(schema.items, named, ns);
  if (schema.values) collectNamed(schema.values, named, ns);
  if (schema.type && typeof schema.type === 'object') collectNamed(schema.type, named, ns);
}

export function decodeAvro(bytes, budgetOrOpts) {
  const budget = budgetOf(budgetOrOpts);
  const out = { error: null, warnings: [], meta: {}, blocks: [], schema: null, codec: 'null', records: 0, kids: [] };
  if (bytes.length < 4 || bytes[0] !== 0x4f || bytes[1] !== 0x62 || bytes[2] !== 0x6a || bytes[3] !== 0x01) { out.error = 'Missing Avro container magic "Obj\\x01" at offset 0'; return out; }
  const r = new AvroReader(bytes);
  r.p = 4;
  out.kids.push(node('magic', 'bytes', '4f626a01', { raw: rng(0, 4), note: 'Obj + version 1' }));
  const metaKids = [];
  const metaStart = 4;
  try {
    for (;;) {
      let n = Number(r.long());
      if (n === 0) break;
      if (n < 0) { n = -n; r.long(); }
      for (let i = 0; i < n; i++) {
        const ks = r.p;
        const k = utf8Fatal(r.bytes()).s;
        const v = r.bytes();
        out.meta[k] = v;
        const t = utf8Fatal(v);
        const nd = node(k, 'metadata', t.ok ? t.s : toHex(v), { raw: rng(ks, r.p - ks) });
        if (k === 'avro.schema') {
          try { out.schema = JSON.parse(t.s); nd.value = JSON.stringify(out.schema, null, 2); nd.note = 'writer schema'; } catch (e) { out.warnings.push('avro.schema is not valid JSON: ' + e.message); }
        }
        if (k === 'avro.codec') { out.codec = t.s; nd.note = 'compression codec'; }
        metaKids.push(nd);
      }
    }
  } catch (e) { out.error = 'Metadata: ' + e.message; out.kids.push(node('metadata', 'map', undefined, { raw: rng(metaStart, r.p - metaStart), children: metaKids, flag: 'high' })); return out; }
  out.kids.push(node('metadata', 'map', undefined, { raw: rng(metaStart, r.p - metaStart), children: metaKids, note: metaKids.length + ' entries' }));
  if (r.p + 16 > bytes.length) { out.error = 'Truncated header: sync marker needs 16 bytes at offset ' + r.p; return out; }
  const sync = bytes.subarray(r.p, r.p + 16);
  out.sync = toHex(sync);
  out.kids.push(node('sync marker', 'bytes', out.sync, { raw: rng(r.p, 16) }));
  r.p += 16;
  const named = {};
  collectNamed(out.schema, named, '');
  const blocksNode = node('blocks', 'blocks', undefined, { children: [] });
  out.kids.push(blocksNode);
  while (r.p < bytes.length) {
    const bs = r.p;
    let count, size;
    try { count = Number(r.long()); size = Number(r.long()); } catch (e) { out.error = 'Block header at offset ' + bs + ': ' + e.message; break; }
    if (size < 0 || r.p + size > bytes.length) { out.error = 'Block at offset ' + bs + ' declares ' + size + ' bytes but ' + (bytes.length - r.p) + ' remain'; blocksNode.children.push(node('block ' + out.blocks.length, 'block', undefined, { raw: rng(bs, bytes.length - bs), flag: 'high', note: count + ' objects, truncated' })); break; }
    const dataStart = r.p;
    const data = bytes.subarray(r.p, r.p + size);
    r.p += size;
    const blk = node('block ' + out.blocks.length, 'block', undefined, { raw: rng(bs, Math.min(bytes.length, r.p + 16) - bs), note: count + ' objects, ' + size + ' bytes (' + out.codec + ')', children: [] });
    blocksNode.children.push(blk);
    out.blocks.push({ count, size });
    if (r.p + 16 > bytes.length) { out.error = 'Truncated block at offset ' + bs + ': sync marker missing'; blk.flag = 'high'; break; }
    const sm = toHex(bytes.subarray(r.p, r.p + 16));
    r.p += 16;
    if (sm !== out.sync) { blk.flag = 'high'; out.warnings.push('Block ' + (out.blocks.length - 1) + ' sync marker ' + sm + ' does not match the header.'); }
    let plain = null;
    let base = dataStart;
    try {
      if (out.codec === 'null') plain = data;
      else if (out.codec === 'deflate') {
        const inf = inflateLimited(data, 'deflate', budget, 'Avro block ' + (out.blocks.length - 1));
        if (inf.error && !inf.limited) throw new Error(inf.error);
        plain = inf.bytes; base = -1;
        if (inf.limited) { blk.flag = 'high'; blk.note += ', stopped at limit'; }
      } else if (out.codec === 'snappy') {
        plain = snappyDecompress(data.subarray(0, data.length - 4), budget, 'Avro block ' + (out.blocks.length - 1));
        base = -1;
        const crc = toHex(data.subarray(data.length - 4));
        blk.children.push(node('crc32', 'bytes', crc, { raw: rng(dataStart + size - 4, 4), note: 'CRC32 of the uncompressed block (big-endian)' }));
      } else if (out.codec === 'zstandard') { plain = zstdLimited(data, budget, 'Avro block ' + (out.blocks.length - 1)); base = -1; }
      else out.warnings.push('Codec "' + out.codec + '" is not supported; block contents shown raw.');
    } catch (e) { out.warnings.push('Block ' + (out.blocks.length - 1) + ': ' + out.codec + ' decompression failed (' + e.message + ').'); }
    if (!plain || !out.schema) { if (!plain) blk.children.push(node('data', 'bytes', toHex(data), { raw: rng(dataStart, size) })); continue; }
    if (base < 0) { blk.note += ', ' + plain.length + ' bytes uncompressed'; blk.help = 'Record offsets inside this block are relative to the uncompressed data.'; }
    const dr = new AvroReader(plain, base < 0 ? 0 : base);
    try {
      for (let i = 0; i < count; i++) {
        const rec = avroDatum(dr, out.schema, 'record ' + out.records, named, '', 0);
        if (base < 0) stripRaw(rec);
        blk.children.push(rec);
        out.records++;
      }
      if (dr.p !== plain.length) out.warnings.push('Block ' + (out.blocks.length - 1) + ': ' + (plain.length - dr.p) + ' unread byte(s) after ' + count + ' records.');
    } catch (e) { out.warnings.push('Block ' + (out.blocks.length - 1) + ' record ' + out.records + ': ' + e.message); blk.flag = 'medium'; }
  }
  return out;
}

function stripRaw(n) { delete n.raw; for (const c of n.children || []) stripRaw(c); }

const avroViewer = {
  id: 'avro',
  label: 'Avro container',
  group: 'Binary formats',
  detect(bytes) {
    return bytes && bytes.length >= 4 && bytes[0] === 0x4f && bytes[1] === 0x62 && bytes[2] === 0x6a && bytes[3] === 0x01 ? 0.98 : 0;
  },
  parse: safeParse('Avro', (bytes, text, opts) => {
    const res = result('Avro object container');
    if (!bytes || !bytes.length) { res.warnings.push('Empty input: nothing to decode.'); return res; }
    const d = decodeAvro(bytes, opts);
    res.tree.children = d.kids;
    res.ok = !d.error || d.kids.length > 1;
    if (d.error) { res.warnings.push(d.error); res.tree.children.push(node('error', 'error', d.error, { flag: 'high' })); }
    pushAll(res.warnings, d.warnings);
    sum(res, 'Codec', d.codec);
    if (d.schema) sum(res, 'Schema', avroTypeName(d.schema) + (d.schema.namespace ? ' (' + d.schema.namespace + ')' : ''));
    sum(res, 'Blocks', d.blocks.length);
    sum(res, 'Objects', d.blocks.reduce((a, b) => a + b.count, 0) + (d.records ? ' (' + d.records + ' decoded)' : ''));
    sum(res, 'Sync marker', d.sync);
    const extra = Object.keys(d.meta).filter((k) => k !== 'avro.schema' && k !== 'avro.codec');
    if (extra.length) sum(res, 'Other metadata', extra.join(', '));
    if (d.schema) res.text = JSON.stringify(d.schema, null, 2);
    return res;
  }),
};

export const VIEWERS = [bsonViewer, bencodeViewer, avroViewer];

export const OPS = [
  { id: 'view_bson', name: 'BSON Viewer', category: 'serialization', func: viewerOp(bsonViewer, 'BSON Viewer'), params: [] },
  { id: 'view_bencode', name: 'Bencode / Torrent Viewer', category: 'serialization', func: viewerOp(bencodeViewer, 'Bencode / Torrent Viewer'), params: [] },
  { id: 'view_avro', name: 'Avro Container Viewer', category: 'serialization', func: viewerOp(avroViewer, 'Avro Container Viewer'), params: [] },
];
