/**
 * MS-NRBF (.NET BinaryFormatter) and ASP.NET ViewState viewers. Decode only:
 * they render a captured serialization stream and flag known deserialization
 * gadget types passively. Nothing is deserialized or executed.
 *
 * VIEWERS: nrbf, viewstate
 * OPS:     nrbf_view, viewstate_view (viewersViewStateGenerator)
 */

import { node, rng, result, sum, finding, viewerOp } from './tree.js';
import { toHex, utf8, isoFromFiletime } from './common.js';

// MS-NRBF 2.1.2.1 RecordTypeEnumeration
const RT = {
  0: 'SerializedStreamHeader', 1: 'ClassWithId', 2: 'SystemClassWithMembers', 3: 'ClassWithMembers',
  4: 'SystemClassWithMembersAndTypes', 5: 'ClassWithMembersAndTypes', 6: 'BinaryObjectString',
  7: 'BinaryArray', 8: 'MemberPrimitiveTyped', 9: 'MemberReference', 10: 'ObjectNull',
  11: 'MessageEnd', 12: 'BinaryLibrary', 13: 'ObjectNullMultiple256', 14: 'ObjectNullMultiple',
  15: 'ArraySinglePrimitive', 16: 'ArraySingleObject', 17: 'ArraySingleString',
  21: 'MethodCall', 22: 'MethodReturn',
};
// PrimitiveTypeEnumeration (2.1.2.3)
const PRIM = { 1: 'Boolean', 2: 'Byte', 3: 'Char', 5: 'Decimal', 6: 'Double', 7: 'Int16', 8: 'Int32', 9: 'Int64', 10: 'SByte', 11: 'Single', 12: 'TimeSpan', 13: 'DateTime', 14: 'UInt16', 15: 'UInt32', 16: 'UInt64', 17: 'Null', 18: 'String' };
const BT = { 0: 'Primitive', 1: 'String', 2: 'Object', 3: 'SystemClass', 4: 'Class', 5: 'ObjectArray', 6: 'StringArray', 7: 'PrimitiveArray' };

// Known deserialization gadget markers (passive, substring match on type names).
const GADGETS = [
  'TypeConfuseDelegate', 'ObjectDataProvider', 'WindowsIdentity', 'WindowsPrincipal', 'ClaimsIdentity',
  'TextFormattingRunProperties', 'ResourceDictionary', 'DataSet', 'PSObject', 'SortedSet', 'ToolboxItemContainer',
  'ActivitySurrogateSelector', 'AssemblyInstaller', 'FileSystemWatcher', 'ObjRef', 'SessionSecurityToken',
  'SessionViewStateHistoryItem', 'RolePrincipal', 'DelegateSerializationHolder', 'ClaimsPrincipal', 'XamlReader',
  'LosFormatter', 'IComparable', 'TempFileCollection', 'BindingListView', 'XmlDataDocument',
];

function checkGadget(res, typeName, path) {
  for (const g of GADGETS) if (typeName.includes(g)) { finding(res, 'high', 'Known deserialization gadget type: ' + g, 'Type "' + typeName + '" appears in the stream. In .NET BinaryFormatter chains this is a common remote-code-execution gadget.', path); return true; }
  return false;
}

class R {
  constructor(b) { this.b = b; this.p = 0; this.n = b.length; }
  eof() { return this.p >= this.n; }
  need(k) { if (this.p + k > this.n) throw new Error('unexpected end of stream at offset ' + this.p); }
  u8() { this.need(1); return this.b[this.p++]; }
  i8() { const v = this.u8(); return v > 127 ? v - 256 : v; }
  u16() { this.need(2); const v = this.b[this.p] | (this.b[this.p + 1] << 8); this.p += 2; return v; }
  i32() { this.need(4); const v = (this.b[this.p] | (this.b[this.p + 1] << 8) | (this.b[this.p + 2] << 16) | (this.b[this.p + 3] << 24)); this.p += 4; return v; }
  u32() { return this.i32() >>> 0; }
  i64() { this.need(8); let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(this.b[this.p + i]); this.p += 8; return BigInt.asIntN(64, v); }
  f64() { this.need(8); const dv = new DataView(this.b.buffer, this.b.byteOffset + this.p, 8); this.p += 8; return dv.getFloat64(0, true); }
  f32() { this.need(4); const dv = new DataView(this.b.buffer, this.b.byteOffset + this.p, 4); this.p += 4; return dv.getFloat32(0, true); }
  len() { // 7-bit encoded length prefix
    let v = 0, shift = 0, b;
    do { b = this.u8(); v |= (b & 0x7f) << shift; shift += 7; } while (b & 0x80);
    return v >>> 0;
  }
  str() { const l = this.len(); this.need(l); const s = utf8(this.b.subarray(this.p, this.p + l)); this.p += l; return s; }
}

function primValue(r, type) {
  switch (type) {
    case 1: return r.u8() ? 'true' : 'false';
    case 2: return String(r.u8());
    case 3: { const l = r.u8() >= 0xc0 ? (r.u8() >= 0xe0 ? 4 : 3) : 1; const bytes = []; for (let i = 0; i < l; i++) bytes.push(r.u8()); return utf8(Uint8Array.from(bytes)); }
    case 5: return r.str(); // Decimal as string
    case 6: return String(r.f64());
    case 7: return String((r.u16() << 16) >> 16);
    case 8: return String(r.i32());
    case 9: return String(r.i64());
    case 10: return String(r.i8());
    case 11: return String(r.f32());
    case 12: return String(r.i64()) + ' ticks (TimeSpan)';
    case 13: { const v = r.i64(); const ticks = v & 0x3fffffffffffffffn; const ms = Number(ticks / 10000n) - 62135596800000; let iso; try { iso = new Date(ms).toISOString(); } catch { iso = String(v); } return iso + ' (DateTime)'; }
    case 14: return String(r.u16());
    case 15: return String(r.u32());
    case 16: return String(r.i64() & 0xffffffffffffffffn);
    case 18: return r.str();
    default: return '(prim ' + type + ')';
  }
}

function readMemberTypeInfo(r, count) {
  const btypes = [];
  for (let i = 0; i < count; i++) btypes.push(r.u8());
  const extra = [];
  for (const bt of btypes) {
    if (bt === 0) extra.push({ prim: r.u8() });
    else if (bt === 3 || bt === 4) extra.push({ className: r.str(), libId: bt === 4 ? r.i32() : null });
    else if (bt === 7) extra.push({ prim: r.u8() });
    else extra.push({});
  }
  return { btypes, extra };
}

function parseNrbfStream(res, b, embeddedBase) {
  const r = new R(b);
  const objects = new Map(); // id -> node
  const libraries = new Map();
  const classNames = [];
  const records = [];
  let nulls = 0;
  const base = embeddedBase || 0;

  function readRecord(depth) {
    if (depth > 200) throw new Error('record nesting too deep');
    const start = r.p;
    const rt = r.u8();
    const name = RT[rt];
    if (name === undefined) throw new Error('unknown record type ' + rt + ' at offset ' + start);
    switch (rt) {
      case 0: { // SerializedStreamHeader
        const rootId = r.i32(); const headerId = r.i32(); const major = r.i32(); const minor = r.i32();
        return node('SerializationHeader', 'record', 'root id ' + rootId, { raw: rng(base + start, r.p - start), children: [node('rootId', 'integer', String(rootId)), node('headerId', 'integer', String(headerId)), node('version', 'string', major + '.' + minor)] });
      }
      case 12: { // BinaryLibrary
        const id = r.i32(); const libName = r.str();
        libraries.set(id, libName);
        return node('BinaryLibrary', 'record', libName, { raw: rng(base + start, r.p - start), note: 'id ' + id });
      }
      case 6: { // BinaryObjectString
        const id = r.i32(); const val = r.str();
        const n = node('String', 'value', val, { raw: rng(base + start, r.p - start), note: 'object id ' + id });
        objects.set(id, n);
        return n;
      }
      case 10: return node('ObjectNull', 'null', 'null', { raw: rng(base + start, r.p - start) });
      case 13: { const c = r.u8(); nulls += c; return node('ObjectNullMultiple256', 'null', c + ' nulls', { raw: rng(base + start, r.p - start) }); }
      case 14: { const c = r.i32(); nulls += c; return node('ObjectNullMultiple', 'null', c + ' nulls', { raw: rng(base + start, r.p - start) }); }
      case 11: return node('MessageEnd', 'record', '(end)', { raw: rng(base + start, r.p - start) });
      case 9: { const ref = r.i32(); return node('MemberReference', 'ref', '-> object ' + ref, { raw: rng(base + start, r.p - start), note: 'reference' }); }
      case 8: { const pt = r.u8(); const v = primValue(r, pt); return node('MemberPrimitiveTyped', 'value', v, { raw: rng(base + start, r.p - start), note: PRIM[pt] }); }
      case 1: { // ClassWithId
        const id = r.i32(); const metaId = r.i32();
        const n = node('ClassWithId', 'object', 'id ' + id, { raw: rng(base + start, r.p - start), note: 'metadata from object ' + metaId });
        objects.set(id, n);
        // members follow using the referenced class layout, which we do not resolve across records; read nothing more
        return n;
      }
      case 2: case 3: case 4: case 5: { // (System)ClassWithMembers(AndTypes)
        const id = r.i32();
        const className = r.str();
        const memberCount = r.i32();
        const memberNames = [];
        for (let i = 0; i < memberCount; i++) memberNames.push(r.str());
        let typeInfo = null;
        if (rt === 4 || rt === 5) typeInfo = readMemberTypeInfo(r, memberCount);
        let libId = null;
        if (rt === 3 || rt === 5) libId = r.i32();
        classNames.push(className);
        checkGadget(res, className, 'object ' + id);
        const kids = [node('class', 'type', className, { note: libId != null ? 'library ' + (libraries.get(libId) || libId) : 'system' })];
        // member values
        for (let i = 0; i < memberCount; i++) {
          let valNode;
          const mname = memberNames[i];
          if (typeInfo) {
            const bt = typeInfo.btypes[i]; const ex = typeInfo.extra[i];
            if (bt === 0) valNode = node(mname, 'primitive', primValue(r, ex.prim), { note: PRIM[ex.prim] });
            else valNode = readRecord(depth + 1), valNode = node(mname, 'member', undefined, { children: [valNode] });
          } else {
            valNode = readRecord(depth + 1); valNode = node(mname, 'member', undefined, { children: [valNode] });
          }
          kids.push(valNode);
        }
        const n = node(RT[rt], 'object', className, { raw: rng(base + start, r.p - start), note: 'object id ' + id + ', ' + memberCount + ' members', children: kids });
        objects.set(id, n);
        return n;
      }
      case 17: case 16: { // ArraySingleString / ArraySingleObject
        const id = r.i32(); const count = r.i32();
        const kids = [];
        for (let i = 0; i < count; i++) { if (r.eof()) break; kids.push(readRecord(depth + 1)); }
        const n = node(RT[rt], 'array', count + ' items', { raw: rng(base + start, r.p - start), note: 'object id ' + id, children: kids });
        objects.set(id, n);
        return n;
      }
      case 15: { // ArraySinglePrimitive
        const id = r.i32(); const count = r.i32(); const pt = r.u8();
        const vals = [];
        for (let i = 0; i < count && !r.eof(); i++) vals.push(primValue(r, pt));
        const n = node('ArraySinglePrimitive', 'array', vals.slice(0, 1024).join(', ') + (vals.length > 1024 ? ', ...' : ''), { raw: rng(base + start, r.p - start), note: 'object id ' + id + ', ' + count + ' x ' + PRIM[pt] });
        objects.set(id, n);
        return n;
      }
      case 7: { // BinaryArray
        const id = r.i32(); const arrayType = r.u8(); const rank = r.i32();
        const lengths = []; for (let i = 0; i < rank; i++) lengths.push(r.i32());
        if (arrayType === 3 || arrayType === 4 || arrayType === 5) { for (let i = 0; i < (arrayType === 5 ? 1 : 1); i++) { /* lower bounds */ } }
        const bt = r.u8();
        let ex = {};
        if (bt === 0 || bt === 7) ex = { prim: r.u8() };
        else if (bt === 3) ex = { className: r.str() };
        else if (bt === 4) ex = { className: r.str(), libId: r.i32() };
        const total = lengths.reduce((a, c) => a * c, 1);
        const kids = [];
        if (bt === 0) { for (let i = 0; i < total && !r.eof(); i++) kids.push(node(String(i), 'primitive', primValue(r, ex.prim))); }
        else { for (let i = 0; i < total && !r.eof(); i++) kids.push(readRecord(depth + 1)); }
        if (ex.className) checkGadget(res, ex.className, 'object ' + id);
        const n = node('BinaryArray', 'array', '[' + lengths.join(',') + ']', { raw: rng(base + start, r.p - start), note: 'object id ' + id + ' ' + (BT[bt] || bt) + (ex.className ? ' ' + ex.className : ''), children: kids });
        objects.set(id, n);
        return n;
      }
      case 21: case 22: { // MethodCall / MethodReturn (structural)
        const flags = r.u32();
        const n = node(RT[rt], 'record', 'flags 0x' + flags.toString(16), { raw: rng(base + start, r.p - start), note: 'method call/return', help: 'BinaryMethodCall / BinaryMethodReturn: structural decode only.' });
        return n;
      }
      default: throw new Error('unhandled record type ' + rt);
    }
  }

  let guard = 0;
  while (!r.eof()) {
    if (++guard > 2000000) { res.warnings.push('record limit reached; stream truncated in view.'); break; }
    const before = r.p;
    let rec;
    try { rec = readRecord(0); } catch (e) { res.warnings.push('Partial NRBF parse: ' + (e && e.message ? e.message : e) + ' (record at offset ' + before + ').'); break; }
    records.push(rec);
    if (rec.key === 'MessageEnd') break;
  }
  return { records, libraries, classNames, consumed: r.p, nulls };
}

function headerVersionOk(b) {
  return b.length >= 17 && b[9] === 1 && b[10] === 0 && b[11] === 0 && b[12] === 0 && b[13] === 0 && b[14] === 0 && b[15] === 0 && b[16] === 0;
}

function nrbfResult(b, embeddedBase) {
  const res = result('.NET BinaryFormatter (MS-NRBF)');
  if (b.length < 1 || b[0] !== 0) { res.warnings.push('Does not start with a SerializationHeaderRecord (record type 0).'); if (b[0] === undefined) return res; }
  try {
    const parsed = parseNrbfStream(res, b, embeddedBase || 0);
    const ended = parsed.records.length > 0 && parsed.records[parsed.records.length - 1].key === 'MessageEnd';
    const headerOk = headerVersionOk(b);
    res.ok = parsed.records.length > 1 && headerOk;
    res.tree.children = parsed.records;
    // plausibility: a real stream has the 1.0 header, at least one object record and MessageEnd
    res.plausibility = !headerOk ? 0.1 : ended ? 1 : 0.4;
    if (!headerOk) res.warnings.push('SerializationHeader version is not 1.0 (bytes 9-16); not a BinaryFormatter stream.');
    if (headerOk && !ended) res.warnings.push('No MessageEnd record: stream truncated or not NRBF.');
    if (parsed.consumed < b.length) res.trailing = b.length - parsed.consumed;
    sum(res, 'Records', parsed.records.length);
    sum(res, 'Libraries', parsed.libraries.size ? [...parsed.libraries.values()].join('; ') : '(none)');
    const classes = [...new Set(parsed.classNames)];
    if (classes.length) sum(res, 'Classes', classes.join(', '));
    if (parsed.consumed < b.length) res.warnings.push((b.length - parsed.consumed) + ' trailing bytes after the stream (offset ' + parsed.consumed + ').');
    res._consumed = parsed.consumed;
  } catch (e) {
    res.warnings.push('Partial NRBF parse: ' + (e && e.message ? e.message : e));
  }
  return res;
}

const nrbfViewer = {
  id: 'nrbf',
  label: '.NET BinaryFormatter (NRBF)',
  group: 'Serialized objects',
  detect(bytes) {
    if (!bytes || bytes.length < 17) return 0;
    // SerializationHeader: 0x00, rootId(4), headerId(4), 1(4) 0(4)  -> major version 1
    // MajorVersion must be 1 and MinorVersion 0; anything else is not a BinaryFormatter stream
    if (bytes[0] === 0x00 && headerVersionOk(bytes)) return 0.9;
    return 0;
  },
  parse(bytes) { return nrbfResult(bytes, 0); },
};

// ---------------------------------------------------------------------------
// ASP.NET ViewState (LosFormatter / ObjectStateFormatter), MS format
// ObjectStateFormatter token constants from the .NET reference source
// (System.Web/UI/ObjectStateFormatter.cs). Verified against spec-derived
// hand-built streams; .NET Core / pwsh 7 cannot emit a real System.Web
// ViewState, so a live-emitter cross-check was not possible.
// ---------------------------------------------------------------------------
const VT = {
  Int16: 1, Int32: 2, Byte: 3, Char: 4, String: 5, DateTime: 6, Double: 7, Single: 8,
  Color: 9, KnownColor: 10, IntEnum: 11, EmptyColor: 12,
  Pair: 15, Triplet: 16,
  Array: 20, StringArray: 21, ArrayList: 22, Hashtable: 23, HybridDictionary: 24,
  Type: 25, StringFormatted: 26, Unit: 27, EmptyUnit: 28,
  IndexedStringAdd: 29, IndexedString: 30, SparseArray: 31,
  BinarySerialized: 50, TypeRefAdd: 36, TypeRef: 37,
  EnumRef: 38, FormatterTyped: 39, StringTable: 40,
  BooleanTrue: 103, BooleanFalse: 104, EmptyString: 100, Null: 105,
};
function entropy(b, from, to) {
  const freq = new Array(256).fill(0); const t = to - from; if (t <= 0) return 0;
  for (let i = from; i < to; i++) freq[b[i]]++;
  let h = 0; for (let v = 0; v < 256; v++) if (freq[v]) { const p = freq[v] / t; h -= p * Math.log2(p); }
  return h;
}

function parseViewState(res, b, opts) {
  // Optional base64 already handled upstream. Expect FF 01 header (OSF) or legacy.
  if (b[0] !== 0xff || b[1] !== 0x01) {
    const h = entropy(b, 0, Math.min(b.length, 4096));
    res.format = 'ASP.NET ViewState (opaque)';
    res.warnings.push('No 0xFF 0x01 ObjectStateFormatter header.');
    if (h > 7.5) { finding(res, 'medium', 'Looks encrypted', 'High byte entropy (' + h.toFixed(2) + ' bits/byte) and no OSF header: the ViewState is likely encrypted (AES, machineKey). It cannot be decoded without the key.'); res.ok = true; sum(res, 'State', 'encrypted (entropy ' + h.toFixed(2) + ')'); }
    else res.warnings.push('Not a recognisable ObjectStateFormatter stream.');
    return;
  }
  res.format = 'ASP.NET ViewState (ObjectStateFormatter)';
  const r = new R(b);
  r.p = 2;
  const strings = []; // IndexedString table
  const typeTable = [];
  const topStrings = [];

  function rstr() { const l = r.len(); r.need(l); const s = utf8(r.b.subarray(r.p, r.p + l)); r.p += l; return s; }

  function readToken(depth) {
    if (depth > 200) throw new Error('token nesting too deep');
    const start = r.p;
    const tok = r.u8();
    const raw = () => rng(start, r.p - start);
    switch (tok) {
      case VT.Int16: { const v = (r.u16() << 16) >> 16; return node('Int16', 'integer', String(v), { raw: raw() }); }
      case VT.Int32: { const v = r.i32(); return node('Int32', 'integer', String(v), { raw: raw() }); }
      case VT.Byte: { const v = r.u8(); return node('Byte', 'integer', String(v), { raw: raw() }); }
      case VT.Char: { const v = r.u16(); return node('Char', 'string', String.fromCharCode(v), { raw: raw() }); }
      case VT.String: { const s = rstr(); topStrings.push(s); return node('String', 'string', s, { raw: raw() }); }
      case VT.DateTime: { const v = r.i64(); const ms = Number((v & 0x3fffffffffffffffn) / 10000n) - 62135596800000; let iso; try { iso = new Date(ms).toISOString(); } catch { iso = String(v); } return node('DateTime', 'time', iso, { raw: raw() }); }
      case VT.Double: { const v = r.f64(); return node('Double', 'float', String(v), { raw: raw() }); }
      case VT.Single: { const v = r.f32(); return node('Single', 'float', String(v), { raw: raw() }); }
      case VT.Color: { const v = r.u32(); return node('Color', 'color', '#' + v.toString(16).padStart(8, '0'), { raw: raw() }); }
      case VT.KnownColor: { const v = r.i32(); return node('KnownColor', 'color', 'KnownColor ' + v, { raw: raw() }); }
      case VT.IntEnum: { const t = readToken(depth + 1); const v = r.i32(); return node('IntEnum', 'enum', String(v), { raw: raw(), children: [t] }); }
      case VT.Pair: { const a = readToken(depth + 1); const c = readToken(depth + 1); return node('Pair', 'pair', undefined, { raw: raw(), children: [a, c] }); }
      case VT.Triplet: { const a = readToken(depth + 1); const c = readToken(depth + 1); const d = readToken(depth + 1); return node('Triplet', 'triplet', undefined, { raw: raw(), children: [a, c, d] }); }
      case VT.Array: { const t = readToken(depth + 1); const n = r.i32(); const kids = []; for (let i = 0; i < n && !r.eof(); i++) kids.push(readToken(depth + 1)); return node('Array', 'array', n + ' items', { raw: raw(), children: [t, ...kids] }); }
      case VT.StringArray: { const n = r.i32(); const kids = []; for (let i = 0; i < n && !r.eof(); i++) kids.push(node(String(i), 'string', rstr())); return node('StringArray', 'array', n + ' items', { raw: raw(), children: kids }); }
      case VT.ArrayList: { const n = r.i32(); const kids = []; for (let i = 0; i < n && !r.eof(); i++) kids.push(readToken(depth + 1)); return node('ArrayList', 'array', n + ' items', { raw: raw(), children: kids }); }
      case VT.Hashtable: case VT.HybridDictionary: { const n = r.i32(); const kids = []; for (let i = 0; i < n && !r.eof(); i++) { const k = readToken(depth + 1); const v = readToken(depth + 1); kids.push(node('entry ' + i, 'pair', undefined, { children: [k, v] })); } return node(tok === VT.Hashtable ? 'Hashtable' : 'HybridDictionary', 'map', n + ' entries', { raw: raw(), children: kids }); }
      case VT.Type: { const s = rstr(); typeTable.push(s); checkGadget(res, s, 'viewstate'); return node('Type', 'type', s, { raw: raw(), note: 'type #' + (typeTable.length - 1) }); }
      case VT.TypeRefAdd: { const s = rstr(); typeTable.push(s); checkGadget(res, s, 'viewstate'); return node('TypeRefAdd', 'type', s, { raw: raw(), note: 'type #' + (typeTable.length - 1) }); }
      case VT.TypeRef: { const idx = r.len(); return node('TypeRef', 'type', typeTable[idx] != null ? typeTable[idx] : '(type #' + idx + ')', { raw: raw() }); }
      case VT.StringFormatted: { const t = readToken(depth + 1); const s = rstr(); return node('StringFormatted', 'string', s, { raw: raw(), children: [t] }); }
      case VT.FormatterTyped: { const t = readToken(depth + 1); const s = rstr(); return node('FormatterTyped', 'value', s, { raw: raw(), children: [t] }); }
      case VT.Unit: { const s = rstr(); return node('Unit', 'unit', s, { raw: raw() }); }
      case VT.EmptyUnit: return node('Unit', 'unit', '(empty)', { raw: raw() });
      case VT.IndexedStringAdd: { const s = rstr(); strings.push(s); return node('IndexedString', 'string', s, { raw: raw(), note: 'add #' + (strings.length - 1) }); }
      case VT.IndexedString: { const idx = r.u8(); return node('IndexedString', 'string', strings[idx] != null ? strings[idx] : '(#' + idx + ')', { raw: raw() }); }
      case VT.StringTable: { const n = r.i32(); for (let i = 0; i < n; i++) strings.push(rstr()); return node('StringTable', 'table', n + ' strings', { raw: raw() }); }
      case VT.SparseArray: { const t = readToken(depth + 1); const total = r.i32(); const n = r.i32(); const kids = []; for (let i = 0; i < n && !r.eof(); i++) { const idx = r.i32(); kids.push(node('[' + idx + ']', 'item', undefined, { children: [readToken(depth + 1)] })); } return node('SparseArray', 'array', n + ' of ' + total, { raw: raw(), children: [t, ...kids] }); }
      case VT.EnumRef: { const idx = r.len(); const v = r.i32(); return node('EnumRef', 'enum', String(v), { raw: raw(), note: typeTable[idx] }); }
      case VT.BooleanTrue: return node('Boolean', 'boolean', 'true', { raw: raw() });
      case VT.BooleanFalse: return node('Boolean', 'boolean', 'false', { raw: raw() });
      case VT.EmptyString: return node('EmptyString', 'string', '', { raw: raw() });
      case VT.Null: return node('Null', 'null', 'null', { raw: raw() });
      case VT.BinarySerialized: { // embedded NRBF (BinaryFormatter)
        const l = r.len(); r.need(l); const sub = r.b.subarray(r.p, r.p + l); r.p += l;
        const inner = nrbfResult(sub, 0);
        res.embedded.push({ label: 'ViewState embedded BinaryFormatter object', bytes: sub, hint: 'nrbf' });
        for (const f of inner.findings) res.findings.push(f);
        finding(res, 'medium', 'Embedded BinaryFormatter object in ViewState', 'ViewState carries a BinaryFormatter (NRBF) payload (token 50), the classic deserialization sink.');
        return node('BinarySerialized', 'nrbf', l + ' bytes', { raw: raw(), children: inner.tree.children });
      }
      default:
        throw new Error('unknown ObjectStateFormatter token ' + tok + ' (0x' + tok.toString(16) + ') at offset ' + start);
    }
  }

  try {
    const root = readToken(0);
    res.tree.children = [root];
    res.ok = true;
  } catch (e) {
    res.warnings.push('Partial ViewState parse: ' + (e && e.message ? e.message : e));
    res.ok = res.tree.children.length > 0;
  }
  res._consumed = r.p;

  // MAC / encryption tail detection
  const tail = b.length - r.p;
  if (tail > 0) {
    const macNode = node('trailing bytes', 'mac', tail + ' bytes', { raw: rng(r.p, tail), value: toHex(b.subarray(r.p, Math.min(r.p + 64, b.length))) + (tail > 64 ? '...' : '') });
    const macSizes = { 20: 'HMACSHA1', 32: 'HMACSHA256', 48: 'HMACSHA384', 64: 'HMACSHA512' };
    if (macSizes[tail]) { macNode.note = 'consistent with ' + macSizes[tail] + ' MAC'; finding(res, 'info', 'ViewState MAC present (' + macSizes[tail] + ')', tail + ' trailing bytes after the parsed stream match a ' + macSizes[tail] + ' signature. ViewState MAC is enabled.'); sum(res, 'MAC', macSizes[tail] + ' (' + tail + ' bytes)'); }
    else { macNode.note = 'non-standard MAC size'; macNode.help = 'The trailing byte count does not match HMACSHA1/256/384/512.'; }
    res.tree.children.push(macNode);
  } else {
    finding(res, 'high', 'No ViewState MAC', 'The stream was consumed completely with no trailing signature. If the application does not enforce MAC, the ViewState is tamperable (a BinaryFormatter gadget would then be a deserialization RCE).');
    sum(res, 'MAC', 'none detected');
  }
  if (opts && opts.generator) sum(res, '__VIEWSTATEGENERATOR', String(opts.generator));
  sum(res, 'Top-level strings', topStrings.length);
}

const viewstateViewer = {
  id: 'viewstate',
  label: 'ASP.NET ViewState',
  group: 'Serialized objects',
  detect(bytes, text) {
    if (bytes && bytes[0] === 0xff && bytes[1] === 0x01) return 0.9;
    // base64 beginning "/wE" decodes to FF 01
    if (text && /^\/wE[A-Za-z0-9+/]/.test(text.trim())) return 0.85;
    return 0;
  },
  parse(bytes, text, opts) { const res = result('ASP.NET ViewState'); try { parseViewState(res, bytes, opts || {}); } catch (e) { res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e)); } return res; },
};

export const VIEWERS = [nrbfViewer, viewstateViewer];

export const PARAMS = {
  viewersViewStateGenerator: { type: 'string', label: '__VIEWSTATEGENERATOR (optional)', description: 'Generator value from the page, shown alongside the decode; not required to parse', default: '' },
};

export const OPS = [
  { id: 'nrbf_view', name: '.NET BinaryFormatter Viewer', category: 'serialization', func: viewerOp(nrbfViewer, '.NET BinaryFormatter Viewer'), params: [] },
  { id: 'viewstate_view', name: 'ASP.NET ViewState Viewer', category: 'serialization', func: viewerOp(viewstateViewer, 'ASP.NET ViewState Viewer', (g) => ({ generator: g || '' })), params: ['viewersViewStateGenerator'] },
];
