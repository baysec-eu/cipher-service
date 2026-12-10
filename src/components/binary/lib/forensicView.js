// Worker side of the File Analyzer views for packet captures, SQLite databases,
// registry hives and EVTX logs. Parsed state stays in the worker (keyed by node);
// the view asks for summaries, rows, payloads and objects.

import { analyzePcap, primeAnalysis, pcapExportIocs } from '../../../lib/pcap/pcapOps.js';
import { parseFilter, filterPackets, infoLine, protoLabel } from '../../../lib/pcap/pcapFilter.js';
import { writeCapture } from '../../../lib/pcap/pcapReader.js';
import { decodeKeyboard } from '../../../lib/pcap/pcapUsb.js';
import * as SQL from '../../../lib/artifacts/sqlite.js';
import * as REG from '../../../lib/artifacts/regf.js';
import { parseEvtx } from '../../../lib/artifacts/evtx.js';
import { sha1 } from '@noble/hashes/legacy.js';

const sha1Hex = (b) => hex(sha1(b));

const store = new Map(); // key -> { kind, bytes, ... }
const keep = (key, v) => { store.delete(key); store.set(key, v); while (store.size > 4) store.delete(store.keys().next().value); };
const get = (key) => { const v = store.get(key); if (!v) throw Object.assign(new Error('not loaded'), { code: 'MISSING' }); return v; };
const hex = (b) => { let s = ''; for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; };

// Copy for the view: byte arrays become their length, internal fields (_x) are dropped.
function forView(v, depth = 0) {
  if (v === null || v === undefined || typeof v !== 'object') return typeof v === 'bigint' ? v.toString() : v;
  if (ArrayBuffer.isView(v)) return { byteLength: v.length };
  if (Array.isArray(v)) return v.map((x) => forView(x, depth + 1));
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, forView(x, depth + 1)]));
  if (v instanceof Set) return [...v].map((x) => forView(x, depth + 1));
  const o = {};
  for (const k of Object.keys(v)) if (k[0] !== '_') o[k] = forView(v[k], depth + 1);
  return o;
}

// ---- packet captures --------------------------------------------------------

export function pcapRun(key, bytes, opts = {}) {
  const R = analyzePcap(bytes, { maxDecoded: opts.maxDecoded });
  keep(key, { kind: 'pcap', bytes, R });
  primeAnalysis(bytes, R, 0);
  const view = forView(R);
  // HTTP transactions: keep sizes and the carved-object index (if any) for "Analyse"
  view.http = (R.http || []).map((t) => ({
    stream: t.stream, client: t.client, server: t.server,
    req: t.req ? { method: t.req.method, uri: t.req.uri, host: t.req.host, version: t.req.version, frame: t.req.frame, userAgent: t.req.userAgent, headers: t.req.headers, bodySize: t.req.body ? t.req.body.length : 0 } : null,
    res: t.res ? { status: t.res.status, reason: t.res.reason, version: t.res.version, frame: t.res.frame, headers: t.res.headers, encoding: t.res.encoding, bodySize: t.res.body ? t.res.body.length : 0 } : null,
  }));
  view.usbKeyboards = (R.usb && R.usb.hid || []).filter((g) => g.kind === 'keyboard').map((g) => { try { const k = decodeKeyboard(g); return { key: (g.id ?? g.key), reports: g.reports, typed: k.typed, keys: k.keys, strokes: k.strokes.length }; } catch (e) { return { key: (g.id ?? g.key), error: e.message }; } });
  return view;
}

export function pcapFollow(key, index, udp) {
  const { R } = get(key);
  const st = (udp ? R._tracker.udp : R._tracker.tcp)[index];
  if (!st) throw new Error(`${udp ? 'UDP flow' : 'TCP stream'} ${index} does not exist`);
  return {
    client: `${st.cip}:${st.cport}`, server: `${st.sip}:${st.sport}`, bytes: st.bytes,
    chunks: st.chunks.map((c) => (c.gap ? { dir: c.dir, gap: c.gap } : { dir: c.dir, frame: c.frame, data: c.data.slice() })),
  };
}

export function pcapObject(key, index) {
  const { R } = get(key);
  const f = R.files[index];
  if (!f) throw new Error(`object ${index} does not exist`);
  return { name: f.name, data: f.data.slice() };
}

/** Recover a server certificate's DER from the TLS stream (the summary keeps only size and hashes). */
export function pcapCert(key, stream, sha1, size) {
  const { R } = get(key);
  const st = R._tracker.tcp[stream];
  if (!st) throw new Error(`TCP stream ${stream} does not exist`);
  const parts = st.chunks.filter((c) => c.dir === 1 && c.data).map((c) => c.data);
  const n = parts.reduce((a, p) => a + p.length, 0);
  const b = new Uint8Array(n);
  let o = 0; for (const p of parts) { b.set(p, o); o += p.length; }
  for (let i = 0; i + 4 <= b.length; i++) {
    if (b[i] !== 0x30 || b[i + 1] !== 0x82 || ((b[i + 2] << 8) | b[i + 3]) + 4 !== size) continue;
    const der = b.slice(i, i + size);
    if (sha1Hex(der) === sha1) return der;
  }
  throw new Error('certificate bytes not found in the stream');
}

export function pcapFilter(key, expr) {
  const { R } = get(key);
  const text = String(expr || '').trim();
  const e = text ? parseFilter(text) : null;
  const rows = [];
  const t0 = R.capture.firstTs;
  filterPackets(R, e, (pkt, f, d, app, info) => {
    rows.push([pkt.no, pkt.noTimestamp || t0 == null ? null : +(pkt.ts - t0).toFixed(6), f.src || (d.eth ? d.eth.src : '') || '', f.dst || (d.eth ? d.eth.dst : '') || '', protoLabel(d, app), pkt.origlen, infoLine(d, f, app, info)]);
  });
  return { rows, total: R.capture.packets };
}

export function pcapFilterSave(key, expr) {
  const { R } = get(key);
  const text = String(expr || '').trim();
  const e = text ? parseFilter(text) : null;
  const pk = [];
  filterPackets(R, e, (pkt) => pk.push({ tsSec: pkt.tsSec, tsNs: pkt.tsNs, linktype: pkt.linktype, data: pkt.data, origlen: pkt.origlen }));
  if (!pk.length) throw new Error('no packets match');
  const lts = new Set(pk.map((p) => p.linktype));
  return { data: writeCapture(pk), ext: lts.size > 1 ? 'pcapng' : 'pcap' };
}

export function pcapIocs(key, format) {
  const { bytes, R } = get(key);
  primeAnalysis(bytes, R, 0);
  return pcapExportIocs(bytes, format, 0);
}

// ---- SQLite ---------------------------------------------------------------

const sqlVal = (v) => {
  if (v === null || v === undefined) return null;
  if (typeof v === 'bigint') return v.toString();
  if (typeof v === 'number') return v;
  if (typeof v === 'object' && 'real' in v) return v.real;
  if (typeof v === 'object' && 'text' in v) return v.text;
  if (typeof v === 'object' && 'blob' in v) return `x'${hex(v.blob)}'`;
  return String(v);
};

export function sqliteOpen(key, bytes) {
  const res = SQL.parseSqlite(bytes);
  if (!res.ok) return { error: res.error || 'not a SQLite database' };
  keep(key, { kind: 'sqlite', bytes, res });
  const canWalk = typeof SQL.walkTable === 'function';
  const objects = res.schema.map((o) => {
    let rows = null;
    if (o.type === 'table' && o.rootpage) {
      if (typeof SQL.countRows === 'function') { try { const c = SQL.countRows(res.ctx, o.rootpage, []); rows = c && typeof c === "object" ? c.rows : c; } catch { rows = null; } }
      else if (canWalk) { rows = 0; for (const _ of SQL.walkTable(res.ctx, o.rootpage, [])) rows++; } // eslint-disable-line no-unused-vars
    }
    return { type: o.type, name: o.name, tblName: o.tblName, rootpage: o.rootpage, sql: o.sql, rows };
  });
  const h = res.header || {};
  return { header: forView(h), objects, warnings: res.warnings.slice(0, 200), structured: canWalk };
}

export function sqliteTable(key, name) {
  const { res } = get(key);
  if (typeof SQL.walkTable !== 'function') throw new Error('table decoding is unavailable');
  const t = res.schema.find((o) => o.type === 'table' && o.name === name);
  if (!t) throw new Error(`table ${name} not found`);
  const warnings = [];
  // column order from the parsed definition (WITHOUT ROWID primary-key order, ALTER TABLE defaults)
  if (t.def && typeof SQL.recordLayout === 'function' && typeof SQL.mapRow === 'function') {
    const layout = SQL.recordLayout(t.def);
    const rows = [];
    for (const r of SQL.walkTable(res.ctx, t.rootpage, warnings)) {
      const cells = SQL.mapRow(t.def, layout, r);
      rows.push([r.rowid != null ? String(r.rowid) : '', ...cells.map((c, i) => (c.v == null && t.def.columns[i].isIpk && r.rowid != null ? String(r.rowid) : c.v == null ? null : `${sqlVal(c.v)}${c.note ? ` [${c.note}]` : ''}`))]);
    }
    return { columns: [t.def.withoutRowid ? '(no rowid)' : 'rowid', ...t.def.columns.map((c) => c.name)], rows, warnings: warnings.slice(0, 100) };
  }
  const defs = typeof SQL.parseColumns === 'function' ? SQL.parseColumns(t.sql) : [];
  const ipk = defs.findIndex((c) => c.isIpk);
  const rows = [];
  let width = defs.length;
  for (const r of SQL.walkTable(res.ctx, t.rootpage, warnings)) {
    const vals = r.values.map((v, i) => (i === ipk && (v === null || v === undefined) ? String(r.rowid) : sqlVal(v)));
    width = Math.max(width, vals.length);
    rows.push([String(r.rowid), ...vals]);
  }
  const columns = ['rowid', ...Array.from({ length: width }, (_, i) => (defs[i] ? defs[i].name : `col${i}`))];
  return { columns, rows, warnings: warnings.slice(0, 100) };
}

export function sqliteFree(key) {
  const { res } = get(key);
  if (typeof SQL.readPageHeader !== 'function') throw new Error('free-space carving is unavailable');
  const ctx = res.ctx;
  const out = [];
  for (let pageNo = 1; pageNo <= ctx.pageCount; pageNo++) {
    const ph = SQL.readPageHeader(ctx, pageNo);
    if (!ph || ph.invalid) continue;
    const regions = [];
    // cellContentStart is page-relative; cellPtrArray is an absolute file offset
    const ptrEndRel = ph.cellPtrArray + ph.cellCount * 2 - ph.base;
    const contentRel = Math.min(ph.cellContentStart, ctx.pageSize);
    if (contentRel > ptrEndRel) regions.push({ kind: 'unallocated', start: ph.base + ptrEndRel, len: contentRel - ptrEndRel });
    let fb = ph.firstFreeblock, guard = 0;
    while (fb !== 0 && guard++ < 10000) {
      const fo = ph.base + fb;
      const next = (ctx.b[fo] << 8) | ctx.b[fo + 1];
      const size = (ctx.b[fo + 2] << 8) | ctx.b[fo + 3];
      if (size < 4 || fb + size > ctx.pageSize) break;
      regions.push({ kind: 'freeblock', start: fo, len: size });
      if (next === 0 || next <= fb) break;
      fb = next;
    }
    for (const r of regions) {
      const s = ctx.b.subarray(r.start, r.start + r.len);
      if (s.every((x) => x === 0)) continue;
      let ascii = '';
      for (const c of s) ascii += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
      out.push({ page: pageNo, kind: r.kind, offset: r.start, length: r.len, ascii, text: ascii.replace(/\.{3,}/g, ' ').trim() });
    }
  }
  return out;
}

// ---- registry hive -----------------------------------------------------------

const regAvailable = () => typeof REG.keyInfo === 'function' && typeof REG.getSubkeys === 'function';
const keyRow = (k) => ({ offset: k.offset, name: k.name, lastWritten: k.lastWritten, subkeys: k.numSubkeys, values: k.numValues });

export function regOpen(key, bytes) {
  const res = REG.parseRegf(bytes);
  if (!res.ok) return { error: res.error || 'not a registry hive' };
  keep(key, { kind: 'regf', bytes, res });
  if (!regAvailable()) return { base: forView(res.base), structured: false };
  const root = REG.keyInfo(bytes, res.rootOffset, []);
  return { base: forView(res.base), structured: true, root: keyRow(root), warnings: res.warnings.slice(0, 100) };
}

export function regChildren(key, offset) {
  const { bytes } = get(key);
  const k = REG.keyInfo(bytes, offset, []);
  if (!k) throw new Error('key not found');
  return REG.getSubkeys(bytes, k, []).map(keyRow).sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

function valueRow(v) {
  const text = [1, 2, 4, 5, 6, 7, 11].includes(v.type) && typeof REG.renderValueData === 'function' ? REG.renderValueData(v) : (v.data.length ? hex(v.data) : '');
  return { name: v.name, type: v.typeName, size: v.size, data: text, binary: ![1, 2, 4, 5, 6, 7, 11].includes(v.type) };
}

export function regValues(key, offset) {
  const { bytes } = get(key);
  const k = REG.keyInfo(bytes, offset, []);
  if (!k) throw new Error('key not found');
  return REG.getValues(bytes, k, []).map(valueRow);
}

/** Search key names, value names and value data; returns paths (as offset chains) of matches. */
export function regSearch(key, q, limit = 2000) {
  const { bytes, res } = get(key);
  const s = String(q || '').toLowerCase();
  if (!s) return [];
  const out = [];
  const seen = new Set();
  const walk = (k, chain, names, depth) => {
    if (out.length >= limit || depth > 64 || seen.has(k.offset)) return;
    seen.add(k.offset);
    if (k.name.toLowerCase().includes(s)) out.push({ chain, path: names.join('\\'), what: 'key' });
    if (k.numValues) for (const v of REG.getValues(bytes, k, [])) {
      const r = valueRow(v);
      if (r.name.toLowerCase().includes(s) || String(r.data).toLowerCase().includes(s)) { out.push({ chain, path: names.join('\\'), what: `value ${r.name}` }); if (out.length >= limit) return; }
    }
    for (const c of REG.getSubkeys(bytes, k, [])) walk(c, [...chain, c.offset], [...names, c.name], depth + 1);
  };
  const root = REG.keyInfo(bytes, res.rootOffset, []);
  walk(root, [root.offset], [root.name], 0);
  return out;
}

// ---- other artifact ops (prefetch, MFT, jump lists, minidump, utmp, SQLite WAL) ----------
// Run through the module's OPS entry with its default parameters; the view shows the output as is.

const OP_MODULES = {
  prefetch_parse: () => import('../../../lib/artifacts/prefetch.js'),
  mft_parse: () => import('../../../lib/artifacts/mft.js'),
  jumplist_parse: () => import('../../../lib/artifacts/jumplist.js'),
  minidump_parse: () => import('../../../lib/artifacts/minidump.js'),
  utmp_parse: () => import('../../../lib/artifacts/utmp.js'),
  sqlite_wal: () => import('../../../lib/artifacts/sqlite.js'),
};

// Structured view of each artifact: summary facts + one table (rows with an `offset` open the hex view).
const hexs = (n) => (typeof n === 'number' || typeof n === 'bigint' ? `0x${n.toString(16)}` : typeof n === 'string' && /^\d+$/.test(n) ? `0x${BigInt(n).toString(16)}` : n);
// FILETIME ticks (100 ns since 1601) -> ISO with the full 7-digit fraction
function ftIso(t) {
  if (!t) return '';
  const ms = Number(t / 10000n) - 11644473600000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.toISOString().slice(0, 19)}.${String(t % 10000000n).padStart(7, '0')}Z`;
}
// full path of an MFT record from parent references (cached; unresolved parents start with "?")
function mftPaths(res) {
  const cache = new Map();
  return (r0) => {
    const chain = [];
    let cur = r0, tail = '';
    for (let d = 0; d < 256 && cur; d++) {
      if (cache.has(cur.index)) { tail = cache.get(cur.index); break; }
      if (cur.index === 5) { tail = ''; break; }
      chain.push(cur);
      if (!cur.parent) { tail = '?'; break; }
      const p = res.records[cur.parent.entry];
      if (!p || p.error || p.sequence !== cur.parent.sequence || chain.includes(p)) { tail = '?'; break; }
      cur = p;
    }
    let path = tail;
    for (let i = chain.length - 1; i >= 0; i--) { path = `${path}\\${chain[i].name || `[entry ${chain[i].index}]`}`; cache.set(chain[i].index, path); }
    return path || '\\';
  };
}
// bytes after the last whole record (a partial record): one labelled row
function utmpTail(r, b) {
  const size = r.layout && r.layout.size;
  if (!size || !(r.records || []).length) return [];
  const end = Math.max(...r.records.map((x) => x.offset + (x.size || size)));
  const n = b.length - end;
  return n > 0 ? [{ time: '', type: `unparsed (${n} byte${n === 1 ? '' : 's'}, partial record)`, user: '', line: '', host: '', pid: '', address: '', offset: end }] : [];
}

const STRUCT = {
  prefetch_parse: (m, b) => { const r = m.parsePrefetch(b); if (!r.ok) return { error: r.error };
    return { meta: { Executable: r.executable, Path: r.executablePath, Version: r.version, 'Run count': r.runCount, 'Last runs (UTC)': (r.lastRuns || []).join(', '), Volumes: (r.volumes || []).map((v) => `${v.devicePath} (serial ${v.serial}, created ${v.created})`).join('; '), Hash: hexs(r.hash) },
      title: 'Files and directories loaded', rows: (r.files || []).map((f) => ({ index: f.index, name: f.name, mftEntry: f.ref ? f.ref.entry : '', mftSequence: f.ref ? f.ref.sequence : '' })) }; },
  mft_parse: (m, b, ov = {}) => { const r = m.parseMft(b, {}); if (!r.ok) return { error: r.error };
    const MAX_ROWS = ov.__allRows ? Infinity : 500000;
    const T = r.ticks, pathOf = mftPaths(r), live = r.records.filter((x) => !x.empty);
    const t = (x, k, has) => (has && T ? ftIso(T[x.index * 8 + k]) : '');
    return { meta: { 'Record size': r.recordSize, Records: `${live.length}${r.records.length > live.length ? ` (${r.records.length - live.length} empty slot(s) not listed)` : ''}`, 'In use': live.filter((x) => !x.error && x.inUse).length, Deleted: live.filter((x) => !x.error && !x.inUse).length, Warnings: (r.warnings || []).join('; ') }, title: 'MFT records',
      columns: { siCreated: '$SI created', siModified: '$SI modified', fnCreated: '$FN created', fnModified: '$FN modified' },
      hideBelow: { fnCreated: 1300, fnModified: 1300, streams: 1450, sequence: 1450 },
      truncated: live.length > MAX_ROWS ? { shown: MAX_ROWS, total: live.length } : null,
      rows: live.slice(0, MAX_ROWS).map((x) => ({ entry: x.index, sequence: x.sequence ?? '', state: x.error ? 'error' : x.inUse ? 'in use' : 'deleted', type: x.error ? '' : x.directory ? 'dir' : 'file', path: x.error ? '' : (x.extensionOf != null ? `(extension of ${x.extensionOf})` : pathOf(x)), size: x.size ?? '',
        siCreated: t(x, 0, x.hasSi), siModified: t(x, 1, x.hasSi), fnCreated: t(x, 4, x.hasFn), fnModified: t(x, 5, x.hasFn), streams: (x.streams || []).length || '',
        notes: x.error ? String(x.error) : (x.indicators || []).map((i) => (typeof i === 'string' ? i : i.text || i.kind || '')).join('; '), offset: r.recordSize != null && x.index != null ? x.index * r.recordSize : undefined })) }; },
  jumplist_parse: (m, b) => { const r = m.parseJumpList(b); const dl = r.destList || {};
    return { meta: { Kind: r.kind, 'Link streams': (r.streams || []).length, 'DestList entries': (dl.entries || []).length, Note: dl.error || '' }, title: 'Destinations',
      rows: (dl.entries || []).map((e) => ({ entry: e.entryNumber ?? e.index ?? '', path: e.path || e.target || '', host: e.host || '', accessed: e.lastAccess || e.accessed || '', count: e.accessCount ?? '', pinned: e.pinned != null ? (e.pinned ? 'yes' : 'no') : '' })).concat((r.streams || []).filter(() => !(dl.entries || []).length).map((st, i) => ({ entry: st.name || i, path: st.target || st.path || '', host: '', accessed: st.modified || '', count: '', pinned: '' }))) }; },
  minidump_parse: (m, b) => { const r = m.parseMinidump(b); if (!r.ok) return { error: r.error };
    const s = r.system || {}, x = r.exception;
    return { meta: { System: s.major != null ? `Windows ${s.major}.${s.minor} build ${s.build}${s.csd ? ` ${s.csd}` : ''}, ${s.cpus} CPU(s)` : '', Process: r.misc ? `pid ${r.misc.pid}, created ${r.misc.created}` : '', Exception: x ? `code ${hexs(x.code >>> 0)} at ${hexs(x.address)} (thread ${x.threadId})` : 'none', Streams: (r.streams || []).map((t) => t.name).join(', ') }, title: 'Loaded modules',
      rows: (r.modules || []).map((md) => ({ name: md.name, base: hexs(Number(md.base)), size: md.size, version: md.version || '', timestamp: md.time ? new Date(md.time * 1000).toISOString() : '', pdb: md.cv ? (md.cv.path || md.cv.guid || md.cv.kind || '') : '' })) }; },
  utmp_parse: (m, b) => { const r = m.parseUtmp(b, 'auto', {}); if (!r.ok) return { error: r.error };
    return { meta: { Layout: r.layout ? r.layout.name : r.format, Records: r.total, Counts: Object.entries(r.counts || {}).map(([k, v]) => `${k} ${v}`).join(', ') }, title: 'Login records',
      rows: (r.records || []).map((x) => (x.zero ? { time: '', type: 'empty slot (zero-filled)', user: '', line: '', host: '', pid: '', address: '', offset: x.offset }
        : x.unparsed ? { time: '', type: `not a record (${x.size} bytes)`, user: '', line: '', host: '', pid: '', address: '', offset: x.offset }
        : { time: x.time, type: x.typeName, user: x.user, line: x.line, host: x.host, pid: x.pid, address: x.addr || '', offset: x.offset }))
        .concat(utmpTail(r, b)) }; },
  sqlite_wal: (m, b) => { const r = m.parseWal(b); if (!r || !r.header) return { error: 'not a SQLite WAL' };
    return { meta: { 'Page size': r.header.pageSize, 'Checkpoint sequence': r.header.ckptSeq, 'Header checksum': r.header.checksumOk ? 'ok' : 'bad', 'Last commit frame': r.lastCommit, 'First invalid frame': r.firstInvalid < 0 ? 'none' : r.firstInvalid }, title: 'Frames',
      rows: (r.frames || []).map((f) => ({ frame: f.index, page: f.page, commit: f.commitSize || '', valid: f.valid ? 'yes' : 'no', checksum: f.checksumOk ? 'ok' : 'bad', salt: f.saltOk ? 'ok' : 'stale', offset: f.offset })) }; },
};

export async function runOp(key, bytes, opId, overrides = {}) {
  const load = OP_MODULES[opId];
  if (!load) return { error: `unknown operation ${opId}` };
  const mod = await load();
  const op = (mod.OPS || []).find((o) => o.id === opId);
  if (!op) return { error: `operation ${opId} is not available` };
  keep(key, { kind: 'op', bytes, opId });
  const params = (op.params || []).map((p) => (p in overrides ? overrides[p] : mod.PARAMS && mod.PARAMS[p] ? mod.PARAMS[p].default : undefined));
  // the catalogue operations take their input as a base64 data URL (the same form the recipe runner passes)
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  const out = await op.func(`data:application/octet-stream;base64,${btoa(bin)}`, ...params);
  const paramDefs = (op.params || []).map((p) => ({ id: p, ...(mod.PARAMS && mod.PARAMS[p] ? { label: mod.PARAMS[p].label, type: mod.PARAMS[p].type, options: mod.PARAMS[p].options, value: p in overrides ? overrides[p] : mod.PARAMS[p].default } : {}) }));
  let table = null;
  try { if (STRUCT[opId]) table = forView(STRUCT[opId](mod, bytes, overrides)); } catch (e) { table = { error: e.message }; }
  return { opId, name: op.name, text: typeof out === 'string' ? out : JSON.stringify(out, null, 2), params: paramDefs, table };
}

export async function rerunOp(key, overrides) {
  const { bytes, opId } = get(key);
  return runOp(key, bytes, opId, overrides);
}

// ---- EVTX --------------------------------------------------------------------

const LEVELS = { 0: 'Information', 1: 'Critical', 2: 'Error', 3: 'Warning', 4: 'Information', 5: 'Verbose' };

export function evtxOpen(key, bytes) {
  const res = parseEvtx(bytes);
  if (res.error) return { error: res.error };
  keep(key, { kind: 'evtx', bytes, res });
  const rows = res.records.map((r, i) => {
    const f = r.fields || {};
    const data = [...String(r.xml || '').matchAll(/<Data(?:\s+Name=['"]([^'"]*)['"])?>([^<]*)<\/Data>/g)].slice(0, 6).map((m) => (m[1] ? `${m[1]}=${m[2]}` : m[2])).join(', ');
    return { i, recordId: String(r.recordId), time: f.timeCreated || r.written, eventId: f.eventId, provider: f.provider, level: LEVELS[f.level] || f.level || '', computer: f.computer, channel: f.channel, summary: data };
  });
  return { header: forView(res.header || {}), chunks: (res.chunks || []).length, rows, warnings: (res.warnings || []).slice(0, 200) };
}

export function evtxRecord(key, i) {
  const { res } = get(key);
  const r = res.records[i];
  if (!r) throw new Error('record not found');
  return { xml: r.xml, fields: r.fields, recordId: String(r.recordId), written: r.written };
}
