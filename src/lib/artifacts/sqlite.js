/**
 * SQLite database file parser and forensic reader (category 'forensic_artifacts').
 *
 * Reads the database header, the schema, table rows (rowid tables and WITHOUT
 * ROWID tables, overflow pages, columns added later by ALTER TABLE with their
 * declared defaults), recovers deleted records from free space, and reads
 * write-ahead-log (-wal) files. Every page number, cell pointer and declared
 * length is checked against the page and the file before use; damaged cells
 * are skipped with a warning and never cause allocation from declared sizes.
 * Pure JS, never throws to the caller.
 *
 * Format reference: https://www.sqlite.org/fileformat2.html
 */

import { title, section, kv, fmtSize, utf16be, guardOps } from '../docs/triageUtils.js';
import { bytesToHex, sha256Hex } from '../binary/binUtils.js';
import { readInput, headMatches, capLines, isEmptyInput, pagingLine, warningLines } from './input.js';
import { trimEndWhitespace } from '../util/trimEnd.js';

const MAGIC = 'SQLite format 3\x00';
const PAGE_TYPES = { 2: 'interior index', 5: 'interior table', 10: 'leaf index', 13: 'leaf table' };
const ENCODINGS = { 1: 'UTF-8', 2: 'UTF-16le', 3: 'UTF-16be' };
/** Report size limit in characters, well below the engine's maximum string length. */
export const SQLITE_LIMITS = { reportChars: 128 * 1024 * 1024, carveMs: 8000, carveSteps: 200000 };

function u8(b, o) { return (o >= 0 && o < b.length) ? b[o] : 0; }
function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? ((b[o] << 8) | b[o + 1]) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? (b[o] * 0x1000000 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) : 0; }
function u32le(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function latin(b, o, n) { let s = ''; const e = Math.min(b.length, o + n); for (let i = o; i < e; i++) s += String.fromCharCode(b[i]); return s; }

function readBEBig(b, o, n) { let v = 0n; for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(u8(b, o + i)); return v; }
function signedBig(v, bits) { const max = 1n << BigInt(bits - 1); return v >= max ? v - (1n << BigInt(bits)) : v; }
function shrink(v) { return (v <= 9007199254740991n && v >= -9007199254740991n) ? Number(v) : v; }

/** SQLite varint at o. Returns [BigInt, length]. */
function readVarint(b, o) {
  let result = 0n;
  for (let i = 0; i < 8; i++) {
    const byte = u8(b, o + i);
    result = (result << 7n) | BigInt(byte & 0x7f);
    if (!(byte & 0x80)) return [result, i + 1];
  }
  return [(result << 8n) | BigInt(u8(b, o + 8)), 9];
}

function decodeText(bytes, encoding) {
  if (!bytes || bytes.length === 0) return '';
  try {
    if (encoding === 2) return new TextDecoder('utf-16le').decode(bytes);
    if (encoding === 3) return utf16be(bytes);
    return new TextDecoder('utf-8').decode(bytes);
  } catch { return latin(bytes, 0, bytes.length); }
}

const serialLen = (st) => (st >= 12 ? (st % 2 === 0 ? (st - 12) / 2 : (st - 13) / 2) : [0, 1, 2, 3, 4, 6, 8, 8, 0, 0, -1, -1][st]);

/**
 * Decode one record. Never reads past the payload: a value whose body does not
 * fit becomes {corrupt} and decoding stops. Returns {values, complete}.
 */
function decodeRecord(payload, encoding, warnings, where = 'record') {
  const values = [];
  if (!payload || payload.length === 0) return { values, complete: false };
  const [hl, n] = readVarint(payload, 0);
  let hdrLen = hl > BigInt(payload.length) ? payload.length + 1 : Number(hl);
  if (hdrLen < n || hdrLen > payload.length) {
    warnings.push(`${where}: record header length ${hl} does not fit the ${payload.length}-byte payload`);
    return { values, complete: false };
  }
  const serials = [];
  for (let p = n; p < hdrLen;) {
    const [st, m] = readVarint(payload, p);
    if (st > 0xffffffffn) { warnings.push(`${where}: serial type ${st} is out of range`); return { values, complete: false }; }
    serials.push(Number(st)); p += m;
  }
  let body = hdrLen;
  for (const st of serials) {
    const len = serialLen(st);
    if (len < 0) { values.push({ corrupt: `reserved serial type ${st}` }); warnings.push(`${where}: reserved serial type ${st}`); return { values, complete: false }; }
    if (body + len > payload.length) {
      values.push({ corrupt: `value needs ${len} bytes, ${Math.max(0, payload.length - body)} left in the record` });
      warnings.push(`${where}: value ${values.length} (serial type ${st}) needs ${len} bytes but only ${Math.max(0, payload.length - body)} remain; record truncated`);
      return { values, complete: false };
    }
    let v;
    if (st === 0) v = null;
    else if (st >= 1 && st <= 6) v = shrink(signedBig(readBEBig(payload, body, len), len * 8));
    else if (st === 7) v = { real: new DataView(payload.buffer, payload.byteOffset + body, 8).getFloat64(0, false) };
    else if (st === 8) v = 0;
    else if (st === 9) v = 1;
    else if (st % 2 === 0) v = { blob: payload.slice(body, body + len) };
    else v = { text: decodeText(payload.subarray(body, body + len), encoding) };
    values.push(v);
    body += len;
  }
  return { values, complete: true };
}

// ---------------------------------------------------------------------------
// CREATE TABLE parsing
// ---------------------------------------------------------------------------
function sqlTokens(sql) {
  const t = [];
  let i = 0;
  const s = String(sql || '');
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '-' && s[i + 1] === '-') { while (i < s.length && s[i] !== '\n') i++; continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; continue; }
    if (c === '"' || c === '`' || c === "'") {
      let v = ''; let j = i + 1;
      for (; j < s.length; j++) { if (s[j] === c) { if (s[j + 1] === c) { v += c; j++; continue; } break; } v += s[j]; }
      t.push({ t: c === "'" ? 's' : 'id', v, raw: s.slice(i, j + 1) }); i = j + 1; continue;
    }
    if (c === '[') { const e = s.indexOf(']', i + 1); const j = e < 0 ? s.length : e; t.push({ t: 'id', v: s.slice(i + 1, j), raw: s.slice(i, j + 1) }); i = j + 1; continue; }
    const w = /^[A-Za-z_\u0080-￿][A-Za-z0-9_$\u0080-￿]*/.exec(s.slice(i, i + 256));
    if (w) { t.push({ t: 'w', v: w[0], u: w[0].toUpperCase(), raw: w[0] }); i += w[0].length; continue; }
    const num = /^(0x[0-9a-fA-F]+|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?)/.exec(s.slice(i, i + 64));
    if (num) { t.push({ t: 'n', v: num[0], raw: num[0] }); i += num[0].length; continue; }
    t.push({ t: 'p', v: c, raw: c }); i++;
  }
  return t;
}

/** SQLite column affinity rules (datatype documentation, section 3.1). */
function affinityOf(type) {
  const u = String(type || '').toUpperCase();
  if (u.includes('INT')) return 'INTEGER';
  if (/CHAR|CLOB|TEXT/.test(u)) return 'TEXT';
  if (u.includes('BLOB') || !u) return 'BLOB';
  if (/REAL|FLOA|DOUB/.test(u)) return 'REAL';
  return 'NUMERIC';
}

const COL_KW = new Set(['CONSTRAINT', 'PRIMARY', 'NOT', 'NULL', 'UNIQUE', 'CHECK', 'DEFAULT', 'COLLATE', 'REFERENCES', 'GENERATED', 'AS']);

function literalValue(toks) {
  if (!toks.length) return undefined;
  let k = 0, sign = 1;
  if (toks[0].t === 'p' && (toks[0].v === '-' || toks[0].v === '+')) { sign = toks[0].v === '-' ? -1 : 1; k = 1; }
  const t = toks[k];
  if (!t || k + 1 !== toks.length) return { expr: toks.map((x) => x.raw).join(' ') };
  if (t.t === 'n') {
    if (/^0x/i.test(t.v)) return { value: shrink(BigInt(t.v) * BigInt(sign)) };
    if (/[.eE]/.test(t.v)) return { value: { real: sign * Number(t.v) } };
    return { value: shrink(BigInt(t.v) * BigInt(sign)) };
  }
  if (t.t === 's' || t.t === 'id') return { value: { text: t.v } };
  if (t.t === 'w') {
    if (t.u === 'NULL') return { value: null };
    if (t.u === 'TRUE') return { value: 1 };
    if (t.u === 'FALSE') return { value: 0 };
    return { expr: t.raw };
  }
  return { expr: toks.map((x) => x.raw).join(' ') };
}

/** Split tokens at top-level commas between start and the matching ')'. Returns [items, endIndex]. */
function splitList(toks, start) {
  const items = []; let cur = []; let depth = 0; let i = start;
  for (; i < toks.length; i++) {
    const t = toks[i];
    if (t.t === 'p' && t.v === '(') depth++;
    if (t.t === 'p' && t.v === ')') { if (depth === 0) break; depth--; }
    if (t.t === 'p' && t.v === ',' && depth === 0) { items.push(cur); cur = []; continue; }
    cur.push(t);
  }
  if (cur.length) items.push(cur);
  return [items, i];
}

/** Skip a balanced (...) group starting at toks[i] === '('. Returns the index after it. */
function skipGroup(toks, i) {
  let depth = 0;
  for (; i < toks.length; i++) {
    if (toks[i].t === 'p' && toks[i].v === '(') depth++;
    else if (toks[i].t === 'p' && toks[i].v === ')') { depth--; if (depth === 0) return i + 1; }
  }
  return i;
}

/**
 * Parse CREATE TABLE. Returns {name, columns, withoutRowid, strict, pk, ipkIndex}
 * or null. Each column: {name, type, affinity, pk, pkDesc, autoinc, notNull,
 * dflt ({value}|{expr}|undefined), generated ('VIRTUAL'|'STORED'|null), isIpk}.
 */
export function parseCreateTable(sql) {
  const toks = sqlTokens(sql);
  let i = toks.findIndex((t) => t.t === 'w' && t.u === 'TABLE');
  if (i < 0) return null;
  i++;
  if (toks[i] && toks[i].u === 'IF') i += 3;
  let name = toks[i] ? toks[i].v : ''; i++;
  if (toks[i] && toks[i].t === 'p' && toks[i].v === '.') { name = toks[i + 1] ? toks[i + 1].v : name; i += 2; }
  if (!toks[i] || toks[i].v !== '(') return { name, columns: [], withoutRowid: false, strict: false, pk: [], ipkIndex: -1, asSelect: true };
  const [items, end] = splitList(toks, i + 1);
  const opts = toks.slice(end + 1).filter((t) => t.t === 'w').map((t) => t.u);
  const withoutRowid = opts.includes('WITHOUT') && opts.includes('ROWID');
  const strict = opts.includes('STRICT');
  const columns = [];
  let tablePk = null;
  for (const it of items) {
    if (!it.length) continue;
    let k = 0;
    if (it[0].t === 'w' && it[0].u === 'CONSTRAINT') k = 2;
    const head = it[k];
    if (head && head.t === 'w' && ['PRIMARY', 'UNIQUE', 'CHECK', 'FOREIGN'].includes(head.u) && (k > 0 || head.u !== 'PRIMARY' || (it[k + 1] && it[k + 1].u === 'KEY'))) {
      if (head.u === 'PRIMARY') {
        const open = it.findIndex((t, j) => j > k && t.t === 'p' && t.v === '(');
        if (open > 0) {
          const [cols] = splitList(it, open + 1);
          tablePk = cols.map((c) => ({ name: c[0] ? c[0].v : '', desc: c.some((x) => x.u === 'DESC') }));
        }
      }
      continue;
    }
    const col = { name: head.v, type: '', affinity: 'BLOB', pk: false, pkDesc: false, autoinc: false, notNull: false, dflt: undefined, generated: null, isIpk: false };
    let j = 1;
    const typeParts = [];
    while (j < it.length && !(it[j].t === 'w' && COL_KW.has(it[j].u))) {
      if (it[j].t === 'p' && it[j].v === '(') { const e = skipGroup(it, j); typeParts.push(it.slice(j, e).map((x) => x.raw).join('')); j = e; continue; }
      typeParts.push(it[j].raw); j++;
    }
    col.type = typeParts.join(' ').replace(/\s+\(/g, '(');
    col.affinity = affinityOf(col.type);
    while (j < it.length) {
      const t = it[j];
      if (t.t === 'p' && t.v === '(') { j = skipGroup(it, j); continue; }
      if (t.t !== 'w') { j++; continue; }
      if (t.u === 'PRIMARY' && it[j + 1] && it[j + 1].u === 'KEY') {
        col.pk = true; j += 2;
        if (it[j] && (it[j].u === 'ASC' || it[j].u === 'DESC')) { col.pkDesc = it[j].u === 'DESC'; j++; }
        continue;
      }
      if (t.u === 'AUTOINCREMENT') { col.autoinc = true; j++; continue; }
      if (t.u === 'NOT' && it[j + 1] && it[j + 1].u === 'NULL') { col.notNull = true; j += 2; continue; }
      if (t.u === 'DEFAULT') {
        j++;
        if (it[j] && it[j].t === 'p' && it[j].v === '(') { const e = skipGroup(it, j); col.dflt = literalValue(it.slice(j + 1, e - 1)); j = e; continue; }
        const lit = [];
        if (it[j] && it[j].t === 'p' && (it[j].v === '-' || it[j].v === '+')) lit.push(it[j++]);
        if (it[j]) lit.push(it[j++]);
        col.dflt = literalValue(lit);
        continue;
      }
      if (t.u === 'AS' || t.u === 'GENERATED') {
        if (t.u === 'GENERATED') j += 2; // GENERATED ALWAYS
        if (it[j] && it[j].u === 'AS') j++;
        if (it[j] && it[j].v === '(') j = skipGroup(it, j);
        col.generated = (it[j] && it[j].u === 'STORED') ? 'STORED' : 'VIRTUAL';
        if (it[j] && (it[j].u === 'STORED' || it[j].u === 'VIRTUAL')) j++;
        continue;
      }
      j++;
    }
    columns.push(col);
  }
  if (tablePk) for (const p of tablePk) { const c = columns.find((x) => x.name.toLowerCase() === p.name.toLowerCase()); if (c) { c.pk = true; c.tablePk = true; } }
  const pkCols = columns.filter((c) => c.pk);
  let ipkIndex = -1;
  // rowid alias: single-column primary key declared exactly INTEGER, not WITHOUT ROWID,
  // and not the column-constraint form "INTEGER PRIMARY KEY DESC"
  if (!withoutRowid && pkCols.length === 1) {
    const c = pkCols[0];
    if (c.type.toUpperCase() === 'INTEGER' && !(c.pkDesc && !c.tablePk)) { c.isIpk = true; ipkIndex = columns.indexOf(c); }
  }
  const pk = tablePk ? tablePk.map((p) => columns.findIndex((c) => c.name.toLowerCase() === p.name.toLowerCase())).filter((x) => x >= 0) : pkCols.map((c) => columns.indexOf(c));
  return { name, columns, withoutRowid, strict, pk, ipkIndex };
}

/** Columns of a CREATE TABLE in declared order (kept for the File Analyzer view). */
function parseColumns(sql) {
  const d = parseCreateTable(sql);
  return d ? d.columns : [];
}

/** Record position -> declared column index. */
function recordLayout(def) {
  const stored = def.columns.map((c, i) => i).filter((i) => def.columns[i].generated !== 'VIRTUAL');
  if (!def.withoutRowid) return stored;
  const pk = def.pk.filter((i) => def.columns[i].generated !== 'VIRTUAL');
  return pk.concat(stored.filter((i) => !pk.includes(i)));
}

// ---------------------------------------------------------------------------
// Pages and b-trees
// ---------------------------------------------------------------------------
function parseHeader(b) {
  const pageSizeRaw = u16(b, 16);
  return {
    pageSize: pageSizeRaw === 1 ? 65536 : pageSizeRaw,
    writeVersion: u8(b, 18), readVersion: u8(b, 19), reserved: u8(b, 20),
    maxPayloadFrac: u8(b, 21), minPayloadFrac: u8(b, 22), leafPayloadFrac: u8(b, 23),
    changeCounter: u32(b, 24), dbSizePages: u32(b, 28),
    firstFreelistTrunk: u32(b, 32), freelistPages: u32(b, 36),
    schemaCookie: u32(b, 40), schemaFormat: u32(b, 44), defaultCacheSize: u32(b, 48),
    largestRootBtree: u32(b, 52), textEncodingCode: u32(b, 56), userVersion: u32(b, 60),
    incrementalVacuum: u32(b, 64), applicationId: u32(b, 68), versionValidFor: u32(b, 92), sqliteVersion: u32(b, 96),
  };
}

function pageBase(ctx, pageNo) { return (pageNo - 1) * ctx.pageSize; }

/** B-tree page header. Returns null for an invalid page number, {invalid} for a non-b-tree page. */
function readPageHeader(ctx, pageNo) {
  if (pageNo < 1 || pageNo > ctx.pageCount) return null;
  const base = pageBase(ctx, pageNo);
  const ho = base + (pageNo === 1 ? 100 : 0);
  const type = u8(ctx.b, ho);
  if (!PAGE_TYPES[type]) return { type, typeName: 'unknown/' + type, invalid: true, base, ho };
  const interior = type === 2 || type === 5;
  const hdr = interior ? 12 : 8;
  const maxCells = Math.floor((ctx.pageSize - (ho - base) - hdr) / 2);
  let cellCount = u16(ctx.b, ho + 3);
  const clamped = cellCount > maxCells;
  if (clamped) cellCount = maxCells;
  return {
    type, typeName: PAGE_TYPES[type], interior, base, ho,
    firstFreeblock: u16(ctx.b, ho + 1), cellCount, cellCountClamped: clamped,
    cellContentStart: u16(ctx.b, ho + 5) === 0 ? 65536 : u16(ctx.b, ho + 5),
    fragFree: u8(ctx.b, ho + 7), rightMost: interior ? u32(ctx.b, ho + 8) : 0,
    cellPtrArray: ho + hdr,
  };
}

/** Local payload size for a cell (table leaf vs index cells). */
function localSize(ctx, P, leafTable) {
  const U = ctx.usable;
  const X = leafTable ? U - 35 : Math.floor(((U - 12) * 64) / 255) - 23;
  if (P <= X) return P;
  const M = Math.floor(((U - 12) * 32) / 255) - 23;
  const K = M + ((P - M) % (U - 4));
  return K <= X ? K : M;
}

/**
 * Reassemble a cell payload of declared length P starting at off. Returns
 * {data, complete} or null when the cell is unusable. Memory grows only with
 * bytes actually read.
 */
function readPayload(ctx, P, off, pageNo, leafTable, warnings, where) {
  if (P > ctx.b.length) { warnings.push(`${where}: payload length ${P} exceeds the file size (${ctx.b.length}); cell skipped`); return null; }
  const local = Math.min(localSize(ctx, P, leafTable), P);
  const pageEnd = pageBase(ctx, pageNo) + ctx.pageSize;
  if (off + local > pageEnd || off + local > ctx.b.length) { warnings.push(`${where}: cell content runs past the end of page ${pageNo}; cell skipped`); return null; }
  if (local === P) return { data: ctx.b.subarray(off, off + P), complete: true };
  if (off + local + 4 > pageEnd) { warnings.push(`${where}: overflow pointer lies outside page ${pageNo}; cell skipped`); return null; }
  const parts = [ctx.b.subarray(off, off + local)];
  let got = local;
  let ovf = u32(ctx.b, off + local);
  const seen = new Set();
  while (got < P) {
    if (ovf === 0) { warnings.push(`${where}: overflow chain ends after ${got} of ${P} bytes`); break; }
    if (ovf > ctx.pageCount) {
      warnings.push(ovf <= ctx.declaredPages ? `${where}: overflow page ${ovf} is beyond the end of the file (truncated); ${got} of ${P} bytes recovered` : `${where}: overflow page number ${ovf} is invalid; ${got} of ${P} bytes recovered`);
      ctx.missing.add(ovf);
      break;
    }
    if (seen.has(ovf)) { warnings.push(`${where}: overflow chain loops at page ${ovf}`); break; }
    seen.add(ovf);
    const ob = pageBase(ctx, ovf);
    const take = Math.min(ctx.usable - 4, P - got);
    parts.push(ctx.b.subarray(ob + 4, ob + 4 + take)); got += take;
    ovf = u32(ctx.b, ob);
  }
  const data = new Uint8Array(got);
  let o = 0;
  for (const p of parts) { data.set(p, o); o += p.length; }
  return { data, complete: got === P, pages: seen };
}

/** Decode the cell at index i of a page. Returns {rowid, values, complete} or null. */
function readCell(ctx, ph, pageNo, i, warnings, family) {
  const ptr = u16(ctx.b, ph.cellPtrArray + i * 2);
  const where = `page ${pageNo} cell ${i}`;
  const minPtr = ph.cellPtrArray - ph.base + ph.cellCount * 2;
  if (ptr < minPtr || ptr >= ctx.pageSize - 3) { warnings.push(`${where}: cell pointer ${ptr} is outside the page content area; skipped`); return null; }
  let o = ph.base + ptr;
  if (ph.interior && family === 'index') o += 4;
  const [plen, n1] = readVarint(ctx.b, o); o += n1;
  let rowid = null;
  if (family === 'table') { const [r, n2] = readVarint(ctx.b, o); o += n2; rowid = shrink(signedBig(r, 64)); }
  if (plen > BigInt(ctx.b.length)) { warnings.push(`${where}: payload length ${plen} exceeds the file size; skipped`); return null; }
  const pl = readPayload(ctx, Number(plen), o, pageNo, family === 'table', warnings, where);
  if (!pl) return null;
  const rec = decodeRecord(pl.data, ctx.encoding, warnings, where);
  return { rowid, values: rec.values, complete: rec.complete && pl.complete };
}

/**
 * Iterate the rows of a b-tree (iterative, cycle-safe). Table trees yield
 * {rowid, values}; index trees (WITHOUT ROWID tables) yield in key order with rowid null.
 */
function* walkTable(ctx, rootPage, warnings = [], opts = {}) {
  let skip = Number(opts.skip) > 0 ? Math.floor(Number(opts.skip)) : 0; // rows to pass over (table leaves skipped by header count)
  const visited = new Set();
  const stack = [{ page: rootPage }];
  let family = null;
  while (stack.length) {
    const it = stack.pop();
    if (it.cell !== undefined) {
      const ph = readPageHeader(ctx, it.page);
      let r = null;
      try { r = readCell(ctx, ph, it.page, it.cell, warnings, 'index'); } catch (e) { warnings.push(`page ${it.page} cell ${it.cell}: ${e.message}; skipped`); }
      if (r) { if (skip > 0) skip--; else yield { rowid: null, values: r.values, complete: r.complete, page: it.page }; }
      continue;
    }
    const pg = it.page;
    if (pg < 1 || pg > ctx.declaredPages) { warnings.push(`b-tree page number ${pg} is invalid (database has ${ctx.declaredPages} pages); subtree skipped`); continue; }
    if (pg > ctx.pageCount) { warnings.push(`page ${pg} is beyond the end of the file (truncated); its rows are missing`); ctx.missing.add(pg); continue; }
    if (visited.has(pg)) { warnings.push(`page ${pg} is referenced twice in one b-tree (cycle); skipped`); continue; }
    visited.add(pg);
    const ph = readPageHeader(ctx, pg);
    if (!ph || ph.invalid) { warnings.push(`page ${pg} is not a b-tree page (type byte ${ph ? ph.type : '?'}); subtree skipped`); continue; }
    const fam = ph.type === 5 || ph.type === 13 ? 'table' : 'index';
    if (family === null) family = fam;
    if (fam !== family) { warnings.push(`page ${pg} is a page of type "${ph.typeName}" inside a ${family} b-tree; skipped`); continue; }
    if (ph.cellCountClamped) warnings.push(`page ${pg}: cell count ${u16(ctx.b, ph.ho + 3)} exceeds what fits in the page; reading ${ph.cellCount}`);
    if (ph.type === 13 || ph.type === 10) {
      let i0 = 0;
      if (skip > 0) { i0 = Math.min(skip, ph.cellCount); skip -= i0; }
      for (let i = i0; i < ph.cellCount; i++) {
        let r = null;
        try { r = readCell(ctx, ph, pg, i, warnings, fam); } catch (e) { warnings.push(`page ${pg} cell ${i}: ${e.message}; skipped`); }
        if (r) yield { rowid: r.rowid, values: r.values, complete: r.complete, page: pg };
      }
    } else if (ph.type === 5) {
      if (ph.rightMost) stack.push({ page: ph.rightMost });
      for (let i = ph.cellCount - 1; i >= 0; i--) {
        const ptr = u16(ctx.b, ph.cellPtrArray + i * 2);
        if (ptr + 4 > ctx.pageSize) { warnings.push(`page ${pg} cell ${i}: pointer outside the page; skipped`); continue; }
        stack.push({ page: u32(ctx.b, ph.base + ptr) });
      }
    } else { // interior index: in-order (left child, cell, ..., right-most)
      if (ph.rightMost) stack.push({ page: ph.rightMost });
      for (let i = ph.cellCount - 1; i >= 0; i--) {
        const ptr = u16(ctx.b, ph.cellPtrArray + i * 2);
        if (ptr + 4 > ctx.pageSize) { warnings.push(`page ${pg} cell ${i}: pointer outside the page; skipped`); continue; }
        stack.push({ page: pg, cell: i });
        stack.push({ page: u32(ctx.b, ph.base + ptr) });
      }
    }
  }
}

/** Row count from page headers alone (no record decoding). */
function countRows(ctx, rootPage, warnings = []) {
  const visited = new Set();
  const stack = [rootPage];
  let rows = 0, missing = 0;
  while (stack.length) {
    const pg = stack.pop();
    if (pg < 1 || pg > ctx.declaredPages || visited.has(pg)) continue;
    if (pg > ctx.pageCount) { missing++; ctx.missing.add(pg); continue; }
    visited.add(pg);
    const ph = readPageHeader(ctx, pg);
    if (!ph || ph.invalid) continue;
    if (ph.type === 13 || ph.type === 10 || ph.type === 2) rows += ph.cellCount;
    if (ph.interior) {
      if (ph.rightMost) stack.push(ph.rightMost);
      for (let i = 0; i < ph.cellCount; i++) stack.push(u32(ctx.b, ph.base + u16(ctx.b, ph.cellPtrArray + i * 2)));
    }
  }
  return { rows, missing, pages: visited.size };
}

/** Pages of a b-tree (for carving ownership). */
function treePages(ctx, root, out = new Set()) {
  const stack = [root];
  while (stack.length) {
    const pg = stack.pop();
    if (pg < 1 || pg > ctx.pageCount || out.has(pg)) continue;
    out.add(pg);
    const ph = readPageHeader(ctx, pg);
    if (!ph || ph.invalid || !ph.interior) continue;
    if (ph.rightMost) stack.push(ph.rightMost);
    for (let i = 0; i < ph.cellCount; i++) stack.push(u32(ctx.b, ph.base + u16(ctx.b, ph.cellPtrArray + i * 2)));
  }
  return out;
}

function freelistPages(ctx) {
  const out = new Set();
  let t = ctx.header.firstFreelistTrunk, guard = 0;
  while (t && t <= ctx.pageCount && !out.has(t) && guard++ < 1000000) {
    out.add(t);
    const base = pageBase(ctx, t);
    const n = Math.min(u32(ctx.b, base + 4), (ctx.usable - 8) / 4);
    for (let i = 0; i < n; i++) { const l = u32(ctx.b, base + 8 + i * 4); if (l && l <= ctx.pageCount) out.add(l); }
    t = u32(ctx.b, base);
  }
  return out;
}

function parseSchema(ctx, warnings) {
  const objects = [];
  const txt = (x) => (x && typeof x === 'object' && 'text' in x) ? x.text : (x === null || x === undefined ? '' : String(x));
  for (const row of walkTable(ctx, 1, warnings)) {
    const v = row.values;
    objects.push({ type: txt(v[0]), name: txt(v[1]), tblName: txt(v[2]), rootpage: (typeof v[3] === 'number' || typeof v[3] === 'bigint') ? Number(v[3]) : 0, sql: txt(v[4]) });
  }
  for (const o of objects) if (o.type === 'table') o.def = parseCreateTable(o.sql);
  return objects;
}

/** Recognise SQLite side files. */
function identifySidecar(b) {
  if (b.length >= 32 && (u32(b, 0) === 0x377f0682 || u32(b, 0) === 0x377f0683)) return 'wal';
  if (b.length >= 28 && bytesToHex(b.subarray(0, 8)) === 'd9d505f920a163d7') return 'journal';
  return null;
}

export function parseSqlite(bytes) {
  const warnings = [];
  const res = { ok: false, warnings };
  if (!bytes || bytes.length === 0) { res.ok = true; res.empty = true; res.schema = []; res.header = null; res.ctx = null; return res; }
  const side = identifySidecar(bytes);
  if (side === 'wal') { res.error = 'This is a SQLite write-ahead log (-wal) file, not a database. Open it with "SQLite WAL Frames" (optionally with the main database as the second input) to list its frames and see the newer page versions.'; res.sidecar = 'wal'; return res; }
  if (side === 'journal') { res.error = 'This is a SQLite rollback journal (-journal) file, not a database: it holds the original copies of pages changed by an unfinished transaction. ' + journalSummary(bytes); res.sidecar = 'journal'; return res; }
  if (bytes.length < 100) { res.error = `File too small to be a SQLite database (${bytes.length} bytes; the header alone is 100).`; return res; }
  if (latin(bytes, 0, 16) !== MAGIC) { res.error = 'Not a SQLite database: header string "SQLite format 3\\0" not found at offset 0.'; return res; }
  const header = parseHeader(bytes);
  res.header = header;
  if (header.pageSize < 512 || (header.pageSize & (header.pageSize - 1)) !== 0) { res.error = `Invalid page size ${header.pageSize} in the header; the file is damaged.`; return res; }
  const enc = [1, 2, 3].includes(header.textEncodingCode) ? header.textEncodingCode : 1;
  if (enc !== header.textEncodingCode) warnings.push(`unknown text encoding code ${header.textEncodingCode}; assuming UTF-8`);
  const physical = Math.floor(bytes.length / header.pageSize);
  const sizeValid = header.versionValidFor === header.changeCounter && header.dbSizePages > 0;
  const declared = sizeValid ? header.dbSizePages : physical;
  const ctx = {
    b: bytes, pageSize: header.pageSize, usable: header.pageSize - header.reserved,
    pageCount: Math.min(physical, Math.max(declared, physical)), declaredPages: Math.max(declared, physical),
    encoding: enc, header, missing: new Set(),
  };
  res.ctx = ctx;
  res.integrity = { physicalPages: physical, declaredPages: declared, sizeValid, partialBytes: bytes.length % header.pageSize };
  if (sizeValid && physical < declared) warnings.push(`database truncated: the header declares ${declared} pages (${declared * header.pageSize} bytes) but the file holds ${physical} whole pages (${bytes.length} bytes); rows on missing pages are not shown`);
  if (sizeValid && physical > declared) warnings.push(`file holds ${physical - declared} page(s) beyond the declared database size (stale pages after a shrink, or appended data)`);
  if (res.integrity.partialBytes) warnings.push(`file ends with a partial page of ${res.integrity.partialBytes} bytes`);
  res.wal = header.writeVersion === 2 || header.readVersion === 2;
  res.schema = parseSchema(ctx, warnings);
  res.ok = true;
  return res;
}

function journalSummary(b) {
  const pages = u32(b, 8), nonce = u32(b, 12), initial = u32(b, 16), sector = u32(b, 20), ps = u32(b, 24);
  return `Journal header: ${pages === 0xffffffff ? 'page count not recorded' : pages + ' page record(s)'}, checksum nonce 0x${nonce.toString(16)}, original database size ${initial} pages, sector size ${sector}, page size ${ps}.`;
}

// ---------------------------------------------------------------------------
// Value rendering
// ---------------------------------------------------------------------------
function q(s) { return '"' + String(s).replace(/["\x00-\x1f\x7f]/g, (c) => (c === '"' ? '\\"' : '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'))) + '"'; }
function renderReal(x) {
  if (Number.isNaN(x)) return 'NaN';
  if (x === Infinity) return 'Inf';
  if (x === -Infinity) return '-Inf';
  if (Object.is(x, -0)) return '-0.0';
  if (Number.isInteger(x) && Math.abs(x) < 1e21) return x.toFixed(1);
  return String(x);
}
/** Render a value; col (optional) applies REAL affinity to integer-stored values. */
function renderValue(v, col) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'bigint' || typeof v === 'number') return col && col.affinity === 'REAL' ? renderReal(Number(v)) : String(v);
  if (typeof v === 'object') {
    if ('real' in v) return renderReal(v.real);
    if ('text' in v) return q(v.text);
    if ('blob' in v) return `x'${bytesToHex(v.blob)}'`;
    if ('corrupt' in v) return `(corrupt: ${v.corrupt})`;
  }
  return String(v);
}

/** Map a record to declared columns: [{v, note}] with rowid alias and ALTER TABLE defaults applied. */
function mapRow(def, layout, row) {
  const out = def.columns.map(() => ({ v: null, note: null }));
  for (let r = 0; r < layout.length; r++) {
    const ci = layout[r];
    if (r < row.values.length) out[ci].v = row.values[r];
    else {
      const d = def.columns[ci].dflt;
      if (d && 'value' in d) { out[ci].v = d.value; out[ci].note = 'default'; }
      else if (d && d.expr) { out[ci].v = null; out[ci].note = 'default ' + d.expr; }
      else out[ci].note = 'default';
    }
  }
  if (def.ipkIndex >= 0 && (out[def.ipkIndex].v === null || out[def.ipkIndex].v === undefined) && row.rowid !== null) { out[def.ipkIndex].v = row.rowid; out[def.ipkIndex].note = null; }
  for (let ci = 0; ci < def.columns.length; ci++) if (def.columns[ci].generated === 'VIRTUAL') out[ci].note = 'virtual generated column, not stored';
  if (row.values.length > layout.length) out.extra = row.values.slice(layout.length);
  return out;
}

// ---------------------------------------------------------------------------
// Timestamp interpretation (shown next to the stored value, never replacing it)
// ---------------------------------------------------------------------------
const EPOCHS = [
  { id: 'unix_s', label: 'Unix seconds', min: 946684800, max: 2208988800, toMs: (v) => v * 1000 },
  { id: 'unix_ms', label: 'Unix milliseconds', min: 946684800e3, max: 2208988800e3, toMs: (v) => v },
  { id: 'unix_us', label: 'Unix microseconds', min: 946684800e6, max: 2208988800e6, toMs: (v) => v / 1000 },
  { id: 'webkit', label: 'WebKit / Chrome microseconds since 1601', min: 12591158400e6, max: 13853462400e6, toMs: (v) => v / 1000 - 11644473600000 },
  { id: 'cocoa', label: 'Cocoa / Core Data seconds since 2001', min: -31622400, max: 1230768000, toMs: (v) => (v + 978307200) * 1000 },
];
function numOf(v) {
  if (typeof v === 'number') return v;
  if (typeof v === 'bigint') return Number(v);
  if (v && typeof v === 'object' && 'real' in v) return v.real;
  return null;
}
/** Streaming per-column epoch detection. */
function epochTracker(n) {
  const st = Array.from({ length: n }, () => ({ cands: EPOCHS.slice(), other: false, any: false, nonzero: false, big: false }));
  return {
    add(vals) {
      for (let c = 0; c < n; c++) {
        const s = st[c]; const v = vals[c];
        if (s.other || v === null || v === undefined) continue;
        const x = numOf(v);
        if (x === null) { s.other = true; continue; }
        s.any = true; if (x !== 0) s.nonzero = true; if (Math.abs(x) > 1e8) s.big = true;
        if (s.cands.length) s.cands = s.cands.filter((e) => x >= e.min && x <= e.max);
      }
    },
    result() { return st.map((s) => (s.other || !s.any || !s.nonzero ? [] : s.cands.filter((e) => e.id !== 'cocoa' || s.big))); },
  };
}
function epochNote(v, eps) {
  const x = numOf(v);
  if (x === null || !eps || !eps.length) return null;
  return eps.map((e) => { const d = new Date(e.toMs(x)); return isNaN(d) ? null : d.toISOString() + ' (interpretation: ' + e.label + ')'; }).filter(Boolean).join(' or ');
}

// ---------------------------------------------------------------------------
// Report helpers
// ---------------------------------------------------------------------------
const isSqliteHead = (h) => h.length >= 4 && (String.fromCharCode(...h.subarray(0, 15)) === 'SQLite format 3' || (h[0] === 0x37 && h[1] === 0x7f && h[2] === 0x06 && (h[3] === 0x82 || h[3] === 0x83)) || (h[0] === 0xd9 && h[1] === 0xd5 && h[2] === 0x05 && h[3] === 0xf9));
function decodeInput(input) {
  if (isEmptyInput(input)) return { err: 'Error: no input bytes supplied.' };
  if (!headMatches(input, isSqliteHead, 16)) return { err: 'Error: Not a SQLite database: header string "SQLite format 3\\0" not found at offset 0 (nor a -wal or -journal header).' };
  let bytes; try { bytes = readInput(input, isSqliteHead); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { err: 'Error: no input bytes supplied.' };
  return { bytes };
}
function indentSql(sql) { return String(sql).split('\n').map((l) => '    ' + trimEndWhitespace(l)).join('\n'); }
function formatSqliteVersion(n) {
  if (!n) return '(not set)';
  return `${Math.floor(n / 1000000)}.${Math.floor((n % 1000000) / 1000)}.${n % 1000} (${n})`;
}
function walNote(res) { return res.wal ? 'WAL mode: the -wal file is not included in this input; newer data may exist there. Use "SQLite WAL Frames" with the -wal file (and this database as the second input) to see it.' : null; }
function pushWarn(L, warnings) {
  L.push(...warningLines(warnings));
}

// ---------------------------------------------------------------------------
// sqlite_info
// ---------------------------------------------------------------------------
export function sqliteInfo(input) {
  const d = decodeInput(input); if (d.err) return d.err;
  return infoReport(d.bytes);
}

function infoReport(bytes, heading = 'SQLite Database') {
  const res = parseSqlite(bytes);
  if (res.error) return 'Error: ' + res.error;
  if (res.empty) return heading + '\n' + '='.repeat(60) + '\nZero-length file: SQLite treats it as an empty database with no tables. There is nothing to read.';
  const h = res.header, ig = res.integrity;
  const L = [];
  title(L, heading);
  kv(L, 'File size', fmtSize(bytes.length));
  kv(L, 'SHA-256', sha256Hex(bytes));
  if (res.wal) kv(L, 'Journal mode', walNote(res));
  section(L, 'Header');
  kv(L, '  Page size', h.pageSize + ' bytes');
  kv(L, '  Reserved per page', h.reserved + ' bytes');
  kv(L, '  Write / read version', h.writeVersion + ' / ' + h.readVersion + (res.wal ? ' (WAL)' : ' (rollback journal)'));
  kv(L, '  Database size', `${ig.declaredPages} pages` + (ig.sizeValid ? '' : ' (header size field not valid; derived from the file size)'));
  kv(L, '  Pages in file', String(ig.physicalPages) + (ig.sizeValid && ig.physicalPages < ig.declaredPages ? `  TRUNCATED: ${ig.declaredPages - ig.physicalPages} page(s) missing` : ''));
  kv(L, '  File change counter', String(h.changeCounter));
  kv(L, '  Freelist pages', h.freelistPages + (h.firstFreelistTrunk ? ' (first trunk page ' + h.firstFreelistTrunk + ')' : ''));
  kv(L, '  Schema cookie / format', h.schemaCookie + ' / ' + h.schemaFormat);
  kv(L, '  Text encoding', (ENCODINGS[h.textEncodingCode] || 'unknown') + ' (' + h.textEncodingCode + ')');
  kv(L, '  User version', String(h.userVersion));
  kv(L, '  Application ID', '0x' + (h.applicationId >>> 0).toString(16).padStart(8, '0'));
  kv(L, '  Auto-vacuum', h.largestRootBtree ? (h.incrementalVacuum ? 'incremental' : 'full') : 'off');
  kv(L, '  SQLite version', formatSqliteVersion(h.sqliteVersion));
  const by = (t) => res.schema.filter((o) => o.type === t);
  section(L, `Schema objects (${res.schema.length})`);
  kv(L, '  Tables', String(by('table').length));
  kv(L, '  Indexes', String(by('index').length));
  kv(L, '  Views', String(by('view').length));
  kv(L, '  Triggers', String(by('trigger').length));
  if (by('table').length) {
    section(L, 'Tables (row counts from b-tree page headers)');
    for (const t of by('table')) {
      if (!t.rootpage) { L.push(`  ${t.name}  (virtual table, no b-tree)`); continue; }
      const c = countRows(res.ctx, t.rootpage, res.warnings);
      const flags = [];
      if (t.def && t.def.withoutRowid) flags.push('WITHOUT ROWID');
      if (t.def && t.def.strict) flags.push('STRICT');
      L.push(`  ${t.name}  (root page ${t.rootpage}, ${c.rows} rows, ${c.pages} pages${flags.length ? ', ' + flags.join(', ') : ''})` + (c.missing ? `  INCOMPLETE: ${c.missing} page(s) of this table lie beyond the end of the file` : ''));
    }
  }
  if (res.schema.length) {
    section(L, 'CREATE statements (as stored)');
    for (const o of res.schema) if (o.sql) { L.push('  -- ' + o.type + ' ' + o.name); L.push(indentSql(o.sql)); }
  }
  pushWarn(L, res.warnings);
  return capLines(L);
}

// ---------------------------------------------------------------------------
// sqlite_table
// ---------------------------------------------------------------------------
export function sqliteTable(input, sqliteTableName, sqliteMaxRows, sqliteRowOffset) {
  const d = decodeInput(input); if (d.err) return d.err;
  return tableReport(d.bytes, sqliteTableName, sqliteMaxRows, sqliteRowOffset);
}

function findTable(res, want) {
  const tables = res.schema.filter((o) => o.type === 'table');
  const list = tables.map((t) => t.name).join(', ') || '(none)';
  if (!want) return { err: 'Error: no table name supplied. Available tables: ' + list };
  const t = tables.find((x) => x.name === want) || tables.find((x) => x.name.toLowerCase() === want.toLowerCase());
  if (!t) return { err: 'Error: table "' + want + '" not found. Available tables: ' + list };
  if (!t.rootpage) return { err: 'Error: "' + t.name + '" is a virtual table; its rows are not stored in this file.' };
  return { t };
}

function tableReport(bytes, name, maxRowsIn, offsetIn, extra = null) {
  const res = parseSqlite(bytes);
  if (res.error) return 'Error: ' + res.error;
  const f = findTable(res, String(name || '').trim());
  if (f.err) return f.err;
  const t = f.t;
  const def = t.def || { columns: [], withoutRowid: false, pk: [], ipkIndex: -1 };
  const layout = recordLayout(def);
  const unsetRows = maxRowsIn === undefined || maxRowsIn === null || maxRowsIn === '';
  const maxRows = unsetRows ? 10000 : Number(maxRowsIn) > 0 ? Math.floor(Number(maxRowsIn)) : 0;
  const skip = Number(offsetIn) > 0 ? Math.floor(Number(offsetIn)) : 0;
  const cols = def.columns;
  const L = [];
  title(L, (extra && extra.title) || 'SQLite Table: ' + t.name);
  kv(L, 'Root page', String(t.rootpage) + (def.withoutRowid ? ' (WITHOUT ROWID: rows stored in key order in an index b-tree)' : ''));
  if (cols.length) kv(L, 'Columns', cols.map((c) => c.name + (c.type ? ' ' + c.type : '') + (c.isIpk ? ' [rowid alias]' : '') + (c.dflt ? ' [default ' + (c.dflt.expr || renderValue(c.dflt.value, c)) + ']' : '')).join(', '));
  if (res.wal && !extra) kv(L, 'Note', walNote(res));
  if (extra && extra.note) kv(L, 'Note', extra.note);
  L.push(''); L.push(indentSql(t.sql));
  // pass 1: timestamp interpretation over the selected rows (streaming)
  const tracker = epochTracker(cols.length);
  let idx = skip;
  const w1 = [];
  for (const row of walkTable(res.ctx, t.rootpage, w1, { skip })) {
    tracker.add(mapRow(def, layout, row).map((x, i) => (i === def.ipkIndex ? null : x.v)));
    idx++;
    if (maxRows && idx >= skip + maxRows) break;
  }
  const eps = tracker.result();
  section(L, 'Rows');
  const tsCols = eps.map((e, i) => (e.length ? (cols[i] ? cols[i].name : 'col' + i) + ': ' + e.map((x) => x.label).join(' or ') : null)).filter(Boolean);
  if (tsCols.length) L.push('  Timestamp interpretation (every value in the column fits the epoch, years 2000-2040): ' + tsCols.join('; '));
  let shown = 0, len = 0, stopped = -1, incomplete = 0, total = 0;
  idx = skip;
  for (const row of walkTable(res.ctx, t.rootpage, res.warnings, { skip })) {
    if (maxRows && shown >= maxRows) break;
    const m = mapRow(def, layout, row);
    const parts = m.map((x, i) => {
      const nm = cols[i] ? cols[i].name : 'col' + i;
      let s = nm + '=' + renderValue(x.v, cols[i]);
      if (x.note) s += ' (' + x.note + ')';
      const en = i === def.ipkIndex ? null : epochNote(x.v, eps[i]);
      if (en) s += ' [' + en + ']';
      return s;
    });
    if (m.extra) parts.push(...m.extra.map((v, k) => (cols.length ? 'extra' : 'col') + k + '=' + renderValue(v)));
    const tag = extra && extra.tag ? extra.tag(row, m) : '';
    const line = '  [' + (row.rowid !== null ? 'rowid ' + row.rowid : 'row ' + idx) + ']' + tag + ' ' + parts.join(', ') + (row.complete ? '' : '  (record damaged or truncated)');
    if (len + line.length > SQLITE_LIMITS.reportChars) { stopped = idx; break; }
    L.push(line); len += line.length + 1;
    if (!row.complete) incomplete++;
    shown++; idx++;
  }
  total = countRows(res.ctx, t.rootpage, []).rows;
  if (shown === 0) L.push('  (no rows' + (skip ? ' at or after offset ' + skip : '') + ')');
  if (extra && extra.after) extra.after(L);
  L.push('');
  kv(L, 'Rows shown', String(shown) + (skip ? ` (starting at row ${skip})` : '') + ` of ${total} cell(s) in the b-tree`);
  if (incomplete) kv(L, 'Damaged rows', `${incomplete} row(s) shown partially; see warnings`);
  if (stopped >= 0) kv(L, 'Output stopped', `at the ${(SQLITE_LIMITS.reportChars / 1048576).toFixed(0)} MB report limit; the file is fine (see the paging line at the top)`);
  const pg = pagingLine(skip, shown, total, 'Row offset');
  if (pg) L.splice(2, 0, pg);
  pushWarn(L, res.warnings);
  return capLines(L);
}

// ---------------------------------------------------------------------------
// Deleted-record recovery
// ---------------------------------------------------------------------------
function serialFits(st, col) {
  if (!col) return true;
  if (st === 0) return true;
  const isInt = (st >= 1 && st <= 6) || st === 8 || st === 9;
  const isReal = st === 7;
  const isText = st >= 13 && st % 2 === 1;
  const isBlob = st >= 12 && st % 2 === 0;
  if (col.isIpk) return false; // the rowid alias is stored as NULL
  switch (col.affinity) {
    case 'INTEGER': case 'REAL': return isInt || isReal;
    case 'NUMERIC': return isInt || isReal || isText;
    case 'TEXT': return isText || isBlob;
    default: return isInt || isReal || isText || isBlob;
  }
}
function tryRecordAt(b, p, end, ncol, mode, maxSerial = 2 * 65536 + 13) {
  let q0 = p, hdrLen = null;
  if (mode === 'full') { const [h, n] = readVarint(b, q0); hdrLen = Number(h); q0 += n; if (hdrLen < 2 || hdrLen > 1 + ncol * 9) return null; }
  const serials = [];
  while (serials.length < ncol) {
    if (q0 >= end) return null;
    const [st, n] = readVarint(b, q0);
    const v = Number(st);
    if (v === 10 || v === 11 || v > maxSerial) return null;
    serials.push(v); q0 += n;
    if (mode === 'full' && q0 - p > hdrLen) return null;
  }
  if (mode === 'full' && q0 - p !== hdrLen) return null;
  let body = 0;
  for (const st of serials) body += serialLen(st);
  if (q0 + body > end) return null;
  if (!serials.some((st) => st !== 0)) return null;
  return { hdrStart: p, hdrEnd: q0, bodyEnd: q0 + body, serials };
}
function varintBytes(v) {
  const out = [];
  let x = BigInt(v);
  if (x < 0x80n) return [Number(x)];
  const tmp = [];
  while (x > 0n) { tmp.unshift(Number(x & 0x7fn)); x >>= 7n; }
  for (let i = 0; i < tmp.length; i++) out.push(tmp[i] | (i < tmp.length - 1 ? 0x80 : 0));
  return out;
}
/** Decode a carved record from explicit serial types and a body range. */
function decodeSerials(b, serials, bodyStart, bodyEnd, encoding) {
  const hdr = [];
  for (const st of serials) hdr.push(...varintBytes(st));
  let n = 1;
  while (varintBytes(hdr.length + n).length !== n) n++;
  const hl = varintBytes(hdr.length + n);
  const body = b.subarray(bodyStart, bodyEnd);
  const payload = new Uint8Array(hl.length + hdr.length + body.length);
  payload.set(hl, 0); payload.set(hdr, hl.length); payload.set(body, hl.length + hdr.length);
  return decodeRecord(payload, encoding, []).values;
}
/** A BLOB in a TEXT-affinity column of a record without a row id: header bytes read as a value, not a row. */
function blobInText(vals, cols, minLen = 0) {
  return vals.some((v, i) => {
    if (!(v && typeof v === 'object' && 'blob' in v && v.blob.length >= minLen && cols[i] && cols[i].affinity === 'TEXT')) return false;
    // binary at its start (control bytes other than tab/LF/VT/FF/CR): record header bytes, not a stored value
    for (let k = 0; k < Math.min(16, v.blob.length); k++) { const c = v.blob[k]; if (c < 9 || (c > 13 && c < 32)) return true; }
    return false;
  });
}

/** decodePartialRecord for explicit serial types and the body bytes present (bodyStart..avail). */
function decodeSerialsPartial(b, serials, bodyStart, avail, encoding) {
  const hdr = [];
  for (const st of serials) hdr.push(...varintBytes(st));
  let n = 1; while (varintBytes(hdr.length + n).length !== n) n++;
  const hl = varintBytes(hdr.length + n);
  const body = b.subarray(bodyStart, Math.max(bodyStart, avail));
  const payload = new Uint8Array(hl.length + hdr.length + body.length);
  payload.set(hl, 0); payload.set(hdr, hl.length); payload.set(body, hl.length + hdr.length);
  return decodePartialRecord(payload, encoding);
}

function plausibleValues(vals) {
  for (const v of vals) {
    if (v && typeof v === 'object' && 'corrupt' in v) return false;
    if (v && typeof v === 'object' && 'text' in v) {
      const t = v.text;
      if (!t.length) continue;
      // TEXT may hold any character the encoding allows (control characters included); what marks junk is
      // bytes that are not valid in the encoding (decoded as U+FFFD or lone surrogates) and NUL
      let bad = 0;
      for (let i = 0; i < t.length; i++) { const k = t.charCodeAt(i); if (k === 0 || k === 0xfffd) bad++; else if (k >= 0xd800 && k <= 0xdfff) { const n = t.charCodeAt(i + 1); if (k <= 0xdbff && n >= 0xdc00 && n <= 0xdfff) i++; else bad++; } }
      if (bad / t.length > 0.1) return false;
    }
    if (v && typeof v === 'object' && 'real' in v && !Number.isFinite(v.real)) return false;
  }
  return true;
}
const hasText = (vals) => vals.some((v) => v && typeof v === 'object' && (('text' in v && v.text.length >= 2) || ('blob' in v && v.blob.length >= 16)));
// a record whose row id and header start were overwritten needs more than that: a text of 8+ characters or a blob of 16+ bytes
// and its text values must start cleanly: a value that begins with header or pointer bytes read as text
// (control characters other than tab/LF/VT/FF/CR, NUL, invalid sequences) means the alignment is wrong
const hasEvidence = (vals) => vals.some((v) => v && typeof v === 'object' && (('text' in v && v.text.length >= 8) || ('blob' in v && v.blob.length >= 16)))
  && vals.every((v) => { if (!v || typeof v !== 'object' || !('text' in v)) return true; const t = v.text.slice(0, 32); for (let i = 0; i < t.length; i++) { const k = t.charCodeAt(i); if (k < 9 || (k > 13 && k < 32) || k === 0xfffd) return false; } return true; });

/**
 * Decode a record payload that may be cut short (its overflow pages are missing or reused): whole values as
 * usual; a TEXT or BLOB value that is cut keeps the bytes present; values after it are null. Returns
 * {values, cut} with cut = {column, have, need} or null, or null when the header itself is not complete.
 */
function decodePartialRecord(payload, encoding) {
  const [hl, n] = readVarint(payload, 0);
  const hdrLen = Number(hl);
  if (hdrLen < n || hdrLen > payload.length) return null;
  const serials = [];
  for (let p = n; p < hdrLen;) { const [st, m] = readVarint(payload, p); if (st > 0xffffffffn) return null; serials.push(Number(st)); p += m; }
  const values = []; let body = hdrLen, cut = null;
  for (let i = 0; i < serials.length; i++) {
    const st = serials[i], len = serialLen(st);
    if (len < 0) return null;
    if (cut) { values.push(null); continue; }
    if (body + len <= payload.length) {
      const one = decodeRecord(encodeOne(st, payload.subarray(body, body + len)), encoding, []);
      values.push(one.values[0]); body += len; continue;
    }
    if (st < 12) return null; // a number cannot be cut
    let have = Math.max(0, payload.length - body);
    if (st % 2 === 1 && encoding !== 1) have -= have % 2;
    const bytes = payload.subarray(body, body + have);
    values.push(st % 2 === 0 ? { blob: bytes.slice() } : { text: decodeText(bytes, encoding).replace(/\ufffd+$/, '') });
    cut = { column: i, have, need: len };
  }
  return { values, cut };
}
/** A one-value record payload (header + body) for decodeRecord. */
function encodeOne(st, body) {
  const hdr = varintBytes(st);
  let n = 1; while (varintBytes(hdr.length + n).length !== n) n++;
  const hl = varintBytes(hdr.length + n);
  const out = new Uint8Array(hl.length + hdr.length + body.length);
  out.set(hl, 0); out.set(hdr, hl.length); out.set(body, hl.length + hdr.length);
  return out;
}

/** Candidate first serial types for a column given the body length it must occupy. */
function firstSerials(col, len, bytes) {
  const out = [];
  const intSt = { 1: 1, 2: 2, 3: 3, 4: 4, 6: 5, 8: 6 };
  const aff = col ? col.affinity : 'BLOB';
  const printableBytes = bytes && [...bytes].every((x) => x >= 0x20 || x === 9 || x === 10 || x === 13 || x >= 0x80);
  if (aff === 'TEXT' || ((aff === 'BLOB' || aff === 'NUMERIC') && printableBytes)) out.push(13 + 2 * len);
  if (aff === 'TEXT' || aff === 'BLOB') { if (!printableBytes || aff === 'BLOB') out.push(12 + 2 * len); }
  if (aff !== 'TEXT') { if (intSt[len]) out.push(intSt[len]); if (len === 8) out.push(7); if (len === 0) out.push(0, 8, 9); }
  return [...new Set(out)];
}

/**
 * Freeblock whose 4-byte header overwrote the payload length, a 1-byte row id
 * (< 128), the header length and the first serial type: rebuild the first
 * serial type from the cell size and the schema.
 */
function reconstructFirst(ctx, q, len, t, cols) {
  const b = ctx.b;
  const out = [];
  if (!cols.length || cols[0].isIpk) return out;
  for (const st0Bytes of [1, 2]) {
    const p0 = q + 4 + (st0Bytes === 2 ? 1 : 0);
    const rest = tryRecordAt(b, p0, q + len, cols.length - 1, 'noHeaderLen');
    if (!rest) continue;
    if (!rest.serials.every((st, i) => serialFits(st, cols[i + 1]))) continue;
    const H = 1 + st0Bytes + (rest.hdrEnd - p0);
    const P = len - 2; // 1-byte payload length + 1-byte row id
    if (P >= 128) continue;
    const others = rest.serials.reduce((a, st) => a + serialLen(st), 0);
    const len0 = P - H - others;
    if (len0 < 0) continue;
    const bodyStart = rest.hdrEnd;
    for (const st0 of firstSerials(cols[0], len0, b.subarray(bodyStart, bodyStart + len0))) {
      if (serialLen(st0) !== len0) continue;
      if (st0Bytes === 1 && st0 >= 128) continue;
      if (st0Bytes === 2 && (st0 < 128 || (st0 & 0x7f) !== b[q + 4])) continue;
      const vals = decodeSerials(b, [st0, ...rest.serials], bodyStart, bodyStart + len0 + others, ctx.encoding);
      if (!plausibleValues(vals) || !hasEvidence(vals)) continue;
      out.push({ values: vals, end: q + len, how: `header length, row id (< 128) and the first serial type were overwritten by the freeblock header; the first column's type was rebuilt from the cell size (${len} bytes) and the schema` + (len0 === 0 && st0 !== 0 ? ' (first value could be NULL, 0 or 1)' : '') });
      break;
    }
    if (out.length) break;
  }
  return out;
}

// candidate evaluations per region (SQLITE_LIMITS.carveSteps); a region past it is reported as partly examined

/**
 * Follow the overflow chain of a carved cell. Only pages that are free may be used: a page in use by live
 * data (b-tree, overflow, pointer-map), a freelist trunk page or a page already claimed by another carved
 * record ends the chain there. Returns {data, complete, pages, stop}.
 */
function carveChain(ctx, P, off, local) {
  const use = ctx.carveUse;
  const parts = [ctx.b.subarray(off, off + local)];
  let got = local, ovf = u32(ctx.b, off + local), stop = '';
  const pages = [];
  while (got < P) {
    if (ovf === 0) { stop = 'the overflow chain ends early'; break; }
    if (ovf > ctx.pageCount) { stop = `overflow page ${ovf} is beyond the end of the file`; break; }
    if (pages.includes(ovf)) { stop = 'the overflow chain loops'; break; }
    if (use && use.live.has(ovf)) { stop = 'the chain continues into a page that was reused by live data'; break; }
    if (use && use.trunk.has(ovf)) { stop = 'the chain continues into a freelist trunk page (overwritten)'; break; }
    if (use && use.claims.has(ovf)) { stop = 'the chain continues into a page already claimed by another recovered record'; break; }
    pages.push(ovf);
    const ob = pageBase(ctx, ovf), take = Math.min(ctx.usable - 4, P - got);
    parts.push(ctx.b.subarray(ob + 4, ob + 4 + take)); got += take;
    ovf = u32(ctx.b, ob);
  }
  const data = new Uint8Array(got); let o = 0;
  for (const x of parts) { data.set(x, o); o += x.length; }
  return { data, complete: got === P, pages, stop };
}

/**
 * Pages in use by live data: every b-tree page of every schema object, the overflow pages of their cells,
 * the pointer-map pages of an auto-vacuum database; plus the freelist trunk pages, kept apart.
 */
function pageUsage(ctx, schema) {
  const live = new Set([1]);
  const roots = [1, ...schema.filter((o) => o.rootpage > 0).map((o) => o.rootpage)];
  for (const r of roots) treePages(ctx, r, live);
  for (const pg of [...live]) {
    const ph = readPageHeader(ctx, pg);
    if (!ph || ph.invalid || ph.type === 5) continue; // table interior cells carry no payload
    const table = ph.type === 13;
    for (let i = 0; i < ph.cellCount; i++) {
      let o = ph.base + u16(ctx.b, ph.cellPtrArray + i * 2);
      if (ph.type === 2) o += 4;
      const [plen, n1] = readVarint(ctx.b, o); o += n1;
      if (table) { const [, n2] = readVarint(ctx.b, o); o += n2; }
      const P = Number(plen);
      if (!(P > 0) || P > ctx.b.length) continue;
      const local = Math.min(localSize(ctx, P, table), P);
      if (local === P) continue;
      let ovf = u32(ctx.b, o + local), got = local, guard = 0;
      while (got < P && ovf && ovf <= ctx.pageCount && !live.has(ovf) && guard++ < 1000000) { live.add(ovf); got += ctx.usable - 4; ovf = u32(ctx.b, pageBase(ctx, ovf)); }
    }
  }
  if (u32(ctx.b, 52)) { // auto-vacuum: pointer-map pages at 2, 2 + J, 2 + 2J, ...
    const J = Math.floor(ctx.usable / 5) + 1;
    for (let pg = 2; pg <= ctx.pageCount; pg += J) live.add(pg);
  }
  const trunk = new Set();
  let t = ctx.header.firstFreelistTrunk, guard = 0;
  while (t && t <= ctx.pageCount && !trunk.has(t) && guard++ < 1000000) { trunk.add(t); t = u32(ctx.b, pageBase(ctx, t)); }
  return { live, trunk, claims: new Set() };
}

function carveRegion(ctx, start, end, tables, kind, stats = null) {
  const b = ctx.b;
  const out = [];
  let p = start, steps = 0;
  const isFree = kind === 'freeblock';
  let inFreeTail = false;
  let boundary = isFree ? start : -1; // position where a cell is known to start
  while (p < end - 2) {
    if (++steps > SQLITE_LIMITS.carveSteps) { if (stats) stats.partial = (stats.partial || 0) + 1; break; }
    let hit = null;
    for (const t of tables) {
      if (!t.ncol) continue;
      const cols = t.recCols;
      const fits = (rec, cs) => rec.serials.every((st, i) => serialFits(st, cs[i]));
      if (!isFree || inFreeTail) {
        const [plen, n1] = readVarint(b, p);
        const P = Number(plen);
        if (P >= 2 && P <= ctx.usable - 35) {
          const [rowid, n2] = readVarint(b, p + n1);
          const rs = p + n1 + n2;
          const rec = tryRecordAt(b, rs, Math.min(end, rs + P), t.ncol, 'full');
          if (rec && rec.bodyEnd - rs === P && fits(rec, cols)) {
            const vals = decodeSerials(b, rec.serials, rec.hdrEnd, rec.bodyEnd, ctx.encoding);
            if (plausibleValues(vals)) { hit = { table: t, offset: p, rowid: shrink(signedBig(rowid, 64)), values: vals, confidence: 'high', how: 'complete cell (payload length, row id and record header agree)', end: rec.bodyEnd, serials: rec.serials, bodyStart: rec.hdrEnd }; break; }
          }
        } else if (P > ctx.usable - 35 && P <= ctx.b.length) {
          // a cell too large for the page: header and first bytes here, the rest on overflow pages. The header
          // size and the serial-type lengths must add up to P exactly before anything is decoded.
          const [rowid, n2] = readVarint(b, p + n1);
          const rs = p + n1 + n2;
          const local = localSize(ctx, P, true);
          if (rs + local + 4 <= end) {
            const rec = tryRecordAt(b, rs, rs + P, t.ncol, 'full', 2 * P + 13);
            if (rec && rec.bodyEnd - rs === P && rec.hdrEnd <= rs + local && fits(rec, cols)) {
              const ch = carveChain(ctx, P, rs, local);
              const dr = ch.complete ? { values: decodeRecord(ch.data, ctx.encoding, []).values, cut: null } : decodePartialRecord(ch.data, ctx.encoding);
              if (dr && dr.values.length === t.ncol && plausibleValues(dr.values) && (ch.complete || (dr.cut && dr.cut.have >= 16))) {
                if (ctx.carveUse) for (const pg of ch.pages) ctx.carveUse.claims.add(pg);
                hit = { table: t, offset: p, rowid: shrink(signedBig(rowid, 64)), values: dr.values, confidence: ch.complete ? 'high' : 'medium',
                  how: ch.complete ? `complete cell with its overflow chain (${P} bytes; payload length, row id, record header and free overflow pages agree)` : `${ch.data.length} of ${P} bytes recovered - ${ch.stop}; value truncated (${dr.cut.have} of ${dr.cut.need} bytes of column ${dr.cut.column + 1} present)`,
                  end: rs + local + 4, ovfPages: ch.pages, serials: rec.serials, bodyStart: rec.hdrEnd };
              }
            }
          } else if (rs + 32 < end) {
            // the cell's first page part runs past the free region: later cells were written over its end.
            // Header and sizes must still agree; only the bytes inside the region are kept.
            const rec = tryRecordAt(b, rs, rs + P, t.ncol, 'full', 2 * P + 13);
            if (rec && rec.bodyEnd - rs === P && rec.hdrEnd < end - 16 && fits(rec, cols)) {
              const dr = decodeSerialsPartial(b, rec.serials, rec.hdrEnd, end, ctx.encoding);
              if (dr && dr.cut && dr.cut.have >= 16 && dr.values.length === t.ncol && plausibleValues(dr.values)) {
                hit = { table: t, offset: p, rowid: shrink(signedBig(rowid, 64)), values: dr.values, confidence: 'medium',
                  how: `cell partly overwritten: its first-page part ends at the free region's end (0x${end.toString(16)}), later cells hold the rest of it; ${end - rs} of ${P} bytes recovered; value truncated (${dr.cut.have} of ${dr.cut.need} bytes of column ${dr.cut.column + 1} present)`,
                  end };
              }
            }
          }
        }
      }
      if (isFree && !hit && p === boundary) {
        // the first 4 bytes of the cell were overwritten by a freeblock header
        const ipkFirst = cols[0] && cols[0].isIpk;
        const attempts = [];
        for (let k = 0; k <= 6; k++) {
          attempts.push({ k, mode: 'full', cols, conf: 'medium', how: 'record header found after the freeblock header (row id overwritten)' });
          if (ipkFirst) attempts.push({ k, mode: 'noHeaderLen', cols: cols.slice(1), lead: 1, conf: 'medium', how: 'serial types found after the freeblock header; header length, row id and the NULL rowid-alias column were overwritten' });
          if (k === 0) attempts.push({ k, mode: 'noHeaderLen', cols, conf: 'medium', how: 'serial types found after the freeblock header (payload length, 2-byte row id or header length overwritten)' });
        }
        for (const at of attempts) {
          const q0 = p + 4 + at.k;
          if (q0 >= end) break;
          const rec = tryRecordAt(b, q0, end, at.cols.length, at.mode);
          if (rec && fits(rec, at.cols)) {
            let vals = decodeSerials(b, rec.serials, rec.hdrEnd, rec.bodyEnd, ctx.encoding);
            if (at.lead) vals = [null].concat(vals);
            if (!plausibleValues(vals) || !hasEvidence(vals) || blobInText(vals, cols, 512)) continue;
            hit = { table: t, offset: q0, rowid: null, values: vals, confidence: at.conf, how: at.how, end: rec.bodyEnd };
            break;
          }
          // a large row whose overflow pages cannot be attributed: the header promises more than the region holds
          const big = tryRecordAt(b, q0, q0 + 2 * ctx.b.length + 64, at.cols.length, at.mode, 2 * ctx.b.length + 13);
          if (!big || big.hdrEnd >= end || big.bodyEnd <= end || !fits(big, at.cols)) continue;
          {
            // only a cell that really overflowed: its payload passes the in-page limit and the bytes left in
            // the region match the local part SQLite keeps for that payload size (plus the 4-byte page link)
            const P = big.bodyEnd - q0 + (at.mode === 'noHeaderLen' ? 1 : 0);
            if (P <= ctx.usable - 35) continue;
            const local = localSize(ctx, P, true), have = end - q0;
            if (have < local - 12 || have > local + 4 + 12) continue;
          }
          const pr = decodeSerialsPartial(b, big.serials, big.hdrEnd, end, ctx.encoding);
          if (!pr || !pr.cut || pr.cut.have < 16) continue;
          let vals = pr.values;
          if (at.lead) vals = [null].concat(vals);
          if (!plausibleValues(vals) || !hasText(vals) || blobInText(vals, cols)) continue;
          hit = { table: t, offset: q0, rowid: null, values: vals, confidence: at.conf, how: `${at.how}; value truncated: ${pr.cut.have} of ${pr.cut.need} bytes present (the rest was in overflow pages that are not attributable)`, end };
          break;
        }
        if (!hit) {
          const regionLen = (kind === 'freeblock' && p === start) ? end - start : 0;
          if (regionLen) { const r = reconstructFirst(ctx, p, regionLen, t, cols); if (r.length) hit = { table: t, offset: p, rowid: null, values: r[0].values, confidence: 'medium', how: r[0].how, end: r[0].end }; }
        }
      }
      if (hit) break;
    }
    if (hit) { out.push(hit); p = hit.end; if (isFree) { inFreeTail = true; boundary = p; } }
    else if (isFree && !inFreeTail) { inFreeTail = true; p += 4; boundary = -1; }
    else p++;
  }
  return out;
}

/**
 * Unallocated space and freelist pages keep old cells. Intact cells are carved
 * directly; cells that were freed earlier sit behind stale 4-byte freeblock
 * headers (next offset, size), which are located by their shape and carved
 * like live freeblocks.
 */
function carveWithStale(ctx, r, start, end, cands, label, stats = null) {
  const hits = carveRegion(ctx, start, end, cands, 'unallocated', stats).map((x) => ({ ...x, region: r }));
  const pageStart = pageBase(ctx, r.page);
  const taken = (a, z) => hits.some((h) => !(z <= h.offset || a >= h.end));
  for (let p = start; p + 8 < end; p++) {
    const next = u16(ctx.b, p), size = u16(ctx.b, p + 2);
    if (size < 8 || size > ctx.pageSize) continue;
    if (next !== 0 && (next <= p - pageStart || next >= ctx.pageSize)) continue;
    // freeblocks are kept in ascending order without overlap: the next one starts after this one ends
    if (next !== 0 && next < p - pageStart + size) continue;
    const e = Math.min(end, p + size);
    if (taken(p, Math.min(e, p + 8))) continue;
    const got = carveRegion(ctx, p, e, cands, 'freeblock', stats);
    if (got.length) {
      const first = got[0];
      hits.push({ ...first, region: r, how: first.how + '; ' + label });
      p = first.end - 1;
    }
  }
  return hits;
}

/** Live rows of a table for cross-checking carved records: rowid -> key, key set. */
function liveIndex(res, t) {
  const byRowid = new Map(), keys = new Map(), cols = [], rowids = [], heads = new Map();
  const def = t.def;
  const layout = recordLayout(def);
  for (const row of walkTable(res.ctx, t.root, [])) {
    const m = mapRow(def, layout, row);
    const vals = m.map((x) => x.v);
    const rv = vals.map((v, i) => renderValue(v, def.columns[i])); // each value rendered once
    const key = rv.map((x, i) => (i === def.ipkIndex ? '' : x)).join('\u0001');
    const idx = rowids.length;
    rowids.push(row.rowid);
    if (!keys.has(key)) keys.set(key, row.rowid);
    if (row.rowid !== null) { byRowid.set(String(row.rowid), key); heads.set(String(row.rowid), vals.map((v, i) => (v === null || v === undefined ? null : rv[i].slice(0, 64)))); }
    // per-column value index (values shared by more than 64 live rows are not distinctive and are not indexed)
    vals.forEach((v, i) => {
      if (v === null || v === undefined || i === def.ipkIndex) return;
      const k = rv[i];
      if (!cols[i]) cols[i] = new Map();
      const list = cols[i].get(k);
      if (!list) cols[i].set(k, [idx]); else if (list !== COMMON) { if (list.length >= 64) cols[i].set(k, COMMON); else list.push(idx); }
    });
  }
  return { byRowid, keys, cols, rowids, heads };
}
const COMMON = [];
/** Every non-null value of a cut record begins like the live row's value (first 64 characters compared). */
function sameStart(head, vals, def) {
  return vals.every((v, i) => {
    if (v === null || v === undefined || i === def.ipkIndex) return true;
    const a = renderValue(v, def.columns[i]).slice(0, 64), b = head[i];
    return b !== null && (a.startsWith(b.slice(0, a.length)) || b.startsWith(a.slice(0, b.length)));
  });
}
/** Best live row for a record without a row id: {rowid, k, m} - matches on k of its m non-null columns. */
function bestLiveMatch(li, vals, def) {
  const tally = new Map(), uniq = new Set(); let m = 0;
  vals.forEach((v, i) => {
    if (v === null || v === undefined || i === def.ipkIndex) return;
    m++;
    const list = li.cols[i] && li.cols[i].get(renderValue(v, def.columns[i]));
    if (!list || list === COMMON) return;
    for (const r of list) tally.set(r, (tally.get(r) || 0) + 1);
    // a text of 6+ characters that exactly one live row holds identifies that row
    if (list.length === 1 && v && typeof v === 'object' && 'text' in v && v.text.length >= 6) uniq.add(list[0]);
  });
  let best = -1, k = 0;
  for (const [r, c] of tally) if (c > k || (c === k && uniq.has(r))) { k = c; best = r; }
  return { rowid: best >= 0 ? li.rowids[best] : null, k, m, unique: best >= 0 && uniq.has(best) };
}
function contentKey(vals, def) { return vals.map((v, i) => (def && i === def.ipkIndex ? '' : renderValue(v, def && def.columns[i]))).join('\u0001'); }

/** Byte ranges [start, end) of the cells a live b-tree page holds. */
function liveCellRanges(ctx, pageNo) {
  const ph = readPageHeader(ctx, pageNo);
  const out = [];
  if (!ph || ph.invalid) return out;
  for (let i = 0; i < ph.cellCount; i++) {
    const start = ph.base + u16(ctx.b, ph.cellPtrArray + i * 2);
    let o = start;
    if (ph.type === 5) { o += 4; const [, n] = readVarint(ctx.b, o); out.push([start, o + n]); continue; }
    if (ph.type === 2) o += 4;
    const [plen, n1] = readVarint(ctx.b, o); o += n1;
    if (ph.type === 13) { const [, n2] = readVarint(ctx.b, o); o += n2; }
    const P = Number(plen), local = Math.min(localSize(ctx, P, ph.type === 13), P);
    out.push([start, o + local + (local < P ? 4 : 0)]);
  }
  return out;
}

/** A complete cell of table t starting somewhere in [a, z): its offset, or -1. */
function cellInside(ctx, t, a, z) {
  const b = ctx.b;
  for (let q = a; q < z - 3; q++) {
    const [plen, n1] = readVarint(b, q);
    const P = Number(plen);
    if (P < 2 || P > ctx.b.length) continue;
    const [, n2] = readVarint(b, q + n1);
    const rs = q + n1 + n2;
    // a cell too large for its page keeps only its header and first bytes here: the sizes must still add up
    const rec = tryRecordAt(b, rs, rs + P, t.ncol, 'full', P > ctx.usable - 35 ? 2 * P + 13 : undefined);
    if (rec && rec.bodyEnd - rs === P && rec.serials.every((st, i) => serialFits(st, t.recCols[i]))) return q;
  }
  return -1;
}

/**
 * "high" means intact. A high record is downgraded to medium when a later cell was written over part of it:
 * a live cell or another recovered record starts inside its byte range, or a complete cell header sits inside
 * one of its TEXT/BLOB values. The affected columns are named when the value layout is known.
 */
function markOverwritten(ctx, recs) {
  const byPage = new Map();
  for (const x of recs) { const pg = Math.floor(x.offset / ctx.pageSize) + 1; if (!byPage.has(pg)) byPage.set(pg, []); byPage.get(pg).push(x); }
  for (const [pg, list] of byPage) {
    // cells the page's header still lists (live cells, or the last cells of a page that went to the freelist)
    // and its freeblocks: any of them starting inside a record was written after it
    const live = liveCellRanges(ctx, pg);
    const ph = readPageHeader(ctx, pg);
    if (ph && !ph.invalid) {
      let fb = ph.firstFreeblock, guard = 0;
      while (fb && fb + 4 <= ctx.pageSize && guard++ < 10000) { const fo = ph.base + fb; live.push([fo, fo + 4]); const nx = u16(ctx.b, fo); if (nx <= fb) break; fb = nx; }
    }
    for (const x of list) {
      if (x.confidence !== 'high' && !x.serials) continue;
      if (/cell partly overwritten/.test(x.how)) continue;
      let at = -1;
      // a range starting where the record starts is the record itself (a page header that still lists it)
      for (const [a, z] of live) if (a !== x.offset && a < x.end && z > x.offset) { at = Math.max(x.offset, a); break; }
      if (at < 0) for (const y of list) if (y !== x && y.offset > x.offset && y.offset < x.end) { at = at < 0 ? y.offset : Math.min(at, y.offset); }
      if (at < 0 && x.serials && x.serials.some((st) => st >= 12)) { const q = cellInside(ctx, x.table, x.bodyStart, x.ovfPages ? x.end - 4 : x.end); if (q >= 0) at = q; }
      if (at < 0) continue;
      let cols = '';
      if (x.serials) {
        const names = []; let o = x.bodyStart;
        x.serials.forEach((st, i) => { const len = serialLen(st); if (o + len > at) names.push(x.table.recCols[i] ? x.table.recCols[i].name : 'col' + i); o += len; });
        cols = names.length ? ` (affected: ${names.join(', ')})` : '';
      }
      x.confidence = 'medium';
      x.how += `; cell partly overwritten: from file offset 0x${at.toString(16)} its bytes belong to a later cell${cols}`;
    }
  }
}

/** Non-zero bytes that are all CR, LF, tab, vertical tab or form feed. */
function wsOnly(slice) { let n = 0; for (const x of slice) { if (!x) continue; if (x < 9 || x > 13) return false; n++; } return n > 0; }
/** A freelist page whose first 4 bytes are 0 or a page number and whose rest is text: a stray overflow page. */
function orphanOverflow(ctx, r) {
  if (r.orphan === undefined) r.orphan = orphanOverflowTest(ctx, r);
  return r.orphan;
}
function orphanOverflowTest(ctx, r) {
  if (r.kind !== 'freelist page') return false;
  if (ctx.carveUse && ctx.carveUse.trunk.has(r.page)) return false; // a trunk page: page list first, old cells after it
  const next = u32(ctx.b, r.start);
  if (next > ctx.pageCount) return false;
  let txt = 0, n = 0;
  for (let i = r.start + 4; i < r.start + ctx.pageSize; i++) { const x = ctx.b[i]; if (!x) continue; n++; if ((x >= 32 && x < 127) || (x >= 9 && x <= 13) || x >= 0x80) txt++; }
  return n >= 64 && txt / n >= 0.95;
}

/**
 * A value as the carve report prints it: TEXT and BLOB values longer than 4 KB show their first 4 KB and
 * "(+N more characters/bytes; set Full values to print all)"; with full set, everything is printed.
 */
const SHOW_CHARS = 4096;
function shownValue(v, col, full) {
  if (!full && v && typeof v === 'object') {
    if ('text' in v && v.text.length > SHOW_CHARS) return q(v.text.slice(0, SHOW_CHARS)) + ` (+${v.text.length - SHOW_CHARS} more characters; set Full values to print all)`;
    if ('blob' in v && v.blob.length > SHOW_CHARS / 2) return `x'${bytesToHex(v.blob.subarray(0, SHOW_CHARS / 2))}' (+${v.blob.length - SHOW_CHARS / 2} more bytes; set Full values to print all)`;
  }
  return renderValue(v, col);
}

export function sqliteFreespace(input, sqliteFullValues) {
  const full = sqliteFullValues === true || sqliteFullValues === 'true';
  const d = decodeInput(input); if (d.err) return d.err;
  const res = parseSqlite(d.bytes);
  if (res.error) return 'Error: ' + res.error;
  if (res.empty) return 'Zero-length file: an empty SQLite database has no pages and no free space to carve.';
  const ctx = res.ctx;
  const tables = res.schema.filter((o) => o.type === 'table' && o.rootpage > 0 && o.def && !o.def.withoutRowid).map((t) => {
    const layout = recordLayout(t.def);
    return { name: t.name, root: t.rootpage, def: t.def, recCols: layout.map((i) => t.def.columns[i]), ncol: layout.length };
  });
  const owner = new Map();
  for (const t of tables) for (const pg of treePages(ctx, t.root)) owner.set(pg, t);
  ctx.carveUse = pageUsage(ctx, res.schema);
  const free = freelistPages(ctx);
  const regions = [];
  const scanPage = (pageNo) => {
    const ph = readPageHeader(ctx, pageNo);
    if (!ph || ph.invalid) return;
    const cellPtrEnd = ph.cellPtrArray + ph.cellCount * 2;
    if (ph.cellContentStart > cellPtrEnd - ph.base && ph.cellContentStart <= ctx.pageSize) regions.push({ page: pageNo, kind: 'unallocated gap', start: cellPtrEnd, len: ph.base + ph.cellContentStart - cellPtrEnd, header: 0 });
    let fb = ph.firstFreeblock, guard = 0;
    while (fb !== 0 && guard++ < 10000) {
      const fo = ph.base + fb;
      const next = u16(ctx.b, fo), size = u16(ctx.b, fo + 2);
      if (size < 4 || fb + size > ctx.pageSize) break;
      regions.push({ page: pageNo, kind: 'freeblock', start: fo, len: size, header: 4 });
      if (next === 0 || next <= fb) break;
      fb = next;
    }
  };
  // pages past the declared database size are stale; at most 4096 of them are scanned
  const ig = res.integrity;
  const scanTo = ig.sizeValid ? Math.min(ctx.pageCount, ig.declaredPages + 4096) : ctx.pageCount;
  const notScanned = ctx.pageCount - scanTo;
  for (let pageNo = 1; pageNo <= scanTo; pageNo++) {
    if (free.has(pageNo)) { regions.push({ page: pageNo, kind: 'freelist page', start: pageBase(ctx, pageNo), len: ctx.pageSize, header: 0 }); continue; }
    scanPage(pageNo);
  }
  const empty = { 'unallocated gap': 0, freeblock: 0, 'freelist page': 0 };
  let emptyBytes = 0;
  const withData = [];
  for (const r of regions) {
    const content = ctx.b.subarray(r.start + r.header, r.start + r.len);
    let zero = true; for (let i = 0; i < content.length; i++) if (content[i]) { zero = false; break; }
    if (zero) { empty[r.kind]++; emptyBytes += r.len; continue; }
    withData.push(r);
  }
  const recovered = [];
  const t0 = Date.now();
  let carvedRegions = 0;
  const partialRegions = [];
  for (const r of withData) {
    if (Date.now() - t0 > SQLITE_LIMITS.carveMs) break;
    carvedRegions++;
    // a free page that is an overflow page (text after a page-number link) holds part of a value, not cells
    if (orphanOverflow(ctx, r)) continue;
    const own = owner.get(r.page);
    const cands = own ? [own] : tables;
    let got;
    const st = {};
    // a trunk page starts with its list of freelist page numbers: old cells can only follow that list
    const from = ctx.carveUse.trunk.has(r.page) ? r.start + 8 + 4 * Math.min(u32(ctx.b, r.start + 4), (ctx.usable - 8) / 4) : r.start + 8;
    if (r.kind === 'freelist page') got = carveWithStale(ctx, r, from, r.start + ctx.pageSize, cands, 'stale freeblock inside a freelist page', st);
    else if (r.kind === 'unallocated gap') got = carveWithStale(ctx, r, r.start, r.start + r.len, cands, 'stale freeblock header left in unallocated space', st);
    else got = carveRegion(ctx, r.start, r.start + r.len, cands, r.kind, st).map((x) => ({ ...x, region: r }));
    if (st.partial) partialRegions.push(r);
    for (const x of got) recovered.push(x);
  }
  // bytes on a page that a recovered record's overflow chain runs through are that record's value, not cells
  const chainPages = new Set(); for (const x of recovered) for (const pg of x.ovfPages || []) chainPages.add(pg);
  if (chainPages.size) for (let i = recovered.length - 1; i >= 0; i--) if (chainPages.has(recovered[i].region.page) && !(recovered[i].ovfPages || []).length) recovered.splice(i, 1);
  markOverwritten(ctx, recovered);
  const perRegion = new Map();
  for (const x of recovered) perRegion.set(x.region, (perRegion.get(x.region) || 0) + 1);
  // cross-check against live data
  const live = new Map();
  const status = { live: 0, older: 0, gone: 0, lostMatch: 0, lostShare: 0, lostNone: 0 };
  const distinct = { live: new Set(), older: new Set(), gone: new Set(), lostMatch: new Set(), lostShare: new Set(), lostNone: new Set() };
  for (const x of recovered) {
    if (!live.has(x.table.name)) live.set(x.table.name, liveIndex(res, x.table));
    const li = live.get(x.table.name);
    const m = mapRow(x.table.def, recordLayout(x.table.def), { values: x.values, rowid: x.rowid });
    const vals = m.map((e) => e.v);
    const key = contentKey(vals, x.table.def);
    const dk = x.table.name + '\u0002' + key;
    const cutNote = x.confidence !== 'high' && /value truncated/.test(x.how);
    if (!cutNote && li.keys.has(key)) { const r = li.keys.get(key); x.live = `copy of live row${r !== null ? ' ' + r : ''} (page reuse / update residue): this record still exists`; status.live++; distinct.live.add(dk); }
    else if (cutNote && x.rowid !== null && li.heads.has(String(x.rowid)) && sameStart(li.heads.get(String(x.rowid)), vals, x.table.def)) { x.live = `copy of live row ${x.rowid} (a stale copy of its first page; the rest of the value is in the live row's pages)`; status.live++; distinct.live.add(dk); }
    else if (x.rowid !== null && li.byRowid.has(String(x.rowid))) { x.live = `earlier version of live row rowid ${x.rowid} (the row was updated)`; status.older++; distinct.older.add(dk); }
    else if (x.rowid !== null) { x.live = 'not present in live data (deleted)'; status.gone++; distinct.gone.add(dk); }
    else {
      // the row id is lost: compare by column values
      const bm = bestLiveMatch(li, vals, x.table.def);
      if (bm.m && bm.k === bm.m) { x.live = `copy of live row ${bm.rowid} (row id lost; all ${bm.m} non-null columns match)`; status.live++; distinct.live.add(dk); }
      else if (bm.m && bm.k * 2 > bm.m) { x.live = `earlier version or deleted copy (row id lost): matches live row ${bm.rowid} on ${bm.k} of ${bm.m} columns`; status.lostMatch++; distinct.lostMatch.add(dk); }
      else if (bm.m && bm.unique) { x.live = `shares a value with live row ${bm.rowid} (${bm.k} of ${bm.m} columns; row id lost): possible earlier version, may be an unrelated deleted row`; status.lostShare++; distinct.lostShare.add(dk); }
      else { x.live = 'unattributed fragment (row id lost; matches no live row; not proof of deletion)'; status.lostNone++; distinct.lostNone.add(dk); }
    }
  }
  const L = [];
  title(L, 'SQLite Unallocated / Freeblock Carve');
  section(L, 'Summary');
  kv(L, '  Regions examined', String(regions.length) + ' (' + Object.entries(regions.reduce((m, r) => { m[r.kind] = (m[r.kind] || 0) + 1; return m; }, {})).map(([k, v]) => v + ' ' + k + (v === 1 ? '' : 's')).join(', ') + ')');
  kv(L, '  Empty (all zero)', Object.entries(empty).filter(([, v]) => v).map(([k, v]) => v + ' ' + k + (v === 1 ? '' : 's')).join(', ') + (emptyBytes ? ', ' + fmtSize(emptyBytes) : '') || 'none');
  kv(L, '  With residual data', String(withData.length) + (withData.length ? ' (' + fmtSize(withData.reduce((a2, r) => a2 + r.len, 0)) + ')' : ''));
  if (carvedRegions < withData.length) kv(L, '  Carving stopped', `after ${carvedRegions} of ${withData.length} regions (time limit ${SQLITE_LIMITS.carveMs / 1000} s); the remaining regions were not carved`);
  if (partialRegions.length) kv(L, '  Partly examined', `${partialRegions.length} region(s) reached the work limit of ${SQLITE_LIMITS.carveSteps} candidate positions (pages ${partialRegions.slice(0, 20).map((r) => r.page).join(', ')}${partialRegions.length > 20 ? ', ...' : ''}); the rest of each was not carved`);
  const usedOvf = new Set(); for (const x of recovered) for (const pg of x.ovfPages || []) usedOvf.add(pg);
  const isOrphan = (r) => orphanOverflow(ctx, r) && !perRegion.get(r) && !usedOvf.has(r.page);
  const orphans = withData.filter(isOrphan).length;
  if (orphans) kv(L, '  Overflow fragments', `${orphans} freelist page(s) look like overflow pages of deleted large values whose cells are gone: their text cannot be tied to a row (listed below)`);
  if (notScanned > 0) kv(L, '  Not scanned', `${notScanned} page(s) past the declared database size (only the first 4096 such pages are scanned)`);
  const nDistinct = distinct.gone.size + distinct.older.size + distinct.live.size + distinct.lostMatch.size + distinct.lostShare.size + distinct.lostNone.size;
  kv(L, '  Recovered records', `${recovered.length} record copies of ${nDistinct} distinct rows`);
  kv(L, '  Not in live data', `${distinct.gone.size} distinct rows (${status.gone} copies) with their row id`);
  kv(L, '  Earlier versions', `${distinct.older.size} distinct rows (${status.older} copies)`);
  kv(L, '  Copies of live rows', `${distinct.live.size} distinct rows (${status.live} copies)`);
  kv(L, '  Row id lost', `${distinct.lostMatch.size + distinct.lostShare.size + distinct.lostNone.size} distinct fragments: ${distinct.lostMatch.size} match a live row on most columns (earlier version or copy), ${distinct.lostShare.size} share a value with a live row (possible earlier version; may be an unrelated deleted row), ${distinct.lostNone.size} match none (unattributed fragments)`);
  L.push('  Rows whose row id was lost are unattributed fragments, not proof of deletion.');
  const skipped = res.schema.filter((o) => o.type === 'table' && o.def && o.def.withoutRowid).map((o) => o.name);
  if (skipped.length) kv(L, '  Not carved', 'WITHOUT ROWID tables (' + skipped.join(', ') + ')');
  L.push('  Heuristic: bytes in a free region are accepted as a record when they parse with exactly the column count of a table in the schema (the table owning the page when known, any table on freelist pages), all serial types fit the column affinities, the header and value sizes add up to the payload length and text is valid in the database encoding.');
  L.push('  Confidence: high = payload length, row id and record header agree (intact cell); medium = cell start overwritten by a freeblock header (row id lost, header rebuilt from the schema and cell size).');
  L.push('  Live check: every recovered record is compared with the live rows of its table by content and row id; records without a row id by their column values.');
  L.push('  Notes: deleted rows are recoverable only where SQLite left them in place; with secure_delete on or FAST (a common system default) deleted cells are cleared.');
  if (recovered.length) {
    section(L, 'Recovered records');
    const byTable = new Map();
    for (const x of recovered) { if (!byTable.has(x.table.name)) byTable.set(x.table.name, []); byTable.get(x.table.name).push(x); }
    for (const [tn, list] of byTable) {
      const t = list[0].table;
      const tr = epochTracker(t.ncol);
      for (const x of list) tr.add(x.values);
      const eps = tr.result();
      L.push('  table ' + tn + ' (' + t.ncol + ' stored columns: ' + t.recCols.map((c) => c.name).join(', ') + ')');
      for (const x of list) {
        const parts = x.values.map((v, i) => (t.recCols[i] ? t.recCols[i].name : 'col' + i) + '=' + (t.recCols[i] && t.recCols[i].isIpk && (v === null || v === undefined) ? (x.rowid !== null ? String(x.rowid) : '(row id lost)') : shownValue(v, t.recCols[i], full)));
        L.push('    [' + x.confidence + '] page ' + x.region.page + ' ' + x.region.kind + ' @0x' + x.offset.toString(16) + (x.rowid !== null ? ' rowid ' + x.rowid : '') + ': ' + parts.join(', '));
        L.push('        status: ' + x.live);
        L.push('        how: ' + x.how);
        x.values.forEach((v, i) => { const n = epochNote(v, eps[i]); if (n) L.push('        ' + (t.recCols[i] ? t.recCols[i].name : 'col' + i) + ' = ' + n); });
      }
    }
  }
  if (withData.length) {
    section(L, 'Regions with residual data (printable runs of 4+ characters; regions with recovered records are counted above)');
    for (const r of withData) {
      const slice = ctx.b.subarray(r.start + r.header, r.start + r.len);
      const own = owner.get(r.page);
      const nrec = perRegion.get(r) || 0;
      L.push(`  page ${r.page}${own ? ' (table ' + own.name + ')' : ''} ${r.kind} @0x${r.start.toString(16)} (${r.len} bytes)` + (nrec ? ', ' + nrec + ' record(s) recovered' : ''));
      if (nrec) continue;
      // printable runs of 4+ characters, found in one pass; residue without records is a preview: 512 characters
      // per region unless Full values is set (the total is still counted)
      const runs = []; let total = 0, built = 0;
      for (let i = 0, st = -1; i <= slice.length; i++) {
        const c = i < slice.length ? slice[i] : 0;
        if (c >= 32 && c < 127) { if (st < 0) st = i; continue; }
        if (st >= 0 && i - st >= 4) { total += i - st + 3; if (full || built < 600) { const t = q(latin(slice, st, i - st)); runs.push(t); built += t.length + 1; } }
        st = -1;
      }
      if (runs.length) {
        const all = runs.join(' ');
        L.push('    strings: ' + (full || all.length <= 512 ? all : all.slice(0, 512) + ` (+${Math.max(0, total - 512)} more characters; set Full values to print all)`));
      }
      else if (wsOnly(slice)) L.push(`    whitespace only (CR, LF, tab): ${slice.filter((x) => x !== 0).length} non-zero bytes` + (isOrphan(r) ? '; looks like an orphaned overflow page (continuation of a deleted large value whose cell is gone)' : usedOvf.has(r.page) ? '; overflow page of a recovered record' : ''));
      else if (slice.length <= 256) L.push('    hex: ' + bytesToHex(slice));
      else L.push('    no printable runs; ' + slice.filter((x) => x !== 0).length + ' non-zero bytes (inspect at file offset 0x' + (r.start + r.header).toString(16) + ')');
    }
  }
  pushWarn(L, res.warnings);
  return capLines(L);
}

// ---------------------------------------------------------------------------
// Write-ahead log
// ---------------------------------------------------------------------------
function walChecksum(b, off, len, s0, s1, be) {
  for (let i = off; i + 8 <= off + len; i += 8) {
    const x0 = be ? u32(b, i) : u32le(b, i);
    const x1 = be ? u32(b, i + 4) : u32le(b, i + 4);
    s0 = (s0 + x0 + s1) >>> 0;
    s1 = (s1 + x1 + s0) >>> 0;
  }
  return [s0, s1];
}

/** Parse a -wal file. Returns {error} or {header, frames, lastCommit, firstInvalid}. */
export function parseWal(b) {
  if (!b || b.length < 32) return { error: 'File too small to be a SQLite WAL file (header is 32 bytes).' };
  const magic = u32(b, 0);
  if (magic !== 0x377f0682 && magic !== 0x377f0683) return { error: 'Not a SQLite WAL file: magic 0x377f0682/0x377f0683 not found at offset 0.' };
  const be = (magic & 1) === 1;
  const header = { magic, bigEndianChecksum: be, version: u32(b, 4), pageSize: u32(b, 8), ckptSeq: u32(b, 12), salt1: u32(b, 16), salt2: u32(b, 20), cksum1: u32(b, 24), cksum2: u32(b, 28) };
  if (header.pageSize === 1) header.pageSize = 65536;
  const [h0, h1] = walChecksum(b, 0, 24, 0, 0, be);
  header.checksumOk = h0 === header.cksum1 && h1 === header.cksum2;
  const ps = header.pageSize;
  if (ps < 512 || ps > 65536 || (ps & (ps - 1))) return { error: `WAL header has invalid page size ${ps}.`, header };
  const frames = [];
  let s0 = h0, s1 = h1, firstInvalid = -1, lastCommit = -1;
  for (let o = 32, i = 0; o + 24 <= b.length; o += 24 + ps, i++) {
    const f = { index: i, offset: o, page: u32(b, o), commitSize: u32(b, o + 4), salt1: u32(b, o + 8), salt2: u32(b, o + 12), complete: o + 24 + ps <= b.length };
    f.saltOk = f.salt1 === header.salt1 && f.salt2 === header.salt2;
    if (f.complete) {
      const [c0, c1] = walChecksum(b, o, 8, s0, s1, be);
      const [d0, d1] = walChecksum(b, o + 24, ps, c0, c1, be);
      f.checksumOk = d0 === u32(b, o + 16) && d1 === u32(b, o + 20);
      if (f.checksumOk && f.saltOk && firstInvalid < 0) { s0 = d0; s1 = d1; }
    } else f.checksumOk = false;
    f.valid = firstInvalid < 0 && header.checksumOk && f.saltOk && f.checksumOk && f.page > 0;
    if (!f.valid && firstInvalid < 0) firstInvalid = i;
    if (f.valid && f.commitSize) lastCommit = i;
    frames.push(f);
  }
  return { header, frames, lastCommit, firstInvalid };
}

/** Apply committed WAL frames to a main database image. */
function applyWal(main, wal, b) {
  const ps = wal.header.pageSize;
  if (main.length % ps) return { error: `main database size ${main.length} is not a multiple of the WAL page size ${ps}` };
  if (wal.lastCommit < 0) return { error: 'the WAL holds no valid commit frame; nothing to apply' };
  const commitSize = wal.frames[wal.lastCommit].commitSize;
  const out = new Uint8Array(commitSize * ps);
  out.set(main.subarray(0, Math.min(main.length, out.length)));
  const touched = new Set();
  for (let i = 0; i <= wal.lastCommit; i++) {
    const f = wal.frames[i];
    if (f.page > commitSize && f.page > out.length / ps) continue;
    out.set(b.subarray(f.offset + 24, f.offset + 24 + ps), (f.page - 1) * ps);
    touched.add(f.page);
  }
  return { bytes: out, touched };
}

export function sqliteWal(input, sqliteMainDb, sqliteTableName) {
  const d = decodeInput(input); if (d.err) return d.err;
  const b = d.bytes;
  if (latin(b, 0, 16) === MAGIC) return 'Error: this input is the main database, not the -wal file. Put the -wal file in the input and the database in "Main database".';
  const wal = parseWal(b);
  if (wal.error) return 'Error: ' + wal.error;
  const h = wal.header;
  const L = [];
  title(L, 'SQLite WAL Frames');
  kv(L, 'File size', fmtSize(b.length));
  section(L, 'WAL header');
  kv(L, '  Format version', String(h.version));
  kv(L, '  Page size', h.pageSize + ' bytes');
  kv(L, '  Checkpoint sequence', String(h.ckptSeq));
  kv(L, '  Salts', `0x${h.salt1.toString(16).padStart(8, '0')} 0x${h.salt2.toString(16).padStart(8, '0')}`);
  kv(L, '  Checksum', (h.checksumOk ? 'valid' : 'INVALID (no frame of this WAL would be used)') + ` (${h.bigEndianChecksum ? 'big' : 'little'}-endian words)`);
  const valid = wal.frames.filter((f) => f.valid);
  const committed = wal.lastCommit + 1;
  kv(L, '  Frames', `${wal.frames.length} in file; ${valid.length} valid; ${committed} up to the last commit` + (wal.firstInvalid >= 0 ? `; frames from #${wal.firstInvalid} on are ignored by SQLite (first invalid frame)` : ''));
  const uncommitted = valid.filter((f) => f.index > wal.lastCommit).length;
  if (uncommitted) kv(L, '  Uncommitted', `${uncommitted} valid frame(s) after the last commit (an unfinished transaction; not applied)`);
  section(L, 'Frames');
  for (const f of wal.frames) {
    const state = f.valid ? (f.index <= wal.lastCommit ? 'committed' : 'valid, uncommitted') : !f.complete ? 'INCOMPLETE (file ends)' : !f.saltOk ? 'stale (salt mismatch: left over from an earlier WAL generation)' : !f.checksumOk ? 'checksum mismatch' : 'after an invalid frame';
    L.push(`  #${f.index} @0x${f.offset.toString(16)}  page ${f.page}${f.commitSize ? `  COMMIT (database = ${f.commitSize} pages)` : ''}  ${state}`);
  }
  const pages = new Map();
  for (const f of wal.frames) if (f.valid && f.index <= wal.lastCommit) pages.set(f.page, (pages.get(f.page) || 0) + 1);
  section(L, 'Pages touched by committed frames');
  L.push('  ' + ([...pages.entries()].sort((a, b2) => a[0] - b2[0]).map(([p, n]) => p + (n > 1 ? ` (x${n})` : '')).join(', ') || '(none)'));
  const mainStr = String(sqliteMainDb || '').trim();
  if (!mainStr) { L.push(''); L.push('Provide the main database in "Main database" to see the database as it is after these frames are applied.'); return capLines(L); }
  let main; try { main = readInput(mainStr); } catch (e) { return capLines(L) + '\n\nError: could not decode the main database: ' + e.message; }
  const mres = parseSqlite(main);
  if (mres.error || mres.empty) return capLines(L) + '\n\nError: main database: ' + (mres.error || 'zero-length file');
  if (mres.header.pageSize !== h.pageSize) return capLines(L) + `\n\nError: page size mismatch: main database ${mres.header.pageSize}, WAL ${h.pageSize}.`;
  const ap = applyWal(main, wal, b);
  if (ap.error) return capLines(L) + '\n\nError: ' + ap.error;
  const nres = parseSqlite(ap.bytes);
  if (nres.error) return capLines(L) + '\n\nError: database after applying the WAL: ' + nres.error;
  section(L, 'Tables: main database vs after the WAL');
  const ownerOf = (res2, t) => treePages(res2.ctx, t.rootpage);
  for (const t of nres.schema.filter((o) => o.type === 'table' && o.rootpage)) {
    const old = mres.schema.find((o) => o.type === 'table' && o.name === t.name);
    const nNew = countRows(nres.ctx, t.rootpage).rows;
    const nOld = old ? countRows(mres.ctx, old.rootpage).rows : null;
    const changed = [...ownerOf(nres, t)].some((p) => ap.touched.has(p));
    L.push(`  ${t.name}: ${nOld === null ? '(new table)' : nOld + ' rows'} -> ${nNew} rows${changed ? '  (pages changed by the WAL)' : ''}`);
  }
  const want = String(sqliteTableName || '').trim();
  if (!want) { L.push(''); L.push('Set "Table name" to list that table as it is after the WAL, with rows marked new / changed against the main database.'); return capLines(L); }
  const oldT = mres.schema.find((o) => o.type === 'table' && o.name.toLowerCase() === want.toLowerCase());
  const oldRows = new Map();
  if (oldT && oldT.def && !oldT.def.withoutRowid) {
    const lay = recordLayout(oldT.def);
    for (const r of walkTable(mres.ctx, oldT.rootpage, [])) oldRows.set(String(r.rowid), contentKey(mapRow(oldT.def, lay, r).map((x) => x.v), oldT.def));
  }
  const seen = new Set();
  const report = tableReport(ap.bytes, want, 0, 0, {
    title: 'Table after applying the WAL: ' + want,
    note: 'rows marked [new] are absent from the main database, [changed] differ from it; unmarked rows are identical',
    tag: (row, m) => {
      if (row.rowid === null || !oldT) return '';
      const k = String(row.rowid); seen.add(k);
      if (!oldRows.has(k)) return ' [new]';
      const t2 = nres.schema.find((o) => o.type === 'table' && o.name.toLowerCase() === want.toLowerCase());
      return oldRows.get(k) !== contentKey(m.map((x) => x.v), t2.def) ? ' [changed]' : '';
    },
    after: (L2) => {
      const gone = [...oldRows.keys()].filter((k) => !seen.has(k));
      if (gone.length) { L2.push(''); L2.push(`  Rows in the main database but not after the WAL (deleted by the logged transactions): rowid ${gone.join(', ')}`); }
    },
  });
  return capLines(L) + '\n\n' + report;
}

export const OPS = guardOps([
  { id: 'sqlite_info', name: 'SQLite Info', category: 'forensic_artifacts', func: sqliteInfo, params: [] },
  { id: 'sqlite_table', name: 'SQLite Table Dump', category: 'forensic_artifacts', func: sqliteTable, params: ['sqliteTableName', 'sqliteMaxRows', 'sqliteRowOffset'] },
  { id: 'sqlite_freespace', name: 'SQLite Freespace Carve', category: 'forensic_artifacts', func: sqliteFreespace, params: ['sqliteFullValues'] },
  { id: 'sqlite_wal', name: 'SQLite WAL Frames', category: 'forensic_artifacts', func: sqliteWal, params: ['sqliteMainDb', 'sqliteTableName'] },
]);

export const PARAMS = {
  sqliteTableName: { type: 'string', label: 'Table name', description: 'Name of the table whose rows to decode', default: '', placeholder: 'e.g. moz_places' },
  sqliteFullValues: { type: 'boolean', label: 'Full values', description: 'Print every recovered value and every residue string in full (by default values longer than 4 KB show their first 4 KB, residue strings their first 512 characters, each with how much more there is)', default: false },
  sqliteMaxRows: { type: 'number', label: 'Max rows', description: 'Rows to list per page (0 = all, still capped by the report size limit)', default: 10000 },
  sqliteRowOffset: { type: 'number', label: 'Row offset', description: 'Number of rows to skip before listing (b-tree order)', default: 0 },
  sqliteMainDb: { type: 'text', label: 'Main database', description: 'The main database file (hex, base64 or data URL) to apply the WAL frames to', default: '', placeholder: 'base64 of the .db / .sqlite file' },
};

// Structured access for the File Analyzer view (rows, free space)
export { walkTable, parseColumns, readPageHeader, countRows, recordLayout, mapRow, indentSql };
