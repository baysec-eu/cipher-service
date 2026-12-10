/**
 * NTFS Master File Table ($MFT) parser (category 'forensic_artifacts').
 *
 * Decodes FILE records (update-sequence fixups, header, every attribute:
 * $STANDARD_INFORMATION, $ATTRIBUTE_LIST, $FILE_NAME, $OBJECT_ID, $DATA with
 * data runs and alternate data streams, index and reparse attributes), merges
 * extension records into their base record, rebuilds full paths from parent
 * references (with sequence-number checks for reused parents) and compares
 * $STANDARD_INFORMATION with $FILE_NAME creation times for timestomping
 * notes. Every offset and length is checked against the record.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { bytesToHex } from '../binary/binUtils.js';
import { readInput, headMatches, Report, REPORT_LIMITS, capLines, isEmptyInput, warningLines } from './input.js';

const DEFAULT_ROWS = 50000;
const GROUP_MIN = 20; // noted records sharing one $SI created value from this count on are grouped
const fmtN = (n) => Number(n).toLocaleString('en-US');
const CAVEAT = 'timestamp notes are weak signals worth checking, not proof: copies, archive extraction and installers produce the same patterns';
const ATTR = { 0x10: '$STANDARD_INFORMATION', 0x20: '$ATTRIBUTE_LIST', 0x30: '$FILE_NAME', 0x40: '$OBJECT_ID', 0x50: '$SECURITY_DESCRIPTOR', 0x60: '$VOLUME_NAME', 0x70: '$VOLUME_INFORMATION', 0x80: '$DATA', 0x90: '$INDEX_ROOT', 0xa0: '$INDEX_ALLOCATION', 0xb0: '$BITMAP', 0xc0: '$REPARSE_POINT', 0xd0: '$EA_INFORMATION', 0xe0: '$EA', 0x100: '$LOGGED_UTILITY_STREAM' };
const NAMESPACES = ['POSIX', 'Win32', 'DOS', 'Win32+DOS'];
const FILE_ATTRS = [[0x1, 'READONLY'], [0x2, 'HIDDEN'], [0x4, 'SYSTEM'], [0x20, 'ARCHIVE'], [0x40, 'DEVICE'], [0x80, 'NORMAL'], [0x100, 'TEMPORARY'], [0x200, 'SPARSE'], [0x400, 'REPARSE_POINT'], [0x800, 'COMPRESSED'], [0x1000, 'OFFLINE'], [0x2000, 'NOT_CONTENT_INDEXED'], [0x4000, 'ENCRYPTED'], [0x10000000, 'DIRECTORY'], [0x20000000, 'INDEX_VIEW']];
const REPARSE_TAGS = { 0xa0000003: 'MOUNT_POINT (junction)', 0xa000000c: 'SYMLINK', 0x80000017: 'WOF (compressed)', 0x8000001b: 'APPEXECLINK', 0x9000001a: 'CLOUD (OneDrive)' };

function u8(b, o) { return (o >= 0 && o < b.length) ? b[o] : 0; }
function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
// built in one call so the result is a flat string; lone surrogates are kept as they are
function wstr(b, o, chars) { const n = Math.max(0, Math.min(chars, (b.length - o) >> 1)); const a = new Array(n); for (let i = 0; i < n; i++) a[i] = b[o + i * 2] | (b[o + i * 2 + 1] << 8); let s = ''; for (let i = 0; i < n; i += 8192) s += String.fromCharCode.apply(null, a.slice(i, i + 8192)); return s; }
function ref(b, o) { return { entry: u32(b, o) + u16(b, o + 4) * 0x100000000, sequence: u16(b, o + 6) }; }
const flagNames = (v, list) => list.filter(([m]) => v & m).map(([, n]) => n);

/** FILETIME BigInt -> {iso, ticks, frac} */
function ft(v) {
  if (v === 0n) return { iso: null, ticks: 0n, frac: 0 };
  const secs = v / 10000000n, frac = Number(v % 10000000n);
  const d = new Date(Number(secs - 11644473600n) * 1000);
  const iso = isNaN(d.getTime()) ? `(invalid 0x${v.toString(16)})` : d.toISOString().slice(0, 19) + '.' + String(frac).padStart(7, '0') + 'Z';
  return { iso, ticks: v, frac };
}

/** Apply update-sequence fixups in place on a copy. Returns {rec, fixupOk, errors}. */
function applyFixups(raw) {
  const rec = raw.slice();
  const usaOff = u16(rec, 4), usaCount = u16(rec, 6);
  const errors = [];
  if (usaCount < 2 || usaOff + usaCount * 2 > rec.length) return { rec, fixupOk: false, errors: [`update sequence array (offset ${usaOff}, ${usaCount} entries) does not fit the record`] };
  const usn = u16(rec, usaOff);
  for (let i = 1; i < usaCount; i++) {
    const end = i * 512 - 2;
    const st = `512-byte stride ${i - 1} (record offsets ${(i - 1) * 512}-${i * 512 - 1})`;
    if (end + 2 > rec.length) { errors.push(`${st} lies beyond the record`); break; }
    if (u16(rec, end) !== usn) errors.push(`${st}: the two bytes at record offset ${end} are 0x${u16(rec, end).toString(16).padStart(4, '0')}, not the update sequence number 0x${usn.toString(16).padStart(4, '0')} (torn write or damage)`);
    rec[end] = rec[usaOff + i * 2]; rec[end + 1] = rec[usaOff + i * 2 + 1];
  }
  return { rec, fixupOk: errors.length === 0, errors };
}

function parseRuns(b, o, end) {
  const runs = [];
  // lengths and cluster numbers are up to 64-bit: BigInt keeps them exact
  let lcn = 0n;
  while (o < end) {
    const h = u8(b, o);
    if (h === 0) break;
    const ln = h & 0x0f, on = h >> 4;
    if (!ln || ln > 8 || on > 8 || o + 1 + ln + on > end) { runs.push({ error: `invalid data run header 0x${h.toString(16)} at record offset ${o}` }); break; }
    let len = 0n; for (let i = ln - 1; i >= 0; i--) len = (len << 8n) | BigInt(u8(b, o + 1 + i));
    let off = 0n;
    if (on) { for (let i = on - 1; i >= 0; i--) off = (off << 8n) | BigInt(u8(b, o + 1 + ln + i)); if (u8(b, o + ln + on) & 0x80) off -= 1n << BigInt(8 * on); }
    if (on) { lcn += off; runs.push({ length: len, lcn }); } else runs.push({ length: len, sparse: true });
    o += 1 + ln + on;
  }
  return runs;
}

function parseAttribute(b, o, recEnd, warnings) {
  const type = u32(b, o), len = u32(b, o + 4);
  const nonres = u8(b, o + 8), nameLen = u8(b, o + 9), nameOff = u16(b, o + 10), flags = u16(b, o + 12), id = u16(b, o + 14);
  const a = { type, typeName: ATTR[type] || `type 0x${type.toString(16)}`, offset: o, length: len, resident: !nonres, flags, id, name: nameLen ? wstr(b, o + nameOff, nameLen) : '' };
  if (flags & 1) a.compressed = true;
  if (flags & 0x4000) a.encrypted = true;
  if (flags & 0x8000) a.sparse = true;
  if (!nonres) {
    const cs = u32(b, o + 16), co = u16(b, o + 20);
    if (co + cs > len) { warnings.push(`${a.typeName} at record offset ${o}: content (${cs} bytes at ${co}) exceeds the attribute length ${len}`); a.content = b.subarray(o + co, Math.min(o + len, recEnd)); }
    else a.content = b.subarray(o + co, o + co + cs);
  } else {
    a.startVcn = u64(b, o + 16); a.lastVcn = u64(b, o + 24);
    const ro = u16(b, o + 32);
    a.allocated = u64(b, o + 40); a.size = u64(b, o + 48); a.initialized = u64(b, o + 56);
    a.runs = ro < len ? parseRuns(b, o + ro, o + len) : [];
  }
  decodeContent(a, warnings);
  return a;
}

function decodeContent(a, warnings) {
  const c = a.content;
  if (!c) return;
  if (a.type === 0x10) {
    if (c.length < 48) { warnings.push(`$STANDARD_INFORMATION is ${c.length} bytes, expected at least 48`); return; }
    a.si = { created: ft(u64(c, 0)), modified: ft(u64(c, 8)), mftModified: ft(u64(c, 16)), accessed: ft(u64(c, 24)), attributes: u32(c, 32) };
    if (c.length >= 72) Object.assign(a.si, { ownerId: u32(c, 48), securityId: u32(c, 52), quota: u64(c, 56), usn: u64(c, 64) });
  } else if (a.type === 0x30) {
    if (c.length < 66) { warnings.push(`$FILE_NAME is ${c.length} bytes, expected at least 66`); return; }
    const n = u8(c, 64);
    a.fn = { parent: ref(c, 0), created: ft(u64(c, 8)), modified: ft(u64(c, 16)), mftModified: ft(u64(c, 24)), accessed: ft(u64(c, 32)), allocated: u64(c, 40), size: u64(c, 48), attributes: u32(c, 56), namespace: u8(c, 65), name: wstr(c, 66, Math.min(n, (c.length - 66) >> 1)) };
  } else if (a.type === 0x20) {
    a.list = [];
    for (let p = 0; p + 26 <= c.length;) {
      const l = u16(c, p + 4);
      if (l < 26) break;
      a.list.push({ type: u32(c, p), typeName: ATTR[u32(c, p)] || '0x' + u32(c, p).toString(16), startVcn: u64(c, p + 8), record: ref(c, p + 16), id: u16(c, p + 24), name: u8(c, p + 6) ? wstr(c, p + u8(c, p + 7), u8(c, p + 6)) : '' });
      p += l;
    }
  } else if (a.type === 0x40 && c.length >= 16) {
    a.objectId = guid(c, 0);
    if (c.length >= 64) a.birth = { volumeId: guid(c, 16), objectId: guid(c, 32), domainId: guid(c, 48) };
  } else if (a.type === 0x60) a.volumeName = wstr(c, 0, c.length >> 1);
  else if (a.type === 0x70 && c.length >= 12) a.ntfsVersion = `${u8(c, 8)}.${u8(c, 9)}`;
  else if (a.type === 0xc0 && c.length >= 8) {
    a.reparseTag = u32(c, 0);
    const tag = a.reparseTag;
    if (tag === 0xa000000c || tag === 0xa0000003) {
      const base = tag === 0xa000000c ? 20 : 16;
      const so = u16(c, 8), sl = u16(c, 10), po = u16(c, 12), pl = u16(c, 14);
      a.reparseTarget = wstr(c, base + so, sl >> 1) || wstr(c, base + po, pl >> 1);
      a.reparsePrint = wstr(c, base + po, pl >> 1);
    }
  }
}

function guid(b, o) {
  const h = (i) => u8(b, o + i).toString(16).padStart(2, '0');
  return `{${u32(b, o).toString(16).padStart(8, '0')}-${u16(b, o + 4).toString(16).padStart(4, '0')}-${u16(b, o + 6).toString(16).padStart(4, '0')}-${h(8)}${h(9)}-${h(10)}${h(11)}${h(12)}${h(13)}${h(14)}${h(15)}}`;
}

/** Parse one FILE record (raw bytes of one record). */
export function parseRecord(raw, index = null) {
  const warnings = [];
  const sig = String.fromCharCode(u8(raw, 0), u8(raw, 1), u8(raw, 2), u8(raw, 3));
  const r = { index, signature: sig, warnings, attributes: [] };
  if (sig !== 'FILE' && sig !== 'BAAD') { r.empty = raw.every((x) => x === 0); r.error = r.empty ? 'empty (zero-filled) record' : `no FILE signature (found "${printable(sig)}")`; return r; }
  if (sig === 'BAAD') warnings.push('record marked BAAD by chkdsk (fixup failure detected by NTFS)');
  const fx = applyFixups(raw);
  r.fixupOk = fx.fixupOk;
  warnings.push(...fx.errors);
  const b = fx.rec;
  r.lsn = u64(b, 8); r.sequence = u16(b, 16); r.links = u16(b, 18);
  r.firstAttr = u16(b, 20); r.flags = u16(b, 22); r.used = u32(b, 24); r.allocated = u32(b, 28);
  r.baseRef = ref(b, 32); r.nextAttrId = u16(b, 40);
  r.inUse = (r.flags & 1) !== 0; r.directory = (r.flags & 2) !== 0;
  if (r.firstAttr >= 48 || u16(b, 4) >= 48) r.recordNumber = u32(b, 44);
  const end = Math.min(b.length, r.used || b.length);
  if (r.used > b.length) warnings.push(`used size ${r.used} exceeds the record size ${b.length}`);
  let o = r.firstAttr;
  for (let guard = 0; o + 8 <= end && guard < 256; guard++) {
    const type = u32(b, o);
    if (type === 0xffffffff) break;
    const len = u32(b, o + 4);
    if (len < 16 || o + len > end || len % 8) { warnings.push(`attribute at record offset ${o} (type 0x${type.toString(16)}) has invalid length ${len}; attribute walk stopped`); break; }
    r.attributes.push(parseAttribute(b, o, end, warnings));
    o += len;
  }
  summarize(r);
  return r;
}

function summarize(r) {
  const si = r.attributes.find((a) => a.si);
  const fns = r.attributes.filter((a) => a.fn).map((a) => a.fn);
  r.si = si ? si.si : null;
  r.fileNames = fns;
  const best = fns.find((f) => f.namespace === 1 || f.namespace === 3) || fns.find((f) => f.namespace === 0) || fns[0];
  r.name = best ? best.name : null;
  r.parent = best ? best.parent : null;
  r.fn = best || null;
  const data = r.attributes.filter((a) => a.type === 0x80);
  const main = data.find((a) => !a.name);
  r.size = main ? (main.resident ? BigInt(main.content.length) : main.size) : (best ? best.size : 0n);
  r.streams = data.filter((a) => a.name).map((a) => ({ name: a.name, size: a.resident ? BigInt(a.content.length) : a.size, resident: a.resident, content: a.resident && a.content.length <= 4096 ? a.content.slice() : null }));
  r.indicators = timestompIndicators(r.si, best);
}

/**
 * Weak "worth checking" notes from $STANDARD_INFORMATION vs $FILE_NAME creation
 * times: a $SI creation time earlier than the $FN one, and a whole-second $SI
 * creation time where the $FN one has a sub-second part. Both also occur on
 * clean systems (copies, archive extraction, installers); they are not proof.
 */
export function timestompIndicators(si, fn) {
  const out = [];
  if (!si || !fn) return out;
  const a = si.created, f = fn.created;
  if (a.ticks && f.ticks && a.ticks < f.ticks) out.push(`$SI created (${a.iso}) is earlier than $FN created (${f.iso})`);
  if (a.ticks && f.ticks && a.frac === 0 && f.frac !== 0) out.push(`$SI created has no sub-second part while $FN created has one`);
  return out;
}

/** Record size from a FILE header (allocated size), defaulting to 1024. */
function recordSize(b) {
  const a = u32(b, 28);
  return [1024, 2048, 4096].includes(a) ? a : 1024;
}

/** Parse a whole $MFT. */
const NONE = Object.freeze([]);
const KEYS = ['created', 'modified', 'mftModified', 'accessed'];

/**
 * Compact form kept for every slot of a whole-$MFT parse. The eight timestamps
 * ($SI then $FN, created / modified / entry modified / accessed) live in one shared
 * BigUint64Array (TICKS) at slot*8, so 200,000 slots stay small.
 */
function compact(r, ticks) {
  const base = r.index * 8;
  if (r.si) KEYS.forEach((k, i) => { ticks[base + i] = r.si[k].ticks; });
  if (r.fn) KEYS.forEach((k, i) => { ticks[base + 4 + i] = r.fn[k].ticks; });
  return {
    index: r.index, error: r.error, empty: r.empty, sequence: r.sequence, inUse: r.inUse, directory: r.directory,
    baseEntry: r.baseRef ? r.baseRef.entry : 0, baseSeq: r.baseRef ? r.baseRef.sequence : 0, fixupOk: r.fixupOk,
    hasSi: !!r.si, hasFn: !!r.fn, name: r.name, parent: r.parent, size: r.size,
    streams: r.streams && r.streams.length ? r.streams.map((x) => ({ name: x.name, size: x.size })) : NONE,
    indicators: r.indicators && r.indicators.length ? r.indicators : NONE,
    fixupWarnings: r.fixupOk === false ? r.warnings.filter((w) => /stride/.test(w)) : null,
  };
}

export function parseMft(bytes, opts = {}) {
  const res = { ok: false, warnings: [], records: [] };
  const first = findFirstRecord(bytes);
  if (first < 0) { res.error = 'No FILE record found: not an $MFT (FILE records start with the signature "FILE").'; return res; }
  const size = opts.recordSize || recordSize(bytes.subarray(first));
  res.recordSize = size;
  // slots are numbered by position (slot N at N x record size); a misaligned fragment counts from its first record
  const start = first % size === 0 ? 0 : first;
  if (start !== 0) res.warnings.push(`first FILE record at offset ${first} is not on a ${size}-byte boundary; record numbers count from there and may not match the volume`);
  const n = Math.floor((bytes.length - start) / size);
  if ((bytes.length - start) % size) res.warnings.push(`file ends with a partial record of ${(bytes.length - start) % size} bytes`);
  const ticks = new BigUint64Array(n * 8);
  res.ticks = ticks;
  for (let i = 0; i < n; i++) {
    const raw = bytes.subarray(start + i * size, start + (i + 1) * size);
    const r = raw[0] === 0 && raw[1] === 0 && raw[2] === 0 && raw[3] === 0 && raw.every((x) => x === 0) ? { index: i, empty: true, error: 'empty (zero-filled) record' } : parseRecord(raw, i);
    res.records.push(r.empty ? r : compact(r, ticks));
  }
  // merge extension records into their base records (names, streams, data size)
  for (const r of res.records) {
    if (r.error || !r.baseEntry) continue;
    const base = res.records[r.baseEntry];
    if (!base || base.error || base.sequence !== r.baseSeq) { r.orphanExtension = true; continue; }
    r.extensionOf = base.index;
    if (r.streams.length) base.streams = base.streams.concat(r.streams);
    if (!base.hasFn && r.hasFn) {
      for (let k = 0; k < 4; k++) ticks[base.index * 8 + 4 + k] = ticks[r.index * 8 + 4 + k];
      base.hasFn = true; base.name = r.name; base.parent = r.parent;
      const ind = base.hasSi ? timestompIndicators({ created: ft(ticks[base.index * 8]) }, { created: ft(ticks[base.index * 8 + 4]) }) : [];
      base.indicators = ind.length ? ind : NONE;
    }
    if (!base.size && r.size) base.size = r.size;
  }
  res.ok = true;
  return res;
}

function findFirstRecord(b) {
  for (let o = 0; o + 4 <= Math.min(b.length, 1 << 20); o += 512) if (b[o] === 0x46 && b[o + 1] === 0x49 && b[o + 2] === 0x4c && b[o + 3] === 0x45) return o;
  return -1;
}

/** Full path of a record from parent references; marks reused parents. */
function pathOf(res, r, cache) {
  if (cache.has(r.index)) return cache.get(r.index);
  const parts = [];
  let cur = r, note = '';
  const seen = new Set();
  for (let d = 0; d < 256; d++) {
    if (!cur || !cur.parent) { note = note || ' (parent unknown)'; break; }
    if (cur.index === 5) break;
    parts.unshift(cur.name || `[entry ${cur.index}]`);
    if (seen.has(cur.index)) { note = ' (parent loop)'; break; }
    seen.add(cur.index);
    const p = res.records[cur.parent.entry];
    if (!p || p.error) { note = ` (parent entry ${cur.parent.entry} missing)`; parts.unshift('?'); break; }
    if (p.sequence !== cur.parent.sequence) { note = ` (orphan: parent entry ${cur.parent.entry} was reused, sequence ${p.sequence} != ${cur.parent.sequence})`; parts.unshift('?'); break; }
    cur = p;
  }
  const s = (parts[0] === '?' ? '' : '\\') + parts.join('\\') + note;
  cache.set(r.index, s);
  return s;
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
const isMftHead = (h) => { for (let o = 0; o + 4 <= h.length; o += 512) { const t = String.fromCharCode(h[o], h[o + 1], h[o + 2], h[o + 3]); if (t === 'FILE' || t === 'BAAD') return true; } return false; };
function decodeInput(input) {
  if (isEmptyInput(input)) return { err: 'Error: no input bytes supplied.' };
  if (!headMatches(input, isMftHead, 1 << 20)) return { err: 'Error: no FILE record found in the first 1 MB: not an $MFT or MFT record.' };
  let bytes; try { bytes = readInput(input, isMftHead); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { err: 'Error: no input bytes supplied.' };
  return { bytes };
}
/** ISO text of timestamp k (0-3 $SI, 4-7 $FN) of a compact slot. */
const isoT = (res, r, k) => ft(res.ticks[r.index * 8 + k]).iso;
const isoOr = (t) => (t && t.iso) || '(not set)';

function recordLines(L, r) {
  kv(L, '  Record', `${r.index !== null ? r.index : '(single record)'}${r.recordNumber !== undefined ? ' (number in header: ' + r.recordNumber + ')' : ''}`);
  kv(L, '  State', (r.inUse ? 'in use' : 'NOT IN USE (deleted or unused)') + (r.directory ? ', directory' : ', file'));
  kv(L, '  Sequence / links', `${r.sequence} / ${r.links}`);
  kv(L, '  $LogFile LSN', r.lsn.toString());
  kv(L, '  Fixups', r.fixupOk ? 'valid' : 'FAILED (see warnings)');
  kv(L, '  Used / allocated', `${r.used} / ${r.allocated} bytes`);
  if (r.baseRef.entry) kv(L, '  Base record', `${r.baseRef.entry}-${r.baseRef.sequence} (this is an extension record)`);
  for (const a of r.attributes) {
    L.push(`  ${a.typeName}${a.name ? ' "' + printable(a.name) + '"' : ''}  (${a.resident ? 'resident' : 'non-resident'}, id ${a.id}${a.fromRecord !== undefined ? ', from extension record ' + a.fromRecord : ''}${a.compressed ? ', compressed' : ''}${a.encrypted ? ', encrypted' : ''}${a.sparse ? ', sparse' : ''})`);
    if (a.si) {
      for (const k of ['created', 'modified', 'mftModified', 'accessed']) L.push(`      ${k.padEnd(12)} ${isoOr(a.si[k])}`);
      L.push(`      attributes   0x${a.si.attributes.toString(16)} ${flagNames(a.si.attributes, FILE_ATTRS).join(', ')}`);
      if (a.si.usn !== undefined) L.push(`      owner ${a.si.ownerId}, security id ${a.si.securityId}, USN ${a.si.usn}`);
    }
    if (a.fn) {
      L.push(`      name         "${printable(a.fn.name)}" (${NAMESPACES[a.fn.namespace] || a.fn.namespace})`);
      L.push(`      parent       entry ${a.fn.parent.entry}, sequence ${a.fn.parent.sequence}`);
      for (const k of ['created', 'modified', 'mftModified', 'accessed']) L.push(`      ${k.padEnd(12)} ${isoOr(a.fn[k])}`);
      L.push(`      size         ${a.fn.size} (allocated ${a.fn.allocated}), attributes 0x${a.fn.attributes.toString(16)}`);
    }
    if (a.list) for (const e of a.list) L.push(`      ${e.typeName}${e.name ? ' "' + printable(e.name) + '"' : ''} in record ${e.record.entry}-${e.record.sequence}, start VCN ${e.startVcn}`);
    if (a.objectId) L.push(`      object id    ${a.objectId}` + (a.birth ? `; birth volume ${a.birth.volumeId}, birth object ${a.birth.objectId}` : ''));
    if (a.volumeName !== undefined) L.push(`      volume name  "${printable(a.volumeName)}"`);
    if (a.ntfsVersion) L.push(`      NTFS version ${a.ntfsVersion}`);
    if (a.reparseTag !== undefined) L.push(`      reparse tag  0x${a.reparseTag.toString(16)} ${REPARSE_TAGS[a.reparseTag] || ''}` + (a.reparseTarget ? ` -> "${printable(a.reparseTarget)}"` : ''));
    if (a.type === 0x80) {
      if (a.resident) {
        L.push(`      size         ${a.content.length} bytes (resident)`);
        if (a.content.length) L.push(`      content      ${looksText(a.content) ? JSON.stringify(printable(new TextDecoder('latin1').decode(a.content))) : 'hex:' + bytesToHex(a.content)}`);
      } else {
        L.push(`      size         ${a.size} (allocated ${a.allocated}, initialized ${a.initialized}), VCN ${a.startVcn}-${a.lastVcn}`);
        L.push(`      data runs    ${a.runs.map((x) => (x.error ? x.error : x.sparse ? `${x.length} sparse clusters` : `${x.length} clusters @ LCN ${x.lcn}`)).join('; ') || '(none)'}`);
      }
    } else if (!a.resident && a.runs) L.push(`      size ${a.size}, data runs ${a.runs.map((x) => (x.error ? x.error : x.sparse ? `${x.length} sparse` : `${x.length}@${x.lcn}`)).join(', ')}`);
  }
}
function looksText(c) { let p = 0; for (const x of c) if (x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127)) p++; return p / c.length > 0.95; }

export function mftRecord(input, mftRecordIndex) {
  const d = decodeInput(input); if (d.err) return d.err;
  const b = d.bytes;
  let raw = b, idx = null, size = 1024, start = 0;
  const multi = b.length > 4096 || Number(mftRecordIndex) > 0;
  if (multi) {
    const first = findFirstRecord(b);
    if (first < 0) return 'Error: no FILE record found in the input.';
    size = recordSize(b.subarray(first));
    start = first % size === 0 ? 0 : first;
    idx = Number(mftRecordIndex) > 0 ? Math.floor(Number(mftRecordIndex)) : 0;
    if (start + (idx + 1) * size > b.length) return `Error: record ${idx} is beyond the input (${Math.floor((b.length - start) / size)} records of ${size} bytes).`;
    raw = b.subarray(start + idx * size, start + (idx + 1) * size);
  }
  const r = parseRecord(raw, idx);
  if (r.error) return 'Error: ' + r.error + '.';
  // follow the attribute list to extension records held in the same input
  const extNotes = [];
  const al = r.attributes.find((a) => a.list);
  if (al) {
    const self = idx !== null ? idx : r.recordNumber;
    const seen = new Set([self]);
    for (const e of al.list) {
      if (seen.has(e.record.entry)) continue;
      seen.add(e.record.entry);
      if (!multi || start + (e.record.entry + 1) * size > b.length) { extNotes.push(`extension record ${e.record.entry} is not in the input; its attributes are not shown`); continue; }
      const x = parseRecord(b.subarray(start + e.record.entry * size, start + (e.record.entry + 1) * size), e.record.entry);
      if (x.error) { extNotes.push(`extension record ${e.record.entry}: ${x.error}`); continue; }
      if (x.baseRef.entry !== self || x.sequence !== e.record.sequence) { extNotes.push(`record ${e.record.entry} (sequence ${x.sequence}) no longer belongs to this record (base ${x.baseRef.entry}, expected sequence ${e.record.sequence})`); continue; }
      r.attributes.push(...x.attributes.map((a) => ({ ...a, fromRecord: e.record.entry })));
    }
    summarize(r);
  }
  const L = [];
  title(L, 'NTFS MFT Record');
  section(L, 'Header and attributes');
  recordLines(L, r);
  for (const x of extNotes) L.push('  note: ' + x);
  section(L, 'Timestamp notes ($STANDARD_INFORMATION vs $FILE_NAME creation time)');
  if (!r.si || !r.fn) L.push('  not assessed: ' + (!r.si ? 'no $STANDARD_INFORMATION attribute' : 'no $FILE_NAME attribute'));
  else if (!r.indicators.length) L.push('  none');
  else for (const x of r.indicators) L.push('  - ' + x);
  kv(L, 'Notes', CAVEAT);
  const zi = r.streams.find((s) => s.name === 'Zone.Identifier' && s.content);
  if (zi) { section(L, 'Zone.Identifier (download origin)'); L.push(...new TextDecoder('latin1').decode(zi.content).split(/\r?\n/).filter(Boolean).map((x) => '  ' + printable(x))); }
  L.push(...warningLines(r.warnings, printable));
  return capLines(L);
}

/**
 * Groups of noted records sharing one $SI created value (GROUP_MIN or more). A group counts as installation
 * media / archive extraction only when it is cohesive: the central 80% of its $FN created times (10th-90th
 * percentile) lie within 30 days. A member whose $FN created or $FN entry-modified time lies more than 30 days
 * outside the group's 10th-90th percentile range is an outlier: it is not absorbed, and gets a note of its own.
 */
const DAY = 864000000000n;
function sharedGroups(res, base) {
  const by = new Map();
  for (const r of base) if (r.indicators.length && r.hasFn) { const t = res.ticks[r.index * 8]; if (!by.has(t)) by.set(t, []); by.get(t).push(r); }
  const groups = [], outliers = new Map(), absorbed = new Set(), changed = new Map();
  for (const [t, m] of by) {
    if (m.length < GROUP_MIN) continue;
    const range = (k) => {
      const v = m.map((r) => res.ticks[r.index * 8 + k]).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return [v[Math.floor(0.1 * (v.length - 1))], v[Math.ceil(0.9 * (v.length - 1))]];
    };
    const [c10, c90] = range(4), [e10, e90] = range(6);
    if (c90 - c10 > 30n * DAY) continue; // not cohesive: every member keeps its own notes
    const out = [];
    for (const r of m) {
      const c = res.ticks[r.index * 8 + 4], e = res.ticks[r.index * 8 + 6];
      const far = (x, lo, hi) => x > hi + 30n * DAY || x < lo - 30n * DAY;
      if (far(c, c10, c90) || far(e, e10, e90)) out.push(r); else absorbed.add(r.index);
    }
    // second pass over the remaining members: $SI times changed long after the group, and location
    const rest = m.filter((r) => absorbed.has(r.index));
    const rangeOf = (list, k) => { const v = list.map((r) => res.ticks[r.index * 8 + k]).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); return [v[Math.floor(0.1 * (v.length - 1))], v[Math.ceil(0.9 * (v.length - 1))]]; };
    const YEAR = 365n * DAY;
    const [m10, m90] = rangeOf(rest, 1), [x10, x90] = rangeOf(rest, 2), [a10, a90] = rangeOf(rest, 3);
    const idx = rest.map((r) => r.index).sort((a, b) => a - b);
    const lo = idx[Math.floor(0.05 * (idx.length - 1))], hi = idx[Math.ceil(0.95 * (idx.length - 1))], reach = Math.max(100, hi - lo);
    const parents = new Map(); for (const r of rest) if (r.parent) parents.set(r.parent.entry, (parents.get(r.parent.entry) || 0) + 1);
    const siNote = new Map(), weak = new Map(), soft = [];
    for (const r of rest) {
      const k = (j) => res.ticks[r.index * 8 + j];
      const beyond = (x, l, h) => x > h + YEAR || x < l - YEAR;
      const far = (r.index < lo - reach || r.index > hi + reach) && r.parent && (parents.get(r.parent.entry) || 0) <= 1;
      if (beyond(k(2), x10, x90)) {
        // $SI entry-modified alone changes with updates, activation and counters: a soft class of its own,
        // unless the record also sits far from the group in a directory no other member uses
        if (far) siNote.set(r, `$SI entry-modified is ${ft(k(2)).iso} (more than a year after the rest of the group) and the record (number ${r.index}) lies far from the group's records in a directory no other member uses`);
        else soft.push(r);
      } else if (beyond(k(1), m10, m90) && beyond(k(3), a10, a90)) siNote.set(r, `$SI modified (${ft(k(1)).iso}) and accessed (${ft(k(3)).iso}) are more than a year after the rest of the group`);
      else if (far) weak.set(r, true);
    }
    for (const r of [...siNote.keys(), ...weak.keys()]) { absorbed.delete(r.index); out.push(r); }
    const core = m.length - out.length;
    if (core < GROUP_MIN) { for (const r of m) absorbed.delete(r.index); continue; }
    const iso = (x) => ft(x).iso || '(not set)';
    const d10 = iso(c10).slice(0, 10), d90 = iso(c90).slice(0, 10), win = d10 === d90 ? d10 : d10 + ' to ' + d90;
    for (const r of out) {
      if (siNote.has(r)) { outliers.set(r.index, `$SI created equals the installation-media timestamp shared by ${core} files and its $FN times fit the group, but ${siNote.get(r)}: possible backdating ($SI times set by hand); check it`); continue; }
      if (weak.has(r)) { outliers.set(r.index, `weaker sign: $SI created equals the installation-media timestamp shared by ${core} files, but this record (number ${r.index}) lies far from the group's records (${lo}-${hi}) in a directory no other member uses`); continue; }
      const c = res.ticks[r.index * 8 + 4];
      const gap = c > c90 ? c - c90 : c10 - c;
      const days = Number(gap / DAY);
      const span = days >= 730 ? `${Math.floor(days / 365.25)} years` : `${days} days`;
      const which = (c > c90 + 30n * DAY || c < c10 - 30n * DAY) ? `$FN created is ${iso(c)} - ${span} ${c > c90 ? 'later' : 'earlier'} than the group (${win})` : `$FN entry-modified is ${iso(res.ticks[r.index * 8 + 6])}, outside the group's range`;
      outliers.set(r.index, `$SI created equals the installation-media timestamp shared by ${core} files, but ${which}: check for backdating`);
    }
    for (const r of soft) changed.set(r.index, `changed after installation: $SI entry-modified is ${iso(res.ticks[r.index * 8 + 2])}, later than the rest of the group (normal for updates, activation and counters)`);
    groups.push({ t, members: core, outliers: out.length, changed: soft.length, window: win });
  }
  groups.sort((a, b) => b.members - a.members);
  return { groups, outliers, changed, inGroup: (r) => absorbed.has(r.index) };
}

const csvQ = (s) => '"' + String(s === null || s === undefined ? '' : s).replace(/"/g, '""') + '"';

export function mftParse(input, mftFilter, mftOutput, mftMaxRows, mftOffset) {
  const d = decodeInput(input); if (d.err) return d.err;
  const res = parseMft(d.bytes);
  if (res.error) return 'Error: ' + res.error;
  const filter = String(mftFilter || 'all');
  const unset = mftMaxRows === undefined || mftMaxRows === null || mftMaxRows === '';
  const csv = String(mftOutput) === 'csv';
  // CSV exports every row unless the user pages explicitly; the report pages DEFAULT_ROWS at a time
  const max = unset ? (csv ? 0 : DEFAULT_ROWS) : Number(mftMaxRows) > 0 ? Math.floor(Number(mftMaxRows)) : 0;
  const skip = Number(mftOffset) > 0 ? Math.floor(Number(mftOffset)) : 0;
  const explicit = (!unset && Number(mftMaxRows) > 0) || skip > 0;
  const cache = new Map();
  const base = res.records.filter((r) => !r.error && r.extensionOf === undefined);
  const { groups, outliers, changed, inGroup } = sharedGroups(res, base);
  const noted = base.filter((r) => r.indicators.length).length;
  const groupedCount = groups.reduce((a, g) => a + g.members, 0);
  const sel = base.filter((r) => (filter === 'deleted' ? !r.inUse : filter === 'indicators' ? r.indicators.length > 0 && !inGroup(r) : filter === 'streams' ? r.streams.length > 0 : true));
  const page = sel.slice(skip, max ? skip + max : undefined);
  const R = new Report();
  let shown = 0;
  if (csv) {
    // First column "kind": "record" for every data row. With explicit paging, when more rows follow, the last
    // row is a sentinel: kind "#more", the next Offset in the second column, a description in the path column,
    // other columns empty (importers keep the column count). Without explicit paging a CSV that would pass the
    // report limit is refused rather than cut.
    const NCOL = 18;
    const head = 'kind,entry,sequence,in_use,directory,path,size,si_created,si_modified,si_entry_modified,si_accessed,fn_created,fn_modified,fn_entry_modified,fn_accessed,streams,timestamp_note,si_created_group';
    const row = (r) => ['record', r.index, r.sequence, r.inUse ? 1 : 0, r.directory ? 1 : 0, csvQ(pathOf(res, r, cache)), r.size,
      ...[0, 1, 2, 3].map((k) => csvQ(r.hasSi ? isoT(res, r, k) : '')), ...[0, 1, 2, 3].map((k) => csvQ(r.hasFn ? isoT(res, r, 4 + k) : '')),
      csvQ(r.streams.map((x) => x.name + ':' + x.size).join(';')), r.indicators.length ? 1 : 0, outliers.has(r.index) ? 'outlier' : changed.has(r.index) ? 'member-changed' : inGroup(r) ? 'member' : ''].join(',');
    R.push(head);
    let chars = head.length + 1;
    for (const r of page) {
      const line = row(r);
      if (!R.push(line)) break;
      chars += line.length + 1; shown++;
    }
    if (shown < page.length && !explicit) {
      const per = chars / Math.max(1, shown);
      const mb = Math.ceil((per * page.length) / 1048576);
      const part = Math.max(1, Math.floor((shown * 0.9) / 1000) * 1000 || Math.floor(shown * 0.9));
      return `Error: CSV would be about ${mb} MB for ${page.length} rows (limit ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB): export it in parts with Offset and Max rows (for example Max rows = ${part}: rows 0-${part - 1}, then Offset = ${part} for rows ${part}-${2 * part - 1}, and so on), or narrow it with a filter.`;
    }
    const next = skip + shown;
    if (explicit && next < sel.length) {
      R.stopped = false;
      const cells = new Array(NCOL).fill('');
      cells[0] = '#more'; cells[1] = next; cells[5] = csvQ(`more rows: rows ${skip}-${next - 1} of ${sel.length} shown; set Offset = ${next} for the next part`);
      R.push(cells.join(','));
    }
    return R.toString();
  }
  const L = [];
  title(L, 'NTFS $MFT');
  kv(L, 'File size', fmtSize(d.bytes.length));
  kv(L, 'Record size', res.recordSize + ' bytes');
  const all = res.records;
  kv(L, 'Records', `${all.length} slots: ${base.filter((r) => r.inUse).length} in use, ${base.filter((r) => !r.inUse).length} not in use, ${all.filter((r) => r.extensionOf !== undefined).length} extension, ${all.filter((r) => r.empty).length} empty, ${all.filter((r) => r.error && !r.empty).length} damaged`);
  kv(L, 'Timestamp notes', `${fmtN(noted)} record(s) ($SI created earlier than $FN created, or whole-second $SI created where $FN has fractions)` + (groups.length ? `; ${fmtN(groupedCount)} of them share ${groups.length === 1 ? 'one $SI created value' : groups.length + ' $SI created values'} (below) and are not noted per record` : ''));
  for (const g of groups.slice(0, 20)) L.push(`    ${fmtN(g.members)} records share ${ft(g.t).iso || '(not set)'} - typical of installation media or archive extraction ($FN created ${g.window})` + (g.outliers ? `; ${g.outliers} more record(s) with this value do not fit the group and are listed below` : ''));
  if (groups.length > 20) L.push(`    ... ${groups.length - 20} further shared value(s) with ${fmtN(groups.slice(20).reduce((a, g) => a + g.members, 0))} records`);
  if (outliers.size) L.push(`    ${outliers.size} record(s) share a group's $SI created value but not its other times or location: possible backdating, listed per record`);
  if (changed.size) L.push(`    ${changed.size} record(s) were changed after installation ($SI entry-modified later than the group; normal for updates) - counted in their group, marked per record`);
  kv(L, 'Notes', CAVEAT);
  L.push(' '.repeat(23) + 'a complete $SI + $FN stomp leaves no trace in $MFT alone; check $LogFile, $UsnJrnl and $I30 slack');
  kv(L, 'Alternate data streams', `${base.filter((r) => r.streams.length).length} record(s)`);
  kv(L, 'Filter', `${filter}: ${sel.length} record(s)` + (filter === 'indicators' && groupedCount ? ` (the ${fmtN(groupedCount)} in shared-value groups are left out)` : ''));
  section(L, 'Records (entry-sequence, state, size, $SI created / modified, path)');
  R.pushAll(L); L.length = 0;
  for (const r of page) {
    const lines = [`  ${r.index}-${r.sequence} ${r.inUse ? '' : '[deleted] '}${r.directory ? '<DIR> ' : ''}${r.size}  ${(r.hasSi && isoT(res, r, 0)) || '(not set)'} / ${(r.hasSi && isoT(res, r, 1)) || '(not set)'}  ${printable(pathOf(res, r, cache))}`];
    for (const s of r.streams) lines.push(`      stream "${printable(s.name)}" ${s.size} bytes`);
    if (outliers.has(r.index)) lines.push('      note: ' + outliers.get(r.index));
    else if (changed.has(r.index)) lines.push('      info: ' + changed.get(r.index));
    if (!inGroup(r)) for (const x of r.indicators) lines.push('      note: ' + x);
    if (r.fixupWarnings) lines.push('      fixup failure: ' + r.fixupWarnings.join('; '));
    if (!R.pushAll(lines)) break;
    shown++;
  }
  R.stopped = false;
  R.page(skip, shown, sel.length);
  if (shown < page.length) R.push('', `Output stopped at the ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB report limit (see the paging line at the top).`);
  const damaged = all.filter((r) => r.error && !r.empty);
  if (damaged.length) { R.push('', 'Damaged slots'); for (const r of damaged) if (!R.push(`  ${r.index}: ${r.error}`)) break; }
  R.pushAll(warningLines(res.warnings));
  return R.toString();
}

export const OPS = guardOps([
  { id: 'mft_record', name: 'MFT Record Decode', category: 'forensic_artifacts', func: mftRecord, params: ['mftRecordIndex'] },
  { id: 'mft_parse', name: 'MFT Parse', category: 'forensic_artifacts', func: mftParse, params: ['mftFilter', 'mftOutput', 'mftMaxRows', 'mftOffset'] },
]);

export const PARAMS = {
  mftRecordIndex: { type: 'number', label: 'Record number', description: 'Record to decode when the input holds several records (0 = first)', default: 0 },
  mftFilter: { type: 'select', label: 'Filter', description: 'Which records to list', default: 'all', options: [{ value: 'all', label: 'All records' }, { value: 'deleted', label: 'Not in use (deleted)' }, { value: 'indicators', label: 'Timestamp notes' }, { value: 'streams', label: 'With alternate data streams' }] },
  mftOutput: { type: 'select', label: 'Output', description: 'Readable report or CSV for a timeline', default: 'report', options: [{ value: 'report', label: 'Report' }, { value: 'csv', label: 'CSV' }] },
  mftMaxRows: { type: 'number', label: 'Max rows', placeholder: '50000 in report, all in CSV', description: 'Records per page. Empty: 50,000 in the report, all rows in CSV (a CSV over the 128 MB limit is refused with a suggested part size). 0 = all. With Max rows or Offset set, a CSV part that has more rows after it ends with a row whose first column is "#more" and whose second column is the next Offset', default: '' },
  mftOffset: { type: 'number', label: 'Offset', description: 'Records of the filtered list to skip', default: 0 },
};
