/**
 * Windows Registry hive (REGF) parser (category 'forensic_artifacts').
 *
 * Parses and checks the base block (checksum, sequence numbers, declared size
 * against the file), walks the hive bins, the key-node (nk) tree through
 * lf/lh/li/ri subkey lists and the value keys (vk) including inline and
 * big-data (db) values. Every count and pointer is validated against the cell
 * that holds it and the file size before it is used; traversal is iterative
 * with visited sets, and every structure that has to be skipped produces a
 * warning with its offset. Pure JS, never throws to the caller.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { bytesToHex } from '../binary/binUtils.js';
import { readInput, headMatches, Report, REPORT_LIMITS, capLines, isEmptyInput, warningLines } from './input.js';
import { trimEndNul } from '../util/trimEnd.js';

const HBINS_BASE = 4096;
const NIL = 0xffffffff;

const VALUE_TYPES = {
  0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD',
  5: 'REG_DWORD_BIG_ENDIAN', 6: 'REG_LINK', 7: 'REG_MULTI_SZ', 8: 'REG_RESOURCE_LIST',
  9: 'REG_FULL_RESOURCE_DESCRIPTOR', 10: 'REG_RESOURCE_REQUIREMENTS_LIST', 11: 'REG_QWORD',
};


function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function i32(b, o) { const v = u32(b, o); return v >= 0x80000000 ? v - 0x100000000 : v; }
function u32be(b, o) { return (o + 3 < b.length) ? (b[o] * 0x1000000 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) : 0; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
function latin(b, o, n) { let s = ''; const e = Math.min(b.length, o + n); for (let i = o; i < e; i++) s += String.fromCharCode(b[i]); return s; }
function sig2(b, o) { return o + 1 < b.length ? String.fromCharCode(b[o], b[o + 1]) : ''; }
const hx = (v) => (v < 0 ? '-0x' + (-v).toString(16) : '0x' + v.toString(16));

function filetimeIso(v) {
  if (v === 0n) return null;
  const d = new Date(Number(v / 10000000n - 11644473600n) * 1000);
  if (isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 19) + '.' + String(Number(v % 10000000n)).padStart(7, '0') + 'Z';
}

/** A key cell whose size field is invalid but which still starts with "nk": read it from the signature. */
function nkBySignature(b, rel, warnings) {
  const abs = HBINS_BASE + rel;
  if (rel < 32 || abs + 4 + 76 > b.length || sig2(b, abs + 4) !== 'nk') return null;
  warnOnce(warnings, `key cell at ${hx(rel)} has an invalid size field (${i32(b, abs)}); the key was read from its "nk" signature`);
  return { dataOff: abs + 4, size: Math.min(b.length - abs - 4, 76 + 65535), used: true };
}

/** Quote a string: only " and control characters are escaped (backslashes in paths stay readable). */
function q(s) { return '"' + String(s).replace(/["\x00-\x1f\x7f]/g, (c) => (c === '"' ? '\\"' : '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'))) + '"'; }

// a Set beside each warnings array keeps the duplicate check constant-time (thousands of warnings on damaged hives)
const SEEN = new WeakMap();
function warnOnce(warnings, msg) {
  if (!warnings) return;
  let seen = SEEN.get(warnings);
  if (!seen) { seen = new Set(warnings); SEEN.set(warnings, seen); }
  if (!seen.has(msg)) { seen.add(msg); warnings.push(msg); }
}

/**
 * Resolve a hive-bins-relative cell offset. Returns {dataOff, size, used} or null.
 * size is the payload size (cell size minus the 4-byte size field), clamped to the file.
 */
function cell(b, rel, warnings, what = 'cell') {
  if (rel === NIL) return null;
  const abs = HBINS_BASE + rel;
  if (rel < 32 || abs + 8 > b.length) { warnOnce(warnings, `${what}: offset ${hx(rel)} lies outside the hive bins (file is ${b.length} bytes)`); return null; }
  const raw = i32(b, abs);
  const len = Math.abs(raw);
  if (len < 8) { warnOnce(warnings, `${what}: cell at ${hx(rel)} has invalid size ${raw}`); return null; }
  let size = len - 4;
  if (abs + len > b.length) { warnOnce(warnings, `${what}: cell at ${hx(rel)} declares ${len} bytes but the file ends after ${b.length - abs} (truncated)`); size = b.length - abs - 4; }
  if (raw > 0) warnOnce(warnings, `${what}: cell at ${hx(rel)} is marked free (unallocated); its content may be stale or deleted data`);
  return { dataOff: abs + 4, size, used: raw < 0 };
}

function parseBaseBlock(b) {
  let x = 0;
  for (let i = 0; i < 508; i += 4) x = (x ^ u32(b, i)) >>> 0;
  return {
    signature: latin(b, 0, 4),
    primarySeq: u32(b, 4), secondarySeq: u32(b, 8),
    lastWritten: filetimeIso(u64(b, 12)),
    majorVersion: u32(b, 20), minorVersion: u32(b, 24),
    fileType: u32(b, 28), fileFormat: u32(b, 32),
    rootCellOffset: u32(b, 36), hiveBinsSize: u32(b, 40), clustering: u32(b, 44),
    fileName: new TextDecoder('utf-16le').decode(b.subarray(48, 48 + 64)).replace(/\x00[\s\S]*$/, ''),
    checksum: u32(b, 508), checksumCalc: x === 0 ? 1 : (x === NIL ? 0xfffffffe : x),
  };
}

/** Walk the hive bin headers. */
function walkHbins(b, base, warnings) {
  const end = Math.min(b.length, HBINS_BASE + base.hiveBinsSize);
  let o = HBINS_BASE, count = 0, bad = 0;
  while (o + 32 <= end) {
    if (latin(b, o, 4) !== 'hbin') { warnings.push(`hive bin expected at file offset ${hx(o)} (bins offset ${hx(o - HBINS_BASE)}) but no "hbin" signature found; bin walk stopped`); bad++; break; }
    const rel = u32(b, o + 4), size = u32(b, o + 8);
    if (rel !== o - HBINS_BASE) warnings.push(`hive bin at bins offset ${hx(o - HBINS_BASE)} records its own offset as ${hx(rel)}`);
    if (size < 4096 || size % 4096 || o + size > b.length + 4096) { warnings.push(`hive bin at bins offset ${hx(o - HBINS_BASE)} has invalid size ${size}; bin walk stopped`); bad++; break; }
    count++; o += size;
  }
  return { count, bad, end: o };
}

export function parseRegf(bytes) {
  const warnings = [];
  const res = { ok: false, warnings };
  if (!bytes || bytes.length < 512) { res.error = 'File too small to be a registry hive (the base block alone is 4096 bytes).'; return res; }
  if (latin(bytes, 0, 4) !== 'regf') {
    const s = latin(bytes, 0, 4);
    res.error = s === 'hbin' ? 'This is a bare hive bin ("hbin"), not a whole hive: the 4096-byte base block is missing.' : 'Not a registry hive: "regf" signature not found at offset 0.';
    return res;
  }
  const base = parseBaseBlock(bytes);
  res.base = base;
  res.bytes = bytes;
  const declared = HBINS_BASE + base.hiveBinsSize;
  res.integrity = {
    checksumOk: base.checksum === base.checksumCalc,
    dirty: base.primarySeq !== base.secondarySeq,
    declaredSize: declared, fileSize: bytes.length,
  };
  if (base.fileType === 1 || base.fileType === 2 || base.fileType === 6) {
    res.error = `This is a registry transaction log (base block file type ${base.fileType}${base.fileType === 6 ? ', new-format log with HvLE entries' : ', legacy log'}), not a primary hive: it holds changed pages to replay onto the hive of the same name ("${base.fileName}"), sequence ${base.primarySeq}/${base.secondarySeq}. Open the primary hive file; replaying logs is not supported here.`;
    res.log = true;
    return res;
  }
  if (bytes.length < declared) warnings.push(`hive truncated: the base block declares ${declared} bytes (4096 + ${base.hiveBinsSize} of hive bins) but the file has ${bytes.length} (${declared - bytes.length} bytes missing)`);
  if (bytes.length < HBINS_BASE + 32) { res.error = `Hive truncated: only ${bytes.length} bytes, no hive bins present (the base block declares ${declared} bytes).`; return res; }
  res.hbins = walkHbins(bytes, base, warnings);
  const rootAbs = HBINS_BASE + base.rootCellOffset;
  if (rootAbs + 4 + 76 > bytes.length) {
    res.error = `Root key cell at bins offset ${hx(base.rootCellOffset)} (file offset ${hx(rootAbs)}) lies beyond the end of the file (${bytes.length} bytes; base block declares ${declared}): the hive is truncated.`;
    return res;
  }
  const rc = cell(bytes, base.rootCellOffset, [], 'root key') || nkBySignature(bytes, base.rootCellOffset, warnings);
  if (!rc || sig2(bytes, rc.dataOff) !== 'nk') {
    res.error = `Root key node not found: the cell at bins offset ${hx(base.rootCellOffset)} (file offset ${hx(rootAbs)}) does not hold an "nk" record${rc ? ' (found "' + printable(sig2(bytes, rc.dataOff)) + '")' : ''}.`;
    return res;
  }
  res.rootOffset = base.rootCellOffset;
  res.ok = true;
  return res;
}

/** Key node at cell offset rel (hive-bins relative). */
function keyInfo(b, rel, warnings = []) {
  const tmp = [];
  const c = cell(b, rel, tmp, 'key') || nkBySignature(b, rel, warnings);
  if (!c) { for (const w of tmp) warnOnce(warnings, w); return null; }
  if (c.size !== undefined && tmp.length) for (const w of tmp) warnOnce(warnings, w);
  const nk = c.dataOff;
  if (sig2(b, nk) !== 'nk') { warnOnce(warnings, `cell at ${hx(rel)} was expected to hold a key ("nk") but holds "${printable(sig2(b, nk))}"`); return null; }
  if (c.size < 76) { warnOnce(warnings, `key cell at ${hx(rel)} is ${c.size} bytes, smaller than a key record (76)`); return null; }
  const flags = u16(b, nk + 2);
  let nameLen = u16(b, nk + 72);
  if (76 + nameLen > c.size) { warnOnce(warnings, `key at ${hx(rel)}: name length ${nameLen} exceeds its cell; name cut to ${c.size - 76} bytes`); nameLen = Math.max(0, c.size - 76); }
  const nameOff = nk + 76;
  const name = (flags & 0x20) ? latin(b, nameOff, nameLen) : new TextDecoder('utf-16le').decode(b.subarray(nameOff, nameOff + (nameLen & ~1)));
  return {
    offset: rel, flags, lastWritten: filetimeIso(u64(b, nk + 4)),
    parentOff: u32(b, nk + 16),
    numSubkeys: u32(b, nk + 20), subkeyListOff: u32(b, nk + 28),
    numValues: u32(b, nk + 36), valueListOff: u32(b, nk + 40),
    securityOff: u32(b, nk + 44), classNameOff: u32(b, nk + 48), classNameLen: u16(b, nk + 74),
    name, free: !c.used,
  };
}

/** Offsets of all subkeys of a key, through lf/lh/li/ri lists (iterative, cycle-safe). */
function subkeyOffsets(b, info, warnings) {
  const out = [];
  if (info.numSubkeys === 0 || info.subkeyListOff === NIL) return out;
  const seenLists = new Set();
  const stack = [info.subkeyListOff];
  while (stack.length) {
    const rel = stack.pop();
    if (seenLists.has(rel)) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: subkey list at ${hx(rel)} is referenced again (list cycle); skipped`); continue; }
    seenLists.add(rel);
    const c = cell(b, rel, warnings, `subkey list of "${info.name}"`);
    if (!c) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: subkey list pointer ${hx(rel)} is invalid; its subkeys cannot be read`); continue; }
    const s = sig2(b, c.dataOff);
    let count = u16(b, c.dataOff + 2);
    const entry = (s === 'lf' || s === 'lh') ? 8 : (s === 'li' || s === 'ri') ? 4 : 0;
    if (!entry) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: unknown subkey list signature "${printable(s)}" at ${hx(rel)}; skipped`); continue; }
    const cap = Math.max(0, Math.floor((c.size - 4) / entry));
    if (count > cap) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: ${s} list at ${hx(rel)} declares ${count} entries but its cell holds ${cap}; reading ${cap}`); count = cap; }
    if (s === 'ri') { for (let i = count - 1; i >= 0; i--) stack.push(u32(b, c.dataOff + 4 + i * 4)); }
    else for (let i = 0; i < count; i++) out.push(u32(b, c.dataOff + 4 + i * entry));
  }
  if (out.length !== info.numSubkeys) warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: declares ${info.numSubkeys} subkeys, its lists reference ${out.length}`);
  return out;
}

function getSubkeys(b, info, warnings = []) {
  if (!info) return [];
  const seen = new Set();
  const out = [];
  for (const o of subkeyOffsets(b, info, warnings)) {
    if (seen.has(o)) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: subkey ${hx(o)} is listed twice; duplicate skipped`); continue; }
    seen.add(o);
    if (o === info.offset) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)} lists itself as a subkey (cycle); skipped`); continue; }
    const k = keyInfo(b, o, warnings);
    if (k) out.push(k); else warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: subkey entry ${hx(o)} is not a valid key; skipped`);
  }
  return out;
}

/** Value records of a key, with the count validated against the value list cell. */
function getValues(b, info, warnings = []) {
  const vals = [];
  if (!info || info.numValues === 0) return vals;
  const lc = cell(b, info.valueListOff, warnings, `value list of "${info.name}"`);
  if (!lc) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: value list pointer ${hx(info.valueListOff)} is invalid; its ${info.numValues} value(s) cannot be read`); return vals; }
  let n = info.numValues;
  const cap = Math.floor(lc.size / 4);
  if (n > cap) { warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: declares ${info.numValues} values but its value list cell at ${hx(info.valueListOff)} holds ${cap} entries; reading ${cap}`); n = cap; }
  for (let i = 0; i < n; i++) {
    const vrel = u32(b, lc.dataOff + i * 4);
    const v = parseValue(b, vrel, warnings, info);
    if (v) vals.push(v); else warnOnce(warnings, `key "${info.name}" at ${hx(info.offset)}: value entry ${i} (${hx(vrel)}) is not a valid value record; skipped`);
  }
  return vals;
}

function parseValue(b, rel, warnings, key) {
  const where = key ? `value in "${key.name}"` : 'value';
  const c = cell(b, rel, warnings, where);
  if (!c) return null;
  const vk = c.dataOff;
  if (sig2(b, vk) !== 'vk' || c.size < 20) return null;
  let nameLen = u16(b, vk + 2);
  const sizeRaw = u32(b, vk + 4);
  const dataOff = u32(b, vk + 8);
  const type = u32(b, vk + 12);
  const flags = u16(b, vk + 16);
  if (20 + nameLen > c.size) { warnOnce(warnings, `${where} at ${hx(rel)}: name length ${nameLen} exceeds its cell; cut`); nameLen = c.size - 20; }
  const name = (flags & 1) ? latin(b, vk + 20, nameLen) : new TextDecoder('utf-16le').decode(b.subarray(vk + 20, vk + 20 + (nameLen & ~1)));
  const inline = (sizeRaw & 0x80000000) !== 0;
  const size = sizeRaw & 0x7fffffff;
  const notes = [];
  let data;
  if (inline) {
    if (size > 4) notes.push(`declared inline size ${size} is larger than the 4-byte inline field; showing 4 bytes`);
    data = b.slice(vk + 8, vk + 8 + Math.min(4, size));
  } else if (size === 0) data = new Uint8Array(0);
  else data = readData(b, dataOff, size, warnings, `${where} "${name}"`, notes);
  if (data.length < size && !notes.length) notes.push(`declared size ${size} but only ${data.length} bytes could be read`);
  return { name: name || '(Default)', type, typeName: VALUE_TYPES[type] || ('0x' + type.toString(16)), size, data, notes, offset: rel };
}

/** Value data: a single cell or a big-data (db) segment list. Never allocates from declared sizes alone. */
function readData(b, rel, size, warnings, what, notes) {
  const c = cell(b, rel, warnings, what + ' data');
  if (!c) { notes.push(`data pointer ${hx(rel)} is invalid; no data`); return new Uint8Array(0); }
  if (size > 16344 && sig2(b, c.dataOff) === 'db') {
    let segs = u16(b, c.dataOff + 2);
    const lc = cell(b, u32(b, c.dataOff + 4), warnings, what + ' segment list');
    if (!lc) { notes.push('big-data segment list missing'); return new Uint8Array(0); }
    if (segs * 4 > lc.size) { notes.push(`big-data block declares ${segs} segments, its list holds ${Math.floor(lc.size / 4)}`); segs = Math.floor(lc.size / 4); }
    const parts = []; let got = 0;
    for (let i = 0; i < segs && got < size; i++) {
      const sc = cell(b, u32(b, lc.dataOff + i * 4), warnings, `${what} segment ${i}`);
      if (!sc) { notes.push(`segment ${i} missing; data incomplete`); break; }
      const take = Math.min(sc.size, 16344, size - got);
      parts.push(b.subarray(sc.dataOff, sc.dataOff + take)); got += take;
    }
    const out = new Uint8Array(got); let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  if (size > c.size) notes.push(`declared size ${size} exceeds the data cell (${c.size} bytes); showing ${c.size}`);
  return b.slice(c.dataOff, c.dataOff + Math.min(size, c.size));
}

// ---------------------------------------------------------------------------
// Value rendering
// ---------------------------------------------------------------------------
/** UTF-16LE unless the bytes look like 8-bit text (odd length or no zero high bytes in mostly-printable data). */
function looksAnsi(d) {
  if (d.length === 0) return false;
  let pairs = 0, zeroHigh = 0, printable8 = 0;
  for (let i = 0; i + 1 < d.length; i += 2) { pairs++; if (d[i + 1] === 0) zeroHigh++; }
  for (const x of d) if (x === 0 || x === 9 || x === 10 || x === 13 || x >= 0x20) printable8++;
  if (d.length % 2 === 1 && !(d[d.length - 1] === 0 && zeroHigh / Math.max(1, pairs) > 0.3)) return printable8 / d.length > 0.9;
  return zeroHigh / Math.max(1, pairs) < 0.1 && printable8 / d.length > 0.95;
}

function decodeUnits(d, ansi) {
  if (ansi) return latin(d, 0, d.length);
  return new TextDecoder('utf-16le').decode(d.subarray(0, d.length & ~1));
}

/** REG_SZ / REG_EXPAND_SZ / REG_LINK: {text, notes}. */
function decodeRegString(d) {
  const ansi = looksAnsi(d);
  const s = decodeUnits(d, ansi);
  const notes = [];
  if (ansi) notes.push('stored as 8-bit text, not UTF-16; decoded as Latin-1');
  const nul = s.indexOf('\x00');
  const text = nul >= 0 ? s.slice(0, nul) : s;
  if (nul >= 0) {
    const rest = trimEndNul(s.slice(nul + 1));
    if (rest.length) notes.push(`${rest.length} character(s) stored after the terminator (hidden from normal viewers): "${printable(rest)}"`);
  }
  if (!ansi && d.length % 2) notes.push('odd byte length for UTF-16 data; last byte ignored');
  return { text, notes };
}

/** REG_MULTI_SZ: {items, notes}; empty items are kept. */
function decodeMultiSz(d) {
  const ansi = looksAnsi(d);
  let s = decodeUnits(d, ansi);
  const notes = [];
  if (ansi) notes.push('stored as 8-bit text, not UTF-16; decoded as Latin-1');
  if (s.endsWith('\x00\x00')) s = s.slice(0, -2); else if (s.endsWith('\x00')) s = s.slice(0, -1);
  else if (s.length) notes.push('missing list terminator');
  const items = s.length ? s.split('\x00') : [];
  const firstEmpty = items.indexOf('');
  if (firstEmpty >= 0 && firstEmpty < items.length - 1) notes.push(`item ${firstEmpty} is empty: an empty string ends the list for Windows APIs, so the ${items.length - firstEmpty - 1} item(s) after it are hidden from normal viewers`);
  return { items, notes };
}

function fixedInt(v, width, be) {
  const d = v.data;
  const read = (x) => (width === 8 ? (be ? null : u64(x, 0).toString()) : String(be ? u32be(x, 0) : u32(x, 0)));
  const hex = bytesToHex(d);
  if (d.length === width) return { text: read(d), notes: [] };
  if (d.length < width) {
    const pad = new Uint8Array(width); if (be) pad.set(d, width - d.length); else pad.set(d);
    return { text: read(pad), notes: [`size mismatch: ${d.length} of ${width} bytes stored (raw ${hex || 'none'}); value shown zero-extended`] };
  }
  return { text: read(d), notes: [`size mismatch: ${d.length} bytes stored, expected ${width}; value from the first ${width}, raw ${hex}`] };
}

/** Structured rendering: {text, lines?, notes}. */
function renderValue(v) {
  const notes = [...(v.notes || [])];
  switch (v.type) {
    case 1: case 2: case 6: { const r = decodeRegString(v.data); return { text: q(r.text), notes: notes.concat(r.notes) }; }
    case 7: { const r = decodeMultiSz(v.data); return { text: '[' + r.items.map(q).join(', ') + ']', lines: r.items.map((x, i) => `[${i}] ${q(x)}`), notes: notes.concat(r.notes) }; }
    case 4: { const r = fixedInt(v, 4, false); return { text: r.text + ` (0x${(Number(r.text) >>> 0).toString(16)})`, notes: notes.concat(r.notes) }; }
    case 5: { const r = fixedInt(v, 4, true); return { text: r.text + ` (0x${(Number(r.text) >>> 0).toString(16)})`, notes: notes.concat(r.notes) }; }
    case 11: { const r = fixedInt(v, 8, false); return { text: r.text + ` (0x${BigInt(r.text).toString(16)})`, notes: notes.concat(r.notes) }; }
    default: return { text: v.data.length ? 'hex:' + bytesToHex(v.data) : '(empty)', notes };
  }
}

/** One-line rendering (kept for the File Analyzer view). */
function renderValueData(v) {
  const r = renderValue(v);
  return r.text + (r.notes.length ? '  [' + r.notes.join('; ') + ']' : '');
}

/** Navigate to a key path ('a\b\c') under the root. */
function findKey(b, rootRel, path, warnings) {
  let cur = keyInfo(b, rootRel, warnings);
  const parts = String(path || '').split('\\').map((p) => p.trim()).filter((p) => p.length);
  if (parts.length && cur && parts[0].toLowerCase() === cur.name.toLowerCase() && !getSubkeys(b, cur, []).some((s) => s.name.toLowerCase() === parts[0].toLowerCase())) parts.shift();
  for (const part of parts) {
    if (!cur) return null;
    const next = getSubkeys(b, cur, warnings).find((s) => s.name.toLowerCase() === part.toLowerCase());
    if (!next) return null;
    cur = next;
  }
  return cur;
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
const isRegfHead = (h) => h.length >= 4 && ((h[0] === 0x72 && h[1] === 0x65 && h[2] === 0x67 && h[3] === 0x66) || (h[0] === 0x68 && h[1] === 0x62 && h[2] === 0x69 && h[3] === 0x6e));
function decodeInput(input) {
  if (isEmptyInput(input)) return { err: 'Error: no input bytes supplied.' };
  if (!headMatches(input, isRegfHead, 8)) return { err: 'Error: Not a registry hive: "regf" signature not found at offset 0.' };
  let bytes; try { bytes = readInput(input, isRegfHead); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { err: 'Error: no input bytes supplied.' };
  return { bytes };
}

function integrityLines(L, res) {
  const b = res.base, i = res.integrity;
  kv(L, '  Base block checksum', i.checksumOk ? 'valid' : `MISMATCH (stored ${hx(b.checksum)}, computed ${hx(b.checksumCalc)})`);
  kv(L, '  Sequence (pri/sec)', b.primarySeq + ' / ' + b.secondarySeq + (i.dirty ? '  DIRTY: the hive was not cleanly written; replay its .LOG1/.LOG2 transaction logs to get the current data (this file alone may be stale)' : '  (clean)'));
  kv(L, '  Declared size', fmtSize(i.declaredSize) + (i.fileSize < i.declaredSize ? `  TRUNCATED: file has ${i.fileSize} bytes` : i.fileSize > i.declaredSize ? `  (file is ${i.fileSize - i.declaredSize} bytes longer: slack or appended data)` : '  (matches file size)'));
  kv(L, '  Hive bins', res.hbins.count + ' bin(s) walked' + (res.hbins.bad ? ', walk stopped at a damaged bin' : ''));
}

export function regInfo(input) {
  const d = decodeInput(input); if (d.err) return d.err;
  const res = parseRegf(d.bytes);
  if (res.error) return errorText(res);
  const b = res.bytes, base = res.base;
  const L = [];
  title(L, 'Windows Registry Hive (REGF)');
  kv(L, 'File size', fmtSize(b.length));
  section(L, 'Base block');
  kv(L, '  Version', base.majorVersion + '.' + base.minorVersion);
  kv(L, '  Embedded file name', printable(base.fileName) || '(none)');
  kv(L, '  Last written', base.lastWritten || '(unknown)');
  kv(L, '  File type', base.fileType === 0 ? 'primary hive' : base.fileType === 1 || base.fileType === 2 || base.fileType === 6 ? 'transaction log (' + base.fileType + ')' : String(base.fileType));
  section(L, 'Integrity');
  integrityLines(L, res);
  const root = keyInfo(b, res.rootOffset, res.warnings);
  let keyCount = 0, valCount = 0, freeKeys = 0;
  const visited = new Set([root.offset]);
  const stack = [root];
  while (stack.length) {
    const k = stack.pop();
    keyCount++;
    if (k.free) freeKeys++;
    valCount += getValues(b, k, res.warnings).length;
    for (const s of getSubkeys(b, k, res.warnings)) {
      if (visited.has(s.offset)) { warnOnce(res.warnings, `key "${s.name}" at ${hx(s.offset)} is reached again under "${k.name}" (cycle or shared subtree); not walked twice`); continue; }
      visited.add(s.offset); stack.push(s);
    }
  }
  section(L, 'Root key');
  kv(L, '  Name', printable(root.name));
  kv(L, '  Last written', root.lastWritten || '(unknown)');
  kv(L, '  Subkeys', String(getSubkeys(b, root, []).length));
  kv(L, '  Values', String(getValues(b, root, []).length));
  section(L, 'Totals (full walk, counting only records actually read)');
  kv(L, '  Keys', String(keyCount) + (freeKeys ? ` (${freeKeys} in free cells)` : ''));
  kv(L, '  Values', String(valCount));
  section(L, 'Top-level subkeys');
  for (const s of getSubkeys(b, root, [])) L.push(`  ${printable(s.name)}  (${s.numSubkeys} subkeys, ${s.numValues} values declared, written ${s.lastWritten || '?'})`);
  pushWarn(L, res.warnings);
  return capLines(L);
}

export function regDump(input, regKeyPath, regMaxDepth) {
  const d = decodeInput(input); if (d.err) return d.err;
  const res = parseRegf(d.bytes);
  if (res.error) return errorText(res);
  const b = res.bytes;
  const root = keyInfo(b, res.rootOffset, res.warnings);
  const start = regKeyPath ? findKey(b, res.rootOffset, regKeyPath, res.warnings) : root;
  if (!start) return 'Error: key path "' + regKeyPath + '" not found under root key "' + root.name + '".';
  const maxDepth = Number(regMaxDepth) > 0 ? Math.floor(Number(regMaxDepth)) : (regKeyPath ? 512 : 3);
  const L = [];
  title(L, 'Registry Key Dump');
  kv(L, 'Start path', regKeyPath || '(root: ' + root.name + ')');
  kv(L, 'Depth limit', String(maxDepth) + (Number(regMaxDepth) > 0 || regKeyPath ? '' : ' (default; set a path or depth to go deeper)'));
  if (res.integrity.dirty) kv(L, 'Note', 'hive is dirty: replay the .LOG1/.LOG2 transaction logs for current data');
  L.push('');
  const visited = new Set([start.offset]);
  const stack = [{ k: start, prefix: '', depth: 0 }];
  while (stack.length) {
    const { k, prefix, depth } = stack.pop();
    L.push(prefix + '[' + printable(k.name) + ']  (written ' + (k.lastWritten || '?') + ', cell ' + hx(k.offset) + (k.free ? ', FREE cell: deleted key' : '') + ')');
    for (const v of getValues(b, k, res.warnings)) {
      const r = renderValue(v);
      const head = prefix + '  ' + printable(v.name) + ' (' + v.typeName + ', ' + v.data.length + (v.size !== v.data.length ? ' of ' + v.size : '') + ' bytes)';
      if (r.lines) { L.push(head + ' = ' + r.lines.length + ' item(s)'); for (const ln of r.lines) L.push(prefix + '      ' + printable(ln)); }
      else L.push(head + ' = ' + printable(r.text));
      for (const n of r.notes) L.push(prefix + '      note: ' + printable(n));
    }
    const subs = getSubkeys(b, k, res.warnings);
    if (depth >= maxDepth) { if (subs.length) L.push(prefix + '  ... ' + subs.length + ' subkey(s) below the depth limit'); continue; }
    for (let i = subs.length - 1; i >= 0; i--) {
      const s = subs[i];
      if (visited.has(s.offset)) { warnOnce(res.warnings, `key "${s.name}" at ${hx(s.offset)} is reached again under "${k.name}" (cycle or shared subtree); not dumped twice`); continue; }
      visited.add(s.offset);
      stack.push({ k: s, prefix: prefix + '  ', depth: depth + 1 });
    }
  }
  pushWarn(L, res.warnings);
  return capLines(L);
}

function errorText(res) {
  return 'Error: ' + res.error + (res.warnings.length ? '\n' + warningLines(res.warnings, printable).slice(1).join('\n') : '');
}

function pushWarn(L, warnings) {
  L.push(...warningLines(warnings, printable));
}

export const OPS = guardOps([
  { id: 'regf_info', name: 'Registry Hive Info', category: 'forensic_artifacts', func: regInfo, params: [] },
  { id: 'regf_dump', name: 'Registry Key Dump', category: 'forensic_artifacts', func: regDump, params: ['regKeyPath', 'regMaxDepth'] },
]);

export const PARAMS = {
  regKeyPath: { type: 'string', label: 'Key path', description: 'Backslash-separated key path under the root (empty = root)', default: '', placeholder: 'Select' },
  regMaxDepth: { type: 'number', label: 'Max depth', description: 'Recursion depth from the start key (0 = default: full when a path is given, else 3)', default: 0 },
};

// Structured access for the File Analyzer view (lazy key tree)
export { keyInfo, getValues, getSubkeys, renderValueData, renderValue };
