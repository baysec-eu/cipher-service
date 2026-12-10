/**
 * Windows Installer (MSI / MSM / MSP / MST) database reader on top of the CFB reader.
 *
 * decodeMsiStreamName(name) -> { name, isTable }
 * parseMsi(cfb) -> { stringPool: { codepage, longRefs, count }, tables: { name: { columns[], rows[][] } },
 *   tableNames[], streams: [{ rawName, name, isTable, size, hashes, magic, data }], summary, warnings[] }
 * decodeCustomActionType(type) -> { type, base, source, target, description, flags[] }
 */

import { readStream } from './cfb.js';
import { u16, u32, hashes, sniffMagic } from './officeUtils.js';

function mime2utf(x) {
  if (x < 10) return String.fromCharCode(x + 48);
  if (x < 36) return String.fromCharCode(x - 10 + 65);
  if (x < 62) return String.fromCharCode(x - 36 + 97);
  if (x === 62) return '.';
  return '_';
}

export function decodeMsiStreamName(name) {
  let out = '';
  let isTable = false;
  let i = 0;
  if (name.length && name.charCodeAt(0) === 0x4840) { isTable = true; i = 1; }
  for (; i < name.length; i++) {
    const v = name.charCodeAt(i);
    if (v >= 0x3800 && v < 0x4800) { const x = v - 0x3800; out += mime2utf(x & 0x3F) + mime2utf(x >> 6); }
    else if (v >= 0x4800 && v < 0x4840) out += mime2utf(v - 0x4800);
    else out += name[i];
  }
  return { name: out, isTable };
}

const COL_SIZE = 0xFF, COL_VALID = 0x100, COL_LOCALIZABLE = 0x200, COL_STRING = 0x800, COL_NULLABLE = 0x1000, COL_KEY = 0x2000;

function colKind(bits) {
  if ((bits & ~COL_NULLABLE) === (COL_STRING | COL_VALID)) return 'binary';
  if (bits & COL_STRING) return 'string';
  const sz = bits & COL_SIZE;
  if (sz === 4) return 'i32';
  if (sz === 2 || sz === 1) return 'i16';
  return 'invalid';
}

function decodeCodepage(bytes, cp) {
  const labels = { 1250: 'windows-1250', 1251: 'windows-1251', 1252: 'windows-1252', 1253: 'windows-1253', 1254: 'windows-1254', 1255: 'windows-1255', 1256: 'windows-1256', 1257: 'windows-1257', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr', 950: 'big5', 65001: 'utf-8' };
  try { return new TextDecoder(labels[cp] || 'windows-1252').decode(bytes); } catch { let s = ''; for (const c of bytes) s += String.fromCharCode(c); return s; }
}

function parseStringPool(pool, data, warnings) {
  const res = { codepage: 0, longRefs: false, strings: [] };
  if (!pool || pool.length < 4) { warnings.push('String pool (_StringPool) missing or too short.'); return res; }
  const cpRaw = u32(pool, 0);
  res.longRefs = !!(cpRaw & 0x80000000);
  res.codepage = cpRaw & 0x7FFFFFFF;
  let p = 4, dp = 0;
  while (p + 4 <= pool.length) {
    let len = u16(pool, p);
    const refs = u16(pool, p + 2);
    p += 4;
    if (len === 0 && refs > 0) { len = u32(pool, p); p += 4; }
    if (!data || dp + len > data.length) { warnings.push(`String pool entry ${res.strings.length + 1} runs past _StringData; stopped.`); break; }
    res.strings.push(decodeCodepage(data.subarray(dp, dp + len), res.codepage));
    dp += len;
  }
  return res;
}

function readTable(raw, columns, pool, warnings, name) {
  const widths = columns.map((c) => (c.kind === 'string' ? (pool.longRefs ? 3 : 2) : c.kind === 'i32' ? 4 : 2));
  const rowSize = widths.reduce((a, w) => a + w, 0);
  if (!rowSize) return [];
  if (raw.length % rowSize) warnings.push(`Table ${name}: stream size ${raw.length} is not a multiple of the row size ${rowSize}.`);
  const n = Math.floor(raw.length / rowSize);
  const rows = Array.from({ length: n }, () => []);
  let p = 0;
  columns.forEach((c, ci) => {
    for (let r = 0; r < n; r++) {
      let v;
      if (c.kind === 'string') {
        let idx = u16(raw, p);
        if (pool.longRefs) idx |= raw[p + 2] << 16;
        v = idx === 0 ? null : (pool.strings[idx - 1] ?? `(bad string ref ${idx})`);
      } else if (c.kind === 'i32') {
        const x = u32(raw, p);
        v = x === 0 ? null : (x ^ 0x80000000) | 0;
      } else if (c.kind === 'i16') {
        const x = u16(raw, p);
        v = x === 0 ? null : ((x ^ 0x8000) << 16) >> 16;
      } else v = '[binary stream]';
      rows[r].push(v);
      p += widths[ci];
    }
  });
  return rows;
}

const CA_BASE = { 1: 'DLL', 2: 'EXE', 3: 'text data', 4: '(reserved)', 5: 'JScript', 6: 'VBScript', 7: 'nested installation' };
const CA_SOURCE = { 0x00: 'Binary table stream', 0x10: 'installed file', 0x20: 'directory / text', 0x30: 'property' };
const CA_KNOWN = {
  1: 'DLL stored in the Binary table', 2: 'EXE stored in the Binary table', 5: 'JScript stored in the Binary table', 6: 'VBScript stored in the Binary table',
  7: 'nested installation of a package stored in a substorage', 17: 'DLL installed with the product', 18: 'EXE installed with the product',
  19: 'display error message and abort', 21: 'JScript file installed with the product', 22: 'VBScript file installed with the product',
  23: 'nested installation of a package in the source tree', 34: 'EXE run from a directory (Target is the command line)', 35: 'set a directory path',
  37: 'JScript text in the Target column', 38: 'VBScript text in the Target column', 39: 'nested installation of an advertised product',
  50: 'EXE named by a property value (Target is the command line)', 51: 'set a property', 53: 'JScript text from a property', 54: 'VBScript text from a property',
};

export function decodeCustomActionType(type) {
  const t = type | 0;
  const low = t & 0x3F;
  const base = t & 0x07;
  const flags = [];
  if (t & 0x40) flags.push('continue on failure (return ignored)');
  if (t & 0x80) flags.push('asynchronous');
  const sched = t & 0x700;
  if ((t & 0x400) === 0) {
    if ((t & 0x300) === 0x100) flags.push('first sequence only');
    else if ((t & 0x300) === 0x200) flags.push('once per process');
    else if ((t & 0x300) === 0x300) flags.push('client repeat');
  } else {
    flags.push('deferred (in-script)');
    if (t & 0x100) flags.push('rollback');
    if (t & 0x200) flags.push('commit');
  }
  if (t & 0x800) flags.push('no impersonation (runs as LocalSystem)');
  if (t & 0x4000) flags.push('terminal-server aware');
  if (t & 0x1000) flags.push('64-bit script');
  if (t & 0x2000) flags.push('hide target in log');
  if (t & 0x8000) flags.push('patch uninstall');
  void sched;
  const description = CA_KNOWN[low] || `${CA_BASE[base] || 'unknown base ' + base} from ${CA_SOURCE[t & 0x30]}`;
  let category = 'other';
  if ([5, 6, 21, 22, 37, 38, 53, 54].includes(low)) category = 'script';
  else if ([2, 18, 34, 50].includes(low)) category = 'executable';
  else if ([1, 17].includes(low)) category = 'dll';
  else if ([7, 23, 39].includes(low)) category = 'nested install';
  return { type: t, low, base: CA_BASE[base] || `base ${base}`, source: CA_SOURCE[t & 0x30], description, flags, category, deferredSystem: !!(t & 0x400) && !!(t & 0x800) };
}

export function isMsi(cfb) {
  if (!cfb || !cfb.ok) return false;
  if (cfb.root && /^000C108[246]-0000-0000-C000-000000000046$/.test(cfb.root.clsid)) return true;
  return cfb.streams.some((s) => s.name.charCodeAt(0) === 0x4840);
}

export function parseMsi(cfb) {
  const warnings = [];
  const res = { warnings, tables: {}, tableNames: [], streams: [] };
  const byDecoded = new Map();
  for (const s of cfb.streams) {
    const d = decodeMsiStreamName(s.name);
    const parentPath = s.path.includes('/') ? s.path.slice(0, s.path.lastIndexOf('/') + 1) : '';
    const full = parentPath + (d.isTable ? '!' : '') + d.name;
    byDecoded.set(full, s);
    res.streams.push({ rawName: s.name, path: s.path, name: full, isTable: d.isTable, size: s.size, entry: s });
  }
  const get = (n) => { const e = byDecoded.get(n); return e ? readStream(cfb, e) : null; };
  const pool = parseStringPool(get('!_StringPool'), get('!_StringData'), warnings);
  res.stringPool = { codepage: pool.codepage, longRefs: pool.longRefs, count: pool.strings.length };
  res.strings = pool.strings;
  // _Tables
  const tablesRaw = get('!_Tables');
  let tableNames = [];
  if (tablesRaw) tableNames = readTable(tablesRaw, [{ name: 'Name', kind: 'string' }], pool, warnings, '_Tables').map((r) => r[0]).filter(Boolean);
  else warnings.push('_Tables stream not found.');
  // _Columns
  const colsRaw = get('!_Columns');
  const schema = {};
  if (colsRaw) {
    const rows = readTable(colsRaw, [{ name: 'Table', kind: 'string' }, { name: 'Number', kind: 'i16' }, { name: 'Name', kind: 'string' }, { name: 'Type', kind: 'i16' }], pool, warnings, '_Columns');
    for (const [table, num, name, type] of rows) {
      if (!table) continue;
      const bits = (type ?? 0) & 0xFFFF;
      (schema[table] = schema[table] || []).push({ table, number: num, name, bits, kind: colKind(bits), key: !!(bits & COL_KEY), nullable: !!(bits & COL_NULLABLE), localizable: !!(bits & COL_LOCALIZABLE), size: bits & COL_SIZE });
    }
    for (const t of Object.keys(schema)) schema[t].sort((a, b) => a.number - b.number);
  } else warnings.push('_Columns stream not found.');
  res.schema = schema;
  for (const t of tableNames) {
    const cols = schema[t];
    if (!cols) { warnings.push(`Table ${t} has no column definitions.`); continue; }
    const bad = cols.filter((c) => c.kind === 'invalid');
    if (bad.length) { warnings.push(`Table ${t}: invalid column type(s) ${bad.map((c) => c.name + '=0x' + c.bits.toString(16)).join(', ')}.`); continue; }
    const raw = get('!' + t);
    const rows = raw ? readTable(raw, cols, pool, warnings, t) : [];
    res.tables[t] = { columns: cols.map((c) => ({ name: c.name, kind: c.kind, key: c.key, nullable: c.nullable, size: c.size })), rows };
  }
  res.tableNames = tableNames;
  // Binary / cabinet / other streams
  const media = res.tables.Media;
  const cabinetNames = new Set();
  if (media) {
    const ci = media.columns.findIndex((c) => c.name === 'Cabinet');
    if (ci >= 0) for (const r of media.rows) if (r[ci] && String(r[ci]).startsWith('#')) cabinetNames.add(String(r[ci]).slice(1));
  }
  for (const s of res.streams) {
    if (s.isTable) continue;
    const data = readStream(cfb, s.entry);
    s.data = data || new Uint8Array(0);
    s.hashes = hashes(s.data);
    s.magic = sniffMagic(s.data);
    if (s.name.startsWith('Binary.')) s.role = 'Binary table entry';
    else if (s.name.startsWith('Icon.')) s.role = 'Icon table entry';
    else if (cabinetNames.has(s.name)) s.role = 'embedded cabinet (Media table)';
    else if (/^\x05SummaryInformation$/.test(s.name)) s.role = 'summary information';
    else if (s.name.charCodeAt(0) === 0x05) s.role = 'property set';
    else if (s.data.length >= 4 && s.data[0] === 0x4D && s.data[1] === 0x53 && s.data[2] === 0x43 && s.data[3] === 0x46) s.role = 'cabinet';
    else s.role = 'stream';
  }
  for (const s of res.streams) delete s.entry;
  return res;
}

export const MSI_TRIAGE_TABLES = ['Property', 'CustomAction', 'InstallExecuteSequence', 'InstallUISequence', 'AdminExecuteSequence', 'Binary', 'File', 'Registry', 'Shortcut', 'Media', 'ServiceInstall', 'ServiceControl', 'IniFile', 'Environment', 'RemoveFile', 'MsiFileHash', 'Component', 'Directory', 'LaunchCondition', 'AppSearch', 'RegLocator'];
