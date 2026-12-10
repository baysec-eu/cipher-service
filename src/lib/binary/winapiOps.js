// WinAPI function and syscall number lookups (reports). Data and loader live in
// src/lib/winapi/ (lazy static packs, nothing leaves the browser); this module
// only holds the two catalogue operations.

import { loadSyscalls, loadExports, lookupFunction, formatPrototype, PACK_DATE, WIN32K_TABLE_BIT } from '../winapi/winapiData.js';
import { trimSet } from '../util/trimEnd.js';

function header(L, title) { L.push(title); L.push('='.repeat(60)); }
function sub(L, title) { L.push(''); L.push(title); L.push('-'.repeat(60)); }
const hexn = (n) => '0x' + n.toString(16).padStart(4, '0');
const pad = (s, n) => (s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length));

const MATCH_TEXT = {
  'without-AW-suffix': 'name without the A/W suffix',
  'with-W-suffix': 'name plus the W (Unicode) suffix',
  'with-A-suffix': 'name plus the A (ANSI) suffix',
  'nt-zw-twin': 'Nt/Zw twin of the requested name',
};

/** Parse "kernel32!CreateFileW, NtOpenProcess()" into [{ name, module }]. */
export function parseFunctionQuery(input) {
  const out = [];
  const seen = new Set();
  for (let tok of String(input || '').split(/[\s,;]+/)) {
    tok = trimSet(tok.replace(/\(.*$/, ''), '"\'`').trim();
    if (!tok) continue;
    let module = null;
    const bang = tok.lastIndexOf('!');
    if (bang > 0) { module = tok.slice(0, bang); tok = tok.slice(bang + 1); }
    if (!/^[A-Za-z_?@$][\w?@$]*$/.test(tok)) continue;
    const k = (module || '') + '!' + tok.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ name: tok, module });
  }
  return out;
}

function syscallLines(db, name) {
  const L = [];
  for (const table of ['ntoskrnl', 'win32k']) {
    for (const arch of ['x64', 'x86']) {
      const nums = db.numbers(arch, table, name);
      if (!nums.length) continue;
      L.push(`  ${arch} ${table} table:`);
      for (const { number, builds } of nums) {
        for (const r of db.ranges(arch, table, builds)) L.push(`    ${pad(`${hexn(number)} (${number})`, 16)}${r.label}`);
      }
      const all = db.buildsFor(arch, table);
      const have = new Set(nums.flatMap(n => n.builds));
      const missing = all.filter(b => !have.has(b));
      if (missing.length) L.push(`    ${pad('not recorded', 16)}${db.ranges(arch, table, missing).map(r => r.label).join('; ')}`);
    }
  }
  return L;
}

export async function winapiLookupReport(input) {
  const queries = parseFunctionQuery(input);
  if (!queries.length) return 'Error: enter one or more function names (separated by spaces, commas or new lines), optionally as module!Function.';
  let ex, sys;
  try { [ex, sys] = await Promise.all([loadExports(), loadSyscalls()]); } catch (e) { return `Error: ${e.message}`; }
  const L = [];
  header(L, 'WinAPI Function Lookup');
  L.push(`Data:              Baysec WinAPI dataset, ${PACK_DATE} (${ex.count} functions in ${ex.modules.length} modules)`);
  L.push(`Names queried:     ${queries.length}`);
  let found = 0;
  for (const q of queries) {
    let sigs;
    try { sigs = await lookupFunction(q.name, q.module); } catch (e) { return `Error: ${e.message}`; }
    sub(L, q.module ? `${q.module}!${q.name}` : q.name);
    if (!sigs.length) { L.push('Not found in the dataset (also tried the A/W variants and the Nt/Zw twin).'); continue; }
    found++;
    const resolved = [...new Set(sigs.map(s => s.name))];
    if (sigs[0].matchedAs !== 'exact') L.push(`No exact match; showing ${resolved.join(', ')} (${MATCH_TEXT[sigs[0].matchedAs] || sigs[0].matchedAs}).`);
    if (q.module && !ex.resolve(q.module)) L.push(`Module ${q.module} is not in the dataset; showing every module that exports the name.`);
    const byModule = new Map();
    for (const s of sigs) { if (!byModule.has(s.module)) byModule.set(s.module, []); byModule.get(s.module).push(s); }
    for (const [, list] of byModule) {
      const docs = [...new Set(list.map(s => (s.documented ? 'documented' : 'undocumented')))];
      L.push(`Module:            ${list[0].moduleName}`);
      L.push(`Status:            ${docs.join(' / ')}`);
      if (list.length > 1) L.push(`Signature variants: ${list.length} (different headers declare it differently)`);
      list.forEach((s, i) => {
        const tag = list.length > 1 ? `  [${i + 1}] ` : '  ';
        L.push(`${tag}${formatPrototype(s)}`);
        if (list.length > 1) L.push(`      ${s.documented ? 'documented' : 'undocumented'}${s.callconv ? ', calling convention ' + s.callconv : ''}`);
        else if (s.callconv) L.push(`  Calling convention: ${s.callconv}`);
        for (const p of s.params) {
          if (!p.type && !p.name) continue;
          L.push(`      ${pad(p.name || '(unnamed)', 30)}${p.type}${p.annotations.length ? '   ' + p.annotations.join(' ') : ''}`);
        }
        if (s.truncated) L.push('      Note: the source parameter list is cut short inside an annotation; parameters after the cut are missing.');
      });
    }
    // Syscall numbers: by the resolved name, else the Nt twin of a Zw name.
    const sysName = resolved.find(n => sys.numbers('x64', 'ntoskrnl', n).length || sys.numbers('x86', 'ntoskrnl', n).length
      || sys.numbers('x64', 'win32k', n).length || sys.numbers('x86', 'win32k', n).length);
    let lines = sysName ? syscallLines(sys, sysName) : [];
    let via = '';
    if (!lines.length) {
      for (const n of resolved) {
        if (/^Zw[A-Z]/.test(n)) {
          const twin = 'Nt' + n.slice(2);
          const tl = syscallLines(sys, twin);
          if (tl.length) { lines = tl; via = ` (via ${twin}; the Zw stub uses the same service number)`; break; }
        }
      }
    }
    if (lines.length) {
      L.push(`System call numbers${via}:`);
      L.push(...lines);
      if (lines.some(l => l.includes('win32k table'))) L.push(`  win32k numbers include the table bit ${hexn(WIN32K_TABLE_BIT)}.`);
    } else if (/^(Nt|Zw)[A-Z]/.test(resolved[0])) {
      L.push('System call numbers: none recorded for this name.');
    }
  }
  L.push('');
  L.push(`Found ${found} of ${queries.length}.`);
  return L.join('\n');
}

const ARCH_ALIASES = { x64: 'x64', amd64: 'x64', x86_64: 'x64', 'x86-64': 'x64', win64: 'x64', '64': 'x64', '64-bit': 'x64', x86: 'x86', i386: 'x86', i686: 'x86', ia32: 'x86', win32: 'x86', '32': 'x86', '32-bit': 'x86' };

/** Parse "0x36 x64 Windows 10" into { number, arch|null, filter }. */
export function parseSyscallQuery(input) {
  const toks = String(input || '').trim().split(/\s+/).filter(Boolean);
  if (!toks.length) return { error: 'enter a system call number (decimal or 0x hex), optionally followed by x64 or x86 and a build filter such as "Windows 10 22H2".' };
  const t0 = toks[0].replace(/[,;]$/, '');
  let number;
  if (/^0x[0-9a-f]+$/i.test(t0)) number = parseInt(t0.slice(2), 16);
  else if (/^[0-9a-f]+h$/i.test(t0)) number = parseInt(t0.slice(0, -1), 16);
  else if (/^\d+$/.test(t0)) number = parseInt(t0, 10);
  else return { error: `"${t0}" is not a number; use decimal (54) or hex (0x36).` };
  if (number > 0xffff) return { error: `${t0} is larger than any system call number (0xffff).` };
  let arch = null;
  const rest = [];
  for (const t of toks.slice(1)) {
    const a = ARCH_ALIASES[t.toLowerCase()];
    if (a && !arch) arch = a;
    else rest.push(t);
  }
  return { number, arch, filter: rest.join(' ') };
}

/** Build ids whose label matches every word of the filter ("Windows 10", "XP SP2", "8.1", "win10"). */
export function matchBuilds(builds, filter) {
  let f = String(filter || '').toLowerCase().trim();
  if (!f) return builds.map(b => b.id);
  f = f.replace(/\bwin(\d+)\b/g, 'windows $1').replace(/\bwin\b/g, 'windows').replace(/\bnt4\b/g, 'nt 4.0');
  const words = f.split(/\s+/).filter(Boolean);
  return builds.filter(b => {
    const lw = b.label.toLowerCase().split(/\s+/);
    return words.every(w => lw.some(x => x === w || x.startsWith(w + '.')));
  }).map(b => b.id);
}

export async function syscallLookupReport(input) {
  const q = parseSyscallQuery(input);
  if (q.error) return `Error: ${q.error}`;
  let db;
  try { db = await loadSyscalls(); } catch (e) { return `Error: ${e.message}`; }
  const wanted = new Set(matchBuilds(db.builds, q.filter));
  if (!wanted.size) return `Error: no build matches "${q.filter}". Builds in the data: ${db.builds.map(b => b.label).join(', ')}.`;
  const L = [];
  header(L, 'System Call Number Lookup');
  L.push(`Data:              Baysec WinAPI dataset, ${PACK_DATE} (${db.builds.length} Windows builds)`);
  L.push(`Number:            ${hexn(q.number)} (${q.number})`);
  L.push(`Architecture:      ${q.arch || 'x64 and x86'}`);
  L.push(`Build filter:      ${q.filter ? `"${q.filter}" (${wanted.size} builds)` : 'all builds'}`);
  let hits = 0;
  for (const table of ['ntoskrnl', 'win32k']) {
    let n = q.number;
    let note = '';
    if (table === 'ntoskrnl' && n >= WIN32K_TABLE_BIT) {
      for (const arch of q.arch ? [q.arch] : ['x64', 'x86']) {
        sub(L, `${arch} ntoskrnl table`);
        L.push(`${hexn(n)} has the win32k table bit ${hexn(WIN32K_TABLE_BIT)} set; not an ntoskrnl service number.`);
      }
      continue;
    }
    if (table === 'win32k' && n < WIN32K_TABLE_BIT) { n |= WIN32K_TABLE_BIT; note = ` (looked up as ${hexn(n)}: win32k numbers carry the table bit ${hexn(WIN32K_TABLE_BIT)})`; }
    for (const arch of q.arch ? [q.arch] : ['x64', 'x86']) {
      sub(L, `${arch} ${table} table, service ${hexn(n)} (${n})${note}`);
      const tableBuilds = db.buildsFor(arch, table).filter(b => wanted.has(b));
      if (!tableBuilds.length) { L.push('No builds of this table match the filter.'); continue; }
      const entries = db.names(arch, table, n)
        .map(e => ({ name: e.name, builds: e.builds.filter(b => wanted.has(b)) }))
        .filter(e => e.builds.length);
      const assigned = new Set();
      for (const e of entries) {
        hits++;
        e.builds.forEach(b => assigned.add(b));
        const rs = db.ranges(arch, table, e.builds);
        L.push(`${pad(e.name, 44)}${rs[0].label}`);
        for (const r of rs.slice(1)) L.push(`${pad('', 44)}${r.label}`);
      }
      const none = tableBuilds.filter(b => !assigned.has(b));
      if (!entries.length) L.push('No name recorded for this number in the matching builds.');
      if (none.length && entries.length) {
        const rs = db.ranges(arch, table, none);
        L.push(`${pad('(no name recorded)', 44)}${rs[0].label}`);
        for (const r of rs.slice(1)) L.push(`${pad('', 44)}${r.label}`);
      }
    }
  }
  L.push('');
  L.push('The win32k table is only partly covered by the data (graphics NtGdi services; no NtUser services), so a missing win32k name does not mean the number is unused.');
  L.push(hits ? `Names found: ${hits} (one line per name, build ranges in release order).` : 'No name found for this number in the selected builds.');
  return L.join('\n');
}

export const OPS = [
  { id: 'winapi_lookup', name: 'WinAPI Function Lookup', category: 'binary_analysis', func: winapiLookupReport, params: [] },
  { id: 'syscall_lookup', name: 'Syscall Number Lookup', category: 'binary_analysis', func: syscallLookupReport, params: [] },
];
