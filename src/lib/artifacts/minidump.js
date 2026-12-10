/**
 * Windows minidump (.dmp, "MDMP") parser (category 'forensic_artifacts').
 *
 * Reads the header and stream directory and decodes the streams that matter
 * in an investigation: system information, process (misc) information,
 * exception, modules (version, timestamps, CodeView PDB records), unloaded
 * modules, threads and thread names, memory ranges (32- and 64-bit lists),
 * memory region information (with executable-and-writable private regions
 * flagged), handles, comments and token information. Flags dumps of the LSASS
 * process (credential material). Every RVA and count is checked against the file.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { bytesToHex } from '../binary/binUtils.js';
import { readInput, headMatches, Report, REPORT_LIMITS, isEmptyInput, warningLines } from './input.js';


const STREAMS = {
  0: 'Unused', 3: 'ThreadList', 4: 'ModuleList', 5: 'MemoryList', 6: 'Exception', 7: 'SystemInfo', 8: 'ThreadExList', 9: 'Memory64List',
  10: 'CommentA', 11: 'CommentW', 12: 'HandleData', 13: 'FunctionTable', 14: 'UnloadedModuleList', 15: 'MiscInfo', 16: 'MemoryInfoList',
  17: 'ThreadInfoList', 18: 'HandleOperationList', 19: 'Token', 20: 'JavaScriptData', 21: 'SystemMemoryInfo', 22: 'ProcessVmCounters',
  23: 'IptTrace', 24: 'ThreadNames', 0x8000: 'ceStreamNull', 0xffff: 'LastReserved',
  0x43500001: 'CrashReporterInfo', 0x47670001: 'CrashReporterInfo', 0x47670002: 'AssertionInfo', 0x47670003: 'LinuxCpuInfo', 0x47670004: 'LinuxProcStatus', 0x47670005: 'LinuxLsbRelease', 0x47670006: 'LinuxCmdLine', 0x47670007: 'LinuxEnviron', 0x47670008: 'LinuxAuxv', 0x47670009: 'LinuxMaps', 0x4767000a: 'LinuxDsoDebug',
};
const ARCH = { 0: 'x86', 5: 'ARM', 6: 'IA64', 9: 'x64', 12: 'ARM64', 0x8001: 'ARM64', 0x8003: 'PPC64', 0xffff: 'unknown' };
const PLATFORM = { 0: 'Win32s', 1: 'Windows 9x', 2: 'Windows NT', 0x8101: 'macOS', 0x8102: 'iOS', 0x8201: 'Linux', 0x8202: 'Solaris', 0x8203: 'Android', 0x8205: 'Fuchsia' };
const PROTECT = { 0x01: 'NOACCESS', 0x02: 'READONLY', 0x04: 'READWRITE', 0x08: 'WRITECOPY', 0x10: 'EXECUTE', 0x20: 'EXECUTE_READ', 0x40: 'EXECUTE_READWRITE', 0x80: 'EXECUTE_WRITECOPY' };
const STATE = { 0x1000: 'COMMIT', 0x2000: 'RESERVE', 0x10000: 'FREE' };
const MTYPE = { 0x20000: 'PRIVATE', 0x40000: 'MAPPED', 0x1000000: 'IMAGE' };
const SIGNALS = { 1: 'SIGHUP', 2: 'SIGINT', 3: 'SIGQUIT', 4: 'SIGILL', 5: 'SIGTRAP', 6: 'SIGABRT', 7: 'SIGBUS', 8: 'SIGFPE', 9: 'SIGKILL', 10: 'SIGUSR1', 11: 'SIGSEGV', 13: 'SIGPIPE', 15: 'SIGTERM', 31: 'SIGSYS' };
const MAC_SIGNALS = { 4: 'SIGILL', 5: 'SIGTRAP', 6: 'SIGABRT', 8: 'SIGFPE', 10: 'SIGBUS', 11: 'SIGSEGV', 12: 'SIGSYS' };
const MAC_EXC = { 1: 'EXC_BAD_ACCESS', 2: 'EXC_BAD_INSTRUCTION', 3: 'EXC_ARITHMETIC', 4: 'EXC_EMULATION', 5: 'EXC_SOFTWARE', 6: 'EXC_BREAKPOINT', 10: 'EXC_CRASH', 11: 'EXC_RESOURCE', 12: 'EXC_GUARD' };
const EXC = { 0xc0000005: 'ACCESS_VIOLATION', 0x80000003: 'BREAKPOINT', 0xc0000094: 'INT_DIVIDE_BY_ZERO', 0xc00000fd: 'STACK_OVERFLOW', 0xc0000409: 'STACK_BUFFER_OVERRUN', 0xc000001d: 'ILLEGAL_INSTRUCTION', 0xe06d7363: 'C++ exception', 0xc0000374: 'HEAP_CORRUPTION', 0x80000004: 'SINGLE_STEP' };
const DUMP_FLAGS = [[0x1, 'WithDataSegs'], [0x2, 'WithFullMemory'], [0x4, 'WithHandleData'], [0x8, 'FilterMemory'], [0x10, 'ScanMemory'], [0x20, 'WithUnloadedModules'], [0x40, 'WithIndirectlyReferencedMemory'], [0x80, 'FilterModulePaths'], [0x100, 'WithProcessThreadData'], [0x200, 'WithPrivateReadWriteMemory'], [0x400, 'WithoutOptionalData'], [0x800, 'WithFullMemoryInfo'], [0x1000, 'WithThreadInfo'], [0x2000, 'WithCodeSegs'], [0x4000, 'WithoutAuxiliaryState'], [0x8000, 'WithFullAuxiliaryState'], [0x10000, 'WithPrivateWriteCopyMemory'], [0x20000, 'IgnoreInaccessibleMemory'], [0x40000, 'WithTokenInformation'], [0x80000, 'WithModuleHeaders'], [0x100000, 'FilterTriage'], [0x200000, 'WithAvxXStateContext'], [0x400000, 'WithIptTrace'], [0x800000, 'ScanInaccessiblePartialPages']];

function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
const hx = (v, w = 0) => '0x' + v.toString(16).padStart(w, '0');
function unixIso(t) { return t ? new Date(t * 1000).toISOString().replace('.000Z', 'Z') : null; }

/** MINIDUMP_STRING at rva: u32 byte length + UTF-16LE. */
// One decode per distinct string. A long string referenced again (many entries sharing one
// name) is printed in full once and then as a short prefix, so a small file cannot expand
// into a huge report.
const MD_STR_CACHE = new WeakMap();
const MD_REPEAT_PREFIX = 1024;
function mdString(b, rva, warn, what) {
  if (!rva) return '';
  let cache = MD_STR_CACHE.get(b);
  if (!cache) { cache = new Map(); MD_STR_CACHE.set(b, cache); }
  const hit = cache.get(rva);
  if (hit !== undefined) {
    return hit.length > MD_REPEAT_PREFIX ? `${hit.slice(0, MD_REPEAT_PREFIX)} (+${hit.length - MD_REPEAT_PREFIX} more characters, same string as above)` : hit;
  }
  const s = mdStringDecode(b, rva, warn, what);
  cache.set(rva, s);
  return s;
}
function mdStringDecode(b, rva, warn, what) {
  if (rva + 4 > b.length) { warn(`${what}: string RVA 0x${rva.toString(16)} is outside the file`); return '(unreadable)'; }
  const len = u32(b, rva);
  if (len > 1048576) { warn(`${what}: name of ${len} bytes at 0x${rva.toString(16)} is longer than the 1 MB limit - not decoded`); return '(not decoded)'; }
  if (rva + 4 + len > b.length) { warn(`${what}: string of ${len} bytes at 0x${rva.toString(16)} runs past the end of the file`); return '(unreadable)'; }
  // built in chunks: up to 1 MB of UTF-16 without a long chain of string concatenations
  const parts = [];
  for (let i = 0; i + 1 < len; i += 16384) { const n = Math.min(16384, len - i) >> 1; const a = new Array(n); for (let k = 0; k < n; k++) a[k] = u16(b, rva + 4 + i + 2 * k); parts.push(String.fromCharCode.apply(null, a)); }
  return parts.join('');
}

function fileVersion(b, o) {
  if (u32(b, o) !== 0xfeef04bd) return null;
  const ms = u32(b, o + 8), ls = u32(b, o + 12);
  return `${ms >>> 16}.${ms & 0xffff}.${ls >>> 16}.${ls & 0xffff}`;
}

function codeView(b, size, rva) {
  if (!size || rva + size > b.length || size < 4) return null;
  const sig = String.fromCharCode(b[rva], b[rva + 1], b[rva + 2], b[rva + 3]);
  if (sig === 'RSDS' && size >= 24) {
    const g = b.subarray(rva + 4, rva + 20);
    const guid = [3, 2, 1, 0].map((i) => g[i].toString(16).padStart(2, '0')).join('') + '-' + [5, 4].map((i) => g[i].toString(16).padStart(2, '0')).join('') + '-' + [7, 6].map((i) => g[i].toString(16).padStart(2, '0')).join('') + '-' + bytesToHex(g.subarray(8, 10)) + '-' + bytesToHex(g.subarray(10, 16));
    let pdb = ''; for (let i = rva + 24; i < rva + size && b[i]; i++) pdb += String.fromCharCode(b[i]);
    try { pdb = new TextDecoder('utf-8').decode(Uint8Array.from(pdb, (c) => c.charCodeAt(0))); } catch { /* keep latin1 */ }
    return { kind: 'PDB 7.0 (RSDS)', guid: guid.toUpperCase(), age: u32(b, rva + 20), pdb };
  }
  if (sig === 'NB10' && size >= 16) { let pdb = ''; for (let i = rva + 16; i < rva + size && b[i]; i++) pdb += String.fromCharCode(b[i]); return { kind: 'PDB 2.0 (NB10)', pdb, age: u32(b, rva + 12) }; }
  // Breakpad stores its signatures as little-endian 32-bit values: 'BpEL' appears as the bytes "LEpB"
  if (sig === 'LEpB' || sig === 'BpEL') return { kind: 'ELF build id', id: bytesToHex(b.subarray(rva + 4, rva + size)) };
  if (sig === 'MDLC' || sig === 'CLDM') return { kind: 'Mach-O UUID', id: bytesToHex(b.subarray(rva + 4, rva + Math.min(size, 20))) };
  return { kind: `CodeView "${printable(sig)}"`, id: bytesToHex(b.subarray(rva, rva + Math.min(size, 32))) };
}

export function parseMinidump(b) {
  const res = { ok: false, warnings: [], streams: [], findings: [] };
  const warn = (m) => { if (res.warnings.length < 1000) res.warnings.push(m); };
  if (b.length < 32) { res.error = 'File too small to be a minidump (32-byte header).'; return res; }
  const sig = String.fromCharCode(b[0], b[1], b[2], b[3]);
  if (sig !== 'MDMP') { res.error = sig === 'PAGE' ? 'This is a full kernel memory dump ("PAGEDU64"/"PAGEDUMP"), not a minidump.' : 'Not a minidump: signature "MDMP" not found at offset 0.'; return res; }
  const h = { version: u32(b, 4) & 0xffff, implementation: u32(b, 4) >>> 16, streamCount: u32(b, 8), dirRva: u32(b, 12), checksum: u32(b, 16), time: u32(b, 20), flags: u64(b, 24) };
  res.header = h;
  if (h.version !== 0xa793) warn(`unexpected minidump version 0x${h.version.toString(16)} (expected 0xa793)`);
  let n = h.streamCount;
  if (h.dirRva + n * 12 > b.length) { const cap = Math.max(0, Math.floor((b.length - h.dirRva) / 12)); warn(`stream directory declares ${n} streams, only ${cap} fit in the file`); n = cap; }
  let bogus = 0;
  for (let i = 0; i < n; i++) {
    const o = h.dirRva + i * 12;
    const s = { type: u32(b, o), size: u32(b, o + 4), rva: u32(b, o + 8) };
    s.name = STREAMS[s.type] || `0x${s.type.toString(16)}`;
    // an entry of an unknown type pointing outside the file is garbage; 16 in a row mean the stream count is corrupted
    if (!STREAMS[s.type] && s.type !== 0 && (s.rva >= b.length || s.rva + s.size > b.length)) {
      if (++bogus >= 16) { res.streams.splice(res.streams.length - 15); warn(`stream directory: entries from ${i - 15} on are unknown types pointing outside the file (16 in a row); the stream count of ${h.streamCount} is corrupted, reading stopped`); break; }
    } else bogus = 0;
    if (s.type !== 0 && s.rva + s.size > b.length) {
      warn(`stream ${s.name}: ${s.size} bytes at 0x${s.rva.toString(16)} run past the end of the file (truncated or corrupted size); only the ${Math.max(0, b.length - s.rva)} bytes present are read`);
      s.truncated = true; s.declaredSize = s.size; s.size = Math.max(0, b.length - s.rva);
    }
    res.streams.push(s);
  }
  if (res.streams.length && res.streams.every((s) => s.type === 0 && s.size === 0 && s.rva === 0)) {
    let nz = 0; for (let i = h.dirRva + n * 12; i < b.length; i++) if (b[i]) nz++;
    if (nz) warn(`all ${res.streams.length} stream directory entries are zero, yet ${nz} non-zero bytes follow the directory: the dump writer did not finish the directory (crash during dumping or an incomplete copy); stream contents cannot be located`);
  }
  const get = (t) => res.streams.find((s) => s.type === t && s.size && !s.truncated) || res.streams.find((s) => s.type === t && s.size);
  // system info
  let st = get(7);
  if (st && st.size >= 32) {
    const o = st.rva;
    res.system = { arch: u16(b, o), level: u16(b, o + 2), revision: u16(b, o + 4), cpus: b[o + 6], productType: b[o + 7], major: u32(b, o + 8), minor: u32(b, o + 12), build: u32(b, o + 16), platform: u32(b, o + 20), csd: mdString(b, u32(b, o + 24), warn, 'SystemInfo') };
  }
  // misc info
  st = get(15);
  if (st && st.size >= 24) {
    const o = st.rva, f = u32(b, o + 4);
    res.misc = { flags: f };
    if (f & 1) res.misc.pid = u32(b, o + 8);
    if (f & 2) Object.assign(res.misc, { created: unixIso(u32(b, o + 12)), userTime: u32(b, o + 16), kernelTime: u32(b, o + 20) });
  }
  // exception
  st = get(6);
  if (st && st.size >= 48) {
    const o = st.rva;
    const np = Math.min(u32(b, o + 32), 15);
    res.exception = { threadId: u32(b, o), code: u32(b, o + 8), flags: u32(b, o + 12), address: u64(b, o + 24), params: Array.from({ length: np }, (_, i) => u64(b, o + 40 + i * 8)) };
  }
  // modules
  const readModules = (stt, unloaded) => {
    const out = [];
    if (!stt) return out;
    let o = stt.rva, count, entry;
    if (unloaded) { const hs = u32(b, o); entry = u32(b, o + 4); count = u32(b, o + 8); o += hs || 12; if (entry < 24) { warn(`unloaded module entries are ${entry} bytes, expected 24`); return out; } }
    else { count = u32(b, o); entry = 108; o += 4; }
    const cap = Math.floor(Math.max(0, stt.rva + stt.size - o) / entry);
    if (count > cap) { warn(`${unloaded ? 'unloaded module' : 'module'} list declares ${count} entries, its stream holds ${cap}`); count = cap; }
    let bad = 0;
    for (let i = 0; i < count; i++) {
      const m = o + i * entry;
      const mod = { base: u64(b, m), size: u32(b, m + 8), checksum: u32(b, m + 12), time: u32(b, m + 16), name: mdString(b, u32(b, m + 20), warn, `module ${i}`) };
      if (!unloaded) { mod.version = fileVersion(b, m + 24); mod.cv = codeView(b, u32(b, m + 76), u32(b, m + 80)); }
      out.push(mod);
      // a corrupted count lists garbage: stop after 16 consecutive entries that cannot be modules
      const bogus = !mod.size || mod.name === '(unreadable)' || mod.name === '';
      bad = bogus ? bad + 1 : 0;
      if (bad >= 16) { out.length -= 16; warn(`${unloaded ? 'unloaded module' : 'module'} list: entries from ${i - 15} on have no size or no readable name (16 in a row); the count of ${count} is corrupted, listing stopped`); break; }
    }
    return out;
  };
  res.modules = readModules(get(4), false);
  res.unloaded = readModules(get(14), true);
  // threads
  res.threads = [];
  st = get(3);
  if (st) {
    let count = u32(b, st.rva);
    const cap = Math.floor(Math.max(0, st.size - 4) / 48);
    if (count > cap) { warn(`thread list declares ${count} threads, its stream holds ${cap}`); count = cap; }
    for (let i = 0; i < count; i++) { const o = st.rva + 4 + i * 48; res.threads.push({ id: u32(b, o), suspend: u32(b, o + 4), priorityClass: u32(b, o + 8), priority: u32(b, o + 12), teb: u64(b, o + 16), stackStart: u64(b, o + 24), stackSize: u32(b, o + 32) }); }
  }
  st = get(24);
  if (st) {
    let count = u32(b, st.rva);
    const cap = Math.floor(Math.max(0, st.size - 4) / 12);
    if (count > cap) { warn(`thread names declare ${count} entries, the stream holds ${cap}`); count = cap; }
    for (let i = 0; i < count; i++) { const o = st.rva + 4 + i * 12; const id = u32(b, o); const t = res.threads.find((x) => x.id === id); const nm = mdString(b, Number(u64(b, o + 4)), warn, `thread ${id} name`); if (t) t.name = nm; else res.threads.push({ id, name: nm }); }
  }
  // memory ranges
  res.memory = [];
  st = get(5);
  if (st) {
    let count = u32(b, st.rva); const cap = Math.floor(Math.max(0, st.size - 4) / 16);
    if (count > cap) { warn(`memory list declares ${count} ranges, the stream holds ${cap}`); count = cap; }
    for (let i = 0; i < count; i++) { const o = st.rva + 4 + i * 16; res.memory.push({ start: u64(b, o), size: u32(b, o + 8), rva: u32(b, o + 12) }); }
  }
  st = get(9);
  if (st) {
    const o = st.rva; let count = Number(u64(b, o)); let rva = Number(u64(b, o + 8));
    const cap = Math.floor(Math.max(0, st.size - 16) / 16);
    if (count > cap) { warn(`64-bit memory list declares ${count} ranges, the stream holds ${cap}`); count = cap; }
    for (let i = 0; i < count; i++) { const d = o + 16 + i * 16; const size = Number(u64(b, d + 8)); res.memory.push({ start: u64(b, d), size, rva, full: true }); rva += size; }
    const last = res.memory[res.memory.length - 1];
    if (last && last.rva + last.size > b.length) warn(`memory data runs to 0x${(last.rva + last.size).toString(16)}, past the end of the file (${b.length} bytes): dump truncated`);
  }
  // memory region info
  res.regions = [];
  st = get(16);
  if (st) {
    const hs = u32(b, st.rva), es = u32(b, st.rva + 4); let count = Number(u64(b, st.rva + 8));
    if (es < 48) warn(`memory info entries are ${es} bytes, expected 48`);
    else {
      const cap = Math.floor(Math.max(0, st.size - hs) / es);
      if (count > cap) { warn(`memory info list declares ${count} regions, the stream holds ${cap}`); count = cap; }
      for (let i = 0; i < count; i++) { const o = st.rva + hs + i * es; res.regions.push({ base: u64(b, o), allocBase: u64(b, o + 8), allocProtect: u32(b, o + 16), size: u64(b, o + 24), state: u32(b, o + 32), protect: u32(b, o + 36), type: u32(b, o + 40) }); }
    }
  }
  // handles
  res.handles = [];
  st = get(12);
  if (st) {
    const hs = u32(b, st.rva), ds = u32(b, st.rva + 4); let count = u32(b, st.rva + 8);
    if (ds < 32) warn(`handle descriptors are ${ds} bytes, expected 32 or 40`);
    else {
      const cap = Math.floor(Math.max(0, st.size - hs) / ds);
      if (count > cap) { warn(`handle data declares ${count} handles, the stream holds ${cap}`); count = cap; }
      for (let i = 0; i < count; i++) { const o = st.rva + hs + i * ds; res.handles.push({ handle: u64(b, o), type: mdString(b, u32(b, o + 8), warn, 'handle type'), object: mdString(b, u32(b, o + 12), warn, 'handle name'), access: u32(b, o + 20), count: u32(b, o + 24) }); }
    }
  }
  // comments
  st = get(11); if (st) { let s = ''; for (let i = 0; i + 1 < st.size; i += 2) { const c = u16(b, st.rva + i); if (!c) break; s += String.fromCharCode(c); } res.comment = s; }
  st = get(10); if (st) { let s = ''; for (let i = 0; i < st.size && b[st.rva + i]; i++) s += String.fromCharCode(b[st.rva + i]); res.commentA = s; }
  // findings
  const main = res.modules[0];
  res.processImage = main ? main.name : null;
  const base = (p) => String(p || '').split(/[\\/]/).pop().toLowerCase();
  if (base(res.processImage) === 'lsass.exe' || res.modules.some((m) => base(m.name) === 'lsasrv.dll')) res.findings.push('memory of the LSASS process (lsass.exe / lsasrv.dll present): this dump can contain credential material (password hashes, Kerberos tickets); a dump of LSASS outside a crash is a credential-theft indicator');
  const rwx = res.regions.filter((r) => r.state === 0x1000 && (r.protect & 0xff) === 0x40 && r.type === 0x20000);
  if (rwx.length) res.findings.push(`${rwx.length} committed private region(s) that are executable and writable (EXECUTE_READWRITE): common for injected code or unpacked payloads, also used by JIT compilers`);
  const fullMem = (h.flags & 2n) !== 0n || res.memory.some((m) => m.full);
  res.fullMemory = fullMem;
  res.ok = true;
  return res;
}

function protName(p) { const base = PROTECT[p & 0xff] || hx(p); const mods = []; if (p & 0x100) mods.push('GUARD'); if (p & 0x200) mods.push('NOCACHE'); if (p & 0x400) mods.push('WRITECOMBINE'); return [base, ...mods].join('+'); }

export function minidumpParse(input) {
  if (isEmptyInput(input)) return 'Error: no input bytes supplied.';
  if (!headMatches(input, (h) => h.length >= 4 && (String.fromCharCode(h[0], h[1], h[2], h[3]) === 'MDMP' || String.fromCharCode(h[0], h[1], h[2], h[3]) === 'PAGE'), 8)) return 'Error: Not a minidump: signature "MDMP" not found at offset 0.';
  let b; try { b = readInput(input, (h) => h.length >= 4 && (h[0] === 0x4d && h[1] === 0x44 && h[2] === 0x4d && h[3] === 0x50)); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!b || !b.length) return 'Error: no input bytes supplied.';
  const res = parseMinidump(b);
  if (res.error) return 'Error: ' + res.error;
  const h = res.header;
  const L = [];
  title(L, 'Minidump');
  kv(L, 'File size', fmtSize(b.length));
  section(L, 'Header');
  kv(L, '  Created', unixIso(h.time) || '(not set)');
  kv(L, '  Dump type', hx(Number(h.flags)) + ' ' + DUMP_FLAGS.filter(([m]) => BigInt(m) & h.flags).map(([, n]) => n).join(', '));
  kv(L, '  Memory', res.fullMemory ? 'full process memory (Memory64List)' : `${res.memory.length} captured range(s)`);
  kv(L, '  Streams', res.streams.slice(0, 30).map((s) => s.name + (s.truncated ? ' (truncated)' : '')).join(', ') + (res.streams.length > 30 ? `, ... (${res.streams.length} in all)` : ''));
  if (res.findings.length) { section(L, 'Findings'); for (const f of res.findings) L.push('  - ' + f); }
  if (res.system) {
    const s = res.system;
    section(L, 'System');
    kv(L, '  Architecture', `${ARCH[s.arch] || s.arch}, ${s.cpus} processor(s)`);
    const pname = PLATFORM[s.platform] || 'platform ' + s.platform;
    kv(L, '  Operating system', `${s.csd && s.csd.startsWith(pname) && !(s.major || s.minor || s.build) ? '' : pname}${s.major || s.minor || s.build ? ` ${s.major}.${s.minor} build ${s.build}` : ''}${s.csd ? (s.csd.startsWith(pname) && !(s.major || s.minor || s.build) ? '' : ' ') + printable(s.csd) : ''}${s.productType === 1 ? ' (workstation)' : s.productType === 2 ? ' (domain controller)' : s.productType === 3 ? ' (server)' : ''}`);
  }
  section(L, 'Process');
  kv(L, '  Image', printable(res.processImage) || '(no module list)');
  if (res.misc) { if (res.misc.pid !== undefined) kv(L, '  Process id', String(res.misc.pid)); if (res.misc.created) kv(L, '  Process created', res.misc.created); if (res.misc.userTime !== undefined) kv(L, '  CPU time', `user ${res.misc.userTime} s, kernel ${res.misc.kernelTime} s`); }
  if (res.comment || res.commentA) kv(L, '  Comment', printable(res.comment || res.commentA));
  if (res.exception) {
    const e = res.exception;
    section(L, 'Exception');
    const plat = res.system ? res.system.platform : 2;
    const ename = plat === 0x8201 || plat === 0x8203 ? SIGNALS[e.code] : plat === 0x8101 || plat === 0x8102 ? (MAC_EXC[e.code] || MAC_SIGNALS[e.code]) : EXC[e.code];
    kv(L, '  Code', `${hx(e.code, 8)}${ename ? ' ' + ename : ''}${plat === 0x8201 || plat === 0x8203 ? ' (signal number)' : ''}`);
    kv(L, '  Address', hx(e.address));
    kv(L, '  Thread', String(e.threadId));
    if (e.code === 0xc0000005 && e.params.length >= 2) kv(L, '  Access', `${['read', 'write', , , , , , , 'execute (DEP)'][Number(e.params[0])] || 'type ' + e.params[0]} at ${hx(e.params[1])}`);
    else if (e.params.length) kv(L, '  Parameters', e.params.map((p) => hx(p)).join(', '));
  }
  section(L, `Modules (${res.modules.length})`);
  for (const m of res.modules) {
    L.push(`  ${hx(m.base, 16)}  ${String(m.size).padStart(9)}  ${printable(m.name)}`);
    const det = [];
    if (m.version) det.push('version ' + m.version);
    if (m.time) det.push('linked ' + unixIso(m.time));
    if (m.cv) det.push(m.cv.kind + (m.cv.pdb ? ' ' + printable(m.cv.pdb) : '') + (m.cv.guid ? ` {${m.cv.guid}} age ${m.cv.age}` : '') + (m.cv.id ? ' ' + m.cv.id : ''));
    if (det.length) L.push('      ' + det.join('; '));
  }
  if (res.unloaded.length) { section(L, `Unloaded modules (${res.unloaded.length})`); for (const m of res.unloaded) L.push(`  ${hx(m.base, 16)}  ${String(m.size).padStart(9)}  ${printable(m.name)}${m.time ? '  linked ' + unixIso(m.time) : ''}`); }
  section(L, `Threads (${res.threads.length})`);
  for (const t of res.threads) L.push(`  ${String(t.id).padStart(6)}` + (t.teb !== undefined ? `  TEB ${hx(t.teb)}  stack ${hx(t.stackStart)} (${t.stackSize} bytes)  suspend ${t.suspend}  priority ${t.priority}` : '') + (t.name ? `  "${printable(t.name)}"` : ''));
  if (res.regions.length) {
    section(L, `Memory regions (${res.regions.length})`);
    for (const r of res.regions) {
      const flag = r.state === 0x1000 && (r.protect & 0xff) === 0x40 && r.type === 0x20000 ? '  <- private EXECUTE_READWRITE' : '';
      L.push(`  ${hx(r.base, 16)}  ${String(r.size).padStart(12)}  ${(STATE[r.state] || hx(r.state)).padEnd(7)} ${(MTYPE[r.type] || (r.type ? hx(r.type) : '-')).padEnd(8)} ${r.state === 0x10000 ? '' : protName(r.protect)}${flag}`);
    }
  }
  if (res.memory.length) { section(L, `Captured memory ranges (${res.memory.length})`); for (const m of res.memory) L.push(`  ${hx(m.start, 16)}  ${m.size} bytes at file offset ${hx(m.rva)}`); }
  if (res.handles.length) { section(L, `Handles (${res.handles.length})`); for (const x of res.handles) L.push(`  ${hx(x.handle)}  ${printable(x.type).padEnd(14)} ${printable(x.object)}  access ${hx(x.access)}`); }
  const other = res.streams.filter((s) => ![0, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 24].includes(s.type));
  if (other.length) {
    section(L, 'Other streams (not decoded)');
    for (const s of other.slice(0, 20)) L.push(`  ${s.name}: ${s.size} bytes at ${hx(s.rva)}`);
    if (other.length > 20) L.push(`  ... and ${other.length - 20} more stream(s)`);
  }
  L.push(...warningLines(res.warnings, printable));
  const R = new Report();
  for (const line of L) if (!R.push(line)) break;
  return R.toString() + (R.full ? `\n\nOutput stopped: the report reached the ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB limit.` : '');

}

export const OPS = guardOps([
  { id: 'minidump_parse', name: 'Minidump Parse', category: 'forensic_artifacts', func: minidumpParse, params: [] },
]);
export const PARAMS = {};
