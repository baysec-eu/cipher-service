// Direct system call sites in a Windows PE (x86 / x64), static.
//
// A normal program reaches the kernel through ntdll.dll / win32u.dll. Code that
// carries its own system call instruction, with the service number loaded just
// before it, does not go through those modules. This scan lists every such
// site, reads the service number from the code and resolves it to function
// names per Windows build with the syscall tables of the WinAPI data pack.
//
// What is reported:
//   syscall            0F 05                   (x64, and 32-bit code after a mode switch)
//   sysenter           0F 34                   (x86)
//   int 0x2e           CD 2E                   (x86 / x64 legacy gate)
//   call fs:[0xc0]     64 FF 15 C0 00 00 00    (32-bit code under WoW64)
//   0x7ffe0300         BA 00 03 FE 7F          (x86: mov edx, SystemCall pointer)
//   stub without the instruction: mov r10, rcx ; mov eax, N ; jmp ...
//                                              (x64: the instruction is reached elsewhere)
//
// A byte pattern alone is not a site: the bytes also occur inside immediates
// and data. Each candidate is confirmed by decoding from the start of the
// containing function (image tables) or, without one, from 16 different
// offsets before it; it counts only when the decoding lands exactly on it.
//
// scanDirectSyscalls(bytes, { syscalls?, maxSites? }) -> Promise<{
//   applicable, reason?, arch, sites: [...], indirect: [...], summary, systemModule,
//   detected, finding, findings, warnings }>

import { imageContext } from '../disasm/integration.js';
import { disassemble } from '../disasm/disassemble.js';
import { loadSyscalls, WIN32K_TABLE_BIT } from '../winapi/winapiData.js';

export const ATTACK_ID = 'T1106';
export const FINDING_TEXT = 'Direct system calls - kernel services invoked without ntdll.dll';
const MAX_SITES = 5000;
const FN_LOOKBACK = 8192;   // decode from the function start when it is this close
const WINDOW = 64;          // otherwise vote over starts in this many bytes before the site
const VOTES = 16;
const BACK_INSNS = 24;      // how far back the service number is searched
const MAX_NUMBER = 0x3000;  // service numbers are below this (table bit 0x1000 included)

const hex = (n) => '0x' + Number(n).toString(16);

const PATTERNS = [
  { id: 'syscall', label: 'syscall', bytes: [0x0f, 0x05], modes: ['64', '32'] },
  { id: 'sysenter', label: 'sysenter', bytes: [0x0f, 0x34], modes: ['32'] },
  { id: 'int2e', label: 'int 0x2e', bytes: [0xcd, 0x2e], modes: ['64', '32'] },
  { id: 'wow64', label: 'call fs:[0xc0]', bytes: [0x64, 0xff, 0x15, 0xc0, 0x00, 0x00, 0x00], modes: ['32'] },
  { id: 'kuser', label: 'mov edx, 0x7ffe0300', bytes: [0xba, 0x00, 0x03, 0xfe, 0x7f], modes: ['32'] },
];
const STUB64 = [0x4c, 0x8b, 0xd1, 0xb8]; // mov r10, rcx ; mov eax, imm32

function findAll(buf, pat, out, cap) {
  const n = buf.length - pat.length;
  const b0 = pat[0];
  for (let i = 0; i <= n; i++) {
    if (buf[i] !== b0) continue;
    let k = 1;
    while (k < pat.length && buf[i + k] === pat[k]) k++;
    if (k === pat.length) { out.push(i); if (out.length >= cap) return true; }
  }
  return false;
}

// greatest function start <= va (sorted array of { address, name, source })
function containing(fns, va) {
  let lo = 0, hi = fns.length - 1, best = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (fns[mid].address <= va) { best = fns[mid]; lo = mid + 1; } else hi = mid - 1;
  }
  return best;
}

const READ_ONLY = /^(cmp|test|push|bt|jmp|call|j[a-z]+|nop|ret|leave|lock|wait)$/;
const ACC = /^(rax|eax|ax|al|ah)\b/;
const parseImm = (s) => {
  const m = /^(-?)(0x[0-9a-f]+|\d+)$/i.exec(String(s).trim());
  if (!m) return null;
  const v = Number(m[2]);
  return m[1] ? -v : v;
};

/**
 * The value loaded into EAX before instruction index `at`.
 * -> { number } | { runtime: 'mov eax, dword ptr [...]' } | { unknown: true }
 */
export function serviceNumber(ins, at) {
  for (let i = at - 1, seen = 0; i >= 0 && seen < BACK_INSNS; i--, seen++) {
    const x = ins[i];
    if (x.bad) break;
    const mn = String(x.mnemonic || '').toLowerCase();
    const op = String(x.opStr || '').toLowerCase();
    // ntdll layout: test ... ; jne L ; syscall ; ret ; L: int 0x2e - the second gate shares the number
    if (x.isRet && i > 0 && /^(syscall|sysenter)$/.test(String(ins[i - 1].mnemonic).toLowerCase())) { i--; continue; }
    if (x.isRet || mn === 'jmp' || mn === 'int3') break;       // not reached from above
    if (x.isCall) return { runtime: `return value of ${mn} ${op}`.trim() };
    const text = `${mn} ${op}`.trim();
    if (mn === 'pop' && ACC.test(op)) {
      // push imm ; pop rax
      const p = ins[i - 1];
      if (p && String(p.mnemonic).toLowerCase() === 'push') { const v = parseImm(p.opStr); if (v !== null && v >= 0) return { number: v, from: `push ${p.opStr} ; ${text}` }; }
      return { runtime: text };
    }
    if (READ_ONLY.test(mn) || !ACC.test(op)) continue;
    const parts = op.split(',').map((s) => s.trim());
    if (mn === 'xor' && parts.length === 2 && parts[0] === parts[1]) return { number: 0, from: text };
    if ((mn === 'mov' || mn === 'movabs') && parts.length === 2 && /^(rax|eax)$/.test(parts[0])) {
      const v = parseImm(parts[1]);
      if (v !== null && v >= 0) return { number: v, from: text };
    }
    return { runtime: text };
  }
  return { unknown: true };
}

function sectionOf(execs, bytes, off) {
  for (const s of execs) {
    const start = s.bytes.byteOffset - bytes.byteOffset;
    if (off >= start && off < start + s.bytes.length) return { sec: s, start };
  }
  return null;
}

async function decodeAt(sec, from, to, arch) {
  // `from`, `to`: indexes into the section; returns annotated instructions
  const r = await disassemble(sec.bytes.subarray(from, to), { arch: arch.arch, mode: arch.mode, base: sec.va + from, heuristics: false });
  return r && r.ok ? r.instructions : null;
}

/**
 * Decode so that an instruction starts exactly at section index `idx`.
 * -> { ins, at, how: 'function' | 'window' } | null
 */
async function confirm(sec, idx, len, fn, arch) {
  const va = sec.va + idx;
  const end = Math.min(sec.bytes.length, idx + len + 32);
  if (fn && fn.address >= sec.va && va - fn.address <= FN_LOOKBACK) {
    const ins = await decodeAt(sec, fn.address - sec.va, end, arch);
    if (ins) {
      const at = ins.findIndex((x) => x.address === va);
      if (at >= 0 && !ins[at].bad) return { ins, at, how: 'function' };
    }
  }
  const lo = Math.max(0, idx - WINDOW);
  let hit = 0, tried = 0, best = null;
  for (let s = lo; s < Math.min(lo + VOTES, idx); s++) {
    tried++;
    const ins = await decodeAt(sec, s, end, arch);
    if (!ins) continue;
    const at = ins.findIndex((x) => x.address === va);
    if (at >= 0 && !ins[at].bad) { hit++; if (!best || at > best.at) best = { ins, at, how: 'window' }; }
  }
  if (tried === 0) { // the site is at the very start of the section
    const ins = await decodeAt(sec, idx, end, arch);
    return ins && ins.length && !ins[0].bad ? { ins, at: 0, how: 'window' } : null;
  }
  return best && hit * 4 >= tried * 3 ? best : null;
}

function resolveNames(db, tableArch, number) {
  if (!db || number == null || number < 0 || number >= MAX_NUMBER) return { table: null, names: [] };
  const table = number & WIN32K_TABLE_BIT ? 'win32k' : 'ntoskrnl';
  const list = db.names(tableArch, table, number).map((e) => ({
    name: e.name,
    builds: db.ranges(tableArch, table, e.builds).map((r) => r.label).join(', '),
    buildCount: e.builds.length,
  }));
  list.sort((a, b) => b.buildCount - a.buildCount);
  return { table, names: list };
}

export async function scanDirectSyscalls(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array)) bytes = Uint8Array.from(bytes || []);
  const warnings = [];
  const empty = (reason) => ({ applicable: false, reason, detected: false, sites: [], indirect: [], alternatives: [], summary: { total: 0, resolved: 0, runtimeNumber: 0, functions: [] }, findings: [], warnings });
  const ctx = imageContext(bytes);
  if (!ctx.ok) return empty((ctx.warnings || []).join(' ') || 'Not a PE image.');
  if (ctx.format !== 'pe') return empty('Only Windows PE images are scanned.');
  if (ctx.archSel.arch !== 'x86') return empty('Only x86 and x64 code is scanned (the syscall tables cover these two).');
  const mode = ctx.archSel.mode; // '64' | '32'
  const cap = Number(options.maxSites || MAX_SITES);

  let db = options.syscalls || null;
  if (!db) { try { db = await loadSyscalls(); } catch (e) { warnings.push(`Syscall tables could not be loaded: ${e && e.message ? e.message : e}. Numbers are listed without names.`); } }

  const fns = ctx.functions.filter((f) => f.source !== 'section').map((f) => ({ address: f.address, name: f.name || ctx.symbols.get(f.address) || null, source: f.source }));
  fns.sort((a, b) => a.address - b.address);

  const sites = [];
  const siteVas = new Set();
  let truncated = false, rejected = 0;
  for (const sec of ctx.execs) {
    const secOff = sec.bytes.byteOffset - bytes.byteOffset;
    for (const pat of PATTERNS) {
      if (!pat.modes.includes(mode)) continue;
      const cands = [];
      if (findAll(sec.bytes, pat.bytes, cands, cap)) truncated = true;
      for (const idx of cands) {
        if (sites.length >= cap) { truncated = true; break; }
        const va = sec.va + idx;
        const fn = containing(fns, va);
        const c = await confirm(sec, idx, pat.bytes.length, fn, ctx.archSel);
        if (!c) { rejected++; continue; }
        const num = serviceNumber(c.ins, c.at);
        // 32-bit code: `syscall` and `call fs:[0xc0]` enter the 64-bit kernel (WoW64), the number is the x64 one in the low 16 bits
        const tableArch = mode === '64' || pat.id === 'syscall' || pat.id === 'wow64' ? 'x64' : 'x86';
        let number = typeof num.number === 'number' ? num.number : null;
        const raw = number;
        if (number !== null && mode === '32' && tableArch === 'x64') number &= 0xffff;
        const inRange = number !== null && number < MAX_NUMBER;
        const res = inRange ? resolveNames(db, tableArch, number) : { table: null, names: [] };
        siteVas.add(va);
        sites.push({
          offset: secOff + idx,
          address: va,
          section: sec.name,
          instruction: pat.label,
          kind: pat.id,
          number: inRange ? number : null,
          numberHex: inRange ? hex(number) : '',
          rawNumber: raw !== null && raw !== number ? hex(raw) : undefined,
          numberFrom: num.from || num.runtime || (number !== null && !inRange ? `${hex(raw)} is not a service number` : ''),
          numberKind: inRange ? 'constant' : num.runtime ? 'run time' : 'not found',
          table: res.table ? `${tableArch} ${res.table}` : '',
          names: res.names,
          resolvesTo: res.names.map((n) => n.name).join(', '),
          function: fn && va - fn.address <= 0x100000 ? (fn.name || hex(fn.address)) : '',
          functionAddress: fn ? fn.address : null,
          confirmedBy: c.how,
          // without a constant number and without a function table behind the decoding, the bytes may be data
          confidence: inRange || (c.how === 'function' && !!num.runtime) ? 'high' : 'low',
        });
      }
    }
  }

  // x64 stubs that load the number and then jump to the instruction somewhere else
  const indirect = [];
  if (mode === '64') {
    for (const sec of ctx.execs) {
      const secOff = sec.bytes.byteOffset - bytes.byteOffset;
      const cands = [];
      findAll(sec.bytes, STUB64, cands, cap);
      for (const idx of cands) {
        if (idx + 8 > sec.bytes.length) continue;
        const b = sec.bytes;
        const number = (b[idx + 4] | (b[idx + 5] << 8) | (b[idx + 6] << 16) | (b[idx + 7] << 24)) >>> 0;
        if (number >= MAX_NUMBER) continue;
        const ins = await decodeAt(sec, idx, Math.min(b.length, idx + 64), ctx.archSel);
        if (!ins || ins.length < 3) continue;
        let via = null, direct = false;
        for (let i = 2; i < Math.min(ins.length, 10); i++) {
          const x = ins[i];
          if (x.bad) break;
          if (siteVas.has(x.address)) { direct = true; break; }
          const mn = String(x.mnemonic).toLowerCase();
          if (mn === 'jmp') { via = `jmp ${x.opStr}`.trim(); break; }
          if (x.isRet || x.isCall) break;
        }
        if (direct || !via) continue;
        const va = sec.va + idx;
        const fn = containing(fns, va);
        const res = resolveNames(db, 'x64', number);
        indirect.push({
          offset: secOff + idx, address: va, section: sec.name, number, numberHex: hex(number), via,
          table: res.table ? `x64 ${res.table}` : '', names: res.names, resolvesTo: res.names.map((n) => n.name).join(', '),
          function: fn && va - fn.address <= 0x100000 ? (fn.name || hex(fn.address)) : '',
        });
      }
    }
  }
  sites.sort((a, b) => a.address - b.address);
  indirect.sort((a, b) => a.address - b.address);
  if (truncated) warnings.push(`More than ${cap} candidate sites: the list is cut at ${cap}.`);

  // ntdll.dll / win32u.dll and their copies consist of these stubs: there every site sits in an exported Nt*/Zw* function
  const strong = sites.filter((s) => s.confidence === 'high');
  const inNt = strong.filter((s) => /^(Nt|Zw|NtUser|NtGdi)[A-Z]/.test(s.function)).length;
  const systemModule = strong.length >= 20 && inNt * 2 >= strong.length;
  // One name per row: the stub's own export name when the table knows it, otherwise the name with the most builds.
  // The names the same number has on other builds go to `alternatives`.
  const altSeen = new Set();
  const alternatives = [];
  for (const s of [...sites, ...indirect]) {
    const fnName = String(s.function || '').toLowerCase();
    const own = fnName ? s.names.find((n) => n.name.toLowerCase() === fnName || (/^(nt|zw)/.test(fnName) && n.name.slice(2).toLowerCase() === fnName.slice(2))) : null;
    const first = own || s.names[0] || null;
    s.name = first ? first.name : '';
    s.builds = first ? first.builds : '';
    s.resolvesTo = [first, ...s.names.filter((n) => n !== first)].filter(Boolean).map((n) => n.name).join(', ');
    for (const n of s.names) {
      if (n === first) continue;
      const key = `${s.table}/${s.number}/${n.name}`;
      if (altSeen.has(key)) continue;
      altSeen.add(key);
      alternatives.push({ numberHex: s.numberHex, number: s.number, table: s.table, name: n.name, builds: n.builds });
    }
  }
  alternatives.sort((a, b) => a.number - b.number || b.builds.length - a.builds.length);

  const all = [...strong, ...indirect];
  const fnSet = new Map();
  for (const s of all) for (const n of s.names) fnSet.set(n.name, (fnSet.get(n.name) || 0) + 1);
  const summary = {
    total: sites.length,
    indirect: indirect.length,
    resolved: sites.filter((s) => s.names.length).length,
    constantNumber: sites.filter((s) => s.numberKind === 'constant').length,
    runtimeNumber: strong.filter((s) => s.numberKind !== 'constant').length,
    lowConfidence: sites.length - strong.length,
    rejectedCandidates: rejected,
    functions: [...fnSet.keys()].sort(),
  };
  const detected = all.length > 0;
  const findings = [];
  let verdict = '';
  if (detected) {
    const parts = [];
    if (strong.length) parts.push(`${strong.length} system call instruction${strong.length === 1 ? '' : 's'} in the file's own code`);
    if (indirect.length) parts.push(`${indirect.length} stub${indirect.length === 1 ? '' : 's'} that load${indirect.length === 1 ? 's' : ''} a service number and jump${indirect.length === 1 ? 's' : ''} to the instruction elsewhere`);
    const firstNames = [...new Set(all.map((s) => s.name).filter(Boolean))];
    verdict = parts.join(', ') + (firstNames.length ? `: ${firstNames.slice(0, 8).join(', ')}${firstNames.length > 8 ? ` and ${firstNames.length - 8} more` : ''}.` : '.');
    if (summary.runtimeNumber) verdict += ` ${summary.runtimeNumber} site${summary.runtimeNumber === 1 ? ' takes' : 's take'} the service number at run time.`;
    if (systemModule) {
      verdict = `System call stub module (ntdll.dll / win32u.dll layout): ${strong.length} stubs in exported Nt/Zw functions.`;
      findings.push({ severity: 'info', title: 'System call stub module', detail: verdict });
    } else {
      findings.push({ severity: all.length >= 2 || summary.runtimeNumber ? 'high' : 'medium', title: FINDING_TEXT, detail: verdict, attack: ATTACK_ID });
    }
  }
  return {
    applicable: true, arch: mode === '64' ? 'x64' : 'x86', detected, systemModule, verdict,
    finding: detected && !systemModule ? { text: FINDING_TEXT, attack: ATTACK_ID, severity: findings[0].severity } : null,
    sites, indirect, alternatives, summary, findings, tablesDate: db ? db.date : null, warnings,
  };
}

// ---- text report (catalogue operation) -----------------------------------

function inputBytes(input) {
  if (input instanceof Uint8Array) return input;
  const s = String(input || '').trim();
  const m = /^data:[^,]*;base64,(.*)$/s.exec(s);
  const b64 = m ? m[1] : (/^[A-Za-z0-9+/=\s]+$/.test(s) && !/^[0-9a-fA-F\s]+$/.test(s) ? s : null);
  if (b64 !== null) {
    const bin = atob(b64.replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const h = s.replace(/0x|\\x|[\s,:]/g, '');
  if (!/^([0-9a-fA-F]{2})+$/.test(h)) throw new Error('input is not a file, Base64 or hex.');
  return Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
}

export function formatSyscallScan(r) {
  const L = [];
  L.push('Direct system calls');
  L.push('='.repeat(60));
  if (!r.applicable) { L.push(r.reason || 'Not applicable.'); return L.join('\n'); }
  if (!r.detected) { L.push(`No system call instructions in the code sections (${r.arch}).`); if (r.sites.length) L.push(`${r.sites.length} low-confidence byte match${r.sites.length === 1 ? '' : 'es'} without a service number (likely data): ${r.sites.slice(0, 8).map((s) => hex(s.address)).join(', ')}${r.sites.length > 8 ? ' ...' : ''}`); for (const w of r.warnings) L.push(`Note: ${w}`); return L.join('\n'); }
  L.push(r.verdict);
  const row = (s, extra) => {
    L.push(`${hex(s.address).padEnd(14)} ${String(extra).padEnd(20)} ${(s.numberHex || '-').padEnd(8)} ${s.function ? `in ${s.function}` : ''}${s.confidence === 'low' ? '  (low confidence)' : ''}`.trimEnd());
    if (s.numberFrom && !s.numberHex) L.push(`    number: ${s.numberFrom}`);
    for (const n of s.names) L.push(`    ${n.name}  (${n.builds})`);
  };
  if (r.sites.length) { L.push(''); L.push(`Sites (${r.sites.length})`); L.push('-'.repeat(60)); for (const s of r.sites) row(s, s.instruction); }
  if (r.indirect.length) { L.push(''); L.push(`Stubs without the instruction (${r.indirect.length})`); L.push('-'.repeat(60)); for (const s of r.indirect) row(s, s.via); }
  for (const w of r.warnings) { L.push(''); L.push(`Note: ${w}`); }
  return L.join('\n').trimEnd();
}

export async function syscallScanReport(input) {
  try { return formatSyscallScan(await scanDirectSyscalls(inputBytes(input))); } catch (e) { return 'Error: ' + (e && e.message ? e.message : String(e)); }
}

export const OPS = [
  { id: 'direct_syscall_scan', name: 'Direct Syscall Scan', category: 'binary_analysis', func: syscallScanReport, params: [] },
];
