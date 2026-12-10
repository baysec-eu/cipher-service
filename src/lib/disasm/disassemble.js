/**
 * Structured disassembly with light annotation.
 *
 * disassemble(bytes, opts) is async (the engine loads lazily) and NEVER throws:
 * on bad input or a missing engine it resolves to { ok: false, errors: [...] }.
 *
 * Annotation is deliberately light and descriptive, not a verdict:
 *   - branch / call / return classification (derived from the mnemonic, since
 *     the high-level engine binding does not expose Capstone's internal group
 *     bitmap);
 *   - direct branch / call target addresses, resolved to a symbol name when the
 *     caller passes a `symbols` map;
 *   - data references (RIP-relative and absolute memory operands), resolved to a
 *     symbol name or a string when the caller passes `symbols` / `strings`;
 *   - function starts, each with its source (entry point, export, symbol
 *     table, unwind / function-start tables, stub, section start, call target,
 *     or the after-return guess past alignment padding), and basic-block
 *     leaders;
 *   - three observations filtered against ordinary compiler output: a long
 *     NOP run that is not alignment padding (or one jumped into), a branch into
 *     the middle of a reachable instruction, and a stack string of 6+ printable
 *     characters (shown decoded). They describe what was seen; they do not
 *     judge intent. opts.entry / opts.seeds give the recursive-descent roots;
 *     without them execution is assumed to start at the first byte.
 */

import { getEngine, resolveSelection } from './engine.js';
import {
  F, UNCOND, TRAP, baseMn, dataRef, buildIndex, decodeRange, exactIndex,
  toFunctionList, findFunctionStarts, thunkNamesOf, HEURISTIC, isPadding
} from './decode.js';

export { isPadding };

// Addresses are plain Numbers, exact up to 2^53 (covers every user-space image
// base, e.g. 0x140000000). Never format them with `>>> 0`, which keeps only
// the low 32 bits. hexAddr is the one formatter used by every report.
export function hexAddr(n) {
  if (typeof n === 'bigint') return '0x' + n.toString(16);
  if (!Number.isFinite(n)) return String(n);
  return (n < 0 ? '-0x' + (-n).toString(16) : '0x' + n.toString(16));
}

// Normalise a caller-supplied symbol/string table into a Map(number -> string).
function toMap(src) {
  const m = new Map();
  if (!src) return m;
  if (src instanceof Map) {
    for (const [k, v] of src) { const n = Number(k); if (Number.isFinite(n) && v != null) m.set(n, String(v)); }
    return m;
  }
  if (Array.isArray(src)) {
    for (const e of src) { if (e && e.address != null && e.name != null) m.set(Number(e.address), String(e.name)); }
    return m;
  }
  for (const k of Object.keys(src)) { const n = Number(k); if (Number.isFinite(n) && src[k] != null) m.set(n, String(src[k])); }
  return m;
}

const byteHex = (u8) => { let s = ''; for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s; };

/**
 * annotate(raw, ix, i0, ctx) -> instruction objects for raw decoded
 * instructions that are index entries i0, i0+1, ... (flags and direct targets
 * come from the index). ctx: { arch, names: Map, symbols: Map, strings: Map,
 * readString(va) -> string|null, thunks: Map(targetVA -> name) }.
 * Data references: x86 RIP-relative / absolute operands and AArch64 adrp+add /
 * adrp+ldr pairs resolve to a symbol name, a quoted string (truncated at 60
 * characters) or "data 0x...".
 */
export function annotate(raw, ix, i0, ctx) {
  const { arch, names, symbols } = ctx;
  const strings = ctx.strings || new Map();
  const pages = new Map(); // AArch64 register -> { page, at }
  const out = new Array(raw.length);
  for (let k = 0; k < raw.length; k++) {
    const ins = raw[k];
    const i = i0 + k;
    const f = ix.flags[i];
    const bad = !!ins.bad || !!(f & F.BAD);
    const address = Number(ins.address);
    const isCall = !bad && !!(f & F.CALL), isBranch = !bad && !!(f & F.BRANCH), isRet = !bad && !!(f & F.RET);
    const t = ix.target[i];
    const target = !bad && (isCall || isBranch) && t === t ? t : null;
    let targetName = null, comment = '', dref = null;
    if (target != null) targetName = names.get(target) || (ctx.thunks && ctx.thunks.get(target)) || null;
    if (!bad && target == null) {
      dref = dataRef(arch, ins.opStr, address, ins.size);
      if (dref == null && arch === 'arm64') dref = a64Ref(ins, k, pages);
      if (dref != null) comment = describeRef(dref, symbols, names, strings, ctx.readString);
    }
    const groups = bad ? ['data'] : [];
    if (isCall) groups.push('call');
    if (isBranch) groups.push('branch');
    if (isRet) groups.push('return');
    if (!bad && (f & F.PAD) && /^nop/.test(baseMn(ins))) groups.push('nop');
    out[k] = {
      address, size: ins.size, bytesHex: byteHex(ins.bytes || new Uint8Array(0)), mnemonic: ins.mnemonic || (bad ? '(bad)' : ''), opStr: ins.opStr || '',
      groups, isBranch, isCall, isRet, target, targetName, comment, dataRef: dref, blockLeader: false, bad
    };
  }
  return out;
}

export function describeRef(a, symbols, names, strings, readString) {
  if (symbols.has(a)) return symbols.get(a);
  if (names && names.has(a)) return names.get(a);
  if (strings && strings.has(a)) return '"' + strings.get(a) + '"';
  if (readString) { const s = readString(a); if (s != null) return JSON.stringify(s.length > 60 ? s.slice(0, 60) + '...' : s); }
  return 'data ' + hexAddr(a);
}

// AArch64 address formation: adrp xN, page ; add xD, xN, #off  |  ldr/str xD, [xN, #off]
function a64Ref(ins, k, pages) {
  const m = ins.mnemonic, op = ins.opStr || '';
  if (m === 'adrp') {
    const r = /^(x\d+), #(0x[0-9a-f]+)$/.exec(op);
    if (r) pages.set(r[1], { page: parseInt(r[2], 16), at: k });
    return null;
  }
  // adr (the linker-relaxed form of adrp+add) and pc-relative literal loads
  if (m === 'adr') {
    const r = /^(x\d+), #(0x[0-9a-f]+)$/.exec(op);
    if (!r) return null;
    const a = parseInt(r[2], 16);
    pages.set(r[1], { page: a, at: k });
    return a;
  }
  if (/^(ldr|ldrsw|prfm)$/.test(m)) {
    const r = /^\w+, #(0x[0-9a-f]+)$/.exec(op);
    if (r) return parseInt(r[1], 16);
  }
  let r = m === 'add' ? /^x\d+, (x\d+), #(0x[0-9a-f]+|\d+)$/.exec(op) : null;
  if (!r && /^(ldr|ldrb|ldrh|ldrsw|ldrsb|ldrsh|str|strb|strh|ldp|stp|ldur|stur)$/.test(m)) r = /\[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]$/.exec(op);
  if (!r) return null;
  const p = pages.get(r[1]);
  if (!p || k - p.at > 6) return null;
  return p.page + (r[2] ? Number(r[2]) : 0);
}

/**
 * disassemble(bytes, {
 *   arch='x86', mode, base=0, symbols, strings, syntax='intel', count=0,
 *   entry, seeds, functions:[{ address, source, name?, end? }], heuristics=true,
 *   readString(va)
 * }) -> {
 *   ok, arch, mode, archLabel, instructions:[{ address,size,bytesHex,mnemonic,
 *     opStr,groups,isBranch,isCall,isRet,target,targetName,comment,dataRef,blockLeader,bad }],
 *   errors, stats, functionStarts:[{ address, source, reason, name, end? }], findings
 * }
 * entry / seeds / functions are known code addresses: forced instruction
 * boundaries and function starts. heuristics=false turns off the after-return
 * guess (use it when an authoritative function table is passed).
 */
export async function disassemble(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) {
    try { bytes = new Uint8Array(bytes); } catch { return { ok: false, errors: ['Error: input is not a byte array.'], instructions: [] }; }
  }
  if (bytes.length === 0) return { ok: false, errors: ['Error: empty input (no bytes to disassemble).'], instructions: [] };

  const eng = await getEngine();
  if (!eng.available) {
    return { ok: false, engine: 'unavailable', errors: ['Error: disassembler unavailable (' + eng.error + ').'], instructions: [] };
  }
  const sel = resolveSelection(eng.table, opts.arch, opts.mode);
  if (sel.error) return { ok: false, errors: ['Error: ' + sel.error], instructions: [] };

  const base = Number(opts.base || 0) || 0;
  if (base < 0 || base + bytes.length > Number.MAX_SAFE_INTEGER) {
    return { ok: false, errors: ['Error: base address ' + String(opts.base) + ' plus the input length exceeds 2^53; addresses above that cannot be represented exactly (kernel higher-half bases are not supported).'], instructions: [] };
  }
  const symbols = toMap(opts.symbols);
  const strings = toMap(opts.strings);
  const fnInput = toFunctionList(opts.functions);
  const names = new Map(symbols);
  for (const f of fnInput) if (f.name && !names.has(f.address)) names.set(f.address, f.name);
  const maxCount = Number(opts.count || 0) || 0;

  // Linear sweep into the compact index. Known code addresses (entry point,
  // symbols, function tables) are forced instruction boundaries; on x86 a call
  // from reachable code into the middle of a swept instruction adds one more.
  const bounds = [];
  if (opts.entry != null) bounds.push(Number(opts.entry));
  for (const a of opts.seeds || []) bounds.push(Number(a));
  for (const f of fnInput) bounds.push(f.address);
  const roots = [];
  if (opts.entry != null) roots.push(Number(opts.entry));
  for (const a of opts.seeds || []) roots.push(Number(a));
  for (const f of fnInput) if (f.source !== 'section') roots.push(f.address);
  const ix = buildIndex(eng, sel, bytes, base, { bounds, roots, maxCount, validate: true });
  if (ix.error) return { ok: false, errors: ['Error: ' + ix.error + '.'], instructions: [] };
  const errors = [...(ix.errors || [])];

  let cs;
  try { cs = new eng.Capstone(sel.csArch, sel.csMode); } catch (e) { return { ok: false, errors: ['Error: could not open engine for ' + sel.archLabel + ' (' + (e.message || e) + ').'], instructions: [] }; }
  if (sel.syntaxCapable) {
    const syn = (opts.syntax || 'intel').toLowerCase();
    try { cs.setOption(eng.Const.CS_OPT_SYNTAX, syn === 'att' ? eng.Const.CS_OPT_SYNTAX_ATT : eng.Const.CS_OPT_SYNTAX_INTEL); } catch { /* leave default */ }
  }
  const raw = decodeRange(cs, sel, bytes, base, ix, 0, ix.n);
  try { cs.close(); } catch { /* ignore */ }
  let badBytes = 0;
  for (let i = 0; i < ix.n; i++) if (ix.flags[i] & F.BAD) badBytes += ix.size[i];

  const thunkIdx = thunkNamesOf(ix, names);
  const thunks = new Map([...thunkIdx].map(([i, nm]) => [ix.addr[i], nm]));
  const instructions = annotate(raw, ix, 0, { arch: sel.archName, names, symbols, strings, readString: opts.readString, thunks });

  // ---- basic-block leaders -------------------------------------------------
  const addrIndex = new Map();
  instructions.forEach((ins, i) => addrIndex.set(ins.address, i));
  if (instructions.length) instructions[0].blockLeader = true;
  for (let i = 0; i < instructions.length; i++) {
    const ins = instructions[i];
    if ((ins.isBranch || ins.isCall) && ins.target != null && addrIndex.has(ins.target)) instructions[addrIndex.get(ins.target)].blockLeader = true;
    if (ins.isBranch || ins.isRet) { const next = instructions[i + 1]; if (next) next.blockLeader = true; }
  }

  // ---- function starts (see findFunctionStarts for the source order) --------
  const funcStarts = findFunctionStarts(ix, names, fnInput, opts, thunkIdx);
  const functionStarts = [...funcStarts.values()].sort((a, b) => a.address - b.address);

  // ---- observations (describe, do not judge) -------------------------------
  const findings = analyzeFindings(instructions, addrIndex, symbols, funcStarts, sel.archName, { ...opts, mode: sel.modeName });

  const decodedBytes = instructions.reduce((n, i) => n + i.size, 0);
  const stats = {
    count: instructions.length, badBytes, decodedBytes, totalBytes: bytes.length,
    coverage: bytes.length ? +(decodedBytes / bytes.length * 100).toFixed(2) : 0,
    archLabel: sel.archLabel, mode: sel.modeLabel, base,
    syntax: sel.syntaxCapable ? ((opts.syntax || 'intel').toLowerCase()) : 'n/a',
    engineVersion: eng.version
  };
  return { ok: true, arch: sel.archName, mode: sel.modeName, archLabel: sel.archLabel, instructions, errors, stats, functionStarts, findings };
}

/**
 * findingsFor(instructions, funcStarts, arch, opts) - the observations over an
 * already decoded and annotated run of instructions (used by the windowed
 * listing, which scans its code range by range).
 */
export function findingsFor(instructions, funcStarts, arch, opts = {}) {
  const addrIndex = new Map();
  instructions.forEach((ins, i) => addrIndex.set(ins.address, i));
  return analyzeFindings(instructions, addrIndex, toMap(opts.symbols), funcStarts, arch, opts);
}

export { exactIndex };

// ---- observations ---------------------------------------------------------
//
// Three descriptive observations, each filtered against the benign patterns
// ordinary compilers emit:
//   nop_run / nop_sled  long run of 1-byte NOP fillers that is not alignment
//                       padding, or any filler run (>= 8 bytes) that reached
//                       code jumps into. "sled" only when the run is reached
//                       and falls through to code.
//   overlapping_branch  a direct branch/call whose target lies inside another
//                       instruction, reported only when BOTH the branch and the
//                       containing instruction are reachable from the function
//                       starts (recursive descent), so linear-sweep artefacts
//                       in data, jump tables and padding are excluded.
//   stack_string        consecutive immediate stores to the stack (or pushes)
//                       whose bytes decode to printable ASCII / UTF-16LE text
//                       of 6+ characters; the decoded string is shown.

function isUncond(ins, arch) { const m = baseMn(ins); return ins.isBranch && (UNCOND.test(m) || (arch === 'arm' && m === 'bx')); }
function isTerminator(ins, arch) {
  if (!ins) return false;
  if (ins.bad || ins.mnemonic === '(bad)' || ins.isRet || ins.isCall) return true; // a call may be to a no-return function
  return isUncond(ins, arch) || TRAP.test(baseMn(ins));
}
function isFiller(ins, arch) {
  const m = baseMn(ins);
  if (/^nop/.test(m) || m === 'fnop' || m === 'int3') return true;
  if (/^(00)+$/.test(ins.bytesHex)) return true;                       // zero padding
  if ((arch === 'arm' || arch === 'arm64') && m === 'udf') return true;
  if (arch === 'x86') {
    const op = (ins.opStr || '').replace(/\s+/g, '');
    if (m === 'xchg' && /^(\w+),\1$/.test(op)) return true;            // xchg ax, ax
    if (m === 'mov' && /^(\w+),\1$/.test(op)) return true;             // mov edi, edi
    if (m === 'lea' && /^(\w+),(?:\w+ptr)?\[\1(?:\+0x0|\+0)?\]$/.test(op)) return true; // lea esi, [esi]
  }
  return false;
}
// a filler a CPU slides through: one-byte 0x90 on x86, NOP on ARM
function isSlide(ins, arch) { return arch === 'x86' ? (ins.size === 1 && ins.bytesHex === '90') : baseMn(ins) === 'nop'; }

function containingIndex(instructions, t) {
  let lo = 0, hi = instructions.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1, ins = instructions[mid];
    if (t < ins.address) hi = mid - 1;
    else if (t >= ins.address + ins.size) lo = mid + 1;
    else return mid;
  }
  return -1;
}

function analyzeFindings(instructions, addrIndex, symbols, funcStarts, arch, opts) {
  const findings = [];
  const n = instructions.length;
  if (!n) return findings;

  // recursive descent from the known entry points
  const reached = new Uint8Array(n);
  const work = [];
  const reachedTargets = new Map(); // target address -> first source address (from reached code)
  const intoMiddle = [];
  const seed = (a) => { const k = addrIndex.get(a); if (k != null && !reached[k]) { reached[k] = 1; work.push(k); } };
  // Roots: the caller's code entry points (opts.entry, opts.seeds) when given;
  // otherwise the symbol map (it may also hold data addresses, so it is only a
  // fallback); otherwise byte 0.
  let seeded = false;
  const entry = opts.entry != null ? Number(opts.entry) : null;
  const explicit = entry != null || (opts.seeds && opts.seeds.length);
  if (entry != null && addrIndex.has(entry)) { seed(entry); seeded = true; }
  for (const a of opts.seeds || []) if (addrIndex.has(Number(a))) { seed(Number(a)); seeded = true; }
  if (!explicit) for (const a of symbols.keys()) if (addrIndex.has(a)) { seed(a); seeded = true; }
  // a section start may hold data (tables placed before the first function),
  // so only recorded starts are descent roots
  for (const [a, f] of funcStarts) if (!HEURISTIC.has(f.source) && f.source !== 'start' && f.source !== 'section') { seed(a); seeded = true; }
  const fromStart = !seeded && !explicit;
  if (fromStart) seed(instructions[0].address);         // raw code / shellcode: execution starts at byte 0
  while (work.length) {
    const k = work.pop();
    const ins = instructions[k];
    if (ins.bad) continue;
    if ((ins.isBranch || ins.isCall) && ins.target != null) {
      if (!reachedTargets.has(ins.target)) reachedTargets.set(ins.target, ins.address);
      if (addrIndex.has(ins.target)) seed(ins.target);
      else intoMiddle.push(k);
    }
    if (ins.isRet || isUncond(ins, arch) || TRAP.test(baseMn(ins))) continue;
    if (k + 1 < n && !reached[k + 1]) { reached[k + 1] = 1; work.push(k + 1); }
  }
  const knownStarts = new Set();
  for (const a of (explicit ? (opts.seeds || []).map(Number) : symbols.keys())) knownStarts.add(a);
  if (entry != null) knownStarts.add(entry);
  for (const [t] of reachedTargets) if (funcStarts.has(t)) knownStarts.add(t);
  for (const [t, f] of funcStarts) if (!HEURISTIC.has(f.source) || (f.source === 'call' && reachedTargets.has(t))) knownStarts.add(t);

  // 1. NOP runs
  for (let i = 0; i < n;) {
    if (!isFiller(instructions[i], arch)) { i++; continue; }
    let j = i;
    // a run never crosses a known function start: filler before it is padding
    while (j + 1 < n && isFiller(instructions[j + 1], arch) && !knownStarts.has(instructions[j + 1].address)) j++;
    const first = instructions[i], last = instructions[j];
    const runStart = first.address, runEnd = last.address + last.size, bytes = runEnd - runStart;
    const prev = instructions[i - 1], next = instructions[j + 1];
    let enteredFrom = null;
    for (let k = i; k <= j && enteredFrom == null; k++) if (reachedTargets.has(instructions[k].address)) enteredFrom = reachedTargets.get(instructions[k].address);
    let allSlide = true, allZeroTrap = true;
    for (let k = i; k <= j; k++) {
      if (!isSlide(instructions[k], arch)) allSlide = false;
      if (!/^(00)+$/.test(instructions[k].bytesHex) && baseMn(instructions[k]) !== 'int3') allZeroTrap = false;
    }
    const aligned = runEnd % 4 === 0;                     // 4/8/16/32 boundaries are all multiples of 4
    const nextIsStart = !!next && knownStarts.has(next.address);
    const nextIsTarget = !!next && reachedTargets.has(next.address);
    const prevTerm = isTerminator(prev, arch);
    // padding between functions: after a terminator and up to the next
    // function start (any source) or the end of the code
    const betweenFunctions = prevTerm && (!next || funcStarts.has(next.address));
    const benign = betweenFunctions || nextIsStart || (aligned && (prevTerm || nextIsTarget)) || (!next && (prevTerm || allZeroTrap));
    // loop / label alignment: compilers place a label before NOP padding up to a
    // 16/32-byte boundary and branch to it; executing that padding is normal.
    const alignPad = bytes < 32 && runEnd % 16 === 0;
    // fixed-width ISAs align loop heads with up to three 4-byte NOPs
    const minEntered = arch === 'x86' ? 8 : 16;
    const entered = enteredFrom != null && bytes >= minEntered && !alignPad && !(knownStarts.has(runStart) && bytes < 32);
    const longSlide = allSlide && bytes >= 32 && !benign;
    if (entered || longSlide) {
      const runReached = entered || (() => { for (let k = i; k <= j; k++) if (reached[k]) return true; return false; })();
      const followed = !!next && !isFiller(next, arch) && !next.bad;
      if (runReached && followed) {
        const how = enteredFrom != null ? 'entered by the branch at ' + hexAddr(enteredFrom) : (fromStart && i === 0 ? 'executed from the start of the input' : 'reached by fall-through');
        findings.push({ kind: 'nop_sled', address: runStart, bytes, detail: 'NOP sled (' + bytes + ' bytes) at ' + hexAddr(runStart) + ': ' + how + ', falls through to code at ' + hexAddr(next.address) + '.' });
      } else {
        findings.push({ kind: 'nop_run', address: runStart, bytes, detail: 'long NOP run (' + bytes + ' bytes) at ' + hexAddr(runStart) + (enteredFrom != null ? ', jumped into from ' + hexAddr(enteredFrom) : '') + '.' });
      }
    }
    i = j + 1;
  }

  // 2. branch into the middle of an instruction, reached code only
  const seenOv = new Set();
  for (const k of intoMiddle) {
    const src = instructions[k], t = src.target;
    const c = containingIndex(instructions, t);
    if (c < 0 || !reached[c] || seenOv.has(src.address)) continue;
    seenOv.add(src.address);
    const cont = instructions[c];
    findings.push({ kind: 'overlapping_branch', address: src.address, detail: (src.isCall ? 'call' : 'branch') + ' at ' + hexAddr(src.address) + ' to ' + hexAddr(t) + ' lands inside the reached instruction at ' + hexAddr(cont.address) + ' (' + (cont.mnemonic + ' ' + cont.opStr).trim() + '): overlapping instruction streams.' });
  }

  // 3. stack strings (x86)
  if (arch === 'x86') {
    const W = { byte: 1, word: 2, dword: 4, qword: 8 };
    const pushW = opts.mode === '64' ? 8 : opts.mode === '16' ? 2 : 4;
    const STORE = /^(byte|word|dword|qword) ptr \[(rsp|rbp|esp|ebp)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\],\s*(-?0x[0-9a-f]+|-?\d+)$/i;
    let run = null;
    const flush = () => {
      if (run && run.count >= 2) {
        const offs = [...run.bytes.keys()].sort((a, b) => a - b);
        const buf = []; let prevO = null;
        for (const o of offs) { if (prevO != null && o !== prevO + 1) buf.push(-1); buf.push(run.bytes.get(o)); prevO = o; }
        const text = decodeStackText(buf);
        if (text) findings.push({ kind: 'stack_string', address: run.start, text, detail: 'stack string ' + JSON.stringify(text) + ' built by ' + run.count + ' immediate stores starting at ' + hexAddr(run.start) + '.' });
      }
      run = null;
    };
    for (const ins of instructions) {
      const m = baseMn(ins);
      let reg = null, off = 0, width = 0, val = null;
      if (m === 'mov') {
        const mm = (ins.opStr || '').match(STORE);
        if (mm) { width = W[mm[1].toLowerCase()]; reg = mm[2].toLowerCase(); off = mm[4] ? Number(mm[4]) * (mm[3] === '-' ? -1 : 1) : 0; val = mm[5]; }
      } else if (m === 'push' && /^(-?0x[0-9a-f]+|-?\d+)$/i.test((ins.opStr || '').trim())) {
        reg = 'push'; width = pushW; val = ins.opStr.trim();
      }
      if (reg == null) { flush(); continue; }
      if (run && run.reg !== reg) flush();
      if (!run) run = { reg, start: ins.address, count: 0, bytes: new Map(), sp: 0 };
      if (reg === 'push') { run.sp -= width; off = run.sp; }
      let v;
      try { v = BigInt.asUintN(width * 8, val.startsWith('-') ? -BigInt(val.slice(1)) : BigInt(val)); } catch { flush(); continue; }
      for (let b = 0; b < width; b++) run.bytes.set(off + b, Number((v >> BigInt(8 * b)) & 0xffn));
      run.count++;
    }
    flush();
  }
  return findings;
}

// Longest printable ASCII or UTF-16LE text (>= 6 chars) in a byte list (-1 = gap).
function decodeStackText(buf) {
  const pr = (c) => c >= 0x20 && c <= 0x7e;
  let best = '';
  let cur = '';
  for (const c of buf) { if (c >= 0 && pr(c)) cur += String.fromCharCode(c); else { if (cur.length > best.length) best = cur; cur = ''; } }
  if (cur.length > best.length) best = cur;
  for (let start = 0; start < 2; start++) {
    cur = '';
    for (let i = start; i + 1 < buf.length; i += 2) {
      if (buf[i] >= 0 && pr(buf[i]) && buf[i + 1] === 0) cur += String.fromCharCode(buf[i]);
      else { if (cur.length > best.length) best = cur; cur = ''; }
    }
    if (cur.length > best.length) best = cur;
  }
  return best.length >= 6 ? best : null;
}

