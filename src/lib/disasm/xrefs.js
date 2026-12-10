/**
 * stringReferences(bytes, { needles, sliceCpu, maxRefs }) - which functions
 * reference given strings, without disassembling the whole image.
 *
 *   1. find each needle (ASCII / UTF-8, UTF-16LE, UTF-32LE) in the image's data
 *      sections and take the start of the string that contains it;
 *   2. find code that forms those addresses: x86-64 RIP-relative operands
 *      (displacement patterns, each confirmed by decoding that one
 *      instruction), x86-32 absolute operands (likewise confirmed), AArch64
 *      adrp + add / ldr pairs and adr (read from the instruction words);
 *   3. attribute every reference to the function that contains it, using the
 *      image's own function tables (entry point, exports, symbol tables, unwind
 *      and function-start tables, Go function table, stubs); `function` is null
 *      when no table covers the address (e.g. a stripped image without unwind
 *      data, where only the entry point is known).
 *
 * Cost: one pass over the code bytes plus one decode per candidate; memory is
 * bounded by the number of matching strings and references (maxRefs per needle).
 */

import { getEngine, resolveSelection } from './engine.js';
import { imageContext } from './integration.js';
import { dataRef } from './decode.js';
import { SOURCE_LABELS } from './sources.js';
import { demangle } from '../binary/demangle.js';

const enc8 = (s) => new TextEncoder().encode(s);
const enc32 = (s) => { const cps = [...s].map((c) => c.codePointAt(0)); const b = new Uint8Array(cps.length * 4); cps.forEach((c, i) => { b[i * 4] = c & 0xff; b[i * 4 + 1] = (c >> 8) & 0xff; b[i * 4 + 2] = (c >> 16) & 0xff; }); return b; };
const enc16 = (s) => { const b = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); b[i * 2] = c & 0xff; b[i * 2 + 1] = c >> 8; } return b; };
function indexOfBytes(hay, needle, from, to) {
  const n = needle.length, first = needle[0];
  outer: for (let i = hay.indexOf(first, from); i >= 0 && i <= to - n; i = hay.indexOf(first, i + 1)) {
    for (let k = 1; k < n; k++) if (hay[i + k] !== needle[k]) continue outer;
    return i;
  }
  return -1;
}
const dm = (n) => { if (!n) return ''; let d; try { d = demangle(n) || n; } catch { d = n; } return d.replace(/::h[0-9a-f]{16}$/, ''); };

/**
 * @param {Uint8Array} bytes  whole PE / ELF / Mach-O image
 * @param {{ needles: string[], sliceCpu?: string, maxRefs?: number, deadlineMs?: number, signal?: AbortSignal }} opts
 *   deadlineMs / signal: stop scanning when the budget is spent (or the signal
 *   aborts) and return what was found so far with truncated: true, reason: 'time budget'
 * @returns {Promise<{ ok: boolean, results: Array<{ needle: string,
 *   strings: Array<{ va: number, text: string }>,
 *   refs: Array<{ address: number, string: number, function: null | { address: number,
 *     name: string|null, display: string|null, source: string, reason: string } }>,
 *   truncated: boolean }>, warnings: string[] }>}
 */
export async function stringReferences(bytes, opts = {}) {
  const needles = (opts.needles || []).map(String).filter((s) => s.length >= 2).slice(0, 256);
  const maxRefs = Math.max(1, Number(opts.maxRefs) || 200);
  // time budget: deadlineMs (from the call) and / or an AbortSignal, checked inside the loops
  const t0 = Date.now();
  const deadline = Number(opts.deadlineMs) > 0 ? t0 + Number(opts.deadlineMs) : Infinity;
  const expired = () => Date.now() > deadline || !!(opts.signal && opts.signal.aborted);
  let stopped = false;
  const ctx = imageContext(bytes, opts.sliceCpu ? { sliceCpu: opts.sliceCpu } : {});
  if (!ctx.ok) return { ok: false, results: [], warnings: ctx.warnings || [] };
  const eng = await getEngine();
  if (!eng.available) return { ok: false, results: [], warnings: ['disassembler unavailable'] };
  const sel = resolveSelection(eng.table, ctx.archSel.arch, ctx.archSel.mode);
  const execs = ctx.execs;
  const inCode = (va) => execs.some((x) => va >= x.va && va < x.va + x.bytes.length);
  const dataMaps = (ctx.vaMap || []).filter((m) => !inCode(m.va));

  // 1. string starts per needle
  const perNeedle = needles.map((needle) => ({ needle, strings: new Map(), refs: [], truncated: false }));
  const target = new Map(); // string VA -> [needle index]
  perNeedle.forEach((e, ni) => {
    for (const [pat, unit] of [[enc8(e.needle), 1], [enc16(e.needle), 2], [enc32(e.needle), 4]]) {
      for (const m of dataMaps) {
        const end = Math.min(bytes.length, m.off + m.size);
        let i = indexOfBytes(bytes, pat, m.off, end);
        let guard = 0;
        while (i >= 0 && guard++ < 4096 && e.strings.size < 1024) {
          if ((guard & 63) === 0 && expired()) { stopped = true; break; }
          let st = i;
          if (unit === 1) { while (st > m.off && st > i - 4096 && bytes[st - 1] !== 0) st--; }
          else if (unit === 2) { while (st - 2 >= m.off && st > i - 8192 && (bytes[st - 2] | bytes[st - 1]) !== 0) st -= 2; }
          else { while (st - 4 >= m.off && st > i - 16384 && (bytes[st - 4] | bytes[st - 3] | bytes[st - 2] | bytes[st - 1]) !== 0) st -= 4; }
          // the containing NUL-terminated string, and the match itself (strings
          // without terminators, e.g. Go, are referenced at their first byte)
          for (const at of new Set([st, i])) {
            const va = m.va + (at - m.off);
            if (e.strings.has(va)) continue;
            e.strings.set(va, (ctx.readString && ctx.readString(va)) || e.needle);
            const l = target.get(va); if (l) l.push(ni); else target.set(va, [ni]);
          }
          i = indexOfBytes(bytes, pat, i + pat.length, end);
        }
      }
    }
  });
  const budgetOut = () => ({ ok: true, truncated: true, reason: 'time budget', elapsedMs: Date.now() - t0, results: results(), warnings: ctx.warnings || [] });
  const results = () => perNeedle.map((e) => ({ needle: e.needle, strings: [...e.strings].map(([va, text]) => ({ va, text })), refs: e.refs, truncated: e.truncated }));
  if (stopped || expired()) return budgetOut();
  if (!target.size) return { ok: true, results: results(), warnings: ctx.warnings || [] };

  // functions from the image's tables, sorted, with extents
  const fns = ctx.functions.slice().sort((a, b) => a.address - b.address);
  const fnOf = (a) => {
    let lo = 0, hi = fns.length - 1, k = -1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (fns[m].address <= a) { k = m; lo = m + 1; } else hi = m - 1; }
    // the closest start at or before a whose extent (when known) covers a
    for (let q = k; q >= 0 && q > k - 4; q--) {
      const f = fns[q];
      if (f.end != null && a >= f.end) continue;
      const name = f.name || ctx.symbols.get(f.address) || null;
      // an entry point or section start with neither a name nor a recorded
      // extent says nothing about where the function ends: not attributed
      if (f.end == null && !name && (f.source === 'entry' || f.source === 'section' || f.source === 'ehframe')) return null;
      return { address: f.address, name, display: name ? dm(name) : null, source: f.source, reason: SOURCE_LABELS[f.source] || f.source };
    }
    return null;
  };
  const addRef = (refVA, strVA) => {
    for (const ni of target.get(strVA) || []) {
      const e = perNeedle[ni];
      if (e.refs.some((r) => r.address === refVA)) continue;
      if (e.refs.length >= maxRefs) { e.truncated = true; continue; }
      e.refs.push({ address: refVA, string: strVA, function: fnOf(refVA) });
    }
  };

  // 2. code that forms the string addresses
  let lo = Infinity, hi = -Infinity;
  for (const t of target.keys()) { if (t < lo) lo = t; if (t > hi) hi = t; }
  let cs = null;
  if (sel.archName === 'x86') { cs = new eng.Capstone(sel.csArch, sel.csMode); try { cs.setOption(eng.Const.CS_OPT_SYNTAX, eng.Const.CS_OPT_SYNTAX_INTEL); } catch { /* default */ } }
  // confirm: an instruction starting a few bytes before the operand that uses it
  const usesT = (x, at, t) => (sel.modeName === '64' ? dataRef('x86', x.opStr, at, x.size) === t : x.opStr.includes(t.toString(16)));
  // confirm: the instruction that contains the operand at p uses address t.
  // Preferred: a linear decode from the containing function's start (from the
  // image's tables) settles where that instruction begins; otherwise the
  // longest instruction ending right after the operand that uses t.
  const confirm = (sec, p, t, tailMax) => {
    const va = sec.va + p;
    const f = fnOf(va);
    if (f && f.address <= va && va - f.address < 65536 && f.address >= sec.va) {
      let off = f.address - sec.va;
      while (off <= p) {
        let ins = [];
        try { ins = cs.disasm(sec.bytes.subarray(off, Math.min(sec.bytes.length, off + 4096, p + 4 + tailMax + 16)), { address: sec.va + off }); } catch { ins = []; }
        if (!ins.length) break;
        for (const x of ins) {
          const s0 = Number(x.address) - sec.va;
          if (s0 <= p && s0 + x.size > p) return usesT(x, sec.va + s0, t) ? sec.va + s0 : -1;
          off = s0 + x.size;
        }
      }
    }
    let best = -1;
    for (let k = 1; k <= 11; k++) {
      const s0 = p - k;
      if (s0 < 0) break;
      let ins = [];
      try { ins = cs.disasm(sec.bytes.subarray(s0, Math.min(sec.bytes.length, p + 4 + tailMax)), { address: sec.va + s0, count: 1 }); } catch { ins = []; }
      if (!ins.length) continue;
      const x = ins[0];
      if (x.size < k + 4 || x.size > k + 4 + tailMax) continue;
      if (usesT(x, sec.va + s0, t)) best = sec.va + s0;
    }
    return best;
  };
  for (const sec of execs) {
    if (stopped) break;
    const b = sec.bytes, n = b.length;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    if (sel.archName === 'x86' && sel.modeName === '64') {
      for (let p = 0; p + 4 <= n; p++) {
        if ((p & 0xffff) === 0 && expired()) { stopped = true; break; }
        const d = dv.getInt32(p, true);
        const base = sec.va + p + 4 + d;
        if (base + 4 < lo || base > hi) continue;
        for (const imm of [0, 1, 4]) {
          const t = base + imm;
          if (!target.has(t)) continue;
          const at = confirm(sec, p, t, imm);
          if (at >= 0) addRef(at, t);
        }
      }
    } else if (sel.archName === 'x86') {
      for (let p = 0; p + 4 <= n; p++) {
        if ((p & 0xffff) === 0 && expired()) { stopped = true; break; }
        const t = dv.getUint32(p, true);
        if (t < lo || t > hi || !target.has(t)) continue;
        const at = confirm(sec, p, t, 4);
        if (at >= 0) addRef(at, t);
      }
    } else if (sel.archName === 'arm64') {
      const words = n >> 2;
      for (let i = 0; i < words; i++) {
        if ((i & 0x3fff) === 0 && expired()) { stopped = true; break; }
        const w = dv.getUint32(i * 4, true);
        const pc = sec.va + i * 4;
        if ((w & 0x9f000000) >>> 0 === 0x10000000) { // adr
          const imm = ((((w >>> 5) & 0x7ffff) << 2) | ((w >>> 29) & 3)) << 11 >> 11;
          const t = pc + imm;
          if (target.has(t)) addRef(pc, t);
        } else if ((w & 0x9f000000) >>> 0 === 0x90000000) { // adrp
          const rd = w & 31;
          const imm = ((((w >>> 5) & 0x7ffff) << 2) | ((w >>> 29) & 3)) << 11 >> 11;
          const page = Math.floor(pc / 4096) * 4096 + imm * 4096;
          for (let j = i + 1; j < Math.min(words, i + 6); j++) {
            const v = dv.getUint32(j * 4, true);
            const rn = (v >>> 5) & 31;
            if (rn !== rd) continue;
            let off = null;
            if ((v & 0xff800000) >>> 0 === 0x91000000) off = ((v >>> 10) & 0xfff) << (((v >>> 22) & 1) ? 12 : 0); // add x, x, #imm
            else if ((v & 0x3b000000) >>> 0 === 0x39000000) off = ((v >>> 10) & 0xfff) << (v >>> 30); // ldr/str unsigned offset
            if (off == null) continue;
            const t = page + off;
            if (target.has(t)) addRef(pc, t);
            break;
          }
        }
      }
    }
  }
  if (cs) { try { cs.close(); } catch { /* ignore */ } }
  for (const e of perNeedle) e.refs.sort((a, b) => a.address - b.address);
  if (stopped) return budgetOut();
  return { ok: true, results: results(), warnings: ctx.warnings || [] };
}
