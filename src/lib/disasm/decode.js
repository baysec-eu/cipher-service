/**
 * Decode core shared by disassemble() and the File Analyzer listing.
 *
 * buildIndex() sweeps code into a compact index (typed arrays: address, size,
 * flags, direct target) without keeping any instruction text; decodeRange()
 * turns any range of that index back into full instructions with exactly the
 * same boundaries. Both the text report and the windowed view use the same
 * sweep, so a listing never depends on how it was split into chunks.
 *
 * Classification (call / branch / return / trap / padding, direct targets,
 * memory slots of indirect jumps) is read from the instruction bytes on x86 and
 * AArch64, so it is identical for Intel and AT&T syntax and needs no text.
 */

import { SOURCE_LABELS, SOURCE_RANK } from './sources.js';

// ---- flags ------------------------------------------------------------------
export const F = { CALL: 1, BRANCH: 2, RET: 4, BAD: 8, UNCOND: 16, TRAP: 32, PAD: 64 };

// ---- text classification (other architectures, and the instruction objects) --
const X86_BRANCH = /^(jmp|jmpq|je|jz|jne|jnz|ja|jae|jb|jbe|jc|jnc|jg|jge|jl|jle|jo|jno|js|jns|jp|jpe|jnp|jpo|jcxz|jecxz|jrcxz|loop|loope|loopne|loopz|loopnz)$/;
export const UNCOND = /^(jmp|jmpq|ljmp|b|br|braa|brab|braaz|brabz)$/;
export const TRAP = /^(int3|ud2|ud1|ud0|hlt|udf|brk)$/;
export function baseMn(ins) { return (ins.mnemonic || '').toLowerCase().trim().split(/\s+/).pop(); }

export function classify(arch, mnemonicRaw, opStr) {
  const mn = (mnemonicRaw || '').toLowerCase().trim();
  const base = mn.split(/\s+/).pop();
  const out = { groups: [], isBranch: false, isCall: false, isRet: false, isInt: false, isNop: false };
  const op = (opStr || '').toLowerCase();
  if (arch === 'x86') {
    if (/^(call|callq|lcall)$/.test(base)) out.isCall = true;
    else if (/^(ret|retq|retn|retf|retfq|iret|iretd|iretq)$/.test(base)) out.isRet = true;
    else if (X86_BRANCH.test(base)) out.isBranch = true;
    else if (/^(int|int1|int3|into|syscall|sysenter|sysret|sysexit)$/.test(base)) out.isInt = true;
    else if (base === 'nop' || base === 'fnop' || /^nop/.test(base)) out.isNop = true;
  } else if (arch === 'arm64') {
    if (/^(bl|blr|blraa|blrab|blraaz|blrabz)$/.test(base)) out.isCall = true;
    else if (/^(ret|retaa|retab|eret|eretaa|eretab)$/.test(base)) out.isRet = true;
    else if (/^(b|br|braa|brab|braaz|brabz|cbz|cbnz|tbz|tbnz)$/.test(base) || /^b\./.test(base)) out.isBranch = true;
    else if (/^(svc|hvc|smc|brk|hlt)$/.test(base)) out.isInt = true;
    else if (base === 'nop') out.isNop = true;
  } else if (arch === 'arm') {
    if (/^bl(x|eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?$/.test(base)) out.isCall = true;
    else if (base === 'bx' && /\blr\b/.test(op)) out.isRet = true;
    else if (/^(pop|ldm|ldmia|ldmfd)$/.test(base) && /\bpc\b/.test(op)) out.isRet = true;
    else if (/^b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?$/.test(base) || /^(bx|bxj|cbz|cbnz)$/.test(base)) out.isBranch = true;
    else if (/^(svc|swi|bkpt|hvc|smc)$/.test(base)) out.isInt = true;
    else if (base === 'nop') out.isNop = true;
  } else if (arch === 'mips') {
    if (/^(jal|jalr|bal|bgezal|bltzal|bgezall|bltzall)$/.test(base)) out.isCall = true;
    else if (base === 'jr' && /\$ra\b/.test(op)) out.isRet = true;
    else if (/^(j|b|beq|bne|bgtz|blez|bgez|bltz|beqz|bnez|jr|bc1t|bc1f|beql|bnel)$/.test(base)) out.isBranch = true;
    else if (/^(syscall|break|teq|tne)$/.test(base)) out.isInt = true;
    else if (base === 'nop') out.isNop = true;
  } else if (arch === 'ppc') {
    if (/^(bl|bla|bctrl|blrl|bcl|bclrl)$/.test(base)) out.isCall = true;
    else if (/^(blr|bclr)$/.test(base)) out.isRet = true;
    else if (/^(b|ba|bc|bca|bctr|bdnz|bdz|beq|bne|blt|bgt|ble|bge)$/.test(base)) out.isBranch = true;
    else if (/^(sc|trap|tw|td)$/.test(base)) out.isInt = true;
    else if (base === 'nop') out.isNop = true;
  } else if (arch === 'sparc') {
    if (/^(call|jmpl)$/.test(base)) out.isCall = true;
    else if (/^(ret|retl|return)$/.test(base)) out.isRet = true;
    else if (/^(b|ba|bn|bne|be|bg|ble|bge|bl|bgu|bleu|bcc|bcs|bpos|bneg|bvc|bvs|fb|cb|bpn|bpe)/.test(base)) out.isBranch = true;
    else if (/^(ta|t)$/.test(base)) out.isInt = true;
    else if (base === 'nop') out.isNop = true;
  } else {
    if (/call|^bl$|^bl[a-z]/.test(base)) out.isCall = true;
    else if (/^ret|^blr$/.test(base)) out.isRet = true;
    else if (/^b|^j/.test(base)) out.isBranch = true;
  }
  if (out.isCall) out.groups.push('call');
  if (out.isBranch) out.groups.push('branch');
  if (out.isRet) out.groups.push('return');
  if (out.isInt) out.groups.push('int');
  if (out.isNop) out.groups.push('nop');
  return out;
}

// First absolute code address in a direct branch/call operand string.
export function directTarget(opStr) {
  if (!opStr) return null;
  if (opStr.includes('[')) return null;
  let m = opStr.match(/(?:^|[\s,#(=])(0x[0-9a-fA-F]+)\b/);
  if (m) { const v = parseInt(m[1], 16); return Number.isFinite(v) ? v : null; }
  m = opStr.trim().match(/^#?(\d+)$/);
  if (m) { const v = parseInt(m[1], 10); return Number.isFinite(v) ? v : null; }
  return null;
}

// Effective address of a data reference in a memory operand, when it can be
// computed statically: RIP-relative (x86-64) or an absolute [0x....].
export function dataRef(arch, opStr, insnAddr, insnSize) {
  if (!opStr || !opStr.includes('[')) return null;
  const rip = opStr.match(/\[\s*rip\s*([+-])\s*(0x[0-9a-fA-F]+)\s*\]/i);
  if (rip) {
    const disp = parseInt(rip[2], 16) * (rip[1] === '-' ? -1 : 1);
    return insnAddr + insnSize + disp;
  }
  const abs = opStr.match(/\[\s*(0x[0-9a-fA-F]+)\s*\]/);
  if (abs) { const v = parseInt(abs[1], 16); return Number.isFinite(v) ? v : null; }
  return null;
}

// ---- fixed width / undecodable units ------------------------------------------
export function fixedWidth(sel) {
  if (sel.archName === 'arm64' || sel.archName === 'mips' || sel.archName === 'ppc' || sel.archName === 'sparc') return 4;
  if (sel.archName === 'arm') return sel.modeName === 'thumb' ? 2 : 4;
  return 0;
}
const hx = (v, w) => '0x' + (v >>> 0).toString(16).padStart(w, '0');

// One undecodable unit at `off`: x86 = 1 byte "(bad)"; fixed-width ISAs = one
// instruction width shown as data, or "udf #imm" for the AArch64
// permanently-undefined encoding (0x0000xxxx).
export function undecodableUnit(bytes, off, sel, base) {
  const w = fixedWidth(sel);
  const left = bytes.length - off;
  const address = base + off;
  if (!w) return { address, size: 1, bytes: bytes.slice(off, off + 1), mnemonic: '(bad)', opStr: '', bad: true };
  const be = /be$/.test(sel.modeName || '') || sel.archName === 'sparc' || (sel.archName === 'ppc' && sel.modeName !== 'ppc64le');
  if (sel.archName === 'arm' && sel.modeName === 'thumb') {
    if (left < 2) return { address, size: left, bytes: bytes.slice(off), mnemonic: '.byte', opStr: hx(bytes[off], 2), bad: true };
    const hw1 = bytes[off] | (bytes[off + 1] << 8);
    const top = hw1 >>> 11;
    if ((top === 0x1d || top === 0x1e || top === 0x1f) && left >= 4) {
      const hw2 = bytes[off + 2] | (bytes[off + 3] << 8);
      return { address, size: 4, bytes: bytes.slice(off, off + 4), mnemonic: '.inst.w', opStr: hx(((hw1 << 16) | hw2) >>> 0, 8), bad: true };
    }
    return { address, size: 2, bytes: bytes.slice(off, off + 2), mnemonic: '.short', opStr: hx(hw1, 4), bad: true };
  }
  if (left < w) {
    return { address, size: left, bytes: bytes.slice(off), mnemonic: '.byte', opStr: Array.from(bytes.slice(off), (b) => hx(b, 2)).join(', '), bad: true };
  }
  const word = be
    ? ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0
    : ((bytes[off + 3] << 24) | (bytes[off + 2] << 16) | (bytes[off + 1] << 8) | bytes[off]) >>> 0;
  if (sel.archName === 'arm64' && (word >>> 16) === 0) {
    const imm = word & 0xffff;
    return { address, size: 4, bytes: bytes.slice(off, off + 4), mnemonic: 'udf', opStr: '#' + (imm < 10 ? String(imm) : '0x' + imm.toString(16)), bad: false };
  }
  return { address, size: 4, bytes: bytes.slice(off, off + 4), mnemonic: '.word', opStr: hx(word, 8), bad: true };
}

// ---- byte classification: x86 ---------------------------------------------------
const X86_PREFIX = new Set([0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0xf0]);

/**
 * x86 instruction at bytes[o .. o+size): { f, t, slot }.
 * f = flags, t = direct target (or NaN), slot = memory slot of "call/jmp [rip+d]"
 * or "[abs]" (or NaN).
 */
export function x86Classify(b, o, size, addr, mode) {
  let p = o, op16 = false, rex = 0, rep = false;
  const end = o + size;
  while (p < end) {
    const c = b[p];
    if (X86_PREFIX.has(c)) { if (c === 0x66) op16 = true; if (c === 0xf3) rep = true; p++; continue; }
    if (mode === '64' && c >= 0x40 && c <= 0x4f) { rex = c; p++; continue; }
    break;
  }
  let f = 0, t = NaN, slot = NaN;
  if (p >= end) return { f, t, slot };
  const wrap = (v) => (mode === '64' ? v : mode === '16' ? (v & 0xffff) : (v >>> 0));
  const rel = (n) => (n === 1 ? (b[end - 1] << 24) >> 24 : n === 2 ? ((b[end - 2] | (b[end - 1] << 8)) << 16) >> 16 : (b[end - 4] | (b[end - 3] << 8) | (b[end - 2] << 16) | (b[end - 1] << 24)));
  const relN = mode === '64' ? 4 : mode === '16' ? (op16 ? 4 : 2) : (op16 ? 2 : 4);
  const op = b[p];
  if (op === 0xe8) { f = F.CALL; t = wrap(addr + size + rel(relN)); }
  else if (op === 0xe9) { f = F.BRANCH | F.UNCOND; t = wrap(addr + size + rel(relN)); }
  else if (op === 0xeb) { f = F.BRANCH | F.UNCOND; t = wrap(addr + size + rel(1)); }
  else if ((op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe3)) { f = F.BRANCH; t = wrap(addr + size + rel(1)); }
  else if (op === 0xc3 || op === 0xc2 || op === 0xcb || op === 0xca || op === 0xcf) f = F.RET;
  else if (op === 0x9a && mode !== '64') f = F.CALL;
  else if (op === 0xcc) f = F.TRAP | F.PAD;
  else if (op === 0xf4) f = F.TRAP;
  else if (op === 0x90) { if (!rep && !(rex & 1)) f = F.PAD; }
  else if (op === 0xff && p + 1 < end) {
    const modrm = b[p + 1], reg = (modrm >> 3) & 7;
    if (reg === 2 || reg === 3) f = F.CALL;
    else if (reg === 4) f = F.BRANCH | F.UNCOND;
    if ((reg === 2 || reg === 4) && (modrm & 0xc7) === 0x05 && p + 6 <= end) {
      const d = b[p + 2] | (b[p + 3] << 8) | (b[p + 4] << 16) | (b[p + 5] << 24);
      slot = mode === '64' ? addr + size + d : (d >>> 0);
    }
  } else if (op === 0x0f && p + 1 < end) {
    const o2 = b[p + 1];
    if (o2 >= 0x80 && o2 <= 0x8f) { f = F.BRANCH; t = wrap(addr + size + rel(relN)); }
    else if (o2 === 0x0b || o2 === 0xb9 || o2 === 0xff) f = F.TRAP;
    else if (o2 >= 0x19 && o2 <= 0x1f) f = F.PAD;            // multi-byte NOP / hint NOP
  } else if (op === 0xd9 && p + 1 < end && b[p + 1] === 0xd0) f = F.PAD; // fnop
  else if (op === 0x87 && p + 1 < end && b[p + 1] === 0xc0 && !rex) f = F.PAD; // xchg (e)ax, (e)ax
  else if (op === 0x8d && p + 1 < end && x86LeaSelf(b, p + 1, end, rex)) f = F.PAD;
  if (!f) { let z = true; for (let k = o; k < end; k++) if (b[k]) { z = false; break; } if (z) f = F.PAD; }
  return { f, t, slot };
}

// lea r, [r] / [r + 0] / [r + eiz*k + 0]: the classic multi-byte filler
function x86LeaSelf(b, m, end, rex) {
  if (rex && (((rex >> 2) & 1) !== (rex & 1) || (rex & 2))) return false;
  const modrm = b[m], mod = modrm >> 6, reg = (modrm >> 3) & 7, rm = modrm & 7;
  if (mod === 3) return false;
  let p = m + 1, baseReg = rm;
  if (rm === 4) { const sib = b[p++]; if (((sib >> 3) & 7) !== 4) return false; baseReg = sib & 7; if (mod === 0 && baseReg === 5) return false; }
  else if (mod === 0 && rm === 5) return false;
  if (baseReg !== reg) return false;
  const dl = mod === 1 ? 1 : mod === 2 ? 4 : 0;
  if (p + dl !== end) return false;
  for (let k = 0; k < dl; k++) if (b[p + k]) return false;
  return true;
}

// ---- byte classification: AArch64 -------------------------------------------------
const sext = (v, bits) => (v << (32 - bits)) >> (32 - bits);
export function a64Classify(w, addr) {
  let f = 0, t = NaN;
  if ((w & 0x7c000000) === 0x14000000) { f = (w & 0x80000000) ? F.CALL : (F.BRANCH | F.UNCOND); t = addr + sext(w & 0x3ffffff, 26) * 4; }
  else if ((w & 0xff000010) === 0x54000000) { f = F.BRANCH; t = addr + sext((w >>> 5) & 0x7ffff, 19) * 4; }
  else if ((w & 0x7e000000) === 0x34000000) { f = F.BRANCH; t = addr + sext((w >>> 5) & 0x7ffff, 19) * 4; }
  else if ((w & 0x7e000000) === 0x36000000) { f = F.BRANCH; t = addr + sext((w >>> 5) & 0x3fff, 14) * 4; }
  else if ((w & 0xfffffc1f) >>> 0 === 0xd61f0000 || (w & 0xfffffc1f) >>> 0 === 0xd61f081f || (w & 0xfffffc1f) >>> 0 === 0xd61f0c1f || (w & 0xfffffc00) >>> 0 === 0xd71f0800 || (w & 0xfffffc00) >>> 0 === 0xd71f0c00) f = F.BRANCH | F.UNCOND;
  else if ((w & 0xfffffc1f) >>> 0 === 0xd63f0000 || (w & 0xfffffc1f) >>> 0 === 0xd63f081f || (w & 0xfffffc1f) >>> 0 === 0xd63f0c1f || (w & 0xfffffc00) >>> 0 === 0xd73f0800 || (w & 0xfffffc00) >>> 0 === 0xd73f0c00) f = F.CALL;
  else if ((w & 0xfffffc1f) >>> 0 === 0xd65f0000 || w >>> 0 === 0xd65f0bff || w >>> 0 === 0xd65f0fff || w >>> 0 === 0xd69f03e0 || w >>> 0 === 0xd69f0bff || w >>> 0 === 0xd69f0fff) f = F.RET;
  else if ((w & 0xffe0001f) >>> 0 === 0xd4200000 || (w & 0xffe0001f) >>> 0 === 0xd4400000) f = F.TRAP;
  else if (w >>> 0 === 0xd503201f) f = F.PAD;
  else if ((w >>> 16) === 0) f = F.TRAP | F.PAD; // udf / zero fill
  return { f, t };
}

// Padding test on an instruction object (bytes-based, same rule as the index).
export function isPadding(ins, arch) {
  if (!ins || ins.bad) return false;
  const hexs = ins.bytesHex || '';
  const b = new Uint8Array(hexs.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hexs.substr(i * 2, 2), 16);
  if (arch === 'x86') return (x86Classify(b, 0, b.length, ins.address, '64').f & F.PAD) !== 0 || (x86Classify(b, 0, b.length, ins.address, '32').f & F.PAD) !== 0;
  if (arch === 'arm64' && b.length === 4) return (a64Classify((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0, ins.address).f & F.PAD) !== 0;
  const m = baseMn(ins);
  if (/^nop/.test(m) || m === 'udf') return true;
  return b.length > 0 && b.every((x) => x === 0);
}

// ---- growable typed arrays -------------------------------------------------------
class Grow {
  constructor(T, cap = 4096) { this.T = T; this.a = new T(cap); this.n = 0; }
  push(v) { if (this.n === this.a.length) { const b = new this.T(this.a.length * 2); b.set(this.a); this.a = b; } this.a[this.n++] = v; }
  done() { return this.a.subarray(0, this.n); }
}

const WIN = 8192; // engine window (the binding copies it onto a ~16 KB wasm stack)

/**
 * buildIndex(eng, sel, bytes, base, { bounds, roots, maxCount, onProgress })
 *   -> { n, addr, size, flags, target, slot: Map(i -> VA), badBytes, errors }
 * Linear sweep of `bytes` (mapped at `base`). bounds = known code VAs (forced
 * instruction boundaries); roots = VAs reachable code starts from (used, on
 * x86, to find direct call targets hidden inside a swept instruction, which
 * then become boundaries for one more sweep).
 */
export function buildIndex(eng, sel, bytes, base, o = {}) {
  const fw = fixedWidth(sel);
  const errors = [];
  const maxCount = Number(o.maxCount || 0) || 0;
  const boundSet = new Set();
  const addBound = (a) => { const off = Number(a) - base; if (Number.isFinite(off) && off > 0 && off < bytes.length && (!fw || off % fw === 0)) boundSet.add(off); };
  for (const a of o.bounds || []) addBound(a);
  const prog = typeof o.onProgress === 'function' ? o.onProgress : null;

  if (sel.archName === 'arm64') return a64Index(eng, bytes, base, sel, maxCount, prog, o.validate);

  let cs;
  try { cs = new eng.Capstone(sel.csArch, sel.csMode); } catch (e) { return { error: 'could not open engine for ' + sel.archLabel + ' (' + (e.message || e) + ')' }; }
  const x86 = sel.archName === 'x86';
  // engine window: any size from 64 bytes to WIN gives the same listing (tested)
  const win = Math.max(64, Math.min(WIN, Number(o.window) || WIN));
  const sizes = new Uint16Array(WIN);
  const sweep = (boundList) => {
    const A = new Grow(Float64Array), S = new Grow(Uint8Array), FL = new Grow(Uint8Array), T = new Grow(Float64Array);
    const slot = new Map();
    let bi = 0, off = 0, badBytes = 0, steps = 0, lastProg = 0;
    const safety = bytes.length + 8;
    const pushBad = () => {
      const u = undecodableUnit(bytes, off, sel, base);
      A.push(base + off); S.push(u.size); FL.push(u.bad ? F.BAD : 0); T.push(NaN);
      if (u.bad) badBytes += u.size;
      off += u.size;
    };
    while (off < bytes.length) {
      if (++steps > safety) { errors.push('Internal: resync exceeded byte count; stopped at offset ' + off + '.'); break; }
      if (maxCount && A.n >= maxCount) break;
      while (bi < boundList.length && boundList[bi] <= off) bi++;
      const end = Math.min(off + win, bytes.length, bi < boundList.length ? boundList[bi] : Infinity);
      const sub = bytes.subarray(off, end);
      if (x86) {
        let c = 0;
        try { c = cs.scan(sub, { address: base + off }, sizes); } catch { c = 0; }
        if (!c) { pushBad(); continue; }
        for (let k = 0; k < c; k++) {
          const sz = sizes[k];
          const r = x86Classify(bytes, off, sz, base + off, sel.modeName);
          if (r.slot === r.slot) slot.set(A.n, r.slot);
          A.push(base + off); S.push(sz); FL.push(r.f); T.push(r.t);
          off += sz;
          if (maxCount && A.n >= maxCount) break;
        }
      } else {
        let insns = [];
        try { insns = cs.disasm(sub, { address: base + off }); } catch { insns = []; }
        if (!insns.length) { pushBad(); continue; }
        for (const ins of insns) {
          const m = baseMn(ins);
          const cl = classify(sel.archName, ins.mnemonic, ins.opStr);
          let f = (cl.isCall ? F.CALL : 0) | (cl.isBranch ? F.BRANCH : 0) | (cl.isRet ? F.RET : 0);
          if (cl.isBranch && (UNCOND.test(m) || (sel.archName === 'arm' && m === 'bx'))) f |= F.UNCOND;
          if (TRAP.test(m)) f |= F.TRAP;
          if (/^nop/.test(m) || m === 'udf' || ins.bytes.every((x) => x === 0)) f |= F.PAD;
          const t = (cl.isBranch || cl.isCall) ? directTarget(ins.opStr) : null;
          A.push(Number(ins.address)); S.push(ins.size); FL.push(f); T.push(t == null ? NaN : t);
          off = Number(ins.address) - base + ins.size;
          if (maxCount && A.n >= maxCount) break;
        }
      }
      if (prog && off - lastProg > 262144) { lastProg = off; prog(off / bytes.length); }
    }
    return { n: A.n, addr: A.done(), size: S.done(), flags: FL.done(), target: T.done(), slot, badBytes };
  };
  let ix = sweep([...boundSet].sort((a, b) => a - b));
  if (x86 && !maxCount && o.roots && o.roots.length) {
    const extra = hiddenCallTargets(ix, o.roots, base, bytes.length);
    if (extra.length) { for (const t of extra) addBound(t); ix = sweep([...boundSet].sort((a, b) => a - b)); }
  }
  try { cs.close(); } catch { /* ignore */ }
  ix.errors = errors;
  return ix;
}

// AArch64: every 4-byte word is an instruction; classification from the word.
// Words the engine cannot decode are found (and flagged) when a range is decoded.
function a64Index(eng, bytes, base, sel, maxCount, prog, validate) {
  const words = Math.floor(bytes.length / 4);
  const tail = bytes.length - words * 4;
  let n = words + (tail ? 1 : 0);
  if (maxCount && n > maxCount) n = maxCount;
  const addr = new Float64Array(n), size = new Uint8Array(n), flags = new Uint8Array(n), target = new Float64Array(n);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const be = /be$/.test(sel.modeName || '');
  for (let i = 0; i < n; i++) {
    const a = base + i * 4;
    addr[i] = a;
    if (i < words) {
      size[i] = 4;
      const r = a64Classify(dv.getUint32(i * 4, !be), a);
      flags[i] = r.f; target[i] = r.t;
    } else { size[i] = tail; flags[i] = F.BAD; target[i] = NaN; }
    if (prog && (i & 0x3ffff) === 0x3ffff) prog(i / n);
  }
  let badBytes = tail;
  // optional: let the engine find the words it cannot decode (one fast scan)
  if (validate && words) {
    let cs = null;
    try { cs = new eng.Capstone(sel.csArch, sel.csMode); } catch { cs = null; }
    if (cs) {
      const sizes = new Uint16Array(WIN);
      let off = 0;
      const lim = Math.min(words, n) * 4;
      while (off < lim) {
        const end = Math.min(off + WIN, lim);
        let c = 0;
        try { c = cs.scan(bytes.subarray(off, end), { address: base + off }, sizes); } catch { c = 0; }
        off += c * 4;
        if (off < end) {
          const i = off / 4;
          if (!(flags[i] & F.PAD)) { flags[i] = F.BAD; target[i] = NaN; badBytes += 4; }
          off += 4;
        }
      }
      try { cs.close(); } catch { /* ignore */ }
    }
  }
  return { n, addr, size, flags, target, slot: new Map(), badBytes, errors: [] };
}

// index of the instruction starting exactly at `a`, or -1 (addr sorted)
export function exactIndex(ix, a) {
  let lo = 0, hi = ix.n - 1;
  while (lo <= hi) {
    const m = (lo + hi) >> 1, v = ix.addr[m];
    if (v === a) return m;
    if (v < a) lo = m + 1; else hi = m - 1;
  }
  return -1;
}
// index of the instruction containing `a`, or -1
export function containingIdx(ix, a) {
  let lo = 0, hi = ix.n - 1;
  while (lo <= hi) {
    const m = (lo + hi) >> 1;
    if (ix.addr[m] > a) hi = m - 1;
    else if (ix.addr[m] + Math.max(1, ix.size[m]) <= a) lo = m + 1;
    else return m;
  }
  return -1;
}

function hiddenCallTargets(ix, roots, base, len) {
  const seen = new Uint8Array(ix.n);
  const work = [];
  const push = (a) => { const k = exactIndex(ix, a); if (k >= 0 && !seen[k]) { seen[k] = 1; work.push(k); } };
  for (const a of roots) push(Number(a));
  const out = new Set();
  while (work.length) {
    const k = work.pop();
    const f = ix.flags[k];
    if (f & F.BAD) continue;
    const t = ix.target[k];
    if ((f & (F.CALL | F.BRANCH)) && t === t) {
      if (exactIndex(ix, t) >= 0) push(t);
      else if ((f & F.CALL) && t > base && t < base + len) out.add(t);
    }
    if ((f & F.RET) || (f & F.UNCOND) || (f & F.TRAP)) continue;
    if (k + 1 < ix.n && !seen[k + 1]) { seen[k + 1] = 1; work.push(k + 1); }
  }
  return [...out];
}

/**
 * decodeRange(cs, sel, bytes, base, ix, i0, i1) -> raw instructions
 * (address, size, bytes, mnemonic, opStr, bad) for index entries [i0, i1) of
 * the section mapped at `base`, with exactly the index boundaries.
 */
export function decodeRange(cs, sel, bytes, base, ix, i0, i1) {
  const out = [];
  let k = i0;
  while (k < i1) {
    const off = ix.addr[k] - base;
    if (ix.flags[k] & F.BAD) { out.push(undecodableUnit(bytes, off, sel, base)); k++; continue; }
    const endOff = Math.min(bytes.length, off + WIN, ix.addr[i1 - 1] - base + ix.size[i1 - 1]);
    let insns = [];
    try { insns = cs.disasm(bytes.subarray(off, endOff), { address: ix.addr[k] }); } catch { insns = []; }
    let used = 0;
    for (const ins of insns) {
      if (k >= i1 || (ix.flags[k] & F.BAD) || Number(ins.address) !== ix.addr[k] || ins.size !== ix.size[k]) break;
      out.push(alias(sel, ins)); k++; used++;
    }
    if (used) continue;
    // single instruction at a forced boundary, or a word the engine rejects
    let one = [];
    try { one = cs.disasm(bytes.subarray(off, off + ix.size[k]), { address: ix.addr[k], count: 1 }); } catch { one = []; }
    if (one.length && one[0].size === ix.size[k]) out.push(alias(sel, one[0]));
    else {
      const u = undecodableUnit(bytes, off, sel, base);
      if (u.size !== ix.size[k]) { u.size = ix.size[k]; u.bytes = bytes.slice(off, off + ix.size[k]); u.mnemonic = '(bad)'; u.opStr = ''; u.bad = true; }
      if (u.bad) ix.flags[k] = (ix.flags[k] & ~(F.CALL | F.BRANCH | F.RET | F.UNCOND)) | F.BAD;
      out.push(u);
    }
    k++;
  }
  return out;
}

// AArch64: "orr Rd, zr, #imm" is printed as its common alias "mov Rd, #imm"
// when the immediate cannot be built by a single movz / movn (the same rule as
// the reference toolchains, which keep "orr" otherwise).
function alias(sel, ins) {
  if (sel.archName === 'arm64' && ins.mnemonic === 'orr') {
    const m = /^([wx](?:\d+|sp)), [wx]zr, #(-?)(0x[0-9a-f]+|\d+)$/.exec(ins.opStr);
    if (m) {
      const bits = m[1][0] === 'w' ? 32n : 64n;
      const mask = (1n << bits) - 1n;
      let v = BigInt(m[3]); if (m[2]) v = (-v) & mask;
      const single = (x) => { let nz = 0; for (let sh = 0n; sh < bits; sh += 16n) if ((x >> sh) & 0xffffn) nz++; return nz <= 1; };
      if (!single(v) && !single((~v) & mask)) { ins.mnemonic = 'mov'; ins.opStr = m[1] + ', #' + m[2] + m[3]; }
    }
  }
  return ins;
}

// ---- function starts over an index ----------------------------------------------

// Normalise opts.functions (array of { address, source, name, end } or a Map).
export function toFunctionList(src) {
  const out = [];
  if (!src) return out;
  const push = (a, v) => {
    const address = Number(a);
    if (!Number.isFinite(address)) return;
    if (v && typeof v === 'object') out.push({ address, source: v.source || 'symbol', name: v.name || null, end: v.end != null && Number.isFinite(Number(v.end)) ? Number(v.end) : null, extent: !!v.extent });
    else out.push({ address, source: 'symbol', name: v != null ? String(v) : null, end: null });
  };
  if (src instanceof Map) { for (const [k, v] of src) push(k, v); return out; }
  if (Array.isArray(src)) { for (const e of src) if (e && e.address != null) push(e.address, e); return out; }
  return out;
}

export const HEURISTIC = new Set(['call', 'after-return', 'after-padding']);

/**
 * findFunctionStarts(ix, names, fnInput, opts, thunkNames) -> Map(address -> start)
 * Sources in priority order: entry point, exports, symbol tables, function
 * tables, stubs, section starts, direct call targets, then the after-return
 * guess (past alignment padding, never inside a known function's range).
 * thunkNames: Map(index -> import name) of "jmp [named slot]" instructions.
 */
export function findFunctionStarts(ix, names, fnInput, opts = {}, thunkNames = null) {
  const out = new Map();
  const n = ix.n;
  const { addr, size, flags, target } = ix;
  const add = (address, source, name, end) => {
    if (exactIndex(ix, address) < 0) return false;
    const cur = out.get(address);
    if (cur) {
      if ((SOURCE_RANK[source] ?? 99) < (SOURCE_RANK[cur.source] ?? 99)) { cur.source = source; cur.reason = SOURCE_LABELS[source] || source; }
      if (!cur.name && name) cur.name = name;
      if (cur.end == null && end != null) cur.end = end;
      return false;
    }
    const e = { address, source, reason: SOURCE_LABELS[source] || source, name: name || names.get(address) || null };
    if (end != null) e.end = end;
    out.set(address, e);
    return true;
  };
  const entry = opts.entry != null ? Number(opts.entry) : null;
  if (entry != null) add(entry, 'entry');
  for (const f of fnInput) add(f.address, f.source || 'symbol', f.name, f.end);
  for (const a of opts.seeds || []) if (!out.has(Number(a))) add(Number(a), 'symbol');
  const explicit = entry != null || (opts.seeds && opts.seeds.length) || fnInput.length;
  if (!explicit) {
    for (const [a] of names) add(a, 'symbol');
    if (n) add(addr[0], 'start');
  }

  // known [start, end) ranges: no guessed start inside one
  // (extents derived from the next symbol only block guesses, not call targets)
  const mkInside = (list) => {
    const ranges = list.filter((f) => f.end != null && f.end > f.address).map((f) => [f.address, f.end]).sort((a, b) => a[0] - b[0]);
    return (a) => {
      let lo = 0, hi = ranges.length - 1, k = -1;
      while (lo <= hi) { const mid = (lo + hi) >> 1; if (ranges[mid][0] < a) { k = mid; lo = mid + 1; } else hi = mid - 1; }
      for (let q = k; q >= 0 && q > k - 8; q--) if (a > ranges[q][0] && a < ranges[q][1]) return true;
      return false;
    };
  };
  const insideRecorded = mkInside(fnInput.filter((f) => !f.extent));
  const insideKnown = mkInside(fnInput);

  // direct call targets (not padding, not inside a known function)
  for (let i = 0; i < n; i++) {
    if (!(flags[i] & F.CALL)) continue;
    const t = target[i];
    if (t !== t) continue;
    const k = exactIndex(ix, t);
    if (k < 0 || (flags[k] & (F.BAD | F.PAD)) || (!out.has(t) && insideRecorded(t))) continue;
    add(t, 'call');
  }

  // import thunk tables
  if (thunkNames && thunkNames.size) {
    for (const [i, nm] of [...thunkNames].sort((a, b) => a[0] - b[0])) {
      const p = i - 1;
      if (p < 0 || (flags[p] & (F.PAD | F.RET | F.UNCOND | F.TRAP)) || thunkNames.has(p)) add(addr[i], 'stub', nm);
      const f = out.get(addr[i]);
      if (f && !f.name) f.name = nm;
    }
  }

  if (opts.heuristics === false || !n) return out;

  const jumpSrc = new Map();
  for (let i = 0; i < n; i++) {
    if ((flags[i] & F.BRANCH) && target[i] === target[i]) { const l = jumpSrc.get(target[i]); if (l) l.push(i); else jumpSrc.set(target[i], [i]); }
  }
  const known = [...out.keys()].sort((a, b) => a - b);
  let kp = 0, lastStart = -Infinity;
  for (let i = 0; i < n; i++) {
    const a = addr[i], f = flags[i];
    while (kp < known.length && known[kp] <= a) lastStart = known[kp++];
    let term = null;
    if (f & F.RET) term = 'after-return';
    else if (!(f & F.BAD) && (f & (F.UNCOND | F.TRAP | F.CALL))) term = 'after-padding';
    if (!term) continue;
    let j = i + 1;
    while (j < n && (flags[j] & F.PAD) && !(flags[j] & F.BAD)) j++;
    if (j >= n) continue;
    const c = addr[j];
    if ((flags[j] & F.BAD) || out.has(c)) continue;
    const padBytes = c - (a + size[i]);
    if ((f & F.CALL) && !(padBytes >= 2 && c % 16 === 0)) continue;
    if (term === 'after-padding' && !(padBytes > 0 && c % 16 === 0)) continue;
    if (insideKnown(c)) continue;
    const srcs = jumpSrc.get(c);
    if (srcs && srcs.some((s) => (addr[s] >= lastStart && addr[s] < c) || (addr[s] > c && addr[s] < c + 512 && !(flags[s] & F.UNCOND)))) continue;
    add(c, term);
    lastStart = c;
    i = j - 1;
  }
  return out;
}

/** thunkNames from an index: "jmp [slot]" whose slot is a named import / symbol. */
export function thunkNamesOf(ix, names) {
  const m = new Map();
  for (const [i, s] of ix.slot) if ((ix.flags[i] & F.UNCOND) && names.has(s)) m.set(i, names.get(s));
  return m;
}
