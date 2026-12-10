/**
 * Function-start and name sources read straight from an executable image.
 *
 * Each helper returns plain data and never throws (a malformed table yields
 * fewer entries plus a warning):
 *   PE      COFF symbol table (function symbols), .pdata RUNTIME_FUNCTION
 *           entries (exact starts and ends on x64 / ARM64)
 *   ELF     symbol sizes, .rela.plt / .rel.plt (PLT entry and GOT slot names),
 *           .eh_frame_hdr (FDE start addresses), .gopclntab (function table
 *           with names, survives stripping)
 *   Mach-O  section flags, symbol stubs and pointer slots resolved through the
 *           indirect symbol table, LC_FUNCTION_STARTS, __gopclntab
 *
 * Function entries are { address, source, name?, end? }. `source` is one of
 * the keys of SOURCE_LABELS; disassemble() ranks and labels them.
 */

import { Reader } from '../binary/binUtils.js';

// NUL-terminated name decoded as UTF-8 (Go and Rust names carry non-ASCII
// characters such as the middle dot); ASCII fast path.
let utf8dec = null;
export function nameAt(bytes, off, max = 512) {
  if (off < 0 || off >= bytes.length) return '';
  let end = off, hi = false;
  const lim = Math.min(bytes.length, off + max);
  while (end < lim && bytes[end] !== 0) { if (bytes[end] & 0x80) hi = true; end++; }
  if (!hi) { let s = ''; for (let i = off; i < end; i++) s += String.fromCharCode(bytes[i]); return s; }
  if (!utf8dec) utf8dec = new TextDecoder('utf-8', { fatal: false });
  return utf8dec.decode(bytes.subarray(off, end));
}

// Human-readable label per source, in priority order (first = strongest).
export const SOURCE_LABELS = {
  entry: 'entry point',
  export: 'export',
  symbol: 'symbol table',
  pclntab: 'function table (.gopclntab)',
  stub: 'import stub',
  unwind: 'unwind table (.pdata)',
  'unwind-chained': 'unwind table (.pdata), chained fragment',
  'function-starts': 'function starts table (LC_FUNCTION_STARTS)',
  ehframe: 'frame description (.eh_frame)',
  section: 'section start',
  start: 'start of input',
  call: 'call target',
  'after-return': 'follows a return',
  'after-padding': 'follows alignment padding'
};
export const SOURCE_RANK = Object.fromEntries(Object.keys(SOURCE_LABELS).map((k, i) => [k, i]));

// ---- PE -------------------------------------------------------------------

function peRvaToOff(pe) {
  const sections = pe.sections || [];
  return (rva) => {
    for (const s of sections) {
      const sz = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + sz) {
        const o = rva - s.virtualAddress;
        return o < s.rawSize ? o + s.rawPointer : -1;
      }
    }
    return -1;
  };
}

/** COFF symbol table function symbols: [{ address, name }] (VA). */
export function peCoffFunctions(bytes, pe) {
  const out = [];
  const warnings = [];
  try {
    if (pe.eLfanew == null) return { functions: out, warnings };
    const r = new Reader(bytes, true);
    const coff = pe.eLfanew + 4;
    const symPtr = r.u32(coff + 8), nSyms = r.u32(coff + 12);
    if (!symPtr || !nSyms || symPtr + nSyms * 18 > bytes.length) return { functions: out, warnings };
    const strTab = symPtr + nSyms * 18;
    const imageBase = Number(pe.imageBase || 0);
    const secs = pe.sections || [];
    for (let i = 0; i < Math.min(nSyms, 500000); i++) {
      const e = symPtr + i * 18;
      const naux = r.u8(e + 17);
      const secNum = (r.u16(e + 12) << 16) >> 16;
      const type = r.u16(e + 14), cls = r.u8(e + 16), value = r.u32(e + 8);
      const isFunc = (type & 0x30) === 0x20;
      if (secNum > 0 && secNum <= secs.length && (cls === 2 || cls === 3) && (isFunc || cls === 2)) {
        const sec = secs[secNum - 1];
        const exec = (sec.characteristics & 0x20000000) || (sec.perm && sec.perm.indexOf('X') >= 0);
        if (exec) {
          let name;
          if (r.u32(e) === 0) name = nameAt(bytes, strTab + r.u32(e + 4), 512);
          else name = r.fixedStr ? r.fixedStr(e, 8) : r.cstr(e, 8);
          if (name && name[0] !== '.' && !(cls === 3 && !isFunc)) out.push({ address: imageBase + sec.virtualAddress + value, name });
        }
      }
      i += naux;
    }
  } catch (e) { warnings.push('PE symbol table: ' + (e.message || e)); }
  return { functions: out, warnings };
}

/** .pdata RUNTIME_FUNCTION entries: [{ start, end, chained }] (VA). x64 and ARM64. */
export function pePdata(bytes, pe) {
  const out = [];
  const warnings = [];
  try {
    const dir = (pe.dataDirs || [])[3];
    if (!dir || !dir.va || !dir.size) return { entries: out, warnings };
    const r = new Reader(bytes, true);
    const toOff = peRvaToOff(pe);
    const base = toOff(dir.va);
    if (base < 0) return { entries: out, warnings };
    const ib = Number(pe.imageBase || 0);
    if (pe.machine === 0x8664) {
      const n = Math.min(Math.floor(dir.size / 12), 1000000);
      for (let i = 0; i < n; i++) {
        const o = base + i * 12;
        if (o + 12 > bytes.length) break;
        const b = r.u32(o), e = r.u32(o + 4), u = r.u32(o + 8) & ~1;
        if (!b || e <= b) continue;
        const uo = toOff(u);
        const chained = uo >= 0 && ((r.u8(uo) >> 3) & 0x4) !== 0;
        out.push({ start: ib + b, end: ib + e, chained });
      }
    } else if (pe.machine === 0xaa64) {
      const n = Math.min(Math.floor(dir.size / 8), 1000000);
      for (let i = 0; i < n; i++) {
        const o = base + i * 8;
        if (o + 8 > bytes.length) break;
        const b = r.u32(o), u = r.u32(o + 4);
        if (!b) continue;
        let len = 0;
        if (u & 3) len = ((u >>> 2) & 0x7ff) * 4;
        else { const xo = toOff(u); if (xo >= 0) len = (r.u32(xo) & 0x3ffff) * 4; }
        out.push({ start: ib + b, end: len ? ib + b + len : null, chained: false });
      }
    }
  } catch (e) { warnings.push('PE unwind table: ' + (e.message || e)); }
  return { entries: out, warnings };
}

// ---- ELF ------------------------------------------------------------------

function elfSecByName(elf, name) { return (elf.sections || []).find((s) => s.name === name); }

/**
 * PLT / GOT names from .rela.plt (.rel.plt): { plt: Map(entryVA -> "name@plt"),
 * got: Map(slotVA -> "name") }.
 */
export function elfPlt(bytes, elf) {
  const plt = new Map(), got = new Map();
  const warnings = [];
  try {
    const is64 = elf.class === '64-bit';
    const le = !(elf.endian && elf.endian.indexOf('big') === 0);
    const r = new Reader(bytes, le);
    const rel = elfSecByName(elf, '.rela.plt') || elfSecByName(elf, '.rel.plt');
    if (!rel) return { plt, got, warnings };
    const isRela = rel.name === '.rela.plt';
    const dyn = (elf.sections || [])[rel.link];
    const str = dyn ? (elf.sections || [])[dyn.link] : null;
    if (!dyn || !str) return { plt, got, warnings };
    const ent = is64 ? (isRela ? 24 : 16) : (isRela ? 12 : 8);
    const symEnt = is64 ? 24 : 16;
    const names = [];
    const n = Math.min(Math.floor(Number(rel.size) / ent), 100000);
    for (let i = 0; i < n; i++) {
      const o = Number(rel.offset) + i * ent;
      if (o + ent > bytes.length) break;
      const off = is64 ? Number(r.u64(o)) : r.u32(o);
      const info = is64 ? r.u64(o + 8) : r.u32(o + 4);
      const symIdx = is64 ? Number(info >> 32n) : (info >>> 8);
      let name = '';
      if (symIdx) {
        const so = Number(dyn.offset) + symIdx * symEnt;
        name = nameAt(bytes, Number(str.offset) + r.u32(so), 256);
      }
      names.push(name);
      if (name) got.set(off, name);
    }
    // PLT entry addresses follow the ABI layout; only used when the section is
    // large enough to hold every entry.
    const m = elf.machine;
    const sec = elfSecByName(elf, '.plt.sec');
    const p = elfSecByName(elf, '.plt');
    let first = null, step = 0, sz = 0;
    if ((m === 0x3e || m === 0x03) && sec) { first = Number(sec.addr); step = 16; sz = Number(sec.size); }
    else if ((m === 0x3e || m === 0x03) && p) { first = Number(p.addr) + 16; step = 16; sz = Number(p.size) - 16; }
    else if (m === 0xb7 && p) { first = Number(p.addr) + 32; step = 16; sz = Number(p.size) - 32; }
    else if (m === 0x28 && p) { first = Number(p.addr) + 20; step = 12; sz = Number(p.size) - 20; }
    if (first != null && step && sz >= names.length * step) {
      names.forEach((nm, i) => { if (nm) plt.set(first + i * step, nm + '@plt'); });
    }
  } catch (e) { warnings.push('ELF PLT: ' + (e.message || e)); }
  return { plt, got, warnings };
}

/** .eh_frame_hdr search table: FDE initial locations (VA). */
export function elfEhFrameStarts(bytes, elf) {
  const out = [];
  try {
    const h = elfSecByName(elf, '.eh_frame_hdr');
    if (!h || !h.size) return out;
    const le = !(elf.endian && elf.endian.indexOf('big') === 0);
    const r = new Reader(bytes, le);
    const o = Number(h.offset), va = Number(h.addr);
    if (r.u8(o) !== 1) return out;
    const ptrEnc = r.u8(o + 1), cntEnc = r.u8(o + 2), tblEnc = r.u8(o + 3);
    const encSize = (enc) => { const f = enc & 0x0f; return f === 0x02 || f === 0x0a ? 2 : f === 0x03 || f === 0x0b ? 4 : f === 0x04 || f === 0x0c ? 8 : f === 0 ? (elf.class === '64-bit' ? 8 : 4) : -1; };
    const ps = encSize(ptrEnc);
    if (ps < 0 || cntEnc !== 0x03 || tblEnc !== 0x3b) return out;
    const count = r.u32(o + 4 + ps);
    const tbl = o + 8 + ps;
    for (let i = 0; i < Math.min(count, 2000000); i++) {
      const e = tbl + i * 8;
      if (e + 8 > bytes.length || e + 8 > o + Number(h.size)) break;
      out.push(va + (r.u32(e) | 0));
    }
  } catch { /* partial */ }
  return out;
}

// ---- Go function table (.gopclntab / __gopclntab) -------------------------

/**
 * Parse a Go 1.18+ pclntab at file offset `off` (length `size`):
 * [{ address, name, end }]. Older layouts are skipped (empty result).
 * textBase = address of the text section, used when the header has no base.
 */
export function parsePclntab(bytes, off, size, le = true, textBase = 0) {
  const out = [];
  try {
    const r = new Reader(bytes, le);
    const magic = r.u32(off);
    if (magic !== 0xfffffff0 && magic !== 0xfffffff1) return out;
    if (r.u8(off + 4) !== 0 || r.u8(off + 5) !== 0) return out;
    const ptr = r.u8(off + 7);
    if (ptr !== 4 && ptr !== 8) return out;
    const word = (k) => (ptr === 8 ? Number(r.u64(off + 8 + k * 8)) : r.u32(off + 8 + k * 4));
    const nfunc = word(0);
    // recent linkers leave textStart 0 in the file (set at run time from the
    // module data): entries are then offsets from the start of the text section
    const textStart = word(2) || textBase;
    const funcnameOff = word(3);
    const pclnOff = word(7);
    if (!nfunc || nfunc > 2000000 || pclnOff >= size || funcnameOff >= size) return out;
    const ft = off + pclnOff;
    for (let i = 0; i < nfunc; i++) {
      const e = ft + i * 8;
      if (e + 16 > off + size) break;
      const entry = r.u32(e), fo = r.u32(e + 4), next = r.u32(e + 8);
      const fn = ft + fo;
      const nameOff = r.u32(fn + 4) | 0;
      const name = nameOff >= 0 ? nameAt(bytes, off + funcnameOff + nameOff, 512) : '';
      out.push({ address: textStart + entry, name, end: textStart + next });
    }
  } catch { /* partial */ }
  return out;
}

export function elfPclntab(bytes, elf) {
  const s = elfSecByName(elf, '.gopclntab');
  if (!s || !s.size) return [];
  const le = !(elf.endian && elf.endian.indexOf('big') === 0);
  const t = elfSecByName(elf, '.text');
  return parsePclntab(bytes, Number(s.offset), Number(s.size), le, t ? Number(t.addr) : 0);
}

// ---- Mach-O ---------------------------------------------------------------

/**
 * Walk the load commands of a thin Mach-O: sections with flags and the
 * reserved fields, LC_SYMTAB, LC_DYSYMTAB and LC_FUNCTION_STARTS.
 */
export function machoLoadInfo(bytes, thin, sliceBase = 0) {
  const info = { sections: [], segments: [], symtab: null, dysymtab: null, functionStarts: null };
  const le = !(thin.endian && thin.endian.indexOf('big') === 0);
  const is64 = thin.class === '64-bit';
  const r = new Reader(bytes, le);
  let o = sliceBase + (is64 ? 32 : 28);
  for (let i = 0; i < Math.min(thin.ncmds || 0, 4096); i++) {
    if (o + 8 > bytes.length) break;
    const cmd = r.u32(o), cmdsize = r.u32(o + 4);
    if (cmdsize < 8) break;
    if (cmd === 0x19 || cmd === 0x1) {
      const s64 = cmd === 0x19;
      const segname = r.cstr(o + 8, 16);
      const vmaddr = s64 ? Number(r.u64(o + 24)) : r.u32(o + 24);
      const fileoff = s64 ? Number(r.u64(o + 40)) : r.u32(o + 32);
      const nsects = r.u32(o + (s64 ? 64 : 48));
      info.segments.push({ name: segname, vmaddr, fileoff });
      let so = o + (s64 ? 72 : 56);
      for (let k = 0; k < Math.min(nsects, 1024); k++) {
        const sectname = r.cstr(so, 16), seg = r.cstr(so + 16, 16);
        const addr = s64 ? Number(r.u64(so + 32)) : r.u32(so + 32);
        const size = s64 ? Number(r.u64(so + 40)) : r.u32(so + 36);
        const b = so + (s64 ? 48 : 40);
        const offset = r.u32(b), flags = r.u32(b + 16), reserved1 = r.u32(b + 20), reserved2 = r.u32(b + 24);
        info.sections.push({ segname: seg, sectname, addr, size, offset, flags, reserved1, reserved2 });
        so += s64 ? 80 : 68;
      }
    } else if (cmd === 0x2) {
      info.symtab = { symoff: r.u32(o + 8), nsyms: r.u32(o + 12), stroff: r.u32(o + 16), strsize: r.u32(o + 20) };
    } else if (cmd === 0xb) {
      info.dysymtab = { indirectsymoff: r.u32(o + 56), nindirectsyms: r.u32(o + 60) };
    } else if (cmd === 0x26) {
      info.functionStarts = { dataoff: r.u32(o + 8), datasize: r.u32(o + 12) };
    }
    o += cmdsize;
  }
  return info;
}

/** True when a Mach-O section holds instructions (section attributes or stub type). */
export function machoSectionIsCode(s) {
  return (s.flags & 0x80000000) !== 0 || (s.flags & 0x400) !== 0 || (s.flags & 0xff) === 0x8;
}

/**
 * Symbol stubs and pointer slots named through the indirect symbol table:
 * { stubs: Map(stubVA -> name), pointers: Map(slotVA -> name) }.
 */
export function machoIndirect(bytes, thin, sliceBase, info) {
  const stubs = new Map(), pointers = new Map();
  try {
    if (!info.symtab || !info.dysymtab) return { stubs, pointers };
    const le = !(thin.endian && thin.endian.indexOf('big') === 0);
    const is64 = thin.class === '64-bit';
    const r = new Reader(bytes, le);
    const nl = is64 ? 16 : 12;
    const { symoff, nsyms, stroff } = info.symtab;
    const { indirectsymoff, nindirectsyms } = info.dysymtab;
    const symName = (idx) => {
      if (idx >= nsyms) return '';
      return nameAt(bytes, sliceBase + stroff + r.u32(sliceBase + symoff + idx * nl), 512);
    };
    const indirect = (k) => (k < nindirectsyms ? r.u32(sliceBase + indirectsymoff + k * 4) : 0x80000000);
    const ptr = is64 ? 8 : 4;
    for (const s of info.sections) {
      const type = s.flags & 0xff;
      let step = 0, map = null;
      if (type === 0x8 && s.reserved2) { step = s.reserved2; map = stubs; }
      else if (type === 0x6 || type === 0x7 || type === 0x10) { step = ptr; map = pointers; }
      if (!map) continue;
      const count = Math.min(Math.floor(s.size / step), 200000);
      for (let k = 0; k < count; k++) {
        const idx = indirect(s.reserved1 + k);
        if (idx & 0xc0000000) continue; // INDIRECT_SYMBOL_LOCAL / ABS
        const nm = symName(idx);
        if (nm) map.set(s.addr + k * step, nm);
      }
    }
  } catch { /* partial */ }
  return { stubs, pointers };
}

/** LC_FUNCTION_STARTS addresses (VA). */
export function machoFunctionStarts(bytes, info, sliceBase = 0) {
  const out = [];
  if (!info.functionStarts) return out;
  const text = info.segments.find((g) => g.name === '__TEXT');
  if (!text) return out;
  let addr = text.vmaddr;
  let p = sliceBase + info.functionStarts.dataoff;
  const end = Math.min(p + info.functionStarts.datasize, bytes.length);
  while (p < end) {
    let v = 0, shift = 0, b;
    do { b = bytes[p++]; v += (b & 0x7f) * 2 ** shift; shift += 7; } while ((b & 0x80) && p < end && shift < 63);
    if (v === 0) break;
    addr += v;
    out.push(addr);
  }
  return out;
}

export function machoPclntab(bytes, thin, sliceBase, info) {
  const s = info.sections.find((x) => x.sectname === '__gopclntab');
  if (!s || !s.size) return [];
  const le = !(thin.endian && thin.endian.indexOf('big') === 0);
  const t = info.sections.find((x) => x.sectname === '__text');
  return parsePclntab(bytes, sliceBase + s.offset, s.size, le, t ? t.addr : 0);
}
