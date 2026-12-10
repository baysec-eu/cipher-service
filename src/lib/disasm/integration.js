/**
 * File Analyzer integration helpers.
 *
 * Given a whole PE / ELF / Mach-O image, these helpers pick the architecture
 * from the header, carve out the executable sections and the entry point, build
 * an address -> symbol-name map from the data the existing parsers produce
 * (PE imports/exports, ELF/Mach-O symbol tables), then run disassemble() so the
 * File Analyzer can show annotated code and surface the unambiguous suspicious
 * sequences disassemble() already reports.
 *
 * Nothing here throws: a malformed image yields a partial result with warnings.
 */

import { Reader } from '../binary/binUtils.js';
import { parsePE } from '../binary/peParser.js';
import { parseELF } from '../binary/elfParser.js';
import { parseMachO } from '../binary/machoParser.js';
import { disassemble } from './disassemble.js';
import {
  peCoffFunctions, pePdata, elfPlt, elfEhFrameStarts, elfPclntab, machoLoadInfo, machoSectionIsCode,
  machoIndirect, machoFunctionStarts, machoPclntab, nameAt
} from './sources.js';

// ---- architecture selection ---------------------------------------------

// ReadyToRun images built for another OS store machine ^ an OS constant
const R2R_OS = [0x4644, 0xadc4, 0x7b79, 0x1993, 0x1992];
const PE_MACHINES = new Set([0x8664, 0x014c, 0xaa64, 0x01c0, 0x01c4]);
export function archFromPE(pe) {
  let machine = pe.machine;
  if (!PE_MACHINES.has(machine)) { for (const k of R2R_OS) if (PE_MACHINES.has((machine ^ k) & 0xffff)) { machine = (machine ^ k) & 0xffff; break; } }
  switch (machine) {
    case 0x8664: return { arch: 'x86', mode: '64' };
    case 0x014c: return { arch: 'x86', mode: '32' };
    case 0xaa64: return { arch: 'arm64', mode: 'arm' };
    case 0x01c0: return { arch: 'arm', mode: 'arm' };
    case 0x01c4: return { arch: 'arm', mode: 'thumb' };
    default: return { error: 'No disassembler mapping for PE machine 0x' + (pe.machine || 0).toString(16) + '.' };
  }
}

export function archFromELF(elf) {
  const be = elf.endian && elf.endian.indexOf('big') === 0;
  const is64 = elf.class === '64-bit';
  switch (elf.machine) {
    case 0x3e: return { arch: 'x86', mode: '64' };
    case 0x03: return { arch: 'x86', mode: '32' };
    case 0xb7: return { arch: 'arm64', mode: 'arm' };
    case 0x28: return { arch: 'arm', mode: 'arm' };
    case 0x08: return { arch: 'mips', mode: (is64 ? 'mips64' : 'mips32') + (be ? 'be' : '') };
    case 0x14: return { arch: 'ppc', mode: 'ppc32be' };
    case 0x15: return { arch: 'ppc', mode: be ? 'ppc64be' : 'ppc64le' };
    case 0x02: return { arch: 'sparc', mode: is64 ? 'sparcv9' : 'sparc' };
    case 0x16: return { arch: 'sysz', mode: 'sysz' };
    case 0xf3: return { error: 'RISC-V is not supported by the vendored engine build.' };
    default: return { error: 'No disassembler mapping for ELF machine 0x' + (elf.machine || 0).toString(16) + '.' };
  }
}

// cpusubtype is not in the parsed model; pass the image bytes and the slice
// offset to tell arm64e (pointer-authentication ABI) from plain arm64.
export function machoCpuSubtype(bytes, thin, sliceBase = 0) {
  if (!bytes || bytes.length < sliceBase + 12) return null;
  const le = !(thin.endian && thin.endian.indexOf('big') === 0);
  return new Reader(bytes, le).u32(sliceBase + 8);
}

export function archFromMachO(thin, bytes, sliceBase = 0) {
  switch (thin.cputype >>> 0) {
    case 0x01000007: return { arch: 'x86', mode: '64' };
    case 7: return { arch: 'x86', mode: '32' };
    case 0x0100000c: { const st = machoCpuSubtype(bytes, thin, sliceBase); return { arch: 'arm64', mode: st != null && (st & 0xff) === 2 ? 'arm64e' : 'arm' }; }
    case 12: return { arch: 'arm', mode: 'arm' };
    case 0x01000012: return { arch: 'ppc', mode: 'ppc64be' };
    case 18: return { arch: 'ppc', mode: 'ppc32be' };
    default: return { error: 'No disassembler mapping for Mach-O cputype 0x' + (thin.cputype >>> 0).toString(16) + '.' };
  }
}

// ---- symbol maps ---------------------------------------------------------

// PE: build { importTargets: Map(iatVA -> "dll!func"), exportStarts: Map(VA -> name) }
// by re-reading the import and export directories with the parsed section table.
// parsePE keeps the names but not the IAT slot addresses, so we read them here.
export function peSymbols(bytes, pe) {
  const imports = new Map();   // IAT slot VA -> name (for `call [mem]` data refs)
  const exports = new Map();   // function VA -> export name (likely function starts)
  const warnings = [];
  try {
    const r = new Reader(bytes, true);
    const imageBase = Number(pe.imageBase || 0);
    const isPlus = !!pe.isPE32Plus;
    const sections = pe.sections || [];
    const rvaToOff = (rva) => {
      for (const s of sections) { const sz = Math.max(s.virtualSize, s.rawSize); if (rva >= s.virtualAddress && rva < s.virtualAddress + sz) return rva - s.virtualAddress + s.rawPointer; }
      return -1;
    };
    // imports (data dir 1): walk descriptors, read FirstThunk slots
    const impDir = (pe.dataDirs || [])[1];
    if (impDir && impDir.va) {
      const dbase = rvaToOff(impDir.va);
      if (dbase >= 0) {
        for (let d = 0; d < 4096; d++) {
          const desc = dbase + d * 20;
          if (desc + 20 > bytes.length) break;
          const oft = r.u32(desc + 0), nameRva = r.u32(desc + 12), ft = r.u32(desc + 16);
          if (oft === 0 && nameRva === 0 && ft === 0) break;
          const nameOff = rvaToOff(nameRva);
          const dll = nameOff >= 0 ? r.cstr(nameOff, 256) : '?';
          const intRva = oft || ft;              // names come from the INT
          const iatRva = ft || oft;              // addresses are the IAT (FirstThunk)
          const step = isPlus ? 8 : 4;
          const intOff = rvaToOff(intRva);
          if (intOff < 0) continue;
          for (let t = 0; t < 8192; t++) {
            const o = intOff + t * step;
            if (o + step > bytes.length) break;
            let val, isOrd, ord;
            if (isPlus) { const v = r.u64(o); if (v === 0n) break; isOrd = (v & 0x8000000000000000n) !== 0n; ord = Number(v & 0xffffn); val = Number(v & 0x7fffffffn); }
            else { const v = r.u32(o); if (v === 0) break; isOrd = (v & 0x80000000) !== 0; ord = v & 0xffff; val = v & 0x7fffffff; }
            let fname;
            if (isOrd) fname = dll + '!#' + ord;
            else { const ibn = rvaToOff(val); fname = ibn >= 0 ? dll + '!' + nameAt(bytes, ibn + 2, 256) : dll + '!?'; }
            const slotVA = imageBase + iatRva + t * step;
            imports.set(slotVA, fname);
          }
        }
      }
    }
    // exports (data dir 0)
    const expDir = (pe.dataDirs || [])[0];
    if (expDir && expDir.va) {
      const ebase = rvaToOff(expDir.va);
      if (ebase >= 0) {
        const numFuncs = r.u32(ebase + 20);
        const numNames = r.u32(ebase + 24);
        const addrFuncsRva = r.u32(ebase + 28);
        const addrNamesRva = r.u32(ebase + 32);
        const addrOrdRva = r.u32(ebase + 36);
        const afOff = rvaToOff(addrFuncsRva), anOff = rvaToOff(addrNamesRva), aoOff = rvaToOff(addrOrdRva);
        if (anOff >= 0 && aoOff >= 0 && afOff >= 0) {
          for (let i = 0; i < Math.min(numNames, 16384); i++) {
            const sRva = r.u32(anOff + i * 4); const sOff = rvaToOff(sRva);
            const ord = r.u16(aoOff + i * 2);
            if (ord >= numFuncs) continue;
            const funcRva = r.u32(afOff + ord * 4);
            if (sOff >= 0 && funcRva) exports.set(imageBase + funcRva, nameAt(bytes, sOff, 256));
          }
        }
      }
    }
  } catch (e) { warnings.push('PE symbol extraction: ' + (e.message || e)); }
  return { imports, exports, warnings };
}

// ELF: value -> name for FUNC/OBJECT symbols, read straight from SYMTAB/DYNSYM,
// plus PLT entry names ("puts@plt"), GOT slot names and, for Go images, the
// .gopclntab function table (names survive stripping).
export function elfSymbols(bytes, elf) {
  const map = new Map();
  const funcs = new Set(); // FUNC symbol addresses (code entry points)
  const sizes = new Map(); // FUNC address -> size (when the table records one)
  const warnings = [];
  let plt = new Map(), pclntab = [];
  try {
    const is64 = elf.class === '64-bit';
    const le = !(elf.endian && elf.endian.indexOf('big') === 0);
    const r = new Reader(bytes, le);
    const step = is64 ? 24 : 16;
    const thumb = elf.machine === 0x28;
    for (const s of elf.sections || []) {
      if (s.type !== 2 && s.type !== 11) continue; // SYMTAB, DYNSYM
      const str = (elf.sections || [])[s.link];
      const strBase = str ? str.offset : -1;
      if (strBase < 0) continue;
      const count = Math.floor(s.size / step);
      for (let i = 1; i < Math.min(count, 200000); i++) {
        const o = s.offset + i * step;
        if (o + step > bytes.length) break;
        let nameOff, info, value, size, shndx;
        if (is64) { nameOff = r.u32(o); info = r.u8(o + 4); shndx = r.u16(o + 6); value = Number(r.u64(o + 8)); size = Number(r.u64(o + 16)); }
        else { nameOff = r.u32(o); value = r.u32(o + 4); size = r.u32(o + 8); info = r.u8(o + 12); shndx = r.u16(o + 14); }
        const type = info & 0xf; // 2=FUNC, 10=IFUNC, 1=OBJECT
        const isFunc = type === 2 || type === 10;
        if ((isFunc || type === 1) && value && nameOff && shndx !== 0) {
          if (isFunc && thumb) value &= ~1;
          const nm = nameAt(bytes, strBase + nameOff, 256);
          if (nm && !map.has(value)) map.set(value, nm);
          if (isFunc) { funcs.add(value); if (size && !sizes.has(value)) sizes.set(value, size); }
        }
      }
    }
    const p = elfPlt(bytes, elf); warnings.push(...p.warnings);
    plt = p.plt;
    for (const [a, n] of p.plt) if (!map.has(a)) map.set(a, n);
    for (const [a, n] of p.got) if (!map.has(a)) map.set(a, n);
    pclntab = validPclntab(elfPclntab(bytes, elf), elfExecSections(bytes, elf));
    for (const f of pclntab) { if (f.name && !map.has(f.address)) map.set(f.address, f.name); funcs.add(f.address); }
  } catch (e) { warnings.push('ELF symbol extraction: ' + (e.message || e)); }
  return { map, funcs, sizes, plt, pclntab, warnings };
}

// A Go function table is used only when (nearly) all of its entries land in
// the executable sections (position-independent builds store a relocated base).
function validPclntab(list, execs) {
  if (!list.length) return [];
  const inExec = (a) => execs.some((x) => a >= x.va && a < x.va + x.bytes.length);
  let hit = 0;
  for (const f of list) if (inExec(f.address)) hit++;
  return hit / list.length >= 0.9 ? list.filter((f) => inExec(f.address)) : [];
}

// Mach-O: n_value -> symbol name for defined symbols (LC_SYMTAB), plus symbol
// stubs and pointer slots named through the indirect symbol table, the
// LC_FUNCTION_STARTS table and, for Go images, the __gopclntab function table.
// sliceBase is the offset of this thin image within the file (0 if thin).
export function machoSymbols(bytes, thin, sliceBase = 0) {
  const map = new Map();
  const warnings = [];
  let stubs = new Map(), functionStarts = [], pclntab = [], info = null;
  try {
    const le = !(thin.endian && thin.endian.indexOf('big') === 0);
    const is64 = thin.class === '64-bit';
    const r = new Reader(bytes, le);
    info = machoLoadInfo(bytes, thin, sliceBase);
    if (info.symtab) {
      const symoff = sliceBase + info.symtab.symoff;
      const nsyms = info.symtab.nsyms;
      const stroff = sliceBase + info.symtab.stroff;
      const nl = is64 ? 16 : 12;
      for (let k = 0; k < Math.min(nsyms, 400000); k++) {
        const e = symoff + k * nl;
        if (e + nl > bytes.length) break;
        const strx = r.u32(e);
        const ntype = r.u8(e + 4);
        const value = is64 ? Number(r.u64(e + 8)) : r.u32(e + 8);
        if (ntype & 0xe0) continue;             // N_STAB debug entries
        if ((ntype & 0x0e) !== 0xe) continue;   // only N_SECT (defined in a section)
        if (!value) continue;
        const nm = nameAt(bytes, stroff + strx, 512);
        if (nm && !map.has(value)) map.set(value, nm);
      }
    }
    const ind = machoIndirect(bytes, thin, sliceBase, info);
    stubs = ind.stubs;
    for (const [a, n] of ind.stubs) if (!map.has(a)) map.set(a, n);
    for (const [a, n] of ind.pointers) if (!map.has(a)) map.set(a, n);
    functionStarts = machoFunctionStarts(bytes, info, sliceBase);
    pclntab = validPclntab(machoPclntab(bytes, thin, sliceBase, info), machoExecSections(bytes, thin, sliceBase));
    for (const f of pclntab) if (f.name && !map.has(f.address)) map.set(f.address, f.name);
  } catch (e) { warnings.push('Mach-O symbol extraction: ' + (e.message || e)); }
  return { map, stubs, functionStarts, pclntab, warnings };
}

// ---- executable sections -------------------------------------------------

function peExecSections(bytes, pe) {
  const imageBase = Number(pe.imageBase || 0);
  const out = [];
  for (const s of pe.sections || []) {
    const exec = (s.characteristics & 0x20000000) || (s.perm && s.perm.indexOf('X') >= 0);
    if (!exec || !s.rawSize) continue;
    // the loader maps VirtualSize bytes; raw data past it is file alignment fill
    const len = s.virtualSize > 0 && s.virtualSize < s.rawSize ? s.virtualSize : s.rawSize;
    const end = Math.min(s.rawPointer + len, bytes.length);
    if (s.rawPointer >= bytes.length) continue;
    out.push({ name: s.name || '(unnamed)', va: imageBase + s.virtualAddress, bytes: bytes.subarray(s.rawPointer, end) });
  }
  return out;
}

function elfExecSections(bytes, elf) {
  const out = [];
  for (const s of elf.sections || []) {
    if (s.type !== 1) continue;                 // PROGBITS
    if (!/EXEC/.test(s.flags || '')) continue;
    if (!s.size || s.offset <= 0) continue;
    const end = Math.min(s.offset + s.size, bytes.length);
    if (s.offset >= bytes.length) continue;
    out.push({ name: s.name || '(unnamed)', va: Number(s.addr), bytes: bytes.subarray(s.offset, end) });
  }
  return out;
}

const MACHO_DATA_SECT = /^__(const|cstring|ustring|unwind_info|eh_frame|gcc_except_tab|oslogstring|objc_|swift5_|info_plist|literal|dof_|cfstring|ptrauth|rodata|gopclntab|gosymtab|typelink|itablink)/;

// Code sections of a Mach-O: the section attributes say which ones hold
// instructions (S_ATTR_PURE_INSTRUCTIONS / S_ATTR_SOME_INSTRUCTIONS, symbol
// stubs). Only when no section carries those attributes does the name-based
// rule (executable segment minus known data sections) apply.
function machoExecSections(bytes, thin, sliceBase = 0) {
  const out = [];
  let info = null;
  try { info = machoLoadInfo(bytes, thin, sliceBase); } catch { info = null; }
  const flagged = info ? info.sections.filter(machoSectionIsCode) : [];
  if (flagged.length) {
    const segs = new Map(info.segments.map((g) => [g.name, g]));
    for (const sc of flagged) {
      const g = segs.get(sc.segname);
      if (!sc.size) continue;
      const fileOff = sliceBase + (sc.offset || (g ? sc.addr - g.vmaddr + g.fileoff : -1));
      if (fileOff < sliceBase || fileOff >= bytes.length) continue;
      const end = Math.min(fileOff + sc.size, bytes.length);
      out.push({ name: sc.segname + ',' + sc.sectname, va: sc.addr, bytes: bytes.subarray(fileOff, end) });
    }
    return out;
  }
  const segByName = new Map();
  for (const seg of thin.segments || []) segByName.set(seg.name, seg);
  for (const sect of thin.sections || []) {
    const seg = segByName.get(sect.segment);
    if (!seg || (seg.prot || '').indexOf('X') < 0) continue;
    // __TEXT is executable but also holds constants, strings and unwind tables
    if (MACHO_DATA_SECT.test(String(sect.section).replace(/\0+/g, ''))) continue;
    const addr = Number(sect.addr), size = Number(sect.size);
    if (!size) continue;
    const fileOff = sliceBase + (addr - Number(seg.vmaddr) + Number(seg.fileoff));
    if (fileOff < 0 || fileOff >= bytes.length) continue;
    const end = Math.min(fileOff + size, bytes.length);
    out.push({ name: (sect.segment + ',' + sect.section).replace(/\0+/g, ''), va: addr, bytes: bytes.subarray(fileOff, end) });
  }
  return out;
}

/**
 * execSectionsFor(bytes, format, model, sliceBase) -> [{ name, va, off, len }]
 * The executable sections of a parsed image with their file offsets (format
 * 'pe' | 'elf' | 'macho'; model = parsePE / parseELF / thin Mach-O result).
 */
export function execSectionsFor(bytes, format, model, sliceBase = 0) {
  const list = format === 'pe' ? peExecSections(bytes, model) : format === 'elf' ? elfExecSections(bytes, model) : machoExecSections(bytes, model, sliceBase);
  return list.map((x) => ({ name: x.name, va: x.va, off: x.bytes.byteOffset - bytes.byteOffset, len: x.bytes.length }));
}

// ---- top-level ----------------------------------------------------------

/**
 * detectFormat(bytes) -> 'pe' | 'elf' | 'macho' | 'macho-fat' | null
 */
export function detectFormat(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'pe';
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return 'elf';
  const be = bytes.length >= 4 ? ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0 : 0;
  if (be === 0xcafebabe || be === 0xcafebabf) return 'macho-fat';
  const le = bytes.length >= 4 ? ((bytes[3] << 24) | (bytes[2] << 16) | (bytes[1] << 8) | bytes[0]) >>> 0 : 0;
  if ([0xfeedface, 0xfeedfacf].includes(be) || [0xfeedface, 0xfeedfacf].includes(le)) return 'macho';
  return null;
}

/**
 * imageContext(bytes, opts) -> {
 *   ok, format, formatLabel, archSel, execs:[{name, va, bytes}], symbols: Map,
 *   seeds:[VA], entry, functions:[{ address, source, name?, end? }],
 *   heuristics, warnings
 * }
 * Everything disassemble() needs for a whole PE / ELF / Mach-O image: the
 * architecture, the code sections, address -> name map and the function
 * starts from every table the image carries (entry point, exports, symbol
 * tables, unwind tables, function-start tables, stubs, section starts).
 * `heuristics` is false when an authoritative function table is present, so
 * the after-return guess is not layered on top of it.
 */
export function imageContext(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) { try { bytes = new Uint8Array(bytes); } catch { return { ok: false, warnings: ['Error: input is not a byte array.'] }; } }
  const fmt = detectFormat(bytes);
  if (!fmt) return { ok: false, format: null, warnings: ['Error: not a recognised PE, ELF or Mach-O image.'] };
  const warnings = [];
  const functions = [];
  const fn = (address, source, name, end) => { if (Number.isFinite(address) && address > 0) functions.push({ address, source, ...(name ? { name } : {}), ...(end ? { end } : {}) }); };
  let archSel, execs = [], symbols = new Map(), entryVA = null, formatLabel = fmt, seeds = [], heuristics = true;
  const vaMap = []; // { va, off, size }: every file-backed section, for reading referenced data

  if (fmt === 'pe') {
    const pe = parsePE(bytes);
    if (pe.error) return { ok: false, format: 'pe', warnings: ['Error: ' + pe.error] };
    archSel = archFromPE(pe);
    if (archSel.error) return { ok: false, format: 'pe', warnings: ['Error: ' + archSel.error] };
    const sym = peSymbols(bytes, pe); warnings.push(...sym.warnings);
    symbols = new Map([...sym.imports, ...sym.exports]);
    seeds = [...sym.exports.keys()]; // import IAT slots are data, not code roots
    execs = peExecSections(bytes, pe);
    const ib = Number(pe.imageBase || 0);
    for (const sc of pe.sections || []) if (sc.rawSize) vaMap.push({ va: ib + sc.virtualAddress, off: sc.rawPointer, size: sc.virtualSize > 0 ? Math.min(sc.virtualSize, sc.rawSize) : sc.rawSize });
    entryVA = pe.entryPoint ? Number(pe.imageBase || 0) + pe.entryPoint : null;
    for (const [a, n] of sym.exports) fn(a, 'export', n);
    const coff = peCoffFunctions(bytes, pe); warnings.push(...coff.warnings);
    for (const f of coff.functions) { fn(f.address, 'symbol', f.name); if (!symbols.has(f.address)) symbols.set(f.address, f.name); }
    const pd = pePdata(bytes, pe); warnings.push(...pd.warnings);
    for (const e of pd.entries) fn(e.start, e.chained ? 'unwind-chained' : 'unwind', null, e.end);
    // .pdata omits leaf functions: the after-return guess still runs, but never
    // inside a function range the table records
  } else if (fmt === 'elf') {
    const elf = parseELF(bytes);
    if (elf.error) return { ok: false, format: 'elf', warnings: ['Error: ' + elf.error] };
    archSel = archFromELF(elf);
    if (archSel.error) return { ok: false, format: 'elf', warnings: ['Error: ' + archSel.error] };
    const sym = elfSymbols(bytes, elf); warnings.push(...sym.warnings);
    symbols = sym.map;
    seeds = [...sym.funcs];
    execs = elfExecSections(bytes, elf);
    for (const sc of elf.sections || []) if (sc.type !== 8 && Number(sc.addr) > 0 && Number(sc.size) > 0) vaMap.push({ va: Number(sc.addr), off: Number(sc.offset), size: Number(sc.size) });
    entryVA = Number(elf.entry || 0) || null;
    const fromPcln = new Map(sym.pclntab.map((f) => [f.address, f]));
    for (const a of sym.funcs) {
      const p = fromPcln.get(a);
      if (p && !sym.sizes.has(a)) fn(a, 'pclntab', p.name, p.end);
      else fn(a, 'symbol', symbols.get(a), sym.sizes.has(a) ? a + sym.sizes.get(a) : null);
    }
    for (const [a, n] of sym.plt) fn(a, 'stub', n);
    for (const a of elfEhFrameStarts(bytes, elf)) fn(a, 'ehframe');
    // a symbol table that names functions (or a Go function table) is authoritative
    if (sym.funcs.size >= 8) heuristics = false;
  } else { // macho / macho-fat
    const mo = parseMachO(bytes);
    if (mo.error) return { ok: false, format: 'macho', warnings: ['Error: ' + mo.error] };
    let thin = mo, sliceBase = 0, pick = null;
    if (mo.fat) {
      const want = (opts.sliceCpu || '').toLowerCase();
      // default slice: the native one on current hardware (arm64 / arm64e) when present
      pick = mo.arches.find((x) => /arm64/i.test(x.cpuName || '') && x.slice && !x.slice.error) || mo.arches[0];
      if (want) {
        const m = mo.arches.find((x) => (x.cpuName || '').toLowerCase() === want) || mo.arches.find((x) => (x.cpuName || '').toLowerCase().includes(want));
        if (m) pick = m;
      }
      if (!pick || !pick.slice || pick.slice.error) return { ok: false, format: 'macho-fat', warnings: ['Error: could not parse selected slice.'] };
      thin = pick.slice; sliceBase = pick.offset;
    }
    archSel = archFromMachO(thin, bytes, sliceBase);
    if (archSel.error) return { ok: false, format: 'macho', warnings: ['Error: ' + archSel.error] };
    if (pick) formatLabel = 'macho-fat (' + (archSel.mode === 'arm64e' ? 'arm64e' : pick.cpuName) + ')';
    else if (archSel.mode === 'arm64e') formatLabel = 'macho (arm64e)';
    const sym = machoSymbols(bytes, thin, sliceBase); warnings.push(...sym.warnings);
    symbols = sym.map;
    execs = machoExecSections(bytes, thin, sliceBase);
    try { for (const sc of machoLoadInfo(bytes, thin, sliceBase).sections) if (sc.offset && sc.size && (sc.flags & 0xff) !== 1) vaMap.push({ va: sc.addr, off: sliceBase + sc.offset, size: sc.size }); } catch { /* partial */ }
    const inExec = (a) => execs.some((x) => a >= x.va && a < x.va + x.bytes.length);
    seeds = [...sym.map.keys()].filter(inExec);
    // LC_MAIN stores the entry as a FILE offset within the slice; map it to a VA
    // through the segment that contains it.
    const eo = thin.entryOffset;
    if (typeof eo === 'bigint' || typeof eo === 'number') {
      const off = Number(eo);
      const seg = (thin.segments || []).find((g) => Number(g.filesize) > 0 && off >= Number(g.fileoff) && off < Number(g.fileoff) + Number(g.filesize));
      entryVA = seg ? Number(seg.vmaddr) + off - Number(seg.fileoff) : null;
    }
    const pcln = new Map(sym.pclntab.map((f) => [f.address, f]));
    for (const a of seeds) {
      if (sym.stubs.has(a)) fn(a, 'stub', sym.stubs.get(a));
      else if (pcln.has(a)) fn(a, 'pclntab', pcln.get(a).name, pcln.get(a).end);
      else fn(a, 'symbol', sym.map.get(a));
    }
    for (const a of sym.functionStarts) fn(a, 'function-starts', symbols.get(a));
    if (sym.functionStarts.length || sym.pclntab.length) heuristics = false;
  }

  if (opts.symbols) { for (const [k, v] of toEntries(opts.symbols)) symbols.set(Number(k), v); }
  if (entryVA != null) fn(entryVA, 'entry', symbols.get(entryVA));
  for (const sec of execs) fn(sec.va, 'section', symbols.get(sec.va));
  symbolExtents(functions, execs);
  const readString = makeStringReader(bytes, vaMap, execs);
  return { ok: true, format: fmt, formatLabel, archSel, execs, symbols, seeds, entry: entryVA, functions, heuristics, warnings, vaMap, readString };
}

// A function start without a recorded size extends to the next known start
// (or the end of its section), so no guessed start is ever placed inside it.
function symbolExtents(functions, execs) {
  // only a real symbol table (or the Go function table) is dense enough for this
  const named = functions.filter((f) => f.source === 'symbol' || f.source === 'pclntab');
  if (named.length < 8) return;
  const starts = [...new Set(functions.filter((f) => f.source !== 'section').map((f) => f.address))].sort((a, b) => a - b);
  const next = (a) => { let lo = 0, hi = starts.length - 1, r = null; while (lo <= hi) { const m = (lo + hi) >> 1; if (starts[m] > a) { r = starts[m]; hi = m - 1; } else lo = m + 1; } return r; };
  for (const f of functions) {
    if (f.end || (f.source !== 'symbol' && f.source !== 'pclntab')) continue;
    const sec = execs.find((x) => f.address >= x.va && f.address < x.va + x.bytes.length);
    if (!sec) continue;
    const n = next(f.address);
    f.end = Math.min(n == null ? Infinity : n, sec.va + sec.bytes.length);
    f.extent = true; // end derived from the next start, not recorded
  }
}

// readString(va): text at a data address outside the code sections, or null:
// NUL-terminated (or 120+ byte) ASCII / valid UTF-8, UTF-16LE or UTF-32LE, of at least
// 4 characters, where at least 90% of the characters are printable.
let utf8Fatal = null;
function makeStringReader(bytes, vaMap, execs) {
  const maps = vaMap.slice().sort((a, b) => a.va - b.va);
  const inCode = (a) => execs.some((x) => a >= x.va && a < x.va + x.bytes.length);
  const printable = (cp) => (cp >= 0x20 && cp !== 0x7f && !(cp >= 0x80 && cp < 0xa0) && cp !== 0xfffd && !(cp >= 0xd800 && cp < 0xe000)) || cp === 9 || cp === 10 || cp === 13;
  const good = (s) => { const cps = [...s]; if (cps.length < 4) return false; let p = 0; for (const c of cps) if (printable(c.codePointAt(0))) p++; return p / cps.length >= 0.9; };
  return (va) => {
    if (!Number.isFinite(va) || inCode(va)) return null;
    const m = maps.find((x) => va >= x.va && va < x.va + x.size);
    if (!m) return null;
    const off = m.off + (va - m.va), lim = Math.min(bytes.length, m.off + m.size, off + 241);
    // 8-bit: ASCII or UTF-8
    let k = off;
    while (k < lim && bytes[k] !== 0 && k - off < 240) k++;
    if (k - off >= 4 && (k < lim ? bytes[k] === 0 : k - off >= 120)) {
      let s = null;
      try { if (!utf8Fatal) utf8Fatal = new TextDecoder('utf-8', { fatal: true }); s = utf8Fatal.decode(bytes.subarray(off, k)); } catch { s = null; }
      if (s != null && good(s)) return s.length > 120 ? s.slice(0, 120) : s;
    }
    // UTF-16LE
    let u = '', j = off;
    while (j + 1 < lim && (bytes[j] | bytes[j + 1]) !== 0 && u.length < 120) { u += String.fromCharCode(bytes[j] | (bytes[j + 1] << 8)); j += 2; }
    if (u.length >= 4 && (j + 1 >= lim || (bytes[j] === 0 && bytes[j + 1] === 0) || u.length >= 60)) {
      let ok = true;
      for (let i = 0; i < u.length; i++) { const c = u.charCodeAt(i); if (c >= 0xd800 && c < 0xdc00) { const d = u.charCodeAt(i + 1); if (!(d >= 0xdc00 && d < 0xe000)) { ok = false; break; } i++; } else if (c >= 0xdc00 && c < 0xe000) { ok = false; break; } }
      // UTF-16 text must not look like 8-bit text read two bytes at a time
      if (ok && good(u) && [...u].filter((c) => c.charCodeAt(0) < 0x80).length >= u.length * 0.5) return u;
    }
    // UTF-32LE (wchar_t on macOS / Linux)
    let w = '', q = off, n = 0;
    while (q + 3 < lim && n < 120) {
      const cp = (bytes[q] | (bytes[q + 1] << 8) | (bytes[q + 2] << 16) | (bytes[q + 3] << 24)) >>> 0;
      if (cp === 0) break;
      if (cp > 0x10ffff || (cp >= 0xd800 && cp < 0xe000)) { w = ''; break; }
      w += String.fromCodePoint(cp); q += 4; n++;
    }
    if (n >= 4 && w && (q + 3 >= lim || (bytes[q] | bytes[q + 1] | bytes[q + 2] | bytes[q + 3]) === 0 || n >= 60) && good(w)) return w;
    return null;
  };
}

/**
 * binaryFunctionStarts(bytes, opts) -> { ok, functions, symbols, heuristics, entry, warnings }
 * The function-start sources of a whole image (see imageContext), ready to
 * pass to disassemble() as { functions, heuristics, symbols } for any range of
 * its code.
 */
export function binaryFunctionStarts(bytes, opts = {}) {
  const c = imageContext(bytes, opts);
  if (!c.ok) return { ok: false, functions: [], symbols: new Map(), heuristics: true, entry: null, warnings: c.warnings };
  return { ok: true, functions: c.functions, symbols: c.symbols, heuristics: c.heuristics, entry: c.entry, arch: c.archSel, warnings: c.warnings };
}

/**
 * disassembleBinary(bytes, opts) -> async {
 *   ok, format, arch, archLabel, entry, sections:[{name, va, size, result}],
 *   symbolsUsed, warnings
 * }
 * opts: { maxSectionBytes=2_000_000, symbols (extra address->name overrides),
 *         sliceCpu (fat Mach-O: 'x86'|'arm64'|...; default first slice) }
 * result per section is the full disassemble() return.
 */
export async function disassembleBinary(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) { try { bytes = new Uint8Array(bytes); } catch { return { ok: false, warnings: ['Error: input is not a byte array.'] }; } }
  const c = imageContext(bytes, opts);
  if (!c.ok) return { ok: false, format: c.format, warnings: c.warnings };
  const maxBytes = Number(opts.maxSectionBytes || 2000000);
  const { archSel, symbols, seeds, functions, heuristics } = c;
  const sections = [];
  for (const sec of c.execs) {
    let secBytes = sec.bytes, truncated = false;
    if (secBytes.length > maxBytes) { secBytes = secBytes.subarray(0, maxBytes); truncated = true; }
    const result = await disassemble(secBytes, { arch: archSel.arch, mode: archSel.mode, base: sec.va, symbols, entry: c.entry, seeds, functions, heuristics, readString: c.readString });
    if (truncated) result.errors.push('Section larger than maxSectionBytes (' + maxBytes + '); disassembled the first ' + maxBytes + ' bytes. Raise maxSectionBytes to cover all of it.');
    sections.push({ name: sec.name, va: sec.va, size: sec.bytes.length, disassembledBytes: secBytes.length, truncated, result });
  }
  const r0 = sections[0] && sections[0].result;
  return {
    ok: true, format: c.formatLabel, arch: archSel.arch, archLabel: (r0 && r0.archLabel) || archSel.arch, modeLabel: (r0 && r0.stats && r0.stats.mode) || '',
    entry: c.entry, sections, symbolsUsed: symbols.size, functionCount: sections.reduce((n, s) => n + ((s.result.functionStarts || []).length), 0), warnings: c.warnings
  };
}

function toEntries(src) {
  if (src instanceof Map) return [...src];
  if (Array.isArray(src)) return src.map((e) => [e.address, e.name]);
  return Object.keys(src).map((k) => [k, src[k]]);
}
