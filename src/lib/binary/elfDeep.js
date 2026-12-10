/**
 * Deep ELF analysis (browser-safe, pure JS): security properties, full dynamic
 * section, symbol tables with GNU symbol versioning, notes, DWARF producers,
 * relocations, init/fini arrays, capability tagging, import hash, telfhash
 * symbol string, packer (UPX) checks and anomalies.
 *
 * ELF32 / ELF64, little and big endian. Every read is bounds-checked; malformed
 * input yields a partial result plus `warnings`, never an exception.
 *
 * Entry point: analyzeELFDeep(bytes) -> structured object (async because the
 * optional TLSH module is loaded lazily). Report functions take the catalogue
 * string input and return text.
 */

import { toBytes, md5Hex } from './binUtils.js';
import { D_TAG_COMMON, D_TAG_MIPS, D_TAG_AARCH64, DT_FLAGS, DT_FLAGS_1, E_MACHINE, SH_TYPE, P_TYPE, OSABI,
  RELOC_X86_64, RELOC_I386, RELOC_AARCH64, RELOC_ARM, RELOC_MIPS, RELOC_PPC, RELOC_PPC64, RELOC_S390X, RELOC_LOONGARCH } from './elfConstants.js';
import { demangle } from './demangle.js';
import { LINUX_RULES, matchCapabilities, asciiStrings, goEvidence, matchGoRules, goSummaryLines, goPackageOf } from './capabilityTables.js';
import { guardOps } from '../docs/triageUtils.js';
import { trimEndNul } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// low level reader
// ---------------------------------------------------------------------------
class R {
  constructor(bytes, le) {
    this.b = bytes; this.le = le; this.n = bytes.length;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  ok(o, s) { return Number.isInteger(o) && o >= 0 && o + s <= this.n; }
  u8(o) { return this.ok(o, 1) ? this.b[o] : 0; }
  u16(o) { return this.ok(o, 2) ? this.dv.getUint16(o, this.le) : 0; }
  u32(o) { return this.ok(o, 4) ? this.dv.getUint32(o, this.le) : 0; }
  i32(o) { return this.ok(o, 4) ? this.dv.getInt32(o, this.le) : 0; }
  u64b(o) { return this.ok(o, 8) ? this.dv.getBigUint64(o, this.le) : 0n; }
  i64b(o) { return this.ok(o, 8) ? this.dv.getBigInt64(o, this.le) : 0n; }
  u64(o) { return Number(this.u64b(o)); }
  str(o, max = 65536) {
    if (!this.ok(o, 1)) return '';
    let e = o; const lim = Math.min(this.n, o + max);
    while (e < lim && this.b[e] !== 0) e++;
    let s = '';
    for (let i = o; i < e; i += 0x2000) s += String.fromCharCode.apply(null, this.b.subarray(i, Math.min(e, i + 0x2000)));
    return s;
  }
}

const hx = (v) => '0x' + (typeof v === 'bigint' ? v.toString(16) : Math.max(0, Math.trunc(Number(v) || 0)).toString(16));
const SHN = { 0: 'UND', 0xfff1: 'ABS', 0xfff2: 'COMMON', 0xffff: 'XINDEX' };
const ST_TYPE = { 0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE', 5: 'COMMON', 6: 'TLS', 10: 'GNU_IFUNC', 13: 'LOPROC', 15: 'HIPROC' };
const ST_BIND = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK', 10: 'GNU_UNIQUE' };
const ST_VIS = { 0: 'DEFAULT', 1: 'INTERNAL', 2: 'HIDDEN', 3: 'PROTECTED' };
const SHF = { 0x1: 'WRITE', 0x2: 'ALLOC', 0x4: 'EXECINSTR', 0x10: 'MERGE', 0x20: 'STRINGS', 0x40: 'INFO_LINK', 0x80: 'LINK_ORDER',
  0x100: 'OS_NONCONFORMING', 0x200: 'GROUP', 0x400: 'TLS', 0x800: 'COMPRESSED', 0x200000: 'GNU_RETAIN', 0x80000000: 'EXCLUDE' };
const E_TYPE = { 0: 'NONE', 1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE' };
const EXTRA_SH = { 0x70000001: 'ARM_EXIDX/X86_64_UNWIND', 0x70000003: 'ARM_ATTRIBUTES', 0x70000006: 'MIPS_REGINFO', 0x7000002a: 'MIPS_ABIFLAGS',
  0x6fffff4c: 'LLVM_LINKER_OPTIONS', 0x6fff4c03: 'LLVM_ADDRSIG', 0x6fff4c0c: 'LLVM_CALL_GRAPH_PROFILE', 0x6fff4c06: 'LLVM_SYMPART' };
const EXTRA_PT = { 0x6474e554: 'GNU_SFRAME', 0x65a3dbe6: 'OPENBSD_RANDOMIZE', 0x65a3dbe7: 'OPENBSD_WXNEEDED', 0x65a41be6: 'OPENBSD_BOOTDATA',
  0x70000000: 'LOPROC(ARM_ARCHEXT/MIPS_REGINFO)', 0x70000001: 'ARM_EXIDX/MIPS_RTPROC', 0x70000002: 'MIPS_OPTIONS', 0x70000003: 'MIPS_ABIFLAGS', 0x6474e553: 'GNU_PROPERTY' };
const STR_TAGS = new Set([1, 14, 15, 29, 0x7ffffffd, 0x7fffffff, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc]);
const COMPRESS = { 1: 'zlib', 2: 'zstd' };

function machineRelocTable(m) {
  switch (m) {
    case 62: return RELOC_X86_64; case 3: return RELOC_I386; case 183: return RELOC_AARCH64; case 40: return RELOC_ARM;
    case 8: case 10: return RELOC_MIPS; case 20: return RELOC_PPC; case 21: return RELOC_PPC64; case 22: return RELOC_S390X;
    case 258: return RELOC_LOONGARCH; default: return null;
  }
}

function dtName(tag, machine) {
  if (D_TAG_COMMON[tag] && !(tag >= 0x70000000 && tag < 0x80000000)) return D_TAG_COMMON[tag];
  if (machine === 8 && D_TAG_MIPS[tag]) return D_TAG_MIPS[tag];
  if (machine === 183 && D_TAG_AARCH64[tag]) return D_TAG_AARCH64[tag];
  if (D_TAG_COMMON[tag]) return D_TAG_COMMON[tag];
  if (tag >= 0x60000000 && tag < 0x70000000) return 'LOOS+0x' + (tag - 0x60000000).toString(16);
  if (tag >= 0x70000000 && tag < 0x80000000) return 'LOPROC+0x' + (tag - 0x70000000).toString(16);
  return 'UNKNOWN(' + hx(tag) + ')';
}

function flagNames(v, map) {
  const out = []; let rest = v >>> 0;
  for (const k of Object.keys(map)) { const b = Number(k) >>> 0; if (b && (v & b) >>> 0 === b) { out.push(map[k]); rest = (rest & ~b) >>> 0; } }
  if (rest) out.push(hx(rest));
  return out;
}

function lazyInflate() { return import('fflate'); }
function lazyZstd() { return import('fzstd'); }

// ---------------------------------------------------------------------------
// core structure parse (headers, sections, segments)
// ---------------------------------------------------------------------------
function parseCore(bytes) {
  const warnings = [];
  if (!(bytes instanceof Uint8Array)) return { error: 'Input is not a byte array.' };
  if (bytes.length < 52) return { error: 'File too small to be ELF.' };
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) return { error: 'Not an ELF file (missing \\x7fELF magic).' };
  const cls = bytes[4], data = bytes[5];
  if (cls !== 1 && cls !== 2) warnings.push('Invalid EI_CLASS ' + cls + ', assuming ' + (cls === 2 ? '64' : '32') + '-bit.');
  if (data !== 1 && data !== 2) warnings.push('Invalid EI_DATA ' + data + ', assuming little-endian.');
  const is64 = cls === 2, le = data !== 2;
  const r = new R(bytes, le);
  const A = is64 ? 8 : 4;
  const addr = (o) => is64 ? r.u64(o) : r.u32(o);
  const h = { class: is64 ? 'ELF64' : 'ELF32', endian: le ? 'little' : 'big', osabi: bytes[7], osabiName: OSABI[bytes[7]] || hx(bytes[7]), abiVersion: bytes[8] };
  h.type = r.u16(16); h.typeName = E_TYPE[h.type] || hx(h.type);
  h.machine = r.u16(18); h.machineName = E_MACHINE[h.machine] || hx(h.machine);
  h.version = r.u32(20);
  if (is64) {
    h.entry = r.u64(24); h.phoff = r.u64(32); h.shoff = r.u64(40); h.flags = r.u32(48); h.ehsize = r.u16(52);
    h.phentsize = r.u16(54); h.phnum = r.u16(56); h.shentsize = r.u16(58); h.shnum = r.u16(60); h.shstrndx = r.u16(62);
  } else {
    h.entry = r.u32(24); h.phoff = r.u32(28); h.shoff = r.u32(32); h.flags = r.u32(36); h.ehsize = r.u16(40);
    h.phentsize = r.u16(42); h.phnum = r.u16(44); h.shentsize = r.u16(46); h.shnum = r.u16(48); h.shstrndx = r.u16(50);
  }
  const SHSZ = is64 ? 64 : 40, PHSZ = is64 ? 56 : 32;
  // extended numbering via section 0
  if (h.shoff && r.ok(h.shoff, SHSZ)) {
    const s0size = is64 ? r.u64(h.shoff + 32) : r.u32(h.shoff + 20);
    const s0link = is64 ? r.u32(h.shoff + 40) : r.u32(h.shoff + 24);
    const s0info = is64 ? r.u32(h.shoff + 44) : r.u32(h.shoff + 28);
    if (h.shnum === 0 && s0size) h.shnum = s0size;
    if (h.shstrndx === 0xffff) h.shstrndx = s0link;
    if (h.phnum === 0xffff && s0info) h.phnum = s0info;
  }

  const segments = [];
  if (h.phnum && h.phentsize && h.phentsize < PHSZ) warnings.push('e_phentsize ' + h.phentsize + ' smaller than the standard ' + PHSZ + '.');
  const phStep = h.phentsize >= PHSZ ? h.phentsize : PHSZ;
  if (h.phnum && (!r.ok(h.phoff, 1) || h.phnum * phStep > bytes.length)) warnings.push('Program header table lies outside the file (phoff ' + hx(h.phoff) + ', phnum ' + h.phnum + ').');
  for (let i = 0; i < h.phnum; i++) {
    const o = h.phoff + i * phStep;
    if (!r.ok(o, PHSZ)) { warnings.push('Program header table truncated at entry ' + i + ' of ' + h.phnum + '.'); break; }
    let s;
    if (is64) s = { type: r.u32(o), flags: r.u32(o + 4), offset: r.u64(o + 8), vaddr: r.u64(o + 16), paddr: r.u64(o + 24), filesz: r.u64(o + 32), memsz: r.u64(o + 40), align: r.u64(o + 48) };
    else s = { type: r.u32(o), offset: r.u32(o + 4), vaddr: r.u32(o + 8), paddr: r.u32(o + 12), filesz: r.u32(o + 16), memsz: r.u32(o + 20), flags: r.u32(o + 24), align: r.u32(o + 28) };
    s.index = i;
    s.typeName = P_TYPE[s.type] || EXTRA_PT[s.type] || hx(s.type);
    s.perm = ((s.flags & 4) ? 'R' : '-') + ((s.flags & 2) ? 'W' : '-') + ((s.flags & 1) ? 'X' : '-');
    segments.push(s);
  }

  const sections = [];
  if (h.shnum && h.shentsize && h.shentsize < SHSZ) warnings.push('e_shentsize ' + h.shentsize + ' smaller than the standard ' + SHSZ + '.');
  const shStep = h.shentsize >= SHSZ ? h.shentsize : SHSZ;
  if (h.shnum && h.shnum * shStep > bytes.length) warnings.push('Section header count ' + h.shnum + ' cannot fit in the file.');
  for (let i = 0; i < h.shnum; i++) {
    const o = h.shoff + i * shStep;
    if (!r.ok(o, SHSZ)) { warnings.push('Section header table truncated at entry ' + i + ' of ' + h.shnum + '.'); break; }
    let s;
    if (is64) s = { nameOff: r.u32(o), type: r.u32(o + 4), flags: r.u64(o + 8), addr: r.u64(o + 16), offset: r.u64(o + 24), size: r.u64(o + 32), link: r.u32(o + 40), info: r.u32(o + 44), addralign: r.u64(o + 48), entsize: r.u64(o + 56) };
    else s = { nameOff: r.u32(o), type: r.u32(o + 4), flags: r.u32(o + 8), addr: r.u32(o + 12), offset: r.u32(o + 16), size: r.u32(o + 20), link: r.u32(o + 24), info: r.u32(o + 28), addralign: r.u32(o + 32), entsize: r.u32(o + 36) };
    s.index = i;
    s.typeName = SH_TYPE[s.type] || EXTRA_SH[s.type] || hx(s.type);
    s.flagNames = flagNames(Number(BigInt.asUintN(32, BigInt(Math.trunc(s.flags) || 0))), SHF);
    sections.push(s);
  }
  const shstr = sections[h.shstrndx];
  if (sections.length && !shstr) warnings.push('e_shstrndx ' + h.shstrndx + ' does not reference a section.');
  for (const s of sections) {
    s.name = shstr && s.nameOff < shstr.size ? r.str(shstr.offset + s.nameOff, Math.max(0, shstr.size - s.nameOff)) : '';
    if (s.type !== 8 && s.type !== 0 && s.size > 0 && !r.ok(s.offset, s.size)) {
      s.outOfFile = true;
      warnings.push('Section [' + s.index + '] ' + (s.name || '?') + ' data (offset ' + hx(s.offset) + ', size ' + hx(s.size) + ') extends past end of file.');
    }
  }

  const loads = segments.filter(s => s.type === 1);
  const vaToOff = (va) => {
    for (const s of loads) if (va >= s.vaddr && va < s.vaddr + s.filesz) return s.offset + (va - s.vaddr);
    for (const s of sections) if (s.addr && s.type !== 8 && va >= s.addr && va < s.addr + s.size) return s.offset + (va - s.addr);
    return -1;
  };
  const secOfVa = (va) => sections.find(s => (s.flags & 2) && s.size > 0 && va >= s.addr && va < s.addr + s.size) || null;
  const segOfVa = (va) => loads.find(s => va >= s.vaddr && va < s.vaddr + s.memsz) || null;
  return { bytes, r, is64, le, A, addr, h, segments, sections, warnings, vaToOff, secOfVa, segOfVa };
}

// ---------------------------------------------------------------------------
// dynamic section
// ---------------------------------------------------------------------------
function parseDynamic(c) {
  const { r, is64, sections, segments, warnings, h } = c;
  const pt = segments.find(s => s.type === 2);
  const sh = sections.find(s => s.type === 6);
  let off = -1, size = 0, source = null;
  if (pt && r.ok(pt.offset, 1)) { off = pt.offset; size = pt.filesz; source = 'PT_DYNAMIC'; }
  else if (sh && r.ok(sh.offset, 1)) { off = sh.offset; size = sh.size; source = '.dynamic'; }
  if (off < 0) return null;
  const step = is64 ? 16 : 8;
  const raw = [];
  for (let o = off; o + step <= off + size; o += step) {
    if (!r.ok(o, step)) { warnings.push('Dynamic section truncated.'); break; }
    const tag = is64 ? Number(BigInt.asIntN(64, r.u64b(o))) : r.i32(o);
    const valB = is64 ? r.u64b(o + 8) : BigInt(r.u32(o + 4));
    raw.push({ tag, valB, val: Number(valB) });
    if (tag === 0) break;
  }
  const get = (t) => raw.find(e => e.tag === t);
  const all = (t) => raw.filter(e => e.tag === t);
  // string table: DT_STRTAB address, else link of .dynamic section
  let strOff = -1, strSize = 0;
  const dStr = get(5), dStrSz = get(10);
  if (dStr) { strOff = c.vaToOff(dStr.val); strSize = dStrSz ? dStrSz.val : 0; }
  if (strOff < 0 && sh && sections[sh.link]) { strOff = sections[sh.link].offset; strSize = sections[sh.link].size; }
  if (strOff < 0 && raw.some(e => STR_TAGS.has(e.tag))) warnings.push('Dynamic string table could not be located; string tags left unresolved.');
  const dstr = (v) => {
    if (strOff < 0) return null;
    if (strSize && v >= strSize) return null;
    return r.str(strOff + v, strSize ? strSize - v : 65536);
  };
  const entries = raw.map(e => {
    const name = dtName(e.tag, h.machine);
    const ent = { tag: e.tag, tagHex: hx(e.tag >>> 0 === e.tag ? e.tag : BigInt.asUintN(64, BigInt(e.tag))), name, value: hx(e.valB) };
    if (STR_TAGS.has(e.tag)) { const s = dstr(e.val); ent.string = s; if (s === null) ent.note = 'string offset out of range'; }
    if (e.tag === 30) ent.flags = flagNames(e.val, DT_FLAGS);
    if (e.tag === 0x6ffffffb) ent.flags = flagNames(e.val, DT_FLAGS_1);
    if (e.tag === 20) ent.pltrel = e.val === 7 ? 'RELA' : e.val === 17 ? 'REL' : hx(e.val);
    if ([2, 8, 9, 10, 11, 18, 19, 27, 28, 33, 35, 37, 0x6ffffff9, 0x6ffffffa, 0x6ffffffd, 0x6fffffff].includes(e.tag)) ent.decimal = e.val;
    return ent;
  });
  const strings = (t) => all(t).map(e => dstr(e.val)).filter(s => s != null);
  const flags = get(30) ? get(30).val : 0, flags1 = get(0x6ffffffb) ? get(0x6ffffffb).val : 0;
  return {
    source, offset: off, size, entries, raw, get, all, strOff, strSize, dstr,
    needed: strings(1), soname: strings(14)[0] || null,
    rpath: strings(15), runpath: strings(29),
    flags, flags1, bindNow: !!get(24) || !!(flags & 8) || !!(flags1 & 1), textrel: !!get(22) || !!(flags & 4),
    hasDebug: !!get(21)
  };
}

// ---------------------------------------------------------------------------
// symbol tables + versions
// ---------------------------------------------------------------------------
function readSymbols(c, off, size, entsize, strOff, strSize, kind) {
  const { r, is64, sections, warnings } = c;
  const step = entsize >= (is64 ? 24 : 16) ? entsize : (is64 ? 24 : 16);
  const out = [];
  if (!r.ok(off, 0) || size <= 0) return out;
  const n = Math.floor(size / step);
  if (off + n * step > r.n) warnings.push(kind + ' symbol table truncated (' + n + ' entries declared).');
  for (let i = 0; i < n; i++) {
    const o = off + i * step;
    if (!r.ok(o, is64 ? 24 : 16)) break;
    let nameOff, info, other, shndx, value, sz;
    if (is64) { nameOff = r.u32(o); info = r.u8(o + 4); other = r.u8(o + 5); shndx = r.u16(o + 6); value = r.u64(o + 8); sz = r.u64(o + 16); }
    else { nameOff = r.u32(o); value = r.u32(o + 4); sz = r.u32(o + 8); info = r.u8(o + 12); other = r.u8(o + 13); shndx = r.u16(o + 14); }
    const name = nameOff && (!strSize || nameOff < strSize) && strOff >= 0 ? r.str(strOff + nameOff, strSize ? strSize - nameOff : 65536) : '';
    const type = info & 0xf, bind = info >> 4, vis = other & 3;
    let section;
    if (SHN[shndx]) section = SHN[shndx];
    else if (shndx >= 0xff00) section = hx(shndx);
    else section = sections[shndx] ? (sections[shndx].name || ('[' + shndx + ']')) : ('[' + shndx + ']');
    out.push({ index: i, name, value: hx(value), valueNum: value, size: sz, type: ST_TYPE[type] || String(type), bind: ST_BIND[bind] || String(bind),
      visibility: ST_VIS[vis], shndx, section });
  }
  return out;
}

function gnuHashCount(c, off) {
  const { r, A } = c;
  const nb = r.u32(off), symoff = r.u32(off + 4), bloomSize = r.u32(off + 8);
  const buckets = off + 16 + bloomSize * A;
  if (!r.ok(buckets, nb * 4)) return 0;
  let max = 0;
  for (let i = 0; i < nb; i++) max = Math.max(max, r.u32(buckets + i * 4));
  if (max < symoff) return symoff;
  const chain = buckets + nb * 4;
  let i = max;
  while (r.ok(chain + (i - symoff) * 4, 4)) { if (r.u32(chain + (i - symoff) * 4) & 1) break; i++; }
  return i + 1;
}

function parseVersions(c, dyn, verSecs) {
  const { r, warnings } = c;
  const names = { 0: '*local*', 1: '*global*' };
  const needs = []; const defs = [];
  const str = (v) => dyn ? dyn.dstr(v) : (verSecs.strOff >= 0 ? r.str(verSecs.strOff + v) : '');
  const walkNeed = (off, cnt) => {
    let o = off; const seen = new Set();
    for (let i = 0; (cnt ? i < cnt : true) && r.ok(o, 16) && !seen.has(o); i++) {
      seen.add(o);
      const ver = r.u16(o), n = r.u16(o + 2), file = r.u32(o + 4), aux = r.u32(o + 8), next = r.u32(o + 12);
      const entry = { version: ver, file: str(file), versions: [] };
      let a = o + aux; const seenA = new Set();
      for (let j = 0; j < n && r.ok(a, 16) && !seenA.has(a); j++) {
        seenA.add(a);
        const hash = r.u32(a), fl = r.u16(a + 4), other = r.u16(a + 6), nm = r.u32(a + 8), anext = r.u32(a + 12);
        const vname = str(nm);
        entry.versions.push({ name: vname, index: other, hash: hx(hash), weak: !!(fl & 2) });
        names[other] = vname;
        if (!anext) break; a += anext;
      }
      needs.push(entry);
      if (!next) break; o += next;
    }
  };
  const walkDef = (off, cnt) => {
    let o = off; const seen = new Set();
    for (let i = 0; (cnt ? i < cnt : true) && r.ok(o, 20) && !seen.has(o); i++) {
      seen.add(o);
      const ver = r.u16(o), fl = r.u16(o + 2), ndx = r.u16(o + 4), n = r.u16(o + 6), hash = r.u32(o + 8), aux = r.u32(o + 12), next = r.u32(o + 16);
      const auxNames = [];
      let a = o + aux; const seenA = new Set();
      for (let j = 0; j < n && r.ok(a, 8) && !seenA.has(a); j++) {
        seenA.add(a);
        auxNames.push(str(r.u32(a)));
        const an = r.u32(a + 4); if (!an) break; a += an;
      }
      defs.push({ version: ver, index: ndx, base: !!(fl & 1), weak: !!(fl & 2), name: auxNames[0] || '', parents: auxNames.slice(1), hash: hx(hash) });
      if (auxNames[0]) names[ndx] = auxNames[0];
      if (!next) break; o += next;
    }
  };
  if (verSecs.needOff >= 0) walkNeed(verSecs.needOff, verSecs.needCnt);
  if (verSecs.defOff >= 0) walkDef(verSecs.defOff, verSecs.defCnt);
  if ((verSecs.needOff >= 0 && !needs.length) || (verSecs.defOff >= 0 && !defs.length)) warnings.push('Symbol version tables present but unreadable.');
  return { names, needs, defs };
}

function parseSymbolsAll(c, dyn) {
  const { r, sections, warnings } = c;
  const tables = [];
  for (const s of sections) {
    if (s.type !== 2 && s.type !== 11) continue;
    const strS = sections[s.link];
    const syms = readSymbols(c, s.offset, s.outOfFile ? Math.max(0, r.n - s.offset) : s.size, s.entsize, strS ? strS.offset : -1, strS ? strS.size : 0, s.name || (s.type === 2 ? '.symtab' : '.dynsym'));
    tables.push({ section: s.name || (s.type === 2 ? 'SYMTAB' : 'DYNSYM'), kind: s.type === 2 ? 'symtab' : 'dynsym', index: s.index, symbols: syms });
  }
  // dynsym from the dynamic segment when section headers are missing
  let dynsymFromDynamic = false;
  if (!tables.some(t => t.kind === 'dynsym') && dyn && dyn.get(6)) {
    const off = c.vaToOff(dyn.get(6).val);
    let count = 0;
    if (dyn.get(4)) { const ho = c.vaToOff(dyn.get(4).val); if (ho >= 0) count = r.u32(ho + 4); }
    if (!count && dyn.get(0x6ffffef5)) { const go = c.vaToOff(dyn.get(0x6ffffef5).val); if (go >= 0) count = gnuHashCount(c, go); }
    if (off >= 0 && count) {
      const ent = dyn.get(11) ? dyn.get(11).val : (c.is64 ? 24 : 16);
      tables.push({ section: '(dynamic DT_SYMTAB)', kind: 'dynsym', index: -1, symbols: readSymbols(c, off, count * ent, ent, dyn.strOff, dyn.strSize, 'DT_SYMTAB') });
      dynsymFromDynamic = true;
    } else if (off >= 0) warnings.push('DT_SYMTAB present but the symbol count could not be derived (no usable DT_HASH / DT_GNU_HASH).');
  }
  // versions
  const verSecs = { needOff: -1, needCnt: 0, defOff: -1, defCnt: 0, symOff: -1, strOff: -1 };
  const vneed = sections.find(s => s.type === 0x6ffffffe), vdef = sections.find(s => s.type === 0x6ffffffd), vsym = sections.find(s => s.type === 0x6fffffff);
  if (vneed) { verSecs.needOff = vneed.offset; verSecs.needCnt = vneed.info; if (sections[vneed.link]) verSecs.strOff = sections[vneed.link].offset; }
  if (vdef) { verSecs.defOff = vdef.offset; verSecs.defCnt = vdef.info; if (sections[vdef.link]) verSecs.strOff = sections[vdef.link].offset; }
  if (vsym) verSecs.symOff = vsym.offset;
  if (dyn) {
    if (verSecs.needOff < 0 && dyn.get(0x6ffffffe)) { verSecs.needOff = c.vaToOff(dyn.get(0x6ffffffe).val); verSecs.needCnt = dyn.get(0x6fffffff) ? dyn.get(0x6fffffff).val : 0; }
    if (verSecs.defOff < 0 && dyn.get(0x6ffffffc)) { verSecs.defOff = c.vaToOff(dyn.get(0x6ffffffc).val); verSecs.defCnt = dyn.get(0x6ffffffd) ? dyn.get(0x6ffffffd).val : 0; }
    if (verSecs.symOff < 0 && dyn.get(0x6ffffff0)) verSecs.symOff = c.vaToOff(dyn.get(0x6ffffff0).val);
  }
  const versions = parseVersions(c, dyn && dyn.strOff >= 0 ? dyn : null, verSecs);
  const dynT = tables.find(t => t.kind === 'dynsym');
  if (dynT && verSecs.symOff >= 0) {
    for (const s of dynT.symbols) {
      const o = verSecs.symOff + s.index * 2;
      if (!r.ok(o, 2)) break;
      const v = r.u16(o), idx = v & 0x7fff, hidden = !!(v & 0x8000);
      s.versionIndex = idx;
      if (idx > 1) {
        const vn = versions.names[idx];
        s.version = vn || ('#' + idx);
        s.versionHidden = hidden;
        s.versioned = s.shndx === 0 ? s.name + '@' + s.version : s.name + (hidden ? '@' : '@@') + s.version;
      }
    }
  }
  // demangle
  let demangled = 0;
  for (const t of tables) for (const s of t.symbols) {
    if (!s.name) continue;
    const d = demangle(s.name);
    if (d && d !== s.name) { s.demangled = d; demangled++; }
  }
  const dynsym = dynT ? dynT.symbols : [];
  const isImport = (s) => s.shndx === 0 && s.name && s.index > 0;
  const imports = dynsym.filter(isImport);
  const verNames = new Set(versions.defs.map(d => d.name));
  // version-definition marker symbols (ABS, named after a version node) are not real exports
  const exports = dynsym.filter(s => s.shndx !== 0 && s.name && (s.bind === 'GLOBAL' || s.bind === 'WEAK' || s.bind === 'GNU_UNIQUE')
    && (s.visibility === 'DEFAULT' || s.visibility === 'PROTECTED') && s.type !== 'SECTION' && s.type !== 'FILE'
    && !(s.shndx === 0xfff1 && verNames.has(s.name)));
  const symtab = tables.find(t => t.kind === 'symtab');
  const staticUndefined = !dynT && symtab ? symtab.symbols.filter(isImport) : [];
  return { tables, imports, exports, staticUndefined, versions, dynsymFromDynamic, demangledCount: demangled };
}

// ---------------------------------------------------------------------------
// notes
// ---------------------------------------------------------------------------
const NOTE_GNU = { 1: 'NT_GNU_ABI_TAG', 2: 'NT_GNU_HWCAP', 3: 'NT_GNU_BUILD_ID', 4: 'NT_GNU_GOLD_VERSION', 5: 'NT_GNU_PROPERTY_TYPE_0' };
const ABI_OS = { 0: 'Linux', 1: 'Hurd', 2: 'Solaris', 3: 'FreeBSD', 4: 'NetBSD', 5: 'Syllable', 6: 'NaCl' };

function decodeGnuProperty(c, off, len) {
  const { r, is64 } = c;
  const props = []; let o = off; const end = off + len; const al = is64 ? 8 : 4;
  while (o + 8 <= end && r.ok(o, 8)) {
    const type = r.u32(o), sz = r.u32(o + 4);
    const d = o + 8;
    const p = { type: hx(type) };
    const v = sz >= 4 ? r.u32(d) : 0;
    if (type === 0xc0000002 && c.h.machine === 62 || type === 0xc0000002 && c.h.machine === 3) { p.name = 'X86_FEATURE_1_AND'; p.features = flagNames(v, { 1: 'IBT', 2: 'SHSTK' }); }
    else if (type === 0xc0000000 && c.h.machine === 183) { p.name = 'AARCH64_FEATURE_1_AND'; p.features = flagNames(v, { 1: 'BTI', 2: 'PAC', 4: 'GCS' }); }
    else if (type === 0xc0008002) { p.name = 'X86_ISA_1_NEEDED'; p.value = hx(v); p.features = flagNames(v, { 1: 'x86-64-baseline', 2: 'x86-64-v2', 4: 'x86-64-v3', 8: 'x86-64-v4' }); }
    else if (type === 0xc0010001) { p.name = 'X86_FEATURE_2_USED'; p.value = hx(v); }
    else if (type === 0xc0010002) { p.name = 'X86_ISA_1_USED (or FEATURE_2)'; p.value = hx(v); }
    else if (type === 1) { p.name = 'STACK_SIZE'; p.value = hx(is64 ? r.u64(d) : v); }
    else if (type === 2) { p.name = 'NO_COPY_ON_PROTECTED'; }
    else if (type === 0xb0008000) { p.name = '1_NEEDED'; p.value = hx(v); }
    else { p.value = hx(v); }
    props.push(p);
    o = d + Math.ceil(sz / al) * al;
    if (sz === 0 && type === 0) break;
  }
  return props;
}

function parseNotes(c) {
  const { r, sections, segments } = c;
  const regions = []; const seen = new Set();
  for (const s of sections) if (s.type === 7 && !s.outOfFile) regions.push({ off: s.offset, size: s.size, align: s.addralign, where: s.name || 'NOTE section' });
  for (const p of segments) if (p.type === 4) regions.push({ off: p.offset, size: p.filesz, align: p.align, where: 'PT_NOTE segment ' + p.index });
  const notes = [];
  for (const g of regions) {
    const al = g.align === 8 ? 8 : 4;
    let o = g.off; const end = Math.min(g.off + g.size, r.n);
    while (o + 12 <= end) {
      const namesz = r.u32(o), descsz = r.u32(o + 4), type = r.u32(o + 8);
      if (namesz > end - o || descsz > end - o) break;
      const name = trimEndNul(r.str(o + 12, namesz));
      const descOff = o + 12 + Math.ceil(namesz / al) * al;
      const next = descOff + Math.ceil(descsz / al) * al;
      if (descOff + descsz > end) break;
      const key = o + ':' + type;
      if (!seen.has(key)) {
        seen.add(key);
        const desc = r.b.subarray(descOff, descOff + descsz);
        const n = { name, type, typeHex: hx(type), descSize: descsz, where: g.where, descHex: Array.from(desc, x => x.toString(16).padStart(2, '0')).join('') };
        if (name === 'GNU') {
          n.typeName = NOTE_GNU[type] || null;
          if (type === 1 && descsz >= 16) { n.os = ABI_OS[r.u32(descOff)] || String(r.u32(descOff)); n.abi = [r.u32(descOff + 4), r.u32(descOff + 8), r.u32(descOff + 12)].join('.'); n.text = 'OS: ' + n.os + ', minimum kernel ABI ' + n.abi; }
          else if (type === 3) { n.buildId = n.descHex; n.text = 'Build ID ' + n.descHex; }
          else if (type === 4) { n.text = 'Gold linker version ' + r.str(descOff, descsz); }
          else if (type === 5) { n.properties = decodeGnuProperty(c, descOff, descsz); n.text = n.properties.map(p => (p.name || p.type) + (p.features ? ' [' + p.features.join(', ') + ']' : p.value ? ' ' + p.value : '')).join('; '); }
        } else if (name === 'Go' && type === 4) { n.typeName = 'GO_BUILDID'; n.goBuildId = r.str(descOff, descsz); n.text = 'Go build ID ' + n.goBuildId; }
        else if (name === 'Android' && type === 1 && descsz >= 4) { n.typeName = 'ANDROID_IDENT'; n.text = 'Android API level ' + r.u32(descOff); }
        else if ((name === 'FreeBSD' || name === 'NetBSD' || name === 'OpenBSD') && type === 1 && descsz >= 4) { n.typeName = 'ABI_TAG'; n.text = name + ' ABI version ' + r.u32(descOff); }
        else if (name === 'FDO' && type === 0xcafe1a7e) { n.typeName = 'FDO_PACKAGING_METADATA'; n.text = r.str(descOff, descsz); }
        else if (name === 'stapsdt' && type === 3) { n.typeName = 'STAPSDT (static probe)'; }
        notes.push(n);
      }
      if (next <= o) break;
      o = next;
    }
  }
  return notes;
}

// ---------------------------------------------------------------------------
// section data access (with decompression)
// ---------------------------------------------------------------------------
async function sectionData(c, s, warnings) {
  const { r, is64 } = c;
  if (!s || s.type === 8 || s.outOfFile) return null;
  let data = r.b.subarray(s.offset, s.offset + s.size);
  if (s.flags & 0x800) {
    const hs = is64 ? 24 : 12;
    if (data.length < hs) return null;
    const rr = new R(data, c.le);
    const type = rr.u32(0), size = is64 ? rr.u64(8) : rr.u32(4);
    try {
      if (type === 1) { const { unzlibSync } = await lazyInflate(); data = unzlibSync(data.subarray(hs)); }
      else if (type === 2) { const { decompress } = await lazyZstd(); data = decompress(data.subarray(hs)); }
      else { warnings.push('Section ' + s.name + ' uses unknown compression type ' + type + '.'); return null; }
      if (data.length !== size) warnings.push('Section ' + s.name + ' decompressed to ' + data.length + ' bytes, header says ' + size + '.');
    } catch (e) { warnings.push('Section ' + s.name + ' (' + (COMPRESS[type] || type) + ') failed to decompress: ' + e.message); return null; }
  } else if (s.name.startsWith('.zdebug') && data.length > 12 && String.fromCharCode(...data.subarray(0, 4)) === 'ZLIB') {
    try { const { unzlibSync } = await lazyInflate(); data = unzlibSync(data.subarray(12)); }
    catch (e) { warnings.push('Section ' + s.name + ' failed to decompress: ' + e.message); return null; }
  }
  return data;
}

// Relocatable objects keep .debug_info string offsets in relocations; apply
// the absolute data relocations (S + A) so DWARF strings resolve.
const ABS_RELOC = { 62: { 1: 8, 10: 4, 11: 4 }, 3: { 1: 4 }, 183: { 257: 8, 258: 4 }, 40: { 2: 4 }, 8: { 2: 4, 18: 8 }, 21: { 38: 8, 1: 4 },
  22: { 4: 4, 22: 8 }, 243: { 1: 4, 2: 8 }, 258: { 1: 4, 2: 8 } };
function applyObjectRelocs(c, target, data, warns) {
  const { r, is64, sections, h } = c;
  const sizes = ABS_RELOC[h.machine];
  const rels = sections.filter(s => (s.type === 4 || s.type === 9) && s.info === target.index && !s.outOfFile);
  if (!rels.length) return data;
  if (!sizes) { warns.push('Relocations against ' + target.name + ' not applied (unsupported machine).'); return data; }
  const out = new Uint8Array(data);
  const dv = new DataView(out.buffer);
  for (const rs of rels) {
    const rela = rs.type === 4;
    const sym = sections[rs.link];
    const step = rs.entsize || (is64 ? (rela ? 24 : 16) : (rela ? 12 : 8));
    for (let o = rs.offset; o + step <= rs.offset + rs.size; o += step) {
      let off, type, si, add = 0;
      if (is64) { off = r.u64(o); const info = r.u64b(o + 8); type = h.machine === 8 ? r.u8(o + 15) : Number(info & 0xffffffffn); si = h.machine === 8 ? r.u32(o + 8) : Number(info >> 32n); if (rela) add = Number(r.i64b(o + 16)); }
      else { off = r.u32(o); const info = r.u32(o + 4); type = info & 0xff; si = info >>> 8; if (rela) add = r.i32(o + 8); }
      const size = sizes[type];
      if (!size || off + size > out.length) continue;
      let sv = 0;
      if (sym) { const so = sym.offset + si * (is64 ? 24 : 16); sv = is64 ? r.u64(so + 8) : r.u32(so + 4); }
      const cur = rela ? 0 : (size === 8 ? Number(dv.getBigUint64(off, c.le)) : dv.getUint32(off, c.le));
      const val = sv + add + cur;
      if (size === 8) dv.setBigUint64(off, BigInt.asUintN(64, BigInt(val)), c.le); else dv.setUint32(off, val >>> 0, c.le);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// DWARF: producer / CU names
// ---------------------------------------------------------------------------
function uleb(b, p) { let res = 0, shift = 0, byte; do { if (p.o >= b.length) { p.bad = true; return res; } byte = b[p.o++]; res += (byte & 0x7f) * Math.pow(2, shift); shift += 7; } while (byte & 0x80 && shift < 70); return res; }
function sleb(b, p) { let res = 0, shift = 0, byte; do { if (p.o >= b.length) { p.bad = true; return res; } byte = b[p.o++]; res += (byte & 0x7f) * Math.pow(2, shift); shift += 7; } while (byte & 0x80 && shift < 70); if (shift < 53 && (byte & 0x40)) res -= Math.pow(2, shift); return res; }
const DW_LANG = { 1: 'C89', 2: 'C', 4: 'C++', 0xc: 'C99', 0x16: 'Go', 0x1c: 'Rust', 0x1d: 'C11', 0x1a: 'C++11', 0x21: 'C++14', 0x2c: 'C17', 0x1e: 'Swift', 0x10: 'ObjC', 0x11: 'ObjC++', 0x8: 'Fortran90', 0xe: 'Fortran95', 0x13: 'D', 0x8001: 'Mips_Assembler', 0x22: 'Fortran03', 0x23: 'Fortran08', 0x25: 'Zig', 0x26: 'Crystal', 0x29: 'C++17', 0x2a: 'C++20', 0x2b: 'C23', 0x0d: 'Ada95', 0x1b: 'Dylan', 0x9: 'Pascal83', 0x24: 'RenderScript', 0x28: 'Kotlin', 0x7: 'Cobol85' };

function parseDwarf(info, abbrev, strSec, lineStr, strOffs, le, warnings) {
  const units = [];
  const rd = new R(info, le);
  const ab = abbrev ? new R(abbrev, le) : null;
  const sstr = strSec ? new R(strSec, le) : null;
  const lstr = lineStr ? new R(lineStr, le) : null;
  const soff = strOffs ? new R(strOffs, le) : null;
  const abbrevCache = new Map();
  const loadAbbrev = (off) => {
    if (abbrevCache.has(off)) return abbrevCache.get(off);
    const m = new Map();
    if (!abbrev) return m;
    const p = { o: off };
    let guard = 0;
    while (p.o < abbrev.length && guard++ < 1e6) {
      const code = uleb(abbrev, p); if (!code || p.bad) break;
      const tag = uleb(abbrev, p); const children = abbrev[p.o++];
      const attrs = [];
      for (;;) {
        const at = uleb(abbrev, p), form = uleb(abbrev, p);
        if (p.bad || (!at && !form)) break;
        const a = { at, form };
        if (form === 0x21) a.implicit = sleb(abbrev, p);
        attrs.push(a);
      }
      m.set(code, { tag, children, attrs });
      if (p.bad) break;
    }
    abbrevCache.set(off, m);
    return m;
  };
  let o = 0; let guard = 0;
  while (o + 11 <= info.length && guard++ < 1e6) {
    const start = o;
    let len = rd.u32(o), off64 = false; o += 4;
    if (len === 0xffffffff) { len = rd.u64(o); o += 8; off64 = true; }
    if (len === 0 || o + len > info.length) { if (len) warnings.push('DWARF unit at ' + hx(start) + ' has length past the end of .debug_info.'); break; }
    const end = o + len;
    const version = rd.u16(o); o += 2;
    let unitType = 1, abbrOff, addrSize;
    const offSize = off64 ? 8 : 4;
    const readOff = (q) => off64 ? rd.u64(q) : rd.u32(q);
    if (version >= 5) { unitType = rd.u8(o); addrSize = rd.u8(o + 1); abbrOff = readOff(o + 2); o += 2 + offSize; if (unitType === 4 || unitType === 5) o += 8; else if (unitType === 2 || unitType === 6) o += 8 + offSize; }
    else if (version >= 2) { abbrOff = readOff(o); addrSize = rd.u8(o + offSize); o += offSize + 1; }
    else { warnings.push('Unsupported DWARF version ' + version + ' at ' + hx(start) + '.'); o = end; continue; }
    const unit = { offset: hx(start), version, unitType, addressSize: addrSize };
    const abbr = loadAbbrev(abbrOff);
    const p = { o };
    const code = uleb(info, p);
    const decl = abbr.get(code);
    if (decl) {
      const vals = {};
      let strxBase = null; const pendingStrx = [];
      const strAt = (r2, q) => r2 ? r2.str(q) : null;
      for (const a of decl.attrs) {
        let form = a.form, v = null;
        if (form === 0x16) form = uleb(info, p);
        const q = p.o;
        switch (form) {
          case 0x01: p.o += addrSize; break;
          case 0x03: p.o += 2 + rd.u16(q); break;
          case 0x04: p.o += 4 + rd.u32(q); break;
          case 0x05: v = rd.u16(q); p.o += 2; break;
          case 0x06: v = rd.u32(q); p.o += 4; break;
          case 0x07: v = rd.u64(q); p.o += 8; break;
          case 0x08: v = rd.str(q); p.o += v.length + 1; break;
          case 0x09: case 0x18: { const l = uleb(info, p); p.o += l; break; }
          case 0x0a: p.o += 1 + rd.u8(q); break;
          case 0x0b: v = rd.u8(q); p.o += 1; break;
          case 0x0c: p.o += 1; break;
          case 0x0d: v = sleb(info, p); break;
          case 0x0e: v = strAt(sstr, readOff(q)); p.o += offSize; break;
          case 0x0f: v = uleb(info, p); break;
          case 0x10: p.o += version === 2 ? addrSize : offSize; break;
          case 0x11: p.o += 1; break; case 0x12: p.o += 2; break; case 0x13: p.o += 4; break; case 0x14: p.o += 8; break;
          case 0x15: uleb(info, p); break;
          case 0x17: v = readOff(q); p.o += offSize; break;
          case 0x19: break;
          case 0x1a: pendingStrx.push([a.at, uleb(info, p)]); break;
          case 0x1b: uleb(info, p); break;
          case 0x1c: p.o += 4; break;
          case 0x1d: case 0x1f21: p.o += offSize; v = '(supplementary string)'; break;
          case 0x1e: p.o += 16; break;
          case 0x1f: v = strAt(lstr, readOff(q)); p.o += offSize; break;
          case 0x20: p.o += 8; break;
          case 0x21: v = a.implicit; break;
          case 0x22: case 0x23: uleb(info, p); break;
          case 0x24: p.o += 8; break;
          case 0x25: pendingStrx.push([a.at, rd.u8(q)]); p.o += 1; break;
          case 0x26: pendingStrx.push([a.at, rd.u16(q)]); p.o += 2; break;
          case 0x27: pendingStrx.push([a.at, le ? (rd.u8(q) | rd.u8(q + 1) << 8 | rd.u8(q + 2) << 16) : (rd.u8(q) << 16 | rd.u8(q + 1) << 8 | rd.u8(q + 2))]); p.o += 3; break;
          case 0x28: pendingStrx.push([a.at, rd.u32(q)]); p.o += 4; break;
          case 0x29: p.o += 1; break; case 0x2a: p.o += 2; break; case 0x2b: p.o += 3; break; case 0x2c: p.o += 4; break;
          case 0x1f01: uleb(info, p); break;
          case 0x1f02: pendingStrx.push([a.at, uleb(info, p)]); break;
          case 0x1f20: p.o += offSize; break;
          default: warnings.push('Unknown DWARF form ' + hx(form) + ' in unit ' + unit.offset + '; remaining attributes skipped.'); p.bad = true;
        }
        if (p.bad) break;
        if (a.at === 0x72) strxBase = v;
        if (v !== null && v !== undefined) vals[a.at] = v;
      }
      for (const [at, idx] of pendingStrx) {
        const base = strxBase != null ? strxBase : (off64 ? 16 : 8);
        if (soff && sstr) vals[at] = sstr.str(off64 ? soff.u64(base + idx * 8) : soff.u32(base + idx * 4));
        else vals[at] = '(indexed string #' + idx + ', .debug_str_offsets missing)';
      }
      unit.tag = decl.tag;
      if (vals[0x25] != null) unit.producer = vals[0x25];
      if (vals[0x03] != null) unit.name = vals[0x03];
      if (vals[0x1b] != null) unit.compDir = vals[0x1b];
      if (vals[0x13] != null) { unit.languageCode = vals[0x13]; unit.language = DW_LANG[vals[0x13]] || hx(vals[0x13]); }
      if (vals[0x3e01] != null) unit.dwoName = vals[0x3e01];
      if (vals[0x76] != null) unit.dwoName = vals[0x76];
    } else if (code) warnings.push('DWARF unit ' + unit.offset + ' references missing abbreviation code ' + code + '.');
    units.push(unit);
    o = end;
  }
  return units;
}

// ---------------------------------------------------------------------------
// relocations, init/fini
// ---------------------------------------------------------------------------
function parseRelocations(c, dyn, symTables) {
  const { r, is64, sections, h, warnings } = c;
  const table = machineRelocTable(h.machine);
  const isMips64 = is64 && h.machine === 8;
  const relSections = [];
  const relativeAddends = new Map();
  const tname = (t) => (table && table[t]) ? 'R_' + table[t] : 'type ' + t;
  const readTable = (label, off, size, rela, entsize, symSec, targetName) => {
    const step = entsize || (is64 ? (rela ? 24 : 16) : (rela ? 12 : 8));
    const n = Math.floor(size / step);
    const counts = {};
    let read = 0;
    for (let i = 0; i < n; i++) {
      const o = off + i * step;
      if (!r.ok(o, step)) { warnings.push('Relocation table ' + label + ' truncated after ' + i + ' of ' + n + ' entries.'); break; }
      let type, roff, addend = 0;
      if (is64) {
        roff = r.u64(o);
        if (isMips64) type = r.u8(o + 15); else type = Number(r.u64b(o + 8) & 0xffffffffn);
        if (rela) addend = Number(r.i64b(o + 16));
      } else {
        roff = r.u32(o); type = r.u32(o + 4) & 0xff;
        if (rela) addend = r.i32(o + 8);
      }
      const nm = tname(type);
      counts[nm] = (counts[nm] || 0) + 1;
      if (rela && /RELATIVE$/.test(nm)) relativeAddends.set(roff, addend);
      read++;
    }
    relSections.push({ section: label, kind: rela ? 'RELA' : 'REL', entries: read, appliesTo: targetName || null, symbolTable: symSec || null,
      byType: Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([type, count]) => ({ type, count })) });
  };
  const readRelr = (label, off, size, entsize) => {
    const A = c.A; const n = Math.floor(size / (entsize || A));
    let relocs = 0, base = 0; const addrs = [];
    for (let i = 0; i < n; i++) {
      const o = off + i * A;
      if (!r.ok(o, A)) break;
      const w = is64 ? r.u64b(o) : BigInt(r.u32(o));
      if ((w & 1n) === 0n) { base = Number(w); addrs.push(base); relocs++; base += A; }
      else {
        let bits = w >> 1n; let k = 0;
        while (bits) { if (bits & 1n) { addrs.push(base + k * A); relocs++; } bits >>= 1n; k++; }
        base += (A * 8 - 1) * A;
      }
    }
    relSections.push({ section: label, kind: 'RELR', entries: n, relocations: relocs, byType: [{ type: 'RELR (relative)', count: relocs }] });
  };
  const relSecs = sections.filter(s => (s.type === 4 || s.type === 9 || s.type === 19) && !s.outOfFile);
  if (relSecs.length) {
    for (const s of relSecs) {
      if (s.type === 19) readRelr(s.name, s.offset, s.size, s.entsize);
      else readTable(s.name, s.offset, s.size, s.type === 4, s.entsize, sections[s.link] ? sections[s.link].name : null, s.info && sections[s.info] ? sections[s.info].name : null);
    }
  } else if (dyn) {
    const pairs = [[7, 8, 9, true, 'DT_RELA'], [17, 18, 19, false, 'DT_REL']];
    for (const [t, ts, te, rela, label] of pairs) {
      const e = dyn.get(t); if (!e) continue;
      const off = c.vaToOff(e.val); if (off < 0) continue;
      readTable(label, off, dyn.get(ts) ? dyn.get(ts).val : 0, rela, dyn.get(te) ? dyn.get(te).val : 0);
    }
    const j = dyn.get(23);
    if (j) { const off = c.vaToOff(j.val); const pr = dyn.get(20); if (off >= 0) readTable('DT_JMPREL', off, dyn.get(2) ? dyn.get(2).val : 0, pr ? pr.val === 7 : is64); }
    const rl = dyn.get(36);
    if (rl) { const off = c.vaToOff(rl.val); if (off >= 0) readRelr('DT_RELR', off, dyn.get(35) ? dyn.get(35).val : 0, dyn.get(37) ? dyn.get(37).val : 0); }
  }
  const total = relSections.reduce((a, s) => a + (s.relocations != null ? s.relocations : s.entries), 0);
  return { sections: relSections, total, relativeAddends };
}

function parseInitFini(c, dyn, relocs, funcByAddr) {
  const { r, A, sections } = c;
  const readPtr = (o) => A === 8 ? r.u64(o) : r.u32(o);
  const arrays = [];
  const resolve = (slotVa, val) => {
    let v = val, via = null;
    if (!v && relocs.relativeAddends.has(slotVa)) { v = relocs.relativeAddends.get(slotVa); via = 'RELATIVE relocation addend'; }
    const ent = { slot: hx(slotVa), address: hx(v) };
    if (via) ent.resolvedVia = via;
    if (v === 0 || v === -1 || v === (A === 8 ? 2 ** 64 - 1 : 0xffffffff)) ent.note = 'sentinel / unrelocated';
    const sym = funcByAddr.get(v); if (sym) ent.symbol = sym;
    const sec = c.secOfVa(v); if (sec) ent.section = sec.name;
    return ent;
  };
  const add = (kind, va, size, source) => {
    const off = c.vaToOff(va);
    const items = [];
    if (off >= 0) for (let i = 0; i < Math.floor(size / A); i++) { if (!r.ok(off + i * A, A)) break; items.push(resolve(va + i * A, readPtr(off + i * A))); }
    arrays.push({ kind, source, address: hx(va), size, entries: items });
  };
  const done = new Set();
  if (dyn) {
    for (const [t, ts, kind] of [[32, 33, 'PREINIT_ARRAY'], [25, 27, 'INIT_ARRAY'], [26, 28, 'FINI_ARRAY']]) {
      const e = dyn.get(t); if (!e) continue;
      add(kind, e.val, dyn.get(ts) ? dyn.get(ts).val : 0, 'DT_' + kind); done.add(kind);
    }
  }
  for (const s of sections) {
    const kind = s.type === 14 ? 'INIT_ARRAY' : s.type === 15 ? 'FINI_ARRAY' : s.type === 16 ? 'PREINIT_ARRAY' : null;
    if (!kind || done.has(kind)) continue;
    add(kind, s.addr, s.size, s.name);
  }
  const single = [];
  if (dyn) for (const [t, kind] of [[12, 'DT_INIT'], [13, 'DT_FINI']]) { const e = dyn.get(t); if (e) single.push({ kind, ...resolve(-1, e.val), slot: undefined }); }
  return { arrays, single };
}

// ---------------------------------------------------------------------------
// UPX / packer structure
// ---------------------------------------------------------------------------
const UPX_METHOD = { 2: 'NRV2B_LE32', 3: 'NRV2B_8', 4: 'NRV2B_LE16', 5: 'NRV2D_LE32', 6: 'NRV2D_8', 7: 'NRV2D_LE16', 8: 'NRV2E_LE32', 9: 'NRV2E_8', 10: 'NRV2E_LE16', 14: 'LZMA', 15: 'DEFLATE', 16: 'ZSTD' };
const UPX_FORMAT = { 10: 'linux/i386', 12: 'linux/elf386', 13: 'linux/sh386', 20: 'linux/elfi386', 22: 'linux/amd64', 23: 'linux/arm', 24: 'bsd/i386', 25: 'bsd/elf386',
  30: 'linux/mipsel', 39: 'linux/ppc64le', 42: 'linux/arm64', 129: 'atari/tos', 132: 'linux/ppc32', 133: 'linux/armeb', 137: 'linux/mips', 140: 'linux/ppc64' };

function findAll(b, pat, from = 0) {
  const out = [];
  let i = b.indexOf(pat[0], from);
  while (i >= 0 && i + pat.length <= b.length) {
    let m = true;
    for (let j = 1; j < pat.length; j++) if (b[i + j] !== pat[j]) { m = false; break; }
    if (m) out.push(i);
    i = b.indexOf(pat[0], i + 1);
  }
  return out;
}
const UPX_MAGIC = [0x55, 0x50, 0x58, 0x21];

export function detectUPX(bytes) {
  const pos = findAll(bytes, UPX_MAGIC);
  const res = { present: pos.length > 0, magicOffsets: pos };
  const marker = (prefix) => {
    const at = findAll(bytes, Array.from(prefix, ch => ch.charCodeAt(0)));
    for (const o of at) {
      let e = o + prefix.length; const lim = Math.min(bytes.length, e + 200);
      while (e < lim && bytes[e] !== 0x24 && bytes[e] !== 0x0a && bytes[e] !== 0) e++;
      if (e < bytes.length && bytes[e] === 0x24) return [String.fromCharCode.apply(null, bytes.subarray(o, e + 1))];
    }
    return null;
  };
  const info = marker('$Info: '); const id = marker('$Id: UPX ');
  if (info) res.infoString = info[0];
  if (id) { res.idString = id[0]; const m = id[0].match(/UPX (\d+(?:\.\d+)*)/); if (m) res.packerVersion = m[1]; }
  if (!pos.length) { res.present = !!(info || id); return res; }
  // PackHeader: last "UPX!" occurrence near the end of the file
  const last = pos[pos.length - 1];
  if (last + 32 <= bytes.length) {
    const fmt = bytes[last + 5];
    const be = fmt >= 128;
    const rr = new R(bytes, !be);
    const ph = { offset: last, formatVersion: bytes[last + 4], format: fmt, formatName: UPX_FORMAT[fmt] || null, method: bytes[last + 6], methodName: UPX_METHOD[bytes[last + 6]] || null, level: bytes[last + 7] };
    if (ph.formatVersion >= 10) {
      if (!be) { ph.uncompressedAdler = hx(rr.u32(last + 8)); ph.compressedAdler = hx(rr.u32(last + 12)); ph.uncompressedSize = rr.u32(last + 16); ph.compressedSize = rr.u32(last + 20); }
      else { ph.uncompressedSize = rr.u32(last + 8); ph.compressedSize = rr.u32(last + 12); ph.uncompressedAdler = hx(rr.u32(last + 16)); ph.compressedAdler = hx(rr.u32(last + 20)); }
      ph.originalFileSize = rr.u32(last + 24);
      ph.filter = hx(bytes[last + 28]); ph.filterCto = hx(bytes[last + 29]);
    }
    res.packHeader = ph;
  }
  // l_info right after the ELF / Mach-O headers: checksum(4) "UPX!" lsize(2) version(1) format(1)
  const first = pos[0];
  if (first >= 4 && first + 8 <= bytes.length && first < 0x2000) {
    res.loaderInfo = { offset: first - 4, version: bytes[first + 6], format: bytes[first + 7] };
  }
  return res;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
export async function analyzeELFDeep(bytes) {
  const c = parseCore(bytes);
  if (c.error) return { error: c.error };
  const { r, h, sections, segments, warnings } = c;
  const dyn = parseDynamic(c);
  const syms = parseSymbolsAll(c, dyn);

  // interpreter
  const interpSeg = segments.find(s => s.type === 3);
  const interpSec = sections.find(s => s.name === '.interp');
  const interpreter = interpSeg ? r.str(interpSeg.offset, interpSeg.filesz) : interpSec ? r.str(interpSec.offset, interpSec.size) : null;

  // comment
  const comment = [];
  for (const s of sections.filter(x => x.name === '.comment' && !x.outOfFile)) {
    for (const part of new TextDecoder('latin1').decode(r.b.subarray(s.offset, s.offset + s.size)).split('\0')) { const t = part.trim(); if (t && !comment.includes(t)) comment.push(t); }
  }

  const notes = parseNotes(c);
  const abiTag = notes.find(n => n.name === 'GNU' && n.type === 1 && n.os);
  const buildIds = notes.filter(n => n.buildId).map(n => n.buildId);
  const goBuildId = (notes.find(n => n.goBuildId) || {}).goBuildId || null;
  const gnuProps = notes.filter(n => n.properties).flatMap(n => n.properties);

  // DWARF
  let dwarf = null;
  const sec = (nm) => sections.find(s => s.name === nm) || sections.find(s => s.name === nm.replace('.debug', '.zdebug'));
  const dInfo = sec('.debug_info');
  if (dInfo) {
    const dw = [];
    const load = async (sx) => { const d = await sectionData(c, sx, dw); return d && h.type === 1 ? applyObjectRelocs(c, sx, d, dw) : d; };
    const info = await load(dInfo);
    const abbrev = await load(sec('.debug_abbrev'));
    const str = await load(sec('.debug_str'));
    const lineStr = await load(sec('.debug_line_str'));
    const strOffs = await load(sec('.debug_str_offsets'));
    const units = info ? parseDwarf(info, abbrev, str, lineStr, strOffs, c.le, dw) : [];
    const producers = [...new Set(units.map(u => u.producer).filter(Boolean))];
    const languages = [...new Set(units.map(u => u.language).filter(Boolean))];
    dwarf = { compressed: !!(dInfo.flags & 0x800) || dInfo.name.startsWith('.zdebug'), units, producers, languages,
      sourceFiles: units.filter(u => u.name).map(u => (u.compDir && !u.name.startsWith('/') ? u.compDir.replace(/\/$/, '') + '/' : '') + u.name), warnings: dw };
    for (const w of dw) warnings.push('DWARF: ' + w);
  }

  // symbol lookups
  const funcByAddr = new Map();
  for (const t of syms.tables) for (const s of t.symbols) if (s.type === 'FUNC' && s.valueNum && s.name && !funcByAddr.has(s.valueNum)) funcByAddr.set(s.valueNum, s.name);
  const relocs = parseRelocations(c, dyn, syms.tables);
  const initFini = parseInitFini(c, dyn, relocs, funcByAddr);

  // entry point
  const entrySec = h.entry ? c.secOfVa(h.entry) : null;
  const entrySeg = h.entry ? c.segOfVa(h.entry) : null;
  const execLoads = segments.filter(s => s.type === 1 && (s.flags & 1));
  const entry = { address: hx(h.entry), section: entrySec ? entrySec.name : null, segment: entrySeg ? entrySeg.index : null,
    segmentPerm: entrySeg ? entrySeg.perm : null, symbol: funcByAddr.get(h.entry) || null };

  // security
  const allSymNames = new Set(); for (const t of syms.tables) for (const s of t.symbols) if (s.name) allSymNames.add(s.name);
  const relroSeg = segments.find(s => s.type === 0x6474e552);
  const stackSeg = segments.find(s => s.type === 0x6474e551);
  const hasSymtab = sections.some(s => s.type === 2);
  let pie;
  if (h.type === 2) pie = 'no PIE';
  else if (h.type === 3) pie = (dyn && (dyn.hasDebug || (dyn.flags1 & 0x08000000))) || interpreter ? 'PIE' : 'shared object';
  else if (h.type === 1) pie = 'relocatable object';
  else if (h.type === 4) pie = 'core dump';
  else pie = 'unknown (' + h.typeName + ')';
  const canarySyms = ['__stack_chk_fail', '__stack_chk_guard', '__stack_chk_fail_local', '__intel_security_cookie'].filter(n => allSymNames.has(n));
  const importNames = syms.imports.map(s => s.name);
  const fortified = [...new Set([...importNames, ...(syms.staticUndefined.map(s => s.name))].filter(n => /^__\w+_chk$/.test(n) && n !== '__stack_chk' ))].filter(n => n !== '__stack_chk_fail').sort();
  const rwx = segments.filter(s => (s.flags & 3) === 3 && s.type === 1).map(s => ({ index: s.index, type: s.typeName, vaddr: hx(s.vaddr), perm: s.perm }));
  const featAnd = gnuProps.find(p => p.name === 'X86_FEATURE_1_AND'); const aaFeat = gnuProps.find(p => p.name === 'AARCH64_FEATURE_1_AND');
  const isStatic = !interpreter && !(dyn && dyn.needed.length) && h.type === 2;
  const security = {
    relro: !segments.length ? 'n/a (no program headers)' : !relroSeg ? 'none' : (dyn && dyn.bindNow) ? 'full' : 'partial',
    bindNow: !!(dyn && dyn.bindNow),
    nx: h.type === 1 ? null : stackSeg ? !(stackSeg.flags & 1) : false,
    executableStack: stackSeg ? !!(stackSeg.flags & 1) : null,
    gnuStackPresent: !!stackSeg,
    pie, canary: canarySyms.length > 0, canarySymbols: canarySyms,
    fortify: fortified.length > 0, fortifiedFunctions: fortified,
    rpath: dyn ? dyn.rpath : [], runpath: dyn ? dyn.runpath : [],
    stripped: !hasSymtab, debugInfo: !!dInfo,
    rwxSegments: rwx, textRelocations: !!(dyn && dyn.textrel),
    staticallyLinked: isStatic,
    cet: featAnd ? { ibt: featAnd.features.includes('IBT'), shstk: featAnd.features.includes('SHSTK') } : null,
    branchProtection: aaFeat ? { bti: aaFeat.features.includes('BTI'), pac: aaFeat.features.includes('PAC') } : null
  };

  // hashes
  const impNames = [...new Set(syms.imports.map(s => s.name.toLowerCase()))].sort();
  const importHash = impNames.length ? md5Hex(new TextEncoder().encode(impNames.join(','))) : null;
  const telf = telfhashSymbols(c, syms);
  let telfhash = null, telfhashNote;
  if (telf.symbols.length) {
    try {
      const mod = await import('./tlsh.js');
      const d = mod.tlshDigest(new TextEncoder().encode(telf.string));
      if (d && d.valid && d.digest) telfhash = d.digest.toLowerCase();
      else telfhashNote = 'TNULL - the symbol string cannot be hashed with TLSH (' + ((d && d.reason) || 'unknown reason') + ').';
    } catch { telfhashNote = 'TLSH module not available; canonical symbol string exposed instead.'; }
  } else telfhashNote = 'No qualifying symbols (static or stripped binary); the reference algorithm would fall back to call-target disassembly, which is not implemented.';

  // capabilities
  const strs = asciiStrings(bytes, 5);
  const linked = [];
  for (const t of syms.tables) if (t.kind === 'symtab') for (const s of t.symbols) if (s.name && s.shndx !== 0 && (s.type === 'FUNC' || s.type === 'OBJECT')) linked.push(s.name);
  let go = { isGo: false, functions: [] };
  try { go = goEvidence(bytes); } catch (e) { warnings.push('Go analysis failed: ' + e.message); }
  // Go: package-qualified symbols are judged by the Go package rules (which
  // also work on stripped binaries through pclntab) instead of the C rules.
  const linkedC = go.isGo ? linked.filter(n => { const p = goPackageOf(n); return !(p && go.packages.has(p)) && !/^(type:|go:|runtime\.|go\.)/.test(n); }) : linked;
  const capabilities = matchCapabilities(LINUX_RULES, { imports: [...importNames, ...syms.staticUndefined.map(s => s.name)], linked: linkedC, strings: strs, libraries: dyn ? dyn.needed : [] });
  if (go.isGo) for (const c of matchGoRules(go, 'linux')) capabilities.push(c);
  const goInfo = go.isGo ? { goVersion: go.goVersion, mainPath: go.mainPath, source: go.source, packageCount: go.packages.size, functionCount: go.functions.length,
    userPackages: go.userPackages, deps: go.deps, summary: goSummaryLines(go) } : null;
  if (go.isGo) for (const w of go.warnings) warnings.push(w);

  // packer
  const upx = detectUPX(bytes);
  const packer = { upx: upx.present ? upx : null, missingSectionHeaders: h.shnum === 0 || sections.length === 0,
    entryOutsideFirstExecSegment: !!(h.entry && execLoads.length && !(h.entry >= execLoads[0].vaddr && h.entry < execLoads[0].vaddr + execLoads[0].memsz)),
    loadSegmentCount: segments.filter(s => s.type === 1).length, segmentCount: segments.length };

  // anomalies
  const anomalies = [];
  const A = (severity, title, detail) => anomalies.push({ severity, title, detail });
  if (upx.present) A('high', 'UPX packed', 'UPX structures found' + (upx.packHeader ? ' (format ' + (upx.packHeader.formatName || upx.packHeader.format) + ', method ' + (upx.packHeader.methodName || upx.packHeader.method) + (upx.packHeader.originalFileSize ? ', original size ' + upx.packHeader.originalFileSize + ' bytes' : '') + ')' : '') + (upx.packerVersion ? ', packer version ' + upx.packerVersion : '') + '.');
  if (packer.missingSectionHeaders && h.type !== 4) A('medium', 'No section headers', 'The file has no section header table; common after packing or deliberate stripping with sstrip-like tools.');
  if (packer.entryOutsideFirstExecSegment) A('medium', 'Entry point outside first executable segment', 'Entry ' + hx(h.entry) + ' is not inside the first R-X PT_LOAD segment.');
  if (h.entry && h.type !== 1 && !entrySeg) A('high', 'Entry point not in any loadable segment', 'Entry ' + hx(h.entry) + ' is not mapped by any PT_LOAD segment.');
  else if (entrySeg && !(entrySeg.flags & 1)) A('high', 'Entry point in non-executable segment', 'Entry ' + hx(h.entry) + ' lies in segment ' + entrySeg.index + ' (' + entrySeg.perm + ').');
  if (entrySec && !(entrySec.flags & 4)) A('medium', 'Entry point in non-code section', 'Entry lies in ' + entrySec.name + ' which lacks SHF_EXECINSTR.');
  if (packer.loadSegmentCount > 0 && packer.loadSegmentCount <= 2 && packer.missingSectionHeaders) A('medium', 'Tiny segment set', 'Only ' + packer.loadSegmentCount + ' PT_LOAD segment(s) and no sections - typical of packed or hand-crafted ELF files.');
  if (rwx.length) A('high', 'Writable and executable segment', rwx.map(s => 'segment ' + s.index + ' ' + s.type + ' ' + s.perm).join('; '));
  if (security.executableStack) A('high', 'Executable stack', 'PT_GNU_STACK requests an executable stack.');
  else if (!stackSeg && h.type !== 1 && h.type !== 4 && segments.length) A('medium', 'No PT_GNU_STACK', 'Without PT_GNU_STACK many kernels and loaders default to an executable stack.');
  if (security.textRelocations) A('medium', 'Text relocations', 'DT_TEXTREL: the loader must make code pages writable during relocation.');
  for (const p of [...security.rpath, ...security.runpath]) {
    for (const part of p.split(':')) {
      if (part === '' || part === '.' || /^\.\.?\//.test(part)) A('high', 'Relative or empty library search path', (security.rpath.includes(p) ? 'RPATH' : 'RUNPATH') + ' "' + p + '" contains "' + part + '" which is resolved against the current directory.');
      else if (/^\/(tmp|var\/tmp|dev\/shm)(\/|$)/.test(part)) A('high', 'World-writable library search path', 'Library search path "' + part + '" is world writable.');
    }
  }
  if (security.rpath.length) A('low', 'DT_RPATH present', 'DT_RPATH is searched before LD_LIBRARY_PATH: ' + security.rpath.join(', '));
  if (h.type === 2 || h.type === 3) {
    if (security.relro === 'none') A('low', 'No RELRO', 'GOT and other relocated data stay writable after start-up.');
    if (pie === 'no PIE') A('low', 'Not position independent', 'Fixed load address weakens ASLR.');
  }
  if (h.shoff && h.shoff + h.shnum * (c.is64 ? 64 : 40) > bytes.length) A('medium', 'Section header table out of file', 'e_shoff / e_shnum point past the end of the file.');
  for (const s of sections) {
    if ((s.flags & 6) === 6 && (s.flags & 1)) A('high', 'Writable and executable section', s.name + ' has WRITE|ALLOC|EXECINSTR.');
    if (s.outOfFile) A('medium', 'Section data out of file', s.name + ' extends past end of file.');
  }
  const lastEnd = Math.max(0, ...sections.filter(s => s.type !== 8).map(s => s.offset + s.size), ...segments.map(s => s.offset + s.filesz), h.shoff + h.shnum * (c.is64 ? 64 : 40));
  if (bytes.length > lastEnd + 16) A('low', 'Overlay data', (bytes.length - lastEnd) + ' bytes after the last section / segment / header table (offset ' + hx(lastEnd) + ').');
  const nameCounts = {}; for (const s of sections) if (s.name) nameCounts[s.name] = (nameCounts[s.name] || 0) + 1;
  for (const [n, k] of Object.entries(nameCounts)) if (k > 1 && !['.text', '.data', '.rodata', '.bss', '.group'].includes(n) && h.type !== 1) A('low', 'Duplicate section name', n + ' appears ' + k + ' times.');
  if (interpreter && !/^\/(lib|lib64|usr\/lib|system\/bin|libexec|usr\/libexec)\//.test(interpreter) && !/^\/lib\/ld/.test(interpreter)) A('medium', 'Unusual interpreter', 'PT_INTERP is "' + interpreter + '".');
  for (const n of dyn ? dyn.needed : []) if (n.includes('/')) A('medium', 'Needed library given by path', 'DT_NEEDED "' + n + '" includes a path.');
  for (const w of warnings) if (/truncated|past end|outside/.test(w)) A('medium', 'Structural damage', w);

  return {
    header: { ...h, entry: hx(h.entry), phoff: hx(h.phoff), shoff: hx(h.shoff), flags: hx(h.flags) },
    segments: segments.map(s => ({ index: s.index, type: s.typeName, perm: s.perm, offset: hx(s.offset), vaddr: hx(s.vaddr), filesz: s.filesz, memsz: s.memsz, align: s.align })),
    sections: sections.map(s => ({ index: s.index, name: s.name, type: s.typeName, flags: s.flagNames, addr: hx(s.addr), offset: hx(s.offset), size: s.size, link: s.link, info: s.info, entsize: s.entsize })),
    interpreter, comment, notes, abiTag: abiTag ? { os: abiTag.os, minKernel: abiTag.abi } : null, buildIds, goBuildId, gnuProperties: gnuProps,
    dwarf,
    dynamic: dyn ? { source: dyn.source, entries: dyn.entries, needed: dyn.needed, soname: dyn.soname, rpath: dyn.rpath, runpath: dyn.runpath,
      flags: flagNames(dyn.flags, DT_FLAGS), flags1: flagNames(dyn.flags1, DT_FLAGS_1) } : null,
    symbols: {
      tables: syms.tables.map(t => ({ section: t.section, kind: t.kind, count: t.symbols.length, symbols: t.symbols.map(stripSym) })),
      imports: syms.imports.map(stripSym), exports: syms.exports.map(stripSym),
      staticUndefined: syms.staticUndefined.map(stripSym),
      versionRequirements: syms.versions.needs.map(n => ({ library: n.file, versions: n.versions.map(v => v.name), entries: n.versions })),
      versionDefinitions: syms.versions.defs,
      dynsymFromDynamic: syms.dynsymFromDynamic, demangledCount: syms.demangledCount
    },
    relocations: { total: relocs.total, sections: relocs.sections },
    initFini,
    entry,
    security,
    hashes: {
      importHash, importHashDefinition: 'MD5 of the lower-cased, de-duplicated, ASCII-sorted names of undefined dynamic symbols (.dynsym, version suffix removed), joined with ","',
      importHashInput: impNames.join(','),
      telfhash, telfhashNote: telfhash ? null : telfhashNote, telfhashSymbolSource: telf.source, telfhashSymbolString: telf.string, telfhashSymbolCount: telf.symbols.length
    },
    capabilities, go: goInfo, packer, anomalies, warnings
  };
}

function stripSym(s) {
  const o = { name: s.name, value: s.value, size: s.size, type: s.type, bind: s.bind, visibility: s.visibility, section: s.section };
  if (s.version) { o.version = s.version; o.versioned = s.versioned; if (s.versionHidden) o.versionHidden = true; }
  if (s.demangled) o.demangled = s.demangled;
  return o;
}

// telfhash input: first non-empty SHT_DYNSYM / SHT_SYMTAB section in section
// order; GLOBAL FUNC DEFAULT symbols with a name, minus the reference
// exclusion list; lower-cased; sorted; joined with ',' (no de-duplication).
const TELF_EXCL = new Set(['__libc_start_main', 'main', 'abort', 'cachectl', 'cacheflush', 'puts', 'atol', 'malloc_trim']);
const TELF_RE = [/^[_.].*$/, /^.*64$/, /^str.*$/, /^mem.*$/];
function telfhashSymbols(c, syms) {
  const sec = c.sections.find(s => s.size > 0 && (s.type === 11 || s.type === 2));
  if (!sec) return { source: null, symbols: [], string: '' };
  const t = syms.tables.find(x => x.index === sec.index);
  const list = [];
  for (const s of t ? t.symbols : []) {
    if (s.type !== 'FUNC' || s.bind !== 'GLOBAL' || s.visibility !== 'DEFAULT' || !s.name) continue;
    if (TELF_EXCL.has(s.name) || TELF_RE.some(re => re.test(s.name))) continue;
    list.push(s.name.toLowerCase());
  }
  list.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { source: sec.name, symbols: list, string: list.join(',') };
}

// ===========================================================================
// report functions
// ===========================================================================
async function load(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes.length) return { err: 'Error: no input bytes supplied.' };
  const res = await analyzeELFDeep(bytes);
  if (res.error) return { err: 'Error: ' + res.error };
  return { res };
}
const yn = (b) => b ? 'yes' : 'no';
const pad = (s, n) => String(s).padEnd(n);

function securityLines(res) {
  const s = res.security; const L = [];
  L.push('RELRO:               ' + s.relro);
  L.push('NX (non-exec stack): ' + (s.nx === null ? 'n/a (relocatable object)' : s.gnuStackPresent ? (s.nx ? 'enabled' : 'DISABLED (PT_GNU_STACK is executable)') : 'DISABLED (no PT_GNU_STACK)'));
  L.push('PIE:                 ' + s.pie);
  L.push('Stack canary:        ' + (s.canary ? 'yes (' + s.canarySymbols.join(', ') + ')' : 'no'));
  L.push('FORTIFY_SOURCE:      ' + (s.fortify ? 'yes (' + s.fortifiedFunctions.length + ' fortified functions)' : 'no fortified functions imported'));
  for (const f of s.fortifiedFunctions) L.push('                       ' + f);
  L.push('RPATH:               ' + (s.rpath.length ? s.rpath.join(' | ') : '(none)'));
  L.push('RUNPATH:             ' + (s.runpath.length ? s.runpath.join(' | ') : '(none)'));
  L.push('Symbols:             ' + (s.stripped ? 'stripped (no .symtab)' : 'not stripped (.symtab present)') + (s.debugInfo ? ', DWARF debug info present' : ''));
  L.push('RWX segments:        ' + (s.rwxSegments.length ? s.rwxSegments.map(x => '#' + x.index + ' ' + x.type + ' ' + x.vaddr).join(', ') : 'none'));
  L.push('Executable stack:    ' + (s.executableStack === null ? 'unknown (no PT_GNU_STACK)' : yn(s.executableStack)));
  L.push('Text relocations:    ' + yn(s.textRelocations));
  L.push('Linkage:             ' + (s.staticallyLinked ? 'static' : 'dynamic'));
  if (s.cet) L.push('CET:                 IBT ' + yn(s.cet.ibt) + ', SHSTK ' + yn(s.cet.shstk));
  if (s.branchProtection) L.push('Branch protection:   BTI ' + yn(s.branchProtection.bti) + ', PAC ' + yn(s.branchProtection.pac));
  return L;
}

function headLines(res, title) {
  const h = res.header;
  return [title, '='.repeat(60), `Format:              ${h.class} ${h.endian}-endian, ${h.typeName}, ${h.machineName}, OS/ABI ${h.osabiName}`, `Entry point:         ${h.entry}` + (res.entry.section ? ' (' + res.entry.section + ')' : '') + (res.entry.symbol ? ' <' + res.entry.symbol + '>' : '')];
}

export async function elfSecurity(input) {
  const { res, err } = await load(input); if (err) return err;
  const L = headLines(res, 'ELF Security Properties');
  pushAnomalies(L, res);
  L.push('');
  L.push(...securityLines(res));
  if (res.interpreter) L.push('Interpreter:         ' + res.interpreter);
  pushWarnings(L, res);
  return L.join('\n');
}

function symLine(s) {
  return pad(s.value, 18) + ' ' + pad(s.size, 7) + ' ' + pad(s.type, 9) + ' ' + pad(s.bind, 7) + ' ' + pad(s.visibility, 9) + ' ' + pad(s.section, 14) + ' ' +
    (s.versioned || s.name) + (s.demangled ? '  [' + s.demangled + ']' : '');
}

export async function elfSymbols(input) {
  const { res, err } = await load(input); if (err) return err;
  const L = headLines(res, 'ELF Symbols');
  const S = res.symbols;
  L.push(`Imports:             ${S.imports.length}`);
  L.push(`Exports:             ${S.exports.length}`);
  L.push(`Demangled names:     ${S.demangledCount} (Itanium C++ and Rust)`);
  L.push(`Import hash:         ${res.hashes.importHash || '(no imports)'}`);
  L.push(`telfhash:            ${res.hashes.telfhash || '(not computed: ' + res.hashes.telfhashNote + ')'}`);
  L.push('');
  L.push('Imported symbols (undefined in .dynsym)');
  L.push('-'.repeat(60));
  if (!S.imports.length) L.push('(none)');
  for (const s of S.imports) L.push(pad(s.type, 9) + ' ' + pad(s.bind, 7) + ' ' + (s.versioned || s.name) + (s.demangled ? '  [' + s.demangled + ']' : ''));
  L.push('');
  L.push('Exported symbols');
  L.push('-'.repeat(60));
  if (!S.exports.length) L.push('(none)');
  for (const s of S.exports) L.push(pad(s.value, 18) + ' ' + pad(s.type, 9) + ' ' + pad(s.bind, 7) + ' ' + (s.versioned || s.name) + (s.demangled ? '  [' + s.demangled + ']' : ''));
  if (S.versionRequirements.length) {
    L.push('');
    L.push('Required symbol versions per library');
    L.push('-'.repeat(60));
    for (const v of S.versionRequirements) L.push(v.library + ': ' + v.versions.join(', '));
  }
  if (S.versionDefinitions.length) {
    L.push('');
    L.push('Defined symbol versions');
    L.push('-'.repeat(60));
    for (const v of S.versionDefinitions) L.push('#' + v.index + ' ' + v.name + (v.base ? ' (base / soname)' : '') + (v.parents.length ? ' parents: ' + v.parents.join(', ') : ''));
  }
  for (const t of S.tables) {
    L.push('');
    L.push(`Symbol table ${t.section} (${t.kind}, ${t.count} entries)`);
    L.push('-'.repeat(60));
    L.push(pad('Value', 18) + ' ' + pad('Size', 7) + ' ' + pad('Type', 9) + ' ' + pad('Bind', 7) + ' ' + pad('Vis', 9) + ' ' + pad('Section', 14) + ' Name');
    for (const s of t.symbols) L.push(symLine(s));
  }
  if (S.staticUndefined.length) {
    L.push('');
    L.push('Undefined symbols in .symtab (no .dynsym)');
    L.push('-'.repeat(60));
    for (const s of S.staticUndefined) L.push(s.name);
  }
  L.push('');
  L.push('Import hash definition: ' + res.hashes.importHashDefinition + '.');
  L.push('telfhash symbol source: ' + (res.hashes.telfhashSymbolSource || '(none)') + ', ' + res.hashes.telfhashSymbolCount + ' symbols');
  L.push('telfhash symbol string: ' + (res.hashes.telfhashSymbolString || '(empty)'));
  pushWarnings(L, res);
  return L.join('\n');
}

export async function elfDynamic(input) {
  const { res, err } = await load(input); if (err) return err;
  const L = headLines(res, 'ELF Dynamic Section');
  if (!res.dynamic) { L.push(''); L.push('No dynamic section (statically linked or relocatable object).'); pushWarnings(L, res); return L.join('\n'); }
  const d = res.dynamic;
  L.push(`Source:              ${d.source}, ${d.entries.length} entries`);
  if (res.interpreter) L.push(`Interpreter:         ${res.interpreter}`);
  L.push('');
  L.push(pad('Tag', 20) + ' ' + pad('Name', 18) + ' Value');
  L.push('-'.repeat(60));
  for (const e of d.entries) {
    let v = e.value;
    if (e.string != null) v = e.string;
    else if (e.flags) v = e.value + ' ' + (e.flags.join(' ') || '(none)');
    else if (e.pltrel) v = e.pltrel;
    else if (e.decimal != null) v = e.decimal + ' (' + e.value + ')';
    if (e.note) v += ' [' + e.note + ']';
    L.push(pad(e.tagHex, 20) + ' ' + pad(e.name, 18) + ' ' + v);
  }
  L.push('');
  L.push('Relocations (' + res.relocations.total + ' total)');
  L.push('-'.repeat(60));
  for (const s of res.relocations.sections) {
    L.push(s.section + ' (' + s.kind + ', ' + (s.relocations != null ? s.relocations + ' relocations in ' + s.entries + ' words' : s.entries + ' entries') + (s.appliesTo ? ', applies to ' + s.appliesTo : '') + ')');
    for (const t of s.byType) L.push('  ' + pad(t.type, 32) + ' ' + t.count);
  }
  L.push('');
  L.push('Initialisation / termination functions');
  L.push('-'.repeat(60));
  for (const s of res.initFini.single) L.push(s.kind + ': ' + s.address + (s.symbol ? ' <' + s.symbol + '>' : '') + (s.section ? ' (' + s.section + ')' : ''));
  for (const a of res.initFini.arrays) {
    L.push(a.kind + ' at ' + a.address + ' (' + a.source + ', ' + a.entries.length + ' entries)');
    for (const e of a.entries) L.push('  ' + e.address + (e.symbol ? ' <' + e.symbol + '>' : '') + (e.section ? ' (' + e.section + ')' : '') + (e.resolvedVia ? ' via ' + e.resolvedVia : '') + (e.note ? ' [' + e.note + ']' : ''));
  }
  if (!res.initFini.single.length && !res.initFini.arrays.length) L.push('(none)');
  pushWarnings(L, res);
  return L.join('\n');
}

export async function elfCapabilities(input) {
  const { res, err } = await load(input); if (err) return err;
  const L = headLines(res, 'ELF Capabilities (Linux)');
  L.push(`Evidence:            ${res.symbols.imports.length} imported symbols, ${res.symbols.tables.filter(t => t.kind === 'symtab').reduce((a, t) => a + t.count, 0)} .symtab entries, printable strings, ${res.dynamic ? res.dynamic.needed.length : 0} needed libraries`);
  if (res.go) for (const g of res.go.summary) L.push(g);
  L.push('');
  pushCaps(L, res.capabilities);
  pushWarnings(L, res);
  return L.join('\n');
}

function pushCaps(L, caps) {
  if (!caps.length) { L.push('No capabilities matched.'); return; }
  for (const c of caps) {
    L.push(c.capability + (c.technique ? '  [ATT&CK ' + c.technique.id + ' ' + c.technique.name + ']' : '') + (c.signal ? '  [' + c.signal + ' signal]' : ''));
    if (c.note) L.push('  note: ' + c.note);
    for (const e of c.evidence) L.push('  - ' + e.kind + ': ' + e.value);
  }
}

function pushAnomalies(L, res) {
  L.push('');
  L.push('Anomalies');
  L.push('-'.repeat(60));
  if (!res.anomalies.length) L.push('(none)');
  for (const a of res.anomalies) L.push('[' + a.severity.toUpperCase() + '] ' + a.title + ': ' + a.detail);
}
function pushWarnings(L, res) {
  if (!res.warnings.length) return;
  L.push('');
  L.push('Parser warnings');
  L.push('-'.repeat(60));
  for (const w of res.warnings) L.push('- ' + w);
}

export async function elfDeep(input) {
  const { res, err } = await load(input); if (err) return err;
  const L = headLines(res, 'ELF Deep Analysis');
  L.push(`Segments / sections: ${res.segments.length} / ${res.sections.length}`);
  if (res.interpreter) L.push(`Interpreter:         ${res.interpreter}`);
  if (res.dynamic) {
    L.push(`Needed libraries:    ${res.dynamic.needed.join(', ') || '(none)'}`);
    if (res.dynamic.soname) L.push(`SONAME:              ${res.dynamic.soname}`);
  }
  if (res.abiTag) L.push(`ABI tag:             ${res.abiTag.os}, minimum kernel ${res.abiTag.minKernel}`);
  for (const b of res.buildIds) L.push(`GNU build ID:        ${b}`);
  if (res.goBuildId) L.push(`Go build ID:         ${res.goBuildId}`);
  L.push(`Import hash:         ${res.hashes.importHash || '(no imports)'}`);
  L.push(`telfhash:            ${res.hashes.telfhash || '(not computed: ' + res.hashes.telfhashNote + ')'}`);
  pushAnomalies(L, res);
  L.push('');
  L.push('Security');
  L.push('-'.repeat(60));
  L.push(...securityLines(res));
  L.push('');
  L.push('Compiler / toolchain identification');
  L.push('-'.repeat(60));
  if (!res.comment.length && !res.dwarf) L.push('(no .comment section or DWARF producer)');
  for (const c of res.comment) L.push('.comment: ' + c);
  if (res.dwarf) {
    L.push(`DWARF: ${res.dwarf.units.length} units${res.dwarf.compressed ? ' (compressed debug sections)' : ''}, languages: ${res.dwarf.languages.join(', ') || '(unknown)'}`);
    for (const p of res.dwarf.producers) L.push('DWARF producer: ' + p);
    if (res.dwarf.sourceFiles.length) {
      // one line per distinct source; repeated units (e.g. one per object file built from the same source) carry a count
      const cnt = new Map();
      for (const f of res.dwarf.sourceFiles) cnt.set(f, (cnt.get(f) || 0) + 1);
      L.push('Compilation unit sources (' + cnt.size + ' distinct, ' + res.dwarf.sourceFiles.length + ' units):');
      for (const [f, n] of cnt) L.push('  ' + f + (n > 1 ? '  (x' + n + ')' : ''));
    }
  }
  L.push('');
  L.push('Notes');
  L.push('-'.repeat(60));
  if (!res.notes.length) L.push('(none)');
  for (const n of res.notes) L.push(n.name + ' ' + (n.typeName || n.typeHex) + ' (' + n.where + '): ' + (n.text || (n.descSize + ' bytes ' + n.descHex)));
  L.push('');
  L.push('Entry point');
  L.push('-'.repeat(60));
  L.push(res.entry.address + ' in section ' + (res.entry.section || '(none)') + ', segment ' + (res.entry.segment == null ? '(none)' : '#' + res.entry.segment + ' ' + res.entry.segmentPerm) + (res.entry.symbol ? ', symbol ' + res.entry.symbol : ''));
  L.push('');
  L.push('Packer structure checks');
  L.push('-'.repeat(60));
  const p = res.packer;
  if (p.upx) {
    L.push('UPX: present (magic at ' + p.upx.magicOffsets.map(x => hx(x)).join(', ') + ')');
    if (p.upx.packerVersion) L.push('  packer version: ' + p.upx.packerVersion);
    const ph = p.upx.packHeader;
    if (ph) {
      L.push('  pack header at ' + hx(ph.offset) + ': format version ' + ph.formatVersion + ', format ' + ph.format + (ph.formatName ? ' (' + ph.formatName + ')' : '') + ', method ' + ph.method + (ph.methodName ? ' (' + ph.methodName + ')' : '') + ', level ' + ph.level);
      if (ph.uncompressedSize != null) L.push('  uncompressed ' + ph.uncompressedSize + ' bytes, compressed ' + ph.compressedSize + ' bytes, original file ' + ph.originalFileSize + ' bytes, filter ' + ph.filter + '/' + ph.filterCto);
    }
  } else L.push('UPX: not detected');
  L.push('Section headers: ' + (p.missingSectionHeaders ? 'MISSING' : 'present'));
  L.push('Entry in first executable segment: ' + (p.entryOutsideFirstExecSegment ? 'NO' : 'yes'));
  L.push('PT_LOAD segments: ' + p.loadSegmentCount + ' of ' + p.segmentCount + ' program headers');
  L.push('');
  L.push('Capabilities');
  L.push('-'.repeat(60));
  pushCaps(L, res.capabilities);
  L.push('');
  L.push('Further detail: ELF Symbols (symbol tables and versions), ELF Dynamic Section (all tags, relocations, init/fini).');
  pushWarnings(L, res);
  return L.join('\n');
}

export const OPS = guardOps([
  { id: 'elf_security', name: 'ELF Security Properties', category: 'binary_analysis', func: elfSecurity, params: [] },
  { id: 'elf_symbols', name: 'ELF Symbols', category: 'binary_analysis', func: elfSymbols, params: [] },
  { id: 'elf_dynamic', name: 'ELF Dynamic Section', category: 'binary_analysis', func: elfDynamic, params: [] },
  { id: 'elf_capabilities', name: 'ELF Capabilities', category: 'binary_analysis', func: elfCapabilities, params: [] },
  { id: 'elf_deep', name: 'ELF Deep Analysis', category: 'binary_analysis', func: elfDeep, params: [] }
]);
