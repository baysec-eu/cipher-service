/**
 * Deep Mach-O analysis (browser-safe, pure JS): every load command decoded,
 * nlist symbols with two-level namespace library resolution, dyld bind /
 * rebase opcodes, export trie, chained fixups, code signature (SuperBlob,
 * CodeDirectories, cdhash, page-hash verification, entitlements, requirements,
 * CMS certificate chain), symhash, capability tagging, security summary and
 * anomalies. Thin and universal (fat / fat64) files, 32 / 64 bit, both
 * endiannesses. Every read is bounds-checked; malformed input yields partial
 * results plus `warnings`.
 *
 * Entry point: analyzeMachODeep(bytes) -> { fat, arches: [ sliceResult ], warnings }.
 */

import { toBytes, md5Hex, bytesToHex } from './binUtils.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384 } from '@noble/hashes/sha2.js';
import { parseDER, childrenOf, content, decodeOID, decodeInteger, decodeTime, decodeName, decodeString, oidName } from './derReader.js';
import { demangle } from './demangle.js';
import { MACOS_RULES, matchCapabilities, asciiStrings, goEvidence, matchGoRules, goSummaryLines, isGoStdPackage } from './capabilityTables.js';
import { guardOps } from '../docs/triageUtils.js';
import { trimEndDotAlnum } from '../util/trimEnd.js';

class R {
  constructor(bytes, le) { this.b = bytes; this.le = le; this.n = bytes.length; this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
  ok(o, s) { return Number.isInteger(o) && o >= 0 && o + s <= this.n; }
  u8(o) { return this.ok(o, 1) ? this.b[o] : 0; }
  u16(o) { return this.ok(o, 2) ? this.dv.getUint16(o, this.le) : 0; }
  i16(o) { return this.ok(o, 2) ? this.dv.getInt16(o, this.le) : 0; }
  u32(o) { return this.ok(o, 4) ? this.dv.getUint32(o, this.le) : 0; }
  i32(o) { return this.ok(o, 4) ? this.dv.getInt32(o, this.le) : 0; }
  u64b(o) { return this.ok(o, 8) ? this.dv.getBigUint64(o, this.le) : 0n; }
  u64(o) { return Number(this.u64b(o)); }
  str(o, max = 65536) {
    if (!this.ok(o, 1)) return '';
    let e = o; const lim = Math.min(this.n, o + max);
    while (e < lim && this.b[e] !== 0) e++;
    return utf8(this.b.subarray(o, e));
  }
  fixed(o, len) { let s = ''; for (let i = 0; i < len && this.ok(o + i, 1); i++) { const c = this.b[o + i]; if (!c) break; s += String.fromCharCode(c); } return s; }
}
function utf8(b) { try { return new TextDecoder('utf-8').decode(b); } catch { let s = ''; for (const x of b) s += String.fromCharCode(x); return s; } }
const hx = (v) => '0x' + (typeof v === 'bigint' ? v.toString(16) : Math.max(0, Math.trunc(Number(v) || 0)).toString(16));

const LC = {
  0x1: 'SEGMENT', 0x2: 'SYMTAB', 0x3: 'SYMSEG', 0x4: 'THREAD', 0x5: 'UNIXTHREAD', 0x6: 'LOADFVMLIB', 0x7: 'IDFVMLIB', 0x8: 'IDENT', 0x9: 'FVMFILE',
  0xa: 'PREPAGE', 0xb: 'DYSYMTAB', 0xc: 'LOAD_DYLIB', 0xd: 'ID_DYLIB', 0xe: 'LOAD_DYLINKER', 0xf: 'ID_DYLINKER', 0x10: 'PREBOUND_DYLIB',
  0x11: 'ROUTINES', 0x12: 'SUB_FRAMEWORK', 0x13: 'SUB_UMBRELLA', 0x14: 'SUB_CLIENT', 0x15: 'SUB_LIBRARY', 0x16: 'TWOLEVEL_HINTS', 0x17: 'PREBIND_CKSUM',
  0x80000018: 'LOAD_WEAK_DYLIB', 0x19: 'SEGMENT_64', 0x1a: 'ROUTINES_64', 0x1b: 'UUID', 0x8000001c: 'RPATH', 0x1d: 'CODE_SIGNATURE',
  0x1e: 'SEGMENT_SPLIT_INFO', 0x8000001f: 'REEXPORT_DYLIB', 0x20: 'LAZY_LOAD_DYLIB', 0x21: 'ENCRYPTION_INFO', 0x22: 'DYLD_INFO',
  0x80000022: 'DYLD_INFO_ONLY', 0x80000023: 'LOAD_UPWARD_DYLIB', 0x24: 'VERSION_MIN_MACOSX', 0x25: 'VERSION_MIN_IPHONEOS', 0x26: 'FUNCTION_STARTS',
  0x27: 'DYLD_ENVIRONMENT', 0x80000028: 'MAIN', 0x29: 'DATA_IN_CODE', 0x2a: 'SOURCE_VERSION', 0x2b: 'DYLIB_CODE_SIGN_DRS', 0x2c: 'ENCRYPTION_INFO_64',
  0x2d: 'LINKER_OPTION', 0x2e: 'LINKER_OPTIMIZATION_HINT', 0x2f: 'VERSION_MIN_TVOS', 0x30: 'VERSION_MIN_WATCHOS', 0x31: 'NOTE', 0x32: 'BUILD_VERSION',
  0x80000033: 'DYLD_EXPORTS_TRIE', 0x80000034: 'DYLD_CHAINED_FIXUPS', 0x80000035: 'FILESET_ENTRY', 0x36: 'ATOM_INFO', 0x37: 'FUNCTION_VARIANTS', 0x38: 'FUNCTION_VARIANT_FIXUPS', 0x39: 'TARGET_TRIPLE'
};
const DYLIB_CMDS = { 0xc: 'load', 0x80000018: 'weak', 0x8000001f: 'reexport', 0x80000023: 'upward', 0x20: 'lazy' };
const LINKEDIT_CMDS = new Set([0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x80000033, 0x80000034, 0x36, 0x37, 0x38]);
const CPU = { 7: 'i386', 0x1000007: 'x86_64', 12: 'arm', 0x100000c: 'arm64', 0x200000c: 'arm64_32', 18: 'ppc', 0x1000012: 'ppc64' };
const FILETYPE = { 1: 'OBJECT', 2: 'EXECUTE', 3: 'FVMLIB', 4: 'CORE', 5: 'PRELOAD', 6: 'DYLIB', 7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB', 10: 'DSYM', 11: 'KEXT_BUNDLE', 12: 'FILESET', 13: 'GPU_EXECUTE', 14: 'GPU_DYLIB' };
const MH_FLAGS = { 0x1: 'NOUNDEFS', 0x2: 'INCRLINK', 0x4: 'DYLDLINK', 0x8: 'BINDATLOAD', 0x10: 'PREBOUND', 0x20: 'SPLIT_SEGS', 0x40: 'LAZY_INIT',
  0x80: 'TWOLEVEL', 0x100: 'FORCE_FLAT', 0x200: 'NOMULTIDEFS', 0x400: 'NOFIXPREBINDING', 0x800: 'PREBINDABLE', 0x1000: 'ALLMODSBOUND',
  0x2000: 'SUBSECTIONS_VIA_SYMBOLS', 0x4000: 'CANONICAL', 0x8000: 'WEAK_DEFINES', 0x10000: 'BINDS_TO_WEAK', 0x20000: 'ALLOW_STACK_EXECUTION',
  0x40000: 'ROOT_SAFE', 0x80000: 'SETUID_SAFE', 0x100000: 'NO_REEXPORTED_DYLIBS', 0x200000: 'PIE', 0x400000: 'DEAD_STRIPPABLE_DYLIB',
  0x800000: 'HAS_TLV_DESCRIPTORS', 0x1000000: 'NO_HEAP_EXECUTION', 0x2000000: 'APP_EXTENSION_SAFE', 0x4000000: 'NLIST_OUTOFSYNC_WITH_DYLDINFO',
  0x8000000: 'SIM_SUPPORT', 0x80000000: 'DYLIB_IN_CACHE' };
const PLATFORM = { 1: 'macOS', 2: 'iOS', 3: 'tvOS', 4: 'watchOS', 5: 'bridgeOS', 6: 'Mac Catalyst', 7: 'iOS Simulator', 8: 'tvOS Simulator', 9: 'watchOS Simulator', 10: 'DriverKit', 11: 'visionOS', 12: 'visionOS Simulator', 13: 'firmware', 14: 'sepOS' };
const TOOL = { 1: 'clang', 2: 'swift', 3: 'ld', 4: 'lld', 1024: 'metal', 1025: 'airlld', 1026: 'airnt', 1027: 'airnt-plugin', 1028: 'airpack', 1031: 'gpuarchiver', 1032: 'metal-framework' };
const SEG_FLAGS = { 0x1: 'HIGHVM', 0x2: 'FVMLIB', 0x4: 'NORELOC', 0x8: 'PROTECTED_VERSION_1', 0x10: 'READ_ONLY' };
const SECT_TYPE = { 0: 'REGULAR', 1: 'ZEROFILL', 2: 'CSTRING_LITERALS', 3: '4BYTE_LITERALS', 4: '8BYTE_LITERALS', 5: 'LITERAL_POINTERS', 6: 'NON_LAZY_SYMBOL_POINTERS',
  7: 'LAZY_SYMBOL_POINTERS', 8: 'SYMBOL_STUBS', 9: 'MOD_INIT_FUNC_POINTERS', 10: 'MOD_TERM_FUNC_POINTERS', 11: 'COALESCED', 12: 'GB_ZEROFILL', 13: 'INTERPOSING',
  14: '16BYTE_LITERALS', 15: 'DTRACE_DOF', 16: 'LAZY_DYLIB_SYMBOL_POINTERS', 17: 'THREAD_LOCAL_REGULAR', 18: 'THREAD_LOCAL_ZEROFILL', 19: 'THREAD_LOCAL_VARIABLES',
  20: 'THREAD_LOCAL_VARIABLE_POINTERS', 21: 'THREAD_LOCAL_INIT_FUNCTION_POINTERS', 22: 'INIT_FUNC_OFFSETS' };

const ver32 = (v) => (v >>> 16) + '.' + ((v >>> 8) & 0xff) + '.' + (v & 0xff);
const dylibVer = ver32;
const prot = (v) => ((v & 1) ? 'r' : '-') + ((v & 2) ? 'w' : '-') + ((v & 4) ? 'x' : '-');
function flagList(v, map) { const out = []; let rest = v >>> 0; for (const k of Object.keys(map)) { const b = Number(k) >>> 0; if ((v & b) >>> 0 === b && b) { out.push(map[k]); rest = (rest & ~b) >>> 0; } } if (rest) out.push(hx(rest)); return out; }
function uleb(b, p, end) { let r = 0, s = 0, x; do { if (p.o >= end) { p.bad = true; return r; } x = b[p.o++]; r += (x & 0x7f) * Math.pow(2, s); s += 7; } while (x & 0x80 && s < 70); return r; }
function sleb(b, p, end) { let r = 0, s = 0, x; do { if (p.o >= end) { p.bad = true; return r; } x = b[p.o++]; r += (x & 0x7f) * Math.pow(2, s); s += 7; } while (x & 0x80 && s < 70); if (s < 53 && (x & 0x40)) r -= Math.pow(2, s); return r; }
function cstrAt(b, p, end) { const st = p.o; while (p.o < end && b[p.o] !== 0) p.o++; const s = utf8(b.subarray(st, p.o)); p.o++; return s; }

// ===========================================================================
// thin slice
// ===========================================================================
function parseSlice(file, base, size) {
  const warnings = [];
  const end = Math.min(file.length, base + (size || file.length - base));
  const b = file.subarray(base, end);
  if (b.length < 28) return { error: 'Slice too small for a Mach-O header.' };
  const m = new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  let is64, le;
  if (m === 0xfeedface) { is64 = false; le = true; } else if (m === 0xcefaedfe) { is64 = false; le = false; }
  else if (m === 0xfeedfacf) { is64 = true; le = true; } else if (m === 0xcffaedfe) { is64 = true; le = false; }
  else return { error: 'Not a Mach-O slice (magic ' + hx(m) + ').' };
  const r = new R(b, le);
  const hdr = { magic: hx(r.u32(0)), class: is64 ? '64-bit' : '32-bit', endian: le ? 'little' : 'big', cputype: r.u32(4) >>> 0, cpusubtype: r.u32(8) >>> 0, filetype: r.u32(12), ncmds: r.u32(16), sizeofcmds: r.u32(20), flags: r.u32(24) >>> 0 };
  hdr.cpu = CPU[hdr.cputype] || hx(hdr.cputype);
  const sub = hdr.cpusubtype & 0xffffff;
  if (hdr.cputype === 0x100000c && sub === 2) { hdr.cpu = 'arm64e'; hdr.ptrauthAbi = (hdr.cpusubtype & 0x80000000) ? 'versioned ABI ' + ((hdr.cpusubtype >>> 24) & 0xf) : 'unversioned'; }
  if (hdr.cputype === 0x1000007 && sub === 8) hdr.cpu = 'x86_64h';
  hdr.filetypeName = FILETYPE[hdr.filetype] || hx(hdr.filetype);
  hdr.flagNames = flagList(hdr.flags, MH_FLAGS);
  const lcStart = is64 ? 32 : 28;
  if (lcStart + hdr.sizeofcmds > b.length) warnings.push('sizeofcmds (' + hdr.sizeofcmds + ') extends past the end of the slice.');

  const commands = [], segments = [], sections = [], dylibs = [], rpaths = [];
  let symtab = null, dysymtab = null, dyldInfo = null, exportsTrie = null, chained = null, codeSig = null, uuid = null, entry = null, encryption = null, funcStarts = null;
  const ptr = is64 ? 8 : 4;
  let o = lcStart;
  const lcEnd = Math.min(b.length, lcStart + hdr.sizeofcmds);
  for (let i = 0; i < hdr.ncmds; i++) {
    if (o + 8 > b.length) { warnings.push('Load command ' + i + ' of ' + hdr.ncmds + ' lies past the end of the slice.'); break; }
    const cmd = r.u32(o) >>> 0, cmdsize = r.u32(o + 4);
    if (cmdsize < 8 || o + cmdsize > b.length) { warnings.push('Load command ' + i + ' (' + (LC[cmd] || hx(cmd)) + ') has invalid size ' + cmdsize + '.'); break; }
    if (o + cmdsize > lcEnd) warnings.push('Load command ' + i + ' extends past sizeofcmds.');
    const lstr = (rel) => { const off = r.u32(o + rel); return off >= cmdsize ? '' : r.str(o + off, cmdsize - off); };
    const c = { index: i, cmd: hx(cmd), name: 'LC_' + (LC[cmd] || 'UNKNOWN_' + hx(cmd)), offset: hx(o), size: cmdsize };
    if (cmd === 0x1 || cmd === 0x19) {
      const s64 = cmd === 0x19;
      const seg = s64
        ? { name: r.fixed(o + 8, 16), vmaddr: r.u64(o + 24), vmsize: r.u64(o + 32), fileoff: r.u64(o + 40), filesize: r.u64(o + 48), maxprot: r.u32(o + 56), initprot: r.u32(o + 60), nsects: r.u32(o + 64), flags: r.u32(o + 68) }
        : { name: r.fixed(o + 8, 16), vmaddr: r.u32(o + 24), vmsize: r.u32(o + 28), fileoff: r.u32(o + 32), filesize: r.u32(o + 36), maxprot: r.u32(o + 40), initprot: r.u32(o + 44), nsects: r.u32(o + 48), flags: r.u32(o + 52) };
      seg.index = segments.length;
      seg.sections = [];
      const ss = s64 ? 80 : 68;
      let so = o + (s64 ? 72 : 56);
      if (seg.nsects * ss > cmdsize) warnings.push('Segment ' + seg.name + ' declares ' + seg.nsects + ' sections that do not fit in its load command.');
      for (let k = 0; k < seg.nsects && so + ss <= o + cmdsize; k++, so += ss) {
        const sec = s64
          ? { sectname: r.fixed(so, 16), segname: r.fixed(so + 16, 16), addr: r.u64(so + 32), size: r.u64(so + 40), offset: r.u32(so + 48), align: r.u32(so + 52), reloff: r.u32(so + 56), nreloc: r.u32(so + 60), flags: r.u32(so + 64) >>> 0, reserved1: r.u32(so + 68), reserved2: r.u32(so + 72) }
          : { sectname: r.fixed(so, 16), segname: r.fixed(so + 16, 16), addr: r.u32(so + 32), size: r.u32(so + 36), offset: r.u32(so + 40), align: r.u32(so + 44), reloff: r.u32(so + 48), nreloc: r.u32(so + 52), flags: r.u32(so + 56) >>> 0, reserved1: r.u32(so + 60), reserved2: r.u32(so + 64) };
        sec.index = sections.length + 1;
        sec.type = SECT_TYPE[sec.flags & 0xff] || hx(sec.flags & 0xff);
        sec.attributes = flagList(sec.flags & 0xffffff00, { 0x80000000: 'PURE_INSTRUCTIONS', 0x40000000: 'NO_TOC', 0x20000000: 'STRIP_STATIC_SYMS', 0x10000000: 'NO_DEAD_STRIP', 0x08000000: 'LIVE_SUPPORT', 0x04000000: 'SELF_MODIFYING_CODE', 0x02000000: 'DEBUG', 0x400: 'SOME_INSTRUCTIONS', 0x200: 'EXT_RELOC', 0x100: 'LOC_RELOC' });
        seg.sections.push(sec); sections.push(sec);
      }
      Object.assign(c, { segname: seg.name, vmaddr: hx(seg.vmaddr), vmsize: hx(seg.vmsize), fileoff: seg.fileoff, filesize: seg.filesize, maxprot: prot(seg.maxprot), initprot: prot(seg.initprot), nsects: seg.nsects, flags: flagList(seg.flags, SEG_FLAGS) });
      segments.push(seg);
    } else if (DYLIB_CMDS[cmd] || cmd === 0xd) {
      const d = { name: lstr(8), timestamp: r.u32(o + 12), currentVersion: dylibVer(r.u32(o + 16)), compatibilityVersion: dylibVer(r.u32(o + 20)) };
      Object.assign(c, { dylib: d.name, timestamp: d.timestamp, currentVersion: d.currentVersion, compatibilityVersion: d.compatibilityVersion });
      if (cmd === 0xd) c.kind = 'id';
      else { c.kind = DYLIB_CMDS[cmd]; dylibs.push({ ...d, kind: DYLIB_CMDS[cmd], weak: cmd === 0x80000018, reexport: cmd === 0x8000001f, upward: cmd === 0x80000023, lazy: cmd === 0x20, ordinal: dylibs.length + 1 }); }
    } else if (cmd === 0xe || cmd === 0xf || cmd === 0x27) { c.path = lstr(8); }
    else if (cmd === 0x8000001c) { c.path = lstr(8); rpaths.push(c.path); }
    else if (cmd === 0x12 || cmd === 0x13 || cmd === 0x14 || cmd === 0x15) { c.value = lstr(8); }
    else if (cmd === 0x1b) {
      let u = ''; for (let k = 0; k < 16; k++) u += r.u8(o + 8 + k).toString(16).padStart(2, '0');
      uuid = u.toUpperCase().replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5'); c.uuid = uuid;
    } else if (cmd === 0x2) {
      symtab = { symoff: r.u32(o + 8), nsyms: r.u32(o + 12), stroff: r.u32(o + 16), strsize: r.u32(o + 20) }; Object.assign(c, symtab);
    } else if (cmd === 0xb) {
      const names = ['ilocalsym', 'nlocalsym', 'iextdefsym', 'nextdefsym', 'iundefsym', 'nundefsym', 'tocoff', 'ntoc', 'modtaboff', 'nmodtab', 'extrefsymoff', 'nextrefsyms', 'indirectsymoff', 'nindirectsyms', 'extreloff', 'nextrel', 'locreloff', 'nlocrel'];
      dysymtab = {}; names.forEach((n, k) => { dysymtab[n] = r.u32(o + 8 + k * 4); }); Object.assign(c, dysymtab);
    } else if (cmd === 0x22 || cmd === 0x80000022) {
      const n = ['rebase_off', 'rebase_size', 'bind_off', 'bind_size', 'weak_bind_off', 'weak_bind_size', 'lazy_bind_off', 'lazy_bind_size', 'export_off', 'export_size'];
      dyldInfo = {}; n.forEach((x, k) => { dyldInfo[x] = r.u32(o + 8 + k * 4); }); Object.assign(c, dyldInfo);
    } else if (LINKEDIT_CMDS.has(cmd)) {
      const ld = { dataoff: r.u32(o + 8), datasize: r.u32(o + 12) }; Object.assign(c, ld);
      if (cmd === 0x1d) codeSig = ld; else if (cmd === 0x80000033) exportsTrie = ld; else if (cmd === 0x80000034) chained = ld; else if (cmd === 0x26) funcStarts = ld;
      if (ld.dataoff + ld.datasize > b.length) warnings.push(c.name + ' data (' + hx(ld.dataoff) + '+' + ld.datasize + ') extends past the end of the slice.');
    } else if (cmd === 0x24 || cmd === 0x25 || cmd === 0x2f || cmd === 0x30) {
      c.platform = { 0x24: 'macOS', 0x25: 'iOS', 0x2f: 'tvOS', 0x30: 'watchOS' }[cmd]; c.minOS = ver32(r.u32(o + 8)); c.sdk = ver32(r.u32(o + 12));
    } else if (cmd === 0x32) {
      c.platform = PLATFORM[r.u32(o + 8)] || String(r.u32(o + 8)); c.minOS = ver32(r.u32(o + 12)); c.sdk = ver32(r.u32(o + 16));
      const nt = r.u32(o + 20); c.tools = [];
      for (let k = 0; k < nt && 24 + k * 8 + 8 <= cmdsize; k++) { const t = r.u32(o + 24 + k * 8); c.tools.push({ tool: TOOL[t] || String(t), version: ver32(r.u32(o + 28 + k * 8)) }); }
    } else if (cmd === 0x2a) {
      const v = r.u64b(o + 8);
      c.version = [v >> 40n, (v >> 30n) & 0x3ffn, (v >> 20n) & 0x3ffn, (v >> 10n) & 0x3ffn, v & 0x3ffn].map(String).join('.').replace(/(\.0)+$/, '');
    } else if (cmd === 0x80000028) {
      entry = { kind: 'LC_MAIN', entryoff: r.u64(o + 8), stacksize: r.u64(o + 16) }; c.entryoff = hx(entry.entryoff); c.stacksize = entry.stacksize;
    } else if (cmd === 0x4 || cmd === 0x5) {
      const flavor = r.u32(o + 8); const cnt = r.u32(o + 12); const st = o + 16;
      let pc = null;
      if (hdr.cputype === 0x1000007 && flavor === 4) pc = r.u64(st + 16 * 8);
      else if ((hdr.cputype === 0x100000c) && flavor === 6) pc = r.u64(st + 32 * 8);
      else if (hdr.cputype === 7 && flavor === 1) pc = r.u32(st + 10 * 4);
      else if (hdr.cputype === 12 && flavor === 1) pc = r.u32(st + 15 * 4);
      else if (hdr.cputype === 18 && flavor === 1) pc = r.u32(st);
      Object.assign(c, { flavor, count: cnt, pc: pc == null ? null : hx(pc) });
      if (cmd === 0x5 && pc != null) entry = { kind: 'LC_UNIXTHREAD', pc };
    } else if (cmd === 0x21 || cmd === 0x2c) {
      encryption = { cryptoff: r.u32(o + 8), cryptsize: r.u32(o + 12), cryptid: r.u32(o + 16) }; Object.assign(c, encryption);
    } else if (cmd === 0x2d) {
      const n = r.u32(o + 8); c.options = []; let p = o + 12;
      for (let k = 0; k < n && p < o + cmdsize; k++) { const s = r.str(p, o + cmdsize - p); c.options.push(s); p += s.length + 1; }
    } else if (cmd === 0x31) { c.owner = r.fixed(o + 8, 16); c.dataOffset = r.u64(o + 24); c.dataSize = r.u64(o + 32); }
    else if (cmd === 0x80000035) { c.vmaddr = hx(r.u64(o + 8)); c.fileoff = r.u64(o + 16); c.entryId = lstr(24); }
    else if (cmd === 0x11 || cmd === 0x1a) { c.initAddress = hx(cmd === 0x1a ? r.u64(o + 8) : r.u32(o + 8)); }
    else if (cmd === 0x39) { c.triple = lstr(8); }
    commands.push(c);
    o += cmdsize;
  }
  const ctx = { b, r, is64, le, ptr, hdr, segments, sections, dylibs, warnings };

  // symbols
  const syms = parseSymbols(ctx, symtab, dysymtab);
  // dyld info
  const binds = { bind: [], weak: [], lazy: [] }; let rebaseCount = null; let exportsList = [];
  if (dyldInfo) {
    binds.bind = runBind(ctx, dyldInfo.bind_off, dyldInfo.bind_size, 'bind');
    binds.weak = runBind(ctx, dyldInfo.weak_bind_off, dyldInfo.weak_bind_size, 'weak');
    binds.lazy = runBind(ctx, dyldInfo.lazy_bind_off, dyldInfo.lazy_bind_size, 'lazy');
    rebaseCount = runRebase(ctx, dyldInfo.rebase_off, dyldInfo.rebase_size);
    if (dyldInfo.export_size) exportsList = parseTrie(ctx, dyldInfo.export_off, dyldInfo.export_size);
  }
  if (exportsTrie && exportsTrie.datasize) exportsList = parseTrie(ctx, exportsTrie.dataoff, exportsTrie.datasize);
  const chainedInfo = chained && chained.datasize ? parseChained(ctx, chained.dataoff, chained.datasize) : null;
  const fstarts = funcStarts ? countFunctionStarts(ctx, funcStarts) : null;
  const signature = codeSig ? parseCodeSignature(ctx, codeSig) : null;

  // imports
  const importSet = new Map();
  for (const s of syms.symbols) if (s.undefined && s.external && s.name) importSet.set(s.name, s.library);
  for (const k of ['bind', 'weak', 'lazy']) for (const e of binds[k]) if (e.symbol && !importSet.has(e.symbol)) importSet.set(e.symbol, e.library);
  if (chainedInfo) for (const im of chainedInfo.imports) if (im.name && !importSet.has(im.name)) importSet.set(im.name, im.library);
  const imports = [...importSet.entries()].map(([name, library]) => ({ name, library })).sort((a, c2) => a.name < c2.name ? -1 : a.name > c2.name ? 1 : 0);
  const symhashList = [...new Set(syms.symbols.filter(s => !s.stab && s.external && s.undefined && s.name).map(s => s.name))].sort();
  const symhash = syms.present ? md5Hex(new TextEncoder().encode(symhashList.join(','))) : null;

  // capability tagging
  const strip = (n) => n.startsWith('_') ? n.slice(1) : n;
  const strs = asciiStrings(b, 5);
  // Go: libSystem imports reached only through standard-library trampolines
  // (syscall.libc_X_trampoline, runtime.X_trampoline) are the same in every Go
  // program that links the package, so they are kept out of the behaviour
  // rules and listed as the Go baseline. Package / function names from pclntab
  // (kept even when stripped) drive the Go rules instead.
  let go = { isGo: false };
  try { go = goEvidence(b); } catch (e) { warnings.push('Go analysis failed: ' + e.message); }
  const goStdImports = new Set();
  if (go.isGo) {
    for (const f of go.functions) {
      const m = /^(.+?)\.(?:libc_)?([A-Za-z0-9_]+?)_trampoline$/.exec(f);
      if (m && isGoStdPackage(m[1])) goStdImports.add(m[2]);
    }
  }
  const capImports = imports.map(x => strip(x.name)).filter(n => !goStdImports.has(n));
  const capabilities = matchCapabilities(MACOS_RULES, { imports: capImports, strings: strs, libraries: dylibs.map(d => d.name) });
  let goInfo = null;
  if (go.isGo) {
    for (const c of matchGoRules(go, 'macos')) capabilities.push(c);
    const baseline = imports.map(x => strip(x.name)).filter(n => goStdImports.has(n));
    goInfo = { goVersion: go.goVersion, mainPath: go.mainPath, source: go.source, packageCount: go.packages.size, functionCount: go.functions.length, userPackages: go.userPackages, deps: go.deps,
      baselineImports: baseline,
      summary: goSummaryLines(go).concat(baseline.length ? ['Go standard-library baseline imports (not behaviour evidence, called through runtime / syscall trampolines): ' + baseline.join(', ')] : []) };
    for (const w of go.warnings) warnings.push(w);
  }

  // entry
  let entryInfo = null;
  if (entry) {
    let va = null;
    const text = segments.find(s => s.name === '__TEXT');
    if (entry.kind === 'LC_MAIN' && text) va = text.vmaddr - text.fileoff + entry.entryoff;
    else if (entry.pc != null) va = entry.pc;
    const sec = va == null ? null : sections.find(s => va >= s.addr && va < s.addr + s.size);
    entryInfo = { kind: entry.kind, fileOffset: entry.entryoff != null ? hx(entry.entryoff) : null, address: va == null ? null : hx(va), section: sec ? sec.segname + ',' + sec.sectname : null };
  }

  // security
  const importNames = new Set(imports.map(x => x.name));
  const cd = signature && signature.codeDirectories[0];
  const allCdFlags = signature ? signature.codeDirectories.reduce((a, d) => a | d.flags, 0) : 0;
  const restrictSeg = segments.some(s => s.name === '__RESTRICT') || sections.some(s => s.sectname === '__restrict');
  const security = {
    pie: hdr.filetype === 2 ? !!(hdr.flags & 0x200000) : null,
    stackCanary: importNames.has('___stack_chk_fail') || importNames.has('___stack_chk_guard'),
    arc: importNames.has('_objc_release') || importNames.has('_objc_retain') || importNames.has('_objc_autoreleaseReturnValue') || importNames.has('_objc_storeStrong'),
    swift: dylibs.some(d => /libswiftCore/.test(d.name)) || sections.some(s => s.sectname.startsWith('__swift5')),
    noHeapExecution: !!(hdr.flags & 0x1000000), allowStackExecution: !!(hdr.flags & 0x20000),
    signed: !!signature && signature.codeDirectories.length > 0,
    adhoc: !!(cd && (cd.flags & 0x2)), linkerSigned: !!(cd && (cd.flags & 0x20000)),
    hardenedRuntime: !!(allCdFlags & 0x10000), libraryValidation: !!(allCdFlags & 0x2000), restrictFlag: !!(allCdFlags & 0x800),
    teamId: cd ? cd.teamId || null : null, identifier: cd ? cd.identifier : null,
    certificateSigned: !!(signature && signature.cms && signature.cms.certificates.length),
    encrypted: !!(encryption && encryption.cryptid), restrictSegment: restrictSeg,
    pageHashesValid: signature && signature.verification ? signature.verification.every(v => v.codeSlotsMismatched === 0) : null,
    rwxSegments: segments.filter(s => (s.initprot & 6) === 6).map(s => s.name)
  };
  const anomalies = buildAnomalies(ctx, { security, signature, entryInfo, dylibs, rpaths, commands, encryption });

  return {
    header: hdr, commands, segments: segments.map(s => ({ index: s.index, name: s.name, vmaddr: hx(s.vmaddr), vmsize: hx(s.vmsize), fileoff: s.fileoff, filesize: s.filesize, initprot: prot(s.initprot), maxprot: prot(s.maxprot), nsects: s.nsects, flags: flagList(s.flags, SEG_FLAGS) })),
    sections: sections.map(s => ({ index: s.index, segment: s.segname, name: s.sectname, addr: hx(s.addr), size: s.size, offset: s.offset, type: s.type, attributes: s.attributes })),
    dylibs, rpaths, uuid, entry: entryInfo, encryption, functionStarts: fstarts,
    symbols: syms, imports, exports: exportsList, binds, rebaseCount, chainedFixups: chainedInfo,
    signature, symhash, symhashInput: symhashList.join(','),
    capabilities, go: goInfo, security, anomalies, warnings
  };
}

// ---------------------------------------------------------------------------
// symbols
// ---------------------------------------------------------------------------
const N_TYPE_NAME = { 0x0: 'UNDF', 0x2: 'ABS', 0xe: 'SECT', 0xc: 'PBUD', 0xa: 'INDR' };
const STAB = { 0x20: 'GSYM', 0x22: 'FNAME', 0x24: 'FUN', 0x26: 'STSYM', 0x28: 'LCSYM', 0x2e: 'BNSYM', 0x30: 'OPT', 0x3c: 'AST', 0x40: 'RSYM', 0x44: 'SLINE', 0x4e: 'ENSYM', 0x60: 'SSYM', 0x64: 'SO', 0x66: 'OSO', 0x80: 'LSYM', 0x82: 'BINCL', 0x84: 'SOL', 0x86: 'PARAMS', 0x88: 'VERSION', 0x8a: 'OLEVEL', 0xa0: 'PSYM', 0xa2: 'EINCL', 0xa4: 'ENTRY', 0xc0: 'LBRAC', 0xc2: 'EXCL', 0xe0: 'RBRAC', 0xe2: 'BCOMM', 0xe4: 'ECOMM', 0xe8: 'ECOML', 0xfe: 'LENG' };

function ordinalLib(ctx, ord) {
  if (ord === 0) return 'this image';
  if (ord === 0xfe || ord === -2) return 'dynamic lookup';
  if (ord === 0xff || ord === -1) return 'main executable';
  if (ord === -3) return 'weak lookup';
  const d = ctx.dylibs[ord - 1];
  return d ? d.name : 'invalid ordinal ' + ord;
}
// Short library name as printed by symbol listing tools: framework name, or
// the file name without ".dylib" and without trailing ".N" / ".A" version parts.
const shortLib = (p) => {
  if (!p) return p;
  const fw = p.match(/(?:^|\/)([^/]+)\.framework\/(?:Versions\/[^/]+\/)?([^/]+)$/);
  if (fw && (fw[2] === fw[1] || fw[2].startsWith(fw[1] + '_'))) return fw[1];
  return trimEndDotAlnum(p.split('/').pop().replace(/\.dylib$/, '').replace(/(_debug|_profile)$/, ''));
};

function parseSymbols(ctx, symtab, dysymtab) {
  const { r, is64, sections, warnings, hdr } = ctx;
  const out = { present: !!symtab, count: 0, symbols: [], stabs: 0 };
  if (!symtab) return out;
  const step = is64 ? 16 : 12;
  if (!r.ok(symtab.symoff, 0) || symtab.symoff + symtab.nsyms * step > r.n) warnings.push('Symbol table (' + symtab.nsyms + ' entries at ' + hx(symtab.symoff) + ') extends past the end of the slice.');
  if (symtab.stroff + symtab.strsize > r.n) warnings.push('String table extends past the end of the slice.');
  const twoLevel = !!(hdr.flags & 0x80);
  for (let i = 0; i < symtab.nsyms; i++) {
    const o = symtab.symoff + i * step;
    if (!r.ok(o, step)) break;
    const strx = r.u32(o), type = r.u8(o + 4), sect = r.u8(o + 5), desc = r.u16(o + 6), value = is64 ? r.u64(o + 8) : r.u32(o + 8);
    const name = strx && strx < symtab.strsize ? r.str(symtab.stroff + strx, symtab.strsize - strx) : '';
    const s = { index: i, name, value: hx(value), type: hx(type), sect, desc: hx(desc) };
    if (type & 0xe0) { s.stab = STAB[type] || hx(type); out.stabs++; out.symbols.push(s); continue; }
    const t = type & 0x0e;
    s.kind = N_TYPE_NAME[t] || hx(t);
    s.external = !!(type & 1); s.privateExternal = !!(type & 0x10);
    s.undefined = t === 0;
    if (t === 0 && value !== 0 && s.external) { s.common = true; s.undefined = false; s.commonSize = value; }
    if (t === 0xe) { const sc = sections[sect - 1]; s.section = sc ? sc.segname + ',' + sc.sectname : 'invalid section ' + sect; }
    if (t === 0 && !s.common || t === 0xc) {
      const ord = (desc >> 8) & 0xff;
      if (twoLevel) { s.libraryOrdinal = ord; s.library = ordinalLib(ctx, ord); }
      s.weakRef = !!(desc & 0x40);
    } else {
      s.weakDef = !!(desc & 0x80);
      if (desc & 0x8) s.thumb = true;
      if (desc & 0x200) s.altEntry = true;
    }
    if (desc & 0x10) s.referencedDynamically = true;
    if (desc & 0x20) s.noDeadStrip = true;
    if (t === 0xa) { const ix = value; s.indirectName = ix && ix < symtab.strsize ? r.str(symtab.stroff + ix) : ''; }
    const d = demangle(name);
    if (d && d !== name) s.demangled = d;
    out.symbols.push(s);
  }
  out.count = out.symbols.length;
  out.dysymtab = dysymtab || null;
  return out;
}

// ---------------------------------------------------------------------------
// dyld info opcodes
// ---------------------------------------------------------------------------
function segAddr(ctx, segIndex, off) { const s = ctx.segments[segIndex]; return s ? BigInt.asUintN(64, BigInt(s.vmaddr) + off) : null; }
// ULEB128 as BigInt (bind address arithmetic wraps modulo 2^64)
function ulebBig(b, p, end) { let r = 0n, s = 0n, x; do { if (p.o >= end) { p.bad = true; return r; } x = b[p.o++]; r |= BigInt(x & 0x7f) << s; s += 7n; } while (x & 0x80 && s < 70n); return BigInt.asUintN(64, r); }

function runBind(ctx, off, size, kind) {
  const { b, ptr, warnings, segments } = ctx;
  const out = [];
  if (!size) return out;
  const end = Math.min(b.length, off + size);
  if (off + size > b.length) warnings.push(kind + ' opcodes extend past the end of the slice.');
  const p = { o: off };
  let ord = 0, sym = '', flags = 0, type = 1, addend = 0, seg = 0, so = 0n;
  const P = BigInt(ptr);
  const add = (v) => { so = BigInt.asUintN(64, so + v); };
  let guard = 0;
  const emit = () => {
    const s = segments[seg];
    out.push({ kind, segment: s ? s.name : 'seg#' + seg, address: hx(segAddr(ctx, seg, so) ?? 0n), type: type === 1 ? 'pointer' : type === 2 ? 'text abs32' : type === 3 ? 'text pcrel32' : String(type), ordinal: ord, library: ordinalLib(ctx, ord), symbol: sym, addend, weakImport: !!(flags & 1) });
  };
  while (p.o < end && guard++ < 10000000) {
    const byte = b[p.o++]; const op = byte & 0xf0, imm = byte & 0x0f;
    switch (op) {
      case 0x00: if (kind !== 'lazy') return out; break;
      case 0x10: ord = imm; break;
      case 0x20: ord = uleb(b, p, end); break;
      case 0x30: ord = imm === 0 ? 0 : (0xf0 | imm) - 256; break;
      case 0x40: flags = imm; sym = cstrAt(b, p, end); break;
      case 0x50: type = imm; break;
      case 0x60: addend = sleb(b, p, end); break;
      case 0x70: seg = imm; so = ulebBig(b, p, end); break;
      case 0x80: add(ulebBig(b, p, end)); break;
      case 0x90: emit(); add(P); break;
      case 0xa0: emit(); add(P + ulebBig(b, p, end)); break;
      case 0xb0: emit(); add(BigInt(imm) * P + P); break;
      case 0xc0: { const cnt = uleb(b, p, end), skip = ulebBig(b, p, end); if (cnt > 1e7) { warnings.push('Absurd bind repeat count ' + cnt + '; stopped.'); return out; } for (let k = 0; k < cnt; k++) { emit(); add(skip + P); } break; }
      case 0xd0: if (imm === 0) uleb(b, p, end); else if (imm !== 1) { warnings.push('Unknown threaded bind sub-opcode ' + imm + '.'); return out; } break;
      default: warnings.push('Unknown ' + kind + ' opcode ' + hx(byte) + ' at ' + hx(p.o - 1) + '; stopped.'); return out;
    }
    if (p.bad) { warnings.push(kind + ' opcode stream truncated.'); break; }
  }
  return out;
}

function runRebase(ctx, off, size) {
  const { b, warnings } = ctx;
  if (!size) return 0;
  const end = Math.min(b.length, off + size);
  const p = { o: off };
  let count = 0, guard = 0;
  while (p.o < end && guard++ < 10000000) {
    const byte = b[p.o++]; const op = byte & 0xf0, imm = byte & 0x0f;
    switch (op) {
      case 0x00: return count;
      case 0x10: break;
      case 0x20: uleb(b, p, end); break;
      case 0x30: uleb(b, p, end); break;
      case 0x40: break;
      case 0x50: count += imm; break;
      case 0x60: count += uleb(b, p, end); break;
      case 0x70: count += 1; uleb(b, p, end); break;
      case 0x80: { const n = uleb(b, p, end); uleb(b, p, end); count += n; break; }
      default: warnings.push('Unknown rebase opcode ' + hx(byte) + '; stopped.'); return count;
    }
    if (p.bad) break;
  }
  return count;
}

function parseTrie(ctx, off, size) {
  const { b, warnings } = ctx;
  const end = Math.min(b.length, off + size);
  if (off + size > b.length) warnings.push('Export trie extends past the end of the slice.');
  const out = [];
  const visited = new Set();
  const stack = [{ node: off, prefix: '' }];
  let guard = 0;
  while (stack.length && guard++ < 5000000) {
    const { node, prefix } = stack.pop();
    if (node < off || node >= end) { warnings.push('Export trie node offset out of range.'); continue; }
    if (visited.has(node)) { warnings.push('Export trie contains a cycle; node revisited.'); continue; }
    visited.add(node);
    const p = { o: node };
    const tsize = uleb(b, p, end);
    const childStart = p.o + tsize;
    if (tsize) {
      const flags = uleb(b, p, end);
      const e = { name: prefix, flags: hx(flags), kind: ['regular', 'thread-local', 'absolute', 'kind3'][flags & 3] };
      if (flags & 4) e.weak = true;
      if (flags & 8) { e.reexport = true; const ord = uleb(b, p, end); e.library = ordinalLib(ctx, ord); e.importName = cstrAt(b, p, end) || prefix; }
      else { e.address = hx(uleb(b, p, end)); if (flags & 0x10) { e.stubAndResolver = true; e.resolver = hx(uleb(b, p, end)); } }
      if (flags & 0x20) e.staticResolver = true;
      out.push(e);
    }
    p.o = childStart;
    if (p.o >= end) continue;
    const n = b[p.o++];
    const kids = [];
    for (let i = 0; i < n && p.o < end; i++) {
      const edge = cstrAt(b, p, end);
      const child = uleb(b, p, end);
      kids.push({ node: off + child, prefix: prefix + edge });
      if (p.bad) break;
    }
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
  }
  out.sort((a, c) => a.name < c.name ? -1 : a.name > c.name ? 1 : 0);
  return out;
}

const CHAINED_FORMATS = { 1: 'ARM64E', 2: '64', 3: '32', 4: '32_CACHE', 5: '32_FIRMWARE', 6: '64_OFFSET', 7: 'ARM64E_KERNEL', 8: '64_KERNEL_CACHE', 9: 'ARM64E_USERLAND', 10: 'ARM64E_FIRMWARE', 11: 'X86_64_KERNEL_CACHE', 12: 'ARM64E_USERLAND24', 13: 'ARM64E_SHARED_CACHE', 14: 'ARM64E_SEGMENTED' };

function parseChained(ctx, off, size) {
  const { b, warnings, segments } = ctx;
  const rb = new R(b, true);
  const end = Math.min(b.length, off + size);
  const res = { version: rb.u32(off), startsOffset: rb.u32(off + 4), importsOffset: rb.u32(off + 8), symbolsOffset: rb.u32(off + 12), importsCount: rb.u32(off + 16), importsFormat: rb.u32(off + 20), symbolsFormat: rb.u32(off + 24), imports: [], segments: [], binds: [], rebaseCount: 0 };
  if (res.symbolsFormat !== 0) { warnings.push('Chained fixups use compressed symbol names (format ' + res.symbolsFormat + '); names not decoded.'); }
  const isz = res.importsFormat === 1 ? 4 : res.importsFormat === 2 ? 8 : res.importsFormat === 3 ? 16 : 0;
  if (!isz) warnings.push('Unknown chained import format ' + res.importsFormat + '.');
  const symBase = off + res.symbolsOffset;
  for (let i = 0; isz && i < res.importsCount; i++) {
    const o = off + res.importsOffset + i * isz;
    if (o + isz > end) { warnings.push('Chained imports table truncated at ' + i + ' of ' + res.importsCount + '.'); break; }
    let ord, weak, nameOff, addend = 0;
    if (res.importsFormat === 3) { const v = rb.u64b(o); ord = Number(v & 0xffffn); if (ord > 0xfff0) ord -= 0x10000; weak = !!((v >> 16n) & 1n); nameOff = Number(v >> 32n); addend = Number(rb.u64b(o + 8)); }
    else { const v = rb.u32(o); ord = v & 0xff; if (ord > 0xf0) ord -= 0x100; weak = !!((v >>> 8) & 1); nameOff = v >>> 9; if (res.importsFormat === 2) addend = rb.i32(o + 4); }
    const name = res.symbolsFormat === 0 && symBase + nameOff < end ? rb.str(symBase + nameOff, end - symBase - nameOff) : '';
    res.imports.push({ index: i, name, ordinal: ord, library: ordinalLib(ctx, ord), weak, addend });
  }
  // starts
  const so = off + res.startsOffset;
  const segCount = rb.u32(so);
  for (let i = 0; i < segCount; i++) {
    const infoOff = rb.u32(so + 4 + i * 4);
    if (!infoOff) continue;
    const io = so + infoOff;
    if (io + 22 > end) { warnings.push('Chained starts for segment ' + i + ' out of range.'); continue; }
    const seg = { segment: segments[i] ? segments[i].name : 'seg#' + i, size: rb.u32(io), pageSize: rb.u16(io + 4), pointerFormat: rb.u16(io + 6), pointerFormatName: CHAINED_FORMATS[rb.u16(io + 6)] || String(rb.u16(io + 6)), segmentOffset: hx(rb.u64(io + 8)), maxValidPointer: rb.u32(io + 16), pageCount: rb.u16(io + 20), fixups: 0 };
    res.segments.push(seg);
    walkChains(ctx, rb, io, seg, segments[i], res, end);
  }
  return res;
}

function walkChains(ctx, rb, io, seg, segCmd, res, end) {
  const { b, warnings } = ctx;
  if (!segCmd) return;
  const fmt = seg.pointerFormat;
  const supported = [1, 2, 6, 9, 12, 3];
  if (!supported.includes(fmt)) { warnings.push('Chained pointer format ' + seg.pointerFormatName + ' in ' + seg.segment + ' not walked.'); return; }
  const stride = (fmt === 1 || fmt === 9 || fmt === 12) ? 8 : 4;
  for (let pi = 0; pi < seg.pageCount; pi++) {
    const start = rb.u16(io + 22 + pi * 2);
    if (start === 0xffff) continue;
    if (start & 0x8000) { warnings.push('Multi-start chained pages (32-bit) not walked.'); continue; }
    let o = segCmd.fileoff + pi * seg.pageSize + start;
    let guard = 0;
    for (;;) {
      if (!rb.ok(o, fmt === 3 ? 4 : 8) || guard++ > 1e6) { warnings.push('Chained fixup chain leaves the file in ' + seg.segment + '.'); break; }
      let next, bind = false, ordinal = 0, addend = 0;
      if (fmt === 3) { const v = rb.u32(o); bind = !!(v >>> 31); next = (v >>> 26) & 0x1f; ordinal = v & 0xfffff; addend = (v >>> 20) & 0x3f; }
      else {
        const v = rb.u64b(o);
        if (fmt === 2 || fmt === 6) { bind = !!(v >> 63n); next = Number((v >> 51n) & 0xfffn); if (bind) { ordinal = Number(v & 0xffffffn); addend = Number((v >> 24n) & 0xffn); } }
        else { bind = !!((v >> 62n) & 1n); next = Number((v >> 51n) & 0x7ffn); const auth = !!(v >> 63n); if (bind) { ordinal = fmt === 12 ? Number(v & 0xffffffn) : Number(v & 0xffffn); if (!auth) addend = Number((v >> 32n) & 0x7ffffn); } }
      }
      seg.fixups++;
      if (bind) {
        const im = res.imports[ordinal];
        const va = segCmd.vmaddr + (o - segCmd.fileoff);
        res.binds.push({ segment: seg.segment, address: hx(va), symbol: im ? im.name : '(import #' + ordinal + ')', library: im ? im.library : null, addend: addend + (im ? im.addend : 0), weak: im ? im.weak : false });
      } else res.rebaseCount++;
      if (!next) break;
      o += next * stride;
      if (o >= end && o >= b.length) break;
    }
  }
}

function countFunctionStarts(ctx, ld) {
  const { b } = ctx;
  const end = Math.min(b.length, ld.dataoff + ld.datasize);
  const p = { o: ld.dataoff };
  let n = 0;
  while (p.o < end) { const v = uleb(b, p, end); if (!v || p.bad) break; n++; }
  return { count: n, dataoff: ld.dataoff, datasize: ld.datasize };
}

// ---------------------------------------------------------------------------
// code signature
// ---------------------------------------------------------------------------
const BLOB_MAGIC = { 0xfade0c02: 'CodeDirectory', 0xfade0c01: 'Requirements', 0xfade0c00: 'Requirement', 0xfade7171: 'Entitlements', 0xfade7172: 'DER Entitlements',
  0xfade0b01: 'CMS Signature (BlobWrapper)', 0xfade0cc0: 'Embedded Signature', 0xfade0cc1: 'Detached Signature', 0xfade8181: 'Launch Constraint' };
const SLOT = { 0: 'CodeDirectory', 1: 'Info.plist', 2: 'Requirements', 3: 'Resource Directory', 4: 'Application Specific', 5: 'Entitlements', 6: 'Rep Specific', 7: 'DER Entitlements',
  8: 'Launch Constraint (self)', 9: 'Launch Constraint (parent)', 10: 'Launch Constraint (responsible)', 11: 'Library Constraint',
  0x1000: 'Alternate CodeDirectory 0', 0x1001: 'Alternate CodeDirectory 1', 0x1002: 'Alternate CodeDirectory 2', 0x1003: 'Alternate CodeDirectory 3', 0x1004: 'Alternate CodeDirectory 4',
  0x10000: 'CMS Signature', 0x10001: 'Identification', 0x10002: 'Ticket' };
const CD_FLAGS = { 0x1: 'host', 0x2: 'adhoc', 0x100: 'hard', 0x200: 'kill', 0x400: 'expires', 0x800: 'restrict', 0x1000: 'enforcement', 0x2000: 'library-validation', 0x10000: 'runtime', 0x20000: 'linker-signed' };
const HASH_TYPE = { 1: 'SHA-1', 2: 'SHA-256', 3: 'SHA-256 (truncated)', 4: 'SHA-384' };
const EXEC_SEG = { 0x1: 'MAIN_BINARY', 0x10: 'ALLOW_UNSIGNED', 0x20: 'DEBUGGER', 0x40: 'JIT', 0x80: 'SKIP_LV', 0x100: 'CAN_LOAD_CDHASH', 0x200: 'CAN_EXEC_CDHASH' };
function hashFn(t) { return t === 1 ? sha1 : t === 2 || t === 3 ? sha256 : t === 4 ? sha384 : null; }

function parseCodeSignature(ctx, ld) {
  const { b, warnings } = ctx;
  const base = ld.dataoff;
  const rb = new R(b, false);
  const sig = { offset: hx(base), size: ld.datasize, superBlob: null, blobs: [], codeDirectories: [], requirements: null, entitlements: null, derEntitlements: null, cms: null, verification: [] };
  if (!rb.ok(base, 12)) { warnings.push('Code signature lies outside the slice.'); return sig; }
  const magic = rb.u32(base) >>> 0, len = rb.u32(base + 4), count = rb.u32(base + 8);
  sig.superBlob = { magic: hx(magic), magicName: BLOB_MAGIC[magic] || null, length: len, count };
  if (magic !== 0xfade0cc0) { warnings.push('Code signature SuperBlob magic ' + hx(magic) + ' is not the embedded-signature magic.'); return sig; }
  const sbEnd = Math.min(b.length, base + len);
  for (let i = 0; i < count; i++) {
    const io = base + 12 + i * 8;
    if (io + 8 > sbEnd) { warnings.push('SuperBlob index truncated at entry ' + i + '.'); break; }
    const type = rb.u32(io) >>> 0, off = rb.u32(io + 4);
    const bo = base + off;
    const bm = rb.u32(bo) >>> 0, bl = rb.u32(bo + 4);
    const entry = { slot: type, slotName: SLOT[type] || hx(type), offset: off, magic: hx(bm), magicName: BLOB_MAGIC[bm] || null, length: bl };
    sig.blobs.push(entry);
    if (bo + 8 > sbEnd || bo + bl > sbEnd || bl < 8) { warnings.push('Blob ' + entry.slotName + ' lies outside the SuperBlob.'); entry.invalid = true; continue; }
    const blob = b.subarray(bo, bo + bl);
    if (bm === 0xfade0c02) sig.codeDirectories.push(parseCodeDirectory(ctx, blob, type));
    else if (bm === 0xfade0c01) sig.requirements = parseRequirementSet(blob, warnings);
    else if (bm === 0xfade7171) { const xml = utf8(blob.subarray(8)); sig.entitlements = { xml, parsed: parsePlist(xml, warnings), blob }; }
    else if (bm === 0xfade7172) sig.derEntitlements = { parsed: parseDerEntitlements(blob.subarray(8), warnings), size: bl - 8, blob };
    else if (bm === 0xfade0b01) sig.cms = parseCMS(blob.subarray(8), warnings);
  }
  // verification of code slots + special slots
  for (const cd of sig.codeDirectories) {
    const v = verifyCodeDirectory(ctx, cd, sig);
    sig.verification.push(v);
  }
  // strip raw blobs from output
  if (sig.entitlements) delete sig.entitlements.blob;
  if (sig.derEntitlements) delete sig.derEntitlements.blob;
  for (const cd of sig.codeDirectories) delete cd._raw;
  return sig;
}

function parseCodeDirectory(ctx, blob, slot) {
  const rb = new R(blob, false);
  const v = rb.u32(8);
  const cd = { slot, slotName: SLOT[slot] || hx(slot), version: hx(v), length: rb.u32(4), flags: rb.u32(12), hashOffset: rb.u32(16), identOffset: rb.u32(20), nSpecialSlots: rb.u32(24), nCodeSlots: rb.u32(28),
    codeLimit: rb.u32(32), hashSize: rb.u8(36), hashType: rb.u8(37), platform: rb.u8(38), pageSizeLog2: rb.u8(39) };
  cd.flagNames = flagList(cd.flags, CD_FLAGS);
  cd.hashTypeName = HASH_TYPE[cd.hashType] || String(cd.hashType);
  cd.pageSize = cd.pageSizeLog2 ? Math.pow(2, cd.pageSizeLog2) : 0;
  cd.identifier = cd.identOffset < blob.length ? rb.str(cd.identOffset, blob.length - cd.identOffset) : '';
  if (v >= 0x20100) cd.scatterOffset = rb.u32(44);
  if (v >= 0x20200) { const t = rb.u32(48); cd.teamId = t && t < blob.length ? rb.str(t, blob.length - t) : null; }
  if (v >= 0x20300) { const cl64 = rb.u64(56); if (cl64) cd.codeLimit64 = cl64; }
  if (v >= 0x20400) { cd.execSegBase = rb.u64(64); cd.execSegLimit = rb.u64(72); cd.execSegFlags = flagList(rb.u32(84) | 0, EXEC_SEG); cd.execSegFlagsValue = hx(rb.u64(80)); }
  if (v >= 0x20500) { const rt = rb.u32(88); cd.runtimeVersion = rt ? ver32(rt) : null; cd.preEncryptOffset = rb.u32(92); }
  const fn = hashFn(cd.hashType);
  if (fn) { const full = fn(blob); cd.cdhashFull = bytesToHex(full); cd.cdhash = bytesToHex(full.subarray(0, 20)); }
  cd._raw = blob;
  return cd;
}

function verifyCodeDirectory(ctx, cd, sig) {
  const { b } = ctx;
  const fn = hashFn(cd.hashType);
  const res = { codeDirectory: cd.slotName, hashType: cd.hashTypeName, codeSlots: cd.nCodeSlots, codeSlotsMatched: 0, codeSlotsMismatched: 0, mismatchedPages: [], specialSlots: [] };
  if (!fn) { res.note = 'Unsupported hash type; not verified.'; return res; }
  const raw = cd._raw;
  const limit = cd.codeLimit64 || cd.codeLimit;
  const ps = cd.pageSize || limit;
  if (limit > b.length) res.note = 'Code limit ' + limit + ' exceeds slice size ' + b.length + '.';
  for (let i = 0; i < cd.nCodeSlots; i++) {
    const ho = cd.hashOffset + i * cd.hashSize;
    if (ho + cd.hashSize > raw.length) { res.note = 'Hash slots extend past the CodeDirectory.'; break; }
    const st = i * ps, en = Math.min(st + ps, limit, b.length);
    const h = fn(b.subarray(Math.min(st, b.length), en)).subarray(0, cd.hashSize);
    let eq = true;
    for (let k = 0; k < cd.hashSize; k++) if (h[k] !== raw[ho + k]) { eq = false; break; }
    if (eq) res.codeSlotsMatched++; else { res.codeSlotsMismatched++; res.mismatchedPages.push({ page: i, fileOffset: hx(st) }); }
  }
  // special slots
  const special = { 2: 'requirements', 5: 'entitlements', 7: 'derEntitlements' };
  for (let s = 1; s <= cd.nSpecialSlots; s++) {
    const ho = cd.hashOffset - s * cd.hashSize;
    if (ho < 0) break;
    const stored = raw.subarray(ho, ho + cd.hashSize);
    const zero = stored.every(x => x === 0);
    const blobEntry = sig.blobs.find(x => x.slot === s);
    const entry = { slot: s, name: SLOT[s] || String(s), stored: zero ? null : bytesToHex(stored) };
    if (blobEntry && !blobEntry.invalid && special[s] !== undefined || (blobEntry && !blobEntry.invalid && s === 2)) {
      const off = parseInt(sig.offset, 16) + blobEntry.offset;
      const h = fn(b.subarray(off, off + blobEntry.length)).subarray(0, cd.hashSize);
      entry.computed = bytesToHex(h);
      entry.matches = !zero && entry.computed === entry.stored;
    } else if (!zero) entry.note = s === 1 ? 'Info.plist lives outside this file (bundle); not verifiable here.' : s === 3 ? 'Resource directory lives outside this file (bundle).' : 'No blob for this slot in the signature.';
    res.specialSlots.push(entry);
  }
  return res;
}

// --- requirements -----------------------------------------------------------
const REQ_TYPE = { 1: 'host', 2: 'guest', 3: 'designated', 4: 'library', 5: 'plugin' };
function parseRequirementSet(blob, warnings) {
  const rb = new R(blob, false);
  const n = rb.u32(8);
  const out = { count: n, requirements: [], size: blob.length };
  for (let i = 0; i < n; i++) {
    const t = rb.u32(12 + i * 8), off = rb.u32(16 + i * 8);
    const m = rb.u32(off) >>> 0, len = rb.u32(off + 4);
    const req = { type: REQ_TYPE[t] || String(t), offset: off, length: len };
    if (m !== 0xfade0c00 || off + len > blob.length) { req.error = 'Invalid requirement blob.'; req.hex = bytesToHex(blob.subarray(off, Math.min(blob.length, off + len))); out.requirements.push(req); continue; }
    const kind = rb.u32(off + 8);
    req.kind = kind;
    if (kind !== 1) { req.hex = bytesToHex(blob.subarray(off, off + len)); req.error = 'Unknown requirement kind ' + kind + '.'; }
    else {
      try { const p = { o: off + 12, end: off + len, depth: 0 }; req.text = decompileReq(rb, p).s; }
      catch (e) { req.error = 'Could not decompile: ' + e.message; req.hex = bytesToHex(blob.subarray(off, off + len)); }
    }
    out.requirements.push(req);
  }
  return out;
}

const MATCH = { 0: 'exists', 1: '=', 2: '~', 3: 'begins', 4: 'ends', 5: '<', 6: '>', 7: '<=', 8: '>=', 9: '=', 10: '<', 11: '>', 12: '<=', 13: '>=', 14: 'absent' };
function reqData(rb, p) {
  const len = rb.u32(p.o); p.o += 4;
  if (len > p.end - p.o) throw new Error('data length out of range');
  const d = rb.b.subarray(p.o, p.o + len); p.o += Math.ceil(len / 4) * 4;
  return d;
}
function reqString(d) {
  const s = utf8(d);
  if (/^[A-Za-z_][A-Za-z0-9_.\-]*$/.test(s) && !/^(and|or|anchor|apple|generic|identifier|certificate|cert|trusted|info|entitlement|exists|absent|leaf|root|cdhash|platform|notarized|legacy)$/.test(s)) return s;
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}
function quotedAlways(d) { return '"' + utf8(d).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }
function certSlot(n) { return n === 0 ? 'leaf' : n === -1 ? 'root' : String(n); }
function oidStr(d) { return decodeOID(d); }
function matchExpr(rb, p) {
  const m = rb.u32(p.o); p.o += 4;
  if (m === 0) return ' /* exists */';
  if (m === 14) return ' absent';
  if (m >= 9 && m <= 13) { const t = Number(rb.u64b(p.o)); p.o += 8; return ' ' + MATCH[m] + ' timestamp "' + new Date((t + 978307200) * 1000).toISOString() + '"'; }
  const d = reqData(rb, p);
  const v = quotedAlways(d).slice(1, -1);
  if (m === 3) return ' = "' + v + '*"';
  if (m === 4) return ' = "*' + v + '"';
  if (m === 2) return ' ~ ' + reqString(d);
  if (MATCH[m]) return ' ' + MATCH[m] + ' ' + reqString(d);
  throw new Error('unknown match op ' + m);
}
// returns { s, prec } with prec 3 = primary, 2 = not, 1 = and, 0 = or
function decompileReq(rb, p) {
  if (++p.depth > 256) throw new Error('nesting too deep');
  if (p.o + 4 > p.end) throw new Error('truncated');
  const op = rb.u32(p.o) & 0xffffff; p.o += 4;
  let out;
  switch (op) {
    case 0: out = { s: 'never', prec: 3 }; break;
    case 1: out = { s: 'always', prec: 3 }; break;
    case 2: out = { s: 'identifier ' + quotedAlways(reqData(rb, p)), prec: 3 }; break;
    case 3: out = { s: 'anchor apple', prec: 3 }; break;
    case 4: { const slot = rb.i32(p.o); p.o += 4; const h = reqData(rb, p); out = { s: 'certificate ' + certSlot(slot) + ' = H"' + bytesToHex(h) + '"', prec: 3 }; break; }
    case 5: { const k = reqData(rb, p); const v = reqData(rb, p); out = { s: 'info[' + utf8(k) + '] = ' + reqString(v), prec: 3 }; break; }
    case 6: case 7: {
      const a = decompileReq(rb, p), c = decompileReq(rb, p);
      const myPrec = op === 6 ? 1 : 0;
      const wrap = (x) => x.prec < myPrec ? '(' + x.s + ')' : x.s;
      out = { s: wrap(a) + (op === 6 ? ' and ' : ' or ') + wrap(c), prec: myPrec };
      break;
    }
    case 8: out = { s: 'cdhash H"' + bytesToHex(reqData(rb, p)) + '"', prec: 3 }; break;
    case 9: { const a = decompileReq(rb, p); out = { s: '! ' + (a.prec < 2 ? '(' + a.s + ')' : a.s), prec: 2 }; break; }
    case 10: { const k = reqData(rb, p); out = { s: 'info[' + utf8(k) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 11: { const slot = rb.i32(p.o); p.o += 4; const k = reqData(rb, p); out = { s: 'certificate ' + certSlot(slot) + '[' + utf8(k) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 12: { const slot = rb.i32(p.o); p.o += 4; out = { s: 'certificate ' + certSlot(slot) + ' trusted', prec: 3 }; break; }
    case 13: out = { s: 'anchor trusted', prec: 3 }; break;
    case 14: { const slot = rb.i32(p.o); p.o += 4; const oid = reqData(rb, p); out = { s: 'certificate ' + certSlot(slot) + '[field.' + oidStr(oid) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 15: out = { s: 'anchor apple generic', prec: 3 }; break;
    case 16: { const k = reqData(rb, p); out = { s: 'entitlement[' + reqString(k) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 17: { const slot = rb.i32(p.o); p.o += 4; const oid = reqData(rb, p); out = { s: 'certificate ' + certSlot(slot) + '[policy.' + oidStr(oid) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 18: out = { s: 'anchor ' + utf8(reqData(rb, p)), prec: 3 }; break;
    case 19: out = { s: '(' + utf8(reqData(rb, p)) + ')', prec: 3 }; break;
    case 20: { const v = rb.i32(p.o); p.o += 4; out = { s: 'platform = ' + v, prec: 3 }; break; }
    case 21: out = { s: 'notarized', prec: 3 }; break;
    case 22: { const slot = rb.i32(p.o); p.o += 4; const oid = reqData(rb, p); out = { s: 'certificate ' + certSlot(slot) + '[timestamp.' + oidStr(oid) + ']' + matchExpr(rb, p), prec: 3 }; break; }
    case 23: out = { s: 'legacy', prec: 3 }; break;
    default: throw new Error('unknown opcode ' + op);
  }
  p.depth--;
  return out;
}

// --- plist / entitlements ---------------------------------------------------
function xmlUnescape(s) { return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&amp;/g, '&'); }
export function parsePlist(xml, warnings = []) {
  const toks = [];
  const re = /<(\/?)([A-Za-z]+)(?:\s[^>]*?)?\s*(\/?)>|<\?[^>]*\?>|<!DOCTYPE[^>]*>|<!--[\s\S]*?-->/g;
  let m, last = 0;
  while ((m = re.exec(xml))) {
    if (m.index > last) toks.push({ text: xml.slice(last, m.index) });
    if (m[2]) toks.push({ close: !!m[1], tag: m[2], empty: !!m[3] });
    last = re.lastIndex;
  }
  let i = 0;
  const textUntil = (tag) => { let s = ''; while (i < toks.length && !(toks[i].close && toks[i].tag === tag)) { if (toks[i].text != null) s += toks[i].text; i++; } i++; return xmlUnescape(s); };
  const skipWs = () => { while (i < toks.length && toks[i].text != null && !toks[i].text.trim()) i++; };
  let depth = 0;
  const value = () => {
    skipWs();
    const t = toks[i++];
    if (!t || t.text != null) throw new Error('unexpected text');
    if (++depth > 200) throw new Error('plist nesting too deep');
    let v;
    switch (t.tag) {
      case 'dict': {
        v = {};
        if (!t.empty) for (;;) { skipWs(); const k = toks[i]; if (!k) throw new Error('unterminated dict'); if (k.close && k.tag === 'dict') { i++; break; } if (k.tag !== 'key') throw new Error('expected key'); i++; const key = k.empty ? '' : textUntil('key'); v[key] = value(); }
        break;
      }
      case 'array': {
        v = [];
        if (!t.empty) for (;;) { skipWs(); const k = toks[i]; if (!k) throw new Error('unterminated array'); if (k.close && k.tag === 'array') { i++; break; } v.push(value()); }
        break;
      }
      case 'string': v = t.empty ? '' : textUntil('string'); break;
      case 'integer': v = t.empty ? 0 : Number(textUntil('integer').trim()); break;
      case 'real': v = t.empty ? 0 : Number(textUntil('real').trim()); break;
      case 'true': v = true; if (!t.empty) textUntil('true'); break;
      case 'false': v = false; if (!t.empty) textUntil('false'); break;
      case 'date': v = t.empty ? '' : textUntil('date').trim(); break;
      case 'data': v = { data: t.empty ? '' : textUntil('data').replace(/\s+/g, '') }; break;
      default: throw new Error('unknown plist element <' + t.tag + '>');
    }
    depth--;
    return v;
  };
  try {
    while (i < toks.length && !(toks[i].tag === 'plist' && !toks[i].close)) i++;
    i++;
    return value();
  } catch (e) { warnings.push('Entitlements plist could not be parsed: ' + e.message); return null; }
}

function parseDerEntitlements(der, warnings) {
  const { root, warnings: w } = parseDER(der, 0, der.length);
  for (const x of w) warnings.push('DER entitlements: ' + x);
  if (!root) return null;
  const val = (n, depth) => {
    if (depth > 100) return null;
    if (n.cls === 0 && n.num === 1) return der[n.cs] !== 0;
    if (n.cls === 0 && n.num === 2) { const d = decodeInteger(content(der, n)); return d.value != null ? d.value : '0x' + d.hex; }
    if (n.cls === 0 && (n.num === 12 || n.num === 19 || n.num === 22)) return decodeString(n, der);
    if (n.cls === 0 && n.num === 16) return childrenOf(n).map(c => val(c, depth + 1));
    if (n.cls === 2 && n.num === 16) { const o = {}; for (const kv of childrenOf(n)) { const k = childrenOf(kv); if (k.length >= 2) o[String(val(k[0], depth + 1))] = val(k[1], depth + 1); } return o; }
    return '(unsupported DER element)';
  };
  // [APPLICATION 16] { INTEGER version, [16] dict }
  const kids = childrenOf(root);
  const dict = kids.find(k => k.cls === 2 && k.num === 16);
  if (!dict) { warnings.push('DER entitlements: unexpected structure.'); return null; }
  return val(dict, 0);
}

// --- CMS -----------------------------------------------------------------------
function parseCMS(der, warnings) {
  if (!der.length) return { size: 0, certificates: [], signers: [], empty: true };
  const { root, warnings: w } = parseDER(der, 0, der.length);
  for (const x of w) warnings.push('CMS: ' + x);
  const out = { size: der.length, certificates: [], signers: [], digestAlgorithms: [], empty: der.length === 0 };
  if (!root) return out;
  const ci = childrenOf(root);
  if (ci.length < 2 || decodeOID(content(der, ci[0])) !== '1.2.840.113549.1.7.2') { warnings.push('CMS blob is not SignedData.'); return out; }
  const sd = childrenOf(childrenOf(ci[1])[0] || {});
  out.digestAlgorithms = childrenOf(sd[1] || {}).map(a => { const k = childrenOf(a); return k[0] ? oidName(decodeOID(content(der, k[0]))) : '?'; });
  for (const n of sd) {
    if (n.cls === 2 && n.num === 0) for (const cert of childrenOf(n)) out.certificates.push(parseCert(der, cert));
    if (n.cls === 0 && n.num === 17 && n !== sd[1]) for (const si of childrenOf(n)) out.signers.push(parseSignerInfo(der, si, warnings));
  }
  out.certificates = orderChain(out.certificates);
  return out;
}

// Order certificates leaf -> root by following subject / issuer links; any
// certificate outside the chain is appended in its original order.
function orderChain(certs) {
  certs.forEach((c, i) => { c.setIndex = i; });
  const isIssuerOfOther = (c) => certs.some(o => o !== c && o.issuer === c.subject && o.subject !== o.issuer);
  const leaf = certs.find(c => !isIssuerOfOther(c) && c.subject !== c.issuer) || certs[0];
  const chain = [];
  let cur = leaf;
  while (cur && !chain.includes(cur)) {
    chain.push(cur);
    if (cur.subject === cur.issuer) break;
    cur = certs.find(o => o.subject === cur.issuer && !chain.includes(o));
  }
  for (const c of certs) if (!chain.includes(c)) chain.push(c);
  return chain;
}

function parseCert(der, cert) {
  const tbs = childrenOf(childrenOf(cert)[0] || {});
  let i = 0;
  if (tbs[0] && tbs[0].cls === 2 && tbs[0].num === 0) i = 1;
  const serial = tbs[i] ? decodeInteger(content(der, tbs[i])).hex : '';
  const issuer = tbs[i + 2] ? decodeName(tbs[i + 2], der).text : '';
  const validity = childrenOf(tbs[i + 3] || {});
  const subject = tbs[i + 4] ? decodeName(tbs[i + 4], der) : { text: '', rdns: [] };
  const cn = (subject.rdns.find(r => r.oid === '2.5.4.3') || {}).value || null;
  return { subject: subject.text, commonName: cn, issuer, serial, notBefore: validity[0] ? decodeTime(validity[0], der).iso : null, notAfter: validity[1] ? decodeTime(validity[1], der).iso : null };
}

function parseSignerInfo(der, si, warnings) {
  const k = childrenOf(si);
  const out = { signingTime: null, timestamp: null, digestAlgorithm: null, cdhashesPlist: null };
  const dig = k.find((n, idx) => idx > 1 && n.cls === 0 && n.num === 16);
  if (dig && childrenOf(dig)[0]) out.digestAlgorithm = oidName(decodeOID(content(der, childrenOf(dig)[0])));
  for (const n of k) {
    if (n.cls === 2 && (n.num === 0 || n.num === 1)) {
      for (const attr of childrenOf(n)) {
        const a = childrenOf(attr);
        if (!a[0]) continue;
        const oid = decodeOID(content(der, a[0]));
        const vals = childrenOf(a[1] || {});
        if (oid === '1.2.840.113549.1.9.5' && vals[0]) out.signingTime = decodeTime(vals[0], der).iso;
        else if (oid === '1.2.840.113635.100.9.1' && vals[0]) out.cdhashesPlist = decodeString(vals[0], der);
        else if (oid === '1.2.840.113549.1.9.16.2.14' && vals[0]) out.timestamp = parseTimestampToken(der, vals[0], warnings);
      }
    }
  }
  return out;
}

function parseTimestampToken(der, node, warnings) {
  // ContentInfo -> SignedData -> encapContentInfo -> [0] OCTET STRING (TSTInfo)
  try {
    const sd = childrenOf(childrenOf(childrenOf(node)[1] || {})[0] || {});
    const eci = sd.find(n => n.cls === 0 && n.num === 16 && childrenOf(n)[0] && decodeOID(content(der, childrenOf(n)[0])) === '1.2.840.113549.1.9.16.1.4');
    if (!eci) return null;
    const oct = childrenOf(childrenOf(eci)[1] || {})[0];
    const tst = content(der, oct);
    const { root } = parseDER(tst, 0, tst.length);
    const t = childrenOf(root).find(n => n.cls === 0 && n.num === 24);
    const certs = [];
    for (const n of sd) if (n.cls === 2 && n.num === 0) for (const c of childrenOf(n)) certs.push(parseCert(der, c));
    return { time: t ? decodeTime(t, tst).iso : null, authorities: certs.map(c => c.commonName || c.subject) };
  } catch (e) { warnings.push('Timestamp token could not be parsed: ' + e.message); return null; }
}

// ---------------------------------------------------------------------------
// anomalies
// ---------------------------------------------------------------------------
const RISKY_ENTITLEMENTS = {
  'com.apple.security.get-task-allow': ['medium', 'Debugging allowed (get-task-allow): other processes may obtain the task port.'],
  'get-task-allow': ['medium', 'Debugging allowed (get-task-allow).'],
  'com.apple.security.cs.disable-library-validation': ['high', 'Library validation disabled: unsigned or foreign-signed libraries can be loaded.'],
  'com.apple.security.cs.allow-dyld-environment-variables': ['high', 'DYLD_* environment variables honoured under the hardened runtime (dylib injection).'],
  'com.apple.security.cs.allow-unsigned-executable-memory': ['medium', 'Unsigned executable memory allowed.'],
  'com.apple.security.cs.allow-jit': ['low', 'JIT (MAP_JIT) memory allowed.'],
  'com.apple.security.cs.disable-executable-page-protection': ['high', 'Executable page protection disabled.'],
  'com.apple.security.cs.debugger': ['medium', 'Acts as a debugger.'],
  'com.apple.private.security.no-sandbox': ['medium', 'Private no-sandbox entitlement.'],
  'com.apple.rootless.install': ['medium', 'May modify SIP-protected locations.'],
  'com.apple.rootless.install.heritable': ['high', 'SIP bypass inherited by child processes.'],
  'com.apple.system-task-ports': ['high', 'May obtain task ports of system processes.'],
  'task_for_pid-allow': ['high', 'May call task_for_pid on other processes.'],
  'com.apple.private.tcc.allow': ['medium', 'Pre-authorised privacy (TCC) services.'],
  'com.apple.security.device.camera': ['low', 'Camera access requested.'],
  'com.apple.security.device.audio-input': ['low', 'Microphone access requested.']
};

function buildAnomalies(ctx, info) {
  const { hdr, segments, warnings } = ctx;
  const { security, signature, entryInfo, dylibs, rpaths, commands, encryption } = info;
  const out = [];
  const A = (severity, title, detail) => out.push({ severity, title, detail });
  if (signature) for (const v of signature.verification) {
    if (v.codeSlotsMismatched) A('high', 'Code page hash mismatch', v.codeSlotsMismatched + ' of ' + v.codeSlots + ' code pages do not match ' + v.codeDirectory + ' (' + v.hashType + ') - the file was modified after signing. Mismatched pages: ' + v.mismatchedPages.map(p => 'page ' + p.page + ' @' + p.fileOffset).join(', '));
    for (const s of v.specialSlots) if (s.matches === false) A('high', 'Special slot hash mismatch', s.name + ' blob does not match its hash in ' + v.codeDirectory + '.');
  }
  if (!security.signed && (hdr.cputype === 0x100000c) && (hdr.filetype === 2 || hdr.filetype === 6 || hdr.filetype === 8)) A('medium', 'Unsigned arm64 binary', 'Apple silicon refuses to run unsigned arm64 code; the binary was stripped of its signature or never signed.');
  else if (!security.signed && (hdr.filetype === 2 || hdr.filetype === 6)) A('low', 'Unsigned', 'No LC_CODE_SIGNATURE.');
  if (security.adhoc && !security.linkerSigned) A('low', 'Ad-hoc signature', 'Signed without a certificate (ad-hoc).');
  if (security.encrypted) A('medium', 'Encrypted segment', 'LC_ENCRYPTION_INFO cryptid=' + encryption.cryptid + ' (' + encryption.cryptsize + ' bytes at ' + hx(encryption.cryptoff) + ') - content cannot be analysed statically.');
  if (security.pie === false) A('medium', 'Not PIE', 'MH_PIE not set: fixed load address.');
  if (security.allowStackExecution) A('high', 'Executable stack allowed', 'MH_ALLOW_STACK_EXECUTION is set.');
  for (const s of security.rwxSegments) A('high', 'Writable and executable segment', 'Segment ' + s + ' has initial protection rwx.');
  if (hdr.filetype === 2 && ctx.is64 && !segments.some(s => s.name === '__PAGEZERO')) A('medium', 'No __PAGEZERO', '64-bit executable without __PAGEZERO (NULL page mapped / custom loader).');
  if (commands.some(c => c.name === 'LC_DYLD_ENVIRONMENT')) A('medium', 'LC_DYLD_ENVIRONMENT', 'Embedded dyld environment variables: ' + commands.filter(c => c.name === 'LC_DYLD_ENVIRONMENT').map(c => c.path).join(', '));
  if (entryInfo && entryInfo.address && !entryInfo.section) A('medium', 'Entry point outside sections', 'Entry ' + entryInfo.address + ' does not fall inside any section.');
  else if (entryInfo && entryInfo.section && !entryInfo.section.startsWith('__TEXT,')) A('medium', 'Entry point outside __TEXT', 'Entry lies in ' + entryInfo.section + '.');
  for (const rp of rpaths) if (!rp.startsWith('@') && !rp.startsWith('/')) A('high', 'Relative LC_RPATH', 'LC_RPATH "' + rp + '" is relative to the current directory.');
  else if (/^\/(tmp|private\/tmp|var\/tmp|Users\/Shared)\//.test(rp)) A('high', 'World-writable LC_RPATH', 'LC_RPATH "' + rp + '".');
  for (const d of dylibs) {
    if (d.weak && (d.name.startsWith('@rpath/') || d.name.startsWith('@loader_path/') || d.name.startsWith('@executable_path/'))) A('medium', 'Weak relative dylib', 'LC_LOAD_WEAK_DYLIB ' + d.name + ' - a missing library at a searched path allows dylib hijacking.');
    if (!d.name.startsWith('/') && !d.name.startsWith('@')) A('medium', 'Relative dylib path', 'Dylib "' + d.name + '" is relative to the current directory.');
  }
  if (security.restrictSegment) A('info', '__RESTRICT segment', 'DYLD_* environment variables are ignored for this binary.');
  const ents = signature && ((signature.entitlements && signature.entitlements.parsed) || (signature.derEntitlements && signature.derEntitlements.parsed));
  if (ents && typeof ents === 'object') for (const [k, v] of Object.entries(ents)) {
    if (RISKY_ENTITLEMENTS[k] && v !== false) A(RISKY_ENTITLEMENTS[k][0], 'Entitlement ' + k, RISKY_ENTITLEMENTS[k][1]);
    else if (/^com\.apple\.private\./.test(k) && v !== false && !RISKY_ENTITLEMENTS[k]) A('info', 'Private entitlement ' + k, 'Apple-private entitlement (normally only on Apple-signed code).');
  }
  if (signature && signature.cms && signature.cms.certificates.length) {
    const leaf = signature.cms.certificates[0];
    if (leaf.notAfter && Date.parse(leaf.notAfter) < Date.now()) {
      // Code signatures are validated against the certificate's validity at
      // signing time: an expired certificate does not invalidate a signature
      // made while it was valid. Raise it only when nothing proves the signing
      // time (no secure timestamp) and the signer is not the platform vendor.
      const ts = signature.cms.signers.some(s => s.timestamp);
      const vendor = /\bO=Apple Inc\.?(,|$)|^Software Signing$|^Apple (Mac OS|iPhone OS) Application Signing$/.test(leaf.subject || '') || /^Software Signing$/.test(leaf.commonName || '');
      const appleChain = signature.cms.certificates.some(c => /Apple Root CA/.test(c.subject || '') || /Apple Root CA/.test(c.issuer || ''));
      const why = 'Code signatures are checked against the certificate validity at signing time, so expiry after signing does not invalidate them';
      if (ts || (vendor && appleChain)) A('info', 'Signing certificate expired (after signing; not a defect)', (leaf.commonName || leaf.subject) + ' expired ' + leaf.notAfter + '. ' + why + (ts ? '; the signature carries a secure timestamp proving the signing time.' : '; the signer is the platform vendor (Apple), whose signatures are trusted through the platform code-signing policy.'));
      else A('low', 'Signing certificate expired, no secure timestamp', (leaf.commonName || leaf.subject) + ' expired ' + leaf.notAfter + '. ' + why + ', but without a secure timestamp the signing time cannot be proven' + (appleChain ? ' (third-party Developer ID or development certificate under the Apple root).' : ' (chain does not lead to the Apple root).'));
    }
  }
  for (const w of warnings) if (/past the end|outside|invalid|truncated/.test(w)) A('medium', 'Structural damage', w);
  return out;
}

// ===========================================================================
// top level
// ===========================================================================
export async function analyzeMachODeep(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 8) return { error: 'File too small to be Mach-O.' };
  const be = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false) >>> 0;
  const warnings = [];
  if (be === 0xcafebabe || be === 0xcafebabf) {
    const fat64 = be === 0xcafebabf;
    const rb = new R(bytes, false);
    const n = rb.u32(4);
    const es = fat64 ? 32 : 20;
    if (n > 64 || 8 + n * es > bytes.length) {
      if (be === 0xcafebabe && n > 0x30 && n < 0x10000) return { error: 'Looks like a Java class file (CAFEBABE with version ' + n + '), not a universal Mach-O.' };
      return { error: 'Universal header declares ' + n + ' architectures, which do not fit in the file.' };
    }
    const arches = [];
    for (let i = 0; i < n; i++) {
      const o = 8 + i * es;
      const cputype = rb.u32(o) >>> 0, cpusub = rb.u32(o + 4) >>> 0;
      const off = fat64 ? rb.u64(o + 8) : rb.u32(o + 8), size = fat64 ? rb.u64(o + 16) : rb.u32(o + 12), align = fat64 ? rb.u32(o + 24) : rb.u32(o + 16);
      let cpu = CPU[cputype] || hx(cputype);
      if (cputype === 0x100000c && (cpusub & 0xffffff) === 2) cpu = 'arm64e';
      const a = { cpu, cputype, cpusubtype: hx(cpusub), offset: off, size, align: Math.pow(2, align) };
      if (off + size > bytes.length || off < 8 + n * es) { a.error = 'Slice ' + i + ' (' + off + '+' + size + ') lies outside the file.'; warnings.push(a.error); }
      else a.slice = parseSlice(bytes, off, size);
      arches.push(a);
    }
    return { fat: true, fat64, nArch: n, arches, warnings };
  }
  const s = parseSlice(bytes, 0, bytes.length);
  if (s.error) return { error: s.error };
  return { fat: false, arches: [{ cpu: s.header.cpu, offset: 0, size: bytes.length, slice: s }], warnings };
}

// ===========================================================================
// reports
// ===========================================================================
async function load(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes.length) return { err: 'Error: no input bytes supplied.' };
  const res = await analyzeMachODeep(bytes);
  if (res.error) return { err: 'Error: ' + res.error };
  return { res };
}
const yn = (b) => b == null ? 'n/a' : b ? 'yes' : 'no';
const pad = (s, n) => String(s).padEnd(n);

function forSlices(res, title, fn) {
  const L = [title, '='.repeat(60)];
  if (res.fat) L.push(`Universal binary${res.fat64 ? ' (fat64)' : ''}: ${res.nArch} architecture(s): ${res.arches.map(a => a.cpu).join(', ')}`);
  for (const a of res.arches) {
    L.push('');
    L.push(`[${a.cpu}] offset ${hx(a.offset)}, size ${a.size}`);
    L.push('-'.repeat(60));
    if (!a.slice || a.slice.error) { L.push('Error: ' + (a.error || (a.slice && a.slice.error))); continue; }
    fn(a.slice, L);
    if (a.slice.warnings.length) { L.push(''); L.push('Parser warnings:'); for (const w of a.slice.warnings) L.push('- ' + w); }
  }
  if (res.warnings.length) { L.push(''); L.push('File warnings:'); for (const w of res.warnings) L.push('- ' + w); }
  return L.join('\n');
}

function headerLines(s, L) {
  const h = s.header;
  L.push(`Type:              ${h.filetypeName}, ${h.cpu}${h.ptrauthAbi ? ' (pointer authentication, ' + h.ptrauthAbi + ')' : ''}, ${h.class} ${h.endian}-endian`);
  L.push(`Header flags:      ${h.flagNames.join(' ') || '(none)'}`);
  if (s.uuid) L.push(`UUID:              ${s.uuid}`);
}

function lcLines(s, L) {
  for (const c of s.commands) {
    let d = '';
    if (c.name === 'LC_SEGMENT' || c.name === 'LC_SEGMENT_64') d = `${c.segname} vm ${c.vmaddr}+${c.vmsize} file ${hx(c.fileoff)}+${c.filesize} ${c.initprot}/${c.maxprot} sections ${c.nsects}${c.flags.length ? ' flags ' + c.flags.join('|') : ''}`;
    else if (c.dylib !== undefined) d = `[${c.kind}] ${c.dylib} (current ${c.currentVersion}, compatibility ${c.compatibilityVersion})`;
    else if (c.name === 'LC_UUID') d = c.uuid;
    else if (c.name === 'LC_BUILD_VERSION') d = `${c.platform} min ${c.minOS} sdk ${c.sdk}${c.tools.length ? ' tools ' + c.tools.map(t => t.tool + ' ' + t.version).join(', ') : ''}`;
    else if (/^LC_VERSION_MIN/.test(c.name)) d = `${c.platform} min ${c.minOS} sdk ${c.sdk}`;
    else if (c.name === 'LC_SOURCE_VERSION') d = c.version;
    else if (c.name === 'LC_MAIN') d = `entryoff ${c.entryoff} stacksize ${c.stacksize}`;
    else if (c.name === 'LC_UNIXTHREAD' || c.name === 'LC_THREAD') d = `flavor ${c.flavor} count ${c.count}${c.pc ? ' pc ' + c.pc : ''}`;
    else if (c.path !== undefined) d = c.path;
    else if (c.value !== undefined) d = c.value;
    else if (c.dataoff !== undefined) d = `dataoff ${hx(c.dataoff)} size ${c.datasize}`;
    else if (c.name === 'LC_SYMTAB') d = `symoff ${hx(c.symoff)} nsyms ${c.nsyms} stroff ${hx(c.stroff)} strsize ${c.strsize}`;
    else if (c.name === 'LC_DYSYMTAB') d = `locals ${c.nlocalsym} extdef ${c.nextdefsym} undef ${c.nundefsym} indirect ${c.nindirectsyms}`;
    else if (c.rebase_off !== undefined) d = `rebase ${c.rebase_size} bind ${c.bind_size} weak ${c.weak_bind_size} lazy ${c.lazy_bind_size} export ${c.export_size} bytes`;
    else if (c.cryptid !== undefined) d = `cryptoff ${hx(c.cryptoff)} cryptsize ${c.cryptsize} cryptid ${c.cryptid}`;
    else if (c.options) d = c.options.join(' ');
    else if (c.owner !== undefined) d = `owner ${c.owner} offset ${hx(c.dataOffset)} size ${c.dataSize}`;
    else if (c.triple) d = c.triple;
    else if (c.entryId) d = `${c.entryId} vm ${c.vmaddr} file ${hx(c.fileoff)}`;
    else if (c.initAddress) d = 'init ' + c.initAddress;
    L.push(pad('#' + c.index, 5) + pad(c.name, 28) + d);
    if ((c.name === 'LC_SEGMENT' || c.name === 'LC_SEGMENT_64')) {
      for (const sec of s.sections.filter(x => x.segment === c.segname)) L.push('       ' + pad(sec.segment + ',' + sec.name, 34) + pad(sec.addr, 20) + pad(sec.size, 10) + sec.type + (sec.attributes.length ? ' ' + sec.attributes.join('|') : ''));
    }
  }
}


export async function machoLoadCommands(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Load Commands', (s, L) => {
    headerLines(s, L);
    L.push(`Load commands:     ${s.header.ncmds} (${s.header.sizeofcmds} bytes)`);
    if (s.entry) L.push(`Entry point:       ${s.entry.kind} ${s.entry.address || ''}${s.entry.section ? ' (' + s.entry.section + ')' : ''}`);
    if (s.functionStarts) L.push(`Function starts:   ${s.functionStarts.count}`);
    L.push('');
    lcLines(s, L);
  });
}

function symDesc(x) {
  if (x.stab) return pad('stab ' + x.stab, 22) + x.name;
  let k;
  if (x.undefined) k = '(undefined)';
  else if (x.common) k = '(common, size ' + x.commonSize + ')';
  else if (x.kind === 'ABS') k = '(absolute)';
  else if (x.kind === 'INDR') k = '(indirect for ' + x.indirectName + ')';
  else k = '(' + (x.section || x.kind) + ')';
  return pad(x.value, 20) + ' ' + k + ' ' + (x.weakDef ? 'weak ' : '') + (x.weakRef ? 'weak ' : '') + (x.privateExternal ? 'private external ' : x.external ? 'external ' : 'non-external ') + x.name +
    (x.library && x.undefined ? ' (from ' + shortLib(x.library) + ')' : '') + (x.demangled ? '  [' + x.demangled + ']' : '');
}

export async function machoSymbols(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Symbols', (s, L) => {
    headerLines(s, L);
    L.push(`nlist entries:     ${s.symbols.count} (${s.symbols.stabs} debug stabs)`);
    L.push(`Imports:           ${s.imports.length}`);
    L.push(`Exports (trie):    ${s.exports.length}`);
    L.push(`symhash:           ${s.symhash || '(no LC_SYMTAB)'}`);
    L.push('');
    L.push('Imports by library');
    L.push('-'.repeat(60));
    const byLib = {};
    for (const i of s.imports) (byLib[i.library || '(flat namespace)'] = byLib[i.library || '(flat namespace)'] || []).push(i.name);
    for (const [lib, names] of Object.entries(byLib)) { L.push(lib + ' (' + names.length + ')'); for (const n of names) { const d = demangle(n); L.push('  ' + n + (d ? '  [' + d + ']' : '')); } }
    if (!s.imports.length) L.push('(none)');
    L.push('');
    L.push('Exports (export trie)');
    L.push('-'.repeat(60));
    for (const e of s.exports) L.push(pad(e.address || (e.reexport ? 're-export' : ''), 14) + ' ' + pad(e.kind + (e.weak ? ' weak' : '') + (e.stubAndResolver ? ' resolver' : ''), 18) + ' ' + e.name + (e.reexport ? ' -> ' + e.library + (e.importName !== e.name ? ' ' + e.importName : '') : ''));
    if (!s.exports.length) L.push('(none)');
    const bindAll = [...s.binds.bind, ...s.binds.weak, ...s.binds.lazy];
    if (bindAll.length) {
      L.push('');
      L.push('Bind information (dyld info opcodes)');
      L.push('-'.repeat(60));
      for (const e of bindAll) L.push(pad(e.kind, 5) + ' ' + pad(e.segment, 12) + ' ' + pad(e.address, 14) + ' ' + pad(e.type, 8) + ' ' + e.symbol + (e.addend ? ' + ' + e.addend : '') + ' (' + e.library + ')' + (e.weakImport ? ' weak-import' : ''));
      L.push('Rebase entries: ' + s.rebaseCount);
    }
    if (s.chainedFixups) {
      const cf = s.chainedFixups;
      L.push('');
      L.push(`Chained fixups (version ${cf.version}, import format ${cf.importsFormat}, ${cf.importsCount} imports, ${cf.binds.length} binds, ${cf.rebaseCount} rebases)`);
      L.push('-'.repeat(60));
      for (const sg of cf.segments) L.push(`segment ${sg.segment}: pointer format ${sg.pointerFormatName}, page size ${sg.pageSize}, ${sg.pageCount} pages, ${sg.fixups} fixups`);
      for (const im of cf.imports) L.push(pad('#' + im.index, 6) + ' ' + im.name + ' (' + im.library + ')' + (im.weak ? ' weak' : '') + (im.addend ? ' + ' + im.addend : ''));
      for (const bd of cf.binds) L.push('  bind ' + pad(bd.segment, 12) + ' ' + pad(bd.address, 14) + ' ' + bd.symbol + (bd.addend ? ' + ' + bd.addend : ''));
    }
    L.push('');
    L.push('Symbol table (LC_SYMTAB)');
    L.push('-'.repeat(60));
    for (const x of s.symbols.symbols) L.push(symDesc(x));
    L.push('');
    L.push('symhash definition: MD5 of the sorted, de-duplicated, comma-joined names of external undefined non-debug nlist symbols (names kept with their leading underscore).');
  });
}

function sigLines(s, L, full) {
  const sig = s.signature;
  if (!sig) { L.push('Not signed (no LC_CODE_SIGNATURE).'); return; }
  if (!sig.superBlob) { L.push(`LC_CODE_SIGNATURE points to ${sig.offset} (${sig.size} bytes), outside the file or slice: the signature data is missing (truncated file).`); return; }
  L.push(`SuperBlob:         ${sig.superBlob.magicName || sig.superBlob.magic} at ${sig.offset}, ${sig.superBlob.length} bytes, ${sig.superBlob.count} blobs`);
  for (const bl of sig.blobs) L.push(`  slot ${pad(hx(bl.slot), 8)} ${pad(bl.slotName, 26)} ${pad(bl.magicName || bl.magic, 28)} ${bl.length} bytes at +${bl.offset}${bl.invalid ? ' INVALID' : ''}`);
  for (const cd of sig.codeDirectories) {
    L.push('');
    L.push(`CodeDirectory (${cd.slotName}) v=${cd.version.replace('0x', '')} size=${cd.length} flags=${hx(cd.flags)}(${cd.flagNames.join(',') || 'none'}) hashes=${cd.nCodeSlots}+${cd.nSpecialSlots}`);
    L.push(`  Identifier:      ${cd.identifier}`);
    L.push(`  Team ID:         ${cd.teamId || (cd.version >= '0x20200' ? 'not set' : 'n/a')}`);
    L.push(`  Hash type:       ${cd.hashTypeName} (${cd.hashSize} bytes), page size ${cd.pageSize || 'whole file'}`);
    L.push(`  Code limit:      ${cd.codeLimit64 || cd.codeLimit}`);
    if (cd.platform) L.push(`  Platform:        ${cd.platform}`);
    if (cd.execSegLimit !== undefined) L.push(`  Exec segment:    base ${hx(cd.execSegBase)} limit ${hx(cd.execSegLimit)} flags ${cd.execSegFlags.join('|') || cd.execSegFlagsValue}`);
    if (cd.runtimeVersion) L.push(`  Runtime version: ${cd.runtimeVersion}`);
    L.push(`  CDHash:          ${cd.cdhash}${cd.cdhashFull !== cd.cdhash ? ' (full ' + cd.cdhashFull + ')' : ''}`);
  }
  for (const v of sig.verification) {
    L.push('');
    L.push(`Verification against ${v.codeDirectory} (${v.hashType})`);
    L.push(`  Code pages:      ${v.codeSlotsMatched} of ${v.codeSlots} match${v.codeSlotsMismatched ? ', ' + v.codeSlotsMismatched + ' MISMATCH' : ''}${v.note ? ' (' + v.note + ')' : ''}`);
    for (const p of v.mismatchedPages) L.push(`    mismatch page ${p.page} at ${p.fileOffset}`);
    for (const sp of v.specialSlots) if (sp.stored || sp.computed) L.push(`  Special slot -${sp.slot} ${pad(sp.name, 22)} ${sp.matches === true ? 'matches' : sp.matches === false ? 'MISMATCH' : sp.note || 'not checked'}`);
  }
  if (sig.requirements) {
    L.push('');
    L.push(`Requirements (${sig.requirements.count}, ${sig.requirements.size} bytes)`);
    for (const rq of sig.requirements.requirements) L.push(`  ${rq.type} => ${rq.text || ('(' + rq.error + ') ' + (rq.hex || ''))}`);
  }
  if (sig.cms) {
    L.push('');
    if (sig.cms.empty) L.push('CMS signature: empty wrapper (ad-hoc)');
    else {
      L.push(`CMS signature: ${sig.cms.size} bytes, ${sig.cms.certificates.length} certificates, digest ${(sig.cms.digestAlgorithms || []).join(', ') || 'unknown'}`);
      sig.cms.certificates.forEach((c, i) => {
        L.push(`  [${i}] ${c.subject}`);
        L.push(`      issuer: ${c.issuer}`);
        L.push(`      serial: ${c.serial}  valid ${c.notBefore} .. ${c.notAfter}`);
      });
      for (const si of sig.cms.signers) {
        if (si.signingTime) L.push(`  Signing time:    ${si.signingTime}`);
        if (si.timestamp) L.push(`  Secure timestamp: ${si.timestamp.time}${si.timestamp.authorities.length ? ' by ' + si.timestamp.authorities.join(' / ') : ''}`);
        if (si.digestAlgorithm) L.push(`  Signer digest:   ${si.digestAlgorithm}`);
      }
    }
  }
  if (full && (sig.entitlements || sig.derEntitlements)) { L.push(''); entLines(s, L); }
}

function fmtVal(v, ind) {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) return v.length ? '\n' + v.map(x => ind + '  - ' + fmtVal(x, ind + '    ').replace(/^\n/, '')).join('\n') : '[]';
  if (typeof v === 'object') { if (v.data !== undefined && Object.keys(v).length === 1) return '<data ' + v.data + '>'; const ks = Object.keys(v); return ks.length ? '\n' + ks.map(k => ind + '  ' + k + ': ' + fmtVal(v[k], ind + '  ')).join('\n') : '{}'; }
  return String(v);
}

function entLines(s, L) {
  const sig = s.signature;
  if (!sig || (!sig.entitlements && !sig.derEntitlements)) { L.push('No entitlements.'); return; }
  if (sig.entitlements) {
    const p = sig.entitlements.parsed;
    L.push(`Entitlements (XML plist, ${Object.keys(p || {}).length} keys)`);
    if (p) for (const [k, v] of Object.entries(p)) L.push('  ' + k + ': ' + fmtVal(v, '  '));
    L.push('');
    L.push('Raw XML:');
    L.push(sig.entitlements.xml);
  }
  if (sig.derEntitlements) {
    const p = sig.derEntitlements.parsed;
    L.push('');
    L.push(`DER entitlements (${sig.derEntitlements.size} bytes, ${Object.keys(p || {}).length} keys)`);
    if (p) for (const [k, v] of Object.entries(p)) L.push('  ' + k + ': ' + fmtVal(v, '  '));
    if (sig.entitlements && p) L.push('DER and XML entitlements ' + (JSON.stringify(sortKeys(p)) === JSON.stringify(sortKeys(sig.entitlements.parsed)) ? 'are identical.' : 'DIFFER.'));
  }
}
function sortKeys(v) { if (Array.isArray(v)) return v.map(sortKeys); if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v).sort()) o[k] = sortKeys(v[k]); return o; } return v; }

export async function machoCodeSignature(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Code Signature', (s, L) => { headerLines(s, L); L.push(''); sigLines(s, L, false); });
}
export async function machoEntitlements(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Entitlements', (s, L) => { headerLines(s, L); L.push(''); entLines(s, L); });
}

function secLines(s, L) {
  const x = s.security;
  L.push(`PIE:                 ${x.pie === null ? 'n/a (' + s.header.filetypeName + ')' : yn(x.pie)}`);
  L.push(`Stack canary:        ${yn(x.stackCanary)}`);
  L.push(`ARC (Objective-C):   ${yn(x.arc)}`);
  L.push(`Swift runtime:       ${yn(x.swift)}`);
  L.push(`NX heap:             ${yn(x.noHeapExecution)} (MH_NO_HEAP_EXECUTION)`);
  L.push(`Stack execution:     ${x.allowStackExecution ? 'ALLOWED' : 'not allowed'}`);
  L.push(`Signature:           ${!x.signed ? 'unsigned' : x.certificateSigned ? 'certificate signed' : x.linkerSigned ? 'ad-hoc (linker-signed)' : x.adhoc ? 'ad-hoc' : 'signed (no CMS)'}`);
  if (x.identifier) L.push(`Identifier:          ${x.identifier}${x.teamId ? ' (team ' + x.teamId + ')' : ''}`);
  L.push(`Hardened runtime:    ${yn(x.hardenedRuntime)}`);
  L.push(`Library validation:  ${yn(x.libraryValidation)}`);
  L.push(`Page hashes:         ${x.pageHashesValid === null ? 'n/a' : x.pageHashesValid ? 'all match' : 'MISMATCH (modified after signing)'}`);
  L.push(`Encrypted:           ${yn(x.encrypted)}`);
  L.push(`__RESTRICT segment:  ${yn(x.restrictSegment)}`);
  L.push(`RWX segments:        ${x.rwxSegments.join(', ') || 'none'}`);
}
function anomalyLines(s, L) {
  L.push('');
  L.push('Anomalies');
  L.push('-'.repeat(60));
  if (!s.anomalies.length) L.push('(none)');
  for (const a of s.anomalies) L.push('[' + a.severity.toUpperCase() + '] ' + a.title + ': ' + a.detail);
}
function capLines(s, L) {
  if (s.go) for (const g of s.go.summary) L.push(g);
  if (!s.capabilities.length) { L.push('No capabilities matched.'); return; }
  for (const c of s.capabilities) {
    L.push(c.capability + (c.technique ? '  [ATT&CK ' + c.technique.id + ' ' + c.technique.name + ']' : '') + (c.signal ? '  [' + c.signal + ' signal]' : ''));
    if (c.note) L.push('  note: ' + c.note);
    for (const e of c.evidence) L.push('  - ' + e.kind + ': ' + e.value);
  }
}

export async function machoSecurity(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Security Properties', (s, L) => { headerLines(s, L); anomalyLines(s, L); L.push(''); secLines(s, L); });
}

export async function machoDeep(input) {
  const { res, err } = await load(input); if (err) return err;
  return forSlices(res, 'Mach-O Deep Analysis', (s, L) => {
    headerLines(s, L);
    const bv = s.commands.find(c => c.name === 'LC_BUILD_VERSION' || /^LC_VERSION_MIN/.test(c.name));
    if (bv) L.push(`Platform:          ${bv.platform} min ${bv.minOS} sdk ${bv.sdk}${bv.tools && bv.tools.length ? ' (' + bv.tools.map(t => t.tool + ' ' + t.version).join(', ') + ')' : ''}`);
    const sv = s.commands.find(c => c.name === 'LC_SOURCE_VERSION'); if (sv) L.push(`Source version:    ${sv.version}`);
    if (s.entry) L.push(`Entry point:       ${s.entry.kind} ${s.entry.address || ''}${s.entry.section ? ' (' + s.entry.section + ')' : ''}`);
    L.push(`Linked dylibs:     ${s.dylibs.length}`);
    for (const d of s.dylibs) L.push(`  [${d.kind}] ${d.name} (${d.currentVersion}/${d.compatibilityVersion})`);
    for (const rp of s.rpaths) L.push(`  rpath ${rp}`);
    L.push(`Imports / exports: ${s.imports.length} / ${s.exports.length}`);
    L.push(`symhash:           ${s.symhash || '(no LC_SYMTAB)'}`);
    anomalyLines(s, L);
    L.push('');
    L.push('Security');
    L.push('-'.repeat(60));
    secLines(s, L);
    L.push('');
    L.push('Code signature');
    L.push('-'.repeat(60));
    sigLines(s, L, true);
    L.push('');
    L.push('Capabilities');
    L.push('-'.repeat(60));
    capLines(s, L);
    L.push('');
    L.push('Further detail: Mach-O Load Commands, Mach-O Symbols.');
  });
}

export const OPS = guardOps([
  { id: 'macho_load_commands', name: 'Mach-O Load Commands', category: 'binary_analysis', func: machoLoadCommands, params: [] },
  { id: 'macho_symbols', name: 'Mach-O Symbols', category: 'binary_analysis', func: machoSymbols, params: [] },
  { id: 'macho_code_signature', name: 'Mach-O Code Signature', category: 'binary_analysis', func: machoCodeSignature, params: [] },
  { id: 'macho_entitlements', name: 'Mach-O Entitlements', category: 'binary_analysis', func: machoEntitlements, params: [] },
  { id: 'macho_security', name: 'Mach-O Security Properties', category: 'binary_analysis', func: machoSecurity, params: [] },
  { id: 'macho_deep', name: 'Mach-O Deep Analysis', category: 'binary_analysis', func: machoDeep, params: [] }
]);
