/**
 * Mach-O parser (browser-safe, pure JS). parseMachO(bytes) returns a structured
 * object or { error }; never throws. Handles 32/64-bit thin binaries and
 * fat/universal archives (lists the architectures and parses each slice).
 */

import { Reader, memoByBytes } from './binUtils.js';

const CPU_ARCH_ABI64 = 0x01000000;
const CPU = {
  7: 'x86 (i386)', [0x01000007]: 'x86_64', 12: 'ARM', [0x0100000c]: 'ARM64',
  18: 'PowerPC', [0x01000012]: 'PowerPC64', [0x0200000c]: 'ARM64_32'
};
const FILETYPE = {
  1: 'OBJECT', 2: 'EXECUTE', 3: 'FVMLIB', 4: 'CORE', 5: 'PRELOAD', 6: 'DYLIB',
  7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB', 10: 'DSYM', 11: 'KEXT_BUNDLE'
};
const LC_REQ_DYLD = 0x80000000;
const PROT = { 0x1: 'R', 0x2: 'W', 0x4: 'X' };

function protStr(v) {
  return ((v & 1) ? 'R' : '-') + ((v & 2) ? 'W' : '-') + ((v & 4) ? 'X' : '-');
}

function cpuName(cputype, cpusubtype) {
  return CPU[cputype >>> 0] || (((cputype & CPU_ARCH_ABI64) ? '64-bit ' : '') + '0x' + (cputype >>> 0).toString(16));
}

// Parse a single thin Mach-O starting at `base`. le is derived from magic.
function parseThin(bytes, base) {
  const r0 = new Reader(bytes.subarray(base), true);
  const magic = r0.u32(0);
  let is64, le;
  if (magic === 0xfeedface) { is64 = false; le = true; }
  else if (magic === 0xcefaedfe) { is64 = false; le = false; }
  else if (magic === 0xfeedfacf) { is64 = true; le = true; }
  else if (magic === 0xcffaedfe) { is64 = true; le = false; }
  else return { error: 'Not a thin Mach-O at offset ' + base + ' (magic 0x' + (magic >>> 0).toString(16) + ').' };

  const r = new Reader(bytes.subarray(base), le);
  const cputype = r.u32(4);
  const cpusubtype = r.u32(8);
  const filetype = r.u32(12);
  const ncmds = r.u32(16);
  const sizeofcmds = r.u32(20);
  const flags = r.u32(24);
  const lcStart = is64 ? 32 : 28;

  const segments = [];
  const dylibs = [];
  const sections = [];
  let entryOffset = null, uuid = null, dylinker = null, idDylib = null;
  const warnings = [];
  const rpaths = [];

  let o = lcStart;
  for (let i = 0; i < Math.min(ncmds, 4096); i++) {
    if (o + 8 > bytes.length - base) { warnings.push('Load commands truncated.'); break; }
    const cmd = r.u32(o);
    const cmdsize = r.u32(o + 4);
    if (cmdsize < 8) { warnings.push('Zero/invalid cmdsize at command ' + i + '.'); break; }
    const c = cmd & ~LC_REQ_DYLD;

    if (cmd === 0x19) { // LC_SEGMENT_64
      const segname = r.fixedStr(o + 8, 16);
      const vmaddr = r.u64(o + 24);
      const vmsize = r.u64(o + 32);
      const fileoff = r.u64(o + 40);
      const filesize = r.u64(o + 48);
      const maxprot = r.u32(o + 56);
      const initprot = r.u32(o + 60);
      const nsects = r.u32(o + 64);
      segments.push({ name: segname, vmaddr, vmsize, fileoff, filesize, prot: protStr(initprot), maxprot: protStr(maxprot), nsects });
      let so = o + 72;
      for (let s = 0; s < Math.min(nsects, 256); s++) {
        const sectname = r.fixedStr(so, 16);
        const sseg = r.fixedStr(so + 16, 16);
        const addr = r.u64(so + 32);
        const size = r.u64(so + 40);
        sections.push({ segment: sseg, section: sectname, addr, size });
        so += 80;
      }
    } else if (cmd === 0x1) { // LC_SEGMENT (32-bit)
      const segname = r.fixedStr(o + 8, 16);
      const vmaddr = BigInt(r.u32(o + 24) >>> 0);
      const vmsize = BigInt(r.u32(o + 28) >>> 0);
      const fileoff = BigInt(r.u32(o + 32) >>> 0);
      const filesize = BigInt(r.u32(o + 36) >>> 0);
      const maxprot = r.u32(o + 40);
      const initprot = r.u32(o + 44);
      const nsects = r.u32(o + 48);
      segments.push({ name: segname, vmaddr, vmsize, fileoff, filesize, prot: protStr(initprot), maxprot: protStr(maxprot), nsects });
      let so = o + 56;
      for (let s = 0; s < Math.min(nsects, 256); s++) {
        const sectname = r.fixedStr(so, 16);
        const sseg = r.fixedStr(so + 16, 16);
        const addr = BigInt(r.u32(so + 32) >>> 0);
        const size = BigInt(r.u32(so + 36) >>> 0);
        sections.push({ segment: sseg, section: sectname, addr, size });
        so += 68;
      }
    } else if (c === 0xc || c === 0x18) { // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
      const nameOff = r.u32(o + 8);
      const name = r.cstr(o + nameOff, cmdsize);
      dylibs.push({ name, weak: c === 0x18 });
    } else if (cmd === 0xd) { // LC_ID_DYLIB
      const nameOff = r.u32(o + 8);
      idDylib = r.cstr(o + nameOff, cmdsize);
    } else if (cmd === 0x80000028) { // LC_MAIN (0x28 | LC_REQ_DYLD)
      entryOffset = r.u64(o + 8);
    } else if (cmd === 0x5 || cmd === 0x4) { // LC_UNIXTHREAD / LC_THREAD (legacy entry)
      if (entryOffset === null) entryOffset = 'thread-state (legacy)';
    } else if (cmd === 0xe) { // LC_LOAD_DYLINKER
      const nameOff = r.u32(o + 8);
      dylinker = r.cstr(o + nameOff, cmdsize);
    } else if (cmd === 0x1b) { // LC_UUID
      let u = '';
      for (let k = 0; k < 16; k++) u += r.u8(o + 8 + k).toString(16).padStart(2, '0');
      uuid = u.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5').toUpperCase();
    } else if (c === 0x1c) { // LC_RPATH
      const nameOff = r.u32(o + 8);
      rpaths.push(r.cstr(o + nameOff, cmdsize));
    }
    o += cmdsize;
  }

  return {
    magic: '0x' + (magic >>> 0).toString(16), class: is64 ? '64-bit' : '32-bit',
    endian: le ? 'little-endian' : 'big-endian',
    cputype, cpuName: cpuName(cputype, cpusubtype), filetype, filetypeName: FILETYPE[filetype] || ('0x' + filetype.toString(16)),
    ncmds, sizeofcmds, flags, segments, sections, dylibs, dylinker, idDylib, entryOffset, uuid, rpaths, warnings
  };
}

function parseMachOImpl(bytes) {
  if (bytes.length < 8) return { error: 'File too small to be Mach-O (< 8 bytes).' };
  const beMagic = new Reader(bytes, false).u32(0) >>> 0;
  // FAT / universal (magic stored big-endian)
  if (beMagic === 0xcafebabe || beMagic === 0xcafebabf) {
    const is64Fat = beMagic === 0xcafebabf;
    const r = new Reader(bytes, false); // fat headers are big-endian
    const nArch = r.u32(4);
    const arches = [];
    let o = 8;
    for (let i = 0; i < Math.min(nArch, 64); i++) {
      const cputype = r.u32(o);
      const cpusubtype = r.u32(o + 4);
      let offset, size;
      if (is64Fat) { offset = Number(r.u64(o + 8)); size = Number(r.u64(o + 16)); o += 32; }
      else { offset = r.u32(o + 8); size = r.u32(o + 12); o += 20; }
      const slice = (offset > 0 && offset < bytes.length) ? parseThin(bytes, offset) : { error: 'slice offset out of range' };
      arches.push({ cpuName: cpuName(cputype, cpusubtype), offset, size, slice });
    }
    return { fat: true, fat64: is64Fat, nArch, arches };
  }
  const thin = parseThin(bytes, 0);
  if (thin.error) return { error: thin.error };
  return { fat: false, ...thin };
}

// Parsed once per bytes object: a recipe or the File Analyzer runs many ops on one file.
// The result is shared, treat it as read-only.
export const parseMachO = memoByBytes(parseMachOImpl);
