/**
 * ELF parser (browser-safe, pure JS). parseELF(bytes) returns a structured
 * object or { error }; never throws. Offsets follow the ELF32/ELF64 spec.
 */

import { Reader, entropy, decodeFlags, memoByBytes } from './binUtils.js';

const E_TYPE = { 0: 'NONE', 1: 'REL (relocatable)', 2: 'EXEC (executable)', 3: 'DYN (shared object / PIE)', 4: 'CORE' };
const E_MACHINE = {
  0x00: 'None', 0x02: 'SPARC', 0x03: 'x86 (Intel 80386)', 0x08: 'MIPS', 0x14: 'PowerPC',
  0x15: 'PowerPC64', 0x16: 'S390', 0x28: 'ARM', 0x2a: 'SuperH', 0x32: 'IA-64',
  0x3e: 'x86-64 (AMD64)', 0xb7: 'AArch64 (ARM64)', 0xf3: 'RISC-V', 0x101: 'WDC 65C816'
};
const OSABI = { 0: 'System V', 1: 'HP-UX', 3: 'Linux', 6: 'Solaris', 9: 'FreeBSD', 0x61: 'ARM' };
const P_TYPE = {
  0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE', 5: 'SHLIB', 6: 'PHDR', 7: 'TLS',
  0x6474e550: 'GNU_EH_FRAME', 0x6474e551: 'GNU_STACK', 0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY'
};
const SH_TYPE = {
  0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA', 5: 'HASH', 6: 'DYNAMIC',
  7: 'NOTE', 8: 'NOBITS', 9: 'REL', 10: 'SHLIB', 11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY',
  16: 'PREINIT_ARRAY', 17: 'GROUP', 0x6ffffff6: 'GNU_HASH', 0x6fffffff: 'VERSYM', 0x6ffffffe: 'VERNEED'
};
const SH_FLAGS = { 0x1: 'WRITE', 0x2: 'ALLOC', 0x4: 'EXEC', 0x10: 'MERGE', 0x20: 'STRINGS', 0x40: 'INFO_LINK', 0x200: 'TLS' };
const P_FLAGS = { 0x4: 'R', 0x2: 'W', 0x1: 'X' };

function parseELFImpl(bytes) {
  const warnings = [];
  if (bytes.length < 16) return { error: 'File too small to be ELF (< 16 bytes).' };
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return { error: 'Not an ELF: missing \\x7fELF magic.' };
  }
  const cls = bytes[4]; // 1=32,2=64
  const dataEnc = bytes[5]; // 1=LE,2=BE
  const is64 = cls === 2;
  const le = dataEnc !== 2;
  const osabi = bytes[7];
  const r = new Reader(bytes, le);

  const eType = r.u16(16);
  const eMachine = r.u16(18);
  let eEntry, ePhoff, eShoff, eFlags, ePhentsize, ePhnum, eShentsize, eShnum, eShstrndx;
  if (is64) {
    eEntry = r.u64(24); ePhoff = Number(r.u64(32)); eShoff = Number(r.u64(40));
    eFlags = r.u32(48); ePhentsize = r.u16(54); ePhnum = r.u16(56);
    eShentsize = r.u16(58); eShnum = r.u16(60); eShstrndx = r.u16(62);
  } else {
    eEntry = BigInt(r.u32(24) >>> 0); ePhoff = r.u32(28); eShoff = r.u32(32);
    eFlags = r.u32(36); ePhentsize = r.u16(42); ePhnum = r.u16(44);
    eShentsize = r.u16(46); eShnum = r.u16(48); eShstrndx = r.u16(50);
  }

  // Program headers (segments)
  const segments = [];
  for (let i = 0; i < Math.min(ePhnum, 256); i++) {
    const o = ePhoff + i * (ePhentsize || (is64 ? 56 : 32));
    if (o + (is64 ? 56 : 32) > bytes.length) { warnings.push('Program header table truncated.'); break; }
    let pType, pOffset, pVaddr, pFilesz, pMemsz, pFlags, pAlign;
    if (is64) {
      pType = r.u32(o); pFlags = r.u32(o + 4); pOffset = Number(r.u64(o + 8));
      pVaddr = r.u64(o + 16); pFilesz = Number(r.u64(o + 32)); pMemsz = Number(r.u64(o + 40)); pAlign = Number(r.u64(o + 48));
    } else {
      pType = r.u32(o); pOffset = r.u32(o + 4); pVaddr = BigInt(r.u32(o + 8) >>> 0);
      pFilesz = r.u32(o + 16); pMemsz = r.u32(o + 20); pFlags = r.u32(o + 24); pAlign = r.u32(o + 28);
    }
    segments.push({
      type: pType, typeName: P_TYPE[pType] || ('0x' + pType.toString(16)),
      offset: pOffset, vaddr: pVaddr, filesz: pFilesz, memsz: pMemsz, align: pAlign,
      perm: ((pFlags & 0x4) ? 'R' : '-') + ((pFlags & 0x2) ? 'W' : '-') + ((pFlags & 0x1) ? 'X' : '-')
    });
  }

  // Section headers
  const rawSections = [];
  for (let i = 0; i < Math.min(eShnum, 1024); i++) {
    const o = eShoff + i * (eShentsize || (is64 ? 64 : 40));
    if (o + (is64 ? 64 : 40) > bytes.length) { warnings.push('Section header table truncated.'); break; }
    let shName, shType, shFlags, shAddr, shOffset, shSize, shLink, shEntsize;
    if (is64) {
      shName = r.u32(o); shType = r.u32(o + 4); shFlags = Number(r.u64(o + 8)); shAddr = r.u64(o + 16);
      shOffset = Number(r.u64(o + 24)); shSize = Number(r.u64(o + 32)); shLink = r.u32(o + 40); shEntsize = Number(r.u64(o + 56));
    } else {
      shName = r.u32(o); shType = r.u32(o + 4); shFlags = r.u32(o + 8); shAddr = BigInt(r.u32(o + 12) >>> 0);
      shOffset = r.u32(o + 16); shSize = r.u32(o + 20); shLink = r.u32(o + 24); shEntsize = r.u32(o + 36);
    }
    rawSections.push({ nameOff: shName, type: shType, flags: shFlags, addr: shAddr, offset: shOffset, size: shSize, link: shLink, entsize: shEntsize });
  }

  // Resolve section names via shstrtab
  let shstrBase = -1;
  if (eShstrndx < rawSections.length) shstrBase = rawSections[eShstrndx].offset;
  const sections = rawSections.map(s => {
    let name = '';
    if (shstrBase >= 0) name = r.cstr(shstrBase + s.nameOff, 256);
    let ent = 0;
    if (s.type !== 8 && s.offset > 0 && s.size > 0 && s.offset + Math.min(s.size, bytes.length - s.offset) <= bytes.length) {
      ent = entropy(bytes, s.offset, s.offset + Math.min(s.size, bytes.length - s.offset));
    }
    return {
      name, type: s.type, typeName: SH_TYPE[s.type] || ('0x' + s.type.toString(16)),
      flags: decodeFlags(s.flags, SH_FLAGS).join('|') || '-', addr: s.addr, offset: s.offset,
      size: s.size, link: s.link, entsize: s.entsize, entropy: ent
    };
  });

  // Needed libraries + dynamic string table
  const needed = [];
  let soname = null;
  const dynSec = rawSections.find(s => s.type === 6); // DYNAMIC
  if (dynSec) {
    // string table = section pointed by sh_link
    let strBase = -1;
    if (dynSec.link < rawSections.length) strBase = rawSections[dynSec.link].offset;
    const step = is64 ? 16 : 8;
    const count = Math.floor(dynSec.size / step);
    for (let i = 0; i < Math.min(count, 4096); i++) {
      const o = dynSec.offset + i * step;
      let tag, val;
      if (is64) { tag = Number(r.u64(o)); val = Number(r.u64(o + 8)); }
      else { tag = r.u32(o); val = r.u32(o + 4); }
      if (tag === 0) break; // DT_NULL
      if (tag === 1 && strBase >= 0) needed.push(r.cstr(strBase + val, 256)); // DT_NEEDED
      if (tag === 14 && strBase >= 0) soname = r.cstr(strBase + val, 256); // DT_SONAME
    }
  }

  // Dynamic symbols (.dynsym)
  const dynSymbols = [];
  const dynsym = rawSections.find(s => s.type === 11);
  if (dynsym) {
    let strBase = -1;
    if (dynsym.link < rawSections.length) strBase = rawSections[dynsym.link].offset;
    const step = is64 ? 24 : 16;
    const count = Math.floor(dynsym.size / step);
    for (let i = 1; i < Math.min(count, 8192); i++) { // skip index 0 (null symbol)
      const o = dynsym.offset + i * step;
      const nameOff = r.u32(o);
      if (strBase >= 0 && nameOff > 0) {
        const nm = r.cstr(strBase + nameOff, 256);
        if (nm) dynSymbols.push(nm);
      }
    }
  }

  // Notes (build-id etc.) from NOTE sections
  const notes = [];
  for (const s of rawSections.filter(s => s.type === 7)) {
    let o = s.offset;
    const end = s.offset + s.size;
    let guard = 0;
    while (o + 12 <= end && guard++ < 64) {
      const namesz = r.u32(o);
      const descsz = r.u32(o + 4);
      const ntype = r.u32(o + 8);
      const name = r.fixedStr(o + 12, namesz);
      const descOff = o + 12 + (Math.ceil(namesz / 4) * 4);
      let descHex = '';
      for (let i = 0; i < Math.min(descsz, 64) && descOff + i < bytes.length; i++) {
        descHex += bytes[descOff + i].toString(16).padStart(2, '0');
      }
      notes.push({ name, type: ntype, descHex });
      o = descOff + (Math.ceil(descsz / 4) * 4);
      if (namesz === 0 && descsz === 0) break;
    }
  }

  return {
    class: is64 ? '64-bit' : '32-bit', endian: le ? 'little-endian' : 'big-endian',
    osabi, osabiName: OSABI[osabi] || ('0x' + osabi.toString(16)),
    type: eType, typeName: E_TYPE[eType] || ('0x' + eType.toString(16)),
    machine: eMachine, machineName: E_MACHINE[eMachine] || ('0x' + eMachine.toString(16)),
    entry: eEntry, phoff: ePhoff, shoff: eShoff, flags: eFlags,
    segments, sections, needed, soname, dynSymbols, notes, warnings
  };
}

// Parsed once per bytes object: a recipe or the File Analyzer runs many ops on one file.
// The result is shared, treat it as read-only.
export const parseELF = memoByBytes(parseELFImpl);
