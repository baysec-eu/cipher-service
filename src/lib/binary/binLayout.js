/**
 * File layout helpers shared by the content scanners: maps file offsets to
 * section names and virtual addresses to file offsets for PE, ELF and Mach-O
 * (including universal binaries), built on the existing format parsers.
 */

import { parsePE } from './peParser.js';
import { parseELF } from './elfParser.js';
import { parseMachO } from './machoParser.js';

export function detectFormat(bytes) {
  if (bytes.length >= 64 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'pe';
  if (bytes.length >= 16 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return 'elf';
  if (bytes.length >= 8) {
    const m = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].includes(m)) return 'macho';
    if (m === 0xcafebabe || m === 0xcafebabf) {
      // Java class files share 0xcafebabe; a fat Mach-O has a small arch count
      const n = ((bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7]) >>> 0;
      if (n > 0 && n < 64) return 'macho';
    }
  }
  return 'raw';
}

const num = (v) => (typeof v === 'bigint' ? Number(v) : Number(v) || 0);

/**
 * Describe the file as a list of "images" (one for thin files, one per slice
 * for universal Mach-O). Each image has:
 *   { format, arch, base, ptrSize, littleEndian, sections: [{name, offset, size, va}], segments: [{name, offset, size, va, vsize}] }
 * offset values are absolute file offsets; va values are numbers (safe for
 * user-space addresses below 2^53).
 */
export function fileImages(bytes) {
  const fmt = detectFormat(bytes);
  const images = [];
  const warnings = [];
  try {
    if (fmt === 'pe') {
      const pe = parsePE(bytes);
      if (pe.error) warnings.push(pe.error);
      else {
        const ib = num(pe.imageBase);
        const sections = pe.sections.map((s) => ({ name: s.name, offset: s.rawPointer, size: s.rawSize, va: ib + s.virtualAddress, vsize: s.virtualSize }));
        images.push({
          format: 'PE', arch: pe.machineName, base: 0, ptrSize: pe.format === 'PE32+' ? 8 : 4, littleEndian: true,
          imageBase: ib, sections,
          segments: pe.sections.map((s) => ({ name: s.name, offset: s.rawPointer, size: s.rawSize, va: ib + s.virtualAddress, vsize: s.virtualSize || s.rawSize }))
        });
        if (pe.warnings) warnings.push(...pe.warnings);
      }
    } else if (fmt === 'elf') {
      const e = parseELF(bytes);
      if (e.error) warnings.push(e.error);
      else {
        images.push({
          format: 'ELF', arch: e.machineName, base: 0, ptrSize: e.class === '64-bit' ? 8 : 4, littleEndian: e.endian === 'little-endian',
          sections: e.sections.filter((s) => s.name).map((s) => ({ name: s.name, offset: s.type === 8 ? -1 : s.offset, size: s.type === 8 ? 0 : s.size, va: num(s.addr), vsize: s.size, nobits: s.type === 8 })),
          segments: e.segments.filter((s) => s.type === 1).map((s) => ({ name: 'LOAD', offset: s.offset, size: s.filesz, va: num(s.vaddr), vsize: s.memsz }))
        });
        if (e.warnings) warnings.push(...e.warnings);
      }
    } else if (fmt === 'macho') {
      const m = parseMachO(bytes);
      if (m.error) warnings.push(m.error);
      else {
        const thin = (t, base, archName) => {
          if (!t || t.error) { warnings.push('Mach-O slice: ' + (t ? t.error : 'unparsed')); return; }
          const segs = t.segments.map((s) => ({ name: s.name, offset: base + num(s.fileoff), size: num(s.filesize), va: num(s.vmaddr), vsize: num(s.vmsize) }));
          const sections = t.sections.map((s) => {
            const seg = segs.find((g) => g.name === s.segment && num(s.addr) >= g.va && num(s.addr) < g.va + g.vsize);
            const va = num(s.addr);
            const off = seg ? seg.offset + (va - seg.va) : -1;
            const size = num(s.size);
            // zero-fill sections (__bss, __common) lie beyond the segment's file size
            const inFile = seg && (va - seg.va) < seg.size;
            return { name: s.segment + ',' + s.section, offset: inFile ? off : -1, size: inFile ? Math.min(size, seg.size - (va - seg.va)) : 0, va, vsize: size };
          });
          images.push({ format: 'Mach-O', arch: archName || t.cpuName, base, ptrSize: t.class === '64-bit' ? 8 : 4, littleEndian: t.endian === 'little-endian', sections, segments: segs });
          if (t.warnings) warnings.push(...t.warnings);
        };
        if (m.fat) for (const a of m.arches) thin(a.slice, a.offset, a.cpuName);
        else thin(m, 0, m.cpuName);
      }
    }
  } catch (e) {
    warnings.push('Layout parse failed: ' + e.message);
  }
  return { format: fmt, images, warnings };
}

/** Name of the section (and image arch for universal files) that contains a file offset, or null. */
export function sectionOfOffset(layout, off) {
  for (const img of layout.images) {
    for (const s of img.sections) {
      if (s.offset >= 0 && s.size > 0 && off >= s.offset && off < s.offset + s.size) {
        return layout.images.length > 1 ? `${img.arch}:${s.name}` : s.name;
      }
    }
  }
  for (const img of layout.images) {
    for (const s of img.segments) {
      if (s.offset >= 0 && s.size > 0 && off >= s.offset && off < s.offset + s.size) {
        return (layout.images.length > 1 ? img.arch + ':' : '') + '(segment ' + s.name + ')';
      }
    }
  }
  return null;
}

/** Map a virtual address to a file offset inside one image (-1 if unmapped or zero-fill). */
export function vaToOffset(img, va) {
  for (const s of img.segments) {
    if (va >= s.va && va < s.va + Math.max(s.size, 0) && s.offset >= 0) return s.offset + (va - s.va);
  }
  return -1;
}
