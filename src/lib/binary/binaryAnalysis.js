/**
 * Executable / malware binary analysis ops (category 'binary_analysis').
 *
 * Every exported op takes a string `input` (binary as hex / base64 / data-URL,
 * auto-detected) and returns a STRING report. None throw on malformed input -
 * they return a clear "Error: ..." or a partial-parse report so they are safe
 * to chain in the linear recipe and graph views.
 *
 * Complements the existing forensics ops (strings_extract, carve_files,
 * forensics_entropy_map, detect_file_type, bit_plane_view, ssdeep). It does NOT
 * duplicate them - capability tagging and YARA generation reuse string
 * extraction locally, and strings remain available as `strings_extract`.
 *
 * Disassembly (x86/x64/ARM) and YARA *matching* are intentionally NOT included:
 * both need a verified wasm engine and are reported as deferred (see bottom).
 */

import { toBytes, bytesToHex, md5Hex, sha256Hex, entropy, extractStrings, hex, Reader } from './binUtils.js';
import { parsePE, computeImphash, importHashString } from './peParser.js';
import { parseELF } from './elfParser.js';
import { parseMachO } from './machoParser.js';
import { peDebugDirectory, peResources } from './peDeep.js';
import { yaraCandidates, pickStrings, escapeYaraText, stringPresent, occurs, GENERIC_IMPHASHES } from './yaraDraft.js';
import { extractBuildPaths, PATH_GROUPS } from './buildPaths.js';
import { analyzePEPacking } from './packerDetect.js';
import { analyzeWinCapabilitiesSync, matchWindowsRules } from './winCapabilities.js';
import { LINUX_RULES, MACOS_RULES, matchCapabilities, asciiStrings, goEvidence, matchGoRules, goPackageOf, isGoStdPackage } from './capabilityTables.js';
import { detectUPX } from './elfDeep.js';

function fmtTime(unixSec) {
  if (!unixSec) return '(none)';
  try {
    const d = new Date(unixSec * 1000);
    if (isNaN(d.getTime())) return String(unixSec);
    return d.toISOString().replace('.000Z', 'Z') + ' (0x' + (unixSec >>> 0).toString(16) + ')';
  } catch { return String(unixSec); }
}

function detectFormat(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'pe';
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return 'elf';
  if (bytes.length >= 4) {
    const m = (bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) >>> 0;
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xcafebabf].includes(m)) return 'macho';
    // little-endian thin Mach-O magic read big-endian still in the set above
  }
  return 'unknown';
}

// ===========================================================================
// pe_parse
// ===========================================================================
export function peParse(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const pe = parsePE(bytes);
  if (pe.error) return 'Error: ' + pe.error;

  const L = [];
  const U = (v, f) => (v == null ? 'unknown (outside the file)' : f(v));
  L.push('PE / Portable Executable');
  L.push('='.repeat(60));
  if (pe.truncated) L.push(`TRUNCATED:         the ${pe.truncated.what} needs ${pe.truncated.needed} bytes, the file ends at ${pe.truncated.at}; fields beyond that are unknown${pe.unknownFields.length ? ' (' + pe.unknownFields.join(', ') + ')' : ''}`);
  L.push(`Format:            ${pe.format}`);
  L.push(`Machine:           ${pe.machineName} (0x${pe.machine.toString(16)})`);
  L.push(`Sections:          ${pe.numSections}`);
  L.push(`TimeDateStamp:     ${fmtTime(pe.timeDateStamp)}`);
  L.push(`Linker version:    ${pe.linkerVersion}`);
  L.push(`Entry point (RVA): ${U(pe.entryPoint, hex)}`);
  L.push(`Image base:        ${U(pe.imageBase, hex)}`);
  L.push(`Size of image:     ${U(pe.sizeOfImage, (v) => hex(v) + ' (' + v + ' bytes)')}`);
  L.push(`Subsystem:         ${pe.subsystemName} (${pe.subsystem})`);
  L.push(`File chars:        ${pe.fileCharFlags.join(', ') || '(none)'}`);
  L.push(`DLL chars:         ${pe.dllChars == null ? 'unknown (outside the file)' : pe.dllCharFlags.join(', ') || '(none)'}`);
  if (pe.dllChars == null) L.push('Mitigations:       unknown (DllCharacteristics lies outside the file)');
  else {
    const mitig = [];
    mitig.push('ASLR: ' + (pe.dllChars & 0x40 ? 'on' : 'OFF'));
    mitig.push('DEP: ' + (pe.dllChars & 0x100 ? 'on' : 'OFF'));
    mitig.push('CFG: ' + (pe.dllChars & 0x4000 ? 'on' : 'OFF'));
    L.push(`Mitigations:       ${mitig.join('  ')}`);
  }
  if (pe.isDotNet) L.push('.NET:              YES (CLR runtime header present)');
  const imph = computeImphash(pe.imports);
  if (imph) L.push(`Imphash:           ${imph}`);
  L.push(`MD5:               ${md5Hex(bytes)}`);
  L.push(`SHA-256:           ${sha256Hex(bytes)}`);

  L.push('');
  L.push('Data directories');
  L.push('-'.repeat(60));
  for (const d of pe.dataDirs) {
    if (d.va || d.size) L.push(`  ${d.name.padEnd(14)} RVA ${hex(d.va)}  size ${d.size}`);
  }

  L.push('');
  L.push('Sections');
  L.push('-'.repeat(60));
  L.push('  name      VA          vsize     rawsize   RWX  entropy');
  for (const s of pe.sections) {
    const packedFlag = s.entropy >= 7.0 ? '  <- high entropy (packed/encrypted?)' : '';
    L.push(`  ${(s.name || '').padEnd(8)}  ${hex(s.virtualAddress, 8)}  ${String(s.virtualSize).padStart(8)}  ${String(s.rawSize).padStart(8)}  ${s.perm}  ${s.entropy.toFixed(2)}${packedFlag}`);
  }

  L.push('');
  if (pe.importError) {
    L.push('Imports: ' + pe.importError);
  } else if (pe.imports.length) {
    L.push(`Imports (${pe.imports.length} module(s))`);
    L.push('-'.repeat(60));
    for (const imp of pe.imports) {
      L.push(`  ${imp.dll}  (${imp.funcs.length} function(s))`);
      for (const f of imp.funcs) {
        L.push('      ' + (f.name != null ? f.name : 'ordinal #' + f.ordinal));
      }
    }
  } else {
    L.push('Imports: none found.');
  }

  L.push('');
  const exps = pe.exports.entries || [];
  if (exps.length || pe.exports.names.length || pe.exports.dllName) {
    L.push(`Exports${pe.exports.dllName ? ' (' + pe.exports.dllName + ')' : ''}: ${exps.length} entr${exps.length === 1 ? 'y' : 'ies'}, ${pe.exports.names.length} name(s), ${(pe.exports.forwarders || []).length} forwarder(s), ${exps.filter((e) => e.name == null).length} by ordinal only`);
    L.push('-'.repeat(60));
    for (const e of exps) L.push(`  #${String(e.ordinal).padEnd(5)} ${hex(e.rva).padEnd(10)} ${e.name ?? '(no name, ordinal only)'}${e.forwarder ? '  -> forwarded to ' + e.forwarder : ''}`);
    if (!exps.length) for (const n of pe.exports.names) L.push('  ' + n);
  } else {
    L.push('Exports: none.');
  }

  L.push('');
  if (pe.rich) {
    L.push(`Rich header: present (XOR key 0x${(pe.rich.key >>> 0).toString(16)}, ${pe.rich.entries.length} comp.id entries, hash ${pe.rich.hash})`);
    for (const e of pe.rich.entries) {
      L.push(`    prodId ${String(e.prodId).padStart(5)}  build ${String(e.buildId).padStart(5)}  count ${e.count}`);
    }
  } else {
    L.push('Rich header: not present.');
  }

  L.push('');
  for (const g of pe.trailingRegions || []) L.push(`${g.kind === 'certificate' ? 'Certificate table (Authenticode)' : 'COFF symbol and string table'}: ${g.size} bytes at offset ${hex(g.offset)} (known structure, not overlay).`);
  L.push(pe.overlaySize > 0
    ? `Overlay: ${pe.overlaySize} bytes of appended data after the last section${(pe.trailingRegions || []).length ? ' and known structures' : ''} (offset ${hex(pe.overlayOffset)}).`
    : 'Overlay: none.');

  if (pe.warnings.length) {
    L.push('');
    L.push('Warnings: ' + pe.warnings.join(' | '));
  }
  return L.join('\n');
}

// ===========================================================================
// elf_parse
// ===========================================================================
export function elfParse(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const elf = parseELF(bytes);
  if (elf.error) return 'Error: ' + elf.error;

  const L = [];
  L.push('ELF');
  L.push('='.repeat(60));
  L.push(`Class:      ${elf.class}`);
  L.push(`Endianness: ${elf.endian}`);
  L.push(`OS/ABI:     ${elf.osabiName}`);
  L.push(`Type:       ${elf.typeName}`);
  L.push(`Machine:    ${elf.machineName} (0x${elf.machine.toString(16)})`);
  L.push(`Entry:      ${hex(elf.entry)}`);
  L.push(`MD5:        ${md5Hex(bytes)}`);
  L.push(`SHA-256:    ${sha256Hex(bytes)}`);

  L.push('');
  L.push(`Program headers / segments (${elf.segments.length})`);
  L.push('-'.repeat(60));
  L.push('  type           offset      vaddr        filesz    memsz     RWX');
  for (const s of elf.segments) {
    L.push(`  ${(s.typeName).padEnd(14)} ${hex(s.offset, 8)}  ${hex(s.vaddr, 8)}  ${String(s.filesz).padStart(8)}  ${String(s.memsz).padStart(8)}  ${s.perm}`);
  }

  L.push('');
  L.push(`Section headers (${elf.sections.length})`);
  L.push('-'.repeat(60));
  L.push('  name                 type        flags      size      entropy');
  for (const s of elf.sections) {
    if (!s.name && s.type === 0) continue;
    const packedFlag = s.entropy >= 7.0 ? '  <- high entropy' : '';
    L.push(`  ${(s.name || '(noname)').padEnd(20)} ${s.typeName.padEnd(10)} ${s.flags.padEnd(9)} ${String(s.size).padStart(8)}  ${s.entropy.toFixed(2)}${packedFlag}`);
  }

  L.push('');
  if (elf.soname) L.push(`SONAME: ${elf.soname}`);
  L.push(`Needed libraries (DT_NEEDED): ${elf.needed.length ? elf.needed.join(', ') : '(none / statically linked)'}`);

  L.push('');
  L.push(`Dynamic symbols (${elf.dynSymbols.length})`);
  L.push('-'.repeat(60));
  for (const n of elf.dynSymbols) L.push('  ' + n);

  if (elf.notes.length) {
    L.push('');
    L.push('Notes');
    L.push('-'.repeat(60));
    for (const n of elf.notes) L.push(`  name="${n.name}" type=${n.type} desc=${n.descHex}`);
  }

  if (elf.warnings.length) { L.push(''); L.push('Warnings: ' + elf.warnings.join(' | ')); }
  return L.join('\n');
}

// ===========================================================================
// macho_parse
// ===========================================================================
function machoSliceReport(m, indent = '') {
  const L = [];
  L.push(`${indent}Magic:      ${m.magic} (${m.class}, ${m.endian})`);
  L.push(`${indent}CPU:        ${m.cpuName}`);
  L.push(`${indent}File type:  ${m.filetypeName}`);
  L.push(`${indent}Load cmds:  ${m.ncmds} (${m.sizeofcmds} bytes)`);
  if (m.entryOffset != null) L.push(`${indent}Entry:      ${typeof m.entryOffset === 'string' ? m.entryOffset : hex(m.entryOffset)}`);
  if (m.uuid) L.push(`${indent}UUID:       ${m.uuid}`);
  if (m.dylinker) L.push(`${indent}Dynamic linker: ${m.dylinker}`);
  if (m.idDylib) L.push(`${indent}ID dylib:   ${m.idDylib}`);
  L.push(`${indent}Segments (${m.segments.length}):`);
  for (const s of m.segments) {
    L.push(`${indent}  ${(s.name || '').padEnd(16)} vmaddr ${hex(s.vmaddr)}  vmsize ${hex(s.vmsize)}  ${s.prot}  (${s.nsects} sections)`);
  }
  if (m.sections.length) {
    L.push(`${indent}Sections (${m.sections.length}):`);
    for (const s of m.sections) L.push(`${indent}  ${s.segment},${s.section}  addr ${hex(s.addr)}  size ${hex(s.size)}`);
  }
  L.push(`${indent}Linked dylibs (LC_LOAD_DYLIB) (${m.dylibs.length}):`);
  for (const d of m.dylibs) L.push(`${indent}  ${d.name}${d.weak ? ' (weak)' : ''}`);
  if (m.rpaths.length) { L.push(`${indent}RPATHs:`); for (const r of m.rpaths) L.push(`${indent}  ${r}`); }
  if (m.warnings.length) L.push(`${indent}Warnings: ${m.warnings.join(' | ')}`);
  return L.join('\n');
}

export function machoParse(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const m = parseMachO(bytes);
  if (m.error) return 'Error: ' + m.error;

  const L = [];
  L.push('Mach-O');
  L.push('='.repeat(60));
  L.push(`MD5:     ${md5Hex(bytes)}`);
  L.push(`SHA-256: ${sha256Hex(bytes)}`);
  L.push('');
  if (m.fat) {
    L.push(`Fat / universal binary: ${m.nArch} architecture(s)${m.fat64 ? ' (fat64)' : ''}`);
    L.push('='.repeat(60));
    m.arches.forEach((a, i) => {
      L.push('');
      L.push(`[arch ${i}] ${a.cpuName}  offset ${hex(a.offset)}  size ${a.size}`);
      if (a.slice.error) L.push('  Error: ' + a.slice.error);
      else L.push(machoSliceReport(a.slice, '  '));
    });
  } else {
    L.push(machoSliceReport(m));
  }
  return L.join('\n');
}

// ===========================================================================
// imphash (standalone)
// ===========================================================================
export function imphash(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const pe = parsePE(bytes);
  if (pe.error) return 'Error: ' + pe.error + ' (imphash requires a PE file).';
  if (pe.importError) return 'Imphash: unavailable - ' + pe.importError;
  const h = computeImphash(pe.imports);
  if (!h) return 'Imphash: unavailable (PE has no readable import table).';
  // the exact string computeImphash hashed (same ordinal resolution)
  const { parts, string } = importHashString(pe.imports);
  return `Imphash (pefile algorithm): ${h}\nEntries hashed: ${parts.length}\nImport string: ${string}`;
}

// ===========================================================================
// rich_header_hash (standalone)
// ===========================================================================
export function richHeaderHash(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const pe = parsePE(bytes);
  if (pe.error) return 'Error: ' + pe.error + ' (Rich header hash requires a PE file).';
  if (!pe.rich) return 'Rich header: not present in this PE.';
  const L = [];
  L.push(`Rich header hash (MD5 of XOR-cleared DanS..comp.id block): ${pe.rich.hash}`);
  L.push(`XOR key: 0x${(pe.rich.key >>> 0).toString(16)}`);
  L.push(`comp.id entries: ${pe.rich.entries.length}`);
  for (const e of pe.rich.entries) L.push(`  prodId ${String(e.prodId).padStart(5)}  build ${String(e.buildId).padStart(5)}  count ${e.count}`);
  return L.join('\n');
}

// ===========================================================================
// binary_capabilities - one source of truth with the capability engines
// ---------------------------------------------------------------------------
// PE:       the Windows capability engine (winCapabilities.js, the rules behind
//           pe_capabilities), synchronous form.
// ELF:      LINUX_RULES + Go rules (capabilityTables.js, the rules behind
//           elf_capabilities) over the symbol tables, needed libraries and strings.
// Mach-O:   MACOS_RULES + Go rules (the rules behind the Mach-O capability
//           analysis) over undefined external symbols, dylibs and strings.
// Every string of the file is examined (no cap), and every evidence item says
// whether it is an import / linked symbol or only a string.
// ===========================================================================
const VIA_LABEL = { import: 'import', 'delay-import': 'delay-load import', ordinal: 'import by ordinal', string: 'string', 'linked symbol': 'linked symbol', library: 'linked library' };

// ELF symbols: { imports: undefined global/weak names, linked: defined FUNC/OBJECT names from .symtab }
function elfSymbolNames(bytes, elf) {
  const le = elf.endian !== 'big-endian';
  const is64 = elf.class === '64-bit';
  const r = new Reader(bytes, le);
  const imports = new Set();
  const linked = new Set();
  const read = (sec, kind) => {
    const strSec = elf.sections[sec.link];
    if (!strSec) return 0;
    const ent = is64 ? 24 : 16;
    const n = Math.floor(Math.min(Number(sec.size), Math.max(0, bytes.length - sec.offset)) / ent);
    let undef = 0;
    for (let i = 1; i < n; i++) {
      const o = sec.offset + i * ent;
      const nameOff = r.u32(o);
      const info = is64 ? r.u8(o + 4) : r.u8(o + 12);
      const shndx = is64 ? r.u16(o + 6) : r.u16(o + 14);
      if (!nameOff) continue;
      const nm = r.cstr(strSec.offset + nameOff, 1024);
      if (!nm) continue;
      const bind = info >> 4, type = info & 0xf;
      if (shndx === 0 && (bind === 1 || bind === 2)) { if (kind === 'dynsym' || !elf.sections.some((x) => x.type === 11)) imports.add(nm.replace(/@.*$/, '')); undef++; }
      else if (kind === 'symtab' && shndx !== 0 && (type === 1 || type === 2)) linked.add(nm);
    }
    return undef;
  };
  for (const sec of elf.sections) {
    if (sec.type === 11) read(sec, 'dynsym');
    else if (sec.type === 2) read(sec, 'symtab');
  }
  return { imports: [...imports], linked: [...linked] };
}

// Mach-O: undefined external symbols of every slice's LC_SYMTAB, plus dylibs.
function machoSymbolNames(bytes, m) {
  const imports = new Set();
  const dylibs = new Set();
  const slices = m.fat ? m.arches.filter((a) => a.slice && !a.slice.error).map((a) => ({ base: a.offset, s: a.slice })) : [{ base: 0, s: m }];
  for (const { base, s } of slices) {
    for (const d of s.dylibs || []) dylibs.add(d.name);
    const le = s.endian !== 'big-endian';
    const is64 = s.class === '64-bit';
    const r = new Reader(bytes, le);
    let o = base + (is64 ? 32 : 28);
    for (let i = 0; i < (s.ncmds >>> 0) && o + 8 <= bytes.length; i++) {
      const cmd = r.u32(o), size = r.u32(o + 4);
      if (size < 8) break;
      if (cmd === 0x2) { // LC_SYMTAB
        const symoff = base + r.u32(o + 8), nsyms = r.u32(o + 12), stroff = base + r.u32(o + 16);
        const ent = is64 ? 16 : 12;
        const n = Math.min(nsyms, Math.floor(Math.max(0, bytes.length - symoff) / ent));
        for (let k = 0; k < n; k++) {
          const e = symoff + k * ent;
          const strx = r.u32(e), type = r.u8(e + 4);
          if ((type & 0xe0) || (type & 0x0e) !== 0 || !(type & 0x01)) continue; // stab, defined, or not external
          const nm = r.cstr(stroff + strx, 1024);
          if (nm) imports.add(nm.startsWith('_') ? nm.slice(1) : nm);
        }
      }
      o += size;
    }
  }
  return { imports: [...imports], dylibs: [...dylibs] };
}

function unixCapabilities(bytes, fmt) {
  const strs = asciiStrings(bytes, 5);
  let go = { isGo: false, functions: [], packages: new Map() };
  const warnings = [];
  try { go = goEvidence(bytes); } catch (e) { warnings.push('Go analysis failed: ' + e.message); }
  let caps, evidenceLine;
  if (fmt === 'elf') {
    const elf = parseELF(bytes);
    if (elf.error) return { error: elf.error };
    const { imports, linked } = elfSymbolNames(bytes, elf);
    const linkedC = go.isGo ? linked.filter((n) => { const p = goPackageOf(n); return !(p && go.packages.has(p)) && !/^(type:|go:|runtime\.|go\.)/.test(n); }) : linked;
    caps = matchCapabilities(LINUX_RULES, { imports, linked: linkedC, strings: strs, libraries: elf.needed });
    if (go.isGo) for (const c of matchGoRules(go, 'linux')) caps.push(c);
    evidenceLine = `${imports.length} imported (undefined) symbols, ${linkedC.length} linked .symtab functions/objects, ${elf.needed.length} needed libraries, ${strs.length} strings (all examined)`;
  } else {
    const m = parseMachO(bytes);
    if (m.error) return { error: m.error };
    const { imports, dylibs } = machoSymbolNames(bytes, m);
    const goStd = new Set();
    if (go.isGo) for (const f of go.functions) { const mm = /^(.+?)\.(?:libc_)?([A-Za-z0-9_]+?)_trampoline$/.exec(f); if (mm && isGoStdPackage(mm[1])) goStd.add(mm[2]); }
    const capImports = imports.filter((n) => !goStd.has(n));
    caps = matchCapabilities(MACOS_RULES, { imports: capImports, strings: strs, libraries: dylibs });
    if (go.isGo) for (const c of matchGoRules(go, 'macos')) caps.push(c);
    evidenceLine = `${capImports.length} imported (undefined external) symbols, ${dylibs.length} linked dylibs, ${strs.length} strings (all examined)`;
  }
  const groups = caps.map((c) => ({
    tag: c.capability,
    id: c.id,
    technique: c.technique || null,
    items: c.evidence.map((e) => ({ api: String(e.value).toLowerCase(), name: String(e.value), via: e.kind === 'import' ? 'import' : e.kind === 'string' ? 'string' : e.kind }))
  }));
  return { format: fmt, source: (fmt === 'elf' ? 'ELF capability rules (same as elf_capabilities): ' : 'Mach-O capability rules (same as the Mach-O capability analysis): ') + evidenceLine, groups, warnings, engine: fmt === 'elf' ? 'elf_capabilities' : 'macho' };
}

function peCapabilities(bytes) {
  const r = analyzeWinCapabilitiesSync(bytes, null);
  if (r.error) return { error: r.error };
  const s = r.summary;
  const groups = r.capabilities.map((c) => {
    const items = [];
    const seen = new Set();
    for (const e of c.evidence) {
      const k = e.kind + '|' + e.name;
      if (seen.has(k)) continue;
      seen.add(k);
      items.push({ api: String(e.name).toLowerCase(), name: String(e.name), via: e.kind === 'import' || e.kind === 'delay-import' || e.kind === 'ordinal' ? 'import' : e.indicator ? 'string' : e.kind === 'string' ? 'string' : e.kind, kind: e.kind, module: e.module || null });
    }
    return { tag: c.capability, id: c.id, kind: c.kind, signal: c.signal, confidence: c.confidence, technique: c.technique || null, completeness: c.completeness || null, missing: c.missing || [], items };
  });
  return {
    format: 'pe',
    source: `Windows capability engine (same rules as pe_capabilities): ${s.importsExamined} imported functions, ${s.delayImportsExamined} delay-load, ${s.ordinalImportsResolved} resolved ordinals (import evidence); ${s.stringsExamined} strings, all examined (string evidence)`,
    groups,
    warnings: (r.warnings || []).filter((w) => !/WinAPI export data could not be loaded/.test(w)),
    engine: 'pe_capabilities'
  };
}

/**
 * Structured capability tagging: { format, source, engine, groups: [{ tag, id, items: [{ api, name, via }] , ... }], warnings }.
 * `via` is 'import' (import tables / imported symbols) or 'string' (text found in the file) or
 * another evidence kind ('linked symbol', 'library', Go evidence).
 */
export function binaryCapabilitiesData(bytes) {
  const fmt = detectFormat(bytes);
  if (fmt === 'pe') return peCapabilities(bytes);
  if (fmt === 'elf' || fmt === 'macho') return unixCapabilities(bytes, fmt);
  return rawCapabilities(bytes);
}

// Not an executable (shellcode, memory dump, unpacked blob): the Windows rules over
// strings only. Every hit is string evidence, so signals are capped at medium.
function rawCapabilities(bytes) {
  const { ascii, wide } = extractStrings(bytes, 5, Infinity);
  const { capabilities } = matchWindowsRules({ imports: [], strings: ascii.concat(wide) }, {});
  const groups = capabilities.map((c) => ({
    tag: c.capability, id: c.id, kind: c.kind, signal: c.signal, confidence: c.confidence, technique: c.technique || null, completeness: c.completeness || null, missing: c.missing || [],
    items: [...new Map(c.evidence.map((e) => [e.name, { api: String(e.name).toLowerCase(), name: String(e.name), via: 'string', kind: 'string', module: null }])).values()]
  }));
  return { format: 'raw', source: `raw data (not a PE, ELF or Mach-O executable): Windows capability rules over ${ascii.length + wide.length} strings, all examined (string evidence only, no import table)`, groups, warnings: [], engine: 'strings' };
}

export function binaryCapabilities(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  let d;
  try { d = binaryCapabilitiesData(bytes); } catch (e) { return 'Error: capability analysis failed: ' + e.message; }
  if (d.error) return 'Error: ' + d.error;
  const L = [];
  L.push('Binary capability / suspicious API tagging');
  L.push('='.repeat(60));
  L.push(`Source: ${d.source}`);
  L.push('Evidence kinds: import = listed in the import tables / imported symbols (strong); string = the name or indicator only appears as text in the file (weaker: may be resolved at run time, or be unrelated text).');
  if (d.format === 'pe') L.push('Signal: high = rare in ordinary software and backed by imports; medium = common, string-only or an incomplete sequence; low = common functionality.');
  L.push('');
  if (!d.groups.length) L.push('No capability rule matched.');
  for (const g of d.groups) {
    const meta = [];
    if (g.signal) meta.push('signal ' + g.signal);
    if (g.confidence) meta.push('confidence ' + g.confidence);
    if (g.completeness) meta.push(g.completeness + ' steps');
    if (g.technique && g.technique.id) meta.push('ATT&CK ' + g.technique.id);
    L.push(`[${g.tag}]${meta.length ? '  (' + meta.join(', ') + ')' : ''}`);
    const byVia = new Map();
    for (const it of g.items) {
      const key = it.kind ? (VIA_LABEL[it.kind] || it.kind) : (VIA_LABEL[it.via] || it.via);
      if (!byVia.has(key)) byVia.set(key, []);
      byVia.get(key).push((it.module ? it.module + '!' : '') + it.name);
    }
    for (const [k, v] of byVia) L.push(`    ${k}: ${v.join(', ')}`);
    if (g.missing && g.missing.length) L.push(`    missing steps: ${g.missing.join('; ')}`);
  }
  if (d.warnings && d.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of d.warnings) L.push('  ' + w);
  }
  return L.join('\n');
}

// ===========================================================================
// detect_compiler_packer - structure first, markers second
// ---------------------------------------------------------------------------
// Runs on executables only (PE, ELF, Mach-O). The packing verdict for PE comes
// from structure (packerDetect.js): stub bytes at the entry point, sections
// empty on disk, entropy, entry-point placement, import-table shape. Section
// names are weak evidence and alone only produce a 'hint'. Toolchain markers
// are specific strings; language runtimes (Go, Rust, .NET, ...) are listed
// before generic compiler notes, and a generic GNU note is dropped when a
// language runtime explains the binary.
// ===========================================================================
// formats: which container formats a marker is meaningful for. `lang` marks a
// language runtime (ranked first); `generic` marks notes any toolchain can leave.
const COMPILER_STRINGS = [
  { re: /Go build ID: "/, name: 'Go (golang) - "Go build ID:"', formats: ['pe', 'elf', 'macho'], lang: 'go' },
  { re: /\bgo\.buildinfo\b/, name: 'Go (golang) - go.buildinfo', formats: ['pe', 'elf', 'macho'], lang: 'go' },
  { re: /\bruntime\.goexit\b/, name: 'Go (golang) - runtime symbols', formats: ['pe', 'elf', 'macho'], lang: 'go' },
  { re: /\/rustc\/[0-9a-f]{40}\//, name: 'Rust - rustc path', formats: ['pe', 'elf', 'macho'], lang: 'rust' },
  { re: /cargo[\\/]registry[\\/]src/, name: 'Rust - cargo registry path', formats: ['pe', 'elf', 'macho'], lang: 'rust' },
  { re: /\bpanic_bounds_check\b|RUST_BACKTRACE/, name: 'Rust - panic/landingpad strings', formats: ['pe', 'elf', 'macho'], lang: 'rust' },
  { re: /PyInstaller|_MEIPASS2?\b|pyi-runtime-tmpdir/, name: 'PyInstaller', formats: ['pe', 'elf', 'macho'], lang: 'python' },
  { re: /\bpy2exe\b/, name: 'py2exe', formats: ['pe'], lang: 'python' },
  { re: /\bNimMain\b|\bnimGC_|@m[\w@]{0,200}\.nim\b/, name: 'Nim', formats: ['pe', 'elf', 'macho'], lang: 'nim' },
  { re: /AU3!EA0[56]|AutoIt v3 Script/, name: 'AutoIt', formats: ['pe'], lang: 'autoit' },
  { re: /electron\.asar|ELECTRON_RUN_AS_NODE/, name: 'Electron', formats: ['pe', 'elf', 'macho'], lang: 'electron' },
  { re: /Embarcadero Delphi|Borland Delphi|\bFastMM\b|SOFTWARE\\Borland\\Delphi/, name: 'Delphi / C++ Builder (Borland/Embarcadero)', formats: ['pe'], lang: 'delphi' },
  { re: /Nullsoft Install System|NullsoftInst/, name: 'NSIS installer (Nullsoft)', formats: ['pe'] },
  { re: /Inno Setup Setup Data|This installation was built with Inno Setup/, name: 'Inno Setup installer', formats: ['pe'] },
  { re: /GCC: \(/, name: 'GCC / MinGW - "GCC: ("', formats: ['pe', 'elf', 'macho'], generic: true },
  { re: /\bmingw(?:32|64|-w64)?\b/i, name: 'MinGW', formats: ['pe'], generic: true },
  { re: /clang version \d|Apple LLVM version/, name: 'Clang / LLVM', formats: ['pe', 'elf', 'macho'], generic: true }
];

/** Printable ASCII runs [offset, text] of at least minLen characters (no cap). */
function asciiRuns(bytes, minLen = 5) {
  const out = [];
  let start = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const c = i < bytes.length ? bytes[i] : -1;
    if (c >= 0x20 && c <= 0x7e) { if (start < 0) start = i; }
    else {
      if (start >= 0 && i - start >= minLen) {
        let s = '';
        for (let k = start; k < i; k += 0x4000) s += String.fromCharCode.apply(null, bytes.subarray(k, Math.min(i, k + 0x4000)));
        out.push([start, s]);
      }
      start = -1;
    }
  }
  return out;
}

/**
 * Structured detection: { format, findings: [{ kind: 'packer'|'compiler'|'hint', name,
 * evidence, confidence, offset?, details? }], packing? }. Non-executables return no findings.
 * 'packer' is only reported on structural evidence; 'hint' = weak evidence (e.g. section
 * names) that does not by itself mean the file is packed.
 */
export function detectCompilerPackerData(bytes) {
  const fmt = detectFormat(bytes);
  const findings = [];
  if (fmt === 'unknown') return { format: fmt, findings, note: 'Not a PE, ELF or Mach-O executable: toolchain detection does not apply.' };
  let sectionAt = () => '';
  let valid = false;
  let packing = null;
  const lang = new Set();
  if (fmt === 'pe') {
    const pe = parsePE(bytes);
    if (!pe.error) {
      valid = true;
      sectionAt = (off) => {
        const s = pe.sections.find((x) => x.rawSize > 0 && off >= x.rawPointer && off < x.rawPointer + x.rawSize);
        return s ? (s.name || '(unnamed)') : (pe.overlaySize > 0 && off >= pe.overlayOffset ? 'overlay' : 'headers');
      };
      packing = analyzePEPacking(bytes, pe);
      const names = packing.nameHints.map((h) => `section "${h.name}" (${h.family})`);
      if (packing.packed) {
        const details = packing.evidence.map((e) => e.text).concat(names.length ? ['weak: ' + names.join(', ')] : []);
        findings.push({ kind: 'packer', name: packing.result, evidence: details.join('; '), confidence: packing.confidence, offset: packing.stub ? packing.stub.offset : (packing.evidence.find((e) => typeof e.offset === 'number') || {}).offset, details });
      } else if (names.length) {
        const fams = [...new Set(packing.nameHints.map((h) => h.family))];
        const other = packing.evidence.map((e) => e.text);
        findings.push({ kind: 'hint', name: `Section names associated with ${fams.join(', ')} (weak evidence, not packed by structure)`, evidence: names.join(', ') + '; the structure shows no packing (no stub at the entry point, code present on disk' + (other.length ? '; minor signs: ' + other.join('; ') : '') + '): renamed or imitated sections', confidence: 'low', offset: packing.nameHints[0].offset, details: names.concat(other) });
      }
      if (pe.isDotNet) { findings.push({ kind: 'compiler', name: '.NET (CLR runtime header present)', evidence: 'data directory 14 (CLR) set', confidence: 'high' }); lang.add('dotnet'); }
      else if (pe.imports.some((i) => (i.dll || '').toLowerCase() === 'mscoree.dll')) { findings.push({ kind: 'compiler', name: '.NET (mscoree.dll import)', evidence: 'imports mscoree.dll', confidence: 'medium' }); lang.add('dotnet'); }
      if (pe.rich) findings.push({ kind: 'compiler', name: 'MSVC toolchain (Rich header @comp.id present)', evidence: `Rich header, ${pe.rich.entries.length} comp.id entries, linker ${pe.linkerVersion}`, confidence: 'high', generic: true });
    }
  } else if (fmt === 'elf') {
    const elf = parseELF(bytes);
    if (!elf.error) {
      valid = true;
      sectionAt = (off) => { const s = elf.sections.find((x) => x.name && x.typeName !== 'NOBITS' && off >= x.offset && off < x.offset + Number(x.size)); return s ? s.name : ''; };
      const gp = elf.sections.find((s) => s.name === '.gopclntab' || s.name === '.go.buildinfo' || s.name === '.note.go.buildid');
      if (gp || elf.notes.some((n) => n.name === 'Go')) { findings.push({ kind: 'compiler', name: 'Go (golang)', evidence: gp ? `section "${gp.name}"` : 'Go build-id note', confidence: 'high', offset: gp ? gp.offset : undefined }); lang.add('go'); }
      if (elf.notes.some((n) => n.name === 'GNU')) findings.push({ kind: 'compiler', name: 'GNU toolchain note (GCC, Clang or another linker using GNU notes)', evidence: 'GNU build-id / ABI note', confidence: 'low', generic: true, gnuNote: true });
      const upx = detectUPX(bytes);
      if (upx.present && (upx.loaderInfo || upx.packHeader)) {
        findings.push({ kind: 'packer', name: 'UPX', evidence: `UPX l_info / pack header${upx.packerVersion ? ', UPX ' + upx.packerVersion : ''}${elf.sections.length === 0 ? '; no section headers' : ''}`, confidence: upx.loaderInfo && upx.packHeader ? 'high' : 'medium', offset: upx.magicOffsets[0] });
      }
    }
  } else if (fmt === 'macho') {
    const m = parseMachO(bytes);
    valid = !m.error;
  }
  if (!valid) return { format: fmt, findings, note: 'Executable headers did not parse: toolchain detection skipped.' };

  const runs = asciiRuns(bytes, 4);
  const firstHit = (re) => {
    for (const [off, s] of runs) { const m = re.exec(s); if (m) return { off: off + m.index, text: m[0] }; }
    return null;
  };
  if (fmt === 'macho' || (fmt === 'pe' && packing && !packing.packed && !findings.some((f) => f.kind === 'hint'))) {
    const upx = firstHit(/UPX!|\$Info: This file is packed with the UPX/);
    if (upx) findings.push({ kind: 'hint', name: 'UPX marker string', evidence: `"${upx.text}" at offset 0x${upx.off.toString(16)}${sectionAt(upx.off) ? ` (${sectionAt(upx.off)})` : ''}; marker only, the structure does not show packing`, confidence: 'low', offset: upx.off });
  }
  for (const sig of COMPILER_STRINGS) {
    if (!sig.formats.includes(fmt)) continue;
    const h = firstHit(sig.re);
    if (h) {
      const sec = sectionAt(h.off);
      findings.push({ kind: 'compiler', name: sig.name, evidence: `string "${h.text}" at offset 0x${h.off.toString(16)}${sec ? ` (${sec})` : ''}`, confidence: 'medium', offset: h.off, generic: !!sig.generic });
      if (sig.lang) lang.add(sig.lang);
    }
  }
  // A language runtime explains a GNU note (the Go and Rust toolchains emit it too).
  let out = findings.filter((f) => !(f.gnuNote && (lang.has('go') || lang.has('rust'))));
  const seen = new Set();
  out = out.filter((f) => { const k = f.kind + '|' + f.name; if (seen.has(k)) return false; seen.add(k); return true; });
  // order: packers, hints, language runtimes, then generic compiler notes
  const rank = (f) => (f.kind === 'packer' ? 0 : f.kind === 'hint' ? 1 : f.generic ? 3 : 2);
  out = out.map((f, i) => ({ f, i })).sort((a, b) => rank(a.f) - rank(b.f) || a.i - b.i).map(({ f }) => { const g = { ...f }; delete g.generic; delete g.gnuNote; return g; });
  const res = { format: fmt, findings: out };
  if (packing) res.packing = { packed: packing.packed, result: packing.result, confidence: packing.confidence, score: packing.score, evidence: packing.evidence, dotnet: packing.dotnet };
  return res;
}

export function detectCompilerPacker(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const { format: fmt, findings: uniq, note, packing } = detectCompilerPackerData(bytes);
  const L = [];
  L.push('Compiler / packer detection');
  L.push('='.repeat(60));
  L.push(`Container: ${fmt.toUpperCase()}`);
  L.push('');
  if (note) { L.push(note); return L.join('\n'); }
  const packers = uniq.filter((f) => f.kind === 'packer');
  const hints = uniq.filter((f) => f.kind === 'hint');
  const compilers = uniq.filter((f) => f.kind === 'compiler');
  if (packers.length) {
    L.push('PACKERS / PROTECTORS:');
    for (const f of packers) {
      L.push(`  ${f.name}  [${f.confidence}]`);
      for (const d of f.details || [f.evidence]) L.push(`    - ${d}`);
    }
  } else {
    L.push('PACKERS / PROTECTORS: none detected' + (packing && packing.dotnet ? ' (.NET image: managed code always has a minimal import table, so no packing verdict is drawn from it).' : '.'));
    if (packing && packing.evidence.length) L.push('  Structural observations (not enough for a packing verdict): ' + packing.evidence.map((e) => e.text).join('; '));
  }
  if (hints.length) {
    L.push('');
    L.push('WEAK HINTS:');
    for (const f of hints) L.push(`  ${f.name}  [${f.confidence}]  -  ${f.evidence}`);
  }
  L.push('');
  if (compilers.length) {
    L.push('COMPILER / TOOLCHAIN:');
    for (const f of compilers) L.push(`  ${f.name}  [${f.confidence}]  -  ${f.evidence}`);
  } else L.push('COMPILER / TOOLCHAIN: none detected.');
  return L.join('\n');
}

// ===========================================================================
// extract_pdb_path - PE Debug Directory -> CodeView (RSDS/NB10) PDB path, plus
// every build / source path string (linear scan, see buildPaths.js)
// ===========================================================================
export function extractPdbPath(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const L = [];
  const fmt = detectFormat(bytes);
  const primary = [];

  if (fmt === 'pe') {
    const pe = parsePE(bytes);
    if (pe.error) { L.push('Error: ' + pe.error); }
    else {
      // The debug directory is the authoritative source; its path is decoded as UTF-8
      // (the same decoding pe_debug_directory uses).
      let entries = [];
      try { const d = peDebugDirectory(bytes); if (Array.isArray(d)) entries = d; } catch { entries = []; }
      let found = false;
      for (const e of entries) {
        if (e.type !== 2 || !e.decoded || !e.decoded.pdbPath && e.decoded.format !== 'RSDS' && e.decoded.format !== 'NB10') continue;
        const d = e.decoded;
        if (d.format === 'RSDS') {
          const guid = String(d.guid || '').replace(/[{}]/g, '');
          L.push('CodeView RSDS record found:');
          L.push('  PDB path: ' + d.pdbPath);
          L.push('  GUID:     ' + guid);
          L.push('  Age:      ' + d.age);
          L.push('  PDB signature (GUID+age): ' + guid.replace(/-/g, '') + (d.age >>> 0).toString(16).toUpperCase());
          primary.push(d.pdbPath);
          found = true;
        } else if (d.format === 'NB10') {
          L.push('CodeView NB10 record found:');
          L.push('  PDB path: ' + d.pdbPath);
          L.push('  Age:      ' + d.age);
          primary.push(d.pdbPath);
          found = true;
        }
      }
      if (!found) L.push('No CodeView (RSDS/NB10) debug record with a PDB path found in the Debug Directory.');
    }
  } else {
    L.push('Container: ' + fmt.toUpperCase() + ' (no PE Debug Directory to parse).');
  }

  const r = extractBuildPaths(bytes, { exclude: primary });
  const g = r.groups;
  const grouped = Object.keys(PATH_GROUPS).filter((k) => k !== 'project' && g[k].length);
  const nGrouped = grouped.reduce((a, k) => a + g[k].length, 0);
  if (!r.paths.length) {
    L.push('');
    L.push('Other build / source path strings: none found.');
    return L.join('\n');
  }
  L.push('');
  L.push(`Other build / source path strings: ${r.paths.length} (${g.project.length} project / developer, ${nGrouped} standard library, dependency cache, runtime or system)`);
  L.push('');
  L.push(`${PATH_GROUPS.project} (${g.project.length})`);
  if (!g.project.length) L.push('  none');
  for (const p of g.project) L.push('  ' + p.path + (p.encoding === 'utf16le' ? '  (UTF-16LE)' : ''));
  if (grouped.length) {
    L.push('');
    L.push('Grouped (collapsed here, every path is listed in full below):');
    for (const k of grouped) {
      const root = k === 'go_std' && r.goRoots.length ? ' under ' + r.goRoots.join(', ') : '';
      L.push(`  [+] ${PATH_GROUPS[k]}: ${g[k].length} path(s)${root}`);
    }
    for (const k of grouped) {
      L.push('');
      L.push(`Full list - ${PATH_GROUPS[k]} (${g[k].length})`);
      for (const p of g[k]) L.push('  ' + p.path + (p.encoding === 'utf16le' ? '  (UTF-16LE)' : ''));
    }
  }
  return L.join('\n');
}

// ===========================================================================
// yara_generate - draft YARA rule (string selection in yaraDraft.js)
// ===========================================================================
function sanitizeIdent(name) {
  let id = String(name || 'generated_rule').replace(/[^A-Za-z0-9_]/g, '_');
  if (!/^[A-Za-z_]/.test(id)) id = 'r_' + id;
  return id.slice(0, 128) || 'generated_rule';
}

function yaraContext(bytes, fmt) {
  const ctx = { format: fmt, excluded: [], importNames: new Set(), regionAt: () => 'other', imphash: null, packed: null, pe: null };
  if (fmt === 'pe') {
    const pe = parsePE(bytes);
    if (pe.error) return ctx;
    ctx.pe = pe;
    ctx.imphash = computeImphash(pe.imports);
    for (const imp of pe.imports) {
      const d = (imp.dll || '').toLowerCase();
      ctx.importNames.add(d); ctx.importNames.add(d.replace(/\.(dll|exe|sys|drv)$/, ''));
      for (const f of imp.funcs) if (f.name) ctx.importNames.add(f.name.toLowerCase());
    }
    const sec = pe.dataDirs[4];
    if (sec && sec.va && sec.size) ctx.excluded.push([sec.va, sec.va + sec.size, 'certificate table']);
    try {
      const res = peResources(bytes);
      for (const l of (res && res.leaves) || []) if ((l.typeId === 16 || l.typeId === 24) && l.offset >= 0) ctx.excluded.push([l.offset, l.offset + l.size, l.typeId === 16 ? 'version resource' : 'manifest']);
    } catch { /* resources unreadable: nothing excluded */ }
    ctx.regionAt = (off) => {
      const s = pe.sections.find((x) => x.rawSize > 0 && off >= x.rawPointer && off < x.rawPointer + x.rawSize);
      if (!s) return 'other';
      return (s.characteristics & 0x20000000) ? 'code' : 'data';
    };
    try { const p = analyzePEPacking(bytes, pe); if (p.packed) ctx.packed = p; } catch { /* no packing verdict */ }
  } else if (fmt === 'elf') {
    const elf = parseELF(bytes);
    if (!elf.error) {
      for (const n of elf.dynSymbols) ctx.importNames.add(String(n).toLowerCase());
      for (const n of elf.needed) ctx.importNames.add(String(n).toLowerCase());
      ctx.regionAt = (off) => {
        const s = elf.sections.find((x) => x.typeName !== 'NOBITS' && off >= x.offset && off < x.offset + Number(x.size));
        return !s ? 'other' : /X/.test(s.flags) ? 'code' : 'data';
      };
    }
  } else if (fmt === 'macho') {
    const m = parseMachO(bytes);
    if (!m.error) for (const d of m.fat ? m.arches.flatMap((a) => (a.slice && a.slice.dylibs) || []) : m.dylibs) ctx.importNames.add(d.name.toLowerCase());
  }
  return ctx;
}

function magicCondition(fmt, bytes, peOk = true) {
  if (fmt === 'pe' && !peOk) return 'uint16(0) == 0x5A4D';
  if (fmt === 'pe') return 'uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550';
  if (fmt === 'elf') return 'uint32(0) == 0x464C457F';
  if (fmt === 'macho') {
    const m = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    return m === 0xcafebabe || m === 0xcafebabf ? `uint32be(0) == 0x${m.toString(16).toUpperCase()}` : `uint32(0) == 0x${(((bytes[3] << 24) | (bytes[2] << 16) | (bytes[1] << 8) | bytes[0]) >>> 0).toString(16).toUpperCase()}`;
  }
  return null;
}

// Per-build identifiers: the CodeView (RSDS) PDB GUID + age and the .NET module version id (MVID).
function buildIds(bytes, pe) {
  const out = [];
  if (!pe || pe.error) return out;
  const r = new Reader(bytes, true);
  const toOff = (rva) => { for (const s of pe.sections) if (rva >= s.virtualAddress && rva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize) && rva - s.virtualAddress < s.rawSize) return s.rawPointer + rva - s.virtualAddress; return -1; };
  const hexAt = (o, n) => bytesToHex(bytes.subarray(o, o + n)).replace(/(..)(?!$)/g, '$1 ').toUpperCase();
  const dbg = pe.dataDirs[6];
  if (dbg && dbg.va) {
    const base = toOff(dbg.va);
    for (let i = 0; base >= 0 && i < Math.floor(dbg.size / 28); i++) {
      const e = base + i * 28;
      if (e + 28 > bytes.length || r.u32(e + 12) !== 2) continue;
      const p = r.u32(e + 24);
      if (p + 24 <= bytes.length && r.u32(p) === 0x53445352) { out.push({ offset: p + 4, hex: hexAt(p + 4, 20), what: 'CodeView PDB GUID and age (unique per build)' }); break; }
    }
  }
  const clr = pe.dataDirs[14];
  if (clr && clr.va) {
    const c = toOff(clr.va);
    const md = c >= 0 ? toOff(r.u32(c + 8)) : -1;
    if (md >= 0 && r.u32(md) === 0x424a5342) {
      const vlen = r.u32(md + 12);
      let o = md + 16 + vlen;
      const n = r.u16(o + 2);
      o += 4;
      for (let k = 0; k < n && o + 8 < bytes.length; k++) {
        const so = r.u32(o), sz = r.u32(o + 4);
        let name = '', p = o + 8;
        while (p < bytes.length && bytes[p] && name.length < 32) name += String.fromCharCode(bytes[p++]);
        if (name === '#GUID' && sz >= 16 && md + so + 16 <= bytes.length) { out.push({ offset: md + so, hex: hexAt(md + so, 16), what: '.NET module version id (MVID, unique per build)' }); break; }
        o = (p + 4) & ~3;
      }
    }
  }
  return out;
}

// Bytes of the sample for when too few strings survive (packed, encrypted or tiny
// files): up to two 24-byte windows with many distinct byte values (not padding,
// not tables), outside the certificate table / manifest / version resource, one
// from data and one from code when both exist. Both are required by the condition.
function uniqueHexPatterns(bytes, pe, excluded) {
  const W = 24;
  const bad = (o) => excluded.some((r) => o < r[1] && o + W > r[0]);
  const diverse = (o) => { const seen = new Set(); for (let i = 0; i < W; i++) seen.add(bytes[o + i]); return seen.size; };
  const pick = (from, to) => {
    let best = null, bestD = 0;
    const mid = (from + to) >> 1;
    // walk outwards from the middle of the region, first window with 18+ distinct values wins
    for (let d = 0; d < to - from; d += 8) {
      for (const o of [mid + d, mid - d]) {
        if (o < from || o + W > to || bad(o)) continue;
        const v = diverse(o);
        if (v > bestD) { bestD = v; best = o; }
        if (v >= 18) return o;
      }
      if (d > 65536) break;
    }
    return bestD >= 14 ? best : null;
  };
  const regions = [];
  if (pe && !pe.error) {
    const dataSecs = pe.sections.filter((s) => s.rawSize >= 64 && !(s.characteristics & 0x20000000)).sort((a, b) => b.rawSize - a.rawSize);
    const codeSecs = pe.sections.filter((s) => s.rawSize >= 64 && (s.characteristics & 0x20000000)).sort((a, b) => b.rawSize - a.rawSize);
    if (dataSecs[0]) regions.push([dataSecs[0].rawPointer, Math.min(bytes.length, dataSecs[0].rawPointer + dataSecs[0].rawSize)]);
    if (codeSecs[0]) regions.push([codeSecs[0].rawPointer, Math.min(bytes.length, codeSecs[0].rawPointer + codeSecs[0].rawSize)]);
  }
  if (!regions.length) regions.push([0, bytes.length >> 1], [bytes.length >> 1, bytes.length]);
  const out = [];
  // build identifiers first: they are unique per build, so a rule on them cannot hit unrelated files
  for (const id of buildIds(bytes, pe)) if (!bad(id.offset)) out.push(id);
  if (out.length) return out;
  for (const [a, b] of regions) {
    const o = pick(a, b);
    if (o != null && !out.some((x) => Math.abs(x.offset - o) < W)) out.push({ offset: o, hex: bytesToHex(bytes.subarray(o, o + W)).replace(/(..)(?!$)/g, '$1 ').toUpperCase() });
  }
  return out;
}

/** Structured draft: { rule (text), strings, condition, selfCheck, stats, notes }. */
export function yaraGenerateData(bytes, opts = {}) {
  const rule = sanitizeIdent(opts.ruleName || 'generated_rule');
  const maxS = Math.min(200, Math.max(1, parseInt(opts.maxStrings, 10) || 20));
  const minLen = Math.max(4, parseInt(opts.minStringLen, 10) || 6);
  const wantImports = opts.includeImports === undefined || opts.includeImports === '' || opts.includeImports === true || opts.includeImports === 'true';
  const wantWide = opts.wideStrings === true || opts.wideStrings === 'true';
  const fmt = detectFormat(bytes);
  const ctx = yaraContext(bytes, fmt);
  const { candidates, stats } = yaraCandidates(bytes, ctx, minLen);
  // without the wide option, UTF-16 strings are used only when ASCII ones run out
  let pool = candidates;
  if (!wantWide) {
    const asc = candidates.filter((c) => c.encs.includes('ascii'));
    pool = asc.length >= Math.min(maxS, 2) ? asc : candidates;
  }
  const strings = pickStrings(pool, maxS);
  const notes = [];
  const generic = ctx.imphash && GENERIC_IMPHASHES[ctx.imphash];
  // YARA resolves imports by ordinal differently from pefile, so the value would not match the sample in YARA
  const ordinalImports = !!(ctx.pe && ctx.pe.imports.some((i) => i.funcs.some((f) => f.name == null)));
  const useImphash = wantImports && fmt === 'pe' && ctx.imphash && !generic && !ordinalImports;
  if (wantImports && generic) notes.push(`imphash ${ctx.imphash} not used as a condition: it is a generic value (${generic}) shared by unrelated files`);
  if (wantImports && !generic && ordinalImports && ctx.imphash) notes.push(`imphash not used as a condition: the file imports by ordinal and YARA's pe.imphash() resolves ordinals differently, so the value (${ctx.imphash}, pefile algorithm) would not match in YARA`);
  if (ctx.packed) notes.push(`the file looks packed (${ctx.packed.result}): its strings come mostly from the packer stub and compressed data; a rule for the unpacked payload is more durable`);
  let hex = [];
  if (strings.length < 3) {
    hex = uniqueHexPatterns(bytes, ctx.pe, ctx.excluded);
    if (hex.length) notes.push('fewer than two specific strings survived the boilerplate filter: the rule adds byte patterns of this sample (it matches this file and near-identical builds, e.g. other language or version builds of the same assembly)');
  }
  const conds = [];
  const magic = magicCondition(fmt, bytes, !!ctx.pe);
  if (magic) conds.push(magic);
  const bound = Math.ceil((bytes.length * 2) / 1024);
  conds.push(`filesize < ${bound}KB`);
  const ids = strings.map((s, i) => '$s' + i);
  let need = 0;
  if (ids.length) {
    need = ids.length >= 6 ? Math.ceil(ids.length / 2) : ids.length >= 3 ? 2 : ids.length;
    conds.push(need === ids.length ? (ids.length === 1 ? '$s0' : 'all of ($s*)') : `${need} of ($s*)`);
  }
  if (hex.length) conds.push(hex.length === 1 ? '$h0' : 'all of ($h*)');
  if (useImphash) conds.push(`pe.imphash() == "${ctx.imphash}"`);
  if (!ids.length && !hex.length && !useImphash) notes.push('no specific string or unique bytes: the rule only checks the file type and size and will match unrelated files');

  // self-check against the sample
  const missing = strings.filter((s) => !stringPresent(bytes, s));
  const hexOk = hex.every((h) => occurs(bytes, Uint8Array.from(h.hex.split(' '), (x) => parseInt(x, 16))));
  const selfCheck = { stringsPresent: strings.length - missing.length, strings: strings.length, need, filesizeOk: bytes.length < bound * 1024, magicOk: !!magic || fmt === 'unknown', ok: missing.length === 0 && bytes.length < bound * 1024 && hexOk };

  const L = [];
  if (useImphash) { L.push('// Requires the YARA "pe" module for pe.imphash().'); L.push('import "pe"'); L.push(''); }
  L.push('// Draft generated by Baysec Cipher - review and test against clean files before use.');
  L.push(`// Strings: ${strings.length} selected from ${candidates.length} candidates; ${stats.stoplisted} dropped as library / runtime boilerplate (stoplist), ${stats.boilerplate} by pattern, ${stats.excludedRegion} inside the certificate table / manifest / version resource, ${stats.excludedImport} import names, ${stats.noise} random-looking runs.`);
  for (const n of notes) L.push('// Note: ' + n + '.');
  L.push(`// Self-check: ${selfCheck.stringsPresent}/${selfCheck.strings} strings occur in the sample with the declared encoding${need ? ', ' + need + ' required' : ''}; file size ${bytes.length} bytes < ${bound}KB${selfCheck.ok ? ': the condition is true for the sample.' : ': CHECK FAILED.'}`);
  L.push('rule ' + rule + ' {');
  L.push('    meta:');
  L.push('        description = "Auto-generated draft rule - review before use"');
  L.push('        author = "Baysec Cipher"');
  L.push('        date = "' + new Date().toISOString().slice(0, 10) + '"');
  L.push('        md5 = "' + md5Hex(bytes) + '"');
  L.push('        sha256 = "' + sha256Hex(bytes) + '"');
  if (ctx.imphash) L.push('        imphash = "' + ctx.imphash + '"' + (generic ? '  // generic, not used in the condition' : ''));
  if (strings.length || hex.length) {
    L.push('    strings:');
    strings.forEach((s, i) => {
      const mods = s.encs.length > 1 ? 'ascii wide' : s.encs[0];
      L.push(`        $s${i} = "${escapeYaraText(s.text)}" ${mods}  // ${s.category}, offset 0x${s.offset.toString(16)}${s.truncatedFrom ? ', first ' + s.text.length + ' of ' + s.truncatedFrom + ' characters' : ''}`);
    });
    hex.forEach((h, i) => L.push(`        $h${i} = { ${h.hex} }  // ${h.what || 'bytes'} at offset 0x${h.offset.toString(16)}`));
  }
  L.push('    condition:');
  L.push('        ' + conds.join(' and '));
  L.push('}');
  return { rule: L.join('\n'), strings, conditions: conds, selfCheck, stats, notes, imphash: ctx.imphash, imphashUsed: !!useImphash };
}

export function yaraGenerate(input, ruleName, maxStrings, minStringLen, includeImports, wideStrings) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  try {
    return yaraGenerateData(bytes, { ruleName, maxStrings, minStringLen, includeImports, wideStrings }).rule;
  } catch (e) {
    return 'Error: YARA draft failed: ' + e.message;
  }
}

// Exposed for the stoplist build script and tests (not an op).
export function __yaraContextForTests(bytes) { return yaraContext(bytes, detectFormat(bytes)); }
