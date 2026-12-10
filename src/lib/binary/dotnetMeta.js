/**
 * .NET (ECMA-335 / CLI) metadata parser for PE files (browser-safe, pure JS).
 *
 * parseDotnet(bytes) -> plain object, never throws. Malformed input yields a
 * partial result with a `warnings` list.
 *   - IMAGE_COR20_HEADER (data directory 14) with decoded flags,
 *   - metadata root and stream headers (#~ / #-, #Strings, #US, #GUID, #Blob),
 *   - the complete ECMA-335 table schema (tables 0x00 - 0x2C) so every row size
 *     (coded-index and heap-index widths) is computed and the table stream can
 *     be stepped through exactly; row counts for every present table,
 *   - decoded Module, Assembly, AssemblyRef, TypeRef, TypeDef, MethodDef,
 *     MemberRef, ModuleRef, ImplMap (P/Invoke), ManifestResource, ExportedType,
 *     File, CustomAttribute (with simple constructor arguments),
 *   - #US user strings, managed resources (size, entropy, magic sniff and the
 *     entry list of embedded .resources files),
 *   - heuristics: obfuscator / protector markers, short / unprintable name
 *     ratios, injection-style P/Invoke, single-file bundle marker.
 *
 * Reports: dotnetMetadata, dotnetPinvoke, dotnetUserStrings, dotnetResources.
 */

import { sha1 } from '@noble/hashes/legacy.js';
import { toBytes, bytesToHex, entropy, Reader } from './binUtils.js';
import { parsePE } from './peParser.js';

// ---------------------------------------------------------------------------
// ECMA-335 schema
// ---------------------------------------------------------------------------
export const TABLE_NAMES = {
  0x00: 'Module', 0x01: 'TypeRef', 0x02: 'TypeDef', 0x03: 'FieldPtr', 0x04: 'Field',
  0x05: 'MethodPtr', 0x06: 'MethodDef', 0x07: 'ParamPtr', 0x08: 'Param', 0x09: 'InterfaceImpl',
  0x0A: 'MemberRef', 0x0B: 'Constant', 0x0C: 'CustomAttribute', 0x0D: 'FieldMarshal',
  0x0E: 'DeclSecurity', 0x0F: 'ClassLayout', 0x10: 'FieldLayout', 0x11: 'StandAloneSig',
  0x12: 'EventMap', 0x13: 'EventPtr', 0x14: 'Event', 0x15: 'PropertyMap', 0x16: 'PropertyPtr',
  0x17: 'Property', 0x18: 'MethodSemantics', 0x19: 'MethodImpl', 0x1A: 'ModuleRef',
  0x1B: 'TypeSpec', 0x1C: 'ImplMap', 0x1D: 'FieldRVA', 0x1E: 'EncLog', 0x1F: 'EncMap',
  0x20: 'Assembly', 0x21: 'AssemblyProcessor', 0x22: 'AssemblyOS', 0x23: 'AssemblyRef',
  0x24: 'AssemblyRefProcessor', 0x25: 'AssemblyRefOS', 0x26: 'File', 0x27: 'ExportedType',
  0x28: 'ManifestResource', 0x29: 'NestedClass', 0x2A: 'GenericParam', 0x2B: 'MethodSpec',
  0x2C: 'GenericParamConstraint'
};
const T = {};
for (const [id, n] of Object.entries(TABLE_NAMES)) T[n] = Number(id);

// Coded index definitions: tag bits + table list (null = unused tag value).
const CODED = {
  TypeDefOrRef: [2, [T.TypeDef, T.TypeRef, T.TypeSpec]],
  HasConstant: [2, [T.Field, T.Param, T.Property]],
  HasCustomAttribute: [5, [T.MethodDef, T.Field, T.TypeRef, T.TypeDef, T.Param, T.InterfaceImpl, T.MemberRef,
    T.Module, T.DeclSecurity, T.Property, T.Event, T.StandAloneSig, T.ModuleRef, T.TypeSpec, T.Assembly,
    T.AssemblyRef, T.File, T.ExportedType, T.ManifestResource, T.GenericParam, T.GenericParamConstraint, T.MethodSpec]],
  HasFieldMarshal: [1, [T.Field, T.Param]],
  HasDeclSecurity: [2, [T.TypeDef, T.MethodDef, T.Assembly]],
  MemberRefParent: [3, [T.TypeDef, T.TypeRef, T.ModuleRef, T.MethodDef, T.TypeSpec]],
  HasSemantics: [1, [T.Event, T.Property]],
  MethodDefOrRef: [1, [T.MethodDef, T.MemberRef]],
  MemberForwarded: [1, [T.Field, T.MethodDef]],
  Implementation: [2, [T.File, T.AssemblyRef, T.ExportedType]],
  CustomAttributeType: [3, [null, null, T.MethodDef, T.MemberRef, null]],
  ResolutionScope: [2, [T.Module, T.ModuleRef, T.AssemblyRef, T.TypeRef]],
  TypeOrMethodDef: [1, [T.TypeDef, T.MethodDef]]
};

// Column types: 2/4 = fixed u16/u32 (1 = u8 pair handled as 2), 'S' string, 'G' guid,
// 'B' blob, 'T:<table>' simple index, 'C:<coded>' coded index.
const SCHEMA = {
  [T.Module]: [['Generation', 2], ['Name', 'S'], ['Mvid', 'G'], ['EncId', 'G'], ['EncBaseId', 'G']],
  [T.TypeRef]: [['ResolutionScope', 'C:ResolutionScope'], ['TypeName', 'S'], ['TypeNamespace', 'S']],
  [T.TypeDef]: [['Flags', 4], ['TypeName', 'S'], ['TypeNamespace', 'S'], ['Extends', 'C:TypeDefOrRef'], ['FieldList', 'T:Field'], ['MethodList', 'T:MethodDef']],
  [T.FieldPtr]: [['Field', 'T:Field']],
  [T.Field]: [['Flags', 2], ['Name', 'S'], ['Signature', 'B']],
  [T.MethodPtr]: [['Method', 'T:MethodDef']],
  [T.MethodDef]: [['RVA', 4], ['ImplFlags', 2], ['Flags', 2], ['Name', 'S'], ['Signature', 'B'], ['ParamList', 'T:Param']],
  [T.ParamPtr]: [['Param', 'T:Param']],
  [T.Param]: [['Flags', 2], ['Sequence', 2], ['Name', 'S']],
  [T.InterfaceImpl]: [['Class', 'T:TypeDef'], ['Interface', 'C:TypeDefOrRef']],
  [T.MemberRef]: [['Class', 'C:MemberRefParent'], ['Name', 'S'], ['Signature', 'B']],
  [T.Constant]: [['Type', 2], ['Parent', 'C:HasConstant'], ['Value', 'B']],
  [T.CustomAttribute]: [['Parent', 'C:HasCustomAttribute'], ['Type', 'C:CustomAttributeType'], ['Value', 'B']],
  [T.FieldMarshal]: [['Parent', 'C:HasFieldMarshal'], ['NativeType', 'B']],
  [T.DeclSecurity]: [['Action', 2], ['Parent', 'C:HasDeclSecurity'], ['PermissionSet', 'B']],
  [T.ClassLayout]: [['PackingSize', 2], ['ClassSize', 4], ['Parent', 'T:TypeDef']],
  [T.FieldLayout]: [['Offset', 4], ['Field', 'T:Field']],
  [T.StandAloneSig]: [['Signature', 'B']],
  [T.EventMap]: [['Parent', 'T:TypeDef'], ['EventList', 'T:Event']],
  [T.EventPtr]: [['Event', 'T:Event']],
  [T.Event]: [['EventFlags', 2], ['Name', 'S'], ['EventType', 'C:TypeDefOrRef']],
  [T.PropertyMap]: [['Parent', 'T:TypeDef'], ['PropertyList', 'T:Property']],
  [T.PropertyPtr]: [['Property', 'T:Property']],
  [T.Property]: [['Flags', 2], ['Name', 'S'], ['Type', 'B']],
  [T.MethodSemantics]: [['Semantics', 2], ['Method', 'T:MethodDef'], ['Association', 'C:HasSemantics']],
  [T.MethodImpl]: [['Class', 'T:TypeDef'], ['MethodBody', 'C:MethodDefOrRef'], ['MethodDeclaration', 'C:MethodDefOrRef']],
  [T.ModuleRef]: [['Name', 'S']],
  [T.TypeSpec]: [['Signature', 'B']],
  [T.ImplMap]: [['MappingFlags', 2], ['MemberForwarded', 'C:MemberForwarded'], ['ImportName', 'S'], ['ImportScope', 'T:ModuleRef']],
  [T.FieldRVA]: [['RVA', 4], ['Field', 'T:Field']],
  [T.EncLog]: [['Token', 4], ['FuncCode', 4]],
  [T.EncMap]: [['Token', 4]],
  [T.Assembly]: [['HashAlgId', 4], ['MajorVersion', 2], ['MinorVersion', 2], ['BuildNumber', 2], ['RevisionNumber', 2], ['Flags', 4], ['PublicKey', 'B'], ['Name', 'S'], ['Culture', 'S']],
  [T.AssemblyProcessor]: [['Processor', 4]],
  [T.AssemblyOS]: [['OSPlatformID', 4], ['OSMajorVersion', 4], ['OSMinorVersion', 4]],
  [T.AssemblyRef]: [['MajorVersion', 2], ['MinorVersion', 2], ['BuildNumber', 2], ['RevisionNumber', 2], ['Flags', 4], ['PublicKeyOrToken', 'B'], ['Name', 'S'], ['Culture', 'S'], ['HashValue', 'B']],
  [T.AssemblyRefProcessor]: [['Processor', 4], ['AssemblyRef', 'T:AssemblyRef']],
  [T.AssemblyRefOS]: [['OSPlatformId', 4], ['OSMajorVersion', 4], ['OSMinorVersion', 4], ['AssemblyRef', 'T:AssemblyRef']],
  [T.File]: [['Flags', 4], ['Name', 'S'], ['HashValue', 'B']],
  [T.ExportedType]: [['Flags', 4], ['TypeDefId', 4], ['TypeName', 'S'], ['TypeNamespace', 'S'], ['Implementation', 'C:Implementation']],
  [T.ManifestResource]: [['Offset', 4], ['Flags', 4], ['Name', 'S'], ['Implementation', 'C:Implementation']],
  [T.NestedClass]: [['NestedClass', 'T:TypeDef'], ['EnclosingClass', 'T:TypeDef']],
  [T.GenericParam]: [['Number', 2], ['Flags', 2], ['Owner', 'C:TypeOrMethodDef'], ['Name', 'S']],
  [T.MethodSpec]: [['Method', 'C:MethodDefOrRef'], ['Instantiation', 'B']],
  [T.GenericParamConstraint]: [['Owner', 'T:GenericParam'], ['Constraint', 'C:TypeDefOrRef']]
};

const COR_FLAGS = {
  0x00000001: 'ILONLY', 0x00000002: '32BITREQUIRED', 0x00000004: 'IL_LIBRARY',
  0x00000008: 'STRONGNAMESIGNED', 0x00000010: 'NATIVE_ENTRYPOINT', 0x00010000: 'TRACKDEBUGDATA',
  0x00020000: '32BITPREFERRED'
};
const HASH_ALGS = { 0: 'None', 0x8003: 'MD5', 0x8004: 'SHA1', 0x800C: 'SHA256', 0x800D: 'SHA384', 0x800E: 'SHA512' };
const TYPE_VIS = ['NotPublic', 'Public', 'NestedPublic', 'NestedPrivate', 'NestedFamily', 'NestedAssembly', 'NestedFamANDAssem', 'NestedFamORAssem'];
const METHOD_ACCESS = ['CompilerControlled', 'Private', 'FamANDAssem', 'Assembly', 'Family', 'FamORAssem', 'Public', '(invalid)'];
const CODE_TYPES = ['IL', 'Native', 'OPTIL', 'Runtime'];

function decodeTypeFlags(f) {
  const out = [TYPE_VIS[f & 7]];
  const layout = (f >> 3) & 3;
  if (layout === 1) out.push('SequentialLayout'); else if (layout === 2) out.push('ExplicitLayout');
  if (f & 0x20) out.push('Interface');
  if (f & 0x80) out.push('Abstract');
  if (f & 0x100) out.push('Sealed');
  if (f & 0x400) out.push('SpecialName');
  if (f & 0x800) out.push('RTSpecialName');
  if (f & 0x1000) out.push('Import');
  if (f & 0x2000) out.push('Serializable');
  if (f & 0x4000) out.push('WindowsRuntime');
  const fmt = (f >> 16) & 3;
  if (fmt === 1) out.push('UnicodeClass'); else if (fmt === 2) out.push('AutoClass');
  if (f & 0x40000) out.push('HasSecurity');
  if (f & 0x100000) out.push('BeforeFieldInit');
  return out;
}

function decodeMethodFlags(f) {
  const out = [METHOD_ACCESS[f & 7]];
  if (f & 0x10) out.push('Static');
  if (f & 0x20) out.push('Final');
  if (f & 0x40) out.push('Virtual');
  if (f & 0x80) out.push('HideBySig');
  if (f & 0x100) out.push('NewSlot');
  if (f & 0x200) out.push('Strict');
  if (f & 0x400) out.push('Abstract');
  if (f & 0x800) out.push('SpecialName');
  if (f & 0x1000) out.push('RTSpecialName');
  if (f & 0x2000) out.push('PInvokeImpl');
  if (f & 0x4000) out.push('HasSecurity');
  if (f & 0x8000) out.push('RequireSecObject');
  if (f & 0x0008) out.push('UnmanagedExport');
  return out;
}

function decodeImplFlags(f) {
  const out = [CODE_TYPES[f & 3]];
  if (f & 0x4) out.push('Unmanaged');
  if (f & 0x10) out.push('ForwardRef');
  if (f & 0x80) out.push('PreserveSig');
  if (f & 0x1000) out.push('InternalCall');
  if (f & 0x20) out.push('Synchronized');
  if (f & 0x8) out.push('NoInlining');
  if (f & 0x100) out.push('AggressiveInlining');
  if (f & 0x40) out.push('NoOptimization');
  return out;
}

function decodeImplMapFlags(f) {
  const out = [];
  if (f & 1) out.push('NoMangle');
  out.push(['CharSetNotSpec', 'CharSetAnsi', 'CharSetUnicode', 'CharSetAuto'][(f >> 1) & 3]);
  if (f & 0x40) out.push('SupportsLastError');
  const cc = (f >> 8) & 7;
  const ccn = { 1: 'Winapi', 2: 'Cdecl', 3: 'Stdcall', 4: 'Thiscall', 5: 'Fastcall' }[cc];
  if (ccn) out.push(ccn);
  if ((f & 0x30) === 0x10) out.push('BestFitEnabled'); else if ((f & 0x30) === 0x20) out.push('BestFitDisabled');
  return out;
}

function decodeAssemblyFlags(f) {
  const out = [];
  if (f & 0x1) out.push('PublicKey');
  if (f & 0x100) out.push('Retargetable');
  if ((f & 0xE00) === 0x200) out.push('ContentType=WindowsRuntime');
  if (f & 0x4000) out.push('DisableJITcompileOptimizer');
  if (f & 0x8000) out.push('EnableJITcompileTracking');
  const arch = (f >> 4) & 7;
  const an = { 1: 'MSIL', 2: 'x86', 3: 'IA64', 4: 'AMD64', 5: 'ARM', 6: 'ARM64' }[arch];
  if (an) out.push('Architecture=' + an);
  return out;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
function makeRva(sections, len) {
  return (rva) => {
    for (const s of sections) {
      const vs = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + vs) {
        const delta = rva - s.virtualAddress;
        if (delta >= s.rawSize) return -1; // in virtual-only tail
        const off = s.rawPointer + delta;
        return off < len ? off : -1;
      }
    }
    return -1;
  };
}

/** ECMA-335 II.23.2 compressed unsigned integer -> { value, size } or null */
function readCompressed(b, off, end) {
  if (off >= end) return null;
  const x = b[off];
  if ((x & 0x80) === 0) return { value: x, size: 1 };
  if ((x & 0xC0) === 0x80) { if (off + 2 > end) return null; return { value: ((x & 0x3F) << 8) | b[off + 1], size: 2 }; }
  if ((x & 0xE0) === 0xC0) { if (off + 4 > end) return null; return { value: (((x & 0x1F) << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0, size: 4 }; }
  return null;
}

function utf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); } catch { let s = ''; for (const c of bytes) s += String.fromCharCode(c); return s; }
}

function guidStr(b, o) {
  const h = (i) => b[o + i].toString(16).padStart(2, '0');
  return h(3) + h(2) + h(1) + h(0) + '-' + h(5) + h(4) + '-' + h(7) + h(6) + '-' + h(8) + h(9) + '-' + h(10) + h(11) + h(12) + h(13) + h(14) + h(15);
}

function tokenOfKey(pk) {
  if (!pk || !pk.length) return null;
  const h = sha1(pk);
  const t = h.subarray(h.length - 8);
  return bytesToHex(Uint8Array.from(t).reverse());
}

function printableName(s) {
  if (!s) return '(empty)';
  let out = '';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0) || (c >= 0x200b && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) || c === 0xfeff || (c >= 0xe000 && c <= 0xf8ff)) {
      out += '\\u' + c.toString(16).padStart(4, '0');
    } else out += ch;
  }
  return out;
}

function isOddName(s) {
  if (!s) return true;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0) || (c >= 0x200b && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) || c === 0xfeff || (c >= 0xe000 && c <= 0xf8ff)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// resource sniffing
// ---------------------------------------------------------------------------
function startsWith(b, sig, off = 0) {
  if (b.length < off + sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (b[off + i] !== sig[i]) return false;
  return true;
}

export function sniffMagic(b) {
  if (!b || b.length === 0) return 'empty';
  if (startsWith(b, [0xCE, 0xCA, 0xEF, 0xBE])) return '.NET resource set (.resources)';
  if (startsWith(b, [0x4D, 0x5A])) {
    try {
      const pe = parsePE(b);
      if (!pe.error) return 'embedded PE (' + (pe.isDotNet ? '.NET assembly' : 'native') + ', ' + pe.format + ')';
    } catch { /* fall through */ }
    return 'MZ header (possible embedded executable)';
  }
  if (startsWith(b, [0x1F, 0x8B])) return 'gzip compressed data';
  if (b.length > 1 && b[0] === 0x78 && [0x01, 0x5E, 0x9C, 0xDA].includes(b[1])) return 'zlib compressed data';
  if (startsWith(b, [0x50, 0x4B, 0x03, 0x04])) return 'ZIP archive';
  if (startsWith(b, [0x42, 0x5A, 0x68])) return 'bzip2 compressed data';
  if (startsWith(b, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])) return 'xz compressed data';
  if (startsWith(b, [0x28, 0xB5, 0x2F, 0xFD])) return 'Zstandard compressed data';
  if (startsWith(b, [0x5D, 0x00, 0x00])) return 'LZMA compressed data (raw header)';
  if (startsWith(b, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return '7-Zip archive';
  if (startsWith(b, [0x52, 0x61, 0x72, 0x21])) return 'RAR archive';
  if (startsWith(b, [0x89, 0x50, 0x4E, 0x47])) return 'PNG image';
  if (startsWith(b, [0xFF, 0xD8, 0xFF])) return 'JPEG image';
  if (startsWith(b, [0x47, 0x49, 0x46, 0x38])) return 'GIF image';
  if (startsWith(b, [0x42, 0x4D])) return 'BMP image';
  if (startsWith(b, [0x00, 0x00, 0x01, 0x00])) return 'ICO icon';
  if (startsWith(b, [0x7F, 0x45, 0x4C, 0x46])) return 'ELF executable';
  if (startsWith(b, [0x25, 0x50, 0x44, 0x46])) return 'PDF document';
  if (startsWith(b, [0xD0, 0xCF, 0x11, 0xE0])) return 'OLE compound document';
  if (startsWith(b, [0x42, 0x53, 0x4A, 0x42])) return 'CLI metadata root (BSJB)';
  if (startsWith(b, [0xEF, 0xBB, 0xBF]) || startsWith(b, [0x3C, 0x3F, 0x78, 0x6D, 0x6C])) return 'text / XML';
  let printable = 0;
  const n = Math.min(b.length, 512);
  for (let i = 0; i < n; i++) { const c = b[i]; if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) printable++; }
  if (printable / n > 0.95) return 'text';
  const e = entropy(b);
  if (e > 7.5 && b.length >= 256) return 'high-entropy data (encrypted or compressed)';
  return 'unknown';
}

const RES_TYPE_CODES = {
  0: 'Null', 1: 'String', 2: 'Boolean', 3: 'Char', 4: 'Byte', 5: 'SByte', 6: 'Int16', 7: 'UInt16',
  8: 'Int32', 9: 'UInt32', 0x0A: 'Int64', 0x0B: 'UInt64', 0x0C: 'Single', 0x0D: 'Double', 0x0E: 'Decimal',
  0x0F: 'DateTime', 0x10: 'TimeSpan', 0x20: 'ByteArray', 0x21: 'Stream'
};

function read7bit(b, off, end) {
  let v = 0, shift = 0, i = off;
  for (let n = 0; n < 5; n++) {
    if (i >= end) return null;
    const x = b[i++];
    v |= (x & 0x7f) << shift;
    if (!(x & 0x80)) return { value: v >>> 0, size: i - off };
    shift += 7;
  }
  return null;
}

/** Parse the entry list of a binary .resources (ResourceManager) stream. */
export function parseResourceSet(b) {
  const out = { entries: [], types: [], warnings: [] };
  const end = b.length;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u32 = (o) => (o >= 0 && o + 4 <= end ? dv.getUint32(o, true) : null);
  if (u32(0) !== 0xBEEFCACE) { out.warnings.push('Not a .resources stream.'); return out; }
  const skip = u32(8);
  let p = 12 + (skip || 0);
  out.version = u32(p); p += 4;
  const num = u32(p); p += 4;
  const numTypes = u32(p); p += 4;
  if (num == null || numTypes == null || num > 1000000 || numTypes > 100000) { out.warnings.push('Implausible resource / type count.'); return out; }
  for (let i = 0; i < numTypes; i++) {
    const l = read7bit(b, p, end);
    if (!l || p + l.size + l.value > end) { out.warnings.push('Truncated type table.'); return out; }
    out.types.push(utf8(b.subarray(p + l.size, p + l.size + l.value)));
    p += l.size + l.value;
  }
  while (p % 8 !== 0 && p < end) p++; // "PAD" alignment
  p += num * 4; // name hashes
  const posBase = p;
  p += num * 4; // name positions
  const dataSection = u32(p); p += 4;
  const namesStart = p;
  if (dataSection == null || namesStart > end) { out.warnings.push('Truncated resource header.'); return out; }
  const items = [];
  for (let i = 0; i < num; i++) {
    const np = u32(posBase + i * 4);
    if (np == null) { out.warnings.push('Truncated name positions.'); break; }
    let q = namesStart + np;
    const l = read7bit(b, q, end);
    if (!l || q + l.size + l.value + 4 > end) { out.warnings.push('Resource name ' + i + ' out of range.'); continue; }
    let name = '';
    for (let k = 0; k + 1 < l.value; k += 2) name += String.fromCharCode(b[q + l.size + k] | (b[q + l.size + k + 1] << 8));
    q += l.size + l.value;
    const dataOff = u32(q);
    items.push({ name, dataOff });
  }
  for (const it of items) {
    let q = dataSection + it.dataOff;
    const e = { name: it.name, type: '?', size: null };
    const tc = read7bit(b, q, end);
    if (!tc) { e.type = '(data out of range)'; out.entries.push(e); continue; }
    q += tc.size;
    if (out.version === 1) {
      e.type = out.types[tc.value] !== undefined ? out.types[tc.value] : 'type #' + tc.value;
    } else if (tc.value >= 0x40) {
      e.type = out.types[tc.value - 0x40] !== undefined ? out.types[tc.value - 0x40] : 'user type #' + (tc.value - 0x40);
    } else {
      e.type = RES_TYPE_CODES[tc.value] || ('type code ' + tc.value);
      if (tc.value === 1) {
        const l = read7bit(b, q, end);
        if (l && q + l.size + l.value <= end) { e.size = l.value; e.value = utf8(b.subarray(q + l.size, q + l.size + l.value)); }
      } else if (tc.value === 0x20 || tc.value === 0x21) {
        const n = u32(q);
        if (n != null && q + 4 + n <= end) {
          e.size = n;
          const data = b.subarray(q + 4, q + 4 + n);
          e.entropy = entropy(data);
          e.magic = sniffMagic(data);
        }
      }
    }
    out.entries.push(e);
  }
  return out;
}

// ---------------------------------------------------------------------------
// single-file bundle (apphost) marker
// ---------------------------------------------------------------------------
const BUNDLE_SIG = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
  0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];
const BUNDLE_TYPES = ['Unknown', 'Assembly', 'NativeBinary', 'DepsJson', 'RuntimeConfigJson', 'Symbols'];

export function findBundle(bytes) {
  const n = bytes.length;
  for (let i = 8; i + 32 <= n; i++) {
    if (bytes[i] !== 0x8b || bytes[i + 1] !== 0x12) continue;
    let ok = true;
    for (let k = 2; k < 32; k++) if (bytes[i + k] !== BUNDLE_SIG[k]) { ok = false; break; }
    if (!ok) continue;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const lo = dv.getUint32(i - 8, true), hi = dv.getUint32(i - 4, true);
    const headerOffset = hi * 4294967296 + lo;
    const res = { signatureOffset: i, headerOffset, isBundle: headerOffset !== 0, files: [], warnings: [] };
    if (!res.isBundle) return res;
    if (headerOffset + 12 > n) { res.warnings.push('Bundle header offset beyond the end of the file.'); return res; }
    let p = headerOffset;
    const i64 = () => { if (p + 8 > n) throw new Error('truncated'); const v = dv.getUint32(p, true) + dv.getUint32(p + 4, true) * 4294967296; p += 8; return v; };
    const str = () => { const l = read7bit(bytes, p, n); if (!l || p + l.size + l.value > n) throw new Error('truncated'); const s = utf8(bytes.subarray(p + l.size, p + l.size + l.value)); p += l.size + l.value; return s; };
    try {
      res.majorVersion = dv.getUint32(p, true); res.minorVersion = dv.getUint32(p + 4, true);
      const count = dv.getInt32(p + 8, true); p += 12;
      res.fileCount = count;
      res.bundleId = str();
      if (res.majorVersion >= 2) {
        res.depsJson = { offset: i64(), size: i64() };
        res.runtimeConfigJson = { offset: i64(), size: i64() };
        res.flags = i64();
      }
      if (count < 0 || count > 100000) { res.warnings.push('Implausible bundle file count ' + count + '.'); return res; }
      for (let k = 0; k < count; k++) {
        const f = { offset: i64(), size: i64() };
        if (res.majorVersion >= 6) f.compressedSize = i64();
        if (p >= n) throw new Error('truncated');
        f.type = BUNDLE_TYPES[bytes[p]] || ('type ' + bytes[p]); p++;
        f.path = str();
        res.files.push(f);
      }
    } catch { res.warnings.push('Bundle manifest truncated after ' + res.files.length + ' file entries.'); }
    return res;
  }
  return null;
}

// ---------------------------------------------------------------------------
// obfuscator markers and suspicious P/Invoke
// ---------------------------------------------------------------------------
const OBF_MARKERS = [
  { re: /^ConfusedByAttribute$/, name: 'ConfuserEx (or a fork)' },
  { re: /^DotfuscatorAttribute$/, name: 'Dotfuscator' },
  { re: /^SmartAssembly\.Attributes\.PoweredByAttribute$/, name: 'SmartAssembly' },
  { re: /^SmartAssembly\./, name: 'SmartAssembly (namespace)' },
  { re: /^ObfuscatedByGoliath$/, name: 'Goliath .NET' },
  { re: /^(BabelAttribute|BabelObfuscatorAttribute)$/, name: 'Babel .NET' },
  { re: /^Xenocode\.Client\.Attributes\.AssemblyAttributes\.ProcessedByXenocode$/, name: 'Xenocode' },
  { re: /^YanoAttribute$/, name: 'Yano' },
  { re: /^CryptoObfuscator\.ProtectedWithCryptoObfuscatorAttribute$/, name: 'Crypto Obfuscator' },
  { re: /^SecureTeam\.Attributes\.ObfuscatedByAgileDotNetAttribute$/, name: 'Agile.NET' },
  { re: /^SecureTeam\.Attributes\.ObfuscatedByCliSecureAttribute$/, name: 'CliSecure' },
  { re: /^NineRays\.Obfuscator\./, name: 'Spices.Net' },
  { re: /^(DotNetPatcherObfuscatorAttribute|DotNetPatcherPackerAttribute)$/, name: 'DotNetPatcher' },
  { re: /^ZYXDNGuarder$/, name: 'DNGuard' },
  { re: /^(System\.Reflection\.)?ObfuscateAssemblyAttribute$/, name: 'obfuscation directive (ObfuscateAssemblyAttribute)' },
  { re: /^(System\.Reflection\.)?ObfuscationAttribute$/, name: 'obfuscation directive (ObfuscationAttribute)' },
  { re: /^Costura\.AssemblyLoader$/, name: 'embedded-assembly loader (Costura)' }
];

const INJECTION_APIS = new Set([
  'virtualalloc', 'virtualallocex', 'virtualallocexnuma', 'virtualprotect', 'virtualprotectex', 'writeprocessmemory',
  'readprocessmemory', 'createremotethread', 'createremotethreadex', 'ntcreatethreadex', 'rtlcreateuserthread',
  'openprocess', 'openthread', 'queueuserapc', 'ntqueueapcthread', 'setthreadcontext', 'getthreadcontext',
  'wow64setthreadcontext', 'wow64getthreadcontext', 'resumethread', 'suspendthread', 'ntresumethread',
  'ntunmapviewofsection', 'zwunmapviewofsection', 'ntmapviewofsection', 'zwmapviewofsection', 'ntcreatesection',
  'ntwritevirtualmemory', 'ntallocatevirtualmemory', 'ntprotectvirtualmemory', 'loadlibrarya', 'loadlibraryw',
  'loadlibraryexa', 'loadlibraryexw', 'getprocaddress', 'createprocessa', 'createprocessw', 'createprocessasusera',
  'createprocessasuserw', 'setwindowshookexa', 'setwindowshookexw', 'createthread', 'ntsetinformationprocess',
  'ntqueryinformationprocess', 'isdebuggerpresent', 'checkremotedebuggerpresent', 'minidumpwritedump',
  'adjusttokenprivileges', 'openprocesstoken', 'duplicatetokenex', 'impersonateloggedonuser', 'rtlmovememory',
  'ntsetcontextthread', 'ntgetcontextthread', 'enumprocessmodules', 'createtoolhelp32snapshot', 'process32first',
  'process32next', 'getasynckeystate', 'setwindowshookex', 'amsiscanbuffer', 'etweventwrite'
]);

// ---------------------------------------------------------------------------
// main parser
// ---------------------------------------------------------------------------
export function parseDotnet(bytes) {
  const res = { isDotNet: false, warnings: [], findings: [] };
  try {
    return parseInner(bytes, res);
  } catch (e) {
    res.warnings.push('Internal parser error: ' + (e && e.message ? e.message : String(e)));
    return res;
  }
}

function parseInner(bytes, res) {
  if (!bytes || !bytes.length) { res.error = 'No input bytes.'; return res; }
  const bundle = findBundle(bytes);
  if (bundle) res.bundle = bundle;
  const pe = parsePE(bytes);
  if (pe.error) { res.error = pe.error; addBundleFinding(res); return res; }
  const rva = makeRva(pe.sections, bytes.length);
  const r = new Reader(bytes, true);
  const clrDir = pe.dataDirs[14];
  if (!clrDir || !clrDir.va) {
    res.error = 'Not a .NET assembly: the CLR runtime header (data directory 14) is empty.';
    addBundleFinding(res);
    return res;
  }
  const ch = rva(clrDir.va);
  if (ch < 0 || ch + 72 > bytes.length) { res.error = 'CLR header RVA 0x' + clrDir.va.toString(16) + ' is not mapped to file data.'; return res; }
  res.isDotNet = true;
  const dir = (o) => ({ rva: r.u32(ch + o), size: r.u32(ch + o + 4) });
  const clr = {
    offset: ch, cb: r.u32(ch), runtimeVersion: r.u16(ch + 4) + '.' + r.u16(ch + 6),
    metadata: dir(8), flags: r.u32(ch + 16), entryPointToken: r.u32(ch + 20),
    resources: dir(24), strongNameSignature: dir(32), codeManagerTable: dir(40),
    vtableFixups: dir(48), exportAddressTableJumps: dir(56), managedNativeHeader: dir(64)
  };
  clr.flagNames = Object.keys(COR_FLAGS).filter(b => clr.flags & Number(b)).map(b => COR_FLAGS[b]);
  if (clr.cb !== 72) res.warnings.push('CLR header cb is ' + clr.cb + ' (expected 72).');
  res.clrHeader = clr;
  if (clr.flags & 0x10) clr.entryPoint = { kind: 'native', rva: clr.entryPointToken };

  // ---- metadata root ----
  const mdOff = rva(clr.metadata.rva);
  if (mdOff < 0 || r.u32(mdOff) !== 0x424A5342) { res.error = 'Metadata root (BSJB) not found at RVA 0x' + clr.metadata.rva.toString(16) + '.'; return res; }
  const mdEnd = Math.min(bytes.length, mdOff + clr.metadata.size);
  const verLen = r.u32(mdOff + 12);
  if (verLen > 255 || mdOff + 16 + verLen > mdEnd) { res.warnings.push('Metadata version string length ' + verLen + ' is invalid.'); }
  const vl = Math.min(verLen, 255);
  const md = {
    offset: mdOff, size: clr.metadata.size, majorVersion: r.u16(mdOff + 4), minorVersion: r.u16(mdOff + 6),
    version: r.cstr(mdOff + 16, vl), streams: []
  };
  let p = mdOff + 16 + ((vl + 3) & ~3);
  md.flags = r.u16(p);
  const nStreams = r.u16(p + 2);
  p += 4;
  const streams = {};
  for (let i = 0; i < nStreams && i < 64; i++) {
    if (p + 8 > mdEnd) { res.warnings.push('Stream header table truncated.'); break; }
    const off = r.u32(p), size = r.u32(p + 4);
    const name = r.cstr(p + 8, 32);
    p += 8 + ((name.length + 4) & ~3);
    const fo = mdOff + off;
    const st = { name, offset: off, size, fileOffset: fo };
    if (fo + size > bytes.length || fo < 0) { st.truncated = true; res.warnings.push('Stream ' + name + ' extends beyond the end of the file.'); }
    md.streams.push(st);
    if (!streams[name]) streams[name] = { start: fo, end: Math.min(bytes.length, fo + size) };
    else res.warnings.push('Duplicate stream ' + name + ' (the first one is used).');
  }
  res.metadata = md;

  const SH = streams['#Strings'], GH = streams['#GUID'], BH = streams['#Blob'], UH = streams['#US'];
  const str = (idx) => {
    if (!SH || idx === 0) return '';
    let a = SH.start + idx;
    if (a >= SH.end) return '';
    let e = a;
    while (e < SH.end && bytes[e] !== 0) e++;
    return utf8(bytes.subarray(a, e));
  };
  const guid = (idx) => {
    if (!GH || idx === 0) return null;
    const a = GH.start + (idx - 1) * 16;
    if (a + 16 > GH.end) return null;
    return guidStr(bytes, a);
  };
  const blob = (idx) => {
    if (!BH || idx === 0) return new Uint8Array(0);
    const a = BH.start + idx;
    const l = readCompressed(bytes, a, BH.end);
    if (!l || a + l.size + l.value > BH.end) return new Uint8Array(0);
    return bytes.subarray(a + l.size, a + l.size + l.value);
  };

  // ---- table stream ----
  const tsName = streams['#~'] ? '#~' : (streams['#-'] ? '#-' : null);
  if (!tsName) { res.warnings.push('No table stream (#~ or #-).'); return finish(res, bytes, null, {}, rva, clr); }
  const TS = streams[tsName];
  let q = TS.start;
  const heapSizes = r.u8(q + 6);
  const validLo = r.u32(q + 8), validHi = r.u32(q + 12);
  const sortedLo = r.u32(q + 16), sortedHi = r.u32(q + 20);
  const ts = {
    name: tsName, majorVersion: r.u8(q + 4), minorVersion: r.u8(q + 5), heapSizes,
    valid: '0x' + validHi.toString(16).padStart(8, '0') + validLo.toString(16).padStart(8, '0'),
    sorted: '0x' + sortedHi.toString(16).padStart(8, '0') + sortedLo.toString(16).padStart(8, '0')
  };
  q += 24;
  const rows = new Array(64).fill(0);
  const present = [];
  for (let i = 0; i < 64; i++) {
    const set = i < 32 ? (validLo >>> i) & 1 : (validHi >>> (i - 32)) & 1;
    if (!set) continue;
    if (q + 4 > TS.end) { res.warnings.push('Row count array truncated.'); break; }
    rows[i] = r.u32(q); q += 4;
    present.push(i);
  }
  if (heapSizes & 0x40) { ts.extraData = r.u32(q); q += 4; }
  res.tableStream = ts;
  const strW = heapSizes & 1 ? 4 : 2, guidW = heapSizes & 2 ? 4 : 2, blobW = heapSizes & 4 ? 4 : 2;
  const idxW = (t) => (rows[t] > 0xFFFF ? 4 : 2);
  const codedW = (name) => {
    const [bits, tabs] = CODED[name];
    let max = 0;
    for (const t of tabs) if (t != null && rows[t] > max) max = rows[t];
    return max < (1 << (16 - bits)) ? 2 : 4;
  };
  const colW = (type) => {
    if (type === 2 || type === 4) return type;
    if (type === 'S') return strW;
    if (type === 'G') return guidW;
    if (type === 'B') return blobW;
    if (type.startsWith('T:')) return idxW(T[type.slice(2)]);
    return codedW(type.slice(2));
  };
  const tables = {};
  const tableList = [];
  let stop = false;
  for (const id of present) {
    const name = TABLE_NAMES[id];
    const sch = SCHEMA[id];
    if (!sch) {
      tableList.push({ id, name: 'Unknown table 0x' + id.toString(16), rows: rows[id], rowSize: null });
      if (rows[id] > 0) { res.warnings.push('Unknown metadata table 0x' + id.toString(16) + ' present; tables after it cannot be located.'); stop = true; }
      continue;
    }
    const widths = sch.map(c => colW(c[1]));
    const rowSize = widths.reduce((a, b) => a + b, 0);
    tableList.push({ id, name, rows: rows[id], rowSize, offset: q - TS.start });
    if (stop) continue;
    const n = rows[id];
    const total = n * rowSize;
    if (q + total > TS.end) {
      res.warnings.push('Table ' + name + ' (' + n + ' rows x ' + rowSize + ' bytes) runs past the end of the table stream; decoding stops here.');
      stop = true;
      continue;
    }
    const out = new Array(n);
    for (let i = 0; i < n; i++) {
      const row = {};
      let o = q + i * rowSize;
      for (let c = 0; c < sch.length; c++) {
        const w = widths[c];
        const v = w === 2 ? r.u16(o) : r.u32(o);
        o += w;
        row[sch[c][0]] = v;
      }
      out[i] = row;
    }
    tables[id] = out;
    q += total;
  }
  res.tables = tableList;
  return finish(res, bytes, { str, guid, blob, rows, tables, UH }, tables, rva, clr);
}

function decodeCoded(name, v) {
  const [bits, tabs] = CODED[name];
  const tag = v & ((1 << bits) - 1);
  return { table: tabs[tag] === undefined ? null : tabs[tag], row: v >>> bits };
}

function finish(res, bytes, ctx, tables, rva, clr) {
  if (!ctx) { addBundleFinding(res); return res; }
  const { str, guid, blob } = ctx;
  const get = (t) => tables[t] || [];
  const nested = new Map();
  for (const n of get(T.NestedClass)) nested.set(n.NestedClass, n.EnclosingClass);

  // ---- TypeDef names (with nesting) ----
  const typeDefs = get(T.TypeDef);
  const tdName = new Array(typeDefs.length + 1);
  const tdNameOf = (row, depth = 0) => {
    if (row < 1 || row > typeDefs.length) return '(TypeDef #' + row + ')';
    if (tdName[row]) return tdName[row];
    const t = typeDefs[row - 1];
    const ns = str(t.TypeNamespace), nm = str(t.TypeName);
    let full = ns ? ns + '.' + nm : nm;
    const enc = nested.get(row);
    if (enc && depth < 64 && enc !== row) full = tdNameOf(enc, depth + 1) + '/' + full;
    tdName[row] = full;
    return full;
  };
  const typeRefs = get(T.TypeRef);
  const moduleRefs = get(T.ModuleRef);
  const asmRefs = get(T.AssemblyRef);
  const trNameOf = (row, depth = 0) => {
    if (row < 1 || row > typeRefs.length) return '(TypeRef #' + row + ')';
    const t = typeRefs[row - 1];
    const ns = str(t.TypeNamespace), nm = str(t.TypeName);
    const rs = decodeCoded('ResolutionScope', t.ResolutionScope);
    const base = ns ? ns + '.' + nm : nm;
    if (rs.table === T.TypeRef && rs.row && depth < 64 && rs.row !== row) return trNameOf(rs.row, depth + 1) + '/' + base;
    return base;
  };
  const typeSpecName = (row) => '(TypeSpec #' + row + ')';
  const tdorName = (v) => {
    const c = decodeCoded('TypeDefOrRef', v);
    if (!c.row) return null;
    if (c.table === T.TypeDef) return tdNameOf(c.row);
    if (c.table === T.TypeRef) return trNameOf(c.row);
    return typeSpecName(c.row);
  };
  const scopeName = (v) => {
    const c = decodeCoded('ResolutionScope', v);
    if (!c.row) return '(none)';
    if (c.table === T.Module) return '(this module)';
    if (c.table === T.ModuleRef) return 'module ' + (moduleRefs[c.row - 1] ? str(moduleRefs[c.row - 1].Name) : '#' + c.row);
    if (c.table === T.AssemblyRef) return asmRefs[c.row - 1] ? str(asmRefs[c.row - 1].Name) : 'AssemblyRef #' + c.row;
    if (c.table === T.TypeRef) return 'nested in ' + trNameOf(c.row);
    return '?';
  };

  // ---- method ownership (TypeDef.MethodList ranges, with optional MethodPtr) ----
  const methods = get(T.MethodDef);
  const methodPtr = get(T.MethodPtr);
  const owner = new Array(methods.length + 1).fill(0);
  for (let i = 0; i < typeDefs.length; i++) {
    const start = typeDefs[i].MethodList;
    const end = i + 1 < typeDefs.length ? typeDefs[i + 1].MethodList : (methodPtr.length || methods.length) + 1;
    for (let m = start; m < end && m <= (methodPtr.length || methods.length); m++) {
      const real = methodPtr.length ? (methodPtr[m - 1] ? methodPtr[m - 1].Method : 0) : m;
      if (real >= 1 && real <= methods.length) owner[real] = i + 1;
    }
  }
  const fields = get(T.Field);
  const fieldPtr = get(T.FieldPtr);
  const fieldOwner = new Array(fields.length + 1).fill(0);
  for (let i = 0; i < typeDefs.length; i++) {
    const start = typeDefs[i].FieldList;
    const end = i + 1 < typeDefs.length ? typeDefs[i + 1].FieldList : (fieldPtr.length || fields.length) + 1;
    for (let f = start; f < end && f <= (fieldPtr.length || fields.length); f++) {
      const real = fieldPtr.length ? (fieldPtr[f - 1] ? fieldPtr[f - 1].Field : 0) : f;
      if (real >= 1 && real <= fields.length) fieldOwner[real] = i + 1;
    }
  }
  const methodFull = (row) => {
    if (row < 1 || row > methods.length) return '(MethodDef #' + row + ')';
    const o = owner[row];
    return (o ? tdNameOf(o) + '::' : '') + str(methods[row - 1].Name);
  };
  const fieldFull = (row) => {
    if (row < 1 || row > fields.length) return '(Field #' + row + ')';
    const o = fieldOwner[row];
    return (o ? tdNameOf(o) + '::' : '') + str(fields[row - 1].Name);
  };
  const memberRefs = get(T.MemberRef);
  const mrParentName = (v) => {
    const c = decodeCoded('MemberRefParent', v);
    if (c.table === T.TypeDef) return tdNameOf(c.row);
    if (c.table === T.TypeRef) return trNameOf(c.row);
    if (c.table === T.ModuleRef) return 'module ' + (moduleRefs[c.row - 1] ? str(moduleRefs[c.row - 1].Name) : '#' + c.row);
    if (c.table === T.MethodDef) return methodFull(c.row);
    if (c.table === T.TypeSpec) return typeSpecName(c.row);
    return '?';
  };

  // ---- Module ----
  const mod = get(T.Module)[0];
  if (mod) res.module = { name: str(mod.Name), mvid: guid(mod.Mvid), generation: mod.Generation, encId: guid(mod.EncId), encBaseId: guid(mod.EncBaseId) };

  // ---- Assembly ----
  const asm = get(T.Assembly)[0];
  if (asm) {
    const pk = blob(asm.PublicKey);
    res.assembly = {
      name: str(asm.Name), version: [asm.MajorVersion, asm.MinorVersion, asm.BuildNumber, asm.RevisionNumber].join('.'),
      culture: str(asm.Culture) || 'neutral', flags: asm.Flags, flagNames: decodeAssemblyFlags(asm.Flags),
      hashAlgorithm: HASH_ALGS[asm.HashAlgId] || ('0x' + asm.HashAlgId.toString(16)),
      publicKey: pk.length ? bytesToHex(pk) : null, publicKeyLength: pk.length,
      publicKeyToken: pk.length ? tokenOfKey(pk) : null
    };
  }
  res.assemblyRefs = asmRefs.map((a, i) => {
    const pk = blob(a.PublicKeyOrToken);
    const isKey = (a.Flags & 1) !== 0;
    return {
      index: i + 1, name: str(a.Name), version: [a.MajorVersion, a.MinorVersion, a.BuildNumber, a.RevisionNumber].join('.'),
      culture: str(a.Culture) || 'neutral', flags: a.Flags, flagNames: decodeAssemblyFlags(a.Flags),
      publicKeyToken: pk.length ? (isKey ? tokenOfKey(pk) : bytesToHex(pk)) : null, hasFullPublicKey: isKey && pk.length > 0
    };
  });
  res.typeRefs = typeRefs.map((t, i) => ({ index: i + 1, token: '0x' + (0x01000000 + i + 1).toString(16).padStart(8, '0'), name: trNameOf(i + 1), rawName: str(t.TypeName), namespace: str(t.TypeNamespace), scope: scopeName(t.ResolutionScope) }));
  res.typeDefs = typeDefs.map((t, i) => {
    const mStart = t.MethodList, mEnd = i + 1 < typeDefs.length ? typeDefs[i + 1].MethodList : (methodPtr.length || methods.length) + 1;
    const fStart = t.FieldList, fEnd = i + 1 < typeDefs.length ? typeDefs[i + 1].FieldList : (fieldPtr.length || fields.length) + 1;
    return {
      index: i + 1, token: '0x' + (0x02000000 + i + 1).toString(16).padStart(8, '0'), name: tdNameOf(i + 1),
      rawName: str(t.TypeName), namespace: str(t.TypeNamespace),
      flags: t.Flags, flagNames: decodeTypeFlags(t.Flags), extends: tdorName(t.Extends),
      methodCount: Math.max(0, mEnd - mStart), fieldCount: Math.max(0, fEnd - fStart)
    };
  });
  res.methods = methods.map((m, i) => ({
    index: i + 1, token: '0x' + (0x06000000 + i + 1).toString(16).padStart(8, '0'), name: str(m.Name), fullName: methodFull(i + 1),
    rva: m.RVA, flags: m.Flags, flagNames: decodeMethodFlags(m.Flags), implFlags: m.ImplFlags, implFlagNames: decodeImplFlags(m.ImplFlags)
  }));
  res.memberRefs = memberRefs.map((m, i) => ({ index: i + 1, token: '0x' + (0x0A000000 + i + 1).toString(16).padStart(8, '0'), name: str(m.Name), parent: mrParentName(m.Class) }));
  res.moduleRefs = moduleRefs.map((m, i) => ({ index: i + 1, name: str(m.Name) }));
  res.fieldCount = fields.length;
  res.implMap = get(T.ImplMap).map((m, i) => {
    const mf = decodeCoded('MemberForwarded', m.MemberForwarded);
    const member = mf.table === T.MethodDef ? methodFull(mf.row) : fieldFull(mf.row);
    const memberName = mf.table === T.MethodDef ? (methods[mf.row - 1] ? str(methods[mf.row - 1].Name) : '') : (fields[mf.row - 1] ? str(fields[mf.row - 1].Name) : '');
    const imp = str(m.ImportName);
    const dll = moduleRefs[m.ImportScope - 1] ? str(moduleRefs[m.ImportScope - 1].Name) : '(ModuleRef #' + m.ImportScope + ')';
    return { index: i + 1, dll, importName: imp, function: imp || memberName, member, flags: m.MappingFlags, flagNames: decodeImplMapFlags(m.MappingFlags) };
  });
  res.exportedTypes = get(T.ExportedType).map((e, i) => {
    const impl = decodeCoded('Implementation', e.Implementation);
    let where = '';
    if (impl.table === T.AssemblyRef) where = asmRefs[impl.row - 1] ? str(asmRefs[impl.row - 1].Name) : '#' + impl.row;
    else if (impl.table === T.File) where = 'file ' + (get(T.File)[impl.row - 1] ? str(get(T.File)[impl.row - 1].Name) : '#' + impl.row);
    else if (impl.table === T.ExportedType) where = 'nested';
    const ns = str(e.TypeNamespace), nm = str(e.TypeName);
    return { index: i + 1, name: ns ? ns + '.' + nm : nm, implementation: where, forwarder: (e.Flags & 0x00200000) !== 0, flags: e.Flags };
  });
  res.files = get(T.File).map((f, i) => ({ index: i + 1, name: str(f.Name), containsMetadata: (f.Flags & 1) === 0, hash: bytesToHex(blob(f.HashValue)) }));

  // ---- custom attributes ----
  const caTypeName = (v) => {
    const c = decodeCoded('CustomAttributeType', v);
    if (c.table === T.MethodDef) { const o = owner[c.row]; return { type: o ? tdNameOf(o) : '?', ctorSig: methods[c.row - 1] ? blob(methods[c.row - 1].Signature) : null }; }
    if (c.table === T.MemberRef) { const m = memberRefs[c.row - 1]; return { type: m ? mrParentName(m.Class) : '?', ctorSig: m ? blob(m.Signature) : null }; }
    return { type: '?', ctorSig: null };
  };
  const hcaName = (v) => {
    const c = decodeCoded('HasCustomAttribute', v);
    const tn = c.table == null ? '?' : TABLE_NAMES[c.table];
    let d = '';
    if (c.table === T.TypeDef) d = tdNameOf(c.row);
    else if (c.table === T.MethodDef) d = methodFull(c.row);
    else if (c.table === T.Field) d = fieldFull(c.row);
    else if (c.table === T.TypeRef) d = trNameOf(c.row);
    else if (c.table === T.Assembly) d = res.assembly ? res.assembly.name : '';
    else if (c.table === T.Module) d = res.module ? res.module.name : '';
    else if (c.table === T.MemberRef) d = memberRefs[c.row - 1] ? str(memberRefs[c.row - 1].Name) : '';
    else if (c.table === T.AssemblyRef) d = asmRefs[c.row - 1] ? str(asmRefs[c.row - 1].Name) : '';
    else if (c.table === T.ManifestResource) d = get(T.ManifestResource)[c.row - 1] ? str(get(T.ManifestResource)[c.row - 1].Name) : '';
    else d = '#' + c.row;
    return { table: tn, description: d };
  };
  res.customAttributes = get(T.CustomAttribute).map((ca, i) => {
    const t = caTypeName(ca.Type);
    const parent = hcaName(ca.Parent);
    const args = decodeCaArgs(t.ctorSig, blob(ca.Value));
    return { index: i + 1, type: t.type, parentTable: parent.table, parent: parent.description, args };
  });

  // ---- user strings ----
  res.userStrings = [];
  if (ctx.UH) {
    let a = ctx.UH.start + 1;
    let guard = 0;
    while (a < ctx.UH.end && guard++ < 10000000) {
      const l = readCompressed(bytes, a, ctx.UH.end);
      if (!l) { res.warnings.push('#US heap entry at offset ' + (a - ctx.UH.start) + ' is malformed; stopped.'); break; }
      const off = a - ctx.UH.start;
      const ds = a + l.size;
      if (l.value === 0) { a = ds; continue; }
      if (ds + l.value > ctx.UH.end) { res.warnings.push('#US heap entry at offset ' + off + ' runs past the heap end.'); break; }
      const n = (l.value - 1) >> 1;
      let s = '';
      for (let k = 0; k < n; k++) s += String.fromCharCode(bytes[ds + 2 * k] | (bytes[ds + 2 * k + 1] << 8));
      res.userStrings.push({ offset: off, token: '0x' + (0x70000000 + off).toString(16).padStart(8, '0'), value: s });
      a = ds + l.value;
    }
  }

  // ---- managed resources ----
  const resBase = clr.resources.rva ? rva(clr.resources.rva) : -1;
  res.resources = get(T.ManifestResource).map((m, i) => {
    const impl = decodeCoded('Implementation', m.Implementation);
    const out = { index: i + 1, name: str(m.Name), offset: m.Offset, visibility: (m.Flags & 7) === 1 ? 'public' : (m.Flags & 7) === 2 ? 'private' : 'flags 0x' + m.Flags.toString(16) };
    if (impl.row === 0) {
      out.location = 'embedded';
      if (resBase < 0) { out.error = 'resources directory not mapped'; return out; }
      const at = resBase + m.Offset;
      const resEnd = Math.min(bytes.length, resBase + clr.resources.size);
      if (at + 4 > resEnd) { out.error = 'offset beyond the resources directory'; return out; }
      const size = (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0;
      out.size = size;
      out.fileOffset = at + 4;
      if (at + 4 + size > resEnd) { out.error = 'declared size runs past the resources directory'; return out; }
      const data = bytes.subarray(at + 4, at + 4 + size);
      out.entropy = entropy(data);
      out.magic = sniffMagic(data);
      if (out.magic.startsWith('.NET resource set')) out.resourceSet = parseResourceSet(data);
    } else if (impl.table === T.File) {
      const f = get(T.File)[impl.row - 1];
      out.location = 'linked file ' + (f ? str(f.Name) : '#' + impl.row);
    } else if (impl.table === T.AssemblyRef) {
      out.location = 'in assembly ' + (asmRefs[impl.row - 1] ? str(asmRefs[impl.row - 1].Name) : '#' + impl.row);
    } else out.location = 'implementation ' + impl.table;
    return out;
  });

  // ---- entry point ----
  if (!(clr.flags & 0x10) && clr.entryPointToken) {
    const tok = clr.entryPointToken;
    const tbl = tok >>> 24, row = tok & 0xFFFFFF;
    if (tbl === T.MethodDef) clr.entryPoint = { kind: 'MethodDef', token: '0x' + tok.toString(16).padStart(8, '0'), name: methodFull(row) };
    else if (tbl === T.File) clr.entryPoint = { kind: 'File', token: '0x' + tok.toString(16).padStart(8, '0'), name: res.files[row - 1] ? res.files[row - 1].name : '#' + row };
    else clr.entryPoint = { kind: 'token', token: '0x' + tok.toString(16).padStart(8, '0') };
  }

  heuristics(res);
  addBundleFinding(res);
  return res;
}

// Custom attribute constructor arguments: only fixed args of primitive / string types.
function decodeCaArgs(sig, val) {
  if (!sig || !sig.length || !val || val.length < 2 || val[0] !== 1 || val[1] !== 0) return null;
  let p = 0;
  const cc = sig[p++];
  if (cc & 0x10) { const g = readCompressed(sig, p, sig.length); if (!g) return null; p += g.size; }
  const pc = readCompressed(sig, p, sig.length);
  if (!pc) return null;
  p += pc.size;
  p++; // return type (void)
  const types = [];
  for (let i = 0; i < pc.value; i++) {
    if (p >= sig.length) return null;
    const t = sig[p++];
    if ((t >= 0x02 && t <= 0x0e)) types.push(t);
    else { types.push(null); break; }
  }
  const args = [];
  let q = 2;
  const dv = new DataView(val.buffer, val.byteOffset, val.byteLength);
  for (const t of types) {
    if (t == null) { args.push('(complex argument)'); break; }
    try {
      switch (t) {
        case 0x02: args.push(val[q] !== 0); q += 1; break;
        case 0x03: args.push(String.fromCharCode(dv.getUint16(q, true))); q += 2; break;
        case 0x04: args.push(dv.getInt8(q)); q += 1; break;
        case 0x05: args.push(dv.getUint8(q)); q += 1; break;
        case 0x06: args.push(dv.getInt16(q, true)); q += 2; break;
        case 0x07: args.push(dv.getUint16(q, true)); q += 2; break;
        case 0x08: args.push(dv.getInt32(q, true)); q += 4; break;
        case 0x09: args.push(dv.getUint32(q, true)); q += 4; break;
        case 0x0a: args.push(dv.getBigInt64(q, true).toString()); q += 8; break;
        case 0x0b: args.push(dv.getBigUint64(q, true).toString()); q += 8; break;
        case 0x0c: args.push(dv.getFloat32(q, true)); q += 4; break;
        case 0x0d: args.push(dv.getFloat64(q, true)); q += 8; break;
        case 0x0e: {
          if (val[q] === 0xFF) { args.push(null); q += 1; break; }
          const l = readCompressed(val, q, val.length);
          if (!l || q + l.size + l.value > val.length) return args.length ? args : null;
          args.push(utf8(val.subarray(q + l.size, q + l.size + l.value)));
          q += l.size + l.value;
          break;
        }
        default: return args;
      }
    } catch { return args.length ? args : null; }
    if (q > val.length) return args;
  }
  return args;
}

function heuristics(res) {
  const F = res.findings;
  const h = { obfuscatorMarkers: [], suspiciousPinvoke: [], resourceNameMarkers: [] };
  res.heuristics = h;
  // obfuscator markers: type names defined or referenced, and attribute types used
  const seen = new Set();
  const consider = (name, where) => {
    for (const m of OBF_MARKERS) {
      if (m.re.test(name)) {
        const k = m.name + '|' + name;
        if (seen.has(k)) continue;
        seen.add(k);
        h.obfuscatorMarkers.push({ marker: name, product: m.name, where });
      }
    }
  };
  for (const ca of res.customAttributes) consider(ca.type, 'custom attribute on ' + ca.parentTable + ' ' + ca.parent);
  for (const t of res.typeDefs) consider(t.name, 'TypeDef');
  for (const t of res.typeRefs) consider(t.name, 'TypeRef');
  for (const m of h.obfuscatorMarkers) F.push({ severity: m.product.startsWith('obfuscation directive') ? 'low' : 'medium', message: 'Obfuscator / protector marker: ' + m.marker + ' (' + m.product + ') - ' + m.where });
  // resource name patterns
  for (const r of res.resources) {
    const n = r.name;
    if (/^costura\..*\.(dll|exe)(\.compressed)?$/i.test(n)) h.resourceNameMarkers.push({ resource: n, meaning: 'embedded assembly (Costura-style resource name)' });
    else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(n)) h.resourceNameMarkers.push({ resource: n, meaning: 'GUID-named resource (typical of protectors)' });
    else if (isOddName(n) || n.length <= 2) h.resourceNameMarkers.push({ resource: printableName(n), meaning: 'unprintable or very short resource name' });
    if (r.magic && r.magic.startsWith('embedded PE')) F.push({ severity: 'medium', message: 'Managed resource "' + printableName(n) + '" contains an ' + r.magic + '.' });
    else if (r.magic && /high-entropy/.test(r.magic)) F.push({ severity: 'low', message: 'Managed resource "' + printableName(n) + '" is high-entropy (' + r.entropy.toFixed(2) + ' bits/byte): encrypted or compressed payload.' });
    else if (r.magic && /compressed|archive/i.test(r.magic)) F.push({ severity: 'low', message: 'Managed resource "' + printableName(n) + '" holds ' + r.magic + '.' });
    if (r.resourceSet) for (const e of r.resourceSet.entries) {
      if (e.magic && e.magic.startsWith('embedded PE')) F.push({ severity: 'medium', message: 'Resource entry "' + printableName(e.name) + '" in ' + printableName(n) + ' contains an ' + e.magic + '.' });
      else if (e.magic && /high-entropy/.test(e.magic) && e.size >= 1024) F.push({ severity: 'low', message: 'Resource entry "' + printableName(e.name) + '" in ' + printableName(n) + ' is high-entropy (' + e.entropy.toFixed(2) + ' bits/byte, ' + e.size + ' bytes).' });
    }
  }
  for (const m of h.resourceNameMarkers) F.push({ severity: 'low', message: 'Resource name marker: ' + m.resource + ' - ' + m.meaning });
  // names
  const isGenerated = (n) => n === '<Module>' || n === '.ctor' || n === '.cctor' || n.includes('<') || n.includes('>');
  const typeNames = res.typeDefs.map(t => t.rawName).filter(n => !isGenerated(n));
  const methodNames = res.methods.map(m => m.name).filter(n => !isGenerated(n));
  const stat = (names) => {
    const total = names.length;
    const shortN = names.filter(n => n.length <= 2).length;
    const odd = names.filter(n => isOddName(n)).length;
    const nonAscii = names.filter(n => /[^\x20-\x7e]/.test(n)).length;
    return { total, short: shortN, unprintable: odd, nonAscii, shortRatio: total ? shortN / total : 0, unprintableRatio: total ? odd / total : 0, nonAsciiRatio: total ? nonAscii / total : 0 };
  };
  h.typeNames = stat(typeNames);
  h.methodNames = stat(methodNames);
  for (const [label, s] of [['type', h.typeNames], ['method', h.methodNames]]) {
    if (s.total >= 5 && s.unprintableRatio >= 0.2) F.push({ severity: 'medium', message: Math.round(s.unprintableRatio * 100) + '% of ' + label + ' names contain unprintable / invisible characters (' + s.unprintable + ' of ' + s.total + ') - typical of name obfuscation.' });
    if (s.total >= 5 && s.shortRatio >= 0.4) F.push({ severity: 'medium', message: Math.round(s.shortRatio * 100) + '% of ' + label + ' names are 1-2 characters long (' + s.short + ' of ' + s.total + ') - typical of renaming obfuscators.' });
    if (s.total >= 5 && s.nonAsciiRatio >= 0.4 && s.unprintableRatio < 0.2) F.push({ severity: 'low', message: Math.round(s.nonAsciiRatio * 100) + '% of ' + label + ' names use non-ASCII characters (' + s.nonAscii + ' of ' + s.total + ').' });
  }
  // P/Invoke
  for (const m of res.implMap) {
    const fn = (m.function || '').toLowerCase();
    const base = fn.replace(/[aw]$/, '');
    if (INJECTION_APIS.has(fn) || INJECTION_APIS.has(base)) h.suspiciousPinvoke.push(m);
  }
  if (h.suspiciousPinvoke.length) {
    F.push({ severity: h.suspiciousPinvoke.length >= 3 ? 'high' : 'medium', message: 'P/Invoke into process-injection / evasion style APIs: ' + h.suspiciousPinvoke.map(m => m.dll + '!' + m.function).join(', ') });
  }
  if (res.implMap.length) {
    const dlls = [...new Set(res.implMap.map(m => m.dll.toLowerCase()))];
    F.push({ severity: 'info', message: res.implMap.length + ' P/Invoke import(s) from ' + dlls.join(', ') });
  }
  if (res.clrHeader && (res.clrHeader.flags & 0x10)) F.push({ severity: 'low', message: 'Native entry point flag set (mixed-mode assembly).' });
  if (res.clrHeader && !(res.clrHeader.flags & 0x1)) F.push({ severity: 'info', message: 'ILONLY flag not set: assembly contains native code (mixed-mode or ReadyToRun).' });
  if (res.clrHeader && res.clrHeader.vtableFixups.size) F.push({ severity: 'low', message: 'VTable fixups present (unmanaged exports or mixed-mode code).' });
}

function addBundleFinding(res) {
  const b = res.bundle;
  if (!b) return;
  if (b.isBundle) res.findings.push({ severity: 'info', message: 'Single-file bundle: manifest at offset ' + b.headerOffset + ', ' + (b.fileCount ?? '?') + ' embedded file(s), bundle format ' + (b.majorVersion ?? '?') + '.' + (b.minorVersion ?? '?') + '.' });
  else res.findings.push({ severity: 'info', message: 'Application host bundle signature present (offset ' + b.signatureOffset + ') but the bundle header offset is 0: plain host, not a single-file bundle.' });
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
function sevOrder(s) { return { high: 0, medium: 1, low: 2, info: 3 }[s] ?? 4; }
function hx(v, w = 8) { return '0x' + (v >>> 0).toString(16).padStart(w, '0'); }
function dirTxt(d) { return d.rva ? 'RVA ' + hx(d.rva) + ', size ' + d.size : '(none)'; }

function load(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes.length) return { err: 'Error: no input bytes supplied.' };
  const res = parseDotnet(bytes);
  if (res.error && !res.isDotNet) {
    let msg = 'Error: ' + res.error;
    if (res.bundle) msg += '\n' + bundleLines(res.bundle).join('\n');
    return { err: msg };
  }
  fillDefaults(res);
  return { res, bytes };
}

// A truncated or damaged image can stop the parser before every field is
// populated (for example when the table stream is missing). Reports read all
// fields unconditionally, so give the missing ones empty values here.
function fillDefaults(res) {
  for (const k of ['warnings', 'findings', 'assemblyRefs', 'moduleRefs', 'typeRefs', 'typeDefs', 'methods', 'memberRefs',
    'exportedTypes', 'files', 'customAttributes', 'resources', 'userStrings', 'implMap', 'tables']) {
    if (!Array.isArray(res[k])) res[k] = [];
  }
  if (!res.heuristics || typeof res.heuristics !== 'object') res.heuristics = {};
  for (const k of ['suspiciousPinvoke', 'obfuscators', 'markers']) if (!Array.isArray(res.heuristics[k])) res.heuristics[k] = [];
  if (!res.clrHeader) res.clrHeader = {};
  const c = res.clrHeader;
  if (!Array.isArray(c.flagNames)) c.flagNames = [];
  for (const k of ['metadata', 'resources', 'strongNameSignature', 'vtableFixups', 'codeManagerTable', 'exportAddressTableJumps', 'managedNativeHeader']) {
    if (!c[k] || typeof c[k] !== 'object') c[k] = { rva: 0, size: 0 };
  }
  if (c.runtimeVersion == null) c.runtimeVersion = '?';
  if (c.flags == null) c.flags = 0;
}

// Ops must never throw: any unexpected parser state becomes a report line.
function safeOp(name, fn) {
  return (input) => {
    try { return fn(input); } catch (e) { return 'Error: ' + name + ' could not finish on this input (' + (e && e.message ? e.message : String(e)) + '). The file is probably truncated or damaged.'; }
  };
}

function bundleLines(b) {
  const L = [];
  if (!b) return L;
  L.push('Single-file bundle marker: signature at offset ' + b.signatureOffset + ', header offset ' + b.headerOffset + (b.isBundle ? '' : ' (not bundled)'));
  if (b.isBundle) {
    L.push('  Bundle format ' + b.majorVersion + '.' + b.minorVersion + ', id ' + JSON.stringify(b.bundleId || '') + ', ' + b.fileCount + ' file(s)');
    for (const f of b.files) L.push('  ' + String(f.offset).padStart(10) + '  ' + String(f.size).padStart(10) + (f.compressedSize ? '  (compressed ' + f.compressedSize + ')' : '') + '  ' + f.type.padEnd(18) + ' ' + f.path);
  }
  for (const w of b.warnings || []) L.push('  Warning: ' + w);
  return L;
}

function findingsLines(L, res) {
  L.push('');
  L.push('Findings');
  L.push('-'.repeat(60));
  const fs = res.findings.slice().sort((a, b) => sevOrder(a.severity) - sevOrder(b.severity));
  if (!fs.length) L.push('(none)');
  for (const f of fs) L.push('[' + f.severity.toUpperCase() + '] ' + f.message);
}

function pinvokeLines(L, res) {
  L.push('');
  L.push('P/Invoke imports (ImplMap): ' + res.implMap.length);
  L.push('-'.repeat(60));
  const byDll = new Map();
  for (const m of res.implMap) { if (!byDll.has(m.dll)) byDll.set(m.dll, []); byDll.get(m.dll).push(m); }
  const sus = new Set(res.heuristics.suspiciousPinvoke);
  for (const [dll, list] of byDll) {
    L.push(dll + ' (' + list.length + ')');
    for (const m of list) L.push('  ' + (sus.has(m) ? '! ' : '  ') + m.function + '   <- ' + printableName(m.member) + '   [' + m.flagNames.join(', ') + ']');
  }
  if (!res.implMap.length) L.push('(none)');
}

function resourceLines(L, res) {
  L.push('');
  L.push('Managed resources: ' + res.resources.length);
  L.push('-'.repeat(60));
  if (!res.resources.length) L.push('(none)');
  for (const r of res.resources) {
    L.push(printableName(r.name) + '  [' + r.visibility + ', ' + r.location + ']');
    if (r.location === 'embedded') {
      if (r.error) L.push('    Error: ' + r.error + ' (offset ' + r.offset + ')');
      else L.push('    offset ' + r.offset + ', size ' + r.size + ' bytes, entropy ' + r.entropy.toFixed(3) + ', ' + r.magic);
    }
    if (r.resourceSet) {
      const rs = r.resourceSet;
      L.push('    .resources v' + rs.version + ': ' + rs.entries.length + ' entr' + (rs.entries.length === 1 ? 'y' : 'ies') + (rs.types.length ? ', types: ' + rs.types.join('; ') : ''));
      for (const e of rs.entries) {
        let d = '      ' + printableName(e.name) + '  (' + e.type + (e.size != null ? ', ' + e.size + (e.type === 'String' ? ' chars' : ' bytes') : '') + ')';
        if (e.magic) d += '  entropy ' + e.entropy.toFixed(3) + ', ' + e.magic;
        L.push(d);
      }
      for (const w of rs.warnings) L.push('      Warning: ' + w);
    }
  }
}

function userStringLines(L, res) {
  L.push('');
  L.push('User strings (#US): ' + res.userStrings.length);
  L.push('-'.repeat(60));
  if (!res.userStrings.length) L.push('(none)');
  for (const s of res.userStrings) L.push(s.token + '  ' + JSON.stringify(s.value));
}

export function dotnetMetadata(input) {
  const { err, res } = load(input);
  if (err) return err;
  const L = [];
  const c = res.clrHeader;
  L.push('.NET metadata');
  L.push('='.repeat(60));
  if (res.assembly) L.push('Assembly:            ' + res.assembly.name + ', Version=' + res.assembly.version + ', Culture=' + res.assembly.culture + ', PublicKeyToken=' + (res.assembly.publicKeyToken || 'null'));
  if (res.module) L.push('Module:              ' + res.module.name + '  MVID ' + res.module.mvid);
  L.push('Runtime version:     ' + c.runtimeVersion + ' (CLR header), metadata version string "' + (res.metadata ? res.metadata.version : '?') + '"');
  L.push('CLR flags:           ' + hx(c.flags) + ' ' + (c.flagNames.join(', ') || '(none)'));
  L.push('Entry point:         ' + (c.entryPoint ? (c.entryPoint.kind === 'native' ? 'native RVA ' + hx(c.entryPoint.rva) : c.entryPoint.token + ' ' + (c.entryPoint.name ? printableName(c.entryPoint.name) : '')) : '(none)'));
  L.push('Metadata:            ' + dirTxt(c.metadata));
  L.push('Resources:           ' + dirTxt(c.resources));
  L.push('Strong-name sig:     ' + dirTxt(c.strongNameSignature));
  L.push('VTable fixups:       ' + dirTxt(c.vtableFixups));
  L.push('Code manager table:  ' + dirTxt(c.codeManagerTable));
  L.push('Export addr jumps:   ' + dirTxt(c.exportAddressTableJumps));
  L.push('Managed native hdr:  ' + dirTxt(c.managedNativeHeader) + (c.managedNativeHeader.rva ? ' (ReadyToRun / precompiled code)' : ''));
  findingsLines(L, res);
  if (res.metadata) {
    L.push('');
    L.push('Metadata streams (root v' + res.metadata.majorVersion + '.' + res.metadata.minorVersion + ')');
    L.push('-'.repeat(60));
    for (const s of res.metadata.streams) L.push(s.name.padEnd(10) + ' offset ' + hx(s.offset) + '  size ' + String(s.size).padStart(9) + '  (file offset ' + hx(s.fileOffset) + ')' + (s.truncated ? '  TRUNCATED' : ''));
  }
  if (res.tableStream) {
    const t = res.tableStream;
    L.push('');
    L.push('Tables (' + t.name + ' v' + t.majorVersion + '.' + t.minorVersion + ', HeapSizes ' + hx(t.heapSizes, 2) + ', Valid ' + t.valid + ')');
    L.push('-'.repeat(60));
    for (const tb of res.tables) L.push(hx(tb.id, 2) + ' ' + tb.name.padEnd(24) + String(tb.rows).padStart(8) + ' rows' + (tb.rowSize ? '  x ' + tb.rowSize + ' bytes' : ''));
  }
  if (res.assembly) {
    const a = res.assembly;
    L.push('');
    L.push('Assembly');
    L.push('-'.repeat(60));
    L.push('Name:            ' + a.name);
    L.push('Version:         ' + a.version);
    L.push('Culture:         ' + a.culture);
    L.push('Flags:           ' + hx(a.flags) + ' ' + (a.flagNames.join(', ') || '(none)'));
    L.push('Hash algorithm:  ' + a.hashAlgorithm);
    L.push('Public key:      ' + (a.publicKeyLength ? a.publicKeyLength + ' bytes, token ' + a.publicKeyToken : '(none)'));
  }
  L.push('');
  L.push('Assembly references: ' + res.assemblyRefs.length);
  L.push('-'.repeat(60));
  for (const a of res.assemblyRefs) L.push(a.name + ', Version=' + a.version + ', Culture=' + a.culture + ', PublicKeyToken=' + (a.publicKeyToken || 'null'));
  if (res.moduleRefs.length) {
    L.push('');
    L.push('Module references: ' + res.moduleRefs.length);
    L.push('-'.repeat(60));
    for (const m of res.moduleRefs) L.push(printableName(m.name));
  }
  pinvokeLines(L, res);
  resourceLines(L, res);
  L.push('');
  L.push('TypeRefs: ' + res.typeRefs.length);
  L.push('-'.repeat(60));
  for (const t of res.typeRefs) L.push(t.token + '  ' + printableName(t.name) + '   [' + printableName(t.scope) + ']');
  L.push('');
  L.push('TypeDefs: ' + res.typeDefs.length);
  L.push('-'.repeat(60));
  for (const t of res.typeDefs) L.push(t.token + '  ' + printableName(t.name) + (t.extends ? ' : ' + printableName(t.extends) : '') + '   [' + t.flagNames.join(', ') + '] methods ' + t.methodCount + ', fields ' + t.fieldCount);
  L.push('');
  L.push('MethodDefs: ' + res.methods.length);
  L.push('-'.repeat(60));
  for (const m of res.methods) L.push(m.token + '  RVA ' + hx(m.rva) + '  ' + printableName(m.fullName) + '   [' + m.flagNames.join(', ') + '; ' + m.implFlagNames.join(', ') + ']');
  L.push('');
  L.push('MemberRefs: ' + res.memberRefs.length);
  L.push('-'.repeat(60));
  for (const m of res.memberRefs) L.push(m.token + '  ' + printableName(m.parent) + '::' + printableName(m.name));
  if (res.exportedTypes.length) {
    L.push('');
    L.push('Exported types: ' + res.exportedTypes.length);
    L.push('-'.repeat(60));
    for (const e of res.exportedTypes) L.push(printableName(e.name) + (e.forwarder ? '  (forwarded to ' : '  (') + e.implementation + ')');
  }
  if (res.files.length) {
    L.push('');
    L.push('Files: ' + res.files.length);
    L.push('-'.repeat(60));
    for (const f of res.files) L.push(printableName(f.name) + (f.containsMetadata ? '' : ' (no metadata)'));
  }
  L.push('');
  L.push('Custom attributes: ' + res.customAttributes.length);
  L.push('-'.repeat(60));
  for (const ca of res.customAttributes) L.push(printableName(ca.type) + '  on ' + ca.parentTable + ' ' + printableName(ca.parent) + (ca.args && ca.args.length ? '  (' + ca.args.map(a => JSON.stringify(a)).join(', ') + ')' : ''));
  userStringLines(L, res);
  const b = bundleLines(res.bundle);
  if (b.length) { L.push(''); L.push(...b); }
  if (res.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of res.warnings) L.push(w);
  }
  return L.join('\n');
}

function header(L, res, title) {
  L.push(title);
  L.push('='.repeat(60));
  if (res.assembly) L.push('Assembly: ' + res.assembly.name + ' ' + res.assembly.version);
  else if (res.module) L.push('Module: ' + res.module.name);
}

export function dotnetPinvoke(input) {
  const { err, res } = load(input);
  if (err) return err;
  const L = [];
  header(L, res, '.NET P/Invoke imports');
  if (res.heuristics.suspiciousPinvoke.length) L.push('Injection / evasion style APIs (marked !): ' + res.heuristics.suspiciousPinvoke.map(m => m.dll + '!' + m.function).join(', '));
  pinvokeLines(L, res);
  if (res.moduleRefs.length) { L.push(''); L.push('Module references: ' + res.moduleRefs.map(m => printableName(m.name)).join(', ')); }
  for (const w of res.warnings) L.push('Warning: ' + w);
  return L.join('\n');
}

export function dotnetUserStrings(input) {
  const { err, res } = load(input);
  if (err) return err;
  const L = [];
  header(L, res, '.NET user strings (#US heap)');
  userStringLines(L, res);
  for (const w of res.warnings) L.push('Warning: ' + w);
  return L.join('\n');
}

export function dotnetResources(input) {
  const { err, res } = load(input);
  if (err) return err;
  const L = [];
  header(L, res, '.NET managed resources');
  resourceLines(L, res);
  const marks = res.findings.filter(f => /resource/i.test(f.message));
  if (marks.length) { L.push(''); L.push('Resource findings'); L.push('-'.repeat(60)); for (const f of marks) L.push('[' + f.severity.toUpperCase() + '] ' + f.message); }
  for (const w of res.warnings) L.push('Warning: ' + w);
  return L.join('\n');
}

export const OPS = [
  { id: 'dotnet_metadata', name: '.NET Metadata', category: 'binary_analysis', func: safeOp('dotnet_metadata', dotnetMetadata), params: [] },
  { id: 'dotnet_pinvoke', name: '.NET P/Invoke Imports', category: 'binary_analysis', func: safeOp('dotnet_pinvoke', dotnetPinvoke), params: [] },
  { id: 'dotnet_user_strings', name: '.NET User Strings', category: 'binary_analysis', func: safeOp('dotnet_user_strings', dotnetUserStrings), params: [] },
  { id: 'dotnet_resources', name: '.NET Managed Resources', category: 'binary_analysis', func: safeOp('dotnet_resources', dotnetResources), params: [] }
];
