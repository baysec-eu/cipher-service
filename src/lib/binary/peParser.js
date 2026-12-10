/**
 * PE / Portable Executable parser (browser-safe, pure JS).
 *
 * parsePE(bytes) returns a structured object (or { error }); it never throws -
 * a truncated/malformed file yields a partial object with a `warnings` list.
 * Field offsets follow the PE/COFF specification (Microsoft PE format v8.3).
 *
 * imphash() computes the standard pefile import hash:
 *   lowercased dllname(without .dll/.ocx/.sys) '.' funcname, ordinals as "ord<N>"
 *   (with the ws2_32 / wsock32 / oleaut32 ordinal tables where known), comma-joined, MD5 hex.
 * importHashString() returns the exact string that is hashed.
 */

import { Reader, md5Hex, entropy, decodeFlags, memoByBytes } from './binUtils.js';
import { ORDINALS } from './peOrdinals.js';

export const MACHINE = {
  0x0000: 'UNKNOWN', 0x014c: 'IMAGE_FILE_MACHINE_I386 (x86)',
  0x8664: 'IMAGE_FILE_MACHINE_AMD64 (x64)', 0x01c0: 'IMAGE_FILE_MACHINE_ARM',
  0x01c4: 'IMAGE_FILE_MACHINE_ARMNT (ARM Thumb-2)', 0xaa64: 'IMAGE_FILE_MACHINE_ARM64',
  0x0200: 'IMAGE_FILE_MACHINE_IA64', 0x0ebc: 'IMAGE_FILE_MACHINE_EFI_BYTECODE',
  0x5032: 'IMAGE_FILE_MACHINE_RISCV32', 0x5064: 'IMAGE_FILE_MACHINE_RISCV64',
  0x6264: 'IMAGE_FILE_MACHINE_LOONGARCH64'
};

const FILE_CHARS = {
  0x0001: 'RELOCS_STRIPPED', 0x0002: 'EXECUTABLE_IMAGE', 0x0004: 'LINE_NUMS_STRIPPED',
  0x0008: 'LOCAL_SYMS_STRIPPED', 0x0010: 'AGGRESSIVE_WS_TRIM', 0x0020: 'LARGE_ADDRESS_AWARE',
  0x0080: 'BYTES_REVERSED_LO', 0x0100: '32BIT_MACHINE', 0x0200: 'DEBUG_STRIPPED',
  0x0400: 'REMOVABLE_RUN_FROM_SWAP', 0x0800: 'NET_RUN_FROM_SWAP', 0x1000: 'SYSTEM',
  0x2000: 'DLL', 0x4000: 'UP_SYSTEM_ONLY', 0x8000: 'BYTES_REVERSED_HI'
};

const DLL_CHARS = {
  0x0020: 'HIGH_ENTROPY_VA', 0x0040: 'DYNAMIC_BASE (ASLR)', 0x0080: 'FORCE_INTEGRITY',
  0x0100: 'NX_COMPAT (DEP)', 0x0200: 'NO_ISOLATION', 0x0400: 'NO_SEH', 0x0800: 'NO_BIND',
  0x1000: 'APPCONTAINER', 0x2000: 'WDM_DRIVER', 0x4000: 'GUARD_CF (CFG)',
  0x8000: 'TERMINAL_SERVER_AWARE'
};

const SUBSYSTEM = {
  0: 'UNKNOWN', 1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI', 5: 'OS2_CUI',
  7: 'POSIX_CUI', 8: 'NATIVE_WINDOWS', 9: 'WINDOWS_CE_GUI', 10: 'EFI_APPLICATION',
  11: 'EFI_BOOT_SERVICE_DRIVER', 12: 'EFI_RUNTIME_DRIVER', 13: 'EFI_ROM', 14: 'XBOX',
  16: 'WINDOWS_BOOT_APPLICATION'
};

const DIR_NAMES = [
  'Export', 'Import', 'Resource', 'Exception', 'Security', 'BaseReloc', 'Debug',
  'Architecture', 'GlobalPtr', 'TLS', 'LoadConfig', 'BoundImport', 'IAT',
  'DelayImport', 'CLR (.NET)', 'Reserved'
];

const SEC_CHARS = {
  0x00000020: 'CNT_CODE', 0x00000040: 'CNT_INIT_DATA', 0x00000080: 'CNT_UNINIT_DATA',
  0x02000000: 'MEM_DISCARDABLE', 0x10000000: 'MEM_SHARED', 0x20000000: 'MEM_EXECUTE',
  0x40000000: 'MEM_READ', 0x80000000: 'MEM_WRITE'
};

// Import-by-ordinal names used in the import hash. First the cross-checked
// ws2_32 / wsock32 / oleaut32 tables from peOrdinals.js (each DLL has its own
// table; wsock32 numbers differ from ws2_32 above 9). The imphash definition is
// the ordinal table of the reference Python PE library, which also names some
// ordinals that the cross-check left out (they differ between Windows builds or
// are missing from the second reference); IMPHASH_ONLY_ORDINALS carries exactly
// those names so the hash stays identical to the reference. They are used for
// the hash only, never shown as resolved names. Anything else hashes as "ord<N>".
const IMPHASH_ONLY_ORDINALS = {
  'ws2_32.dll': { 24: 'WSApSetPostRoutine', 25: 'FreeAddrInfoEx', 26: 'FreeAddrInfoExW', 27: 'FreeAddrInfoW', 28: 'GetAddrInfoExA', 29: 'GetAddrInfoExCancel', 30: 'GetAddrInfoExOverlappedResult', 31: 'GetAddrInfoExW', 32: 'GetAddrInfoW', 33: 'GetHostNameW', 34: 'GetNameInfoW', 35: 'InetNtopW', 36: 'InetPtonW', 37: 'ProcessSocketNotifications', 38: 'SetAddrInfoExA', 39: 'SetAddrInfoExW', 40: 'WPUCompleteOverlappedRequest', 41: 'WPUGetProviderPathEx', 42: 'WSAAccept', 43: 'WSAAddressToStringA', 44: 'WSAAddressToStringW', 45: 'WSAAdvertiseProvider', 46: 'WSACloseEvent', 47: 'WSAConnect', 48: 'WSAConnectByList', 49: 'WSAConnectByNameA', 50: 'WSAConnectByNameW', 58: 'WSACreateEvent', 59: 'WSADuplicateSocketA', 60: 'WSADuplicateSocketW', 61: 'WSAEnumNameSpaceProvidersA', 62: 'WSAEnumNameSpaceProvidersExA', 63: 'WSAEnumNameSpaceProvidersExW', 64: 'WSAEnumNameSpaceProvidersW', 65: 'WSAEnumNetworkEvents', 66: 'WSAEnumProtocolsA', 67: 'WSAEnumProtocolsW', 68: 'WSAEventSelect', 69: 'WSAGetOverlappedResult', 70: 'WSAGetQOSByName', 71: 'WSAGetServiceClassInfoA', 72: 'WSAGetServiceClassInfoW', 73: 'WSAGetServiceClassNameByClassIdA', 74: 'WSAGetServiceClassNameByClassIdW', 75: 'WSAHtonl', 76: 'WSAHtons', 77: 'WSAInstallServiceClassA', 78: 'WSAInstallServiceClassW', 79: 'WSAIoctl', 80: 'WSAJoinLeaf', 81: 'WSALookupServiceBeginA', 82: 'WSALookupServiceBeginW', 83: 'WSALookupServiceEnd', 84: 'WSALookupServiceNextA', 85: 'WSALookupServiceNextW', 86: 'WSANSPIoctl', 87: 'WSANtohl', 88: 'WSANtohs', 89: 'WSAPoll', 90: 'WSAProviderCompleteAsyncCall', 91: 'WSAProviderConfigChange', 92: 'WSARecv', 93: 'WSARecvDisconnect', 94: 'WSARecvFrom', 95: 'WSARemoveServiceClass', 96: 'WSAResetEvent', 97: 'WSASend', 98: 'WSASendDisconnect', 99: 'WSASendMsg', 100: 'WSASendTo', 117: 'WSASetEvent', 118: 'WSASetServiceA', 119: 'WSASetServiceW', 120: 'WSASocketA', 121: 'WSASocketW', 122: 'WSAStringToAddressA', 123: 'WSAStringToAddressW', 124: 'WSAUnadvertiseProvider', 125: 'WSAWaitForMultipleEvents', 126: 'WSCDeinstallProvider', 127: 'WSCDeinstallProvider32', 128: 'WSCDeinstallProviderEx', 129: 'WSCEnableNSProvider', 130: 'WSCEnableNSProvider32', 131: 'WSCEnumNameSpaceProviders32', 132: 'WSCEnumNameSpaceProvidersEx32', 133: 'WSCEnumProtocols', 134: 'WSCEnumProtocols32', 135: 'WSCEnumProtocolsEx', 136: 'WSCGetApplicationCategory', 137: 'WSCGetApplicationCategoryEx', 138: 'WSCGetProviderInfo', 139: 'WSCGetProviderInfo32', 140: 'WSCGetProviderPath', 141: 'WSCGetProviderPath32', 142: 'WSCInstallNameSpace', 143: 'WSCInstallNameSpace32', 144: 'WSCInstallNameSpaceEx', 145: 'WSCInstallNameSpaceEx2', 146: 'WSCInstallNameSpaceEx32', 147: 'WSCInstallProvider', 148: 'WSCInstallProvider64_32', 149: 'WSCInstallProviderAndChains64_32', 150: 'WSCInstallProviderEx', 152: 'WSCSetApplicationCategory', 153: 'WSCSetApplicationCategoryEx', 154: 'WSCSetProviderInfo', 155: 'WSCSetProviderInfo32', 156: 'WSCUnInstallNameSpace', 157: 'WSCUnInstallNameSpace32', 158: 'WSCUnInstallNameSpaceEx2', 159: 'WSCUpdateProvider', 160: 'WSCUpdateProvider32', 161: 'WSCUpdateProviderEx', 162: 'WSCWriteNameSpaceOrder', 163: 'WSCWriteNameSpaceOrder32', 164: 'WSCWriteProviderOrder', 165: 'WSCWriteProviderOrder32', 166: 'WSCWriteProviderOrderEx', 167: 'WahCloseApcHelper', 168: 'WahCloseHandleHelper', 169: 'WahCloseNotificationHandleHelper', 170: 'WahCloseSocketHandle', 171: 'WahCloseThread', 172: 'WahCompleteRequest', 173: 'WahCreateHandleContextTable', 174: 'WahCreateNotificationHandle', 175: 'WahCreateSocketHandle', 176: 'WahDestroyHandleContextTable', 177: 'WahDisableNonIFSHandleSupport', 178: 'WahEnableNonIFSHandleSupport', 179: 'WahEnumerateHandleContexts', 180: 'WahInsertHandleContext', 181: 'WahNotifyAllProcesses', 182: 'WahOpenApcHelper', 183: 'WahOpenCurrentThread', 184: 'WahOpenHandleHelper', 185: 'WahOpenNotificationHandleHelper', 186: 'WahQueueUserApc', 187: 'WahReferenceContextByHandle', 188: 'WahRemoveHandleContext', 189: 'WahWaitForNotification', 190: 'WahWriteLSPEvent', 191: 'freeaddrinfo', 192: 'getaddrinfo', 193: 'getnameinfo', 194: 'inet_ntop', 195: 'inet_pton' },
  'wsock32.dll': { 24: 'MigrateWinsockConfiguration', 1000: 'WSApSetPostRoutine', 1102: 'rcmd', 1103: 'rexec', 1104: 'rresvport', 1105: 'sethostname', 1106: 'dn_expand', 1115: 'GetNameByTypeA', 1116: 'GetNameByTypeW', 1130: 'NPLoadNameSpaces' },
  'oleaut32.dll': { 144: 'BSTR_UserFree64', 145: 'BSTR_UserMarshal64', 151: 'BSTR_UserSize64', 300: 'BSTR_UserUnmarshal64', 301: 'DllCanUnloadNow', 302: 'DllGetClassObject', 320: 'DllRegisterServer', 321: 'DllUnregisterServer', 324: 'LPSAFEARRAY_UserFree64', 328: 'LPSAFEARRAY_UserMarshal64', 350: 'LPSAFEARRAY_UserSize64', 351: 'LPSAFEARRAY_UserUnmarshal64', 352: 'OACreateTypeLib2', 353: 'SafeArrayAddRef', 354: 'SafeArrayReleaseData', 355: 'SafeArrayReleaseDescriptor', 356: 'SysAddRefString', 357: 'SysReleaseString', 358: 'VARIANT_UserFree64', 359: 'VARIANT_UserMarshal64', 380: 'VARIANT_UserSize64', 381: 'VARIANT_UserUnmarshal64', 444: 'OaEnablePerUserTLibRegistration', 445: 'HWND_UserFree', 446: 'HWND_UserMarshal', 447: 'HWND_UserSize', 448: 'HWND_UserUnmarshal', 449: 'HWND_UserFree64', 450: 'HWND_UserMarshal64', 451: 'HWND_UserSize64', 452: 'HWND_UserUnmarshal64', 500: 'OACleanup' },
};

function ordName(dllLower, ordinal) {
  const t = ORDINALS[dllLower];
  if (t && t[ordinal]) return t[ordinal];
  const x = IMPHASH_ONLY_ORDINALS[dllLower];
  if (x && x[ordinal]) return x[ordinal];
  return 'ord' + ordinal;
}

// Build an RVA->file-offset mapper from the section table.
function makeRvaToOffset(sections) {
  return function (rva) {
    for (const s of sections) {
      const size = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + size) {
        const off = rva - s.virtualAddress + s.rawPointer;
        return off;
      }
    }
    return -1;
  };
}

// ReadyToRun (.NET) images store Machine XOR an OS value (crossgen2 MachineOSOverride).
const R2R_OS = { 0x7b79: 'Linux', 0x4644: 'macOS', 0xadc4: 'FreeBSD', 0x1993: 'NetBSD', 0x1992: 'SunOS' };
function r2rMachine(machine, dotnet) {
  if (!dotnet || MACHINE[machine]) return null;
  for (const [x, os] of Object.entries(R2R_OS)) {
    const real = (machine ^ Number(x)) & 0xffff;
    if (real && MACHINE[real]) return { r2rMachine: { machine: real, os, raw: machine } };
  }
  return null;
}
function machineLabel(machine, dotnet) {
  if (MACHINE[machine]) return MACHINE[machine];
  const r = r2rMachine(machine, dotnet);
  if (r) return MACHINE[r.r2rMachine.machine] + ' (ReadyToRun image for ' + r.r2rMachine.os + ', raw Machine 0x' + machine.toString(16) + ')';
  return '0x' + machine.toString(16);
}

function truncatedCoff(bytes, eLfanew) {
  const r = new Reader(bytes, true);
  const coff = eLfanew + 4;
  const len = bytes.length;
  const unknownFields = [];
  const f16 = (o, n) => (coff + o + 2 <= len ? r.u16(coff + o) : (unknownFields.push(n), null));
  const f32 = (o, n) => (coff + o + 4 <= len ? r.u32(coff + o) : (unknownFields.push(n), null));
  const machine = f16(0, 'machine'), numSections = f16(2, 'numberOfSections'), timeDateStamp = f32(4, 'timeDateStamp');
  const characteristics = f16(18, 'characteristics');
  for (const n of ['magic', 'entryPoint', 'imageBase', 'sizeOfImage', 'sizeOfHeaders', 'subsystem', 'dllChars', 'dataDirectories', 'sections', 'imports', 'exports']) unknownFields.push(n);
  return {
    format: 'PE (truncated)', machine, machineName: machine == null ? 'unknown (outside the file)' : (MACHINE[machine] || '0x' + machine.toString(16)),
    numSections, timeDateStamp, characteristics, fileCharFlags: characteristics == null ? [] : decodeFlags(characteristics, FILE_CHARS),
    magic: null, isPE32Plus: false, linkerVersion: 'unknown', entryPoint: null, imageBase: null, sizeOfImage: null, sizeOfHeaders: null,
    subsystem: null, subsystemName: 'unknown (outside the file)', dllChars: null, dllCharFlags: [], dataDirs: [], sections: [], imports: [],
    importError: 'unknown: the file ends inside the COFF header', exports: { dllName: null, names: [], entries: [], forwarders: [] },
    overlaySize: 0, overlayOffset: len, endOfSectionData: len, trailingRegions: [], rich: parseRichHeader(bytes, eLfanew), eLfanew,
    truncated: { at: len, needed: eLfanew + 24, what: 'COFF file header' }, unknownFields, isDotNet: false, SEC_CHARS,
    warnings: ['File truncated at ' + len + ' bytes inside the COFF file header (needs ' + (eLfanew + 24) + '); later headers are unknown.']
  };
}

function parsePEImpl(bytes) {
  const warnings = [];
  const r = new Reader(bytes, true);
  if (bytes.length < 64) return { error: 'File too small to be a PE (< 64 bytes).' };
  if (r.u8(0) !== 0x4d || r.u8(1) !== 0x5a) {
    return { error: 'Not a PE: missing MZ DOS signature (first two bytes are not 4D 5A).' };
  }
  const eLfanew = r.u32(0x3c);
  if (eLfanew > 0 && eLfanew + 4 <= bytes.length && eLfanew + 24 > bytes.length && r.u32(eLfanew) === 0x00004550) {
    // PE signature present, COFF header cut off: report what is known, nothing invented
    return truncatedCoff(bytes, eLfanew);
  }
  if (eLfanew <= 0 || eLfanew + 24 > bytes.length) {
    return { error: 'Invalid e_lfanew (0x' + eLfanew.toString(16) + '): PE header out of range' + (eLfanew > 0 && eLfanew < 0x10000000 && eLfanew + 4 > bytes.length ? ' (file truncated at ' + bytes.length + ' bytes before the PE signature)' : '') + '.', truncated: eLfanew > 0 && eLfanew + 4 > bytes.length ? { at: bytes.length, needed: eLfanew + 24, what: 'PE signature and COFF header' } : null };
  }
  if (r.u32(eLfanew) !== 0x00004550) { // "PE\0\0"
    return { error: 'Missing PE signature ("PE\\0\\0") at e_lfanew 0x' + eLfanew.toString(16) + '.' };
  }

  // COFF File Header (20 bytes) at eLfanew+4
  const coffOff = eLfanew + 4;
  const machine = r.u16(coffOff + 0);
  const numSections = r.u16(coffOff + 2);
  const timeDateStamp = r.u32(coffOff + 4);
  const sizeOfOptional = r.u16(coffOff + 16);
  const characteristics = r.u16(coffOff + 18);

  // Optional Header at coffOff+20. A field that lies outside the file is unknown
  // (null, listed in unknownFields), never a default value.
  const optOff = coffOff + 20;
  const len = bytes.length;
  const unknownFields = [];
  const has = (off, size, name) => { if (off + size <= len) return true; unknownFields.push(name); return false; };
  const magic = has(optOff, 2, 'magic') ? r.u16(optOff + 0) : null;
  const isPE32Plus = magic === 0x20b;
  const linkerMajor = has(optOff + 2, 1, 'linkerMajor') ? r.u8(optOff + 2) : null;
  const linkerMinor = has(optOff + 3, 1, 'linkerMinor') ? r.u8(optOff + 3) : null;
  const entryPoint = has(optOff + 16, 4, 'entryPoint') ? r.u32(optOff + 16) : null;
  let imageBase, dirCountOff, dirStart, subsystem, dllChars, sizeOfImage, sizeOfHeaders;
  if (isPE32Plus || magic === 0x10b) {
    imageBase = isPE32Plus ? (has(optOff + 24, 8, 'imageBase') ? r.u64(optOff + 24) : null) : (has(optOff + 28, 4, 'imageBase') ? BigInt(r.u32(optOff + 28) >>> 0) : null);
    sizeOfImage = has(optOff + 56, 4, 'sizeOfImage') ? r.u32(optOff + 56) : null;
    sizeOfHeaders = has(optOff + 60, 4, 'sizeOfHeaders') ? r.u32(optOff + 60) : null;
    subsystem = has(optOff + 68, 2, 'subsystem') ? r.u16(optOff + 68) : null;
    dllChars = has(optOff + 70, 2, 'dllChars') ? r.u16(optOff + 70) : null;
    dirCountOff = optOff + (isPE32Plus ? 108 : 92);
    dirStart = optOff + (isPE32Plus ? 112 : 96);
  } else {
    if (magic !== null) warnings.push('Unknown optional header magic 0x' + magic.toString(16) + ' (not PE32/PE32+); directories not parsed.');
    imageBase = null; subsystem = null; dllChars = null; sizeOfImage = null; sizeOfHeaders = null;
    for (const n of ['imageBase', 'subsystem', 'dllChars', 'sizeOfImage', 'sizeOfHeaders']) if (!unknownFields.includes(n)) unknownFields.push(n);
    dirCountOff = optOff + 92; dirStart = optOff + 96;
  }
  const numRvaAndSizes = (magic === 0x10b || isPE32Plus) && has(dirCountOff, 4, 'numberOfRvaAndSizes') ? Math.min(r.u32(dirCountOff), 16) : 0;
  const dataDirs = [];
  for (let i = 0; i < numRvaAndSizes; i++) {
    if (dirStart + i * 8 + 8 > len) { unknownFields.push('dataDirectories[' + i + '..]'); break; }
    dataDirs.push({
      name: DIR_NAMES[i] || ('Dir' + i),
      va: r.u32(dirStart + i * 8),
      size: r.u32(dirStart + i * 8 + 4)
    });
  }

  // Section table at optOff + sizeOfOptional. NumberOfSections is capped by what
  // fits in the file (and the loader limit of 96); the excess is reported, not read.
  const secTableOff = optOff + sizeOfOptional;
  const secTableEnd = secTableOff + numSections * 40;
  let truncated = null;
  const optNeeded = optOff + (isPE32Plus ? 112 : magic === 0x10b ? 96 : 0) + numRvaAndSizes * 8;
  if (optOff + sizeOfOptional > len || optNeeded > len) truncated = { at: len, needed: Math.max(optOff + sizeOfOptional, optNeeded), what: 'optional header' };
  else if (secTableEnd > len) truncated = { at: len, needed: secTableEnd, what: numSections > Math.floor(len / 40) ? 'section table (NumberOfSections ' + numSections + ', larger than the whole file)' : 'section table' };
  const sections = [];
  const fit = Math.max(0, Math.floor((len - secTableOff) / 40));
  const maxSections = Math.min(numSections, 96, fit);
  if (numSections > maxSections) warnings.push('NumberOfSections is ' + numSections + ' but only ' + maxSections + ' section header(s) ' + (numSections > 96 && fit >= 96 ? 'are read (loader limit 96)' : 'fit in the file') + '.');
  // COFF string table (long section names "/4" -> ".debug_aranges" in MinGW / GCC images)
  const symPtr = r.u32(coffOff + 8), nSyms = r.u32(coffOff + 12);
  const strTab = symPtr && nSyms && symPtr + nSyms * 18 + 4 <= len ? symPtr + nSyms * 18 : -1;
  const strTabSize = strTab >= 0 ? r.u32(strTab) : 0;
  for (let i = 0; i < maxSections; i++) {
    const so = secTableOff + i * 40;
    let name = r.fixedStr(so, 8);
    let rawName;
    if (/^\/\d+$/.test(name) && strTab >= 0) {
      const o = parseInt(name.slice(1), 10);
      if (o >= 4 && o < strTabSize) { rawName = name; name = r.cstr(strTab + o, 256) || name; }
    }
    const virtualSize = r.u32(so + 8);
    const virtualAddress = r.u32(so + 12);
    const rawSize = r.u32(so + 16);
    const rawPointer = r.u32(so + 20);
    const chars = r.u32(so + 36);
    let ent = 0;
    if (rawPointer > 0 && rawSize > 0 && rawPointer + Math.min(rawSize, bytes.length - rawPointer) <= bytes.length) {
      ent = entropy(bytes, rawPointer, rawPointer + Math.min(rawSize, bytes.length - rawPointer));
    }
    sections.push({
      name, ...(rawName ? { rawName } : {}), virtualSize, virtualAddress, rawSize, rawPointer, characteristics: chars,
      entropy: ent,
      perm: ((chars & 0x40000000) ? 'R' : '-') + ((chars & 0x80000000) ? 'W' : '-') + ((chars & 0x20000000) ? 'X' : '-')
    });
  }

  const rvaToOff = makeRvaToOffset(sections);

  // ---- Imports (data dir 1) ----
  const imports = [];
  let importError = null;
  const impDir = dataDirs[1];
  if (impDir && impDir.va) {
    const base = rvaToOff(impDir.va);
    if (base < 0) {
      importError = 'Import directory RVA 0x' + impDir.va.toString(16) + ' not mapped to any section.';
    } else {
      for (let d = 0; d < 1024; d++) {
        const desc = base + d * 20;
        if (desc + 20 > bytes.length) break;
        const oft = r.u32(desc + 0);
        const nameRva = r.u32(desc + 12);
        const ft = r.u32(desc + 16);
        if (oft === 0 && nameRva === 0 && ft === 0) break; // null terminator
        const nameOff = rvaToOff(nameRva);
        const dllName = nameOff >= 0 ? r.cstr(nameOff, 256) : '(unmapped)';
        const thunkRva = oft || ft;
        const funcs = [];
        const thunkBase = rvaToOff(thunkRva);
        if (thunkBase >= 0) {
          const step = isPE32Plus ? 8 : 4;
          for (let t = 0; t < 8192; t++) {
            const tOff = thunkBase + t * step;
            if (tOff + step > bytes.length) break;
            let value, isOrdinal, ordinal;
            if (isPE32Plus) {
              value = r.u64(tOff);
              if (value === 0n) break;
              isOrdinal = (value & 0x8000000000000000n) !== 0n;
              ordinal = Number(value & 0xffffn);
              value = Number(value & 0x7fffffffn);
            } else {
              value = r.u32(tOff);
              if (value === 0) break;
              isOrdinal = (value & 0x80000000) !== 0;
              ordinal = value & 0xffff;
              value = value & 0x7fffffff;
            }
            if (isOrdinal) {
              funcs.push({ name: null, ordinal });
            } else {
              const ibnOff = rvaToOff(value);
              if (ibnOff >= 0) {
                const fname = r.cstr(ibnOff + 2, 256);
                funcs.push({ name: fname, ordinal: null });
              } else {
                funcs.push({ name: '(unmapped)', ordinal: null });
              }
            }
          }
        }
        imports.push({ dll: dllName, funcs });
      }
    }
  }

  // ---- Exports (data dir 0) ----
  // every export: ordinal, RVA, name (null for NONAME) and forwarder target
  const exportsObj = { dllName: null, names: [], entries: [], forwarders: [] };
  const expDir = dataDirs[0];
  if (expDir && expDir.va) {
    const base = rvaToOff(expDir.va);
    if (base >= 0) {
      const nameRva = r.u32(base + 12);
      const nameOff = rvaToOff(nameRva);
      if (nameOff >= 0) exportsObj.dllName = r.cstr(nameOff, 256);
      const ordBase = r.u32(base + 16);
      let numFuncs = r.u32(base + 20);
      let numNames = r.u32(base + 24);
      const afOff = rvaToOff(r.u32(base + 28));
      const anOff = rvaToOff(r.u32(base + 32));
      const aoOff = rvaToOff(r.u32(base + 36));
      const byIndex = new Map();
      if (anOff >= 0 && aoOff >= 0) {
        const fitN = Math.min(Math.floor((len - anOff) / 4), Math.floor((len - aoOff) / 2));
        if (numNames > fitN) { warnings.push('Export directory claims ' + numNames + ' names, ' + fitN + ' fit in the file.'); numNames = Math.max(0, fitN); }
        for (let i = 0; i < numNames; i++) {
          const sOff = rvaToOff(r.u32(anOff + i * 4));
          const nm = sOff >= 0 ? r.cstr(sOff, 512) : null;
          if (nm != null) exportsObj.names.push(nm);
          const idx = r.u16(aoOff + i * 2);
          if (!byIndex.has(idx)) byIndex.set(idx, []);
          byIndex.get(idx).push(nm);
        }
      }
      if (afOff >= 0) {
        const fitF = Math.floor((len - afOff) / 4);
        if (numFuncs > fitF) { warnings.push('Export directory claims ' + numFuncs + ' functions, ' + fitF + ' fit in the file.'); numFuncs = Math.max(0, fitF); }
        for (let i = 0; i < numFuncs; i++) {
          const rva = r.u32(afOff + i * 4);
          if (rva === 0) continue;
          let forwarder = null;
          if (rva >= expDir.va && rva < expDir.va + expDir.size) { const fo = rvaToOff(rva); forwarder = fo >= 0 ? r.cstr(fo, 512) : '(unmapped)'; }
          for (const nm of byIndex.get(i) || [null]) {
            const e = { ordinal: ordBase + i, rva, name: nm, forwarder };
            exportsObj.entries.push(e);
            if (forwarder) exportsObj.forwarders.push(e);
          }
        }
      }
    }
  }

  // ---- Overlay (data after last raw section) ----
  let endOfData = sizeOfHeaders || 0;
  for (const s of sections) {
    if (s.rawPointer > 0 && s.rawSize > 0) endOfData = Math.max(endOfData, s.rawPointer + s.rawSize);
  }
  if (!truncated && endOfData > len) truncated = { at: len, needed: endOfData, what: 'section data' };
  // Structures that legitimately follow the last section are their own regions, not
  // overlay: the Authenticode certificate table and the COFF symbol + string table.
  const trailingRegions = [];
  const sec = dataDirs[4];
  if (sec && sec.va && sec.size && sec.va >= endOfData && sec.va < len) trailingRegions.push({ kind: 'certificate', offset: sec.va, size: Math.min(sec.size, len - sec.va) });
  if (strTab >= 0 && symPtr >= endOfData) trailingRegions.push({ kind: 'symbols', offset: symPtr, size: Math.min(len, strTab + Math.max(4, strTabSize)) - symPtr });
  trailingRegions.sort((a, b) => a.offset - b.offset);
  let overlayStart = Math.min(endOfData, len);
  for (const g of trailingRegions) {
    // a region directly after the data (allowing alignment padding of zero bytes)
    if (g.offset < overlayStart || g.offset - overlayStart > 15) break;
    let pad = true;
    for (let i = overlayStart; i < g.offset; i++) if (bytes[i] !== 0) { pad = false; break; }
    if (!pad) break;
    overlayStart = g.offset + g.size;
  }
  // trailing zero padding (up to 15 bytes) after the last known region is not overlay either
  if (overlayStart < len && len - overlayStart <= 15 && trailingRegions.length) {
    let z = true;
    for (let i = overlayStart; i < len; i++) if (bytes[i] !== 0) { z = false; break; }
    if (z) overlayStart = len;
  }
  const overlaySize = len > overlayStart ? len - overlayStart : 0;

  // ---- Rich header ----
  const rich = parseRichHeader(bytes, eLfanew);

  // ---- ReadyToRun: CLR header ManagedNativeHeader pointing to a READYTORUN_HEADER ('RTR\0') ----
  // Detects Windows-targeted R2R images too (their Machine field is not OS-XORed).
  let r2r = r2rMachine(machine, !!(dataDirs[14] && dataDirs[14].va));
  if (!r2r && dataDirs[14] && dataDirs[14].va) {
    try {
      const toOff = makeRvaToOffset(sections);
      const clr = toOff(dataDirs[14].va);
      if (clr >= 0 && clr + 72 <= len) {
        const mnRva = bytes[clr + 64] | (bytes[clr + 65] << 8) | (bytes[clr + 66] << 16) | (bytes[clr + 67] << 24);
        const mo = mnRva ? toOff(mnRva >>> 0) : -1;
        if (mo >= 0 && mo + 4 <= len && bytes[mo] === 0x52 && bytes[mo + 1] === 0x54 && bytes[mo + 2] === 0x52 && bytes[mo + 3] === 0) {
          r2r = { r2rMachine: { machine, os: 'Windows', raw: machine } };
        }
      }
    } catch { /* malformed CLR header: no R2R claim */ }
  }

  return {
    format: isPE32Plus ? 'PE32+' : (magic === 0x10b ? 'PE32' : 'PE?'),
    machine, machineName: machineLabel(machine, !!(dataDirs[14] && dataDirs[14].va)), ...(r2r || {}),
    numSections, timeDateStamp, characteristics,
    fileCharFlags: decodeFlags(characteristics, FILE_CHARS),
    magic, isPE32Plus, linkerVersion: linkerMajor == null ? 'unknown' : linkerMajor + '.' + (linkerMinor == null ? '?' : linkerMinor),
    entryPoint, imageBase, sizeOfImage, sizeOfHeaders,
    subsystem, subsystemName: subsystem == null ? 'unknown (outside the file)' : (SUBSYSTEM[subsystem] || ('0x' + subsystem.toString(16))),
    dllChars, dllCharFlags: dllChars == null ? [] : decodeFlags(dllChars, DLL_CHARS),
    dataDirs, sections, imports, importError, exports: exportsObj,
    overlaySize, overlayOffset: overlayStart, endOfSectionData: endOfData, trailingRegions, rich, eLfanew,
    truncated, unknownFields,
    isDotNet: !!(dataDirs[14] && dataDirs[14].va),
    SEC_CHARS, warnings
  };
}

/**
 * Parse the Rich header that MSVC places between the DOS stub and the PE header.
 * Returns null if absent. XOR-decodes with the trailing key, recovers comp.id
 * entries, and the SizeOfData/hash inputs.
 */
export function parseRichHeader(bytes, eLfanew) {
  const r = new Reader(bytes, true);
  // Find "Rich" marker before eLfanew
  let richOff = -1;
  for (let i = eLfanew - 4; i >= 0x40; i--) {
    if (r.u8(i) === 0x52 && r.u8(i + 1) === 0x69 && r.u8(i + 2) === 0x63 && r.u8(i + 3) === 0x68) { // "Rich"
      richOff = i; break;
    }
  }
  if (richOff < 0) return null;
  const key = r.u32(richOff + 4);
  // Walk backwards decoding u32 until we find DanS (0x536e6144) XORed with key
  let dansOff = -1;
  for (let i = richOff - 4; i >= 0x40; i -= 4) {
    if ((r.u32(i) ^ key) === 0x536e6144) { dansOff = i; break; }
  }
  if (dansOff < 0) return null;
  // Decoded entries between DanS+16 and richOff (first 16 bytes after DanS are
  // padding zeros in cleartext)
  const entries = [];
  for (let i = dansOff + 16; i + 8 <= richOff; i += 8) {
    const compid = (r.u32(i) ^ key) >>> 0;
    const count = (r.u32(i + 4) ^ key) >>> 0;
    const prodId = (compid >>> 16) & 0xffff;
    const buildId = compid & 0xffff;
    entries.push({ prodId, buildId, count });
  }
  // Clear (decoded) bytes from DanS through end of comp.id array (excludes "Rich")
  const clearLen = richOff - dansOff;
  const clear = new Uint8Array(clearLen);
  for (let i = 0; i < clearLen; i += 4) {
    const v = (r.u32(dansOff + i) ^ key) >>> 0;
    clear[i] = v & 0xff; clear[i + 1] = (v >>> 8) & 0xff;
    clear[i + 2] = (v >>> 16) & 0xff; clear[i + 3] = (v >>> 24) & 0xff;
  }
  return {
    offset: dansOff, key, entries,
    clearBytes: clear,
    hash: md5Hex(clear) // md5 of the XOR-cleared Rich header (DanS..comp.ids)
  };
}

/**
 * Standard pefile imphash input from a parsed PE's import table:
 * { parts: ['dll.func', ...], string: parts joined with ',' } or null.
 */
export function importHashString(imports) {
  if (!imports || imports.length === 0) return null;
  const parts = [];
  for (const imp of imports) {
    let lib = (imp.dll || '').toLowerCase();
    const dot = lib.lastIndexOf('.');
    if (dot >= 0) {
      const ext = lib.slice(dot + 1);
      if (ext === 'dll' || ext === 'ocx' || ext === 'sys') lib = lib.slice(0, dot);
    }
    for (const f of imp.funcs) {
      let fn;
      if (f.name != null) fn = f.name.toLowerCase();
      else fn = ordName((imp.dll || '').toLowerCase(), f.ordinal).toLowerCase();
      parts.push(lib + '.' + fn);
    }
  }
  if (parts.length === 0) return null;
  return { parts, string: parts.join(',') };
}

/** Standard pefile imphash (32-char MD5 hex) or null if there are no imports. */
export function computeImphash(imports) {
  const s = importHashString(imports);
  if (!s) return null;
  return md5Hex(new TextEncoder().encode(s.string));
}

// Parsed once per bytes object: a recipe or the File Analyzer runs many ops on one file.
// The result is shared, treat it as read-only.
export const parsePE = memoByBytes(parsePEImpl);
