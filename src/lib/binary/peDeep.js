/**
 * Deep PE (Portable Executable) structure analysis - browser and Node safe, pure JS.
 *
 * Builds on parsePE() from peParser.js and adds everything that is pure
 * structure walking: resource tree, version info, manifest, icons, TLS,
 * delay/bound imports, debug directory, load configuration, relocations,
 * exception table, per-section hashes, checksum, entry point, Rich header
 * validation, export extras and an anomaly engine.
 *
 * Structured entry point: analyzePEDeep(bytes) -> plain object (synchronous;
 * all hashing uses synchronous JS implementations). Individual structured
 * helpers (peResources, peVersionInfo, ...) take a Uint8Array as well.
 * Report functions take the catalogue's single string input and return a
 * readable multi-line string; they never throw.
 *
 * Every offset read is bounds-checked. Malformed input yields partial results
 * and entries in `warnings`; nothing is silently capped - when a structure
 * claims an absurd count, parsing stops at the end of the available data and a
 * warning says so.
 *
 * Field layouts follow the Microsoft PE/COFF specification and winnt.h.
 */

import { sha1 as nobleSha1 } from '@noble/hashes/legacy.js';
import { Reader, toBytes, md5Hex, sha256Hex, bytesToHex, entropy, decodeFlags, memoByBytes } from './binUtils.js';
import { parsePE } from './peParser.js';
import { ORDINALS, RICH_PRODIDS, RICH_COMPIDS, LANG_NAMES, SUBLANG_NAMES } from './peOrdinals.js';
import { computeAuthentihash } from './authenticode.js';
import { identifyFile } from './fileIdentify.js';
import { carveScanStrict } from '../forensics/forensicsOps.js';
import { trimEndNul } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
export function sha1Hex(bytes) { return bytesToHex(nobleSha1(bytes)); }

/** Pearson chi-square of the byte histogram against a uniform distribution. */
export function chiSquare(bytes, from = 0, to = bytes.length) {
  const n = to - from;
  if (n <= 0) return 0;
  const freq = new Float64Array(256);
  for (let i = from; i < to; i++) freq[bytes[i]]++;
  const exp = n / 256;
  let chi = 0;
  for (let v = 0; v < 256; v++) { const d = freq[v] - exp; chi += d * d / exp; }
  return chi;
}

function h32(v) { return '0x' + ((Number(v) >>> 0).toString(16)).padStart(8, '0'); }
function hx(v) { return '0x' + (typeof v === 'bigint' ? v.toString(16) : (Number(v) >>> 0).toString(16)); }

function fmtTime(sec) {
  if (!sec) return '0 (not set)';
  const d = new Date(sec * 1000);
  if (isNaN(d.getTime())) return String(sec);
  return d.toISOString().replace('.000Z', 'Z') + ' (' + h32(sec) + ')';
}

function align(v, a) { return a > 0 ? Math.ceil(v / a) * a : v; }

function isPrintableAscii(s) { return /^[\x20-\x7e]*$/.test(s); }

const RES_TYPES = {
  1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 7: 'FONTDIR',
  8: 'FONT', 9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR',
  14: 'GROUP_ICON', 16: 'VERSION', 17: 'DLGINCLUDE', 19: 'PLUGPLAY', 20: 'VXD',
  21: 'ANICURSOR', 22: 'ANIICON', 23: 'HTML', 24: 'MANIFEST'
};

const DEBUG_TYPES = {
  0: 'UNKNOWN', 1: 'COFF', 2: 'CODEVIEW', 3: 'FPO', 4: 'MISC', 5: 'EXCEPTION', 6: 'FIXUP',
  7: 'OMAP_TO_SRC', 8: 'OMAP_FROM_SRC', 9: 'BORLAND', 10: 'RESERVED10', 11: 'CLSID',
  12: 'VC_FEATURE', 13: 'POGO', 14: 'ILTCG', 15: 'MPX', 16: 'REPRO',
  17: 'EMBEDDED_PORTABLE_PDB', 18: 'SPGO', 19: 'PDBCHECKSUM', 20: 'EX_DLLCHARACTERISTICS'
};

const EX_DLL_CHARS = {
  0x01: 'CET_COMPAT', 0x02: 'CET_COMPAT_STRICT_MODE', 0x04: 'CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE',
  0x08: 'CET_DYNAMIC_APIS_ALLOW_IN_PROC', 0x10: 'CET_RESERVED_1', 0x20: 'CET_RESERVED_2',
  0x40: 'FORWARD_CFI_COMPAT', 0x80: 'HOTPATCH_COMPATIBLE'
};

const GUARD_FLAGS = {
  0x00000100: 'CF_INSTRUMENTED', 0x00000200: 'CFW_INSTRUMENTED', 0x00000400: 'CF_FUNCTION_TABLE_PRESENT',
  0x00000800: 'SECURITY_COOKIE_UNUSED', 0x00001000: 'PROTECT_DELAYLOAD_IAT',
  0x00002000: 'DELAYLOAD_IAT_IN_ITS_OWN_SECTION', 0x00004000: 'CF_EXPORT_SUPPRESSION_INFO_PRESENT',
  0x00008000: 'CF_ENABLE_EXPORT_SUPPRESSION', 0x00010000: 'CF_LONGJUMP_TABLE_PRESENT',
  0x00020000: 'RF_INSTRUMENTED', 0x00040000: 'RF_ENABLE', 0x00080000: 'RF_STRICT',
  0x00100000: 'RETPOLINE_PRESENT', 0x00400000: 'EH_CONTINUATION_TABLE_PRESENT',
  0x00800000: 'XFG_ENABLED', 0x01000000: 'CASTGUARD_PRESENT', 0x02000000: 'MEMCPY_PRESENT'
};

const RELOC_TYPES = {
  0: 'ABSOLUTE', 1: 'HIGH', 2: 'LOW', 3: 'HIGHLOW', 4: 'HIGHADJ', 5: 'MACHINE_SPECIFIC_5',
  6: 'RESERVED', 7: 'MACHINE_SPECIFIC_7', 8: 'MACHINE_SPECIFIC_8', 9: 'MACHINE_SPECIFIC_9',
  10: 'DIR64', 11: 'HIGH3ADJ'
};

const VS_FF = { 0x01: 'DEBUG', 0x02: 'PRERELEASE', 0x04: 'PATCHED', 0x08: 'PRIVATEBUILD', 0x10: 'INFOINFERRED', 0x20: 'SPECIALBUILD' };
const VOS_HI = { 0x0000: 'UNKNOWN', 0x0001: 'DOS', 0x0002: 'OS2_16', 0x0003: 'OS2_32', 0x0004: 'NT', 0x0005: 'WINCE' };
const VOS_LO = { 0x0000: 'BASE', 0x0001: 'WINDOWS16', 0x0002: 'PM16', 0x0003: 'PM32', 0x0004: 'WINDOWS32' };
const VFT = { 0: 'UNKNOWN', 1: 'APP', 2: 'DLL', 3: 'DRV', 4: 'FONT', 5: 'VXD', 7: 'STATIC_LIB' };
const VFT2_DRV = { 1: 'PRINTER', 2: 'KEYBOARD', 3: 'LANGUAGE', 4: 'DISPLAY', 5: 'MOUSE', 6: 'NETWORK', 7: 'SYSTEM', 8: 'INSTALLABLE', 9: 'SOUND', 10: 'COMM', 11: 'INPUTMETHOD', 12: 'VERSIONED_PRINTER' };
const VFT2_FONT = { 1: 'RASTER', 2: 'VECTOR', 3: 'TRUETYPE' };

// Well-known supportedOS GUIDs from the application manifest documentation.
const SUPPORTED_OS = {
  '{e2011457-1546-43c5-a5fe-008deee3d3f0}': 'Windows Vista / Server 2008',
  '{35138b9a-5d96-4fbd-8e2d-a2440225f93a}': 'Windows 7 / Server 2008 R2',
  '{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}': 'Windows 8 / Server 2012',
  '{1f676c76-80e1-4239-95bb-83d0f6d0da78}': 'Windows 8.1 / Server 2012 R2',
  '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}': 'Windows 10 / Windows 11 / Server 2016+'
};

// Section names commonly produced by executable packers / protectors.
const PACKER_SECTIONS = new Set([
  'upx0', 'upx1', 'upx2', 'upx3', 'upx!', '.upx0', '.upx1', '.aspack', '.adata', 'aspack',
  '.mpress1', '.mpress2', '.petite', 'pec1', 'pec2', 'pecompact2', '.pec', '.pec1', '.pec2',
  '.themida', '.winlice', '.vmp0', '.vmp1', '.vmp2', '.nsp0', '.nsp1', '.nsp2', 'nsp0', 'nsp1', 'nsp2',
  '.enigma1', '.enigma2', '.packed', '.rlpack', '.yp', '.y0da', 'fsg!', '.perplex', '.spack',
  '.svkp', '.taz', '.boom', 'kkrunchy', '.maskpe', '.ccg', '.charmve', 'bitarts', '.neolite',
  '.neolit', 'pebundle', '.mew', 'mew', '.wwpack', '.wwp32', '.shrink1', '.shrink2', '.shrink3',
  '.sforce3', 'pelock', '.pelock', '.dyamarc', '.epack',
  '.lzmadec', 'krypton', '.krypton', '.gentee', '.vmprotect'
]);
// '.stab', '.stabstr', '.ndata' and '.imrsiv' are not packers; remove them from the packer set.
['.stab', '.stabstr', '.ndata', '.imrsiv'].forEach((n) => PACKER_SECTIONS.delete(n));

const STANDARD_SECTIONS = new Set([
  '.text', '.data', '.rdata', '.bss', '.idata', '.edata', '.pdata', '.xdata', '.rsrc', '.reloc',
  '.tls', '.crt', '.debug', '.didat', '.gfids', '.giats', '.gljmp', '.gehcont', '.00cfg', '.retplne',
  '.voltbl', '.textbss', '.sxdata', '.orpc', '.fptable', '.cormeta', '.sdata', '.srdata', '.nep',
  '.mrdata', '.detourc', '.detourd', '.wpp_sf', 'init', 'page', 'pagelk', '.ndata', '.stab',
  '.stabstr', '.buildid', '.eh_fram', '.rodata', '.data1', '.tls$', '.code', 'code', 'data', 'bss',
  '.itext', '.didata', '.edata', '.qtmetad', '.hexpthk', '.a64xrm', '.rtc', '.imrsiv', 'fothk',
  'gfids', '.shared', '.ctors', '.dtors', '.jcr', '.drectve', '.idata$', '_rdata', '.msvcjmc',
  '.rodata', 'minatl', '.atl', '.dll'
]);

// ---------------------------------------------------------------------------
// Context: parsePE + extra header fields + a careful RVA mapper
// ---------------------------------------------------------------------------
function buildContext(bytes) {
  const pe = parsePE(bytes);
  if (pe.error) return { error: pe.error };
  const r = new Reader(bytes, true);
  const warnings = [];
  const coffOff = pe.eLfanew + 4;
  const sizeOfOptional = r.u16(coffOff + 16);
  const optOff = coffOff + 20;
  const sectionAlignment = r.u32(optOff + 32);
  const fileAlignment = r.u32(optOff + 36);
  const checksumOff = optOff + 64;
  const headerChecksum = r.u32(checksumOff);
  const numRvaRaw = r.u32(optOff + (pe.isPE32Plus ? 108 : 92));
  const secTableOff = optOff + sizeOfOptional;
  const imageBase = typeof pe.imageBase === 'bigint' ? pe.imageBase : BigInt(pe.imageBase || 0);

  const secs = pe.sections.map((s) => ({
    ...s,
    adjRaw: fileAlignment >= 0x200 ? Math.floor(s.rawPointer / 0x200) * 0x200 : s.rawPointer
  }));
  const firstSecVA = secs.reduce((m, s) => (s.virtualAddress && s.virtualAddress < m ? s.virtualAddress : m), Infinity);

  // Returns a file offset for an RVA whose bytes are physically present in the
  // file, or -1 when the RVA maps nowhere / only to zero-filled virtual memory.
  function rvaToOff(rva) {
    if (!Number.isFinite(rva) || rva < 0) return -1;
    for (const s of secs) {
      const vext = Math.max(s.virtualSize || 0, s.rawSize || 0);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + vext) {
        const delta = rva - s.virtualAddress;
        if (delta >= s.rawSize) return -1;
        const off = s.adjRaw + delta;
        return off < bytes.length ? off : -1;
      }
    }
    const hdrLimit = Math.min(Number.isFinite(firstSecVA) ? firstSecVA : Infinity, Math.max(pe.sizeOfHeaders || 0, 0x1000));
    if (rva < hdrLimit && rva < bytes.length) return rva;
    return -1;
  }
  function sectionForRva(rva) {
    for (const s of secs) {
      const vext = Math.max(s.virtualSize || 0, s.rawSize || 0);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + vext) return s;
    }
    return null;
  }
  function vaToRva(va) {
    const v = typeof va === 'bigint' ? va : BigInt(va);
    const d = v - imageBase;
    if (d < 0n || d > 0xffffffffn) return -1;
    return Number(d);
  }
  function dir(i) { return pe.dataDirs[i] || { va: 0, size: 0 }; }
  function ptrAt(off) { return pe.isPE32Plus ? r.u64(off) : BigInt(r.u32(off)); }
  function utf16(off, maxChars, limit = bytes.length) {
    let s = '';
    for (let i = 0; i < maxChars; i++) {
      const o = off + i * 2;
      if (o + 2 > limit || o + 2 > bytes.length) break;
      const c = bytes[o] | (bytes[o + 1] << 8);
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }
  return {
    bytes, r, pe, warnings, optOff, checksumOff, headerChecksum, sectionAlignment, fileAlignment,
    numRvaRaw, secTableOff, sizeOfOptional, imageBase, secs, rvaToOff, sectionForRva, vaToRva, dir, ptrAt, utf16
  };
}

function safe(ctx, label, fn, fallback) {
  try { return fn(); } catch (e) {
    ctx.warnings.push(label + ': parse error (' + (e && e.message ? e.message : String(e)) + '), partial result.');
    return fallback;
  }
}

// ---------------------------------------------------------------------------
// content sniffing
// ---------------------------------------------------------------------------
function startsWith(b, sig, at = 0) {
  if (b.length < at + sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (b[at + i] !== sig[i]) return false;
  return true;
}

export function sniffContent(b) {
  if (!b || b.length === 0) return { kind: 'empty', label: 'Empty' };
  if (b[0] === 0x4d && b[1] === 0x5a) {
    if (b.length >= 0x40) {
      const lf = (b[0x3c] | (b[0x3d] << 8) | (b[0x3e] << 16) | (b[0x3f] << 24)) >>> 0;
      if (lf + 4 <= b.length && b[lf] === 0x50 && b[lf + 1] === 0x45 && b[lf + 2] === 0 && b[lf + 3] === 0) {
        return { kind: 'pe', label: 'Embedded PE executable (MZ + PE signature)', executable: true };
      }
    }
    return { kind: 'mz', label: 'MZ / DOS executable header', executable: true };
  }
  if (startsWith(b, [0x7f, 0x45, 0x4c, 0x46])) return { kind: 'elf', label: 'ELF executable', executable: true };
  if (startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06])) return { kind: 'zip', label: 'ZIP archive', compressed: true };
  if (startsWith(b, [0x4d, 0x53, 0x43, 0x46])) return { kind: 'cab', label: 'Microsoft Cabinet (CAB) archive', compressed: true };
  if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { kind: '7z', label: '7z archive', compressed: true };
  if (startsWith(b, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return { kind: 'rar', label: 'RAR archive', compressed: true };
  if (startsWith(b, [0x1f, 0x8b])) return { kind: 'gzip', label: 'gzip compressed data', compressed: true };
  if (startsWith(b, [0x42, 0x5a, 0x68])) return { kind: 'bzip2', label: 'bzip2 compressed data', compressed: true };
  if (startsWith(b, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return { kind: 'xz', label: 'xz compressed data', compressed: true };
  if (startsWith(b, [0x28, 0xb5, 0x2f, 0xfd])) return { kind: 'zstd', label: 'Zstandard compressed data', compressed: true };
  if (startsWith(b, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return { kind: 'png', label: 'PNG image', image: true, compressed: true };
  if (startsWith(b, [0xff, 0xd8, 0xff])) return { kind: 'jpeg', label: 'JPEG image', image: true, compressed: true };
  if (startsWith(b, [0x47, 0x49, 0x46, 0x38])) return { kind: 'gif', label: 'GIF image', image: true, compressed: true };
  if (startsWith(b, [0x42, 0x4d]) && b.length >= 14) return { kind: 'bmp', label: 'BMP image file', image: true };
  if (startsWith(b, [0x00, 0x00, 0x01, 0x00])) return { kind: 'ico', label: 'ICO icon file', image: true };
  if (startsWith(b, [0x28, 0x00, 0x00, 0x00]) && b.length >= 40) return { kind: 'dib', label: 'Device-independent bitmap (BITMAPINFOHEADER)', image: true };
  if (startsWith(b, [0x25, 0x50, 0x44, 0x46])) return { kind: 'pdf', label: 'PDF document' };
  if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return { kind: 'ole', label: 'OLE2 compound document (Office 97-2003 / MSI)' };
  if (startsWith(b, [0x4d, 0x53, 0x46, 0x54])) return { kind: 'tlb', label: 'Type library (MSFT)' };
  if (startsWith(b, [0x7b, 0x5c, 0x72, 0x74, 0x66])) return { kind: 'rtf', label: 'RTF document' };
  if (startsWith(b, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return { kind: 'lnk', label: 'Windows shortcut (LNK)' };
  if (startsWith(b, [0x00, 0x61, 0x73, 0x6d])) return { kind: 'wasm', label: 'WebAssembly module', executable: true };
  if (startsWith(b, [0x4d, 0x50, 0x44, 0x42])) return { kind: 'mpdb', label: 'Embedded portable PDB (MPDB)' };
  if (startsWith(b, [0x42, 0x53, 0x4a, 0x42])) return { kind: 'clrmeta', label: '.NET metadata root (BSJB)' };
  if (startsWith(b, [0x52, 0x49, 0x46, 0x46])) return { kind: 'riff', label: 'RIFF container (WAV / AVI / ANI)' };
  // text: UTF-16LE?
  let text = null;
  const sampleLen = Math.min(b.length, 4096);
  let utf16Like = 0;
  for (let i = 1; i < sampleLen; i += 2) if (b[i] === 0) utf16Like++;
  if ((b[0] === 0xff && b[1] === 0xfe) || (sampleLen >= 8 && utf16Like > sampleLen * 0.4)) {
    let s = '';
    for (let i = (b[0] === 0xff && b[1] === 0xfe) ? 2 : 0; i + 1 < sampleLen; i += 2) s += String.fromCharCode(b[i] | (b[i + 1] << 8));
    text = { s, enc: 'UTF-16LE' };
  } else {
    let printable = 0;
    for (let i = 0; i < sampleLen; i++) {
      const c = b[i];
      if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 || c >= 0x80) printable++;
    }
    if (printable >= sampleLen * 0.95) {
      let s = '';
      for (let i = 0; i < sampleLen; i++) s += String.fromCharCode(b[i]);
      text = { s, enc: 'ASCII/UTF-8' };
    }
  }
  if (text) {
    const s = text.s.replace(/^﻿|^\xef\xbb\xbf/, '').trimStart();
    const low = s.toLowerCase();
    if (/^<\?xml/.test(low)) return { kind: 'xml', label: 'XML text (' + text.enc + ')', text: true };
    if (/^<!doctype html|^<html/.test(low)) return { kind: 'html', label: 'HTML text (' + text.enc + ')', text: true };
    if (/^#!/.test(s)) return { kind: 'script', label: 'Script with shebang (' + text.enc + ')', text: true, script: true };
    if (/^@echo\s+off|\bcmd(\.exe)?\s+\/c\b/i.test(s)) return { kind: 'script', label: 'Batch / command script (' + text.enc + ')', text: true, script: true };
    if (/powershell|invoke-expression|\biex\b|frombase64string|new-object\s+net\.webclient|start-process/i.test(s)) return { kind: 'script', label: 'PowerShell-like script text (' + text.enc + ')', text: true, script: true };
    if (/wscript\.|createobject\s*\(|\bdim\s+\w+|activexobject|<script/i.test(s)) return { kind: 'script', label: 'VBScript / JScript text (' + text.enc + ')', text: true, script: true };
    if (/^[A-Za-z0-9+/=\s]{64,}$/.test(s.slice(0, 1024)) && s.replace(/\s/g, '').length >= 64) return { kind: 'base64', label: 'Base64-looking text (' + text.enc + ')', text: true };
    return { kind: 'text', label: 'Text (' + text.enc + ')', text: true };
  }
  return { kind: 'data', label: 'Binary data (no known signature)' };
}

// ---------------------------------------------------------------------------
// language names
// ---------------------------------------------------------------------------
function titleCase(s) { return s.toLowerCase().split('_').map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(' '); }
export function languageName(langId) {
  const primary = langId & 0x3ff;
  const sub = (langId >>> 10) & 0x3f;
  const ln = LANG_NAMES[primary];
  const sn = SUBLANG_NAMES[primary] ? SUBLANG_NAMES[primary][sub] : undefined;
  const lang = ln ? titleCase(ln) : 'Unknown language 0x' + primary.toString(16);
  return { primary, sub, lang, sublang: sn || ('0x' + sub.toString(16)), text: lang + ' (' + (sn || ('sublang 0x' + sub.toString(16))) + ')' };
}

// ---------------------------------------------------------------------------
// 1. Resource tree
// ---------------------------------------------------------------------------
const LARGE_RESOURCE = 1024 * 1024;
const STRUCTURED_TYPES = {
  1: 'Cursor image', 2: 'Bitmap (DIB)', 3: 'Icon image', 4: 'Menu template', 5: 'Dialog template',
  6: 'String table block', 7: 'Font directory', 9: 'Accelerator table', 11: 'Message table',
  12: 'Cursor group directory', 14: 'Icon group directory', 16: 'VS_VERSIONINFO structure', 24: 'Application manifest (XML)'
};

function walkResources(ctx) {
  const { r, bytes, warnings } = ctx;
  const d = ctx.dir(2);
  const out = { present: false, rva: d.va, size: d.size, leaves: [], typeSummary: {}, totalSize: 0, directories: 0 };
  if (!d.va) return out;
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Resource directory RVA ' + hx(d.va) + ' does not map into the file.'); return out; }
  out.present = true;
  const visited = new Set();
  const badEntries = [];
  let entriesSeen = 0;
  const maxEntries = Math.max(64, Math.floor((bytes.length - base) / 8));

  function readKey(field) {
    if (field & 0x80000000) {
      const o = base + (field & 0x7fffffff);
      if (!r.inRange(o, 2)) { warnings.push('Resource name string at ' + hx(o) + ' is outside the file.'); return { id: null, name: '(bad name offset)' }; }
      const len = r.u16(o);
      return { id: null, name: ctx.utf16(o + 2, len) };
    }
    return { id: field & 0xffff, name: null };
  }

  function walk(off, depth, path) {
    if (visited.has(off)) { warnings.push('Resource directory loop detected at ' + hx(off) + '; branch skipped.'); return; }
    visited.add(off);
    if (!r.inRange(off, 16)) { warnings.push('Resource directory at ' + hx(off) + ' is outside the file.'); return; }
    out.directories++;
    const named = r.u16(off + 12), ids = r.u16(off + 14);
    let n = named + ids;
    const fit = Math.floor((bytes.length - off - 16) / 8);
    if (n > fit) { warnings.push('Resource directory at ' + hx(off) + ' claims ' + n + ' entries but only ' + Math.max(fit, 0) + ' fit in the file.'); n = Math.max(fit, 0); }
    for (let i = 0; i < n; i++) {
      if (++entriesSeen > maxEntries) { warnings.push('Resource tree has more entries than the file can hold; walk stopped.'); return; }
      const eo = off + 16 + i * 8;
      const nameField = r.u32(eo), dataField = r.u32(eo + 4);
      const key = readKey(nameField);
      const p = path.concat([key]);
      if (dataField & 0x80000000) {
        if (depth >= 8) { warnings.push('Resource tree deeper than 8 levels at ' + hx(eo) + '; branch skipped.'); continue; }
        if (depth >= 2) warnings.push('Resource tree has a subdirectory below the language level (path ' + p.map((k) => k.name ?? k.id).join('/') + ').');
        walk(base + (dataField & 0x7fffffff), depth + 1, p);
      } else {
        addLeaf(base + dataField, p);
      }
    }
  }

  function addLeaf(deOff, path) {
    if (!r.inRange(deOff, 16)) { badEntries.push(hx(deOff)); return; }
    const rva = r.u32(deOff), size = r.u32(deOff + 4), codePage = r.u32(deOff + 8);
    const t = path[0] || { id: null, name: '?' }, nm = path[1] || { id: null, name: null }, lg = path[2] || { id: 0, name: null };
    const typeName = t.name != null ? t.name : (RES_TYPES[t.id] || ('#' + t.id));
    const langId = lg.id != null ? lg.id : 0;
    const L = languageName(langId);
    const offset = ctx.rvaToOff(rva);
    const leaf = {
      index: out.leaves.length, typeId: t.id, typeName, nameId: nm.id, name: nm.name,
      label: nm.name != null ? nm.name : (nm.id != null ? '#' + nm.id : '?'),
      langId, lang: L.lang, sublang: L.sublang, language: L.text, langName: lg.name,
      rva, offset, size, codePage, available: 0, truncated: false, entropy: 0, chiSquare: 0,
      md5: null, sha256: null, sniff: { kind: 'unavailable', label: 'Data not in file' }, flags: [], dataEntryOffset: deOff
    };
    if (offset >= 0) {
      const end = Math.min(bytes.length, offset + size);
      leaf.available = Math.max(0, end - offset);
      leaf.truncated = leaf.available < size;
      if (leaf.truncated) warnings.push('Resource ' + typeName + '/' + leaf.label + ' claims ' + size + ' bytes but only ' + leaf.available + ' are in the file.');
      const data = bytes.subarray(offset, end);
      leaf.entropy = entropy(data);
      leaf.chiSquare = chiSquare(data);
      leaf.md5 = md5Hex(data);
      leaf.sha256 = sha256Hex(data);
      leaf.sniff = sniffContent(data);
      // Structured resource types are described by their type, not by a text
      // heuristic (their UTF-16 strings would otherwise look like text/script).
      if (STRUCTURED_TYPES[t.id] && !leaf.sniff.executable && !(leaf.sniff.image && (t.id === 3 || t.id === 1 || t.id === 2))) {
        leaf.sniff = { kind: 'structured', label: STRUCTURED_TYPES[t.id], structured: true };
      }
    } else if (size) {
      warnings.push('Resource ' + typeName + '/' + leaf.label + ' data RVA ' + hx(rva) + ' does not map into the file.');
    }
    if (size >= LARGE_RESOURCE) leaf.flags.push('large');
    if (leaf.available >= 1024 && leaf.entropy >= 7.2) leaf.flags.push('high-entropy');
    if (leaf.sniff.executable) leaf.flags.push('embedded-executable');
    if (leaf.sniff.script) leaf.flags.push('script');
    out.leaves.push(leaf);
    out.totalSize += size;
    out.typeSummary[typeName] = (out.typeSummary[typeName] || 0) + 1;
  }

  walk(base, 0, []);
  if (badEntries.length) warnings.push(badEntries.length + ' resource data entr' + (badEntries.length === 1 ? 'y lies' : 'ies lie') + ' outside the file, at: ' + badEntries.join(', ') + '.');
  return out;
}

function leafData(ctx, leaf) {
  if (!leaf || leaf.offset < 0) return null;
  return ctx.bytes.subarray(leaf.offset, Math.min(ctx.bytes.length, leaf.offset + leaf.size));
}

// ---------------------------------------------------------------------------
// 2. VS_VERSIONINFO
// ---------------------------------------------------------------------------
function parseVersionLeaf(ctx, leaf) {
  const data = leafData(ctx, leaf);
  const w = [];
  if (!data || data.length < 6) return { error: 'Version resource is empty or not in the file.', warnings: w };
  const r = new Reader(data, true);
  const rvaBase = leaf.rva >>> 0;
  const al4 = (x) => x + ((4 - ((rvaBase + x) % 4)) % 4);
  function str16(off, limit) {
    let s = '', o = off;
    while (o + 2 <= limit) { const c = r.u16(o); o += 2; if (c === 0) return { s, next: o }; s += String.fromCharCode(c); }
    return { s, next: o };
  }
  let nodes = 0;
  function node(off, limit, depth) {
    if (off + 6 > limit) return null;
    if (++nodes > 100000) { w.push('Version info node count exceeds sane limits; stopped.'); return null; }
    let wLength = r.u16(off);
    if (wLength === 0) return null;
    if (wLength < 6) { w.push('Version info node at +' + off + ' has length ' + wLength + ' (< 6).'); return null; }
    let end = off + wLength;
    if (end > limit) { w.push('Version info node at +' + off + ' overruns its parent; clamped.'); end = limit; }
    const wValueLength = r.u16(off + 2), wType = r.u16(off + 4);
    const k = str16(off + 6, end);
    let p = al4(k.next);
    const valueBytes = wType === 1 ? wValueLength * 2 : wValueLength;
    const valueOff = p;
    const valueEnd = Math.min(end, p + valueBytes);
    p = al4(p + valueBytes);
    const children = [];
    if (depth < 6) {
      while (p + 6 <= end) {
        const c = node(p, end, depth + 1);
        if (!c) break;
        children.push(c);
        const np = al4(p + c.wLength);
        if (np <= p) break;
        p = np;
      }
    }
    return { off, wLength, end, wValueLength, wType, key: k.s, valueOff, valueEnd, children };
  }
  const root = node(0, data.length, 0);
  if (!root) return { error: 'Could not parse VS_VERSIONINFO root node.', warnings: w };
  const out = { key: root.key, fixed: null, stringTables: [], translations: [], strings: {}, warnings: w, resourceLang: leaf.language };
  if (root.key !== 'VS_VERSION_INFO') w.push('Root key is "' + root.key + '" instead of VS_VERSION_INFO.');
  if (root.wValueLength >= 52 && root.valueOff + 52 <= data.length) {
    const o = root.valueOff;
    const sig = r.u32(o);
    if (sig !== 0xfeef04bd) w.push('VS_FIXEDFILEINFO signature is ' + h32(sig) + ' (expected 0xfeef04bd).');
    const fms = r.u32(o + 8), fls = r.u32(o + 12), pms = r.u32(o + 16), pls = r.u32(o + 20);
    const flagsMask = r.u32(o + 24), flags = r.u32(o + 28), os = r.u32(o + 32), type = r.u32(o + 36), sub = r.u32(o + 40);
    const dms = r.u32(o + 44), dls = r.u32(o + 48);
    const osHi = VOS_HI[(os >>> 16) & 0xffff], osLo = VOS_LO[os & 0xffff];
    let subName = String(sub);
    if (type === 3) subName = VFT2_DRV[sub] || String(sub);
    else if (type === 4) subName = VFT2_FONT[sub] || String(sub);
    else if (type === 5) subName = 'VXD id ' + h32(sub);
    out.fixed = {
      signature: h32(sig), structVersion: h32(r.u32(o + 4)),
      fileVersion: `${fms >>> 16}.${fms & 0xffff}.${fls >>> 16}.${fls & 0xffff}`,
      productVersion: `${pms >>> 16}.${pms & 0xffff}.${pls >>> 16}.${pls & 0xffff}`,
      fileVersionMS: fms, fileVersionLS: fls, productVersionMS: pms, productVersionLS: pls,
      fileFlagsMask: flagsMask, fileFlags: flags, fileFlagNames: decodeFlags(flags & (flagsMask || 0x3f), VS_FF),
      fileOS: os, fileOSName: (osHi || ('0x' + ((os >>> 16) & 0xffff).toString(16))) + ' / ' + (osLo || ('0x' + (os & 0xffff).toString(16))),
      fileType: type, fileTypeName: VFT[type] || ('0x' + type.toString(16)), fileSubtype: sub, fileSubtypeName: subName,
      fileDate: dms || dls ? ((BigInt(dms) << 32n) | BigInt(dls)).toString() : '0'
    };
  } else if (root.wValueLength) {
    w.push('VS_FIXEDFILEINFO has unexpected length ' + root.wValueLength + '.');
  }
  for (const c of root.children) {
    if (c.key === 'StringFileInfo') {
      for (const t of c.children) {
        const lc = t.key || '';
        const lang = parseInt(lc.slice(0, 4), 16), cp = parseInt(lc.slice(4, 8), 16);
        const table = { key: lc, langId: Number.isFinite(lang) ? lang : null, codePage: Number.isFinite(cp) ? cp : null, language: Number.isFinite(lang) ? languageName(lang).text : '?', strings: [] };
        for (const s of t.children) {
          const v = trimEndNul(str16(s.valueOff, s.end).s);
          table.strings.push({ key: s.key, value: v });
          if (!(s.key in out.strings)) out.strings[s.key] = v;
        }
        out.stringTables.push(table);
      }
    } else if (c.key === 'VarFileInfo') {
      for (const v of c.children) {
        if (v.key !== 'Translation') continue;
        for (let o = v.valueOff; o + 4 <= v.valueEnd; o += 4) {
          const lang = r.u16(o), cp = r.u16(o + 2);
          out.translations.push({ langId: lang, codePage: cp, hex: lang.toString(16).padStart(4, '0') + cp.toString(16).padStart(4, '0'), language: languageName(lang).text });
        }
      }
    } else {
      w.push('Unexpected child "' + c.key + '" in VS_VERSIONINFO.');
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 3. Manifest
// ---------------------------------------------------------------------------
function decodeText(data) {
  if (data.length >= 2 && data[0] === 0xff && data[1] === 0xfe) {
    let s = ''; for (let i = 2; i + 1 < data.length; i += 2) s += String.fromCharCode(data[i] | (data[i + 1] << 8));
    return s;
  }
  try {
    let s = new TextDecoder('utf-8', { fatal: false }).decode(data);
    if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    return s;
  } catch {
    let s = ''; for (let i = 0; i < data.length; i++) s += String.fromCharCode(data[i]); return s;
  }
}

function attrs(tag) {
  const o = {};
  const re = /([\w:.-]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(tag)) !== null) o[m[1]] = m[3] !== undefined ? m[3] : m[4];
  return o;
}

function stripNs(name) { const i = name.indexOf(':'); return i >= 0 ? name.slice(i + 1) : name; }

export function summarizeManifest(xml) {
  const s = {
    requestedExecutionLevel: null, uiAccess: null, assemblyIdentity: null, dependentAssemblies: [],
    supportedOS: [], dpiAware: null, dpiAwareness: null, longPathAware: null, activeCodePage: null,
    autoElevate: null, heapType: null, gdiScaling: null
  };
  let m;
  const stack = [];
  const fullRe = /<(\/?)([\w:.-]+)((?:\s[^>]*?)?)(\/?)>/g;
  while ((m = fullRe.exec(xml)) !== null) {
    const closing = m[1] === '/', name = stripNs(m[2]), attrStr = m[3] || '', selfClose = m[4] === '/';
    if (closing) { while (stack.length && stack.pop() !== name) { /* unwind */ } continue; }
    const a = attrs(attrStr);
    const parent = stack[stack.length - 1];
    if (name === 'requestedExecutionLevel') { s.requestedExecutionLevel = a.level ?? null; s.uiAccess = a.uiAccess ?? null; }
    else if (name === 'assemblyIdentity') {
      if (parent === 'dependentAssembly') s.dependentAssemblies.push(a);
      else if (!s.assemblyIdentity) s.assemblyIdentity = a;
    } else if (name === 'supportedOS') {
      const id = (a.Id || a.id || '').toLowerCase();
      s.supportedOS.push({ id: a.Id || a.id || '', name: SUPPORTED_OS[id] || 'Unknown OS GUID' });
    } else if (['dpiAware', 'dpiAwareness', 'longPathAware', 'activeCodePage', 'autoElevate', 'heapType', 'gdiScaling'].includes(name) && !selfClose) {
      const close = xml.indexOf('<', fullRe.lastIndex);
      const text = close >= 0 ? xml.slice(fullRe.lastIndex, close).trim() : '';
      s[name] = text;
    }
    if (!selfClose) stack.push(name);
  }
  return s;
}

// ---------------------------------------------------------------------------
// 4. Icons
// ---------------------------------------------------------------------------
function buildIcons(ctx, res) {
  const groups = [];
  const iconLeaves = res.leaves.filter((l) => l.typeId === 3);
  let largest = null;
  for (const g of res.leaves.filter((l) => l.typeId === 14)) {
    const data = leafData(ctx, g);
    const grp = { group: g.label, langId: g.langId, language: g.language, count: 0, entries: [], ico: null, icoMd5: null, icoSize: 0, warnings: [] };
    if (!data || data.length < 6) { grp.warnings.push('GROUP_ICON data missing or too short.'); groups.push(grp); continue; }
    const r = new Reader(data, true);
    const count = r.u16(4);
    const fit = Math.floor((data.length - 6) / 14);
    const n = Math.min(count, fit);
    if (count > fit) grp.warnings.push('GROUP_ICON claims ' + count + ' entries but only ' + fit + ' fit.');
    grp.count = count;
    const parts = [];
    for (let i = 0; i < n; i++) {
      const o = 6 + i * 14;
      const e = {
        width: r.u8(o) || 256, height: r.u8(o + 1) || 256, colorCount: r.u8(o + 2), reserved: r.u8(o + 3),
        planes: r.u16(o + 4), bitCount: r.u16(o + 6), bytesInRes: r.u32(o + 8), iconId: r.u16(o + 12),
        found: false, actualSize: 0, md5: null, format: null
      };
      let leaf = iconLeaves.find((l) => l.nameId === e.iconId && l.langId === g.langId) || iconLeaves.find((l) => l.nameId === e.iconId);
      const idata = leaf ? leafData(ctx, leaf) : null;
      if (idata) {
        e.found = true; e.actualSize = idata.length; e.md5 = md5Hex(idata); e.sha256 = sha256Hex(idata);
        e.format = startsWith(idata, [0x89, 0x50, 0x4e, 0x47]) ? 'PNG' : 'DIB';
        if (e.actualSize !== e.bytesInRes) grp.warnings.push('Icon #' + e.iconId + ': directory says ' + e.bytesInRes + ' bytes, RT_ICON has ' + e.actualSize + '.');
        parts.push({ e, raw: r.bytes.subarray(o, o + 12), idata });
        const area = e.width * e.height;
        if (!largest || area > largest.area || (area === largest.area && (e.bitCount > largest.bitCount || (e.bitCount === largest.bitCount && idata.length > largest.size)))) {
          largest = { group: g.label, iconId: e.iconId, width: e.width, height: e.height, bitCount: e.bitCount, area, size: idata.length, md5: e.md5, sha256: e.sha256, format: e.format };
        }
      } else {
        grp.warnings.push('Icon #' + e.iconId + ' referenced by the group is missing.');
      }
      grp.entries.push(e);
    }
    if (parts.length) {
      let total = 6 + 16 * parts.length;
      for (const p of parts) total += p.idata.length;
      const ico = new Uint8Array(total);
      const dv = new DataView(ico.buffer);
      dv.setUint16(0, 0, true); dv.setUint16(2, 1, true); dv.setUint16(4, parts.length, true);
      let dataOff = 6 + 16 * parts.length;
      parts.forEach((p, i) => {
        const o = 6 + i * 16;
        ico.set(p.raw.subarray(0, 8), o);
        dv.setUint32(o + 8, p.idata.length, true);
        dv.setUint32(o + 12, dataOff, true);
        ico.set(p.idata, dataOff);
        dataOff += p.idata.length;
      });
      grp.ico = ico; grp.icoSize = ico.length; grp.icoMd5 = md5Hex(ico);
    }
    groups.push(grp);
  }
  if (largest) delete largest.area;
  return { groups, largest, iconCount: iconLeaves.length };
}

// ---------------------------------------------------------------------------
// 5. TLS
// ---------------------------------------------------------------------------
// Standard TLS callbacks of the MinGW-w64 C runtime (tlssup.c: __dyn_tls_init and
// the TLS destructor callback), present in every MinGW executable and DLL. Byte
// patterns taken from MinGW-w64 12 builds (x86 and x64, EXE and DLL); null = any byte.
const MINGW_TLS_CALLBACKS = [
  { name: 'MinGW-w64 runtime __dyn_tls_init (x64)', bytes: [0x56, 0x53, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x05, null, null, null, null, 0x83, 0x38, 0x02, 0x74, 0x06, 0xc7, 0x00, 0x02, 0x00, 0x00, 0x00, 0x83, 0xfa, 0x02, 0x74, 0x13, 0x83, 0xfa, 0x01, 0x74] },
  { name: 'MinGW-w64 runtime TLS destructor callback (x64)', bytes: [0x48, 0x83, 0xec, 0x28, 0x83, 0xfa, 0x03, 0x74, 0x17, 0x85, 0xd2, 0x74, 0x13, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3] },
  { name: 'MinGW-w64 runtime __dyn_tls_init (x86)', bytes: [0x53, 0x83, 0xec, 0x18, 0x8b, 0x44, 0x24, 0x24, 0x83, 0x3d, null, null, null, null, 0x02, 0x74, 0x0a, 0xc7, 0x05, null, null, null, null, 0x02, 0x00, 0x00, 0x00, 0x83, 0xf8, 0x02, 0x74, 0x18, 0x83, 0xf8, 0x01, 0x74] },
  { name: 'MinGW-w64 runtime TLS destructor callback (x86)', bytes: [0x83, 0xec, 0x1c, 0x8b, 0x44, 0x24, 0x24, 0x83, 0xf8, 0x03, 0x74, 0x14, 0x85, 0xc0, 0x74, 0x10, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x1c, 0xc2, 0x0c, 0x00] }
];
function runtimeTlsCallback(bytes, off) {
  for (const p of MINGW_TLS_CALLBACKS) {
    if (off + p.bytes.length > bytes.length) continue;
    let ok = true;
    for (let i = 0; i < p.bytes.length; i++) if (p.bytes[i] !== null && bytes[off + i] !== p.bytes[i]) { ok = false; break; }
    if (ok) return p.name;
  }
  return null;
}

function parseTLS(ctx) {
  const { r, pe, warnings } = ctx;
  const d = ctx.dir(9);
  if (!d.va) return { present: false, callbacks: [] };
  const off = ctx.rvaToOff(d.va);
  if (off < 0) { warnings.push('TLS directory RVA ' + hx(d.va) + ' does not map into the file.'); return { present: true, error: 'unmapped', callbacks: [] }; }
  const is64 = pe.isPE32Plus;
  const ps = is64 ? 8 : 4;
  const start = ctx.ptrAt(off), end = ctx.ptrAt(off + ps), index = ctx.ptrAt(off + 2 * ps), cbs = ctx.ptrAt(off + 3 * ps);
  const zeroFill = r.u32(off + 4 * ps), chars = r.u32(off + 4 * ps + 4);
  const out = {
    present: true, rva: d.va, offset: off,
    startAddressOfRawData: hx(start), endAddressOfRawData: hx(end), addressOfIndex: hx(index),
    addressOfCallBacks: hx(cbs), sizeOfZeroFill: zeroFill, characteristics: chars,
    alignment: (chars >>> 20) & 0xf ? (1 << (((chars >>> 20) & 0xf) - 1)) : 0,
    callbacks: []
  };
  if (cbs !== 0n) {
    const rva = ctx.vaToRva(cbs);
    const coff = rva >= 0 ? ctx.rvaToOff(rva) : -1;
    if (coff < 0) {
      out.callbacksNote = 'Callback array at ' + hx(cbs) + ' is not backed by file data (filled at run time or invalid).';
      warnings.push(out.callbacksNote);
    } else {
      for (let i = 0; ; i++) {
        const o = coff + i * ps;
        if (o + ps > ctx.bytes.length) { warnings.push('TLS callback array runs past the end of the file.'); break; }
        const va = ctx.ptrAt(o);
        if (va === 0n) break;
        const crva = ctx.vaToRva(va);
        const sec = crva >= 0 ? ctx.sectionForRva(crva) : null;
        const coffset = crva >= 0 ? ctx.rvaToOff(crva) : -1;
        const runtime = coffset >= 0 ? runtimeTlsCallback(ctx.bytes, coffset) : null;
        out.callbacks.push({ va: hx(va), rva: crva >= 0 ? crva : null, section: sec ? sec.name : null, offset: coffset, ...(runtime ? { runtime } : {}) });
        if (i > (ctx.bytes.length / ps)) break;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 6. Delay-load and bound imports, ordinal resolution
// ---------------------------------------------------------------------------
export function resolveOrdinal(dll, ordinal) {
  const t = ORDINALS[(dll || '').toLowerCase()];
  return t && t[ordinal] ? t[ordinal] : null;
}

function readThunks(ctx, rva, label) {
  const { r, pe, warnings, bytes } = ctx;
  const funcs = [];
  const base = ctx.rvaToOff(rva);
  if (base < 0) { if (rva) warnings.push(label + ': thunk array RVA ' + hx(rva) + ' does not map into the file.'); return funcs; }
  const step = pe.isPE32Plus ? 8 : 4;
  for (let t = 0; ; t++) {
    const o = base + t * step;
    if (o + step > bytes.length) { warnings.push(label + ': thunk array runs past the end of the file.'); break; }
    let isOrd, ordinal, nameRva;
    if (pe.isPE32Plus) {
      const v = r.u64(o);
      if (v === 0n) break;
      isOrd = (v & 0x8000000000000000n) !== 0n; ordinal = Number(v & 0xffffn); nameRva = Number(v & 0x7fffffffn);
    } else {
      const v = r.u32(o);
      if (v === 0) break;
      isOrd = (v & 0x80000000) !== 0; ordinal = v & 0xffff; nameRva = v & 0x7fffffff;
    }
    if (isOrd) funcs.push({ name: null, ordinal, hint: null });
    else {
      const no = ctx.rvaToOff(nameRva);
      funcs.push(no >= 0 ? { name: r.cstr(no + 2, 512), ordinal: null, hint: r.u16(no) } : { name: '(unmapped)', ordinal: null, hint: null });
    }
  }
  return funcs;
}

function parseDelayImports(ctx) {
  const { r, warnings, bytes } = ctx;
  const d = ctx.dir(13);
  const out = [];
  if (!d.va) return out;
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Delay-import directory RVA ' + hx(d.va) + ' does not map into the file.'); return out; }
  for (let i = 0; ; i++) {
    const o = base + i * 32;
    if (o + 32 > bytes.length) { warnings.push('Delay-import descriptor table runs past the end of the file.'); break; }
    const attrs = r.u32(o), nameR = r.u32(o + 4), hmod = r.u32(o + 8), iat = r.u32(o + 12), intR = r.u32(o + 16),
      bound = r.u32(o + 20), unload = r.u32(o + 24), ts = r.u32(o + 28);
    if (!attrs && !nameR && !hmod && !iat && !intR && !bound && !unload && !ts) break;
    // grAttrs bit 0 clear = old (VC6) style where fields hold VAs instead of RVAs.
    const rvaBased = (attrs & 1) === 1;
    const fix = (v) => {
      if (!v || rvaBased) return v;
      const rv = ctx.vaToRva(BigInt(v));
      return rv >= 0 ? rv : v;
    };
    const no = ctx.rvaToOff(fix(nameR));
    const dll = no >= 0 ? r.cstr(no, 256) : '';
    if (!dll || !/^[\x21-\x7e][\x20-\x7e]*$/.test(dll) || ctx.rvaToOff(fix(intR)) < 0) {
      warnings.push('Delay-import descriptor #' + (i + 1) + ' at ' + hx(o) + ' has an invalid DLL name or name table; treated as the end of the table.');
      break;
    }
    const funcs = readThunks(ctx, fix(intR), 'Delay import ' + dll).map((f) => ({
      ...f, resolvedName: f.ordinal != null ? resolveOrdinal(dll, f.ordinal) : null
    }));
    out.push({ dll, attributes: attrs, rvaBased, nameRva: nameR, moduleHandleRva: hmod, iatRva: iat, intRva: intR, boundIatRva: bound, unloadIatRva: unload, timeDateStamp: ts, funcs });
  }
  return out;
}

function parseBoundImports(ctx) {
  const { r, warnings, bytes } = ctx;
  const d = ctx.dir(11);
  const out = [];
  if (!d.va) return out;
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Bound-import directory ' + hx(d.va) + ' does not map into the file.'); return out; }
  const limit = d.size ? Math.min(bytes.length, base + d.size) : bytes.length;
  let o = base;
  while (o + 8 <= limit) {
    const ts = r.u32(o), nameOff = r.u16(o + 4), nref = r.u16(o + 6);
    if (!ts && !nameOff && !nref) break;
    const entry = { timeDateStamp: ts, module: r.cstr(base + nameOff, 256), forwarders: [] };
    o += 8;
    for (let k = 0; k < nref; k++) {
      if (o + 8 > limit) { warnings.push('Bound-import forwarder refs run past the directory.'); break; }
      entry.forwarders.push({ timeDateStamp: r.u32(o), module: r.cstr(base + r.u16(o + 4), 256) });
      o += 8;
    }
    out.push(entry);
  }
  return out;
}

function ordinalImports(ctx, delay) {
  const out = [];
  for (const imp of ctx.pe.imports || []) {
    for (const f of imp.funcs) if (f.name == null && f.ordinal != null) out.push({ source: 'import', dll: imp.dll, ordinal: f.ordinal, name: resolveOrdinal(imp.dll, f.ordinal) });
  }
  for (const imp of delay) {
    for (const f of imp.funcs) if (f.ordinal != null) out.push({ source: 'delay', dll: imp.dll, ordinal: f.ordinal, name: f.resolvedName });
  }
  return out;
}

// ---------------------------------------------------------------------------
// 7. Debug directory
// ---------------------------------------------------------------------------
function fmtGuid(b, o) {
  const r = new Reader(b, true);
  const d1 = r.u32(o).toString(16).padStart(8, '0');
  const d2 = r.u16(o + 4).toString(16).padStart(4, '0');
  const d3 = r.u16(o + 6).toString(16).padStart(4, '0');
  let d4 = '';
  for (let i = 8; i < 16; i++) d4 += b[o + i].toString(16).padStart(2, '0');
  return `{${d1}-${d2}-${d3}-${d4.slice(0, 4)}-${d4.slice(4)}}`.toUpperCase();
}

function utf8Cstr(b, o, max) {
  let e = o;
  while (e < b.length && e < o + max && b[e] !== 0) e++;
  try { return new TextDecoder('utf-8').decode(b.subarray(o, e)); } catch { return ''; }
}

function decodeDebugData(type, data) {
  const r = new Reader(data, true);
  if (type === 2) {
    if (startsWith(data, [0x52, 0x53, 0x44, 0x53]) && data.length >= 24) {
      return { format: 'RSDS', guid: fmtGuid(data, 4), age: r.u32(20), pdbPath: utf8Cstr(data, 24, data.length) };
    }
    if (startsWith(data, [0x4e, 0x42, 0x31, 0x30]) && data.length >= 16) {
      return { format: 'NB10', offset: r.u32(4), signature: h32(r.u32(8)), signatureTime: fmtTime(r.u32(8)), age: r.u32(12), pdbPath: utf8Cstr(data, 16, data.length) };
    }
    return { format: 'unknown CodeView signature ' + bytesToHex(data.subarray(0, 4)) };
  }
  if (type === 16) {
    if (data.length >= 4) {
      const n = r.u32(0);
      return { hashLength: n, hash: bytesToHex(data.subarray(4, Math.min(data.length, 4 + n))) };
    }
    return { note: 'No payload: the timestamp field is a build hash (reproducible build).' };
  }
  if (type === 12 && data.length >= 20) {
    return { preVC11: r.u32(0), cCpp: r.u32(4), gs: r.u32(8), sdl: r.u32(12), guardN: r.u32(16) };
  }
  if (type === 20 && data.length >= 4) {
    const v = r.u32(0);
    return { value: h32(v), flags: decodeFlags(v, EX_DLL_CHARS) };
  }
  if (type === 13 && data.length >= 4) {
    const sig = r.u32(0);
    const sigStr = String.fromCharCode(...[3, 2, 1, 0].map((i) => data[i]).filter((c) => c)).replace(/[^\x20-\x7e]/g, '');
    const entries = [];
    let o = 4;
    while (o + 8 < data.length) {
      const rva = r.u32(o), size = r.u32(o + 4);
      let e = o + 8; let name = '';
      while (e < data.length && data[e] !== 0) { name += String.fromCharCode(data[e]); e++; }
      entries.push({ rva, size, name });
      o = (e + 1 + 3) & ~3;
    }
    return { signature: h32(sig), signatureText: sigStr, entries };
  }
  if (type === 19 && data.length) {
    let e = 0; while (e < data.length && data[e] !== 0) e++;
    const alg = String.fromCharCode(...data.subarray(0, e));
    return { algorithm: alg, checksum: bytesToHex(data.subarray(e + 1)) };
  }
  if (type === 17 && data.length >= 8) {
    return { signature: String.fromCharCode(...data.subarray(0, 4)), uncompressedSize: r.u32(4), compressedSize: data.length - 8 };
  }
  return null;
}

function parseDebug(ctx) {
  const { r, warnings, bytes } = ctx;
  const d = ctx.dir(6);
  const out = [];
  if (!d.va) return out;
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Debug directory RVA ' + hx(d.va) + ' does not map into the file.'); return out; }
  if (d.size % 28) warnings.push('Debug directory size ' + d.size + ' is not a multiple of 28.');
  const n = Math.floor(d.size / 28);
  for (let i = 0; i < n; i++) {
    const o = base + i * 28;
    if (o + 28 > bytes.length) { warnings.push('Debug directory runs past the end of the file.'); break; }
    const type = r.u32(o + 12), size = r.u32(o + 16), addr = r.u32(o + 20), ptr = r.u32(o + 24);
    const e = {
      characteristics: r.u32(o), timeDateStamp: r.u32(o + 4), majorVersion: r.u16(o + 8), minorVersion: r.u16(o + 10),
      type, typeName: DEBUG_TYPES[type] || ('TYPE_' + type), sizeOfData: size, addressOfRawData: addr, pointerToRawData: ptr, decoded: null
    };
    let dOff = ptr && ptr < bytes.length ? ptr : (addr ? ctx.rvaToOff(addr) : -1);
    if (size && dOff >= 0) {
      const end = Math.min(bytes.length, dOff + size);
      if (end - dOff < size) warnings.push('Debug entry ' + e.typeName + ' data truncated.');
      e.decoded = safe(ctx, 'Debug entry ' + e.typeName, () => decodeDebugData(type, bytes.subarray(dOff, end)), null);
    } else if (type === 16 && size === 0) {
      e.decoded = decodeDebugData(16, new Uint8Array(0));
    }
    out.push(e);
  }
  return out;
}

// ---------------------------------------------------------------------------
// 8. Load configuration
// ---------------------------------------------------------------------------
// [name, offset32, size32, offset64, size64]; size 'p' = pointer-sized.
const LC_FIELDS = [
  ['Size', 0, 4, 0, 4], ['TimeDateStamp', 4, 4, 4, 4], ['MajorVersion', 8, 2, 8, 2], ['MinorVersion', 10, 2, 10, 2],
  ['GlobalFlagsClear', 12, 4, 12, 4], ['GlobalFlagsSet', 16, 4, 16, 4], ['CriticalSectionDefaultTimeout', 20, 4, 20, 4],
  ['DeCommitFreeBlockThreshold', 24, 4, 24, 8], ['DeCommitTotalFreeThreshold', 28, 4, 32, 8], ['LockPrefixTable', 32, 4, 40, 8],
  ['MaximumAllocationSize', 36, 4, 48, 8], ['VirtualMemoryThreshold', 40, 4, 56, 8], ['ProcessHeapFlags', 44, 4, 72, 4],
  ['ProcessAffinityMask', 48, 4, 64, 8], ['CSDVersion', 52, 2, 76, 2], ['DependentLoadFlags', 54, 2, 78, 2],
  ['EditList', 56, 4, 80, 8], ['SecurityCookie', 60, 4, 88, 8], ['SEHandlerTable', 64, 4, 96, 8], ['SEHandlerCount', 68, 4, 104, 8],
  ['GuardCFCheckFunctionPointer', 72, 4, 112, 8], ['GuardCFDispatchFunctionPointer', 76, 4, 120, 8],
  ['GuardCFFunctionTable', 80, 4, 128, 8], ['GuardCFFunctionCount', 84, 4, 136, 8], ['GuardFlags', 88, 4, 144, 4],
  ['CodeIntegrityFlags', 92, 2, 148, 2], ['CodeIntegrityCatalog', 94, 2, 150, 2], ['CodeIntegrityCatalogOffset', 96, 4, 152, 4],
  ['CodeIntegrityReserved', 100, 4, 156, 4], ['GuardAddressTakenIatEntryTable', 104, 4, 160, 8], ['GuardAddressTakenIatEntryCount', 108, 4, 168, 8],
  ['GuardLongJumpTargetTable', 112, 4, 176, 8], ['GuardLongJumpTargetCount', 116, 4, 184, 8], ['DynamicValueRelocTable', 120, 4, 192, 8],
  ['CHPEMetadataPointer', 124, 4, 200, 8], ['GuardRFFailureRoutine', 128, 4, 208, 8], ['GuardRFFailureRoutineFunctionPointer', 132, 4, 216, 8],
  ['DynamicValueRelocTableOffset', 136, 4, 224, 4], ['DynamicValueRelocTableSection', 140, 2, 228, 2], ['Reserved2', 142, 2, 230, 2],
  ['GuardRFVerifyStackPointerFunctionPointer', 144, 4, 232, 8], ['HotPatchTableOffset', 148, 4, 240, 4], ['Reserved3', 152, 4, 244, 4],
  ['EnclaveConfigurationPointer', 156, 4, 248, 8], ['VolatileMetadataPointer', 160, 4, 256, 8], ['GuardEHContinuationTable', 164, 4, 264, 8],
  ['GuardEHContinuationCount', 168, 4, 272, 8], ['GuardXFGCheckFunctionPointer', 172, 4, 280, 8], ['GuardXFGDispatchFunctionPointer', 176, 4, 288, 8],
  ['GuardXFGTableDispatchFunctionPointer', 180, 4, 296, 8], ['CastGuardOsDeterminedFailureMode', 184, 4, 304, 8], ['GuardMemcpyFunctionPointer', 188, 4, 312, 8],
  ['UmaFunctionPointers', 192, 4, 320, 8]
];
const LC_POINTER_FIELDS = new Set(['LockPrefixTable', 'EditList', 'SecurityCookie', 'SEHandlerTable', 'GuardCFCheckFunctionPointer',
  'GuardCFDispatchFunctionPointer', 'GuardCFFunctionTable', 'GuardAddressTakenIatEntryTable', 'GuardLongJumpTargetTable',
  'DynamicValueRelocTable', 'CHPEMetadataPointer', 'GuardRFFailureRoutine', 'GuardRFFailureRoutineFunctionPointer',
  'GuardRFVerifyStackPointerFunctionPointer', 'EnclaveConfigurationPointer', 'VolatileMetadataPointer', 'GuardEHContinuationTable',
  'GuardXFGCheckFunctionPointer', 'GuardXFGDispatchFunctionPointer', 'GuardXFGTableDispatchFunctionPointer',
  'CastGuardOsDeterminedFailureMode', 'GuardMemcpyFunctionPointer', 'UmaFunctionPointers']);

function parseLoadConfig(ctx) {
  const { r, pe, warnings, bytes } = ctx;
  const d = ctx.dir(10);
  if (!d.va) return { present: false };
  const off = ctx.rvaToOff(d.va);
  if (off < 0) { warnings.push('Load-config directory RVA ' + hx(d.va) + ' does not map into the file.'); return { present: true, error: 'unmapped' }; }
  const is64 = pe.isPE32Plus;
  let size = r.u32(off);
  const avail = bytes.length - off;
  if (size > avail) { warnings.push('Load-config Size field ' + size + ' exceeds the file; clamped.'); size = avail; }
  const fields = {};
  const order = [];
  for (const [name, o32, s32, o64, s64] of LC_FIELDS) {
    const o = is64 ? o64 : o32, s = is64 ? s64 : s32;
    if (o + s > size) continue;
    let v;
    if (s === 2) v = r.u16(off + o);
    else if (s === 4) v = r.u32(off + o);
    else v = r.u64(off + o);
    fields[name] = typeof v === 'bigint' ? (v <= BigInt(Number.MAX_SAFE_INTEGER) && !LC_POINTER_FIELDS.has(name) ? Number(v) : hx(v)) : (LC_POINTER_FIELDS.has(name) ? hx(v) : v);
    order.push(name);
  }
  const out = { present: true, rva: d.va, offset: off, size: r.u32(off), directorySize: d.size, fields, fieldOrder: order };
  if (d.size && d.size !== out.size) out.sizeNote = 'Data directory size ' + d.size + ' differs from the structure Size field ' + out.size + '.';
  const gf = fields.GuardFlags;
  if (gf !== undefined) {
    out.guardFlags = h32(gf);
    out.guardFlagNames = decodeFlags(gf, GUARD_FLAGS);
    out.cfFunctionTableStride = (gf >>> 28) & 0xf;
  }
  if (fields.GuardCFFunctionCount !== undefined) out.cfgFunctionCount = Number(fields.GuardCFFunctionCount);
  if (fields.SecurityCookie !== undefined) out.securityCookie = fields.SecurityCookie;
  // SafeSEH handler table (x86 only)
  if (!is64 && fields.SEHandlerTable !== undefined && fields.SEHandlerTable !== '0x0') {
    const cnt = Number(fields.SEHandlerCount || 0);
    const trva = ctx.vaToRva(BigInt(fields.SEHandlerTable));
    const toff = trva >= 0 ? ctx.rvaToOff(trva) : -1;
    out.seh = { table: fields.SEHandlerTable, count: cnt, handlers: [] };
    if (toff >= 0) {
      for (let i = 0; i < cnt; i++) {
        if (toff + i * 4 + 4 > bytes.length) { warnings.push('SafeSEH table runs past the end of the file.'); break; }
        out.seh.handlers.push(r.u32(toff + i * 4));
      }
    } else if (cnt) warnings.push('SafeSEH table address does not map into the file.');
  }
  return out;
}

// ---------------------------------------------------------------------------
// 9. Relocations and exception directory
// ---------------------------------------------------------------------------
function parseRelocs(ctx) {
  const { r, pe, warnings, bytes } = ctx;
  const d = ctx.dir(5);
  const aslr = (pe.dllChars & 0x40) !== 0;
  const strippedFlag = (pe.characteristics & 0x0001) !== 0;
  const out = { present: !!d.va, rva: d.va, size: d.size, blocks: 0, entries: 0, byType: {}, aslrClaimed: aslr, relocsStrippedFlag: strippedFlag, aslrButStripped: false, blockList: [] };
  if (d.va) {
    const base = ctx.rvaToOff(d.va);
    if (base < 0) warnings.push('Base-relocation directory RVA ' + hx(d.va) + ' does not map into the file.');
    else {
      const end = Math.min(bytes.length, base + d.size);
      if (base + d.size > bytes.length) warnings.push('Base-relocation directory extends past the end of the file.');
      let o = base;
      while (o + 8 <= end) {
        const page = r.u32(o), bsize = r.u32(o + 4);
        if (bsize < 8) { if (page || bsize) warnings.push('Relocation block at ' + hx(o) + ' has invalid size ' + bsize + '; stopped.'); break; }
        const n = Math.floor((Math.min(bsize, end - o) - 8) / 2);
        const types = {};
        for (let i = 0; i < n; i++) {
          const v = r.u16(o + 8 + i * 2);
          const t = RELOC_TYPES[v >>> 12] || ('TYPE_' + (v >>> 12));
          types[t] = (types[t] || 0) + 1;
          out.byType[t] = (out.byType[t] || 0) + 1;
        }
        out.blocks++; out.entries += n;
        out.blockList.push({ pageRva: page, size: bsize, entries: n });
        o += bsize;
      }
    }
  }
  out.aslrButStripped = aslr && (!d.va || out.entries === 0 || strippedFlag);
  return out;
}

function parseExceptions(ctx) {
  const { r, pe, warnings, bytes } = ctx;
  const d = ctx.dir(3);
  const out = { present: !!d.va, rva: d.va, size: d.size, entrySize: 0, count: 0, minBegin: null, maxEnd: null };
  if (!d.va) return out;
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Exception directory RVA ' + hx(d.va) + ' does not map into the file.'); return out; }
  const m = pe.machine;
  let es;
  if (m === 0x8664 || m === 0x0200) es = 12;
  else if (m === 0xaa64 || m === 0x01c4 || m === 0x01c0) es = 8;
  else { out.note = 'Exception directory format for machine 0x' + m.toString(16) + ' is not decoded.'; return out; }
  out.entrySize = es;
  const n = Math.floor(d.size / es);
  let minB = Infinity, maxE = 0;
  for (let i = 0; i < n; i++) {
    const o = base + i * es;
    if (o + es > bytes.length) { warnings.push('Exception directory runs past the end of the file.'); break; }
    const b = r.u32(o);
    let e;
    if (es === 12) e = r.u32(o + 4);
    else {
      const unwind = r.u32(o + 4);
      const flag = unwind & 3;
      // ARM64 units are 4 bytes, ARM Thumb-2 units are 2 bytes.
      const unit = m === 0xaa64 ? 4 : 2;
      if (flag) e = b + ((unwind >>> 2) & 0x7ff) * unit;
      else {
        const xo = ctx.rvaToOff(unwind);
        e = xo >= 0 ? b + (r.u32(xo) & 0x3ffff) * unit : b;
      }
    }
    if (b < minB) minB = b;
    if (e > maxE) maxE = e;
    out.count++;
  }
  if (out.count) { out.minBegin = minB; out.maxEnd = maxE; }
  return out;
}

// ---------------------------------------------------------------------------
// 10. Section and overlay hashes
// ---------------------------------------------------------------------------
function hashRegion(bytes, from, size) {
  const end = Math.min(bytes.length, from + size);
  const data = from < bytes.length && end > from ? bytes.subarray(from, end) : new Uint8Array(0);
  return {
    offset: from, size, available: data.length,
    md5: md5Hex(data), sha1: sha1Hex(data), sha256: sha256Hex(data),
    entropy: entropy(data), chiSquare: chiSquare(data)
  };
}

function sectionHashes(ctx) {
  const { bytes, pe } = ctx;
  const sections = ctx.secs.map((s) => {
    const h = s.rawSize > 0 ? hashRegion(bytes, s.rawPointer, s.rawSize) : { ...hashRegion(bytes, 0, 0), offset: s.rawPointer, size: 0 };
    return { name: s.name, virtualAddress: s.virtualAddress, virtualSize: s.virtualSize, rawPointer: s.rawPointer, rawSize: s.rawSize, perm: s.perm, ...h };
  });
  let overlay = null;
  if (pe.overlaySize > 0) {
    overlay = { ...hashRegion(bytes, pe.overlayOffset, pe.overlaySize), sniff: sniffContent(bytes.subarray(pe.overlayOffset, Math.min(bytes.length, pe.overlayOffset + 4096))) };
    const parts = safe(ctx, 'Overlay', () => overlayParts(ctx), []);
    overlay.parts = parts;
    // label what the overlay actually is (the first meaningful part)
    const main = parts.find((p) => p.kind !== 'padding');
    if (main) overlay.sniff = { ...overlay.sniff, label: parts.length > 1 ? parts.filter((p) => p.kind !== 'padding').map((p) => p.label).join(' + ') : main.label };
  }
  return { sections, overlay };
}

// ---------------------------------------------------------------------------
// 10b. Overlay content: certificate table, identified data, archive members
// ---------------------------------------------------------------------------
const OVERLAY_CARVE_LIMIT = 32 * 1024 * 1024;
const EXEC_EXT = /\.(?:exe|dll|sys|scr|com|cpl|ocx|drv|efi|msi|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|lnk|jar|elf|so|dylib|bin)$/i;

/** Minimal ZIP central-directory listing (names, sizes, method, encryption); no decompression. */
export function listZipMembers(b) {
  const out = { entries: [], warnings: [] };
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) { out.warnings.push('no end-of-central-directory record (truncated or not a ZIP)'); return out; }
  const r = new Reader(b, true);
  const count = r.u16(eocd + 10);
  const cdSize = r.u32(eocd + 12);
  let cd = r.u32(eocd + 16);
  // data in front of the archive (self-extractor stub) shifts every offset
  if (r.u32(cd) !== 0x02014b50 && eocd - cdSize >= 0 && r.u32(eocd - cdSize) === 0x02014b50) cd = eocd - cdSize;
  if (r.u32(cd) !== 0x02014b50) { out.warnings.push('central directory not found at the recorded offset'); return out; }
  let o = cd;
  const TD = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8') : null;
  for (let i = 0; o + 46 <= b.length && r.u32(o) === 0x02014b50; i++) {
    const flags = r.u16(o + 8), method = r.u16(o + 10);
    const csize = r.u32(o + 20), usize = r.u32(o + 24);
    const nl = r.u16(o + 28), xl = r.u16(o + 30), cl = r.u16(o + 32);
    const raw = b.subarray(o + 46, Math.min(b.length, o + 46 + nl));
    let name = '';
    if (TD && (flags & 0x800)) name = TD.decode(raw); else for (let k = 0; k < raw.length; k++) name += String.fromCharCode(raw[k]);
    out.entries.push({ name, compressedSize: csize, size: usize, method, encrypted: (flags & 1) === 1, directory: name.endsWith('/') });
    o += 46 + nl + xl + cl;
  }
  if (count && out.entries.length !== count && count !== 0xffff) out.warnings.push('end record lists ' + count + ' entries, central directory holds ' + out.entries.length);
  return out;
}

function describeOverlayData(ctx, s, e, where) {
  const { bytes } = ctx;
  const sub = bytes.subarray(s, e);
  let allZero = true;
  for (let i = 0; i < sub.length; i++) if (sub[i] !== 0) { allZero = false; break; }
  if (allZero) return { kind: 'padding', offset: s, size: sub.length, where, label: 'Zero padding (' + sub.length + ' bytes)' };
  const id = identifyFile(sub);
  const sniff = sniffContent(sub.subarray(0, 4096));
  const part = {
    kind: 'data', offset: s, size: sub.length, where, entropy: entropy(sub),
    identify: { id: id.id, type: id.type, family: id.family, confidence: id.confidence },
    label: id.family === 'unknown' ? sniff.label : id.type,
    sniff, embedded: null, carved: false, members: null
  };
  if (sub.length <= OVERLAY_CARVE_LIMIT) {
    part.carved = true;
    part.embedded = carveScanStrict(sub).items.map((x) => ({ type: x.type, offset: s + x.offset, length: x.length, truncated: !!x.truncated, info: x.info || null }));
  } else part.carveNote = 'not carved: overlay part is ' + sub.length + ' bytes (over ' + OVERLAY_CARVE_LIMIT + '); run carve_files on it';
  const pe = (part.embedded || []).find((x) => x.type === 'PE');
  part.embeddedPE = pe ? { offset: pe.offset, length: pe.length, sha256: sha256Hex(bytes.subarray(pe.offset, Math.min(bytes.length, pe.offset + pe.length))) }
    : (/^pe/.test(id.id || '') ? { offset: s, length: sub.length, sha256: sha256Hex(sub) } : null);
  const zipAt = id.id === 'zip' ? 0 : (part.embedded || []).findIndex((x) => x.type === 'ZIP' && x.offset === s) === -1 ? -1 : 0;
  if (zipAt === 0 || sniff.kind === 'zip') part.members = listZipMembers(sub);
  return part;
}

function overlayParts(ctx) {
  const { bytes, pe, r } = ctx;
  const start = pe.overlayOffset, end = bytes.length;
  // known structures that legitimately live after the last section
  const regions = [];
  const sec = pe.dataDirs[4] || { va: 0, size: 0 };
  if (sec.va && sec.size && sec.va >= start && sec.va < end) {
    const cs = sec.va, ce = Math.min(end, sec.va + sec.size);
    const entries = [];
    for (let o = cs; o + 8 <= ce;) {
      const len = r.u32(o), rev = r.u16(o + 4), type = r.u16(o + 6);
      entries.push({ offset: o, length: len, revision: rev, type, typeName: type === 2 ? 'PKCS#7 SignedData (Authenticode)' : type === 1 ? 'X.509 certificate' : 'type ' + type });
      if (len < 8) break;
      o += (len + 7) & ~7;
    }
    regions.push({ kind: 'certificate', offset: cs, size: ce - cs, label: 'Authenticode certificate table (WIN_CERTIFICATE' + (entries.length ? ', ' + entries.map((x) => x.typeName).join(', ') : '') + ')', entries });
  }
  // COFF symbol + string table (MinGW / GCC images that were not stripped)
  const coffOff = pe.eLfanew + 4;
  const symPtr = r.u32(coffOff + 8), nSyms = r.u32(coffOff + 12);
  if (symPtr >= start && symPtr < end && nSyms > 0) {
    const tabEnd = symPtr + nSyms * 18;
    const strSize = tabEnd + 4 <= end ? r.u32(tabEnd) : 0;
    const e2 = Math.min(end, tabEnd + (strSize >= 4 ? strSize : 0));
    if (tabEnd <= end) regions.push({ kind: 'symbols', offset: symPtr, size: e2 - symPtr, label: 'COFF symbol table (' + nSyms + ' records) and string table: debug symbols, the image was not stripped' });
  }
  regions.sort((x, y) => x.offset - y.offset);
  const parts = [];
  let pos = start;
  // the parser starts the overlay after a certificate table that directly follows the sections
  let afterCert = (pe.trailingRegions || []).some((g) => g.kind === 'certificate' && g.offset + g.size <= start);
  for (const g of regions) {
    if (g.offset < pos) continue; // overlapping / malformed: keep the first
    if (g.offset > pos) parts.push(describeOverlayData(ctx, pos, g.offset, afterCert ? 'after the certificate table' : (g.kind === 'certificate' ? 'before the certificate table' : null)));
    parts.push(g);
    pos = g.offset + g.size;
    if (g.kind === 'certificate') afterCert = true;
  }
  if (pos < end) parts.push(describeOverlayData(ctx, pos, end, afterCert ? 'after the certificate table' : null));
  return parts;
}

// Does the Authenticode signature cover the file as it is? The signed file digest
// (SpcIndirectDataContent) is stored verbatim in the PKCS#7 blob, so the file is
// covered when the recomputed Authenticode hash occurs in the certificate table.
// This checks integrity only; signer and chain are verified by pe_authenticode.
function signatureCoverage(ctx) {
  if (ctx._sig) return ctx._sig;
  const { bytes, pe } = ctx;
  const sec = pe.dataDirs[4] || { va: 0, size: 0 };
  let res = { signed: false, digestMatches: false, algorithm: null };
  if (sec.va && sec.size && sec.va + sec.size <= bytes.length) {
    res = { signed: true, digestMatches: false, algorithm: null };
    const blob = bytes.subarray(sec.va, sec.va + sec.size);
    for (const alg of ['sha256', 'sha1', 'md5']) {
      let ah;
      try { ah = computeAuthentihash(bytes, [alg]); } catch { ah = null; }
      if (!ah || !ah[alg]) continue;
      const hexd = ah[alg];
      const d = new Uint8Array(hexd.length / 2);
      for (let i = 0; i < d.length; i++) d[i] = parseInt(hexd.substr(i * 2, 2), 16);
      if (indexOfBytes(blob, d) >= 0) { res.digestMatches = true; res.algorithm = alg; break; }
    }
  }
  ctx._sig = res;
  return res;
}
function indexOfBytes(hay, needle) {
  if (!needle.length) return -1;
  for (let i = hay.indexOf(needle[0]); i >= 0 && i + needle.length <= hay.length; i = hay.indexOf(needle[0], i + 1)) {
    let ok = true;
    for (let k = 1; k < needle.length; k++) if (hay[i + k] !== needle[k]) { ok = false; break; }
    if (ok) return i;
  }
  return -1;
}
function coverageNote(sig) {
  if (!sig.signed) return 'the file is not signed';
  if (sig.digestMatches) return 'the Authenticode digest (' + sig.algorithm + ') matches the file, so this content is covered by the signature (signer and chain are checked by pe_authenticode)';
  return 'the file carries a signature whose digest does NOT match the content (modified after signing)';
}

// ---------------------------------------------------------------------------
// 11. Checksum
// ---------------------------------------------------------------------------
export function computePEChecksum(bytes, checksumOff) {
  // Sum of little-endian 16-bit words with end-around carry folded at the end
  // (the ImageHlp CheckSumMappedFile algorithm), skipping the 4-byte CheckSum
  // field, plus the file length. Linear, over a 16-bit typed view when aligned.
  const len = bytes.length;
  const words = len >>> 1;
  const skipA = checksumOff >>> 1;
  const skip = (checksumOff & 1) === 0 && checksumOff + 4 <= len ? skipA : -1;
  let lo = 0; // accumulates < 2^53 safely: 2^31 words of 0xffff at most per chunk
  let carry = 0;
  const aligned = (bytes.byteOffset & 1) === 0;
  const w16 = aligned ? new Uint16Array(bytes.buffer, bytes.byteOffset, words) : null;
  const LE = new Uint8Array(new Uint16Array([1]).buffer)[0] === 1;
  const CHUNK = 1 << 20;
  for (let base = 0; base < words; base += CHUNK) {
    const end = Math.min(words, base + CHUNK);
    let acc = 0;
    if (w16 && LE) {
      for (let i = base; i < end; i++) acc += w16[i];
    } else {
      for (let i = base; i < end; i++) acc += bytes[2 * i] | (bytes[2 * i + 1] << 8);
    }
    if (skip >= base && skip < end) acc -= (bytes[2 * skip] | (bytes[2 * skip + 1] << 8));
    if (skip + 1 >= base && skip + 1 < end) acc -= (bytes[2 * skip + 2] | (bytes[2 * skip + 3] << 8));
    lo += acc;
    if (lo > 0xffffffff) { carry += Math.floor(lo / 65536); lo %= 65536; }
  }
  if (skip < 0 && checksumOff + 4 <= len) {
    // odd checksum offset (malformed header): remove the 4 bytes as they fall in the word sum
    for (let k = 0; k < 4; k++) {
      const o = checksumOff + k;
      lo -= (o & 1) ? (bytes[o] << 8) : bytes[o];
    }
  }
  if (len & 1) lo += bytes[len - 1];
  let sum = lo + carry * 65536;
  while (sum > 0xffff) sum = (sum & 0xffff) + Math.floor(sum / 65536);
  return sum + len;
}

function checksumInfo(ctx) {
  const computed = computePEChecksum(ctx.bytes, ctx.checksumOff);
  const header = ctx.headerChecksum;
  return { header, computed, headerHex: h32(header), computedHex: hx(computed), offset: ctx.checksumOff, set: header !== 0, matches: header === computed };
}

// ---------------------------------------------------------------------------
// 12. Entry point
// ---------------------------------------------------------------------------
function entryPointInfo(ctx) {
  const { pe, bytes } = ctx;
  const ep = pe.entryPoint;
  const sec = ep ? ctx.sectionForRva(ep) : null;
  const off = ep ? ctx.rvaToOff(ep) : -1;
  const out = {
    rva: ep, va: hx(ctx.imageBase + BigInt(ep)), offset: off, section: sec ? sec.name : null,
    sectionIndex: sec ? ctx.secs.indexOf(sec) : -1, sectionPerm: sec ? sec.perm : null,
    inHeaders: !!ep && !sec && off >= 0, firstBytes: ''
  };
  if (off >= 0) out.firstBytes = bytesToHex(bytes.subarray(off, Math.min(bytes.length, off + 64)));
  return out;
}

// ---------------------------------------------------------------------------
// 13. Rich header
// ---------------------------------------------------------------------------
let COMPID_INDEX = null;
function compIdLabel(compid) {
  if (!COMPID_INDEX) {
    COMPID_INDEX = new Map();
    for (const [label, ids] of Object.entries(RICH_COMPIDS)) for (const id of ids) if (!COMPID_INDEX.has(id)) COMPID_INDEX.set(id, label);
  }
  return COMPID_INDEX.get(compid >>> 0) || null;
}

function rol32(v, n) { n &= 31; v >>>= 0; return n ? (((v << n) | (v >>> (32 - n))) >>> 0) : v; }

function richInfo(ctx) {
  const rich = ctx.pe.rich;
  if (!rich) return { present: false };
  const { bytes } = ctx;
  let csum = rich.offset >>> 0;
  for (let i = 0; i < rich.offset && i < bytes.length; i++) {
    if (i >= 0x3c && i < 0x40) continue;
    csum = (csum + rol32(bytes[i], i)) >>> 0;
  }
  for (const e of rich.entries) {
    const compid = ((e.prodId << 16) | e.buildId) >>> 0;
    csum = (csum + rol32(compid, e.count)) >>> 0;
  }
  const entries = rich.entries.map((e) => {
    const compid = ((e.prodId << 16) | e.buildId) >>> 0;
    const prod = RICH_PRODIDS[e.prodId] || null;
    return { prodId: e.prodId, buildId: e.buildId, count: e.count, compId: h32(compid), product: prod, toolset: compIdLabel(compid) };
  });
  return {
    present: true, offset: rich.offset, key: h32(rich.key), computedChecksum: h32(csum), valid: (csum >>> 0) === (rich.key >>> 0),
    hash: rich.hash, entries, totalObjects: rich.entries.reduce((a, e) => a + e.count, 0)
  };
}

// ---------------------------------------------------------------------------
// 14. Export extras
// ---------------------------------------------------------------------------
function exportsExtra(ctx) {
  const { r, warnings, bytes } = ctx;
  const d = ctx.dir(0);
  if (!d.va) return { present: false, exports: [] };
  const base = ctx.rvaToOff(d.va);
  if (base < 0) { warnings.push('Export directory RVA ' + hx(d.va) + ' does not map into the file.'); return { present: true, error: 'unmapped', exports: [] }; }
  const ts = r.u32(base + 4), nameRva = r.u32(base + 12), ordBase = r.u32(base + 16);
  let nFuncs = r.u32(base + 20), nNames = r.u32(base + 24);
  const aFuncs = r.u32(base + 28), aNames = r.u32(base + 32), aOrds = r.u32(base + 36);
  const no = ctx.rvaToOff(nameRva);
  const out = {
    present: true, timeDateStamp: ts, majorVersion: r.u16(base + 8), minorVersion: r.u16(base + 10),
    dllName: no >= 0 ? r.cstr(no, 512) : null, ordinalBase: ordBase, numberOfFunctions: nFuncs, numberOfNames: nNames,
    exports: [], forwarders: [], ordinalOnly: []
  };
  const fo = ctx.rvaToOff(aFuncs), nmo = ctx.rvaToOff(aNames), oo = ctx.rvaToOff(aOrds);
  if (fo < 0 && nFuncs) { warnings.push('Export address table does not map into the file.'); return out; }
  const fitF = Math.floor((bytes.length - fo) / 4);
  if (nFuncs > fitF) { warnings.push('Export directory claims ' + nFuncs + ' functions but only ' + fitF + ' fit in the file.'); nFuncs = Math.max(0, fitF); }
  const names = new Map();
  if (nmo >= 0 && oo >= 0) {
    const fitN = Math.min(Math.floor((bytes.length - nmo) / 4), Math.floor((bytes.length - oo) / 2));
    if (nNames > fitN) { warnings.push('Export directory claims ' + nNames + ' names but only ' + fitN + ' fit in the file.'); nNames = Math.max(0, fitN); }
    for (let i = 0; i < nNames; i++) {
      const sro = ctx.rvaToOff(r.u32(nmo + i * 4));
      const idx = r.u16(oo + i * 2);
      const nm = sro >= 0 ? r.cstr(sro, 1024) : '(unmapped)';
      if (!names.has(idx)) names.set(idx, []);
      names.get(idx).push(nm);
    }
  }
  for (let i = 0; i < nFuncs; i++) {
    const rva = r.u32(fo + i * 4);
    if (rva === 0) continue;
    const nm = names.get(i) || [null];
    let forwarder = null;
    if (rva >= d.va && rva < d.va + d.size) {
      const fo2 = ctx.rvaToOff(rva);
      forwarder = fo2 >= 0 ? r.cstr(fo2, 1024) : '(unmapped)';
    }
    for (const n of nm) {
      const e = { ordinal: ordBase + i, name: n, rva, forwarder };
      out.exports.push(e);
      if (forwarder) out.forwarders.push(e);
      if (n == null) out.ordinalOnly.push(e);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 15. Anomaly engine
// ---------------------------------------------------------------------------
const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };

function detectAnomalies(ctx, a) {
  const { pe, bytes } = ctx;
  const out = [];
  const add = (severity, title, detail) => out.push({ severity, title, detail });
  const secs = ctx.secs;
  const isDll = (pe.characteristics & 0x2000) !== 0;
  const repro = (a.debug || []).some((e) => e.type === 16);

  // checksum
  if (a.checksum) {
    if (!a.checksum.set) add('info', 'PE checksum not set', 'The optional-header CheckSum is 0. Normal for most user-mode programs; required for drivers and boot-critical images.');
    else if (!a.checksum.matches) add('medium', 'PE checksum mismatch', 'Header value ' + a.checksum.headerHex + ' but the recomputed checksum is ' + a.checksum.computedHex + '. The file was modified after linking (patching, appended data, tampering) or the header was forged.');
  }

  // entry point
  const ep = a.entryPoint;
  if (ep) {
    if (pe.entryPoint === 0) {
      if (!isDll) add('medium', 'Entry point is zero', 'An executable (non-DLL) image with AddressOfEntryPoint = 0.');
      else add('info', 'No entry point', 'DLL without DllMain entry point (resource-only or export-only DLL).');
    } else if (!ep.section) {
      add('high', ep.inHeaders ? 'Entry point inside the PE headers' : 'Entry point outside all sections',
        'AddressOfEntryPoint ' + hx(pe.entryPoint) + (ep.inHeaders ? ' lies in the header area, a technique used by packers and malformed files.' : ' does not fall inside any section.'));
    } else {
      const s = secs[ep.sectionIndex];
      if (!(s.characteristics & 0x20000000)) add('high', 'Entry point in a non-executable section', 'Entry point is in section "' + s.name + '" which lacks the MEM_EXECUTE flag.');
      if (s.characteristics & 0x80000000) add('medium', 'Entry point in a writable section', 'Entry point is in section "' + s.name + '" which is writable; typical of self-modifying or packed code.');
      if (secs.length > 1 && ep.sectionIndex === secs.length - 1) add('medium', 'Entry point in the last section', 'Entry point is in the last section ("' + s.name + '"); common for packers and file infectors.');
      if (ep.offset < 0) add('high', 'Entry point not backed by file data', 'Entry point RVA ' + hx(pe.entryPoint) + ' is beyond the raw data of section "' + s.name + '" (code is unpacked at run time).');
    }
  }

  // sections
  const fa = ctx.fileAlignment, sa = ctx.sectionAlignment;
  secs.forEach((s, i) => {
    const exec = (s.characteristics & 0x20000000) !== 0 || (s.characteristics & 0x20) !== 0;
    const w = (s.characteristics & 0x80000000) !== 0;
    if (exec && s.rawSize === 0 && s.virtualSize > 0) add('medium', 'Executable section with no raw data', 'Section "' + s.name + '" is executable with SizeOfRawData = 0 and VirtualSize ' + s.virtualSize + ' (filled at run time, typical of packers).');
    if ((s.characteristics & 0x20000000) && w) add('high', 'Writable and executable section (RWX)', 'Section "' + s.name + '" is readable, writable and executable.');
    if (s.rawSize > 0 && s.rawPointer + s.rawSize > bytes.length) add('high', 'Section extends beyond the end of file', 'Section "' + s.name + '" raw data ' + hx(s.rawPointer) + '+' + s.rawSize + ' ends past the file size ' + bytes.length + '.');
    if (s.rawSize > 0 && s.virtualSize > 0 && s.virtualSize > s.rawSize * 10 && s.virtualSize - s.rawSize > 0x10000) add('low', 'Virtual size much larger than raw size', 'Section "' + s.name + '" VirtualSize ' + s.virtualSize + ' vs SizeOfRawData ' + s.rawSize + '.');
    if (!s.name) add('low', 'Section without a name', 'Section #' + (i + 1) + ' has an empty name.');
    else if (!isPrintableAscii(s.name)) add('medium', 'Non-printable section name', 'Section #' + (i + 1) + ' name contains non-printable characters: ' + JSON.stringify(s.name) + '.');
    else if (PACKER_SECTIONS.has(s.name.toLowerCase())) add('medium', 'Section name associated with a known packer', 'Section "' + s.name + '" matches a section name used by executable packers / protectors.');
    else if (!STANDARD_SECTIONS.has(s.name.toLowerCase()) && !/^\.debug|^\.crt|^\.tls|^\.idata|^\.rdata|^\.data|^\.text|^\.bss|^\/\d+$|^\.pdata|^\.xdata|^page/i.test(s.name)) add('info', 'Unusual section name', 'Section "' + s.name + '" is not a standard compiler/linker section name.');
    if (fa && s.rawPointer % fa && s.rawSize) add('low', 'Section raw pointer not file-aligned', 'Section "' + s.name + '" PointerToRawData ' + hx(s.rawPointer) + ' is not a multiple of FileAlignment ' + hx(fa) + '.');
  });
  for (let i = 0; i < secs.length; i++) {
    for (let j = i + 1; j < secs.length; j++) {
      const A = secs[i], B = secs[j];
      if (A.rawSize && B.rawSize && A.rawPointer < B.rawPointer + B.rawSize && B.rawPointer < A.rawPointer + A.rawSize) add('medium', 'Overlapping section raw data', 'Sections "' + A.name + '" and "' + B.name + '" share file bytes.');
      const av = Math.max(A.virtualSize, A.rawSize), bv = Math.max(B.virtualSize, B.rawSize);
      if (av && bv && A.virtualAddress < B.virtualAddress + bv && B.virtualAddress < A.virtualAddress + av) add('medium', 'Overlapping section virtual ranges', 'Sections "' + A.name + '" and "' + B.name + '" overlap in memory.');
    }
  }
  if (pe.numSections === 0) add('high', 'No sections', 'The section table is empty.');
  if (pe.numSections > 96) add('medium', 'Excessive number of sections', 'NumberOfSections = ' + pe.numSections + ' (the loader limit is 96).');

  // SizeOfImage / SizeOfHeaders
  if (secs.length) {
    const last = secs.reduce((m, s) => (s.virtualAddress > m.virtualAddress ? s : m), secs[0]);
    const expect = align(last.virtualAddress + Math.max(last.virtualSize || last.rawSize, 0), sa || 0x1000);
    if (pe.sizeOfImage !== expect) add(pe.sizeOfImage < expect ? 'high' : 'low', 'SizeOfImage inconsistent with sections', 'SizeOfImage ' + hx(pe.sizeOfImage) + ', expected ' + hx(expect) + ' from the last section and SectionAlignment ' + hx(sa) + '.');
  }
  const hdrEnd = ctx.secTableOff + pe.numSections * 40;
  if (pe.sizeOfHeaders < hdrEnd) add('high', 'SizeOfHeaders too small', 'SizeOfHeaders ' + hx(pe.sizeOfHeaders) + ' is smaller than the end of the section table ' + hx(hdrEnd) + '.');
  else if (fa && pe.sizeOfHeaders % fa) add('low', 'SizeOfHeaders not file-aligned', 'SizeOfHeaders ' + hx(pe.sizeOfHeaders) + ' is not a multiple of FileAlignment ' + hx(fa) + '.');
  const firstRaw = secs.filter((s) => s.rawSize && s.rawPointer).reduce((m, s) => Math.min(m, s.rawPointer), Infinity);
  if (Number.isFinite(firstRaw) && pe.sizeOfHeaders > firstRaw) add('low', 'SizeOfHeaders overlaps section data', 'SizeOfHeaders ' + hx(pe.sizeOfHeaders) + ' extends past the first section raw data at ' + hx(firstRaw) + '.');
  if (ctx.numRvaRaw > 16) add('low', 'NumberOfRvaAndSizes larger than 16', 'NumberOfRvaAndSizes = ' + ctx.numRvaRaw + '.');

  // data directories
  pe.dataDirs.forEach((d, i) => {
    if (!d.va && !d.size) return;
    if (i === 4) {
      if (d.va + d.size > bytes.length) add('high', 'Security directory points outside the file', 'Certificate table at file offset ' + hx(d.va) + ' size ' + d.size + ' exceeds the file size ' + bytes.length + '.');
      return;
    }
    if (i === 15 && (d.va || d.size)) { add('low', 'Reserved data directory is used', 'Data directory 15 holds RVA ' + hx(d.va) + ' size ' + d.size + '.'); return; }
    if (d.va && d.va >= pe.sizeOfImage) add('high', 'Data directory outside the image', d.name + ' directory RVA ' + hx(d.va) + ' is beyond SizeOfImage ' + hx(pe.sizeOfImage) + '.');
    else if (d.va && ctx.rvaToOff(d.va) < 0 && i !== 12) add('medium', 'Data directory not backed by file data', d.name + ' directory RVA ' + hx(d.va) + ' does not map to bytes in the file.');
    else if (d.va && d.size && ctx.rvaToOff(d.va) >= 0 && ctx.rvaToOff(d.va) + d.size > bytes.length && i !== 12) add('medium', 'Data directory extends past the end of file', d.name + ' directory at RVA ' + hx(d.va) + ' size ' + d.size + '.');
  });

  // timestamps
  const ts = pe.timeDateStamp;
  const now = Math.floor(Date.now() / 1000);
  if (ts === 0) add('low', 'Header timestamp is zero', 'TimeDateStamp is 0 (stripped or deliberately cleared).');
  else if (repro) add('info', 'Reproducible build timestamp', 'A REPRO debug entry is present, so TimeDateStamp ' + h32(ts) + ' is a content hash, not a date.');
  else if (ts > now + 86400) add('medium', 'Header timestamp in the future', 'TimeDateStamp ' + fmtTime(ts) + ' is later than the current date.');
  else if (ts < 694224000) add('low', 'Header timestamp before 1992', 'TimeDateStamp ' + fmtTime(ts) + ' predates the PE format.');
  if (!repro) {
    const diff = (a.debug || []).filter((e) => e.timeDateStamp && ts && e.timeDateStamp !== ts);
    if (diff.length) add('low', 'Debug timestamp differs from header', diff.map((e) => e.typeName + ' ' + fmtTime(e.timeDateStamp)).join('; ') + ' vs header ' + fmtTime(ts) + ' (timestamp tampering or post-link modification).');
  }

  // TLS
  if (a.tls && a.tls.callbacks && a.tls.callbacks.length) {
    const fmtCb = (c) => c.va + (c.section ? ' (' + c.section + ')' : '');
    const rt = a.tls.callbacks.filter((c) => c.runtime);
    const own = a.tls.callbacks.filter((c) => !c.runtime);
    if (own.length) add('medium', 'TLS callbacks present', own.length + ' TLS callback(s) that are not standard runtime code run before the entry point: ' + own.map(fmtCb).join(', ') + '.' + (rt.length ? ' Also ' + rt.length + ' standard MinGW-w64 runtime callback(s): ' + rt.map((c) => fmtCb(c) + ' ' + c.runtime).join(', ') + '.' : ''));
    else add('info', 'TLS callbacks of the MinGW-w64 runtime', rt.length + ' TLS callback(s), all standard C runtime code present in every MinGW-w64 program: ' + rt.map((c) => fmtCb(c) + ' ' + c.runtime).join(', ') + '.');
  }
  else if (a.tls && a.tls.callbacksNote) add('low', 'TLS callback array not in file', a.tls.callbacksNote);

  // imports
  const nFuncs = (pe.imports || []).reduce((n, i) => n + i.funcs.length, 0);
  if (!pe.isDotNet) {
    if (nFuncs === 0 && !(isDll && pe.entryPoint === 0)) add('medium', 'No imports', 'The import table is empty or missing: the program resolves APIs itself (packed, shellcode-like or dynamically resolving).');
    else if (nFuncs > 0 && nFuncs < 10) {
      const nExp = (pe.exports && pe.exports.names ? pe.exports.names.length : 0);
      if (isDll && nExp >= 5) add('info', 'Few imports, many exports', 'Only ' + nFuncs + ' imported function(s) but ' + nExp + ' exports: a library that provides functions rather than uses them; not a sign of packing on its own.');
      else add('low', 'Very few imports', 'Only ' + nFuncs + ' imported function(s); packed executables look like this (they resolve the rest at run time), but so do small programs: check entropy and the packer report.');
    }
  }
  if (pe.importError) add('medium', 'Import directory unreadable', pe.importError);

  // relocations
  const ilOnly = (() => {
    if (!pe.isDotNet) return false;
    const o = ctx.rvaToOff(ctx.dir(14).va);
    return o >= 0 && (ctx.r.u32(o + 16) & 1) === 1; // COMIMAGE_FLAGS_ILONLY
  })();
  if (a.relocs && a.relocs.aslrButStripped && ilOnly) add('info', 'No base relocations (IL-only .NET image)', 'DYNAMIC_BASE is set and there are no base relocations; normal for an IL-only .NET assembly, which has no native code to relocate.');
  else if (a.relocs && a.relocs.aslrButStripped) add('medium', 'ASLR claimed but relocations stripped', 'DYNAMIC_BASE is set but ' + (a.relocs.relocsStrippedFlag ? 'the RELOCS_STRIPPED flag is set' : 'there are no base relocations') + ', so the image cannot actually be relocated.');

  // resources
  if (a.resources && a.resources.present) {
    for (const l of a.resources.leaves) {
      const where = l.typeName + '/' + l.label + ' (' + l.language + ')';
      if (l.sniff.kind === 'pe') {
        const sig = signatureCoverage(ctx);
        add(sig.digestMatches ? 'medium' : 'high', 'Embedded PE executable in resources', 'Resource ' + where + ', ' + l.size + ' bytes, SHA-256 ' + l.sha256 + '; ' + coverageNote(sig) + '.');
      }
      else if (l.sniff.kind === 'mz' || l.sniff.kind === 'elf') add('medium', 'Executable header in resources', 'Resource ' + where + ': ' + l.sniff.label + '.');
      if (l.size >= LARGE_RESOURCE) add('medium', 'Huge resource', 'Resource ' + where + ' is ' + l.size + ' bytes.');
      if (l.flags.includes('high-entropy') && !l.sniff.image && !l.sniff.compressed && l.typeId !== 3 && l.typeId !== 1) add('medium', 'High-entropy resource', 'Resource ' + where + ' has entropy ' + l.entropy.toFixed(2) + ' bits/byte with no known compressed format (encrypted or packed payload?).');
      if (l.sniff.script) add('low', 'Script text in resources', 'Resource ' + where + ': ' + l.sniff.label + '.');
    }
    if (a.resources.totalSize > bytes.length * 0.5 && a.resources.totalSize > 65536) add('low', 'Resources dominate the file', 'Resources total ' + a.resources.totalSize + ' bytes, more than half of the file.');
  }

  // overlay: the same severities as the same content in resources
  if (pe.overlaySize > 0) {
    const parts = (a.sectionHashes && a.sectionHashes.overlay && a.sectionHashes.overlay.parts) || [];
    for (const p of parts) {
      if (p.kind !== 'data') continue;
      const at = 'offset ' + hx(p.offset) + ', ' + p.size + ' bytes' + (p.where ? ', ' + p.where : '');
      if (p.where === 'after the certificate table') add('medium', 'Data appended after the certificate table', at + ': ' + p.label + '. Appending after the signature is a known way to add a payload to a signed file.');
      const members = p.members && p.members.entries.length ? p.members.entries : null;
      const memberText = members ? ' Members (' + members.length + '): ' + members.map((m) => m.name + ' (' + m.size + ' bytes' + (m.encrypted ? ', encrypted' : '') + ')').join(', ') + '.' : '';
      if (p.embeddedPE) {
        const sig = signatureCoverage(ctx);
        add(sig.digestMatches ? 'medium' : 'high', 'Embedded PE executable in overlay', 'PE at offset ' + hx(p.embeddedPE.offset) + ', ' + p.embeddedPE.length + ' bytes, SHA-256 ' + p.embeddedPE.sha256 + ' (overlay ' + at + ', ' + p.label + '); ' + coverageNote(sig) + '.');
      } else if (p.sniff.kind === 'mz' || p.sniff.kind === 'elf' || p.identify.family === 'executable') {
        add('medium', 'Executable header in overlay', 'Overlay ' + at + ': ' + p.label + '.');
      } else if (p.identify.family === 'archive' || p.identify.family === 'compressed' || p.sniff.compressed || /installer/i.test(p.label)) {
        const execMembers = members ? members.filter((m) => EXEC_EXT.test(m.name)) : [];
        add(execMembers.length ? 'medium' : 'low', execMembers.length ? 'Overlay archive with executable members' : 'Overlay holds an archive', 'Overlay ' + at + ': ' + p.label + ' (self-extractor or installer payload).' + memberText + (execMembers.length ? ' Executable / script members: ' + execMembers.map((m) => m.name).join(', ') + '.' : ''));
      } else if (p.entropy >= 7.2 && p.identify.family === 'unknown') {
        add('medium', 'High-entropy overlay', 'Overlay ' + at + ' has entropy ' + p.entropy.toFixed(2) + ' bits/byte with no known format (encrypted or packed payload?).');
      } else if (p.sniff.script) {
        add('low', 'Script text in overlay', 'Overlay ' + at + ': ' + p.label + '.');
      } else {
        add('low', 'Overlay data present', 'Overlay ' + at + ' (' + p.label + ', entropy ' + p.entropy.toFixed(2) + ').');
      }
      const others = (p.embedded || []).filter((x) => x.offset !== p.offset && x.type !== 'PE');
      if (others.length) add('info', 'Embedded content in overlay', 'Carved from the overlay: ' + others.map((x) => x.type + ' at ' + hx(x.offset) + ' (' + x.length + ' bytes)').join(', ') + '.');
      if (p.carveNote) add('info', 'Overlay not carved', p.carveNote + '.');
    }
  }

  // rich
  if (a.rich && a.rich.present && !a.rich.valid) add('medium', 'Rich header checksum invalid', 'XOR key ' + a.rich.key + ' but the recomputed checksum is ' + a.rich.computedChecksum + ': the Rich header or DOS stub was edited or copied from another file.');

  // version info vs internal name
  const vi = a.versionInfo;
  if (vi && vi.strings) {
    const orig = (vi.strings.OriginalFilename || '').trim();
    const internal = (vi.strings.InternalName || '').trim();
    const expName = a.exportsExtra && a.exportsExtra.dllName ? a.exportsExtra.dllName.trim() : '';
    const base = (s) => s.toLowerCase().replace(/\.(exe|dll|sys|ocx|cpl|scr|mui|drv|efi)$/i, '');
    if (orig && expName && base(orig) !== base(expName)) add('medium', 'OriginalFilename differs from the export name', 'Version info OriginalFilename "' + orig + '" vs export directory DLL name "' + expName + '".');
    if (orig && internal && base(orig) !== base(internal)) add('low', 'OriginalFilename differs from InternalName', 'Version info OriginalFilename "' + orig + '" vs InternalName "' + internal + '".');
  }

  return collapseFindings(ctx, out);
}

// Repeated findings of one kind (e.g. thousands of overlapping-section pairs from a
// garbage section table) collapse into one entry that keeps every instance; a broken
// section table is reported first as the root cause.
function collapseFindings(ctx, list) {
  const { pe, bytes } = ctx;
  const hdrEnd = ctx.secTableOff + pe.numSections * 40;
  const broken = pe.numSections > 96 || hdrEnd > bytes.length || (pe.sizeOfHeaders && hdrEnd > pe.sizeOfHeaders && pe.numSections > 16);
  const SECTION_DERIVED = /section|SizeOfImage|SizeOfHeaders|Writable and executable|Virtual size/i;
  const groups = new Map();
  for (const x of list) {
    const k = x.severity + '|' + x.title;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(x);
  }
  const out = [];
  for (const items of groups.values()) {
    if (items.length <= 3) { out.push(...items); continue; }
    const first = items[0];
    out.push({ severity: first.severity, title: first.title + ' (' + items.length + ' occurrences)', detail: first.detail + ' The same finding occurs ' + items.length + ' times; every instance is listed under "instances".', count: items.length, instances: items.map((i) => i.detail) });
  }
  if (pe.truncated) {
    // a field outside the file is unknown: findings derived from it are suppressed and kept as instances
    const DERIVED = /section|SizeOf|import|checksum|relocation|ASLR|entry point|Data directory|Security directory|timestamp|Overlapping|Rich/i;
    const kept = [], dropped = [];
    for (const x of out) (DERIVED.test(x.title) ? dropped : kept).push(x);
    const rc = { severity: 'high', rootCause: true, title: 'File truncated (root cause)', detail: 'The ' + pe.truncated.what + ' needs ' + pe.truncated.needed + ' bytes but the file ends at ' + pe.truncated.at + ' (offset ' + hx(pe.truncated.at) + '). Fields beyond that point are unknown' + (pe.unknownFields && pe.unknownFields.length ? ' (' + pe.unknownFields.join(', ') + ')' : '') + '; ' + dropped.length + ' finding(s) that would be read from missing data are suppressed and listed under "instances".', instances: dropped.map((x) => '[' + x.severity.toUpperCase() + '] ' + x.title + ': ' + x.detail), count: dropped.length };
    out.length = 0;
    out.push(rc, ...kept);
  } else if (broken) {
    const derived = list.filter((x) => SECTION_DERIVED.test(x.title)).length;
    out.unshift({ severity: 'high', rootCause: true, title: 'Malformed section table (root cause)', detail: 'NumberOfSections = ' + pe.numSections + '; the section table ends at ' + hx(hdrEnd) + (hdrEnd > bytes.length ? ', past the end of the file (' + bytes.length + ' bytes)' : ', past SizeOfHeaders ' + hx(pe.sizeOfHeaders)) + '. Whatever follows the real headers is read as section entries, so ' + derived + ' section-related finding(s) below are consequences of this one defect, not independent problems.' });
  }
  out.sort((x, y) => (y.rootCause ? 1 : 0) - (x.rootCause ? 1 : 0) || SEV_ORDER[x.severity] - SEV_ORDER[y.severity]);
  return out;
}

// ---------------------------------------------------------------------------
// Combined structured entry point
// ---------------------------------------------------------------------------
function analyzePEDeepImpl(bytes) {
  if (!(bytes instanceof Uint8Array)) return { error: 'Expected a Uint8Array.' };
  const ctx = buildContext(bytes);
  if (ctx.error) return { error: ctx.error };
  const a = {};
  a.format = ctx.pe.format;
  a.machine = ctx.pe.machineName;
  a.imageBase = hx(ctx.imageBase);
  a.timeDateStamp = ctx.pe.timeDateStamp;
  a.resources = safe(ctx, 'Resources', () => walkResources(ctx), { present: false, leaves: [], typeSummary: {}, totalSize: 0 });
  const verLeaves = a.resources.leaves.filter((l) => l.typeId === 16);
  const vers = verLeaves.map((l) => safe(ctx, 'Version info', () => parseVersionLeaf(ctx, l), { error: 'parse error' }));
  a.versionInfo = vers.length ? { ...vers[0], additional: vers.slice(1) } : null;
  if (a.versionInfo && a.versionInfo.warnings) for (const w of a.versionInfo.warnings) ctx.warnings.push('Version info: ' + w);
  const manLeaves = a.resources.leaves.filter((l) => l.typeId === 24);
  const mans = manLeaves.map((l) => safe(ctx, 'Manifest', () => {
    const xml = decodeText(leafData(ctx, l) || new Uint8Array(0));
    return { resource: l.label, language: l.language, xml, summary: summarizeManifest(xml) };
  }, null)).filter(Boolean);
  a.manifest = mans.length ? { ...mans[0], additional: mans.slice(1) } : null;
  a.icons = safe(ctx, 'Icons', () => buildIcons(ctx, a.resources), { groups: [], largest: null, iconCount: 0 });
  a.tls = safe(ctx, 'TLS', () => parseTLS(ctx), { present: false, callbacks: [] });
  a.delayImports = safe(ctx, 'Delay imports', () => parseDelayImports(ctx), []);
  a.boundImports = safe(ctx, 'Bound imports', () => parseBoundImports(ctx), []);
  a.ordinalImports = safe(ctx, 'Ordinal imports', () => ordinalImports(ctx, a.delayImports), []);
  a.debug = safe(ctx, 'Debug directory', () => parseDebug(ctx), []);
  a.loadConfig = safe(ctx, 'Load config', () => parseLoadConfig(ctx), { present: false });
  a.relocs = safe(ctx, 'Relocations', () => parseRelocs(ctx), null);
  a.exceptions = safe(ctx, 'Exceptions', () => parseExceptions(ctx), null);
  a.sectionHashes = safe(ctx, 'Section hashes', () => sectionHashes(ctx), { sections: [], overlay: null });
  a.trailingRegions = ctx.pe.trailingRegions || [];
  a.truncated = ctx.pe.truncated || null;
  a.checksum = safe(ctx, 'Checksum', () => checksumInfo(ctx), null);
  a.entryPoint = safe(ctx, 'Entry point', () => entryPointInfo(ctx), null);
  a.rich = safe(ctx, 'Rich header', () => richInfo(ctx), { present: false });
  a.exportsExtra = safe(ctx, 'Exports', () => exportsExtra(ctx), { present: false, exports: [] });
  a.anomalies = safe(ctx, 'Anomalies', () => detectAnomalies(ctx, a), []);
  a.warnings = ctx.pe.warnings.concat(ctx.warnings);
  return a;
}

// Analysed once per bytes object (every pe_* report uses the same analysis); read-only result.
export const analyzePEDeep = memoByBytes(analyzePEDeepImpl);

// Individual structured helpers (each runs only what it needs).
function withCtx(bytes, fn) {
  if (!(bytes instanceof Uint8Array)) return { error: 'Expected a Uint8Array.' };
  const ctx = buildContext(bytes);
  if (ctx.error) return { error: ctx.error };
  const v = fn(ctx);
  return v;
}
export function peResources(bytes) { return withCtx(bytes, (c) => ({ ...walkResources(c), warnings: c.warnings })); }
export function peVersionInfo(bytes) { return withCtx(bytes, (c) => { const l = walkResources(c).leaves.find((x) => x.typeId === 16); return l ? parseVersionLeaf(c, l) : null; }); }
export function peManifest(bytes) { return withCtx(bytes, (c) => { const l = walkResources(c).leaves.find((x) => x.typeId === 24); if (!l) return null; const xml = decodeText(leafData(c, l) || new Uint8Array(0)); return { xml, summary: summarizeManifest(xml) }; }); }
export function peIcons(bytes) { return withCtx(bytes, (c) => buildIcons(c, walkResources(c))); }
export function peTLS(bytes) { return withCtx(bytes, (c) => parseTLS(c)); }
export function peDelayImports(bytes) { return withCtx(bytes, (c) => parseDelayImports(c)); }
export function peBoundImports(bytes) { return withCtx(bytes, (c) => parseBoundImports(c)); }
export function peDebugDirectory(bytes) { return withCtx(bytes, (c) => parseDebug(c)); }
export function peLoadConfig(bytes) { return withCtx(bytes, (c) => parseLoadConfig(c)); }
export function peRelocations(bytes) { return withCtx(bytes, (c) => parseRelocs(c)); }
export function peExceptions(bytes) { return withCtx(bytes, (c) => parseExceptions(c)); }
export function peSectionHashes(bytes) { return withCtx(bytes, (c) => sectionHashes(c)); }
export function peChecksum(bytes) { return withCtx(bytes, (c) => checksumInfo(c)); }
export function peEntryPoint(bytes) { return withCtx(bytes, (c) => entryPointInfo(c)); }
export function peRich(bytes) { return withCtx(bytes, (c) => richInfo(c)); }
export function peExportsExtra(bytes) { return withCtx(bytes, (c) => exportsExtra(c)); }
export function peAnomalies(bytes) { const a = analyzePEDeep(bytes); return a.error ? a : a.anomalies; }

// ---------------------------------------------------------------------------
// Report formatting
// ---------------------------------------------------------------------------
function header(L, title) { L.push(title); L.push('='.repeat(60)); }
function sub(L, title) { L.push(''); L.push(title); L.push('-'.repeat(60)); }

function fmtResources(L, a) {
  const res = a.resources;
  if (!res.present) { L.push('No resource directory.'); return; }
  L.push(`Resource directory: RVA ${hx(res.rva)}, size ${res.size}, ${res.leaves.length} leaf/leaves, ${res.totalSize} bytes of resource data`);
  L.push('Types: ' + Object.entries(res.typeSummary).map(([k, v]) => `${k} x${v}`).join(', '));
  for (const l of res.leaves) {
    L.push('');
    L.push(`  [${l.index}] ${l.typeName} / ${l.label} / ${l.language} (lang 0x${l.langId.toString(16).padStart(4, '0')})`);
    L.push(`      RVA ${hx(l.rva)}  offset ${l.offset >= 0 ? hx(l.offset) : '(not in file)'}  size ${l.size}  code page ${l.codePage}`);
    L.push(`      entropy ${l.entropy.toFixed(3)}  chi-square ${l.chiSquare.toFixed(1)}  content: ${l.sniff.label}`);
    if (l.md5) L.push(`      MD5 ${l.md5}`);
    if (l.sha256) L.push(`      SHA-256 ${l.sha256}`);
    if (l.flags.length) L.push(`      FLAGS: ${l.flags.join(', ')}`);
  }
}

function fmtVersion(L, a) {
  const vi = a.versionInfo;
  if (!vi) { L.push('No VERSION resource.'); return; }
  const one = (v, idx) => {
    if (idx) { L.push(''); L.push(`Additional VERSION resource #${idx + 1}`); }
    if (v.error) { L.push('Error: ' + v.error); return; }
    if (v.fixed) {
      const f = v.fixed;
      L.push(`File version:     ${f.fileVersion}`);
      L.push(`Product version:  ${f.productVersion}`);
      L.push(`File flags:       ${h32(f.fileFlags)} (mask ${h32(f.fileFlagsMask)}) ${f.fileFlagNames.join(', ') || '(none)'}`);
      L.push(`File OS:          ${h32(f.fileOS)} ${f.fileOSName}`);
      L.push(`File type:        ${f.fileTypeName} (${f.fileType}), subtype ${f.fileSubtypeName}`);
      if (f.fileDate !== '0') L.push(`File date:        ${f.fileDate}`);
    } else L.push('VS_FIXEDFILEINFO: not present');
    for (const t of v.stringTables) {
      L.push('');
      L.push(`StringFileInfo ${t.key} - ${t.language}, code page ${t.codePage}`);
      const w = Math.max(16, ...t.strings.map((s) => s.key.length + 1));
      for (const s of t.strings) L.push(`  ${(s.key + ':').padEnd(w)} ${s.value}`);
    }
    if (v.translations.length) {
      L.push('');
      L.push('VarFileInfo Translation: ' + v.translations.map((t) => `${t.hex} (${t.language}, code page ${t.codePage})`).join('; '));
    }
  };
  one(vi, 0);
  (vi.additional || []).forEach((v, i) => one(v, i + 1));
}

function fmtManifest(L, a) {
  const m = a.manifest;
  if (!m) { L.push('No MANIFEST resource.'); return; }
  const one = (mm, idx) => {
    if (idx) { L.push(''); L.push(`Additional manifest #${idx + 1}`); }
    const s = mm.summary;
    L.push(`Resource:                 ${mm.resource} (${mm.language})`);
    L.push(`requestedExecutionLevel:  ${s.requestedExecutionLevel ?? '(not specified)'}`);
    L.push(`uiAccess:                 ${s.uiAccess ?? '(not specified)'}`);
    if (s.assemblyIdentity) L.push(`Assembly identity:        ${Object.entries(s.assemblyIdentity).map(([k, v]) => k + '=' + v).join(' ')}`);
    L.push(`Dependent assemblies:     ${s.dependentAssemblies.length ? '' : '(none)'}`);
    for (const d of s.dependentAssemblies) L.push('  ' + Object.entries(d).map(([k, v]) => k + '=' + v).join(' '));
    L.push(`Supported OS:             ${s.supportedOS.length ? '' : '(none declared)'}`);
    for (const o of s.supportedOS) L.push(`  ${o.id}  ${o.name}`);
    L.push(`DPI aware:                ${s.dpiAware ?? '(not specified)'}`);
    L.push(`DPI awareness:            ${s.dpiAwareness ?? '(not specified)'}`);
    if (s.longPathAware != null) L.push(`Long path aware:          ${s.longPathAware}`);
    if (s.autoElevate != null) L.push(`autoElevate:              ${s.autoElevate}`);
    if (s.activeCodePage != null) L.push(`Active code page:         ${s.activeCodePage}`);
    if (s.heapType != null) L.push(`Heap type:                ${s.heapType}`);
    L.push('');
    L.push('Manifest XML:');
    L.push(mm.xml);
  };
  one(m, 0);
  (m.additional || []).forEach((mm, i) => one(mm, i + 1));
}

function fmtIcons(L, a) {
  const ic = a.icons;
  if (!ic.groups.length) { L.push(`No GROUP_ICON resources (${ic.iconCount} RT_ICON leaf/leaves).`); return; }
  for (const g of ic.groups) {
    L.push(`Icon group ${g.group} (${g.language}): ${g.count} image(s), rebuilt .ico ${g.icoSize} bytes${g.icoMd5 ? ', MD5 ' + g.icoMd5 : ''}`);
    for (const e of g.entries) L.push(`  #${e.iconId}  ${e.width}x${e.height}  ${e.bitCount} bpp  ${e.bytesInRes} bytes  ${e.found ? e.format + '  MD5 ' + e.md5 : 'MISSING'}`);
    for (const w of g.warnings) L.push('  warning: ' + w);
  }
  if (ic.largest) L.push(`Largest icon: #${ic.largest.iconId} ${ic.largest.width}x${ic.largest.height} ${ic.largest.bitCount} bpp, MD5 ${ic.largest.md5}`);
}

function fmtTLS(L, a) {
  const t = a.tls;
  if (!t.present) { L.push('No TLS directory.'); return; }
  if (t.error) { L.push('TLS directory present but ' + t.error + '.'); return; }
  L.push(`TLS directory at RVA ${hx(t.rva)} (offset ${hx(t.offset)})`);
  L.push(`  StartAddressOfRawData: ${t.startAddressOfRawData}`);
  L.push(`  EndAddressOfRawData:   ${t.endAddressOfRawData}`);
  L.push(`  AddressOfIndex:        ${t.addressOfIndex}`);
  L.push(`  AddressOfCallBacks:    ${t.addressOfCallBacks}`);
  L.push(`  SizeOfZeroFill:        ${t.sizeOfZeroFill}`);
  L.push(`  Characteristics:       ${h32(t.characteristics)}`);
  if (t.callbacks.length) {
    L.push(`  Callbacks (${t.callbacks.length}) - these run BEFORE the entry point:`);
    for (const c of t.callbacks) L.push(`    ${c.va}  RVA ${c.rva != null ? hx(c.rva) : '?'}  section ${c.section || '(none)'}`);
  } else L.push('  Callbacks: none' + (t.callbacksNote ? ' (' + t.callbacksNote + ')' : ''));
}

function fmtDelay(L, a) {
  if (!a.delayImports.length) L.push('No delay-load imports.');
  for (const d of a.delayImports) {
    L.push(`${d.dll}  (${d.funcs.length} function(s), attributes ${h32(d.attributes)}${d.rvaBased ? '' : ', VA-based (old style)'})`);
    for (const f of d.funcs) L.push('    ' + (f.name != null ? f.name : `ordinal #${f.ordinal}${f.resolvedName ? ' -> ' + f.resolvedName : ''}`));
  }
  L.push('');
  if (!a.boundImports.length) L.push('Bound imports: none.');
  else {
    L.push('Bound imports:');
    for (const b of a.boundImports) {
      L.push(`  ${b.module}  ${fmtTime(b.timeDateStamp)}`);
      for (const f of b.forwarders) L.push(`    forwarder ref ${f.module}  ${fmtTime(f.timeDateStamp)}`);
    }
  }
  L.push('');
  if (!a.ordinalImports.length) L.push('Imports by ordinal: none.');
  else {
    L.push('Imports by ordinal:');
    for (const o of a.ordinalImports) L.push(`  [${o.source}] ${o.dll} #${o.ordinal} -> ${o.name || '(name unknown for this ordinal)'}`);
  }
}

function fmtDebug(L, a) {
  if (!a.debug.length) { L.push('No debug directory.'); return; }
  for (const e of a.debug) {
    L.push(`${e.typeName} (type ${e.type})  timestamp ${fmtTime(e.timeDateStamp)}  version ${e.majorVersion}.${e.minorVersion}  size ${e.sizeOfData}  RVA ${hx(e.addressOfRawData)}  offset ${hx(e.pointerToRawData)}`);
    const d = e.decoded;
    if (!d) continue;
    if (e.type === 2) {
      L.push(`    ${d.format}${d.guid ? ' GUID ' + d.guid : ''}${d.signature ? ' signature ' + d.signature : ''}${d.age != null ? ' age ' + d.age : ''}`);
      if (d.pdbPath != null) L.push(`    PDB path: ${d.pdbPath}`);
    } else if (e.type === 16) L.push('    ' + (d.hash != null ? `hash (${d.hashLength} bytes): ${d.hash}` : d.note));
    else if (e.type === 12) L.push(`    Pre-VC++ 11.00: ${d.preVC11}  C/C++: ${d.cCpp}  /GS: ${d.gs}  /sdl: ${d.sdl}  guardN: ${d.guardN}`);
    else if (e.type === 20) L.push(`    ${d.value} ${d.flags.join(', ') || '(no flags)'}`);
    else if (e.type === 13) {
      L.push(`    signature ${d.signature} "${d.signatureText}", ${d.entries.length} entr${d.entries.length === 1 ? 'y' : 'ies'}`);
      for (const p of d.entries) L.push(`      RVA ${hx(p.rva)}  size ${p.size}  ${p.name}`);
    } else if (e.type === 19) L.push(`    ${d.algorithm}: ${d.checksum}`);
    else if (e.type === 17) L.push(`    ${d.signature} uncompressed ${d.uncompressedSize} bytes, compressed ${d.compressedSize} bytes`);
  }
}

function fmtLoadConfig(L, a) {
  const lc = a.loadConfig;
  if (!lc.present) { L.push('No load configuration directory.'); return; }
  if (lc.error) { L.push('Load configuration present but ' + lc.error + '.'); return; }
  L.push(`Load config at RVA ${hx(lc.rva)} (offset ${hx(lc.offset)}), structure size ${lc.size}, directory size ${lc.directorySize}`);
  if (lc.sizeNote) L.push('  note: ' + lc.sizeNote);
  for (const k of lc.fieldOrder) {
    const v = lc.fields[k];
    L.push(`  ${k.padEnd(42)} ${typeof v === 'number' ? (k === 'TimeDateStamp' && v ? fmtTime(v) : hx(v) + (v > 9 ? ' (' + v + ')' : '')) : v}`);
  }
  if (lc.guardFlags) L.push(`GuardFlags: ${lc.guardFlags} ${lc.guardFlagNames.join(', ') || '(none)'}${lc.cfFunctionTableStride ? ', CF table stride +' + lc.cfFunctionTableStride + ' byte(s)' : ''}`);
  if (lc.cfgFunctionCount !== undefined) L.push(`CFG function table entries: ${lc.cfgFunctionCount}`);
  if (lc.seh) {
    L.push(`SafeSEH handler table ${lc.seh.table}, ${lc.seh.count} handler(s):`);
    for (const h of lc.seh.handlers) L.push('    RVA ' + hx(h));
  }
}

function fmtRelocs(L, a) {
  const r = a.relocs;
  if (r) {
    L.push(`Base relocations: ${r.present ? `RVA ${hx(r.rva)}, size ${r.size}, ${r.blocks} block(s), ${r.entries} entr${r.entries === 1 ? 'y' : 'ies'}` : 'none'}`);
    for (const [k, v] of Object.entries(r.byType)) L.push(`  ${k.padEnd(20)} ${v}`);
    L.push(`ASLR (DYNAMIC_BASE): ${r.aslrClaimed ? 'claimed' : 'not claimed'}${r.relocsStrippedFlag ? ', RELOCS_STRIPPED flag set' : ''}`);
    if (r.aslrButStripped) L.push('  WARNING: ASLR is claimed but the image has no usable relocations.');
    if (r.blockList.length) {
      L.push('Blocks:');
      for (const b of r.blockList) L.push(`  page ${hx(b.pageRva)}  size ${b.size}  entries ${b.entries}`);
    }
  }
  const e = a.exceptions;
  L.push('');
  if (!e || !e.present) L.push('Exception directory: none.');
  else if (e.note) L.push('Exception directory: ' + e.note);
  else L.push(`Exception directory: RVA ${hx(e.rva)}, size ${e.size}, ${e.count} function entr${e.count === 1 ? 'y' : 'ies'}${e.count ? `, code range ${hx(e.minBegin)} - ${hx(e.maxEnd)}` : ''}`);
}

function fmtSectionHashes(L, a) {
  for (const s of a.sectionHashes.sections) {
    L.push(`${(s.name || '(noname)').padEnd(10)} raw ${hx(s.rawPointer)}+${s.rawSize}  ${s.perm}  entropy ${s.entropy.toFixed(3)}  chi-square ${s.chiSquare.toFixed(1)}`);
    L.push(`    MD5     ${s.md5}`);
    L.push(`    SHA-1   ${s.sha1}`);
    L.push(`    SHA-256 ${s.sha256}`);
    if (s.available < s.size) L.push(`    (only ${s.available} of ${s.size} raw bytes are in the file)`);
  }
  const o = a.sectionHashes.overlay;
  L.push('');
  for (const g of a.trailingRegions || []) L.push(`${g.kind === 'certificate' ? 'Certificate table (Authenticode)' : 'COFF symbol and string table'} at ${hx(g.offset)}, ${g.size} bytes (a known structure, not overlay)`);
  if (!o) L.push('Overlay: none.');
  else {
    L.push(`Overlay at ${hx(o.offset)}, ${o.size} bytes, entropy ${o.entropy.toFixed(3)}, chi-square ${o.chiSquare.toFixed(1)}, content: ${o.sniff.label}`);
    L.push(`    MD5     ${o.md5}`);
    L.push(`    SHA-1   ${o.sha1}`);
    L.push(`    SHA-256 ${o.sha256}`);
    for (const p of o.parts || []) {
      L.push(`    part ${hx(p.offset)}+${p.size}: ${p.label}${p.where ? ' (' + p.where + ')' : ''}`);
      if (p.members) {
        for (const m of p.members.entries) L.push(`        member ${m.name}  ${m.size} bytes (${m.compressedSize} compressed, method ${m.method}${m.encrypted ? ', encrypted' : ''})`);
        for (const w of p.members.warnings) L.push(`        note: ${w}`);
      }
      for (const x of p.embedded || []) if (x.offset !== p.offset || p.kind !== 'data') L.push(`        embedded ${x.type} at ${hx(x.offset)} (${x.length} bytes${x.truncated ? ', truncated' : ''})`);
      if (p.carveNote) L.push(`        ${p.carveNote}`);
    }
  }
}

function fmtChecksum(L, a) {
  const c = a.checksum;
  L.push(`Header CheckSum:     ${c.headerHex} (at file offset ${hx(c.offset)})`);
  L.push(`Computed CheckSum:   ${h32(c.computed)}`);
  L.push(`Result:              ${!c.set ? 'not set (0)' : (c.matches ? 'MATCH' : 'MISMATCH')}`);
}

function fmtEntry(L, a) {
  const e = a.entryPoint;
  L.push(`Entry point RVA:   ${hx(e.rva)}`);
  L.push(`Entry point VA:    ${e.va}`);
  L.push(`File offset:       ${e.offset >= 0 ? hx(e.offset) : '(not backed by file data)'}`);
  L.push(`Section:           ${e.section ? `${e.section} (#${e.sectionIndex + 1}, ${e.sectionPerm})` : (e.inHeaders ? '(inside PE headers)' : '(none)')}`);
  if (e.firstBytes) {
    L.push('First bytes:');
    for (let i = 0; i < e.firstBytes.length; i += 32) L.push('  ' + e.firstBytes.slice(i, i + 32).replace(/(..)/g, '$1 ').trim());
  }
}

function fmtRich(L, a) {
  const r = a.rich;
  if (!r.present) { L.push('No Rich header (not linked by the Microsoft linker, or stripped).'); return; }
  L.push(`Offset:            ${hx(r.offset)}`);
  L.push(`XOR key:           ${r.key}`);
  L.push(`Computed checksum: ${r.computedChecksum}  -> ${r.valid ? 'VALID' : 'INVALID (header edited or transplanted)'}`);
  L.push(`Rich hash (MD5):   ${r.hash}`);
  L.push(`Entries:           ${r.entries.length}, ${r.totalObjects} object(s) in total`);
  L.push('');
  L.push('  comp.id     prodId  build   count  product / toolset');
  for (const e of r.entries) {
    L.push(`  ${e.compId}  ${String(e.prodId).padStart(6)}  ${String(e.buildId).padStart(5)}  ${String(e.count).padStart(6)}  ${e.product || '(unknown product id)'}${e.toolset ? '  ' + e.toolset : ''}`);
  }
}

function fmtExports(L, a) {
  const x = a.exportsExtra;
  if (!x.present) { L.push('No export directory.'); return; }
  if (x.error) { L.push('Export directory present but ' + x.error + '.'); return; }
  L.push(`DLL name:      ${x.dllName ?? '(none)'}`);
  L.push(`Timestamp:     ${fmtTime(x.timeDateStamp)}`);
  L.push(`Ordinal base:  ${x.ordinalBase}`);
  L.push(`Functions:     ${x.numberOfFunctions}, names: ${x.numberOfNames}, forwarders: ${x.forwarders.length}, ordinal-only: ${x.ordinalOnly.length}`);
  for (const e of x.exports) L.push(`  #${String(e.ordinal).padEnd(5)} ${hx(e.rva).padEnd(10)} ${e.name ?? '(ordinal only)'}${e.forwarder ? '  -> ' + e.forwarder : ''}`);
}

function fmtAnomalies(L, a) {
  if (!a.anomalies.length) { L.push('No anomalies detected.'); return; }
  const c = { high: 0, medium: 0, low: 0, info: 0 };
  for (const x of a.anomalies) c[x.severity]++;
  const collapsed = a.anomalies.filter((x) => x.instances && x.instances.length);
  L.push(`${a.anomalies.length} finding(s): ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info` + (collapsed.length ? ` (${collapsed.length} collapsed or suppressed group(s), every instance listed at the end)` : ''));
  for (const x of a.anomalies) {
    L.push('');
    L.push(`[${x.severity.toUpperCase()}] ${x.title}`);
    L.push('    ' + x.detail);
  }
  for (const x of collapsed) {
    L.push('');
    L.push(`Instances - ${x.title}`);
    for (const d of x.instances) L.push('    ' + d);
  }
}

function fmtWarnings(L, a) {
  if (a.warnings && a.warnings.length) {
    sub(L, 'Parser warnings');
    for (const w of a.warnings) L.push('  ' + w);
  }
}

function makeReport(title, fmt) {
  return function (input) {
    let bytes;
    try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
    if (!bytes || bytes.length === 0) return 'Error: no input bytes supplied.';
    let a;
    try { a = analyzePEDeep(bytes); } catch (e) { return 'Error: analysis failed: ' + (e && e.message ? e.message : String(e)); }
    if (a.error) return 'Error: ' + a.error;
    const L = [];
    header(L, title);
    try { fmt(L, a); } catch (e) { L.push('Error while formatting: ' + (e && e.message ? e.message : String(e))); }
    fmtWarnings(L, a);
    return L.join('\n');
  };
}

export const peResourcesReport = makeReport('PE Resources', fmtResources);
export const peVersionInfoReport = makeReport('PE Version Information', fmtVersion);
export const peManifestReport = makeReport('PE Manifest', fmtManifest);
export const peTlsReport = makeReport('PE TLS Directory', fmtTLS);
export const peDelayImportsReport = makeReport('PE Delay-Load, Bound and Ordinal Imports', fmtDelay);
export const peDebugDirectoryReport = makeReport('PE Debug Directory', fmtDebug);
export const peLoadConfigReport = makeReport('PE Load Configuration', fmtLoadConfig);
export const peRelocationsReport = makeReport('PE Relocations and Exception Directory', fmtRelocs);
export const peSectionHashesReport = makeReport('PE Section Hashes', fmtSectionHashes);
// The checksum needs only the headers and one pass over the file, not the full analysis.
export function peChecksumReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes || bytes.length === 0) return 'Error: no input bytes supplied.';
  const ctx = buildContext(bytes);
  if (ctx.error) return 'Error: ' + ctx.error;
  const L = [];
  header(L, 'PE Checksum');
  fmtChecksum(L, { checksum: checksumInfo(ctx) });
  fmtWarnings(L, { warnings: ctx.pe.warnings.concat(ctx.warnings) });
  return L.join('\n');
}
export const peEntryPointReport = makeReport('PE Entry Point', fmtEntry);
export const peAnomaliesReport = makeReport('PE Anomalies', fmtAnomalies);
export const peRichHeaderReport = makeReport('PE Rich Header', fmtRich);
export const peDeepReport = makeReport('PE Deep Analysis', (L, a) => {
  L.push(`Format: ${a.format}   Machine: ${a.machine}   Image base: ${a.imageBase}   Timestamp: ${fmtTime(a.timeDateStamp)}`);
  sub(L, 'Anomalies'); fmtAnomalies(L, a);
  sub(L, 'Entry point'); fmtEntry(L, a);
  sub(L, 'Checksum'); fmtChecksum(L, a);
  sub(L, 'Section hashes'); fmtSectionHashes(L, a);
  sub(L, 'Rich header'); fmtRich(L, a);
  sub(L, 'Exports'); fmtExports(L, a);
  sub(L, 'Delay-load, bound and ordinal imports'); fmtDelay(L, a);
  sub(L, 'TLS'); fmtTLS(L, a);
  sub(L, 'Debug directory'); fmtDebug(L, a);
  sub(L, 'Load configuration'); fmtLoadConfig(L, a);
  sub(L, 'Relocations and exceptions'); fmtRelocs(L, a);
  sub(L, 'Version information'); fmtVersion(L, a);
  sub(L, 'Manifest'); fmtManifest(L, a);
  sub(L, 'Icons'); fmtIcons(L, a);
  sub(L, 'Resources'); fmtResources(L, a);
});

export const OPS = [
  { id: 'pe_resources', name: 'PE Resources', category: 'binary_analysis', func: peResourcesReport, params: [] },
  { id: 'pe_version_info', name: 'PE Version Info', category: 'binary_analysis', func: peVersionInfoReport, params: [] },
  { id: 'pe_manifest', name: 'PE Manifest', category: 'binary_analysis', func: peManifestReport, params: [] },
  { id: 'pe_tls', name: 'PE TLS Callbacks', category: 'binary_analysis', func: peTlsReport, params: [] },
  { id: 'pe_delay_imports', name: 'PE Delay Imports', category: 'binary_analysis', func: peDelayImportsReport, params: [] },
  { id: 'pe_debug_directory', name: 'PE Debug Directory', category: 'binary_analysis', func: peDebugDirectoryReport, params: [] },
  { id: 'pe_load_config', name: 'PE Load Config', category: 'binary_analysis', func: peLoadConfigReport, params: [] },
  { id: 'pe_relocations', name: 'PE Relocations', category: 'binary_analysis', func: peRelocationsReport, params: [] },
  { id: 'pe_section_hashes', name: 'PE Section Hashes', category: 'binary_analysis', func: peSectionHashesReport, params: [] },
  { id: 'pe_checksum', name: 'PE Checksum', category: 'binary_analysis', func: peChecksumReport, params: [] },
  { id: 'pe_entry_point', name: 'PE Entry Point', category: 'binary_analysis', func: peEntryPointReport, params: [] },
  { id: 'pe_anomalies', name: 'PE Anomalies', category: 'binary_analysis', func: peAnomaliesReport, params: [] },
  { id: 'pe_rich_header', name: 'PE Rich Header', category: 'binary_analysis', func: peRichHeaderReport, params: [] },
  { id: 'pe_deep', name: 'PE Deep Analysis', category: 'binary_analysis', func: peDeepReport, params: [] }
];
