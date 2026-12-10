/**
 * PyInstaller archive (CArchive / PKG) reader for frozen Python executables
 * (PE, ELF or Mach-O): cookie, Python version, Python library name, every
 * table-of-contents entry, the module list of the embedded PYZ archive and
 * extraction of individual entries (zlib-compressed entries are inflated).
 */

import { unzlibSync } from 'fflate';
import { toBytes, hex } from './binUtils.js';

const COOKIE_MAGIC = [0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]; // "MEI\x0c\x0b\x0a\x0b\x0e"
const TYPECODES = {
  b: 'binary (shared library / extension)', m: 'module (bootstrap)', M: 'package (bootstrap)', s: 'script (entry point)',
  x: 'data file', z: 'PYZ archive', Z: 'zip file', o: 'runtime option', l: 'symbolic link', n: 'splash screen resources',
  d: 'dependency (other archive)'
};
const PYZ_TYPES = { 0: 'module', 1: 'package', 2: 'data', 3: 'namespace package' };

const be32 = (b, o) => (o < 0 || o + 4 > b.length ? -1 : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0);
const utf8 = (b) => (typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: false }).decode(b) : String.fromCharCode(...b));

function rfindAll(bytes, pat) {
  const out = [];
  for (let i = bytes.length - pat.length; i >= 0; i--) {
    if (bytes[i] !== pat[0]) continue;
    let ok = true;
    for (let j = 1; j < pat.length; j++) if (bytes[i + j] !== pat[j]) { ok = false; break; }
    if (ok) out.push(i);
  }
  return out;
}

function parseToc(bytes, start, len, warnings) {
  const entries = [];
  const options = [];
  let p = start;
  const end = start + len;
  let guard = 0;
  while (p + 18 <= end && guard++ < 1000000) {
    const entryLen = be32(bytes, p);
    if (entryLen < 18 || p + entryLen > end) { warnings.push(`TOC entry at ${hex(p)} has an invalid length ${entryLen}; TOC parsing stopped.`); break; }
    const offset = be32(bytes, p + 4), clen = be32(bytes, p + 8), ulen = be32(bytes, p + 12);
    const flag = bytes[p + 16], type = String.fromCharCode(bytes[p + 17]);
    let ne = p + 18;
    const nameEnd = p + entryLen;
    let z = ne;
    while (z < nameEnd && bytes[z] !== 0) z++;
    const name = utf8(bytes.subarray(ne, z));
    if (type === 'o') options.push(name);
    else entries.push({ name, type, typeName: TYPECODES[type] || 'unknown type', offset, compressedSize: clen, uncompressedSize: ulen, compressed: flag !== 0 });
    p += entryLen;
  }
  return { entries, options };
}

/**
 * Find and parse the PyInstaller archive.
 * @returns {{ found: boolean, cookieOffset?, packageStart?, packageLength?, tocOffset?, tocLength?, pythonVersion?: string, pyversRaw?: number,
 *             pythonLibrary?: string, cookieFormat?: string, entries?: [{name, type, typeName, offset, compressedSize, uncompressedSize, compressed, fileOffset}],
 *             options?: string[], pyz?: [{ entryName, pythonMagic, tocOffset, modules: [{name, type, typeName, offset, length}] }], warnings: string[] }}
 */
export function pyinstallerArchive(bytes) {
  const warnings = [];
  const cands = rfindAll(bytes, COOKIE_MAGIC);
  for (const c of cands) {
    for (const fmt of ['2.1+', '2.0']) {
      const cookieLen = fmt === '2.1+' ? 88 : 24;
      if (c + cookieLen > bytes.length) continue;
      const pkgLen = be32(bytes, c + 8), tocOff = be32(bytes, c + 12), tocLen = be32(bytes, c + 16), pyvers = be32(bytes, c + 20);
      const end = c + cookieLen;
      const start = end - pkgLen;
      if (pkgLen <= 0 || start < 0 || tocOff + tocLen > pkgLen || tocLen < 18) continue;
      let lib = '';
      if (fmt === '2.1+') {
        let z = c + 24;
        while (z < c + 88 && bytes[z] !== 0) z++;
        lib = utf8(bytes.subarray(c + 24, z));
        if (!lib || !/^[\x20-\x7e]+$/.test(lib)) continue;
      }
      const tocW = [];
      const { entries, options } = parseToc(bytes, start + tocOff, tocLen, tocW);
      if (!entries.length) continue;
      const bad = entries.filter((e) => e.offset + e.compressedSize > pkgLen);
      if (bad.length) tocW.push(`${bad.length} entr${bad.length === 1 ? 'y extends' : 'ies extend'} beyond the archive.`);
      const major = pyvers >= 100 ? Math.floor(pyvers / 100) : Math.floor(pyvers / 10);
      const minor = pyvers >= 100 ? pyvers % 100 : pyvers % 10;
      for (const e of entries) e.fileOffset = start + e.offset;
      const res = {
        found: true, cookieOffset: c, cookieFormat: fmt === '2.1+' ? 'PyInstaller 2.1 or later (88-byte cookie)' : 'PyInstaller 2.0 (24-byte cookie)',
        packageStart: start, packageLength: pkgLen, tocOffset: start + tocOff, tocLength: tocLen,
        pyversRaw: pyvers, pythonVersion: `${major}.${minor}`, pythonLibrary: lib || null,
        overlayAfterPackage: bytes.length - end, entries, options, pyz: [], warnings: [...warnings, ...tocW]
      };
      for (const e of entries.filter((x) => x.type === 'z')) {
        try { res.pyz.push(parsePyz(bytes, e, res.warnings)); } catch (err) { res.warnings.push(`PYZ ${e.name}: ${err.message}`); }
      }
      return res;
    }
  }
  return { found: false, warnings: cands.length ? ['Cookie magic present but no consistent archive could be parsed.'] : [] };
}

// ---------------------------------------------------------------------------
// minimal marshal reader (enough for PYZ tables of contents)
// ---------------------------------------------------------------------------
function marshalLoad(bytes, start, end) {
  let p = start;
  const refs = [];
  let depth = 0;
  const u8 = () => { if (p >= end) throw new Error('marshal data truncated'); return bytes[p++]; };
  const i32 = () => { if (p + 4 > end) throw new Error('marshal data truncated'); const v = bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24); p += 4; return v; };
  const str = (n) => { if (n < 0 || p + n > end) throw new Error('marshal string out of range'); const s = bytes.subarray(p, p + n); p += n; return s; };
  const read = () => {
    if (++depth > 64) throw new Error('marshal nesting too deep');
    const code = u8();
    const flag = code & 0x80;
    const t = String.fromCharCode(code & 0x7f);
    let idx = -1;
    const reserve = () => { if (flag) { idx = refs.length; refs.push(null); } };
    const done = (v) => { if (flag) { if (idx < 0) refs.push(v); else refs[idx] = v; } depth--; return v; };
    switch (t) {
      case '0': depth--; return undefined; // NULL (dict terminator)
      case 'N': return done(null);
      case 'T': return done(true);
      case 'F': return done(false);
      case 'i': return done(i32());
      case 'l': { const n = i32(); let v = 0; const k = Math.abs(n); for (let i = 0; i < k; i++) { const d = bytes[p] | (bytes[p + 1] << 8); p += 2; v += d * Math.pow(32768, i); } return done(n < 0 ? -v : v); }
      case 'g': p += 8; return done(0);
      case 'u': case 't': case 'a': case 'A': return done(utf8(str(i32())));
      case 'z': case 'Z': return done(utf8(str(u8())));
      case 's': return done(str(i32()));
      case 'r': { const r = i32(); depth--; return refs[r]; }
      case '(': case '[': case ')': {
        const n = t === ')' ? u8() : i32();
        if (n < 0 || n > 10000000) throw new Error('marshal container size out of range');
        reserve();
        const arr = [];
        if (idx >= 0) refs[idx] = arr;
        for (let i = 0; i < n; i++) arr.push(read());
        return done(arr);
      }
      case '{': {
        reserve();
        const obj = [];
        if (idx >= 0) refs[idx] = obj;
        for (let guard = 0; guard < 10000000; guard++) { const k = read(); if (k === undefined) break; const v = read(); obj.push([k, v]); }
        return done(obj);
      }
      default: throw new Error(`unsupported marshal type '${t}' at ${hex(p - 1)}`);
    }
  };
  return read();
}

function parsePyz(bytes, entry, warnings) {
  const base = entry.fileOffset;
  const out = { entryName: entry.name, modules: [] };
  if (entry.compressed) { warnings.push(`PYZ entry ${entry.name} is compressed as a whole; module list not read.`); return out; }
  if (be32(bytes, base) !== 0x50595a00) { warnings.push(`PYZ entry ${entry.name} has no PYZ magic.`); return out; }
  out.pythonMagic = Array.from(bytes.subarray(base + 4, base + 8)).map((x) => x.toString(16).padStart(2, '0')).join('');
  const tocOff = be32(bytes, base + 8);
  out.tocOffset = base + tocOff;
  const end = base + entry.compressedSize;
  if (tocOff <= 0 || base + tocOff >= end) { warnings.push(`PYZ ${entry.name}: TOC offset out of range.`); return out; }
  const toc = marshalLoad(bytes, base + tocOff, Math.min(end, bytes.length));
  const items = Array.isArray(toc) ? toc : [];
  for (const it of items) {
    const [name, info] = Array.isArray(it) ? it : [null, null];
    if (typeof name !== 'string' || !Array.isArray(info) || info.length < 3) continue;
    const [type, off, len] = info;
    const tnum = typeof type === 'boolean' ? (type ? 1 : 0) : type;
    out.modules.push({ name, type: tnum, typeName: PYZ_TYPES[tnum] || String(tnum), offset: off, length: len, fileOffset: base + off });
  }
  return out;
}

function inflate(data) {
  return unzlibSync(data);
}

/**
 * Extract a top-level entry by name (or a PYZ module as "PYZ.pyz/module.name").
 * PYZ modules are returned as a .pyc file (16-byte header + marshalled code) when asPyc is true.
 * @returns {{ name, data: Uint8Array } | { error: string }}
 */
export function pyinstallerExtract(bytes, name, { asPyc = true } = {}) {
  const a = pyinstallerArchive(bytes);
  if (!a.found) return { error: 'No PyInstaller archive found.' };
  const e = a.entries.find((x) => x.name === name);
  if (e) {
    const raw = bytes.subarray(e.fileOffset, Math.min(bytes.length, e.fileOffset + e.compressedSize));
    try { return { name, data: e.compressed ? inflate(raw) : raw.slice() }; } catch (err) { return { error: `Inflate failed for ${name}: ${err.message}` }; }
  }
  for (const pz of a.pyz) {
    const pre = pz.entryName + '/';
    if (!name.startsWith(pre)) continue;
    const mod = pz.modules.find((m) => m.name === name.slice(pre.length));
    if (!mod) break;
    if (mod.length === 0) return { name, data: new Uint8Array(0) };
    const raw = bytes.subarray(mod.fileOffset, Math.min(bytes.length, mod.fileOffset + mod.length));
    let code;
    try { code = inflate(raw); } catch (err) { return { error: `Inflate failed for ${name}: ${err.message}` }; }
    if (!asPyc || !pz.pythonMagic) return { name, data: code };
    const out = new Uint8Array(16 + code.length);
    for (let i = 0; i < 4; i++) out[i] = parseInt(pz.pythonMagic.substr(i * 2, 2), 16);
    out.set(code, 16);
    return { name, data: out };
  }
  return { error: `No entry named ${name}.` };
}

export function pyinstallerReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let a;
  try { a = pyinstallerArchive(bytes); } catch (e) { return 'Error: archive parse failed: ' + e.message; }
  const L = ['PyInstaller Archive', '='.repeat(60)];
  if (!a.found) {
    L.push('No PyInstaller archive cookie found (not a PyInstaller executable, or the archive was stripped / modified).');
    for (const w of a.warnings) L.push('Warning: ' + w);
    return L.join('\n');
  }
  L.push(`Cookie:          ${hex(a.cookieOffset)} (${a.cookieFormat})`);
  L.push(`Package:         ${hex(a.packageStart)}, ${a.packageLength} bytes`);
  L.push(`TOC:             ${hex(a.tocOffset)}, ${a.tocLength} bytes, ${a.entries.length} entries`);
  L.push(`Python version:  ${a.pythonVersion} (raw ${a.pyversRaw})`);
  if (a.pythonLibrary) L.push(`Python library:  ${a.pythonLibrary}`);
  if (a.overlayAfterPackage) L.push(`Data after the archive: ${a.overlayAfterPackage} bytes`);
  const scripts = a.entries.filter((e) => e.type === 's');
  if (scripts.length) L.push(`Entry scripts:   ${scripts.map((s) => s.name).join(', ')}`);
  if (a.options.length) { L.push(''); L.push(`Runtime options (${a.options.length})`); L.push('-'.repeat(60)); for (const o of a.options) L.push('  ' + o); }
  L.push('');
  L.push(`Table of contents (${a.entries.length})`);
  L.push('-'.repeat(60));
  L.push('  type  compressed  stored     original   offset      name');
  for (const e of a.entries) {
    L.push(`  ${e.type.padEnd(4)}  ${(e.compressed ? 'yes' : 'no').padEnd(10)}  ${String(e.compressedSize).padStart(9)}  ${String(e.uncompressedSize).padStart(9)}  ${hex(e.fileOffset, 8)}  ${e.name}  (${e.typeName})`);
  }
  for (const pz of a.pyz) {
    L.push('');
    L.push(`PYZ archive ${pz.entryName}: ${pz.modules.length} module(s)${pz.pythonMagic ? ', bytecode magic ' + pz.pythonMagic : ''}`);
    L.push('-'.repeat(60));
    for (const m of pz.modules) L.push(`  ${m.typeName.padEnd(17)} ${String(m.length).padStart(9)}  ${m.name}`);
  }
  if (a.warnings.length) { L.push(''); for (const w of a.warnings) L.push('Warning: ' + w); }
  return L.join('\n');
}

export const OPS = [
  { id: 'pyinstaller_list', name: 'PyInstaller Archive List', category: 'binary_analysis', func: pyinstallerReport, params: [] }
];
