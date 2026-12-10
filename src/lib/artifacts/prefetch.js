/**
 * Windows Prefetch (.pf) parser (category 'forensic_artifacts').
 *
 * Handles the compressed Windows 8.1+/10/11 container ("MAM" + XPRESS Huffman,
 * with its optional CRC32) and the SCCA structure of format versions 17 (XP /
 * 2003), 23 (Vista / 7), 26 (8.1) and 30 / 31 (10 / 11): executable name and
 * hash, run count, last run times, volumes (device path, serial number,
 * creation time, directories, file references) and the loaded-file list with
 * NTFS file references. Every offset and count is checked against the file.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { bytesToHex, bytesToBase64 } from '../binary/binUtils.js';
import { readInput, headMatches, capLines, isEmptyInput, warningLines } from './input.js';
import { xpressHuffmanDecompress } from '../compress/mslz.js';
import { crc32 } from '../compress/common.js';

const MAX_DECOMPRESSED = 64 * 1024 * 1024;

function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
function wstr(b, o, chars) { let s = ''; for (let i = 0; i < chars && o + i * 2 + 1 < b.length; i++) s += String.fromCharCode(u16(b, o + i * 2)); return s; }
function wstrz(b, o, maxChars) { let s = ''; for (let i = 0; i < maxChars && o + i * 2 + 1 < b.length; i++) { const c = u16(b, o + i * 2); if (!c) break; s += String.fromCharCode(c); } return s; }

function filetime(v) {
  if (v === 0n) return null;
  const secs = v / 10000000n, frac = v % 10000000n;
  const d = new Date(Number(secs - 11644473600n) * 1000);
  if (isNaN(d.getTime())) return `(invalid FILETIME 0x${v.toString(16)})`;
  const iso = d.toISOString();
  return iso.slice(0, iso.indexOf('.')) + '.' + frac.toString().padStart(7, '0') + 'Z';
}
function fileRef(b, o) { const lo = u32(b, o), hi = u16(b, o + 4), seq = u16(b, o + 6); return { entry: hi * 0x100000000 + lo, sequence: seq }; }

/** Unwrap the MAM container. Returns {data, container} or {error}. */
export function decompressPrefetch(bytes) {
  if (bytes.length >= 8 && bytes[0] === 0x4d && bytes[1] === 0x41 && bytes[2] === 0x4d) {
    const fmt = bytes[3];
    const algo = fmt & 0x0f;
    const hasCrc = (fmt & 0x80) !== 0;
    const size = u32(bytes, 4);
    const container = { signature: 'MAM', format: fmt, algorithm: algo === 4 ? 'XPRESS Huffman' : algo === 3 ? 'XPRESS' : algo === 2 ? 'LZNT1' : 'unknown ' + algo, declaredSize: size, hasCrc, compressedSize: bytes.length - (hasCrc ? 12 : 8) };
    if (algo !== 4) return { error: `MAM container uses compression format ${algo} (${container.algorithm}); only XPRESS Huffman (4), the format Windows uses for prefetch files, is supported.`, container };
    if (size > MAX_DECOMPRESSED) return { error: `MAM header declares ${size} decompressed bytes, above the ${MAX_DECOMPRESSED / 1048576} MB limit for a prefetch file; the header is damaged.`, container };
    const dataStart = hasCrc ? 12 : 8;
    if (hasCrc) {
      const stored = u32(bytes, 8);
      const tmp = bytes.slice(0, 12); tmp[8] = tmp[9] = tmp[10] = tmp[11] = 0;
      const calc = crc32(bytes, crc32(tmp), 12, bytes.length);
      container.crcStored = stored; container.crcCalc = calc; container.crcOk = stored === calc;
    }
    let r;
    try { r = xpressHuffmanDecompress(bytes.subarray(dataStart), { outputSize: size, maxOutput: Math.max(size, 1) }); }
    catch (e) { return { error: `XPRESS Huffman decompression failed: ${e.message}`, container }; }
    container.decompressedSize = r.data.length;
    container.warnings = (r.info && r.info.warnings) || [];
    if (r.data.length !== size) container.warnings.push(`decompressed ${r.data.length} bytes, the header declares ${size}`);
    return { data: r.data, container };
  }
  return { data: bytes, container: null };
}

const VOL_ENTRY = { 17: 40, 23: 104, 26: 104, 30: 96, 31: 96 };

export function parsePrefetch(input) {
  const res = { ok: false, warnings: [] };
  const w = res.warnings;
  const un = decompressPrefetch(input);
  res.container = un.container;
  if (un.error) { res.error = un.error; return res; }
  const b = un.data;
  res.data = b;
  if (b.length < 84 || String.fromCharCode(b[4], b[5], b[6], b[7]) !== 'SCCA') {
    res.error = un.container ? 'Decompressed data has no "SCCA" signature at offset 4: not a prefetch file or damaged.' : 'Not a Windows prefetch file: neither a "MAM" compressed container nor the "SCCA" signature at offset 4.';
    return res;
  }
  const version = u32(b, 0);
  if (!VOL_ENTRY[version]) w.push(`unknown format version ${version}; parsed with the nearest known layout`);
  const v = version <= 17 ? 17 : version <= 23 ? 23 : version <= 26 ? 26 : version === 30 ? 30 : 31;
  res.version = version;
  res.declaredSize = u32(b, 12);
  if (res.declaredSize !== b.length) w.push(`header declares ${res.declaredSize} bytes, the (decompressed) file has ${b.length}`);
  res.executable = wstrz(b, 16, 30);
  res.hash = u32(b, 76);
  const fi = 84;
  const metricsOff = u32(b, fi), metricsCount = u32(b, fi + 4);
  const traceOff = u32(b, fi + 8), traceCount = u32(b, fi + 12);
  const namesOff = u32(b, fi + 16), namesSize = u32(b, fi + 20);
  const volOff = u32(b, fi + 24), volCount = u32(b, fi + 28), volSize = u32(b, fi + 32);
  Object.assign(res, { metricsOff, metricsCount, traceOff, traceCount, namesOff, namesSize, volOff, volCount, volSize });
  // last run times and run count
  res.lastRuns = [];
  if (v === 17) { res.lastRuns.push(u64(b, 120)); res.runCount = u32(b, 144); }
  else if (v === 23) { res.lastRuns.push(u64(b, 128)); res.runCount = u32(b, 152); }
  else {
    for (let i = 0; i < 8; i++) res.lastRuns.push(u64(b, 128 + i * 8));
    // version 30 has two variants told apart by the metrics array offset (304: run count at 208, otherwise at 200)
    res.runCountOffset = v === 26 || metricsOff === 304 ? 208 : 200;
    res.runCount = u32(b, res.runCountOffset);
  }
  res.lastRuns = res.lastRuns.filter((x) => x !== 0n).map(filetime);
  // filename strings
  const namesEnd = namesOff + namesSize;
  if (namesEnd > b.length) w.push(`filename strings section (0x${namesOff.toString(16)}, ${namesSize} bytes) runs past the end of the file`);
  const nameAt = (off, chars) => (namesOff + off + chars * 2 <= b.length ? wstr(b, namesOff + off, chars) : null);
  // metrics
  const mSize = v === 17 ? 20 : 32;
  let mc = metricsCount;
  if (metricsOff + mc * mSize > b.length) { const cap = Math.max(0, Math.floor((b.length - metricsOff) / mSize)); w.push(`metrics array declares ${metricsCount} entries, only ${cap} fit in the file`); mc = cap; }
  res.files = [];
  for (let i = 0; i < mc; i++) {
    const o = metricsOff + i * mSize;
    const nOff = u32(b, o + (v === 17 ? 8 : 12)), nChars = u32(b, o + (v === 17 ? 12 : 16));
    const name = nChars < 32768 ? nameAt(nOff, nChars) : null;
    if (name === null) w.push(`metrics entry ${i}: filename (offset ${nOff}, ${nChars} chars) lies outside the filename strings`);
    const f = { index: i, name: name === null ? '(unreadable)' : name, flags: u32(b, o + (v === 17 ? 16 : 20)) };
    if (v !== 17) { const r = fileRef(b, o + 24); if (r.entry || r.sequence) f.ref = r; }
    res.files.push(f);
  }
  // volumes
  res.volumes = [];
  const ve = VOL_ENTRY[v] || 96;
  let vc = volCount;
  if (volOff + vc * ve > b.length) { const cap = Math.max(0, Math.floor((b.length - volOff) / ve)); w.push(`volume information declares ${volCount} volumes, only ${cap} fit`); vc = cap; }
  for (let i = 0; i < vc; i++) {
    const o = volOff + i * ve;
    const dpOff = u32(b, o), dpChars = u32(b, o + 4);
    const vol = {
      index: i,
      devicePath: volOff + dpOff + dpChars * 2 <= b.length && dpChars < 32768 ? wstr(b, volOff + dpOff, dpChars) : '(unreadable)',
      created: filetime(u64(b, o + 8)),
      serial: u32(b, o + 16).toString(16).toUpperCase().padStart(8, '0'),
      directories: [], fileRefs: [],
    };
    const refsOff = u32(b, o + 20), refsSize = u32(b, o + 24);
    const dirOff = u32(b, o + 28), dirCount = u32(b, o + 32);
    let p = volOff + dirOff;
    for (let k = 0; k < dirCount && k < 100000; k++) {
      const n = u16(b, p);
      if (p + 2 + (n + 1) * 2 > b.length) { w.push(`volume ${i}: directory string ${k} runs past the end of the file`); break; }
      vol.directories.push(wstr(b, p + 2, n));
      p += 2 + (n + 1) * 2;
    }
    if (refsSize >= 8 && volOff + refsOff + refsSize <= b.length) {
      const ro = volOff + refsOff;
      const count = u32(b, ro + 4);
      const start = [16, 8].find((s) => s + count * 8 === refsSize) ?? (refsSize >= 16 ? 16 : 8);
      const n = Math.min(count, Math.floor((refsSize - start) / 8));
      for (let k = 0; k < n; k++) vol.fileRefs.push(fileRef(b, ro + start + k * 8));
    } else if (refsSize) w.push(`volume ${i}: file references (0x${refsOff.toString(16)}, ${refsSize} bytes) lie outside the file`);
    res.volumes.push(vol);
  }
  // full path of the executable: the loaded file whose name ends with it
  // the header name holds at most 29 characters; a longer name is truncated there, so it is matched as a prefix of the last path component
  const exeU = res.executable.toUpperCase();
  const base = (f) => f.name.toUpperCase().split('\\').pop();
  let hit = res.files.find((f) => base(f) === exeU);
  if (!hit && exeU.length >= 29) hit = res.files.find((f) => base(f).startsWith(exeU));
  res.executablePath = hit ? hit.name : null;
  res.nameTruncated = !!hit && base(hit) !== exeU;
  res.ok = true;
  return res;
}

const isPfHead = (h) => h.length >= 8 && ((h[0] === 0x4d && h[1] === 0x41 && h[2] === 0x4d) || (h[4] === 0x53 && h[5] === 0x43 && h[6] === 0x43 && h[7] === 0x41));
function decodeInput(input) {
  if (isEmptyInput(input)) return { err: 'Error: no input bytes supplied.' };
  if (!headMatches(input, isPfHead, 16)) return { err: 'Error: Not a Windows prefetch file: neither a "MAM" compressed container nor the "SCCA" signature at offset 4.' };
  let bytes; try { bytes = readInput(input, isPfHead); } catch (e) { return { err: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { err: 'Error: no input bytes supplied.' };
  return { bytes };
}

const VERSION_NAMES = { 17: 'Windows XP / Server 2003', 23: 'Windows Vista / 7', 26: 'Windows 8.1', 30: 'Windows 10 / 11', 31: 'Windows 11' };

export function prefetchParse(input, prefetchOutput) {
  const d = decodeInput(input); if (d.err) return d.err;
  const res = parsePrefetch(d.bytes);
  const mode = String(prefetchOutput || 'report');
  if (res.error) return 'Error: ' + res.error;
  if (mode === 'decompressed_base64') return bytesToBase64(res.data);
  if (mode === 'decompressed_hex') return bytesToHex(res.data);
  const L = [];
  title(L, 'Windows Prefetch File');
  kv(L, 'File size', fmtSize(d.bytes.length));
  if (res.container) {
    const c = res.container;
    section(L, 'Compressed container');
    kv(L, '  Signature', `MAM, format byte 0x${c.format.toString(16)} (${c.algorithm}${c.hasCrc ? ', with CRC32' : ''})`);
    kv(L, '  Decompressed size', `${c.decompressedSize} bytes (header: ${c.declaredSize})`);
    if (c.hasCrc) kv(L, '  CRC32', c.crcOk ? 'valid' : `MISMATCH (stored 0x${c.crcStored.toString(16)}, computed 0x${c.crcCalc.toString(16)})`);
    for (const x of c.warnings) res.warnings.push('decompression: ' + x);
  }
  section(L, 'Header');
  kv(L, '  Format version', `${res.version} (${VERSION_NAMES[res.version] || 'unknown'})`);
  kv(L, '  Executable', printable(res.executable));
  kv(L, '  Full path', res.executablePath ? printable(res.executablePath) + (res.nameTruncated ? ' (the header holds the name truncated to 29 characters)' : '') : '(not found in the loaded-file list)');
  kv(L, '  Prefetch hash', res.hash.toString(16).toUpperCase().padStart(8, '0'));
  kv(L, '  Run count', String(res.runCount) + (res.runCountOffset === 200 ? ' (Windows 10 layout variant with the run count at offset 200)' : ''));
  section(L, `Last run times (${res.lastRuns.length})`);
  if (!res.lastRuns.length) L.push('  (none recorded)');
  res.lastRuns.forEach((t, i) => L.push(`  ${i + 1}. ${t}`));
  section(L, `Volumes (${res.volumes.length})`);
  for (const v of res.volumes) {
    L.push(`  [${v.index}] ${printable(v.devicePath)}`);
    kv(L, '      Serial number', v.serial);
    kv(L, '      Created', v.created || '(not set)');
    kv(L, '      Directories', String(v.directories.length));
    for (const dir of v.directories) L.push('        ' + printable(dir));
    if (v.fileRefs.length) kv(L, '      File references', v.fileRefs.map((r) => `${r.entry}-${r.sequence}`).join(', '));
  }
  section(L, `Loaded files (${res.files.length}, in load order)`);
  for (const f of res.files) L.push(`  ${String(f.index).padStart(4)}  ${printable(f.name)}` + (f.ref ? `  [MFT ${f.ref.entry}-${f.ref.sequence}]` : ''));
  kv(L, 'Trace chains', `${res.traceCount} entries at 0x${res.traceOff.toString(16)}`);
  L.push(...warningLines(res.warnings, printable));
  return capLines(L);
}

export const OPS = guardOps([
  { id: 'prefetch_parse', name: 'Prefetch Parse', category: 'forensic_artifacts', func: prefetchParse, params: ['prefetchOutput'] },
]);

export const PARAMS = {
  prefetchOutput: { type: 'select', label: 'Output', description: 'Report, or the decompressed SCCA data (compressed Windows 8.1+ files)', default: 'report', options: [{ value: 'report', label: 'Report' }, { value: 'decompressed_base64', label: 'Decompressed (base64)' }, { value: 'decompressed_hex', label: 'Decompressed (hex)' }] },
};
