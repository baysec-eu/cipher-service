/**
 * Go binary metadata for PE, ELF and Mach-O (thin or universal):
 *  - build information blob ("\xff Go buildinf:"): Go version, main module,
 *    dependencies (with replacements) and build settings, for both the
 *    pre-1.18 pointer layout and the 1.18+ inline-string layout
 *  - pclntab (function name / file table) for the Go 1.2, 1.16, 1.18 and
 *    1.20+ layouts: every function name with entry address and every source
 *    file path. Works on stripped binaries (-ldflags "-s -w").
 */

import { toBytes, hex } from './binUtils.js';
import { fileImages, vaToOffset } from './binLayout.js';

const BUILDINFO_MAGIC = [0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a]; // "\xff Go buildinf:"

function findAll(bytes, pat, from = 0, to = bytes.length) {
  const out = [];
  const first = pat[0];
  const end = Math.min(to, bytes.length) - pat.length;
  for (let i = from; i <= end; i++) {
    if (bytes[i] !== first) continue;
    let ok = true;
    for (let j = 1; j < pat.length; j++) if (bytes[i + j] !== pat[j]) { ok = false; break; }
    if (ok) out.push(i);
  }
  return out;
}

function rdU(bytes, off, size, le) {
  if (off < 0 || off + size > bytes.length) return -1;
  let v = 0;
  if (le) for (let i = size - 1; i >= 0; i--) v = v * 256 + bytes[off + i];
  else for (let i = 0; i < size; i++) v = v * 256 + bytes[off + i];
  return v;
}
const decoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: false }) : null;
function utf8(bytes, a, b) {
  const sub = bytes.subarray(a, b);
  if (decoder) return decoder.decode(sub);
  let s = ''; for (const c of sub) s += String.fromCharCode(c); return s;
}
function cstr(bytes, off, limit = bytes.length) {
  if (off < 0 || off >= bytes.length) return null;
  let e = off;
  const lim = Math.min(limit, bytes.length);
  while (e < lim && bytes[e] !== 0) e++;
  return utf8(bytes, off, e);
}

// ---------------------------------------------------------------------------
// build info
// ---------------------------------------------------------------------------
function uvarint(bytes, off) {
  let x = 0, s = 1;
  for (let i = 0; i < 10; i++) {
    if (off + i >= bytes.length) return null;
    const b = bytes[off + i];
    x += (b & 0x7f) * s;
    if (b < 0x80) return { value: x, next: off + i + 1 };
    s *= 128;
  }
  return null;
}

function parseModInfo(mod) {
  const res = { path: null, main: null, deps: [], settings: [], raw: mod };
  let last = null;
  for (const line of mod.split('\n')) {
    if (!line) continue;
    const f = line.split('\t');
    if (f[0] === 'path') res.path = f[1] || '';
    else if (f[0] === 'mod') { res.main = { path: f[1] || '', version: f[2] || '', sum: f[3] || '' }; last = res.main; }
    else if (f[0] === 'dep') { last = { path: f[1] || '', version: f[2] || '', sum: f[3] || '' }; res.deps.push(last); }
    else if (f[0] === '=>') { if (last) last.replace = { path: f[1] || '', version: f[2] || '', sum: f[3] || '' }; }
    else if (f[0] === 'build') {
      const kv = f.slice(1).join('\t');
      const eq = kv.indexOf('=');
      res.settings.push(eq >= 0 ? { key: kv.slice(0, eq), value: kv.slice(eq + 1), raw: kv } : { key: kv, value: '', raw: kv });
    }
  }
  return res;
}

/**
 * @returns {{ found: boolean, offset?: number, layout?: 'inline (Go 1.18+)'|'pointer (before Go 1.18)', ptrSize?, bigEndian?, goVersion?, path?, main?, deps?: [], settings?: [], modinfoRaw?, warnings: string[] } []}
 */
export function goBuildInfo(bytes) {
  const warnings = [];
  const results = [];
  let layout = null;
  for (const off of findAll(bytes, BUILDINFO_MAGIC)) {
    if (off + 32 > bytes.length) { warnings.push(`Build info header at ${hex(off)} is truncated.`); continue; }
    const ptrSize = bytes[off + 14];
    const flags = bytes[off + 15];
    const r = { found: true, offset: off, ptrSize, warnings: [] };
    let vers = null, mod = null;
    if (flags & 2) {
      r.layout = 'inline (Go 1.18+)';
      r.bigEndian = !!(flags & 1);
      const a = uvarint(bytes, off + 32);
      if (!a || a.next + a.value > bytes.length) { r.warnings.push('Version string length out of range.'); results.push(r); continue; }
      vers = utf8(bytes, a.next, a.next + a.value);
      const b = uvarint(bytes, a.next + a.value);
      if (!b || b.next + b.value > bytes.length) r.warnings.push('Module info length out of range.');
      else mod = utf8(bytes, b.next, b.next + b.value);
    } else {
      r.layout = 'pointer (before Go 1.18)';
      r.bigEndian = flags !== 0;
      if (ptrSize !== 4 && ptrSize !== 8) { r.warnings.push('Invalid pointer size ' + ptrSize + '.'); results.push(r); continue; }
      if (!layout) layout = fileImages(bytes);
      // pick the image that contains this offset
      const img = layout.images.find((im) => im.segments.some((s) => off >= s.offset && off < s.offset + s.size)) || layout.images[0];
      if (!img) { r.warnings.push('Pointer layout needs a PE / ELF / Mach-O container to resolve addresses.'); results.push(r); continue; }
      const le = !r.bigEndian;
      const readStr = (ptrAt) => {
        const hdrVa = rdU(bytes, ptrAt, ptrSize, le);
        const hdrOff = vaToOffset(img, hdrVa);
        if (hdrOff < 0) return null;
        const dataVa = rdU(bytes, hdrOff, ptrSize, le);
        const len = rdU(bytes, hdrOff + ptrSize, ptrSize, le);
        if (len < 0 || len > 1 << 24) return null;
        if (len === 0) return '';
        const dOff = vaToOffset(img, dataVa);
        if (dOff < 0 || dOff + len > bytes.length) return null;
        return utf8(bytes, dOff, dOff + len);
      };
      vers = readStr(off + 16);
      mod = readStr(off + 16 + ptrSize);
      if (vers == null) r.warnings.push('Could not resolve the version string pointer.');
      if (mod == null) r.warnings.push('Could not resolve the module info pointer.');
    }
    r.goVersion = vers;
    if (mod && mod.length >= 33 && mod[mod.length - 17] === '\n') mod = mod.slice(16, mod.length - 16);
    else if (mod) { r.warnings.push('Module info framing not recognised; shown unparsed.'); }
    r.modinfoRaw = mod || '';
    Object.assign(r, parseModInfo(mod || ''));
    delete r.raw;
    results.push(r);
  }
  return { blobs: results, warnings };
}

// ---------------------------------------------------------------------------
// pclntab
// ---------------------------------------------------------------------------
const MAGICS = { 0xfffffffb: '1.2-1.15', 0xfffffffa: '1.16-1.17', 0xfffffff0: '1.18-1.19', 0xfffffff1: '1.20+' };

function headerAt(bytes, p, limit) {
  if (p + 16 > limit) return null;
  for (const le of [true, false]) {
    const magic = rdU(bytes, p, 4, le);
    const ver = MAGICS[magic];
    if (!ver) continue;
    if (bytes[p + 4] !== 0 || bytes[p + 5] !== 0) continue;
    const quantum = bytes[p + 6], ptr = bytes[p + 7];
    if (![1, 2, 4].includes(quantum) || (ptr !== 4 && ptr !== 8)) continue;
    return { magic, ver, le, quantum, ptr };
  }
  return null;
}

/**
 * Parse one pclntab at file offset p (limit = end of the table or file).
 * @returns {{ offset, version, ptrSize, quantum, littleEndian, textStart, functions: [{name, entry}], files: string[], warnings: string[] } | null}
 */
function parsePclntab(bytes, p, limit, strict, textOverride = null) {
  const h = headerAt(bytes, p, limit);
  if (!h) return null;
  const { le, ptr } = h;
  const warnings = [];
  const len = limit - p;
  const word = (i) => rdU(bytes, p + 8 + i * ptr, ptr, le);
  let nfunc, nfiles, textStart = 0, funcnametab, cutab, filetab, pctab, funcdata, functab, fieldSize;
  if (h.magic === 0xfffffff0 || h.magic === 0xfffffff1) {
    nfunc = word(0); nfiles = word(1); textStart = word(2);
    // the header value can be unrelocated (0 in position-independent builds): prefer the text section address
    if (textOverride != null) textStart = textOverride;
    funcnametab = word(3); cutab = word(4); filetab = word(5); pctab = word(6); funcdata = word(7); functab = funcdata; fieldSize = 4;
  } else if (h.magic === 0xfffffffa) {
    nfunc = word(0); nfiles = word(1);
    funcnametab = word(2); cutab = word(3); filetab = word(4); pctab = word(5); funcdata = word(6); functab = funcdata; fieldSize = ptr;
  } else {
    nfunc = word(0); funcnametab = 0; funcdata = 0; pctab = 0; functab = 8 + ptr; fieldSize = ptr; cutab = -1;
    const fileoffAt = functab + nfunc * 2 * ptr + ptr;
    filetab = rdU(bytes, p + fileoffAt, 4, le);
    nfiles = filetab >= 0 ? rdU(bytes, p + filetab, 4, le) : -1;
  }
  if (nfunc <= 0 || nfunc > 5000000) return null;
  const offs = [funcnametab, filetab, pctab, funcdata].filter((x) => x !== undefined);
  if (offs.some((x) => x < 0 || x >= len)) return null;
  if (h.magic !== 0xfffffffb && !(funcnametab < cutab && cutab <= filetab && filetab <= pctab && pctab <= funcdata)) return null;
  if (functab + (nfunc * 2 + 1) * fieldSize > len) return null;

  const functions = [];
  let bad = 0;
  for (let i = 0; i < nfunc; i++) {
    const e = p + functab + i * 2 * fieldSize;
    const entryField = rdU(bytes, e, fieldSize, le);
    const funcoff = rdU(bytes, e + fieldSize, fieldSize, le);
    const fo = p + funcdata + funcoff;
    if (funcoff < 0 || fo + 8 > limit) { bad++; continue; }
    let nameOff;
    let entry;
    if (fieldSize === 4 && (h.magic === 0xfffffff0 || h.magic === 0xfffffff1)) {
      nameOff = rdU(bytes, fo + 4, 4, le);
      entry = textStart + entryField;
    } else {
      nameOff = rdU(bytes, fo + ptr, 4, le);
      entry = entryField;
    }
    if (nameOff >= 0x80000000) nameOff -= 0x100000000;
    const name = cstr(bytes, p + funcnametab + nameOff, limit);
    if (name == null || nameOff < 0) { bad++; continue; }
    functions.push({ name, entry });
  }
  if (strict && functions.length === 0) return null;
  if (bad) warnings.push(`${bad} function table entr${bad === 1 ? 'y' : 'ies'} pointed outside the table and were skipped.`);

  const files = [];
  if (h.magic === 0xfffffffb) {
    for (let i = 1; i < nfiles && nfiles < 10000000; i++) {
      const so = rdU(bytes, p + filetab + i * 4, 4, le);
      const s = so >= 0 ? cstr(bytes, p + so, limit) : null;
      if (s == null) { warnings.push('File table entry ' + i + ' is out of range.'); continue; }
      files.push(s);
    }
  } else {
    const seen = new Set();
    let o = p + filetab;
    const end = Math.min(p + pctab, limit);
    while (o < end) {
      let e = o;
      while (e < end && bytes[e] !== 0) e++;
      if (e > o) { const s = utf8(bytes, o, e); if (!seen.has(s)) { seen.add(s); files.push(s); } }
      o = e + 1;
    }
  }
  return {
    offset: p, version: 'Go ' + h.ver + ' layout', magic: '0x' + h.magic.toString(16), ptrSize: ptr, quantum: h.quantum,
    littleEndian: le, textStart, functionCount: nfunc, fileCount: files.length, functions, files, warnings
  };
}

/**
 * Locate and parse every pclntab in the file (one per slice for universal Mach-O).
 * @returns {{ tables: [...parsePclntab result, source: string, arch?: string], warnings: string[] }}
 */
export function goSymbols(bytes) {
  const warnings = [];
  const tables = [];
  const done = new Set();
  let layout;
  try { layout = fileImages(bytes); warnings.push(...layout.warnings); } catch (e) { layout = { images: [] }; warnings.push(e.message); }
  const textOf = (img) => {
    if (!img) return null;
    const t = img.sections.find((s) => s.name === '.text' || s.name === '__TEXT,__text');
    return t ? t.va : null;
  };
  // named sections first
  for (const img of layout.images) {
    for (const s of img.sections) {
      if (!/gopclntab$/.test(s.name) || s.offset < 0 || s.size <= 0) continue;
      const t = parsePclntab(bytes, s.offset, Math.min(bytes.length, s.offset + s.size), false, textOf(img));
      if (t) { t.source = 'section ' + s.name; if (layout.images.length > 1) t.arch = img.arch; tables.push(t); done.add(s.offset); }
      else warnings.push(`Section ${s.name} does not hold a recognised pclntab header.`);
    }
  }
  // then a header scan (PE files and stripped / renamed sections)
  const cands = [];
  for (const m of [[0xfb, 0xff, 0xff, 0xff], [0xfa, 0xff, 0xff, 0xff], [0xf0, 0xff, 0xff, 0xff], [0xf1, 0xff, 0xff, 0xff], [0xff, 0xff, 0xff, 0xfb], [0xff, 0xff, 0xff, 0xfa], [0xff, 0xff, 0xff, 0xf0], [0xff, 0xff, 0xff, 0xf1]]) {
    for (const off of findAll(bytes, [...m, 0, 0])) cands.push(off);
  }
  cands.sort((a, b) => a - b);
  for (const off of cands) {
    if (done.has(off)) continue;
    if (tables.some((t) => off > t.offset && off < t.offset + 64)) continue;
    const img = layout.images.find((im) => im.segments.some((s) => off >= s.offset && off < s.offset + s.size));
    const seg = img && img.segments.find((s) => off >= s.offset && off < s.offset + s.size);
    const limit = seg ? seg.offset + seg.size : bytes.length;
    const t = parsePclntab(bytes, off, limit, true, textOf(img));
    if (!t) continue;
    // require plausible names: most must look like Go symbols
    const sample = t.functions.slice(0, 50);
    const okNames = sample.filter((f) => /^[\x21-\x7e]+$/.test(f.name)).length;
    if (okNames < Math.max(1, sample.length * 0.8)) continue;
    t.source = 'header scan';
    if (img && layout.images.length > 1) t.arch = img.arch;
    tables.push(t);
    done.add(off);
  }
  return { tables, warnings };
}

// ===========================================================================
// reports
// ===========================================================================
export function goBuildInfoReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = goBuildInfo(bytes); } catch (e) { return 'Error: build info parse failed: ' + e.message; }
  const L = ['Go Build Information', '='.repeat(60)];
  if (!r.blobs.length) {
    L.push('No Go build information blob found (not a Go binary, or the blob was removed).');
    try {
      const s = goSymbols(bytes);
      if (s.tables.length) L.push(`A Go function table is present (${s.tables[0].version}); use the Go Symbols operation.`);
    } catch { /* ignore */ }
    return L.join('\n');
  }
  r.blobs.forEach((b, idx) => {
    if (r.blobs.length > 1) { L.push(''); L.push(`Blob ${idx + 1} of ${r.blobs.length}`); L.push('-'.repeat(60)); }
    L.push(`Blob offset:   ${hex(b.offset)}`);
    L.push(`Layout:        ${b.layout}, pointer size ${b.ptrSize}${b.bigEndian ? ', big-endian' : ''}`);
    L.push(`Go version:    ${b.goVersion == null ? '(unresolved)' : b.goVersion}`);
    L.push(`Main package:  ${b.path || '(none)'}`);
    if (b.main) L.push(`Main module:   ${b.main.path} ${b.main.version}${b.main.sum ? ' ' + b.main.sum : ''}`);
    L.push('');
    L.push(`Dependencies (${b.deps.length})`);
    L.push('-'.repeat(60));
    if (!b.deps.length) L.push('  none');
    for (const d of b.deps) {
      L.push(`  ${d.path} ${d.version}${d.sum ? '  ' + d.sum : ''}`);
      if (d.replace) L.push(`      => replaced by ${d.replace.path} ${d.replace.version}${d.replace.sum ? '  ' + d.replace.sum : ''}`);
    }
    L.push('');
    L.push(`Build settings (${b.settings.length})`);
    L.push('-'.repeat(60));
    if (!b.settings.length) L.push('  none');
    for (const s of b.settings) L.push(`  ${s.raw.includes('=') ? s.key + ' = ' + s.value : s.key}`);
    if (b.warnings.length) { L.push(''); for (const w of b.warnings) L.push('Warning: ' + w); }
  });
  return L.join('\n');
}

export function goSymbolsReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = goSymbols(bytes); } catch (e) { return 'Error: pclntab parse failed: ' + e.message; }
  const L = ['Go Symbols (pclntab)', '='.repeat(60)];
  if (!r.tables.length) {
    L.push('No Go pclntab found (not a Go binary, or the table is damaged / encrypted).');
    if (r.warnings.length) for (const w of r.warnings) L.push('Warning: ' + w);
    return L.join('\n');
  }
  for (const t of r.tables) {
    L.push(`Table at ${hex(t.offset)} (${t.source}${t.arch ? ', ' + t.arch : ''})`);
    L.push(`Layout:     ${t.version} (magic ${t.magic}), pointer size ${t.ptrSize}, instruction quantum ${t.quantum}${t.littleEndian ? '' : ', big-endian'}`);
    if (t.textStart) L.push(`Text start: ${hex(t.textStart)}`);
    L.push(`Functions:  ${t.functions.length}${t.functions.length !== t.functionCount ? ' (header says ' + t.functionCount + ')' : ''}`);
    L.push(`Files:      ${t.files.length}`);
    L.push('');
    L.push(`Functions (${t.functions.length})`);
    L.push('-'.repeat(60));
    for (const f of t.functions) L.push(`  ${hex(f.entry, t.ptrSize * 2)}  ${f.name}`);
    L.push('');
    L.push(`Source files (${t.files.length})`);
    L.push('-'.repeat(60));
    for (const f of t.files) L.push('  ' + f);
    if (t.warnings.length) { L.push(''); for (const w of t.warnings) L.push('Warning: ' + w); }
    L.push('');
  }
  for (const w of r.warnings) L.push('Warning: ' + w);
  return L.join('\n').trimEnd();
}

export const OPS = [
  { id: 'go_build_info', name: 'Go Build Info', category: 'binary_analysis', func: goBuildInfoReport, params: [] },
  { id: 'go_symbols', name: 'Go Symbols (pclntab)', category: 'binary_analysis', func: goSymbolsReport, params: [] }
];
