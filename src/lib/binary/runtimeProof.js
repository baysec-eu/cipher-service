// Structural identification of the runtime a PE image was built with. Only bytes inside the
// image's sections count (never overlay or a lone string), so appending data to a file cannot
// change the verdict.
//   rust   - std / core / alloc source paths in data sections AND compiled panic-location records pointing at .rs paths
//   go     - a valid pclntab header or a "Go buildinf:" blob with consistent fields, inside a section
//   dotnet - CLR header data directory pointing to a metadata root with the "BSJB" signature
//   mingw  - MinGW startup layout: .CRT section plus CRT startup imports (__getmainargs / __set_app_type ...)
//   msvc   - Rich header plus Visual C++ runtime imports (vcruntime / msvcr / ucrt startup)
//   delphi - Delphi section layout (.itext, or CODE + DATA) with Borland startup imports

function sectionRanges(pe, len) {
  return (pe.sections || []).filter((s) => s.rawPointer > 0 && s.rawSize > 0 && s.rawPointer < len)
    // meaningful data only: bytes past VirtualSize are slack the loader never maps
    .map((s) => ({ name: s.name || '', start: s.rawPointer, end: Math.min(len, s.rawPointer + Math.min(s.rawSize, s.virtualSize || s.rawSize)), va: s.virtualAddress, vsize: Math.max(s.virtualSize || 0, s.rawSize), exec: /X/.test(s.perm || '') || !!(s.characteristics & 0x20000000) }));
}

function rvaToOff(ranges, rva) {
  for (const r of ranges) if (rva >= r.va && rva < r.va + r.vsize) { const o = r.start + (rva - r.va); return o < r.end ? o : -1; }
  return -1;
}

const latin1 = (b) => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return s; };

function rustProof(bytes, ranges, pe) {
  const found = new Set();
  let rustc = false;
  const re = /(?:library|src)[\\/](?:std|core|alloc)[\\/]src[\\/][\w\\/.-]{2,120}\.rs|\/rustc\/[0-9a-f]{40}\//g;
  for (const r of ranges) {
    if (r.exec) continue; // literals live in data sections
    const txt = latin1(bytes.subarray(r.start, Math.min(r.end, r.start + 64 * 1024 * 1024)));
    let m;
    while ((m = re.exec(txt)) && found.size < 16) { if (m[0].startsWith('/rustc/')) rustc = true; else found.add(m[0].replace(/\\/g, '/')); }
  }
  if (found.size < 3) return null;
  // strings alone can be planted: require compiled panic-location records that point at .rs paths
  const locs = panicLocations(bytes, ranges, pe);
  if (locs < 8) return null;
  return `${found.size} Rust standard library source paths${rustc ? ' and the rustc commit path' : ''} with ${locs}${locs >= 400 ? '+' : ''} compiled panic-location records referencing them`;
}

// core::panic::Location { file: &str (ptr, len), line: u32, col: u32 } in data sections, whose pointer
// resolves into a data section to a printable path ending in ".rs". A C program never has these.
function panicLocations(bytes, ranges, pe) {
  const p = pe.isPE32Plus ? 8 : 4;
  const imageBase = Number(pe.imageBase || 0);
  const data = ranges.filter((r) => !r.exec);
  const vaToOff = (va) => { const rva = va - imageBase; for (const r of data) if (rva >= r.va && rva < r.va + r.vsize) { const o = r.start + (rva - r.va); return o < r.end ? o : -1; } return -1; };
  let n = 0;
  const seen = new Set();
  for (const r of data) {
    const stop = Math.min(r.end, r.start + 32 * 1024 * 1024) - (2 * p + 8);
    for (let o = r.start + ((p - (r.start % p)) % p); o <= stop; o += p) {
      const len = p === 8 ? (bytes[o + 12] | bytes[o + 13] | bytes[o + 14] | bytes[o + 15] ? -1 : u32(bytes, o + 8)) : u32(bytes, o + 4);
      if (len < 5 || len > 300) continue;
      const line = u32(bytes, o + 2 * p), col = u32(bytes, o + 2 * p + 4);
      if (line < 1 || line > 200000 || col < 1 || col > 2000) continue;
      const ptr = uptr(bytes, o, p);
      if (ptr < imageBase) continue;
      const so = vaToOff(ptr);
      if (so < 0 || so + len > bytes.length) continue;
      if (bytes[so + len - 3] !== 0x2e || bytes[so + len - 2] !== 0x72 || bytes[so + len - 1] !== 0x73) continue; // ".rs"
      let ok = true;
      for (let k = 0; k < len && ok; k++) { const c = bytes[so + k]; if (c < 0x20 || c > 0x7e) ok = false; }
      if (!ok || seen.has(o)) continue;
      seen.add(o);
      if (++n >= 400) return n;
    }
  }
  return n;
}

const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000;
const uptr = (b, o, p) => (p === 8 ? u32(b, o) + u32(b, o + 4) * 0x100000000 : u32(b, o));

// Validated pclntab: header fields consistent and >= 50 function-table entries that are monotonic
// and resolve into an executable section.
function pclntabAt(bytes, i, r, ranges, imageBase) {
  const b = bytes;
  const magic = u32(b, i);
  const ptr = b[i + 7];
  if (![0xfffffff0, 0xfffffff1, 0xfffffffa].includes(magic) || b[i + 4] || b[i + 5] || ![1, 2, 4].includes(b[i + 6]) || ![4, 8].includes(ptr)) return null;
  const h = i + 8;
  const nfunc = uptr(b, h, ptr);
  if (nfunc < 50 || nfunc > 10000000) return null;
  const end = r.end;
  const execs = ranges.filter((x) => x.exec);
  const inExec = (va) => execs.some((x) => va >= imageBase + x.va && va < imageBase + x.va + x.vsize);
  if (magic === 0xfffffffa) { // Go 1.16/1.17: functab of (pc uintptr, funcoff uintptr)
    const pclnOff = uptr(b, h + 6 * ptr, ptr);
    const ft = i + pclnOff;
    if (ft + nfunc * 2 * ptr > end) return null;
    let last = -1;
    for (let k = 0; k < 50; k++) { const pc = uptr(b, ft + k * 2 * ptr, ptr); if (pc <= last || !inExec(pc)) return null; last = pc; }
    // names: _func { entry uintptr; nameoff int32 } at pclntable + funcoff, name in the funcname table
    const nameTab = i + uptr(b, h + 2 * ptr, ptr);
    if (!namesResolve(b, (k) => ft + uptr(b, ft + k * 2 * ptr + ptr, ptr) + ptr, nameTab, nfunc, end)) return null;
    return `Go 1.16 pclntab with ${nfunc} functions resolving into code and named`;
  }
  // textStart is 0 in PE images: function offsets are then relative to the first code section
  const textStart = uptr(b, h + 2 * ptr, ptr) || (execs.length ? imageBase + execs[0].va : -1);
  const pclnOff = uptr(b, h + 7 * ptr, ptr);
  if (!inExec(textStart)) return null;
  const ft = i + pclnOff;
  if (ft + nfunc * 8 > end) return null;
  let last = -1;
  for (let k = 0; k < 50; k++) { const e = u32(b, ft + k * 8); if (e <= last && k) return null; if (!inExec(textStart + e)) return null; last = e; }
  // names: _func { entryOff uint32; nameOff int32 } at functab + funcoff, name in the funcname table
  const nameTab = i + uptr(b, h + 3 * ptr, ptr);
  if (!namesResolve(b, (k) => ft + u32(b, ft + k * 8 + 4) + 4, nameTab, nfunc, end)) return null;
  return `Go pclntab with ${nfunc} functions resolving into code and named`;
}

// A real function table names its functions: the first entries resolve to printable Go symbol names
// in the funcname table, and the runtime's own packages are among them.
function namesResolve(b, nameOffAt, nameTab, nfunc, end) {
  const n = Math.min(nfunc, 200);
  let good = 0, runtime = 0;
  for (let k = 0; k < n; k++) {
    const at = nameOffAt(k);
    if (at < 0 || at + 4 > end) return false;
    const off = u32(b, at) | 0;
    const p0 = nameTab + off;
    if (off < 0 || p0 >= end) continue;
    let q = p0;
    while (q < end && q - p0 < 400 && b[q] !== 0) { const c = b[q]; if (c < 0x20 || c > 0x7e) break; q++; }
    if (b[q] !== 0 || q - p0 < 2) continue;
    const name = String.fromCharCode.apply(null, b.subarray(p0, q));
    if (!/^[\w$./*()[\]{},;:<>-]+$/.test(name)) continue;
    good++;
    if (/^(runtime|internal\/|sync|type:|go:)/.test(name)) runtime++;
  }
  return good >= n * 0.9 && runtime >= 3;
}

function goProof(bytes, ranges, pe) {
  const imageBase = Number(pe.imageBase || 0);
  for (const r of ranges) {
    if (r.exec) continue;
    for (let i = r.start; i + 64 <= r.end; i++) {
      if (bytes[i + 1] !== 0xff || bytes[i + 2] !== 0xff || bytes[i + 3] !== 0xff) continue;
      const ok = pclntabAt(bytes, i, r, ranges, imageBase);
      if (ok) return `${ok} (section ${r.name})`;
    }
  }
  return null;
}

function dotnetProof(bytes, pe, ranges) {
  const d = pe.dataDirs && pe.dataDirs[14];
  if (!d || !d.va) return null;
  const o = rvaToOff(ranges, d.va);
  if (o < 0 || o + 16 > bytes.length) return null;
  const mdRva = (bytes[o + 8] | (bytes[o + 9] << 8) | (bytes[o + 10] << 16) | (bytes[o + 11] << 24)) >>> 0;
  const mo = rvaToOff(ranges, mdRva);
  return mo >= 0 && bytes[mo] === 0x42 && bytes[mo + 1] === 0x53 && bytes[mo + 2] === 0x4a && bytes[mo + 3] === 0x42 ? 'CLR header with a valid metadata root (BSJB)' : null;
}

const imp = (pe) => {
  const m = new Map();
  for (const i of pe.imports || []) for (const f of i.funcs || []) if (f.name) m.set(String(f.name).toLowerCase(), String(i.dll || '').toLowerCase());
  return m;
};

function mingwProof(pe) {
  const names = new Set((pe.sections || []).map((s) => s.name));
  const im = imp(pe);
  const crt = ['__getmainargs', '__set_app_type', '__p__environ', '__p___argv', '__p___argc', '_initterm', '__iob_func', '_cexit', '__lconv_init', '_configure_narrow_argv', '__setusermatherr'].filter((n) => im.has(n));
  const crtDll = [...new Set(im.values())].some((d) => d === 'msvcrt.dll' || /^api-ms-win-crt-/.test(d));
  // GNU toolchain: no Rich header (MSVC link.exe writes one), CRT startup imports, MinGW .CRT or .tls layout
  return !pe.rich && crtDll && crt.length >= 2 && (names.has('.CRT') || names.has('.tls')) ? `no Rich header, MinGW CRT startup imports (${crt.slice(0, 3).join(', ')}) and ${names.has('.CRT') ? '.CRT' : '.tls'} section` : null;
}

function msvcProof(pe) {
  if (!pe.rich) return null;
  const im = imp(pe);
  const dlls = new Set(im.values());
  const vc = [...dlls].find((d) => /^(vcruntime\d+|msvcr\d+|msvcp\d+|api-ms-win-crt-runtime-l1-1-0)\.dll$/.test(d));
  return vc ? `Rich header and Visual C++ runtime imports (${vc})` : null;
}

function delphiProof(pe) {
  const names = new Set((pe.sections || []).map((s) => s.name));
  const layout = names.has('.itext') || (names.has('CODE') && names.has('DATA'));
  const im = imp(pe);
  return layout && (im.has('getmodulehandlea') || im.has('getmodulehandlew')) && [...im.keys()].some((n) => /^(sysallocstringlen|getkeyboardtype|getthreadlocale)$/.test(n)) ? 'Delphi section layout and Borland startup imports' : null;
}

/**
 * For each code address: how many panic-location records with a Rust std / core / alloc source path its
 * function loads (RIP-relative lea), using the function bounds from the x64 unwind table (.pdata).
 * Returns Map(address -> count), or null when the image has no usable unwind table (not x64 PE).
 */
export function stdPanicRefsByFunction(bytes, pe, addresses) {
  if (!pe || !pe.isPE32Plus || !addresses || !addresses.length) return null;
  const ex = pe.dataDirs && pe.dataDirs[3];
  if (!ex || !ex.va || !ex.size) return null;
  const imageBase = Number(pe.imageBase || 0);
  const ranges = sectionRanges(pe, bytes.length);
  const exOff = rvaToOff(ranges, ex.va);
  if (exOff < 0) return null;
  const fns = [];
  for (let k = 0; k + 12 <= ex.size && exOff + k + 12 <= bytes.length; k += 12) { const b0 = u32(bytes, exOff + k), e0 = u32(bytes, exOff + k + 4); if (e0 > b0) fns.push([b0, e0]); }
  if (!fns.length) return null;
  fns.sort((x, y) => x[0] - y[0]);
  // std panic-location records (VA set)
  const data = ranges.filter((r) => !r.exec);
  const vaToOff = (va) => { const rva = va - imageBase; for (const r of data) if (rva >= r.va && rva < r.va + r.vsize) { const o = r.start + (rva - r.va); return o < r.end ? o : -1; } return -1; };
  const stdLoc = new Set();
  for (const r of data) {
    const stop = Math.min(r.end, r.start + 32 * 1024 * 1024) - 24;
    for (let o = r.start + ((8 - (r.start % 8)) % 8); o <= stop; o += 8) {
      if (bytes[o + 12] | bytes[o + 13] | bytes[o + 14] | bytes[o + 15]) continue;
      const len = u32(bytes, o + 8);
      if (len < 5 || len > 300) continue;
      const line = u32(bytes, o + 16), col = u32(bytes, o + 20);
      if (line < 1 || line > 200000 || col < 1 || col > 2000) continue;
      const so = vaToOff(uptr(bytes, o, 8));
      if (so < 0 || so + len > bytes.length) continue;
      let txt = '';
      for (let k = 0; k < len; k++) { const c = bytes[so + k]; if (c < 0x20 || c > 0x7e) { txt = ''; break; } txt += String.fromCharCode(c); }
      if (/\.rs$/.test(txt) && (/(^|[\\/])library[\\/](std|core|alloc)[\\/]/.test(txt) || /^\/rustc\/[0-9a-f]{40}\//.test(txt))) stdLoc.add(imageBase + r.va + (o - r.start));
    }
  }
  const out = new Map();
  for (const a of addresses) {
    const rva = Number(a) - imageBase;
    let lo = 0, hi = fns.length - 1, f = null;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (fns[m][0] <= rva) { if (rva < fns[m][1]) { f = fns[m]; break; } lo = m + 1; } else hi = m - 1; }
    if (!f) { out.set(a, 0); continue; }
    const o0 = rvaToOff(ranges, f[0]);
    let n = 0;
    if (o0 >= 0) for (let i = 0; i + 7 <= f[1] - f[0] && o0 + i + 7 <= bytes.length; i++) {
      const p = o0 + i;
      if ((bytes[p] === 0x48 || bytes[p] === 0x4c) && bytes[p + 1] === 0x8d && (bytes[p + 2] & 0xc7) === 0x05) {
        const tgt = imageBase + f[0] + i + 7 + (u32(bytes, p + 3) | 0);
        if (stdLoc.has(tgt)) n++;
      }
    }
    out.set(a, n);
  }
  return out;
}

/** { id, label, evidence } of the runtime proven by the image structure, or null. */
export function proveRuntime(bytes, pe) {
  if (!pe || pe.error || !bytes) return null;
  const ranges = sectionRanges(pe, bytes.length);
  const checks = [
    ['dotnet', 'the .NET runtime', () => dotnetProof(bytes, pe, ranges)],
    // Go never has a Rich header or C runtime startup imports: those contradict a Go claim
    ['go', 'the Go runtime', () => (pe.rich || mingwProof(pe) || msvcProof(pe) ? null : goProof(bytes, ranges, pe))],
    ['rust', 'the Rust standard library', () => rustProof(bytes, ranges, pe)],
    ['delphi', 'the Delphi runtime', () => delphiProof(pe)],
    ['mingw', 'the MinGW C runtime', () => mingwProof(pe)],
    ['msvc', 'the MSVC C runtime', () => msvcProof(pe)],
  ];
  for (const [id, label, fn] of checks) {
    let ev = null;
    try { ev = fn(); } catch { ev = null; }
    if (ev) return { id, label, evidence: ev };
  }
  return null;
}
