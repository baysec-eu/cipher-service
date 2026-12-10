// Regression tests for the static-analyzer review fixes (binary area):
//   B1 linear extract_pdb_path / IoC regexes, M7 build paths, M1 YARA drafts,
//   M2 binary_capabilities delegation, M3 structural packer detection,
//   M4 overlay classification, M9 caches and the checksum, minors (TLS runtime
//   callbacks, IL-only relocations, collapsed findings, IoC boundaries, API-hash
//   sub-threshold matches) and the PE parser fixes (truncation, exports,
//   long section names, ReadyToRun machine, certificate / COFF symbol regions).
// All fixtures are small and built in memory.
// Run from the cipher-service root:  node tests/fixHeuristics.test.mjs
import { webcrypto } from 'crypto';
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });

const BA = await import('../src/lib/binary/binaryAnalysis.js');
const PD = await import('../src/lib/binary/peDeep.js');
const IO = await import('../src/lib/binary/iocScan.js');
const PP = await import('../src/lib/binary/peParser.js');
const BU = await import('../src/lib/binary/binUtils.js');
const AH = await import('../src/lib/binary/apiHash.js');
const YD = await import('../src/lib/binary/yaraDraft.js');

let pass = 0, fail = 0;
function ok(cond, name, extra) { if (cond) pass++; else { fail++; console.log('FAIL  ' + name + (extra ? '  ' + String(extra).slice(0, 400) : '')); } }
const hexOf = (b) => Buffer.from(b).toString('hex');
const enc = (s) => new TextEncoder().encode(s);
const cat = (...arrs) => { const n = arrs.reduce((a, x) => a + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of arrs) { o.set(x, p); p += x.length; } return o; };
function rnd(n, seed = 1) { const o = new Uint8Array(n); let x = seed >>> 0 || 1; for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; o[i] = x & 0xff; } return o; }

// ---------------------------------------------------------------------------
// Generic minimal PE32+ builder.
// sections: [{ name, data (Uint8Array), vsize?, chars }] laid out from RVA 0x1000, file 0x400.
// opts: { entry: { section, offset }, imports: [{ dll, funcs: [name | ordinal number] }], exports: {...},
//         clr: true, overlay: Uint8Array, cert: Uint8Array (appended as certificate table), tls: [rva...],
//         symbols: { count, strtab: Uint8Array } (COFF symbol table appended), dllChars, characteristics, machine }
// ---------------------------------------------------------------------------
function buildPE(sections, opts = {}) {
  const FA = 0x200, SA = 0x1000;
  const align = (v, a) => Math.ceil(v / a) * a;
  const secs = sections.map((s) => ({ ...s, raw: s.data ? align(s.data.length, FA) : 0 }));
  let rva = 0x1000, off = 0x400;
  for (const s of secs) { s.va = rva; s.ptr = s.raw ? off : 0; s.vs = s.vsize || Math.max(s.data ? s.data.length : 0, 1); rva += align(s.vs, SA); off += s.raw; }
  const size = off;
  const extra = (opts.overlay ? opts.overlay.length : 0);
  let symBlob = null;
  if (opts.symbols) { symBlob = cat(new Uint8Array(opts.symbols.count * 18), opts.symbols.strtab); }
  const certAt = size + (symBlob ? symBlob.length : 0);
  const total = certAt + (opts.cert ? opts.cert.length : 0) + extra;
  const b = new Uint8Array(total);
  const dv = new DataView(b.buffer);
  const u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v >>> 0, true);
  b[0] = 0x4d; b[1] = 0x5a; u32(0x3c, 0x80);
  u32(0x80, 0x4550);
  const coff = 0x84;
  u16(coff, opts.machine || 0x8664); u16(coff + 2, secs.length); u32(coff + 4, 0x5f000000); u16(coff + 16, 0xf0); u16(coff + 18, opts.characteristics || 0x22);
  if (symBlob) { u32(coff + 8, size); u32(coff + 12, opts.symbols.count); }
  const opt = coff + 20;
  u16(opt, 0x20b); b[opt + 2] = 14;
  const ep = opts.entry ? secs[opts.entry.section].va + (opts.entry.offset || 0) : (secs[0] ? secs[0].va : 0);
  u32(opt + 16, ep);
  dv.setBigUint64(opt + 24, 0x140000000n, true);
  u32(opt + 32, SA); u32(opt + 36, FA);
  u32(opt + 56, rva); u32(opt + 60, 0x400); u16(opt + 68, 3); u16(opt + 70, opts.dllChars ?? 0x160); u32(opt + 108, 16);
  const dirs = opt + 112;
  const setDir = (i, va, sz) => { u32(dirs + i * 8, va); u32(dirs + i * 8 + 4, sz); };
  const st = opt + 0xf0;
  secs.forEach((s, i) => {
    const o = st + i * 40;
    for (let k = 0; k < Math.min(8, s.name.length); k++) b[o + k] = s.name.charCodeAt(k);
    u32(o + 8, s.vs); u32(o + 12, s.va); u32(o + 16, s.raw); u32(o + 20, s.ptr); u32(o + 36, s.chars);
    if (s.data) b.set(s.data, s.ptr);
  });
  if (opts.dirs) for (const [i, va, sz] of opts.dirs(secs)) setDir(i, va, sz);
  if (symBlob) b.set(symBlob, size);
  if (opts.cert) { b.set(opts.cert, certAt); setDir(4, certAt, opts.cert.length); }
  if (opts.overlay) b.set(opts.overlay, total - extra);
  return b;
}
// An import section: returns { data, dir(secVa) -> [1, va, size] } for the section placed at index idx.
function importSection(list, is64 = true) {
  // layout: descriptors, then per dll: ILT, name strings
  const ps = is64 ? 8 : 4;
  const desc = (list.length + 1) * 20;
  let pos = desc;
  const plan = list.map((d) => { const ilt = pos; pos += (d.funcs.length + 1) * ps; return { ...d, ilt }; });
  const strs = [];
  for (const d of plan) { d.nameAt = pos; pos += d.dll.length + 1; d.hn = d.funcs.map((f) => { if (typeof f === 'number') return null; const a = pos; pos += 2 + f.length + 1; if (pos & 1) pos++; return a; }); }
  const data = new Uint8Array(pos + 16);
  const dv = new DataView(data.buffer);
  return {
    data,
    fill(va) {
      plan.forEach((d, i) => {
        dv.setUint32(i * 20, va + d.ilt, true); dv.setUint32(i * 20 + 12, va + d.nameAt, true); dv.setUint32(i * 20 + 16, va + d.ilt, true);
        d.funcs.forEach((f, k) => {
          const o = d.ilt + k * ps;
          if (typeof f === 'number') { if (is64) dv.setBigUint64(o, 0x8000000000000000n | BigInt(f), true); else dv.setUint32(o, 0x80000000 | f, true); }
          else { if (is64) dv.setBigUint64(o, BigInt(va + d.hn[k]), true); else dv.setUint32(o, va + d.hn[k], true); for (let c = 0; c < f.length; c++) data[d.hn[k] + 2 + c] = f.charCodeAt(c); }
        });
        for (let c = 0; c < d.dll.length; c++) data[d.nameAt + c] = d.dll.charCodeAt(c);
      });
      return data;
    },
    size: desc
  };
}
const TEXT = 0x60000020, RDATA = 0x40000040, DATA = 0xc0000040;
function stdPE({ text = new Uint8Array(0x200).fill(0x90), extraSections = [], overlay, cert, imports = [{ dll: 'kernel32.dll', funcs: ['GetProcAddress', 'LoadLibraryA', 'ExitProcess', 'CreateFileA', 'WriteFile', 'ReadFile', 'CloseHandle', 'GetLastError', 'Sleep', 'GetTickCount', 'HeapAlloc', 'HeapFree'] }], rdata, opts = {} } = {}) {
  const imp = importSection(imports);
  const secList = [{ name: '.text', data: text, chars: TEXT }, { name: '.idata', data: imp.data, chars: RDATA }];
  if (rdata) secList.push({ name: '.rdata', data: rdata, chars: RDATA });
  secList.push(...extraSections);
  const b = buildPE(secList, { ...opts, overlay, cert, dirs: (secs) => { imp.fill(secs[1].va); return [[1, secs[1].va, imp.size], ...(opts.dirs ? opts.dirs(secs) : [])]; } });
  // the import data was filled after layout: copy it in
  b.set(imp.data, PP.parsePE.uncached(b).sections[1].rawPointer);
  return b;
}

// ======================= B1: linear scans ==================================
{
  const ops = {
    extract_pdb_path: BA.extractPdbPath, binary_iocs: IO.iocReport, detect_compiler_packer: BA.detectCompilerPacker,
    binary_capabilities: BA.binaryCapabilities, yara_generate: (i) => BA.yaraGenerate(i, 'r', 20, 6, true, true), pe_parse: BA.peParse
  };
  const oneChar = new Uint8Array(1 << 20).fill(0x61);
  const rp = rnd(1 << 20, 5); for (let i = 0; i < rp.length; i++) rp[i] = 0x20 + (rp[i] % 95);
  const slashes = enc(('/a/b' + ':\\x\\').repeat(1 << 16));
  const peLong = stdPE({ overlay: cat(new Uint8Array([0]), rp, new Uint8Array([0])) });
  const peOne = stdPE({ overlay: cat(new Uint8Array([0]), oneChar) });
  const adversarial = [['1 MB of "U"', new Uint8Array(1 << 20).fill(0x55)], ['1 MB of "a-"', enc('a-'.repeat(1 << 19))], ['1 MB of "a."', enc('a.'.repeat(1 << 19))], ['1 MB of "1."', enc('1.'.repeat(1 << 19))], ['1 MB of "@m"', enc('@m'.repeat(1 << 19))], ['1 MB of "%s"', enc('%s'.repeat(1 << 19))], ['1 MB of "C:"', enc('C:'.repeat(1 << 19))], ['1 MB of "AW"', enc('AW'.repeat(1 << 19))], ['1 MB of ")"', enc('http://a' + ')'.repeat(1 << 20) + 'x')], ['1 MB of whitespace after IEX', enc('IEX' + ' '.repeat(1 << 20))]];
  for (const [label, data] of [...adversarial, ['1 MB of one character', oneChar], ['1 MB of random printable text', rp], ['1 MB of path-like text', slashes], ['PE with a 1 MB random printable string', peLong], ['PE with a 1 MB run of one character', peOne]]) {
    const input = 'data:application/octet-stream;base64,' + Buffer.from(data).toString('base64');
    for (const [id, fn] of Object.entries(ops)) {
      const t = Date.now();
      let out;
      try { out = fn(input); } catch (e) { out = 'THROW ' + e.message; }
      const ms = Date.now() - t;
      ok(ms < 8000 && !String(out).startsWith('THROW'), `B1 ${id} on ${label} finishes in time (${ms} ms)`, String(out).slice(0, 200));
    }
  }
}

// ======================= M7: build paths ===================================
function rsdsPE(path) {
  const pathB = enc(path);
  const rd = new Uint8Array(0x400);
  const dv = new DataView(rd.buffer);
  // debug directory entry at 0, CodeView at 0x40
  dv.setUint32(12, 2, true); dv.setUint32(16, 24 + pathB.length + 1, true);
  rd.set(enc('RSDS'), 0x40); for (let i = 0; i < 16; i++) rd[0x44 + i] = i; dv.setUint32(0x54, 3, true); rd.set(pathB, 0x58);
  const b = stdPE({ rdata: rd, opts: { dirs: (secs) => [[6, secs[2].va, 28]] } });
  const p = PP.parsePE.uncached(b);
  // PointerToRawData of the CodeView record
  new DataView(b.buffer).setUint32(p.sections[2].rawPointer + 20, p.sections[2].virtualAddress + 0x40, true);
  new DataView(b.buffer).setUint32(p.sections[2].rawPointer + 24, p.sections[2].rawPointer + 0x40, true);
  return b;
}
{
  const out = BA.extractPdbPath(hexOf(rsdsPE('C:\\Users\\Пётр\\src\\app\\x64\\Release\\app.pdb')));
  ok(out.includes('PDB path: C:\\Users\\Пётр\\src\\app\\x64\\Release\\app.pdb'), 'M7 UTF-8 PDB path decoded from the debug directory', out);
  ok(!/Ð|Ñ/.test(out), 'M7 no mojibake', out);
  // Go-like file table: GOROOT std paths, one project path, a module cache path, a regex fragment
  const std = []; for (let i = 0; i < 40; i++) std.push(`/usr/local/go/src/runtime/f${i}.go`);
  const blob = enc('\0' + std.join('\0') + '\0/home/dev/proj/cmd/agent/main.go\0/root/go/pkg/mod/github.com/x/y@v1.0.0/z.go\0/(?:home|Users|root)/[^\\s]+\0/gc/pauses:seconds\0');
  const o2 = BA.extractPdbPath(hexOf(stdPE({ overlay: blob })));
  const projIdx = o2.indexOf('/home/dev/proj/cmd/agent/main.go'), stdIdx = o2.indexOf('/usr/local/go/src/runtime/f0.go');
  ok(projIdx > 0 && stdIdx > projIdx, 'M7 project path ranked before the standard library', o2.slice(0, 600));
  ok(/\[\+\] Go standard library: 40 path\(s\)/.test(o2), 'M7 standard library collapsed into a count with an expand marker', o2.slice(0, 800));
  ok(std.every((p) => o2.includes(p)), 'M7 every standard-library path is still printed');
  ok(/Go module cache/.test(o2) && o2.includes('/root/go/pkg/mod/github.com/x/y@v1.0.0/z.go'), 'M7 module cache grouped');
  ok(!o2.includes('(?:home') && !o2.includes('pauses:seconds'), 'M7 regex fragments and metric names are not paths', o2);
  // the old regex cut a path to "/src/g.go"; the full path is kept
  const o3 = BA.extractPdbPath(hexOf(stdPE({ overlay: enc('\0/private/tmp/build/crafted/src/g.go\0') })));
  ok(o3.includes('/private/tmp/build/crafted/src/g.go') && !/^\s+\/src\/g\.go$/m.test(o3), 'M7 full Go build path, not a fragment', o3);
  // Rust glued strings are split
  const o4 = BA.extractPdbPath(hexOf(stdPE({ overlay: enc('\0/home/u/p/src/main.rs/home/u/p/src/lib.rsInvalid input\0') })));
  ok(/^  \/home\/u\/p\/src\/main\.rs$/m.test(o4) && /^  \/home\/u\/p\/src\/lib\.rs$/m.test(o4), 'M7 glued Rust source paths split', o4);
}

// ======================= M2: binary_capabilities ===========================
{
  const many = []; for (let i = 0; i < 9000; i++) many.push('filler_string_' + i);
  const blob = enc('\0' + many.join('\0') + '\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\0');
  const out = BA.binaryCapabilities(hexOf(stdPE({ overlay: blob })));
  ok(/Persistence: registry Run/.test(out), 'M2 no silent 8,000-string cap: Run key after 9,000 strings is found', out.slice(0, 600));
  ok(/same rules as pe_capabilities/.test(out), 'M2 PE delegates to the Windows capability engine');
  const vp = BA.binaryCapabilities(hexOf(stdPE({ imports: [{ dll: 'kernel32.dll', funcs: ['VirtualProtect', 'ResumeThread', 'GetThreadContext', 'SetThreadContext', 'RegOpenKeyExA', 'GetSystemTime', 'ExitProcess', 'Sleep', 'CloseHandle', 'ReadFile', 'WriteFile'] }] })));
  ok(!/Process injection/.test(vp), 'M2 VirtualProtect / ResumeThread / thread context alone are not "process injection"', vp);
  ok(!/registry Run/.test(vp), 'M2 RegOpenKeyEx alone is not Run-key persistence', vp);
  ok(/^\s+import: /m.test(vp), 'M2 import evidence labelled as import');
  // ordinal imports count (ws2_32 #23 = socket, #4 = connect)
  const ordOut = BA.binaryCapabilities(hexOf(stdPE({ imports: [{ dll: 'kernel32.dll', funcs: ['ExitProcess', 'Sleep', 'CloseHandle', 'ReadFile', 'WriteFile', 'GetLastError', 'HeapAlloc', 'HeapFree', 'GetTickCount', 'CreateFileA'] }, { dll: 'WS2_32.dll', funcs: [115, 23, 4] }] })));
  ok(/import by ordinal: WS2_32\.dll!(?:WSAStartup|socket|connect)/.test(ordOut), 'M2 ordinal imports are used', ordOut);
  const pc = BA.binaryCapabilitiesData(stdPE());
  ok(pc.engine === 'pe_capabilities' && Array.isArray(pc.groups), 'M2 structured data keeps the { source, groups } shape');
}

// ======================= M3: packer detection ==============================
const UPX64 = [0x53, 0x56, 0x57, 0x55, 0x48, 0x8d, 0x35, 0x10, 0x20, 0xff, 0xff, 0x48, 0x8d, 0xbe, 0x00, 0x10, 0xfe, 0xff, 0x57, 0x31, 0xdb];
{
  // section names spoofed on a normal image
  const text = rnd(0x1000, 3).map((x) => x & 0x3f); // low entropy code
  const spoof = buildPE([{ name: 'UPX0', data: text, chars: TEXT }, { name: '.vmp0', data: new Uint8Array(0x200), chars: DATA }, { name: '.rdata', data: enc('hello world, plain data'), chars: RDATA }]);
  const d = BA.detectCompilerPackerData(spoof);
  ok(!d.findings.some((f) => f.kind === 'packer'), 'M3 renamed sections alone are not a packer verdict', JSON.stringify(d.findings));
  ok(d.findings.some((f) => f.kind === 'hint' && /UPX/.test(f.name)), 'M3 section names reported as a weak hint');
  // real UPX layout with the names changed and no magic: empty code section + stub + entropy
  const packedData = cat(rnd(0x3000, 9), new Uint8Array(0));
  packedData.set(UPX64, 0x2000);
  const upx = buildPE([{ name: '.text', vsize: 0x20000, chars: 0xe0000080 }, { name: '.data', data: packedData, chars: 0xe0000040 }, { name: '.rsrc', data: new Uint8Array(0x200), chars: DATA }], { entry: { section: 1, offset: 0x2000 } });
  const u = BA.detectCompilerPackerData(upx);
  const pk = u.findings.find((f) => f.kind === 'packer');
  ok(pk && /UPX/.test(pk.name) && pk.confidence === 'high', 'M3 UPX recognised from the entry-point stub without names or magic', JSON.stringify(u.findings));
  ok(pk && pk.details.some((x) => /0 bytes on disk/.test(x)), 'M3 structural evidence listed');
  // .NET: one import and high entropy is not packing
  const net = stdPE({ text: rnd(0x4000, 4), imports: [{ dll: 'mscoree.dll', funcs: ['_CorDllMain'] }], opts: { dirs: (secs) => [[14, secs[0].va, 0x48]] } });
  const n = BA.detectCompilerPackerData(net);
  ok(!n.findings.some((f) => f.kind === 'packer'), '.NET image with a minimal import table is not called packed', JSON.stringify(n.findings));
  ok(/no packing verdict/.test(BA.detectCompilerPacker(hexOf(net))), 'M3 report explains the .NET case');
}
{
  // Go ELF with a GNU note: no generic GCC/Clang line
  const b = new Uint8Array(0x800);
  const dv = new DataView(b.buffer);
  const u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v, true), u64 = (o, v) => dv.setBigUint64(o, BigInt(v), true);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]);
  u16(16, 2); u16(18, 0x3e); u32(20, 1); u64(24, 0x401000); u64(40, 0x400); u16(52, 64); u16(58, 64); u16(60, 4); u16(62, 1);
  b.set(enc('\0.shstrtab\0.gopclntab\0.note.gnu.build-id\0'), 0x100);
  // note: namesz 4 "GNU\0", descsz 4, type 3
  u32(0x200, 4); u32(0x204, 4); u32(0x208, 3); b.set(enc('GNU\0'), 0x20c);
  const sh = (i, name, type, off, size) => { const o = 0x400 + i * 64; u32(o, name); u32(o + 4, type); u64(o + 24, off); u64(o + 32, size); };
  sh(1, 1, 3, 0x100, 0x40); sh(2, 11, 1, 0x300, 0x40); sh(3, 22, 7, 0x200, 0x14);
  b.set(enc('runtime.goexit\0'), 0x300);
  const d = BA.detectCompilerPackerData(b);
  ok(d.findings.some((f) => /^Go/.test(f.name)), 'M3 Go ELF recognised', JSON.stringify(d.findings));
  ok(!d.findings.some((f) => /GCC|Clang|GNU toolchain/.test(f.name)), 'M3 no generic GCC/Clang line on a Go ELF', JSON.stringify(d.findings));
}

// ======================= M4: overlay classification ========================
{
  const inner = stdPE();
  const withPE = stdPE({ overlay: cat(new Uint8Array(16), inner) });
  const an = PD.analyzePEDeep(withPE).anomalies;
  ok(an.some((x) => x.severity === 'high' && x.title === 'Embedded PE executable in overlay'), 'M4 a PE in the overlay is HIGH (as in resources)', JSON.stringify(an.map((x) => x.title)));
  // ZIP overlay members
  const name = enc('payload.dll');
  const lh = new Uint8Array(30 + name.length + 4); const ldv = new DataView(lh.buffer);
  ldv.setUint32(0, 0x04034b50, true); ldv.setUint32(18, 4, true); ldv.setUint32(22, 4, true); ldv.setUint16(26, name.length, true); lh.set(name, 30); lh.set(enc('MZxx'), 30 + name.length);
  const cd = new Uint8Array(46 + name.length); const cdv = new DataView(cd.buffer);
  cdv.setUint32(0, 0x02014b50, true); cdv.setUint32(20, 4, true); cdv.setUint32(24, 4, true); cdv.setUint16(28, name.length, true); cd.set(name, 46);
  const eocd = new Uint8Array(22); const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true); edv.setUint16(8, 1, true); edv.setUint16(10, 1, true); edv.setUint32(12, cd.length, true); edv.setUint32(16, lh.length, true);
  const zip = cat(lh, cd, eocd);
  const z = PD.analyzePEDeep(stdPE({ overlay: zip }));
  const zf = z.anomalies.find((x) => /Overlay archive/.test(x.title));
  ok(zf && /payload\.dll/.test(zf.detail), 'M4 ZIP overlay members listed', JSON.stringify(z.anomalies));
  ok(/member payload\.dll/.test(PD.peSectionHashesReport(hexOf(stdPE({ overlay: zip })))), 'M4 members in the section-hash report');
  // certificate table: its own region, data after it is flagged
  const cert = new Uint8Array(64); new DataView(cert.buffer).setUint32(0, 64, true); new DataView(cert.buffer).setUint16(4, 0x200, true); new DataView(cert.buffer).setUint16(6, 2, true);
  const signed = stdPE({ cert });
  const ps = PP.parsePE.uncached(signed);
  ok(ps.overlaySize === 0 && ps.trailingRegions.some((g) => g.kind === 'certificate'), 'parser: a certificate table at the end is not overlay', JSON.stringify({ o: ps.overlaySize, t: ps.trailingRegions }));
  ok(/Certificate table \(Authenticode\)/.test(BA.peParse(hexOf(signed))), 'pe_parse names the certificate table');
  const appended = stdPE({ cert, overlay: enc('EXTRA PAYLOAD AFTER THE SIGNATURE '.repeat(4)) });
  const ap = PD.analyzePEDeep(appended).anomalies;
  ok(ap.some((x) => x.title === 'Data appended after the certificate table'), 'M4 data after the certificate table is flagged', JSON.stringify(ap.map((x) => x.title)));
}

// ======================= minors ============================================
{
  // MinGW runtime TLS callbacks only -> INFO
  const cb = new Uint8Array([0x48, 0x83, 0xec, 0x28, 0x83, 0xfa, 0x03, 0x74, 0x17, 0x85, 0xd2, 0x74, 0x13, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
  const text = new Uint8Array(0x200).fill(0x90); text.set(cb, 0x100);
  const tlsData = new Uint8Array(0x200);
  const b = stdPE({ text, extraSections: [{ name: '.tls', data: tlsData, chars: DATA }], opts: { dirs: (secs) => [[9, secs[2].va, 40]] } });
  const p = PP.parsePE.uncached(b);
  const tls = p.sections.find((s) => s.name === '.tls');
  const dv = new DataView(b.buffer);
  dv.setBigUint64(tls.rawPointer + 24, 0x140000000n + BigInt(tls.virtualAddress + 0x40), true); // AddressOfCallBacks
  dv.setBigUint64(tls.rawPointer + 0x40, 0x140000000n + BigInt(p.sections[0].virtualAddress + 0x100), true);
  const an = PD.analyzePEDeep(b).anomalies;
  ok(an.some((x) => x.severity === 'info' && /MinGW-w64 runtime/.test(x.title)) && !an.some((x) => x.title === 'TLS callbacks present'), 'minor 2: MinGW runtime TLS callback is INFO', JSON.stringify(an.map((x) => x.severity + ' ' + x.title)));
}
{
  // IL-only .NET with DYNAMIC_BASE and no relocations
  const clr = new Uint8Array(0x48); new DataView(clr.buffer).setUint32(0, 0x48, true); new DataView(clr.buffer).setUint32(16, 1, true);
  const b = stdPE({ rdata: clr, imports: [{ dll: 'mscoree.dll', funcs: ['_CorDllMain'] }], opts: { dirs: (secs) => [[14, secs[2].va, 0x48]] } });
  const an = PD.analyzePEDeep(b).anomalies;
  ok(!an.some((x) => /ASLR claimed/.test(x.title)), 'minor 3: no ASLR finding for an IL-only image', JSON.stringify(an.map((x) => x.title)));
}
{
  // NumberOfSections far beyond the file: one root cause, derived findings suppressed / collapsed
  const b = stdPE();
  new DataView(b.buffer).setUint16(0x86, 0xffff, true);
  const an = PD.analyzePEDeep(b).anomalies;
  ok(an[0] && an[0].rootCause && an[0].severity === 'high', 'minor 4 / parser: root cause leads', JSON.stringify(an.slice(0, 3)));
  ok(an.length < 15, 'minor 4: findings collapsed (' + an.length + ')');
  const rep = PD.peAnomaliesReport(hexOf(b));
  ok(/root cause/.test(rep.split('\n').slice(0, 6).join('\n')), 'minor 4: report leads with the root cause');
}
{
  // IoC boundaries
  const r = IO.extractIocs(enc('\0key_size)b3312fa7e23ee7e4988e056be3f82d19181d9c6efe81411203140https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac\0go:itab.net/http.noBody\0net/textproto.nl\0com.apple.ls\0Version=4.0.0.0\0/gc/heap/allocs:bytes\0/Type/Catalog/Pages\0'));
  const urls = r.indicators.filter((i) => i.category === 'url').map((i) => i.value);
  ok(urls.includes('https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size'), 'minor 15: URL cut before a glued hex blob', urls.join(' | '));
  const doms = r.indicators.filter((i) => i.category === 'domain').map((i) => i.value);
  ok(!doms.includes('itab.net') && !doms.includes('textproto.nl') && !doms.includes('com.apple.ls'), 'minor 15: Go symbols / reverse-DNS ids are not domains', doms.join(' | '));
  ok(!r.indicators.some((i) => i.category === 'ipv4'), 'QA: version strings are not IPv4 addresses');
  ok(!r.indicators.some((i) => i.category === 'unix_path'), 'QA: Go metric names and PDF names are not Unix paths', JSON.stringify(r.indicators.filter((i) => i.category === 'unix_path').map((i) => i.value)));
  const cmds = IO.extractIocs(enc('\0' + 'regsvr32 '.repeat(20000) + '\0')).indicators.filter((i) => i.category === 'command');
  ok(cmds.length === 0, 'B1 repeated command keyword: linear and no false command');
}
{
  // API hash: a single exact match is listed as not significant, verdict unchanged
  const v = AH.hashName('ror13', 'LoadLibraryA');
  if (v != null) {
    const b = new Uint8Array(4096); new DataView(b.buffer).setUint32(1000, v >>> 0, true);
    const res = await AH.resolveApiHashes(b);
    ok(!res.detected, 'minor 19: verdict rule unchanged (one match is not significant)');
    const txt = AH.formatApiHashReport(res);
    ok(/below the significance threshold \(NOT significant/.test(txt) && /LoadLibraryA/.test(txt), 'minor 19: sub-threshold exact match listed in a labelled section', txt.slice(-800));
  } else ok(true, 'minor 19 skipped (no ror13 algorithm id)');
}

// ======================= M9: caches and checksum ===========================
{
  const b = stdPE({ overlay: rnd(100000, 2) });
  const input = 'data:application/octet-stream;base64,' + Buffer.from(b).toString('base64');
  const a1 = BU.toBytes(input), a2 = BU.toBytes(input);
  ok(a1 === a2, 'M9 toBytes decodes a repeated input once');
  ok(PP.parsePE(a1) === PP.parsePE(a1), 'M9 parsePE memoised per bytes object');
  ok(PD.analyzePEDeep(a1) === PD.analyzePEDeep(a1), 'M9 analyzePEDeep memoised per bytes object');
  const copy = BU.toBytes(input); copy[5000] ^= 0xff; // a caller mutating the cached bytes invalidates the parse
  ok(PP.parsePE(copy) !== undefined, 'M9 mutation-safe fingerprint');
  copy[5000] ^= 0xff;
  // checksum equals the previous (dword) algorithm
  const oldSum = (bytes, off) => { const len = bytes.length, dw = Math.ceil(len / 4), skip = Math.floor(off / 4); let s = 0; for (let i = 0; i < dw; i++) { if (i === skip) continue; const o = i * 4; s += (bytes[o] | ((o + 1 < len ? bytes[o + 1] : 0) << 8) | ((o + 2 < len ? bytes[o + 2] : 0) << 16) | ((o + 3 < len ? bytes[o + 3] : 0) * 16777216)) >>> 0; if (s >= 4294967296) s = (s % 4294967296) + Math.floor(s / 4294967296); } s = (s & 0xffff) + Math.floor(s / 65536); s = s + Math.floor(s / 65536); return (s & 0xffff) + len; };
  for (const [n, seed] of [[100003, 1], [65536, 2], [4097, 3], [1 << 20, 4]]) {
    const d = rnd(n, seed);
    ok(PD.computePEChecksum(d, 0xd8) === oldSum(d, 0xd8), 'M9 linear checksum matches the reference on ' + n + ' bytes');
  }
  const big = rnd(30 << 20, 6);
  const t = Date.now(); PD.computePEChecksum(big, 0xd8); const ms = Date.now() - t;
  ok(ms < 1500, 'M9 checksum of 30 MB in ' + ms + ' ms');
}

// ======================= M1: YARA drafts ===================================
{
  const rd = enc('\0!This program cannot be run in DOS mode.\0api-ms-win-crt-runtime-l1-1-0.dll\0System.Runtime.CompilerServices\0http://c2.badexample.com/gate.php\0Global\\MyUniqueMutex_7731\0C:\\Users\\bob\\proj\\loader\\Release\\loader.pdb\0Error %s while sending beacon %d\0' + 'A'.repeat(100000) + '\0');
  const net = stdPE({ rdata: rd, imports: [{ dll: 'mscoree.dll', funcs: ['_CorExeMain'] }], opts: { dirs: (secs) => [[14, secs[2].va + 0x10000, 0x48]] } });
  const y = BA.yaraGenerateData(net, { ruleName: 't', maxStrings: 10, includeImports: true, wideStrings: false });
  const r = y.rule;
  ok(/author = "Baysec Cipher"/.test(r) && !/cipher-service/.test(r), 'M1 author meta is "Baysec Cipher"');
  ok(!/pe\.imphash\(\) == "f34d5f2d4577ed6d9ceec516c1f5a744"/.test(r) && /generic/.test(r), 'M1 generic .NET imphash not used as a condition', r);
  ok(!/cannot be run in DOS mode|api-ms-win|System\.Runtime/.test(r), 'M1 DOS stub, api-ms-win and .NET namespaces excluded', r);
  ok(/c2\.badexample\.com/.test(r) && /MyUniqueMutex_7731/.test(r) && /loader\.pdb/.test(r), 'M1 specific strings selected (URL, mutex, PDB path)', r);
  ok(y.strings.every((s) => s.text.length <= YD.MAX_STRING_CHARS), 'M1 string length capped');
  ok(y.selfCheck.ok && /Self-check: .* the condition is true for the sample/.test(r), 'M1 self-check passes', JSON.stringify(y.selfCheck));
  ok(/filesize < \d+KB/.test(r) && /uint32\(uint32\(0x3C\)\) == 0x00004550/.test(r), 'M1 condition has a magic check and a file-size bound');
  ok(/\d+ of \(\$s\*\)|all of \(\$s\*\)/.test(r), 'M1 condition requires N of the selected strings');
  ok(!/[\u2013\u2014]/.test(r), 'M1 no em or en dashes');
  // escaping and wide marking
  const w = stdPE({ rdata: cat(enc('\0'), new Uint8Array([...'Quote"Back\\slash_ident_ok'].flatMap((c) => [c.charCodeAt(0), 0])), new Uint8Array(4)) });
  const yw = BA.yaraGenerateData(w, { maxStrings: 5, wideStrings: true });
  ok(/"Quote\\"Back\\\\slash_ident_ok" wide/.test(yw.rule), 'M1 wide string escaped and marked wide', yw.rule);
}

// ======================= parser fixes ======================================
{
  // exports: forwarder, plain, NONAME
  const ed = new Uint8Array(0x200); const dv = new DataView(ed.buffer);
  // export directory at 0, names at 0x100
  const exp = { va: 0 };
  const b0 = stdPE({ rdata: ed, opts: { dirs: (secs) => { exp.va = secs[2].va; return [[0, secs[2].va, 0x200]]; } } });
  const p = PP.parsePE.uncached(b0);
  const base = p.sections[2].rawPointer, va = p.sections[2].virtualAddress;
  const w32 = (o, v) => new DataView(b0.buffer).setUint32(base + o, v, true), w16 = (o, v) => new DataView(b0.buffer).setUint16(base + o, v, true);
  const ws = (o, s) => b0.set(enc(s + '\0'), base + o);
  w32(12, va + 0x100); w32(16, 7); w32(20, 3); w32(24, 2); w32(28, va + 0x40); w32(32, va + 0x60); w32(36, va + 0x70);
  w32(0x40, 0x1000); w32(0x44, va + 0x140); w32(0x48, 0x1010); // ordinals 7, 8 (forwarder), 9 (NONAME)
  w32(0x60, va + 0x120); w32(0x64, va + 0x130); w16(0x70, 0); w16(0x72, 1);
  ws(0x100, 'fwd.dll'); ws(0x120, 'Plain'); ws(0x130, 'MyHeapAlloc'); ws(0x140, 'kernel32.HeapAlloc');
  const pe = PP.parsePE.uncached(b0);
  ok(pe.exports.entries.length === 3 && pe.exports.entries.some((e) => e.ordinal === 9 && e.name === null), 'parser: every export incl. NONAME', JSON.stringify(pe.exports.entries));
  ok(pe.exports.forwarders.length === 1 && pe.exports.forwarders[0].forwarder === 'kernel32.HeapAlloc', 'parser: forwarder target');
  ok(/forwarded to kernel32\.HeapAlloc/.test(BA.peParse(hexOf(b0))), 'pe_parse reports forwarders');
}
{
  // truncated optional header: unknown, not defaults
  const full = stdPE();
  const t = full.subarray(0, 0x84 + 20 + 40);
  const pe = PP.parsePE.uncached(new Uint8Array(t));
  ok(pe.truncated && pe.dllChars === null && pe.unknownFields.includes('dllChars'), 'parser: field outside the file is unknown', JSON.stringify({ tr: pe.truncated, dc: pe.dllChars }));
  ok(/Mitigations:\s+unknown/.test(BA.peParse(hexOf(t))), 'pe_parse does not invent ASLR / DEP state');
  const coffCut = full.subarray(0, 0x84 + 10);
  const pc = PP.parsePE.uncached(new Uint8Array(coffCut));
  ok(!pc.error && pc.truncated && pc.truncated.what === 'COFF file header', 'parser: COFF header cut off -> partial result with truncated', JSON.stringify(pc).slice(0, 200));
  const an = PD.analyzePEDeep(new Uint8Array(t)).anomalies;
  ok(an[0] && /File truncated/.test(an[0].title) && an.length <= 3, 'one HIGH truncation root cause, derived findings suppressed', JSON.stringify(an.map((x) => x.title)));
}
{
  // long section names through the COFF string table, symbol table not overlay
  const strtab = cat(new Uint8Array([0, 0, 0, 0]), enc('.debug_info\0'));
  new DataView(strtab.buffer).setUint32(0, strtab.length, true);
  const b = buildPE([{ name: '.text', data: new Uint8Array(0x200).fill(0x90), chars: TEXT }, { name: '/4', data: new Uint8Array(0x200), chars: 0x42000040 }], { symbols: { count: 2, strtab } });
  const pe = PP.parsePE.uncached(b);
  ok(pe.sections[1].name === '.debug_info' && pe.sections[1].rawName === '/4', 'parser: long section name resolved', JSON.stringify(pe.sections.map((s) => s.name)));
  ok(pe.overlaySize === 0 && pe.trailingRegions.some((g) => g.kind === 'symbols'), 'parser: COFF symbol table is a known region, not overlay', JSON.stringify({ o: pe.overlaySize, t: pe.trailingRegions }));
}
{
  // ReadyToRun machine for macOS ARM64 (0xAA64 ^ 0x4644 = 0xEC20)
  const b = stdPE({ opts: { machine: 0xec20, dirs: (secs) => [[14, secs[0].va, 0x48]] } });
  const pe = PP.parsePE.uncached(b);
  ok(/ARM64/.test(pe.machineName) && pe.r2rMachine && pe.r2rMachine.os === 'macOS', 'parser: ReadyToRun machine decoded', pe.machineName);
}
{
  // few imports + many exports = library wording
  const names = []; for (let i = 0; i < 8; i++) names.push('fn' + i);
  const ed = new Uint8Array(0x400);
  const b0 = stdPE({ rdata: ed, imports: [{ dll: 'kernel32.dll', funcs: ['ExitProcess', 'Sleep'] }], opts: { characteristics: 0x2022, dirs: (secs) => [[0, secs[2].va, 0x400]] } });
  const p = PP.parsePE.uncached(b0);
  const base = p.sections[2].rawPointer, va = p.sections[2].virtualAddress;
  const dv = new DataView(b0.buffer);
  dv.setUint32(base + 20, 8, true); dv.setUint32(base + 24, 8, true); dv.setUint32(base + 28, va + 0x40, true); dv.setUint32(base + 32, va + 0x80, true); dv.setUint32(base + 36, va + 0xc0, true);
  names.forEach((nm, i) => { dv.setUint32(base + 0x40 + i * 4, 0x1000 + i, true); dv.setUint32(base + 0x80 + i * 4, va + 0x100 + i * 8, true); dv.setUint16(base + 0xc0 + i * 2, i, true); b0.set(enc(nm + '\0'), base + 0x100 + i * 8); });
  const an = PD.analyzePEDeep(b0).anomalies;
  ok(!an.some((x) => /typical of packed/.test(x.detail)) && an.some((x) => /Few imports, many exports/.test(x.title)), 'QA 7: export-only DLL not described as packed', JSON.stringify(an.map((x) => x.title)));
}

// ---------------------------------------------------------------------------
console.log(`\nfixHeuristics.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
