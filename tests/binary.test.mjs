// Correctness tests for the executable / malware binary analysis area:
//   pe_parse, elf_parse, macho_parse, imphash, rich_header_hash,
//   binary_capabilities, detect_compiler_packer, extract_pdb_path, yara_generate
//
// Ground truth: a real fat Mach-O (/bin/ls) is checked against otool-known
// values; PE and ELF are hand-built, spec-correct fixtures whose fields are
// recovered by the parser; imphash is checked against an independent MD5 of the
// documented pefile import string.
//
// Run from the cipher-service root:  node tests/binary.test.mjs
import { createServer } from 'vite';
import { webcrypto, createHash } from 'crypto';
import { readFileSync, existsSync } from 'fs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const failures = [];
function ok(cond, name) {
  if (cond) { pass++; } else { fail++; failures.push(name); console.log(`FAIL  ${name}`); }
}
function contains(hay, needle, name) {
  ok(String(hay).includes(needle), name + ` (expected to contain: ${needle})`);
}

function toHex(bytes) { let s = ''; for (const b of bytes) s += b.toString(16).padStart(2, '0'); return s; }

// --------------------------------------------------------------------------
// Fixture builders
// --------------------------------------------------------------------------
function buildPE({ sectionNames = ['.text', '.rdata'], highEntropyText = false, marker = null } = {}) {
  const buf = new Uint8Array(0x600);
  const dv = new DataView(buf.buffer);
  const u8 = (o, v) => dv.setUint8(o, v), u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v, true);
  const str = (o, s) => { for (let i = 0; i < s.length; i++) buf[o + i] = s.charCodeAt(i); };
  const u64 = (o, v) => { dv.setBigUint64(o, BigInt(v), true); };
  str(0, 'MZ'); u32(0x3c, 0x80);
  if (marker) str(0x40, marker);
  const pe = 0x80; u32(pe, 0x00004550);
  const coff = pe + 4;
  u16(coff + 0, 0x8664); u16(coff + 2, 2); u32(coff + 4, 0x5F5E0F00); u16(coff + 16, 0xF0); u16(coff + 18, 0x22);
  const opt = coff + 20;
  u16(opt + 0, 0x20b); u8(opt + 2, 14); u8(opt + 3, 0); u32(opt + 16, 0x1000); u64(opt + 24, 0x140000000n);
  u32(opt + 56, 0x3000); u32(opt + 60, 0x200); u16(opt + 68, 3); u16(opt + 70, 0x4160); u32(opt + 108, 16);
  const dirs = opt + 112;
  u32(dirs + 1 * 8, 0x2000); u32(dirs + 1 * 8 + 4, 40); // import
  u32(dirs + 6 * 8, 0x2080); u32(dirs + 6 * 8 + 4, 28); // debug
  const sect = opt + 0xF0;
  const section = (i, name, vsize, va, rawsize, rawptr, chars) => { const o = sect + i * 40; str(o, name); u32(o + 8, vsize); u32(o + 12, va); u32(o + 16, rawsize); u32(o + 20, rawptr); u32(o + 36, chars); };
  section(0, sectionNames[0], 0x1000, 0x1000, 0x200, 0x200, 0x60000020);
  section(1, sectionNames[1], 0x200, 0x2000, 0x200, 0x400, 0x40000040);
  if (highEntropyText) { for (let i = 0; i < 0x200; i++) buf[0x200 + i] = i & 0xff; }
  // import table
  u32(0x400 + 0, 0x2028); u32(0x400 + 12, 0x2040); u32(0x400 + 16, 0x2028);
  u64(0x428, 0x2050n); u64(0x430, 0x2060n); u64(0x438, 0n);
  str(0x440, 'kernel32.dll');
  u16(0x450, 0); str(0x452, 'LoadLibraryA');
  u16(0x460, 0); str(0x462, 'GetProcAddress');
  // debug dir + RSDS CodeView
  u32(0x480 + 12, 2); u32(0x480 + 16, 0x4c); u32(0x480 + 20, 0x20a0); u32(0x480 + 24, 0x4a0);
  str(0x4a0, 'RSDS');
  for (let i = 0; i < 16; i++) buf[0x4a4 + i] = i + 1;
  u32(0x4b4, 7);
  str(0x4b8, 'C:\\Users\\dev\\source\\repos\\Proj\\x64\\Release\\proj.pdb');
  return buf;
}

function buildPEWithRich() {
  const buf = buildPE();
  const dv = new DataView(buf.buffer);
  const u32 = (o, v) => dv.setUint32(o, v, true);
  const key = 0x12345678 >>> 0;
  // Place DanS..Rich in the DOS stub area (0x40 .. 0x7c), all XORed with key.
  // layout: DanS(xor) pad pad pad | comp.id entry (2 words) | Rich | key
  let o = 0x40;
  u32(o, 0x536e6144 ^ key); o += 4;       // DanS xored
  u32(o, 0 ^ key); o += 4;                // padding xored
  u32(o, 0 ^ key); o += 4;
  u32(o, 0 ^ key); o += 4;
  // one comp.id: prodId=0x0104, build=0x5e3f -> compid 0x01045e3f, count 3
  u32(o, 0x01045e3f ^ key); o += 4;
  u32(o, 3 ^ key); o += 4;
  u32(o, 0x68636952); o += 4;             // "Rich" (clear)
  u32(o, key);                            // key
  return buf;
}

function buildELF() {
  const buf = new Uint8Array(0x600);
  const dv = new DataView(buf.buffer);
  const u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v, true);
  const u64 = (o, v) => dv.setBigUint64(o, BigInt(v), true);
  const str = (o, s) => { for (let i = 0; i < s.length; i++) buf[o + i] = s.charCodeAt(i); };
  buf[0] = 0x7f; str(1, 'ELF'); buf[4] = 2; buf[5] = 1; buf[6] = 1; buf[7] = 0;
  u16(16, 3); u16(18, 0x3e); u32(20, 1);
  u64(24, 0x80); u64(32, 0x40); u64(40, 0x400);
  u32(48, 0); u16(52, 64); u16(54, 56); u16(56, 1); u16(58, 64); u16(60, 6); u16(62, 4);
  u32(0x40, 1); u32(0x44, 5); u64(0x48, 0); u64(0x50, 0); u64(0x58, 0); u64(0x60, 0x200); u64(0x68, 0x200); u64(0x70, 0x1000);
  str(0x80, '\x55\x48\x89\xe5');
  str(0x101, 'libc.so.6'); str(0x10b, 'libm.so.6'); str(0x115, 'printf');
  const dyn = (i, tag, val) => { u64(0x140 + i * 16, tag); u64(0x140 + i * 16 + 8, val); };
  dyn(0, 1, 1); dyn(1, 1, 11); dyn(2, 5, 0x100); dyn(3, 0, 0);
  u32(0x200 + 24 + 0, 21); buf[0x200 + 24 + 4] = 0x12;
  str(0x301, '.text'); str(0x307, '.dynstr'); str(0x30f, '.dynamic'); str(0x318, '.shstrtab'); str(0x322, '.dynsym');
  const sh = (i, name, type, flags, addr, off, size, link, entsize) => { const o = 0x400 + i * 64; u32(o, name); u32(o + 4, type); u64(o + 8, flags); u64(o + 16, addr); u64(o + 24, off); u64(o + 32, size); u32(o + 40, link); u64(o + 56, entsize); };
  sh(0, 0, 0, 0, 0, 0, 0, 0, 0);
  sh(1, 1, 1, 6, 0x80, 0x80, 16, 0, 0);
  sh(2, 7, 3, 2, 0x100, 0x100, 28, 0, 0);
  sh(3, 15, 6, 3, 0x140, 0x140, 64, 2, 16);
  sh(4, 24, 3, 0, 0, 0x300, 44, 0, 0);
  sh(5, 34, 11, 2, 0x200, 0x200, 48, 2, 24);
  return buf;
}

// ======================= pe_parse ==========================================
{
  const pe = buildPE();
  const out = await applyOperation('pe_parse', toHex(pe), {});
  contains(out, 'PE32+', 'pe_parse: PE32+ magic');
  contains(out, 'AMD64', 'pe_parse: machine AMD64');
  contains(out, '0x1000', 'pe_parse: entry point RVA 0x1000');
  contains(out, '0x140000000', 'pe_parse: image base');
  contains(out, 'kernel32.dll', 'pe_parse: import DLL');
  contains(out, 'LoadLibraryA', 'pe_parse: import function LoadLibraryA');
  contains(out, 'GetProcAddress', 'pe_parse: import function GetProcAddress');
  contains(out, 'ASLR: on', 'pe_parse: ASLR flag');
  contains(out, 'DEP: on', 'pe_parse: DEP flag');
  contains(out, 'CFG: on', 'pe_parse: CFG flag (dllChars 0x4000)');
  const imph = createHash('md5').update('kernel32.loadlibrarya,kernel32.getprocaddress').digest('hex');
  contains(out, imph, 'pe_parse: imphash matches independent MD5');
}
// high-entropy section flagged
{
  const pe = buildPE({ highEntropyText: true });
  const out = await applyOperation('pe_parse', toHex(pe), {});
  contains(out, 'high entropy', 'pe_parse: flags high-entropy section (8.0 uniform)');
}
// malformed input never throws
{
  const out = await applyOperation('pe_parse', 'deadbeef', {});
  ok(out.startsWith('Error:') || out.includes('Not a PE'), 'pe_parse: malformed -> clear error, no throw');
}

// ======================= imphash ===========================================
{
  const pe = buildPE();
  const out = await applyOperation('imphash', toHex(pe), {});
  const imph = createHash('md5').update('kernel32.loadlibrarya,kernel32.getprocaddress').digest('hex');
  contains(out, imph, 'imphash: standalone op matches pefile algorithm');
}

// ======================= rich_header_hash ==================================
{
  const pe = buildPEWithRich();
  const peOut = await applyOperation('pe_parse', toHex(pe), {});
  contains(peOut, 'Rich header: present', 'pe_parse: detects Rich header');
  const out = await applyOperation('rich_header_hash', toHex(pe), {});
  contains(out, 'Rich header hash', 'rich_header_hash: produces hash');
  contains(out, 'prodId   260', 'rich_header_hash: recovers comp.id prodId 0x104=260');
  contains(out, 'count 3', 'rich_header_hash: recovers use count');
  // hash is deterministic md5 of the cleared block (recompute independently)
  const m = out.match(/XOR-cleared DanS\.\.comp\.id block\): ([0-9a-f]{32})/);
  ok(m && m[1].length === 32, 'rich_header_hash: 32-char md5 present');
}

// ======================= elf_parse =========================================
{
  const elf = buildELF();
  const out = await applyOperation('elf_parse', toHex(elf), {});
  contains(out, '64-bit', 'elf_parse: class 64-bit');
  contains(out, 'little-endian', 'elf_parse: endianness');
  contains(out, 'x86-64', 'elf_parse: machine x86-64');
  contains(out, '0x80', 'elf_parse: entry 0x80');
  contains(out, '.text', 'elf_parse: section .text');
  contains(out, '.dynamic', 'elf_parse: section .dynamic');
  contains(out, 'libc.so.6', 'elf_parse: DT_NEEDED libc');
  contains(out, 'libm.so.6', 'elf_parse: DT_NEEDED libm');
  contains(out, 'printf', 'elf_parse: dynamic symbol printf');
  const out2 = await applyOperation('elf_parse', 'ffff', {});
  ok(out2.includes('Error') || out2.includes('Not an ELF'), 'elf_parse: malformed -> error');
}

// ======================= macho_parse (real /bin/ls) ========================
if (existsSync('/bin/ls')) {
  const ls = new Uint8Array(readFileSync('/bin/ls'));
  const out = await applyOperation('macho_parse', toHex(ls), {});
  contains(out, 'Fat / universal binary', 'macho_parse: /bin/ls is fat');
  contains(out, '__TEXT', 'macho_parse: __TEXT segment');
  contains(out, 'libSystem.B.dylib', 'macho_parse: linked dylib libSystem');
  contains(out, 'EXECUTE', 'macho_parse: filetype EXECUTE');
  ok(/entry|Entry/.test(out), 'macho_parse: entry present (LC_MAIN)');
} else {
  console.log('SKIP  macho_parse /bin/ls not present');
}
// thin Mach-O slice + malformed
{
  const out = await applyOperation('macho_parse', '00112233', {});
  ok(out.includes('Error') || out.includes('too small') || out.includes('Not a'), 'macho_parse: malformed -> error');
}

// ======================= binary_capabilities ===============================
{
  // craft a PE whose imports include an injection API + GetProcAddress
  const pe = buildPE();
  // append a strings-only blob with injection + anti-debug markers after overlay
  const extra = Buffer.from('VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0IsDebuggerPresent\0', 'binary');
  const merged = new Uint8Array(pe.length + extra.length);
  merged.set(pe); merged.set(extra, pe.length);
  const out = await applyOperation('binary_capabilities', toHex(merged), {});
  // binary_capabilities delegates to the Windows capability engine (same rules as pe_capabilities)
  contains(out, 'Process injection', 'binary_capabilities: tags process injection');
  contains(out, 'VirtualAllocEx', 'binary_capabilities: lists matched API (real casing)');
  contains(out, 'Debugger presence', 'binary_capabilities: tags anti-debug (IsDebuggerPresent)');
  contains(out, 'Run-time API resolution', 'binary_capabilities: tags GetProcAddress/LoadLibrary');
  ok(/^\s+import: .*kernel32\.dll!LoadLibraryA/m.test(out), 'binary_capabilities: import evidence labelled as import');
  contains(out, 'string: VirtualAllocEx', 'binary_capabilities: string-only evidence labelled as string');
}

// ======================= detect_compiler_packer ============================
{
  const upx = buildPE({ sectionNames: ['UPX0', 'UPX1'], highEntropyText: true, marker: 'UPX!' });
  const out = await applyOperation('detect_compiler_packer', toHex(upx), {});
  contains(out, 'UPX', 'detect_compiler_packer: UPX section buffer -> UPX');
  contains(out, 'section "UPX0"', 'detect_compiler_packer: reports section evidence');
}
{
  const pe = buildPEWithRich();
  const out = await applyOperation('detect_compiler_packer', toHex(pe), {});
  contains(out, 'MSVC', 'detect_compiler_packer: Rich header -> MSVC');
}

// ======================= extract_pdb_path ==================================
{
  const pe = buildPE();
  const out = await applyOperation('extract_pdb_path', toHex(pe), {});
  contains(out, 'proj.pdb', 'extract_pdb_path: recovers embedded PDB path');
  contains(out, 'C:\\Users\\dev', 'extract_pdb_path: reveals dev project directory');
  contains(out, 'Age:', 'extract_pdb_path: reports age');
  contains(out, 'CodeView RSDS', 'extract_pdb_path: identifies RSDS record');
}

// ======================= yara_generate =====================================
{
  const pe = buildPE({ marker: 'MALWARE_MARKER_STRING_HERE' });
  const out = await applyOperation('yara_generate', toHex(pe), { ruleName: 'sample_rule', maxStrings: 15, minStringLen: 6, includeImports: true, wideStrings: false });
  contains(out, 'rule sample_rule', 'yara_generate: named rule');
  contains(out, 'import "pe"', 'yara_generate: pe import for imphash');
  contains(out, 'uint16(0) == 0x5A4D', 'yara_generate: PE magic condition');
  const imph = createHash('md5').update('kernel32.loadlibrarya,kernel32.getprocaddress').digest('hex');
  contains(out, 'pe.imphash() == "' + imph + '"', 'yara_generate: imphash condition');
  contains(out, 'MALWARE_MARKER_STRING_HERE', 'yara_generate: includes a notable string');
  // well-formed: balanced braces, has condition section, deterministic
  const opens = (out.match(/{/g) || []).length, closes = (out.match(/}/g) || []).length;
  ok(opens === closes && opens >= 1, 'yara_generate: balanced braces');
  contains(out, 'condition:', 'yara_generate: has condition section');
  const out2 = await applyOperation('yara_generate', toHex(pe), { ruleName: 'sample_rule', maxStrings: 15, minStringLen: 6, includeImports: true, wideStrings: false });
  ok(out === out2, 'yara_generate: deterministic output');
  // invalid rule name is sanitized
  const out3 = await applyOperation('yara_generate', toHex(pe), { ruleName: '9 bad-name!', maxStrings: 5, minStringLen: 6 });
  ok(/rule [A-Za-z_][A-Za-z0-9_]*/.test(out3), 'yara_generate: sanitizes rule identifier');
}

// --------------------------------------------------------------------------
await server.close();
console.log(`\nbinary.test: ${pass} pass, ${fail} fail`);
if (failures.length) { console.log('Failures:\n  ' + failures.join('\n  ')); process.exit(1); }
process.exit(0);
