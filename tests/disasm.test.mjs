// Disassembler correctness test.
//
// Verifies the Baysec Cipher disassembler (src/lib/disasm) three ways:
//   1. Embedded hand-assembled snippets with known encodings -> exact mnemonic
//      and operand assertions (deterministic, no external tools).
//   2. The pure-JS fallback length decoder -> its instruction boundaries must
//      match the WebAssembly engine on the same bytes.
//   3. Cross-check against independent reference disassemblers present on this
//      Mac: llvm's `objdump` (x86 ELF/PE/Mach-O, Intel syntax) and `otool -tvj`
//      (arm64 Mach-O). Each decoded instruction is matched BY ADDRESS and its
//      normalised text compared; the test reports the match rate and lists
//      mismatches. These checks SKIP (not fail) when the tool or the sample
//      binary is absent, so the suite is self-contained.
//
// Run: node tests/disasm.test.mjs

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

const DIR = new URL('../src/lib/disasm/', import.meta.url);
const { disassemble } = await import(new URL('disassemble.js', DIR));
const { fallbackDisassemble } = await import(new URL('fallback.js', DIR));
const { engineAvailable } = await import(new URL('engine.js', DIR));
const { disassembleBinary } = await import(new URL('integration.js', DIR));

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '  ' + detail : '')); }
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got))}`); }
const H = (h) => Uint8Array.from(h.replace(/\s/g, '').match(/../g).map((x) => parseInt(x, 16)));
const line = (i) => (i.mnemonic + (i.opStr ? ' ' + i.opStr : '')).trim();

const BIN = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/bin';
function which(cmd) { try { return execFileSync('which', [cmd], { encoding: 'utf8' }).trim(); } catch { return null; } }
function exists(p) { try { return fs.statSync(p).isFile(); } catch { return false; } }

// --------------------------------------------------------------------------
console.log('\n# engine availability');
const avail = await engineAvailable();
ok('engine loads (vendored Capstone wasm)', avail);
if (!avail) { console.log('\ntests/disasm.test.mjs: ' + pass + ' passed, ' + fail + ' failed'); process.exit(1); }

// --------------------------------------------------------------------------
console.log('\n# embedded snippets with known encodings');

// x86-64: push rbp; mov rbp,rsp; mov eax,0x2a; pop rbp; ret
{
  const r = await disassemble(H('554889e5b82a0000005dc3'), { arch: 'x86', mode: '64', base: 0x1000 });
  const want = ['push rbp', 'mov rbp, rsp', 'mov eax, 0x2a', 'pop rbp', 'ret'];
  eq('x64 count', r.instructions.length, 5);
  r.instructions.forEach((i, k) => eq('x64 insn ' + k, line(i), want[k]));
  ok('x64 ret classified', r.instructions[4].isRet);
  eq('x64 coverage', r.stats.coverage, 100);
}

// x86-64 rip-relative + immediate store
{
  const r = await disassemble(H('4883ec28488b0575340000c70001000000'), { arch: 'x86', mode: '64', base: 0x401000 });
  eq('x64 rip insn0', line(r.instructions[0]), 'sub rsp, 0x28');
  eq('x64 rip insn1', line(r.instructions[1]), 'mov rax, qword ptr [rip + 0x3475]');
  // EA = 0x401004 + 7 + 0x3475 = 0x404480 -> data ref comment
  eq('x64 rip data ref', r.instructions[1].comment, 'data 0x404480');
}

// x86-64 direct call target resolves to a symbol name
{
  // push rbp; mov rbp,rsp; call +6 (->0x100f); 5x nop; pop rbp; ret
  const r = await disassemble(H('554889e5e80600000090909090905dc3'), { arch: 'x86', mode: '64', base: 0x1000, symbols: { 0x100f: 'win_main' } });
  const call = r.instructions.find((i) => i.isCall);
  eq('x64 call target', call.target, 0x100f);
  eq('x64 call target name', call.targetName, 'win_main');
  ok('x64 call is a function start', r.functionStarts.some((f) => f.address === 0x100f));
}

// x86-32: xor eax,eax; push 0xbeef; call self; ret
{
  const r = await disassemble(H('31c068efbe0000e8fbffffffc3'), { arch: 'x86', mode: '32', base: 0 });
  eq('x86 insn0', line(r.instructions[0]), 'xor eax, eax');
  eq('x86 insn1', line(r.instructions[1]), 'push 0xbeef');
  ok('x86 call classified', r.instructions[2].isCall);
}

// arm64: mov x0,#1 ; bl self ; ret
{
  const r = await disassemble(H('200080d200000094c0035fd6'), { arch: 'arm64', mode: 'arm', base: 0x4000 });
  eq('arm64 insn0', line(r.instructions[0]), 'mov x0, #1');
  ok('arm64 bl is call', r.instructions[1].isCall);
  eq('arm64 bl target', r.instructions[1].target, 0x4004);
  ok('arm64 ret classified', r.instructions[2].isRet);
}

// arm (32): mov r0,#1 ; bx lr
{
  const r = await disassemble(H('0100a0e31eff2fe1'), { arch: 'arm', mode: 'arm', base: 0x8000 });
  eq('arm insn0', line(r.instructions[0]), 'mov r0, #1');
  ok('arm bx lr is return', r.instructions[1].isRet);
}

// AT&T syntax selectable on x86
{
  const r = await disassemble(H('554889e5'), { arch: 'x86', mode: '64', base: 0, syntax: 'att' });
  eq('x86 att insn0', line(r.instructions[0]), 'pushq %rbp');
  eq('x86 att insn1', line(r.instructions[1]), 'movq %rsp, %rbp');
}

// --------------------------------------------------------------------------
console.log('\n# 64-bit addresses above 4 GB (no 32-bit truncation)');
{
  const { disasmReport } = await import(new URL('report.js', DIR));
  const BASE = 0x140001000;
  // sub rsp,0x28 ; mov rax,[rip+0x3475] ; call +0 (next insn) ; jmp -2 ; ret
  const hex = '4883ec28488b0575340000e800000000ebfec3';
  const r = await disassemble(H(hex), { arch: 'x86', mode: '64', base: BASE, symbols: { 0x140004480: 'KERNEL32.dll!ExitProcess', 0x140001010: 'next_fn' } });
  eq('hi-base first address', r.instructions[0].address, 0x140001000);
  // rip EA = 0x140001004 + 7 + 0x3475 = 0x140004480 -> symbol lookup with a >32-bit key
  eq('hi-base rip-relative symbol', r.instructions[1].comment, 'KERNEL32.dll!ExitProcess');
  eq('hi-base call target', r.instructions[2].target, 0x140001010);
  eq('hi-base call target name', r.instructions[2].targetName, 'next_fn');
  eq('hi-base jmp self target', r.instructions[3].target, 0x140001010);
  const r2 = await disassemble(H('488b0575340000'), { arch: 'x86', mode: '64', base: 0x7ff612340000 });
  eq('hi-base unresolved data ref text', r2.instructions[0].comment, 'data 0x7ff61234347c');
  const rep = await disasmReport(hex, 'x86', '64', '0x140001000', 'intel');
  ok('report base address not truncated', rep.includes('Base address:  0x140001000'), rep.split('\n').find((l) => l.startsWith('Base')));
  ok('report has no truncated 0x4000xxxx address', !/0x4000[0-9a-f]{4}\b/.test(rep));
  const big = await disassemble(H('90'), { arch: 'x86', mode: '64', base: 2 ** 53 });
  ok('base beyond 2^53 rejected with a clear error', !big.ok && /2\^53/.test(big.errors[0]));
  if (exists(BIN + '/sample.exe')) {
    const full = await disasmReport(fs.readFileSync(BIN + '/sample.exe').toString('base64'), 'x86', '64', '', 'intel');
    ok('sample.exe report: entry point is a full 64-bit VA', /entry point 0x1400/.test(full), (full.match(/entry point 0x[0-9a-f]+/) || [''])[0]);
    ok('sample.exe report: section base is a full 64-bit VA', /at 0x140001000/.test(full));
    ok('sample.exe report: data refs are full 64-bit VAs', /; .*data 0x1400/.test(full) && !/data 0x4000[0-9a-f]{4}\b/.test(full));
  }
}

console.log('\n# annotation: findings');

const kinds = (r) => r.findings.map((f) => f.kind);
// NOP runs: real patterns
{
  const r = await disassemble(H('90'.repeat(40) + '31c0c3'), { arch: 'x86', mode: '64', base: 0 });
  const f = r.findings.find((x) => x.kind === 'nop_sled');
  ok('40-byte 0x90 run executed into code is a NOP sled', !!f && /NOP sled \(40 bytes\) at 0x0/.test(f.detail) && /falls through to code at 0x28/.test(f.detail), JSON.stringify(r.findings));
  // jmp 0x7 lands in the middle of a 20-byte unaligned 0x90 run, then ret
  const r2 = await disassemble(H('eb05' + '90'.repeat(20) + 'c3'), { arch: 'x86', mode: '64', base: 0 });
  const f2 = r2.findings.find((x) => x.kind === 'nop_sled');
  ok('NOP run jumped into is reported with its source', !!f2 && /entered by the branch at 0x0/.test(f2.detail), JSON.stringify(r2.findings));
}
// NOP runs: benign compiler padding
{
  // function; ret; 58 x 0x90 up to a 64-byte boundary; next function
  const r = await disassemble(H('554889e55dc3' + '90'.repeat(58) + '55c3'), { arch: 'x86', mode: '64', base: 0x1000 });
  eq('inter-function alignment padding (58 bytes) is not reported', kinds(r).join(','), '');
  // loop: padding to a 16-byte boundary that the loop branch targets (label before padding)
  const r2 = await disassemble(H('b90a000000' + '90'.repeat(11) + 'ffc975f1c3'), { arch: 'x86', mode: '64', base: 0 });
  eq('loop-alignment padding entered by its loop branch is not reported', kinds(r2).join(','), '');
  // int3 padding after ret
  const r3 = await disassemble(H('c3' + 'cc'.repeat(15) + '55c3'), { arch: 'x86', mode: '64', base: 0 });
  eq('int3 padding is not reported', kinds(r3).join(','), '');
}
// stack strings
{
  // mov dword [rsp],'kern' ; mov dword [rsp+4],'el32' ; mov byte [rsp+8],0
  const r = await disassemble(H('c704246b65726ec7442404656c3332c644240800'), { arch: 'x86', mode: '64', base: 0 });
  const f = r.findings.find((x) => x.kind === 'stack_string');
  ok('ASCII stack string decoded', !!f && f.text === 'kernel32' && /"kernel32"/.test(f.detail), JSON.stringify(r.findings));
  // UTF-16LE "hello!"
  const r2 = await disassemble(H('c7042468006500c74424046c006c00c74424086f002100'), { arch: 'x86', mode: '64', base: 0 });
  const f2 = r2.findings.find((x) => x.kind === 'stack_string');
  ok('UTF-16LE stack string decoded', !!f2 && f2.text === 'hello!', JSON.stringify(r2.findings));
  // pushes (32-bit): push 'calc' after push '.exe' -> "calc.exe"
  const r3 = await disassemble(H('682e657865' + '6863616c63'), { arch: 'x86', mode: '32', base: 0 });
  const f3 = r3.findings.find((x) => x.kind === 'stack_string');
  ok('pushed stack string decoded', !!f3 && f3.text === 'calc.exe', JSON.stringify(r3.findings));
  // 4 printable bytes ("Hi!!") are below the 6-character threshold
  const r4 = await disassemble(H('c6042448c644240169c644240221c644240321'), { arch: 'x86', mode: '64', base: 0 });
  eq('short stack data (4 chars) is not reported', kinds(r4).join(','), '');
}
// branch into the middle of an instruction
{
  // jmp 0x1 lands inside the jmp itself (classic anti-disassembly)
  const r = await disassemble(H('ebff'), { arch: 'x86', mode: '64', base: 0 });
  ok('overlapping branch in reached code flagged', r.findings.some((f) => f.kind === 'overlapping_branch'), JSON.stringify(r.findings));
  // ret, then data that linear sweep decodes as "jmp into the middle of mov": unreached
  const r2 = await disassemble(H('c3eb01b890909090'), { arch: 'x86', mode: '64', base: 0 });
  eq('overlap inside unreached data is not reported', kinds(r2).join(','), '');
}

// --------------------------------------------------------------------------
console.log('\n# bad-byte resync (coverage)');
{
  // valid ret, an undecodable 0xff-only tail is actually decodable; use a lone 0x06 (push es, invalid in 64-bit)
  const r = await disassemble(H('c306c3'), { arch: 'x86', mode: '64', base: 0 });
  eq('resync total bytes decoded', r.stats.decodedBytes, 3);
  ok('resync records a bad byte', r.stats.badBytes >= 1);
  ok('resync full coverage', r.stats.coverage === 100);
}

// --------------------------------------------------------------------------
console.log('\n# pure-JS fallback vs engine (instruction boundaries)');
function boundarySet(insns) { return new Set(insns.map((i) => i.address)); }
async function fallbackBoundaryCheck(hex, bits, name) {
  const bytes = H(hex);
  const eng = await disassemble(bytes, { arch: 'x86', mode: String(bits), base: 0 });
  const fb = fallbackDisassemble(bytes, { bits, base: 0 });
  const es = boundarySet(eng.instructions), fs2 = boundarySet(fb.instructions);
  let matched = 0; for (const a of es) if (fs2.has(a)) matched++;
  const rate = es.size ? matched / es.size : 1;
  ok(name + ' fallback boundary match ' + (rate * 100).toFixed(1) + '%', rate >= 0.98, `${matched}/${es.size}`);
}
await fallbackBoundaryCheck('554889e5b82a0000005dc3488b0575340000c70001000000e8fbffffff', 64, 'x64 mixed');
await fallbackBoundaryCheck('31c068efbe0000e8fbffffff8b4508890424e8d0ffffffc9c3', 32, 'x86 mixed');

// --------------------------------------------------------------------------
// Reference cross-check helpers
function normText(t) {
  let s = (t || '').toLowerCase();
  // strip trailing comments / symbol notes, but NOT arm64's "#imm" (no space
  // after the hash): objdump uses "##" or " # " and "<sym>", ";" for comments.
  s = s.replace(/(\s+#\s|##|;|\s<).*$/, '');
  s = s.replace(/\bptr\b/g, '');                   // objdump and capstone both emit "ptr"; drop for safety
  s = s.replace(/\s+/g, ' ').trim();
  const sp = s.indexOf(' ');
  let mn = sp < 0 ? s : s.slice(0, sp);
  let ops = sp < 0 ? '' : s.slice(sp + 1);
  mn = mn.replace(/^(jmpq|jmp)$/, 'jmp').replace(/^retq$/, 'ret').replace(/^callq$/, 'call');
  ops = ops.replace(/#/g, '');
  ops = ops.replace(/\b0x[0-9a-f]+\b/g, (m) => { try { return BigInt(m).toString(); } catch { return m; } });
  ops = ops.replace(/(^|[\s,[(+*-])(\d+)\b/g, (m, p, d) => { try { return p + BigInt(d).toString(); } catch { return m; } });
  // SIB scale is printed either order (capstone "rdi*8", objdump "8*rdi"): put the register first
  ops = ops.replace(/(\d+)\*([a-z]\w*)/g, '$2*$1');
  ops = ops.replace(/\s+/g, '').replace(/\$/g, '');
  return { mn, ops, full: mn + ' ' + ops };
}
function compareByAddress(capInsns, refMap, name, minMnemonic = 0.97) {
  let common = 0, boundaryOnly = 0, mnMatch = 0, opMatch = 0;
  const mism = [];
  for (const i of capInsns) {
    if (i.mnemonic === '(bad)') continue;
    const ref = refMap.get(i.address);
    if (!ref) { boundaryOnly++; continue; }
    common++;
    const a = normText(line(i)); const b = normText(ref);
    if (a.mn === b.mn) mnMatch++; else if (mism.length < 15) mism.push(`0x${i.address.toString(16)} MNEMONIC cap[${a.mn}] ref[${b.mn}]  (${line(i)} | ${ref})`);
    if (a.mn === b.mn && a.ops === b.ops) opMatch++; else if (a.mn === b.mn && mism.length < 15) mism.push(`0x${i.address.toString(16)} OPERANDS cap[${a.ops}] ref[${b.ops}]  (${line(i)} | ${ref})`);
  }
  const mnRate = common ? mnMatch / common : 0;
  const opRate = common ? opMatch / common : 0;
  console.log(`  ${name}: ${common} instructions matched by address (${boundaryOnly} capstone addresses not an instruction start in reference)`);
  console.log(`  ${name}: mnemonic ${(mnRate * 100).toFixed(2)}%, mnemonic+operands ${(opRate * 100).toFixed(2)}%`);
  for (const m of mism) console.log('    MISMATCH ' + m);
  // "stray" = a capstone instruction start the reference did not list. A static
  // linear-sweep disassembler and a symbol-aware one (objdump/otool use PE pdata,
  // Mach-O stubs and symbols) legitimately resync differently around embedded
  // data, jump tables and literal pools, so a small stray fraction is expected
  // and is not a decode error; the real correctness signal is the mnemonic match
  // on the thousands of instructions both tools agree start at the same address.
  console.log(`  ${name}: ${(boundaryOnly / Math.max(1, common + boundaryOnly) * 100).toFixed(2)}% of capstone starts not listed by the reference (data / resync)`);
  ok(name + ' boundary alignment (gross desync guard)', common > 0 && boundaryOnly / Math.max(1, common) < 0.2, `${boundaryOnly} stray / ${common}`);
  ok(name + ' mnemonic match >= ' + (minMnemonic * 100) + '%', mnRate >= minMnemonic, (mnRate * 100).toFixed(2) + '%');
  return { common, mnRate, opRate };
}

// objdump (llvm) reference: VA -> instruction text
function objdumpRef(file, extra = []) {
  const out = execFileSync('objdump', ['-d', '--x86-asm-syntax=intel', ...extra, file], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const map = new Map();
  const re = /^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s)+)\s+(\S.*?)\s*$/;
  for (const ln of out.split('\n')) { const m = ln.match(re); if (m) map.set(parseInt(m[1], 16), m[3]); }
  return map;
}
// otool reference (arm64): VA -> instruction text
function otoolRef(file, arch) {
  const out = execFileSync('otool', ['-tvj', '-arch', arch, file], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const map = new Map();
  for (const ln of out.split('\n')) {
    const cols = ln.split('\t');
    if (cols.length >= 3 && /^[0-9a-f]{8,16}$/.test(cols[0].trim())) {
      map.set(parseInt(cols[0].trim(), 16), cols.slice(2).join(' ').trim());
    }
  }
  return map;
}

const hasObjdump = !!which('objdump');
const hasOtool = !!which('otool');

console.log('\n# cross-check vs objdump (x86 ELF)');
if (hasObjdump && exists(BIN + '/hello-linux')) {
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/hello-linux'));
  const bin = await disassembleBinary(bytes, { maxSectionBytes: 400000 });
  const ref = objdumpRef(BIN + '/hello-linux');
  const text = bin.sections.find((s) => /text/.test(s.name)) || bin.sections[0];
  compareByAddress(text.result.instructions.slice(0, 4000), ref, 'ELF .text x86-64');
} else { console.log('  SKIP (objdump or sample ELF missing)'); }

console.log('\n# cross-check vs objdump (x86 PE)');
if (hasObjdump && exists(BIN + '/sample.exe')) {
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/sample.exe'));
  const bin = await disassembleBinary(bytes);
  const ref = objdumpRef(BIN + '/sample.exe');
  const text = bin.sections.find((s) => /text/.test(s.name)) || bin.sections[0];
  compareByAddress(text.result.instructions, ref, 'PE .text x86-64');
} else { console.log('  SKIP (objdump or sample PE missing)'); }

console.log('\n# cross-check vs objdump (glew32.dll exports resolve)');
if (hasObjdump && exists(BIN + '/glew32.dll')) {
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/glew32.dll'));
  const bin = await disassembleBinary(bytes);
  ok('PE DLL symbols extracted', bin.symbolsUsed > 0, 'symbolsUsed=' + bin.symbolsUsed);
} else { console.log('  SKIP'); }

console.log('\n# cross-check vs otool (arm64 Mach-O)');
if (hasOtool && exists(BIN + '/ls-macho')) {
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/ls-macho'));
  const bin = await disassembleBinary(bytes, { sliceCpu: 'arm64' });
  if (bin.ok) {
    const ref = otoolRef(BIN + '/ls-macho', 'arm64e');
    const text = bin.sections.find((s) => /text/.test(s.name)) || bin.sections[0];
    compareByAddress(text.result.instructions.slice(0, 4000), ref, 'Mach-O __text arm64', 0.95);
  } else { console.log('  SKIP (slice parse failed: ' + bin.warnings + ')'); }
} else { console.log('  SKIP (otool or sample Mach-O missing)'); }

console.log('\n# cross-check vs objdump (x86_64 Mach-O slice)');
if (hasObjdump && exists(BIN + '/ls-macho')) {
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/ls-macho'));
  const bin = await disassembleBinary(bytes, { sliceCpu: 'x86_64' });
  const ref = objdumpRef(BIN + '/ls-macho', ['--arch=x86_64']);
  if (bin.ok && ref.size) {
    const text = bin.sections.find((s) => /text/.test(s.name)) || bin.sections[0];
    compareByAddress(text.result.instructions.slice(0, 4000), ref, 'Mach-O __text x86-64');
  } else { console.log('  SKIP (slice or ref empty)'); }
} else { console.log('  SKIP'); }

// --------------------------------------------------------------------------
console.log('\n# integration: arch selection and symbol resolution');
if (exists(BIN + '/sample.exe')) {
  const bin = await disassembleBinary(new Uint8Array(fs.readFileSync(BIN + '/sample.exe')));
  eq('PE arch picked', bin.arch, 'x86');
  ok('PE exec section disassembled', bin.sections.length > 0 && bin.sections[0].result.stats.count > 0);
  const resolved = bin.sections.some((s) => s.result.instructions.some((i) => i.comment && i.comment.includes('!')));
  ok('PE import call resolves to dll!func', resolved);
} else { console.log('  SKIP (sample.exe missing)'); }
if (exists(BIN + '/hello-linux')) {
  const bin = await disassembleBinary(new Uint8Array(fs.readFileSync(BIN + '/hello-linux')));
  eq('ELF arch picked', bin.arch, 'x86');
  ok('ELF symbols extracted', bin.symbolsUsed > 100, 'symbolsUsed=' + bin.symbolsUsed);
  const named = bin.sections.some((s) => s.result.instructions.some((i) => i.targetName));
  ok('ELF call target resolves to a symbol', named);
}

console.log('\n# benign corpus: ordinary compiler output yields no observations');
for (const [f, o] of [['sample.exe'], ['glew32.dll'], ['hello-linux'], ['ls-macho', { sliceCpu: 'x86_64' }], ['ls-macho', { sliceCpu: 'arm64' }]]) {
  if (!exists(BIN + '/' + f)) { console.log('  SKIP ' + f); continue; }
  const bin = await disassembleBinary(new Uint8Array(fs.readFileSync(BIN + '/' + f)), { ...(o || {}), maxSectionBytes: 1e8 });
  const all = bin.sections.flatMap((x) => x.result.findings || []);
  ok(f + (o ? ' ' + o.sliceCpu : '') + ': 0 observations', all.length === 0, all.slice(0, 3).map((x) => x.detail).join(' | '));
}

// --------------------------------------------------------------------------
console.log('\n# performance (1 MB .text)');
if (exists(BIN + '/hello-linux')) {
  const { parseELF } = await import(new URL('../binary/elfParser.js', DIR));
  const bytes = new Uint8Array(fs.readFileSync(BIN + '/hello-linux'));
  const elf = parseELF(bytes);
  const sec = (elf.sections || []).find((s) => s.name === '.text') || (elf.sections || []).find((s) => /EXEC/.test(s.flags || ''));
  const size = Math.min(sec.size, 1048576);
  const slice = bytes.subarray(sec.offset, sec.offset + size);
  const t0 = Date.now();
  const r = await disassemble(slice, { arch: 'x86', mode: '64', base: Number(sec.addr) });
  const ms = Date.now() - t0;
  const ips = r.instructions.length / (ms / 1000);
  console.log(`  disassembled ${r.stats.decodedBytes} bytes / ${r.instructions.length} insns in ${ms} ms (${Math.round(ips).toLocaleString()} insns/sec)`);
  ok('1 MB .text under 5 s', ms < 5000, ms + ' ms');
}

// --------------------------------------------------------------------------
// QA round 2: fixed-width alignment (M1), function starts (M2), minor items.
const QA = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view2/fx';
const FX2 = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/impl/disasm2/fx';
const readBin = (p) => new Uint8Array(fs.readFileSync(p));
const allStarts = (bin) => new Map(bin.sections.flatMap((s) => s.result.functionStarts).map((f) => [f.address, f]));
const allInsns = (bin) => bin.sections.flatMap((s) => s.result.instructions);
// objdump with every byte shown (-z), VA -> text
function objdumpAll(file, extra = []) {
  const out = execFileSync('objdump', ['-d', '-z', '--no-show-raw-insn', ...extra, file], { encoding: 'utf8', maxBuffer: 1 << 30 });
  const map = new Map();
  for (const ln of out.split('\n')) { const m = ln.match(/^\s*([0-9a-f]+):\s+(\S.*?)\s*$/); if (m) map.set(parseInt(m[1], 16), m[2]); }
  return map;
}
// spellings that differ only by alias between the engine and the reference
const ALIAS = { orr: 'mov', movz: 'mov', '<unknown>': '*', '.word': '*' };
const mnOf = (t) => { const m = normText(t).mn; return ALIAS[m] || m; };
function consecutiveRun(insns, ref, fromAddr, want) {
  const k0 = insns.findIndex((i) => i.address === fromAddr);
  let n = 0, boundary = 0, mnem = 0;
  for (let k = k0; k >= 0 && k < insns.length && n < want; k++, n++) {
    const i = insns[k], r = ref.get(i.address);
    if (r == null) { boundary++; continue; }
    const a = mnOf(line(i)), b = mnOf(r);
    if (a === b || a === '*' || b === '*') mnem++;
  }
  return { n, boundary, mnem };
}

console.log('\n# M1: fixed-width ISAs keep alignment after an undecodable word');
{
  // clang-assembled AArch64: f1, a literal pool (quad + 0xffffffff + zero words +
  // 0x0000beef), f2 at a 16-byte boundary, 0xdeadbeef + a zero word, f3 = udf #0 ...
  const POOL = 'fd7bbfa9a0000058c10000180000018bfd7bc1a8c0035fd68877665544332211ffffffff0000000000000000efbe0000fe0f14f800000094400000b4200080d2fe074cf800000014efbeadde00000000000000008246a2d2c0035fd6';
  const r = await disassemble(H(POOL), { arch: 'arm64', mode: 'arm', base: 0x1000 });
  ok('arm64 pool: every instruction 4-byte aligned and consecutive', r.instructions.every((i, k) => i.address === 0x1000 + 4 * k && i.size === 4), r.instructions.map((i) => i.address.toString(16)).join(','));
  const at = (a) => { const i = r.instructions.find((x) => x.address === a); return i ? line(i) : '(none)'; };
  eq('arm64 pool: undecodable word as .word', at(0x1020), '.word 0xffffffff');
  eq('arm64 pool: zero word is udf #0', at(0x1024), 'udf #0');
  eq('arm64 pool: 0x0000beef is udf #0xbeef', at(0x102c), 'udf #0xbeef');
  eq('arm64 pool: next function decodes at its address', at(0x1030), 'str x30, [sp, #-0xc0]!');
  eq('arm64 pool: 0xdeadbeef as .word', at(0x1048), '.word 0xdeadbeef');
  eq('arm64 pool: code after udf decodes', at(0x1054), 'mov x2, #0x12340000');
  ok('arm64 pool: .word counted as undecodable, udf as decoded', r.stats.badBytes === 12, 'badBytes=' + r.stats.badBytes);
  // Thumb steps 2 bytes (or 4 for a 32-bit encoding prefix); ARM steps 4
  const t = await disassemble(H('7047' + 'c947' + '7047'), { arch: 'arm', mode: 'thumb', base: 0 });
  ok('thumb: alignment kept after an undecodable unit', t.instructions.map((i) => i.address + ' ' + line(i)).join('|') === '0 bx lr|2 .short 0x47c9|4 bx lr', t.instructions.map((i) => i.address + ' ' + line(i)).join(' | '));
  const a32 = await disassemble(H('1eff2fe1' + 'ffffffff' + '1eff2fe1'), { arch: 'arm', mode: 'arm', base: 0 });
  ok('arm: alignment kept after an undecodable word', a32.instructions.map((i) => i.address).join(',') === '0,4,8' && line(a32.instructions[2]) === 'bx lr', a32.instructions.map((i) => i.address + ' ' + line(i)).join(' | '));
  // x86 still steps one byte per undecodable byte
  const x = await disassemble(H('c306c3'), { arch: 'x86', mode: '64', base: 0 });
  eq('x86: undecodable byte stays a 1-byte (bad)', x.instructions.map((i) => i.size).join(','), '1,1,1');
}
if (hasObjdump && exists(QA + '/elf/go-arm64-stripped')) {
  const f = QA + '/elf/go-arm64-stripped';
  const bin = await disassembleBinary(readBin(f), { maxSectionBytes: 1e9 });
  const ins = allInsns(bin);
  const ref = objdumpAll(f);
  const at = (a) => { const i = ins.find((x) => x.address === a); return i ? line(i) : '(none)'; };
  eq('go-arm64-stripped 0x8a75c', at(0x8a75c), 'udf #0');
  eq('go-arm64-stripped 0x8a760', at(0x8a760), 'b #0x87cc0');
  eq('go-arm64-stripped 0x8a770', at(0x8a770), 'str x30, [sp, #-0xc0]!');
  ok('go-arm64-stripped: no unaligned instruction anywhere', ins.every((i) => i.address % 4 === 0));
  const entry = ins.find((i) => i.address === bin.entry);
  ok('go-arm64-stripped: entry point decodes (b)', !!entry && entry.mnemonic === 'b', entry ? line(entry) : 'missing');
  let missing = 0; const have = new Set(ins.map((i) => i.address));
  for (const s of bin.sections) for (const a of ref.keys()) if (a >= s.va && a < s.va + s.size && !have.has(a)) missing++;
  eq('go-arm64-stripped: reference addresses missing from the listing', missing, 0);
  const run = consecutiveRun(ins, ref, 0x8a5c0, 2000);
  console.log(`  go-arm64-stripped: ${run.n} consecutive from 0x8a5c0: ${run.boundary} boundary diffs, ${run.mnem} mnemonic matches`);
  ok('go-arm64-stripped: 2000 consecutive instructions, same boundaries', run.n === 2000 && run.boundary === 0);
  ok('go-arm64-stripped: 2000 consecutive instructions, mnemonics >= 99.5%', run.mnem / run.n >= 0.995, run.mnem + '/' + run.n);
} else console.log('  SKIP (objdump or go-arm64-stripped missing)');
if (hasObjdump && exists(QA + '/macho/sys-ls')) {
  const f = QA + '/macho/sys-ls';
  const bin = await disassembleBinary(readBin(f), { sliceCpu: 'arm64', maxSectionBytes: 1e9 });
  const text = bin.sections.find((s) => /__text/.test(s.name));
  const ref = objdumpAll(f, ['--arch=arm64e']);
  const run = consecutiveRun(text.result.instructions, ref, text.va, 3000);
  console.log(`  sys-ls arm64e __text: ${run.n} consecutive: ${run.boundary} boundary diffs, ${run.mnem} mnemonic matches`);
  ok('arm64e Mach-O: whole __text, same boundaries as the reference', run.n >= 500 && run.boundary === 0, JSON.stringify(run));
  ok('arm64e Mach-O: mnemonics >= 99%', run.mnem / run.n >= 0.99, run.mnem + '/' + run.n);
} else console.log('  SKIP (objdump or sys-ls missing)');

console.log('\n# M2: function starts with their source; padding is never a start');
{
  // ret; 9-byte nop + int3 padding to 0x1010; function at 0x1010; int3 padding; entry at 0x1020
  const hex = 'c3' + '660f1f840000000000' + 'cc'.repeat(6) + '554889e5e8000000005dc3' + 'cc'.repeat(5) + '31c0c3';
  const r = await disassemble(H(hex), { arch: 'x86', mode: '64', base: 0x1000, entry: 0x1020, functions: [{ address: 0x1000, source: 'section' }] });
  const fs2 = new Map(r.functionStarts.map((f) => [f.address, f]));
  ok('padding after ret is skipped: next function at 0x1010', fs2.has(0x1010) && !fs2.has(0x1001) && !fs2.has(0x100a), [...fs2.keys()].map((a) => a.toString(16)).join(','));
  eq('entry point labelled as such', fs2.get(0x1020) && fs2.get(0x1020).source, 'entry');
  eq('entry point reason text', fs2.get(0x1020) && fs2.get(0x1020).reason, 'entry point');
  eq('section start is a function start', fs2.get(0x1000) && fs2.get(0x1000).source, 'section');
  ok('every start carries a source and a reason', r.functionStarts.every((f) => f.source && f.reason));
  // second exit path: code after ret that an earlier branch reaches is not a new function
  const r2 = await disassemble(H('85c07401c3' + '31c0c3'), { arch: 'x86', mode: '64', base: 0, entry: 0 });
  ok('label after ret reached by an earlier branch is not a function', !r2.functionStarts.some((f) => f.address === 5), JSON.stringify(r2.functionStarts));
  // a known start is a forced boundary: data before it never shifts the decode
  const r3 = await disassemble(H('b8' + '554889e5c3'), { arch: 'x86', mode: '64', base: 0x2000, functions: [{ address: 0x2001, source: 'symbol', name: 'f' }] });
  ok('known start resynchronises the sweep', r3.instructions.some((i) => i.address === 0x2001 && line(i) === 'push rbp'), r3.instructions.map((i) => i.address.toString(16) + ' ' + line(i)).join(' | '));
  // "mov edi, edi" is a hot-patch prologue, not padding
  const r4 = await disassemble(H('c3' + '8bff' + '558bec5dc3'), { arch: 'x86', mode: '32', base: 0x401000, entry: 0x401000 });
  ok('mov edi, edi starts the function (not skipped as padding)', r4.functionStarts.some((f) => f.address === 0x401001), JSON.stringify(r4.functionStarts));
}
function refPdata(file) {
  const ib = parseInt((execFileSync('objdump', ['-p', file], { encoding: 'utf8' }).match(/ImageBase\s+([0-9a-f]+)/i) || [0, '0'])[1], 16);
  return [...execFileSync('objdump', ['-u', file], { encoding: 'utf8', maxBuffer: 1 << 28 }).matchAll(/Start Address: 0x([0-9a-f]+)/g)].map((m) => ib + parseInt(m[1], 16));
}
function refCoffFuncs(file) {
  const t = execFileSync('objdump', ['-t', file], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const text = parseInt((execFileSync('objdump', ['-h', file], { encoding: 'utf8' }).match(/\.text\s+[0-9a-f]+\s+([0-9a-f]+)/) || [0, '0'])[1], 16);
  return [...t.matchAll(/\(sec\s+1\)\(fl 0x00\)\(ty\s+20\)\(scl\s+[23]\) \(nx \d\) 0x([0-9a-f]+) (\S+)/g)].map((m) => [text + parseInt(m[1], 16), m[2]]);
}
const onPadding = (bin) => { const ins = new Map(allInsns(bin).map((i) => [i.address, i])); return [...allStarts(bin).values()].filter((f) => /call|after/.test(f.source) && ins.get(f.address) && /^(nop|int3)/.test(ins.get(f.address).mnemonic)); };
if (hasObjdump && exists(QA + '/pe/hello64-stripped.exe') && exists(QA + '/pe/hello64.exe')) {
  const bin = await disassembleBinary(readBin(QA + '/pe/hello64-stripped.exe'));
  const st = allStarts(bin);
  eq('hello64-stripped: entry 0x140001400 listed as entry point', st.get(0x140001400) && st.get(0x140001400).source, 'entry');
  ok('hello64-stripped: 0x140001000 and 0x140001420 listed', st.has(0x140001000) && st.has(0x140001420));
  ok('hello64-stripped: no start on padding (0x1400013fd, 0x14000141d, 0x140001434, 0x140001001)', ![0x1400013fd, 0x14000141d, 0x140001434, 0x140001001].some((a) => st.has(a)));
  const pd = refPdata(QA + '/pe/hello64-stripped.exe');
  const pdHit = pd.filter((a) => st.has(a)).length;
  const coff = refCoffFuncs(QA + '/pe/hello64.exe');
  const coffHit = coff.filter(([a]) => st.has(a)).length;
  console.log(`  hello64-stripped: ${st.size} starts; .pdata ${pdHit}/${pd.length}; unstripped twin's COFF functions ${coffHit}/${coff.length}`);
  eq('hello64-stripped: every .pdata start listed', pdHit, pd.length);
  eq('hello64-stripped: every COFF function of the unstripped twin listed', coffHit, coff.length);
  eq('hello64-stripped: no heuristic start on padding', onPadding(bin).length, 0);
  const named = allInsns(bin).find((i) => i.isCall && /\.dll!/.test(i.targetName || ''));
  ok('PE import thunk: a call to the thunk carries the import name', !!named, named ? line(named) + ' -> ' + named.targetName : 'none');
  const sym = await disassembleBinary(readBin(QA + '/pe/hello64.exe'));
  const ss = allStarts(sym);
  const main = [...ss.values()].find((f) => f.name === 'main');
  ok('hello64.exe: COFF symbol table used (main named, source symbol)', !!main && main.source === 'symbol', main ? JSON.stringify(main) : 'no main');
  eq('hello64.exe: every COFF function listed', coff.filter(([a]) => ss.has(a)).length, coff.length);
} else console.log('  SKIP (hello64 fixtures missing)');
if (exists(QA + '/pe/hello32.exe')) {
  const bin = await disassembleBinary(readBin(QA + '/pe/hello32.exe'));
  const st = allStarts(bin);
  ok('hello32: no start on the nop at 0x401408', !st.has(0x401408));
  eq('hello32: entry labelled', st.get(bin.entry) && st.get(bin.entry).source, 'entry');
  if (hasObjdump && exists(FX2 + '/h32sym.exe')) {
    const coff = refCoffFuncs(FX2 + '/h32sym.exe');
    const hit = coff.filter(([a]) => st.has(a)).length;
    console.log(`  hello32 (stripped, no unwind table): ${st.size} starts; unstripped twin's COFF functions ${hit}/${coff.length}`);
    ok('hello32: >= 95% of the unstripped twin\'s functions found', hit / coff.length >= 0.95, hit + '/' + coff.length);
  }
  eq('hello32: no heuristic start on padding', onPadding(bin).length, 0);
}
if (exists(QA + '/pe/drv.sys')) {
  const bin = await disassembleBinary(readBin(QA + '/pe/drv.sys'));
  const st = allStarts(bin);
  ok('drv.sys: no start at 0x140001018; entry listed', !st.has(0x140001018) && st.get(bin.entry) && st.get(bin.entry).source === 'entry', [...st.values()].map((f) => f.address.toString(16) + ' ' + f.source).join(', '));
}
if (hasObjdump && exists(QA + '/macho/sys-ls')) {
  const bin = await disassembleBinary(readBin(QA + '/macho/sys-ls'), { sliceCpu: 'arm64' });
  const st = allStarts(bin);
  const ref = [...execFileSync('objdump', ['--macho', '--function-starts', '--arch=arm64e', QA + '/macho/sys-ls'], { encoding: 'utf8' }).matchAll(/^([0-9a-f]{8,16})\b/gm)].map((m) => parseInt(m[1], 16));
  const hit = ref.filter((a) => st.has(a)).length;
  console.log(`  sys-ls arm64e: LC_FUNCTION_STARTS ${hit}/${ref.length}, ${st.size} starts in all`);
  eq('Mach-O: every LC_FUNCTION_STARTS entry listed', hit, ref.length);
  ok('Mach-O: no after-return guesses when LC_FUNCTION_STARTS is present', ![...st.values()].some((f) => /after/.test(f.source)));
}
if (hasObjdump && exists(QA + '/elf/go-x64')) {
  const f = QA + '/elf/go-x64';
  const bin = await disassembleBinary(readBin(f), { maxSectionBytes: 1e9 });
  const st = allStarts(bin);
  const ref = execFileSync('objdump', ['-t', f], { encoding: 'utf8', maxBuffer: 1 << 28 }).split('\n').map((l) => l.match(/^([0-9a-f]+)\s(.{7})\s(\S+)\s/)).filter((m) => m && m[2].includes('F') && /text/.test(m[3])).map((m) => parseInt(m[1], 16));
  const hit = ref.filter((a) => st.has(a)).length;
  console.log(`  go-x64 ELF: symtab functions ${hit}/${ref.length}, ${st.size} starts`);
  eq('ELF: every symtab function listed', hit, ref.length);
}
if (exists(QA + '/elf/go-arm64-stripped')) {
  const bin = await disassembleBinary(readBin(QA + '/elf/go-arm64-stripped'), { maxSectionBytes: 1e9 });
  const st = allStarts(bin);
  const main = [...st.values()].find((f) => f.name === 'main.main');
  ok('stripped Go ELF: function table names main.main', !!main && main.source === 'pclntab', main ? JSON.stringify(main) : 'none');
  ok('stripped Go ELF: >= 1900 named starts, no guesses', [...st.values()].filter((f) => f.source === 'pclntab').length >= 1900 && ![...st.values()].some((f) => /after/.test(f.source)));
}

console.log('\n# minor: stubs, PLT, header, separators, padding observations');
if (exists(QA + '/macho/hello-thin')) {
  const bin = await disassembleBinary(readBin(QA + '/macho/hello-thin'));
  const bl = allInsns(bin).find((i) => i.address === 0x100003f8c);
  eq('Mach-O __stubs: bl to the stub is named', bl && bl.targetName, '_puts');
  const st = allStarts(bin).get(0x100003f9c);
  ok('Mach-O __stubs: stub is a function start named _puts', !!st && st.name === '_puts' && st.source === 'stub', JSON.stringify(st));
  eq('arm64 header has no duplicated mode label', bin.modeLabel, '');
}
if (exists(QA + '/macho/sys-ls')) {
  const bin = await disassembleBinary(readBin(QA + '/macho/sys-ls'), { sliceCpu: 'arm64' });
  eq('arm64e slice labelled arm64e (format)', bin.format, 'macho-fat (arm64e)');
  eq('arm64e slice labelled arm64e (mode)', bin.modeLabel, 'arm64e');
  ok('__auth_stubs resolved through the indirect symbol table', [...allStarts(bin).values()].some((f) => f.source === 'stub' && f.name === '_abort'));
  const x = await disassembleBinary(readBin(QA + '/macho/sys-ls'), { sliceCpu: 'x86_64' });
  ok('x86_64 __stubs resolved', [...allStarts(x).values()].some((f) => f.source === 'stub' && f.name === '_abort'));
}
if (exists(FX2 + '/cx64-dyn-strip')) {
  const bin = await disassembleBinary(readBin(FX2 + '/cx64-dyn-strip'));
  const st = [...allStarts(bin).values()];
  ok('ELF PLT entries named name@plt', st.some((f) => f.name === 'printf@plt' && f.source === 'stub'), st.filter((f) => f.source === 'stub').map((f) => f.name).join(','));
  ok('ELF: call through the PLT carries the name', allInsns(bin).some((i) => i.isCall && i.targetName === 'abort@plt'));
}
if (exists(FX2 + '/carm64-dyn-strip')) {
  const bin = await disassembleBinary(readBin(FX2 + '/carm64-dyn-strip'));
  ok('AArch64 ELF PLT entries named', [...allStarts(bin).values()].some((f) => f.name === 'printf@plt'));
}
{
  const r = await disassemble(H('200080d2c0035fd6'), { arch: 'arm64', mode: 'arm', base: 0 });
  eq('arm64 stats.mode label is empty (architecture label already says AArch64)', r.stats.mode, '');
  const e = await disassemble(H('200080d2c0035fd6'), { arch: 'arm64', mode: 'arm64e', base: 0 });
  eq('arm64e mode label', e.stats.mode, 'arm64e');
}
if (exists(QA + '/elf/go-x64')) {
  const { disasmReport } = await import(new URL('report.js', DIR));
  const rep = await disasmReport(fs.readFileSync(QA + '/elf/go-x64').toString('base64'), 'x86', '64', '', 'intel');
  ok('report: function label and jump-target name are never glued together', !/_rt0_amd64_linux_rt0_amd64/.test(rep));
  ok('report: entry function has its own label line', /\n_rt0_amd64_linux:   ; function start - entry point\n/.test(rep));
  ok('report: tail jump names its target with a separator', /jmp 0x47d360   ; -> _rt0_amd64\b/.test(rep), (rep.match(/.*jmp 0x47d360.*/) || [''])[0]);
}
{
  // ret, 40 bytes of 0x90 up to a function start that is not 16-aligned: padding, no observation
  const pad = await disassemble(H('554889e55dc3' + '90'.repeat(40) + '55c3'), { arch: 'x86', mode: '64', base: 0x1000, entry: 0x1000, functions: [{ address: 0x102e, source: 'symbol' }] });
  eq('NOP padding between functions is not an observation', kinds(pad).join(','), '');
  // the same 40-byte run inside a reached function body stays an observation
  const body = await disassemble(H('554889e5' + '90'.repeat(40) + '5dc3'), { arch: 'x86', mode: '64', base: 0x1000, entry: 0x1000 });
  ok('NOP run inside a function body is still an observation', body.findings.some((f) => /^nop_/.test(f.kind)), JSON.stringify(body.findings));
  // and a run at an entry point stays one too
  const atEntry = await disassemble(H('90'.repeat(40) + '31c0c3'), { arch: 'x86', mode: '64', base: 0, entry: 0 });
  ok('NOP run at an entry point is still an observation', atEntry.findings.some((f) => f.kind === 'nop_sled'), JSON.stringify(atEntry.findings));
}
{
  // user-visible text uses plain hyphens only
  const { SOURCE_LABELS } = await import(new URL('sources.js', DIR));
  ok('source labels: ASCII only', Object.values(SOURCE_LABELS).every((s) => /^[\x20-\x7e]+$/.test(s)));
}

// --------------------------------------------------------------------------
// QA round 3: windowed listing (File Analyzer worker core), chunk independence,
// function ranges, entry label, strings / xrefs / demangling, memory.
const QA3 = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view3/fx/ben';
const DZ = await import(new URL('../src/components/binary/lib/disasmCore.js', import.meta.url));
const DEC = await import(new URL('decode.js', DIR));
const { getEngine, resolveSelection } = await import(new URL('engine.js', DIR));
const { imageContext } = await import(new URL('integration.js', DIR));
const allRows = (L) => DZ.rows(L, 0, L.n);

console.log('\n# MJ1: the listing does not depend on chunking');
{
  const eng = await getEngine();
  for (const f of [QA3 + '/rsget.exe', QA3 + '/goget-elf', QA + '/elf/go-arm64-stripped']) {
    if (!exists(f)) { console.log('  SKIP ' + f); continue; }
    const bytes = readBin(f);
    const ctx = imageContext(bytes);
    const sel = resolveSelection(eng.table, ctx.archSel.arch, ctx.archSel.mode);
    const bounds = [ctx.entry, ...ctx.seeds, ...ctx.functions.map((x) => x.address)].filter((x) => x != null);
    const roots = [ctx.entry, ...ctx.seeds, ...ctx.functions.filter((x) => x.source !== 'section').map((x) => x.address)].filter((x) => x != null);
    const sig = (w) => ctx.execs.map((sec) => { const ix = DEC.buildIndex(eng, sel, sec.bytes, sec.va, { bounds, roots, window: w }); let h = 0; for (let i = 0; i < ix.n; i++) h = (h * 31 + ix.addr[i] + ix.size[i] * 7) % 2147483647; return ix.n + ':' + h; }).join(',');
    const ref = sig(8192);
    ok(f.split('/').pop() + ': identical index for engine windows 64 B, 512 B, 4 KB, 8 KB', [64, 512, 4096].every((w) => sig(w) === ref), ref);
  }
  if (exists(QA3 + '/rsget.exe')) {
    const r = await DZ.buildListing(readBin(QA3 + '/rsget.exe'));
    const L = r.listing;
    const i = L.find(0x140040ffe);
    const row = DZ.rows(L, i, i + 2);
    eq('rsget 0x140040ffe (old 256 KB chunk boundary) decodes whole', row[0].a.toString(16) + ' ' + row[0].m + ' ' + row[0].o, '140040ffe mov rax, qword ptr [rax + 0x118]');
    eq('rsget next instruction follows it', row[1].a.toString(16), '140041005');
    // rows fetched in different block sizes give the same listing
    const sigRows = (bs) => { const a = []; for (let k = 0; k < Math.min(L.n, 30000); k += bs) for (const x of DZ.rows(L, k, Math.min(L.n, 30000, k + bs))) a.push(x.a + x.m + x.o); return a.join('|'); };
    const s400 = sigRows(400);
    ok('rsget: rows identical for view blocks of 17, 256, 400 and 4096', s400 === sigRows(17) && s400 === sigRows(256) && s400 === sigRows(4096));
    // and identical to the text report path (whole sections, library)
    const lib = await disassembleBinary(readBin(QA3 + '/rsget.exe'), { maxSectionBytes: 1e9 });
    const la = lib.sections.flatMap((x) => x.result.instructions.map((y) => y.address));
    ok('rsget: worker listing == library listing (all ' + L.n + ' addresses)', la.length === L.n && la.every((a, k) => a === L.addr[k]), la.length + ' vs ' + L.n);
    if (hasObjdump) {
      const od = objdumpAll(QA3 + '/rsget.exe');
      let miss = 0;
      for (let k = 0; k < L.n; k++) if (!od.has(L.addr[k])) miss++;
      eq('rsget: every listed address is an objdump instruction start', miss, 0);
    }
  }
  if (exists(QA3 + '/goget-elf')) {
    const r = await DZ.buildListing(readBin(QA3 + '/goget-elf'));
    const L = r.listing;
    for (const [a, t] of [[0x440ffd, 'mov rcx, qword ptr [rsp + 0x48]'], [0x4c0ffb, null], [0x640fef, null], [0x680ff0, null]]) {
      const i = L.find(a);
      ok('goget-elf 0x' + a.toString(16) + ' is an instruction start' + (t ? ' (' + t + ')' : ''), i >= 0 && L.addr[i] === a && (!t || (DZ.rows(L, i, i + 1)[0].m + ' ' + DZ.rows(L, i, i + 1)[0].o) === t));
    }
  }
}

console.log('\n# MJ2: no guessed start inside a known function');
if (exists(QA3 + '/rsget.exe')) {
  const r = await DZ.buildListing(readBin(QA3 + '/rsget.exe'));
  const fns = r.summary.functions;
  const guessed = fns.filter((f) => /after/.test(f.source || ''));
  eq('rsget: 0 after-return guesses (COFF symbols + .pdata)', guessed.length, 0);
  if (hasObjdump) {
    const t = execFileSync('objdump', ['-t', QA3 + '/rsget.exe'], { encoding: 'utf8', maxBuffer: 1 << 28 });
    const text = parseInt((execFileSync('objdump', ['-h', QA3 + '/rsget.exe'], { encoding: 'utf8' }).match(/\.text\s+[0-9a-f]+\s+([0-9a-f]+)/) || [0, '0'])[1], 16);
    const syms = new Set([...t.matchAll(/\(sec\s+1\)\(fl 0x00\)\(ty\s+(?:20|0)\)\(scl\s+(?:2|3)\) \(nx \d\) 0x([0-9a-f]+) ([^.\s]\S*)/g)].map((m) => text + parseInt(m[1], 16)));
    const addrs = new Set(fns.map((f) => f.address));
    const extra = [...addrs].filter((a) => !syms.has(a) && a !== r.summary.entry);
    console.log(`  rsget: ${fns.length} function starts, ${syms.size} COFF function symbols in .text, ${extra.length} starts without a symbol`);
    eq('rsget: every function start is a COFF symbol', extra.length, 0);
  }
}

console.log('\n# MJ3: entry point labelled and first');
for (const f of [QA + '/pe/hello64-stripped.exe', QA3 + '/rle-elf-x64-static', QA3 + '/sys-ls-arm64e', QA + '/pe/fwdlib.dll']) {
  if (!exists(f)) continue;
  const r = await DZ.buildListing(readBin(f));
  const e = r.summary.functions.find((x) => x.entry);
  ok(f.split('/').pop() + ': entry flagged in the function list and the listing opens on it', !!e && r.summary.entryIndex === e.index && e.address === r.summary.entry, e ? JSON.stringify({ a: e.address, name: e.name }) : 'none');
}

console.log('\n# MJ4: strings, cross-references, demangling, UTF-8 names');
if (exists(QA + '/pe/hello64.exe')) {
  const r = await DZ.buildListing(readBin(QA + '/pe/hello64.exe'));
  const L = r.listing;
  const main = r.summary.functions.find((x) => x.name === 'main');
  const rr = DZ.rows(L, main.index, main.index + 6);
  const lea = rr.find((x) => x.m === 'lea');
  eq('hello64 main: lea shows the referenced string', lea && lea.c, '"hello, world"');
  const s = DZ.search(L, 'hello', 0, false);
  eq('search "hello" finds the string reference', s.i, lea && lea.i);
  eq('main is called from 1 place', main.calls, 1);
  const x = DZ.callers(L, { op: 'xref', address: main.address });
  ok('xref of main lists its caller with the calling function', x.calls.length === 1 && x.calls[0].fn === '__tmainCRTStartup', JSON.stringify(x.calls));
  const d = DZ.callers(L, { op: 'xref', address: lea.d });
  ok('data xref: the string is referenced from main', d.data.some((y) => y.i === lea.i), JSON.stringify(d.data));
  const puts = rr.find((y) => y.f & 1 && /puts/.test(y.imp));
  ok('call through a thunk names the import', !!puts, JSON.stringify(rr.map((y) => y.imp)));
}
if (exists(QA3 + '/rsget.exe')) {
  const r = await DZ.buildListing(readBin(QA3 + '/rsget.exe'));
  const f = r.summary.functions.find((x) => /^_ZN3std9panicking9take_hook/.test(x.name));
  eq('Rust name demangled (hash dropped), raw name kept', f && f.display, 'std::panicking::take_hook');
}
{
  const { demangle } = await import(new URL('../src/lib/binary/demangle.js', import.meta.url));
  eq('MSVC: free function', demangle('?bar@ns@@YAXPEBDH@Z'), 'ns::bar(char const *, int)');
  eq('MSVC: constructor', demangle('??0Widget@app@@QEAA@XZ'), 'app::Widget::Widget()');
  eq('MSVC: template argument', demangle('?run@@YAXAEAV?$vector@HV?$allocator@H@std@@@std@@@Z'), 'run(std::vector<int,std::allocator<int>> &)');
  eq('Itanium still demangled', demangle('_ZNSt6vectorIiSaIiEE9push_backERKi'), 'std::vector<int, std::allocator<int> >::push_back(int const&)');
}
if (exists(QA3 + '/goget.exe')) {
  const r = await DZ.buildListing(readBin(QA3 + '/goget.exe'));
  const names = r.summary.functions.map((x) => x.name);
  ok('Go names decoded as UTF-8 (middle dot, no mojibake)', names.some((n) => n.includes('\u00b7')) && !names.some((n) => n.includes('\u00c2\u00b7')));
}

console.log('\n# MJ5: compact listing on a 40 MB binary');
{
  const big = '/Users/krystian/go/bin/gopls';
  if (exists(big)) {
    const g = globalThis.gc;
    if (g) g();
    const mem0 = process.memoryUsage();
    const t0 = Date.now();
    const r = await DZ.buildListing(readBin(big));
    const ms = Date.now() - t0;
    if (g) g();
    const mem1 = process.memoryUsage();
    const added = Math.round(((mem1.heapUsed + mem1.arrayBuffers) - (mem0.heapUsed + mem0.arrayBuffers)) / 1e6);
    console.log(`  gopls: ${r.summary.total} instructions, ${r.summary.functions.length} functions, listing in ${ms} ms, ${added} MB retained${g ? '' : ' (run with --expose-gc for an exact figure)'}`);
    // timing in a fresh process (this one carries the heap of every earlier test)
    const child = execFileSync(process.execPath, ['--input-type=module', '-e', `const m = await import(${JSON.stringify(new URL('../src/components/binary/lib/disasmCore.js', import.meta.url).href)}); const fs = await import('node:fs'); const b = new Uint8Array(fs.readFileSync(${JSON.stringify(big)})); const t = Date.now(); await m.buildListing(b); console.log(Date.now() - t);`], { encoding: 'utf8', maxBuffer: 1 << 20 });
    const freshMs = Number(child.trim().split('\n').pop());
    console.log(`  gopls: listing in a fresh process: ${freshMs} ms`);
    ok('gopls: listing built in under 3 s', freshMs < 3000, freshMs + ' ms');
    ok('gopls: retained memory under 300 MB', added < 300, added + ' MB');
    const t1 = Date.now();
    for (let k = 0; k < 20; k++) { const i = Math.floor(Math.random() * (r.summary.total - 400)); DZ.rows(r.listing, i, i + 400); }
    ok('gopls: 20 random 400-row windows decode in under 1 s', Date.now() - t1 < 1000, (Date.now() - t1) + ' ms');
  } else console.log('  SKIP (gopls not present)');
}

console.log('\n# minors: R2R machine, AArch64 alias, default slice');
if (exists(QA + '/pe/net-r2r.dll')) {
  const r = await DZ.buildListing(readBin(QA + '/pe/net-r2r.dll'));
  ok('ReadyToRun PE with machine 0xec20 disassembles as ARM64', r.summary.ok && r.summary.arch === 'arm64', JSON.stringify(r.summary.error || r.summary.arch));
}
{
  const { archFromPE } = await import(new URL('integration.js', DIR));
  eq('R2R Linux x64 (0x8664 ^ 0x7b79)', archFromPE({ machine: 0x8664 ^ 0x7b79 }).mode, '64');
  // orr x4, xzr, #0xaaaaaaaaaaaaaaaa -> mov ; orr x4, xzr, #0x400 stays orr (movz can build it)
  const r = await disassemble(H('e4f301b2' + 'e4037fb2'), { arch: 'arm64', mode: 'arm', base: 0 });
  eq('arm64: orr with zr and a bitmask immediate prints as mov', line(r.instructions[0]), 'mov x4, #0xaaaaaaaaaaaaaaaa');
  ok('arm64: orr with an immediate movz can build stays orr', r.instructions[1].mnemonic === 'orr', line(r.instructions[1]));
}
if (exists(QA3 + '/rle-macho-fat')) {
  const bin = await disassembleBinary(readBin(QA3 + '/rle-macho-fat'));
  ok('fat Mach-O defaults to the arm64 slice', bin.arch === 'arm64', bin.format);
}

// --------------------------------------------------------------------------
// QA round 4: MSVC demangling, string annotations, rail names, search
// pre-filter, stringReferences().
console.log('\n# R4.1 MSVC demangling');
{
  const { demangle } = await import(new URL('../src/lib/binary/demangle.js', import.meta.url));
  eq('MSVC conversion operator takes its name from the return type', demangle('??BBase@@QEBA_NXZ'), 'Base::operator bool()');
  eq('MSVC function-pointer parameter', demangle('?id_0@g0@@YAHHP6AHAEBH@Z@Z'), 'g0::id_0(int, int (*)(int const &))');
  eq('MSVC by-value class return (?A)', demangle('?first@?$Pair@US@in@ns@@H@@QEBA?AUS@in@ns@@XZ'), 'Pair<ns::in::S,int>::first()');
  eq('MSVC string literal', demangle('??_C@_01FJMABOPO@x?$AA@'), 'string literal "x"');
  eq('MSVC undecodable signature: qualified name with (...)', demangle('?f@@YAH$$Z@Z'), 'f(...)');
  const UND = '/opt/homebrew/opt/llvm@19/bin/llvm-undname';
  const NAMES = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/impl/disasm2/msvc/all.txt';
  if (exists(UND) && exists(NAMES)) {
    const norm = (t) => t.replace(/\s+/g, ' ').replace(/ ?([,<>()*&]) ?/g, '$1').trim();
    const names = fs.readFileSync(NAMES, 'utf8').split('\n').filter(Boolean);
    let exact = 0, raw = 0; const wrong = [];
    for (const n of names) {
      const ref = execFileSync(UND, [n], { encoding: 'utf8' }).split('\n')[1].trim();
      const got = demangle(n);
      if (got == null) { raw++; continue; }
      const r = norm(ref.replace(/\b(public|private|protected): /g, '').replace(/\b(virtual|static) /g, '').replace(/\b(struct|class|union|enum) /g, '').replace(/__cdecl /g, '').replace(/\(void\)/g, '()').replace(/ const$/, '').replace(/^"/, 'string literal "').replace(/^L"/, 'string literal L"'));
      const g = norm(got);
      if (r === g || r.endsWith(g) || r.includes(g + ')') || (got.endsWith('(...)') && r.includes(norm(got.slice(0, -5))))) exact++; else wrong.push(n + ' => ' + got + ' | ' + ref);
    }
    console.log(`  MSVC vs llvm-undname: ${names.length} names, ${exact} matching, ${raw} left raw, ${wrong.length} wrong`);
    eq('MSVC: no wrong demangling against llvm-undname', wrong.length, 0);
    ok('MSVC: >= 98% demangled', exact / names.length >= 0.98, exact + '/' + names.length);
  } else console.log('  SKIP llvm-undname cross-check');
}

console.log('\n# R4.2 string annotations: adr, UTF-8, UTF-16, UTF-32');
for (const [f, want] of [[QA3 + '/wide-macho', ['"plain-ascii-literal"', '"café utf8 text\\n"', '"wide-hello %d\\n"']], [QA3 + '/wide.exe', ['"café utf8 text\\n"', '"wide-hello %d\\n"']], [QA3 + '/wide-elf-arm64', ['"café utf8 text\\n"', '"plain-ascii-literal"']]]) {
  if (!exists(f)) { console.log('  SKIP ' + f); continue; }
  const r = await DZ.buildListing(readBin(f));
  const cs = new Set(DZ.rows(r.listing, 0, r.listing.n).map((x) => x.c));
  ok(f.split('/').pop() + ': ' + want.join(', ') + ' annotated', want.every((w) => cs.has(w)), [...cs].filter((x) => /^"/.test(x)).slice(0, 8).join(' | '));
}

console.log('\n# R4.3 rail names: middle ellipsis keeps the last component');
{
  const { midEllipsis } = await import(new URL('names.js', DIR));
  eq('Rust path', midEllipsis('std::sys::net::connection::socket::each_addr (.1035066534)', 30), 'std::sys::net::con\u2026::each_addr');
  eq('Go path', midEllipsis('net/http.(*Server).Serve', 16), 'net/http.\u2026.Serve');
  eq('short names untouched', midEllipsis('main', 20), 'main');
  ok('never longer than the limit', ['a::b::c::d::e::f::g::hhhhhhhhhhhhhhhhhhhhhhhh', 'x'.repeat(200)].every((t) => midEllipsis(t, 24).length <= 24));
}

console.log('\n# R4.4 search pre-filter');
if (exists(QA + '/pe/hello64.exe')) {
  const r = await DZ.buildListing(readBin(QA + '/pe/hello64.exe'));
  const miss = DZ.search(r.listing, 'zzqx_not_here', 0, false);
  ok('missing token answered without decoding (pre-filter)', miss.i === -1 && miss.done && miss.prefiltered, JSON.stringify(miss));
  const hit = DZ.search(r.listing, 'hello, world', 0, false);
  ok('string found through the pre-filter', hit.i >= 0 && hit.prefiltered && DZ.rows(r.listing, hit.i, hit.i + 1)[0].c === '"hello, world"', JSON.stringify(hit));
  const txt = DZ.search(r.listing, 'xor eax', 0, false);
  ok('instruction text still found by decoding', txt.i >= 0 && !txt.prefiltered);
}
{
  const big = '/Users/krystian/go/bin/gopls';
  if (exists(big)) {
    const r = await DZ.buildListing(readBin(big));
    let x; do { x = DZ.callers(r.listing, { op: 'scan' }); } while (!x.done);
    const t0 = Date.now();
    const m = DZ.search(r.listing, 'zzqxnotfound', 0, false);
    const ms = Date.now() - t0;
    ok('gopls: missing token searched in under 3 s (' + ms + ' ms)', m.done && m.i === -1 && ms < 3000);
    const t1 = Date.now();
    const h = DZ.search(r.listing, 'net/http.(*Server).Serve', 0, false);
    ok('gopls: symbol found in under 3 s (' + (Date.now() - t1) + ' ms)', h.i >= 0 && Date.now() - t1 < 3000);
  }
}

console.log('\n# R4.5 stringReferences()');
{
  const { stringReferences } = await import(new URL('index.js', DIR));
  if (exists(QA + '/pe/hello64.exe')) {
    const r = await stringReferences(readBin(QA + '/pe/hello64.exe'), { needles: ['hello', 'not-in-file'] });
    const h = r.results[0];
    ok('hello64: "hello" referenced from main (symbol table name, demangled field)', r.ok && h.refs.length === 1 && h.refs[0].function && h.refs[0].function.name === 'main' && h.refs[0].function.display === 'main', JSON.stringify(h.refs));
    eq('hello64: absent needle has no strings', r.results[1].strings.length, 0);
  }
  if (exists(QA + '/pe/hello64-stripped.exe')) {
    const r = await stringReferences(readBin(QA + '/pe/hello64-stripped.exe'), { needles: ['hello'] });
    const f = r.results[0].refs[0] && r.results[0].refs[0].function;
    ok('stripped PE: attributed through .pdata (source unwind)', !!f && f.source === 'unwind' && f.address === 0x140002990, JSON.stringify(f));
  }
  if (exists(QA + '/pe/hello32.exe')) {
    const r = await stringReferences(readBin(QA + '/pe/hello32.exe'), { needles: ['hello'] });
    ok('stripped image without tables: reference found, function not guessed', r.results[0].refs.length === 1 && r.results[0].refs[0].function === null, JSON.stringify(r.results[0].refs));
  }
  if (exists(QA3 + '/wide-macho')) {
    const r = await stringReferences(readBin(QA3 + '/wide-macho'), { needles: ['plain-ascii', 'caf\u00e9', 'wide-hello'] });
    ok('arm64 Mach-O: adr references for UTF-8 and UTF-32 strings, in _main', r.results.every((e) => e.refs.length >= 1 && e.refs.every((x) => x.function && x.function.name === '_main')), JSON.stringify(r.results.map((e) => e.refs.length)));
  }
  if (exists(QA3 + '/wide-elf-arm64')) {
    const r = await stringReferences(readBin(QA3 + '/wide-elf-arm64'), { needles: ['plain-ascii'] });
    ok('arm64 ELF: adrp+add reference in main', r.results[0].refs.some((x) => x.function && x.function.name === 'main'), JSON.stringify(r.results[0].refs));
  }
  if (exists(QA3 + '/goget-elf')) {
    const t0 = Date.now();
    const r = await stringReferences(readBin(QA3 + '/goget-elf'), { needles: ['http://'] });
    ok('Go ELF: references to a Go string (no terminator) named from the symbol table, in ' + (Date.now() - t0) + ' ms', r.results[0].refs.length > 0 && r.results[0].refs.every((x) => x.function && x.function.name));
  }
}

console.log('\n# R5 stringReferences time budget');
{
  const { stringReferences } = await import(new URL('index.js', DIR));
  const big = ['/Users/krystian/go/bin/gopls', QA3 + '/goget-elf', QA3 + '/goget.exe'].find(exists);
  if (big) {
    const bytes = readBin(big);
    const full = await stringReferences(bytes, { needles: ['http://'] });
    // the image tables are read before the scan starts (one parse, not interruptible)
    const tc = Date.now(); imageContext(bytes); const ctxMs = Date.now() - tc;
    const t0 = Date.now();
    const cut = await stringReferences(bytes, { needles: ['http://'], deadlineMs: 5 });
    const ms = Date.now() - t0;
    console.log(`  ${big.split('/').pop()}: full scan ${full.results[0].refs.length} refs; deadline 5 ms -> ${cut.truncated ? 'truncated' : 'complete'} after ${ms} ms (table parse ${ctxMs} ms) with ${cut.results[0].refs.length} refs`);
    ok('tiny deadline: stops early with truncated / reason time budget', cut.ok && cut.truncated === true && cut.reason === 'time budget' && ms < ctxMs * 1.5 + 300, JSON.stringify({ ms, ctxMs, t: cut.truncated, r: cut.reason }));
    ok('tiny deadline: partial results are a subset of the full ones', cut.results[0].refs.every((x) => full.results[0].refs.some((y) => y.address === x.address)));
    ok('no deadline: complete, not truncated', full.ok && !full.truncated);
    const ac = new AbortController(); ac.abort();
    const ab = await stringReferences(bytes, { needles: ['http://'], signal: ac.signal });
    void ab;
  } else console.log('  SKIP (no large fixture)');
  const FV = new URL('fixtures/files-view/rsget-cmduser-stripped.exe', import.meta.url).pathname;
  if (exists(FV)) {
    const b = readBin(FV);
    const r = await stringReferences(b, { needles: ['cmd.exe'] });
    const lst = await DZ.buildListing(b);
    const starts = r.results[0].refs.map((x) => x.address);
    ok('stringReferences: every reference address is an instruction start (' + starts.map((a) => a.toString(16)).join(', ') + ')', starts.length > 0 && starts.every((a) => { const i = lst.listing.find(a); return i >= 0 && lst.listing.addr[i] === a; }));
  }
  if (big) {
    const bytes = readBin(big);
    const ac = new AbortController(); ac.abort();
    const ab = await stringReferences(bytes, { needles: ['http://'], signal: ac.signal });
    ok('aborted signal: returns at once, truncated', ab.truncated === true && ab.reason === 'time budget');
  } else console.log('  SKIP (no large fixture)');
}

console.log('\ntests/disasm.test.mjs: ' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
