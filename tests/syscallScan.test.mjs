// Direct system call scan test. Run: node tests/syscallScan.test.mjs
// Fixtures: minimal PE32+ / PE32 images assembled here around hand-encoded
// code (stubs, the ntdll two-gate layout, run-time numbers, stubs that jump
// away, pattern bytes inside immediates and data), plus the compiled PE files
// in tests/fixtures/files-view as controls (ordinary programs: no sites).
// Names come from the real WinAPI syscall pack.
import fs from 'node:fs';
const S = await import('../src/lib/binary/syscallScan.js');
const { loadSyscalls } = await import('../src/lib/winapi/winapiData.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${g}`);
}
const H = (h) => Uint8Array.from(h.replace(/\s/g, '').match(/../g).map((x) => parseInt(x, 16)));

// Minimal PE with one executable section at RVA 0x1000, file offset 0x200.
function pe(code, { x64 = true, entry = 0x1000 } = {}) {
  const raw = Math.max(0x200, Math.ceil(code.length / 0x200) * 0x200);
  const buf = new Uint8Array(0x200 + raw);
  const dv = new DataView(buf.buffer);
  buf[0] = 0x4d; buf[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true);
  dv.setUint32(0x80, 0x00004550, true);
  const coff = 0x84;
  dv.setUint16(coff, x64 ? 0x8664 : 0x014c, true);
  dv.setUint16(coff + 2, 1, true);
  const optSize = x64 ? 0xf0 : 0xe0;
  dv.setUint16(coff + 16, optSize, true);
  dv.setUint16(coff + 18, x64 ? 0x0022 : 0x0102, true);
  const opt = coff + 20;
  dv.setUint16(opt, x64 ? 0x20b : 0x10b, true);
  dv.setUint32(opt + 4, raw, true);          // SizeOfCode
  dv.setUint32(opt + 16, entry, true);       // AddressOfEntryPoint
  dv.setUint32(opt + 20, 0x1000, true);      // BaseOfCode
  if (x64) dv.setBigUint64(opt + 24, 0x140000000n, true); else dv.setUint32(opt + 28, 0x400000, true);
  dv.setUint32(opt + 32, 0x1000, true);      // SectionAlignment
  dv.setUint32(opt + 36, 0x200, true);       // FileAlignment
  dv.setUint16(opt + 40, 6, true);           // OS version
  dv.setUint16(opt + 48, 6, true);           // subsystem version
  dv.setUint32(opt + 56, 0x1000 + Math.ceil(raw / 0x1000) * 0x1000, true); // SizeOfImage
  dv.setUint32(opt + 60, 0x200, true);       // SizeOfHeaders
  dv.setUint16(opt + 68, 3, true);           // console subsystem
  dv.setUint32(opt + (x64 ? 108 : 92), 16, true); // NumberOfRvaAndSizes
  const sh = opt + optSize;
  buf.set([0x2e, 0x74, 0x65, 0x78, 0x74], sh); // .text
  dv.setUint32(sh + 8, code.length, true);   // VirtualSize
  dv.setUint32(sh + 12, 0x1000, true);       // VirtualAddress
  dv.setUint32(sh + 16, raw, true);          // SizeOfRawData
  dv.setUint32(sh + 20, 0x200, true);        // PointerToRawData
  dv.setUint32(sh + 36, 0x60000020, true);   // code, execute, read
  buf.set(code, 0x200);
  return buf;
}
const cat = (...parts) => { const n = parts.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let at = 0; for (const p of parts) { o.set(p, at); at += p.length; } return o; };
const PROLOGUE = H('4883ec28 4889c8 4883c428 c3'); // sub rsp,0x28 ; mov rax,rcx ; add rsp,0x28 ; ret

const db = await loadSyscalls();
const nameOf = (arch, n) => db.names(arch, n & 0x1000 ? 'win32k' : 'ntoskrnl', n).map((x) => x.name);

// --------------------------------------------------------------------------
console.log('\n# x64 stub with a constant number');
{
  // mov r10, rcx ; mov eax, 0x18 ; syscall ; ret
  const code = cat(PROLOGUE, H('4c8bd1 b818000000 0f05 c3'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  ok('applicable', r.applicable && r.arch === 'x64');
  eq('one site', r.sites.length, 1);
  const s = r.sites[0] || {};
  eq('instruction', s.instruction, 'syscall');
  eq('number', s.number, 0x18);
  eq('file offset', s.offset, 0x200 + PROLOGUE.length + 8);
  eq('address', s.address, 0x140001000 + PROLOGUE.length + 8);
  eq('table', s.table, 'x64 ntoskrnl');
  ok('names from the pack', s.names.length > 0 && JSON.stringify(s.names.map((n) => n.name).sort()) === JSON.stringify(nameOf('x64', 0x18).sort()), JSON.stringify(s.names));
  ok('NtAllocateVirtualMemory is 0x18 on x64', s.resolvesTo.includes('NtAllocateVirtualMemory'), s.resolvesTo);
  ok('builds listed', s.names.every((n) => n.builds && n.builds.length > 0));
  eq('primary name', s.name, 'NtAllocateVirtualMemory');
  ok('primary builds reach current Windows', /Windows 11/.test(s.builds), s.builds);
  eq('other names of 0x18 listed once each', r.alternatives.map((a) => a.name).sort(), s.names.map((n) => n.name).filter((n) => n !== s.name).sort());
  ok('verdict names the function', /1 system call instruction in the file's own code: NtAllocateVirtualMemory\./.test(r.verdict), r.verdict);
  ok('detected, finding present', r.detected && r.finding && r.finding.attack === 'T1106' && r.findings.length === 1);
  eq('no indirect rows for a stub that has the instruction', r.indirect.length, 0);
  const text = S.formatSyscallScan(r);
  ok('text report names the function', /NtAllocateVirtualMemory/.test(text) && /0x18/.test(text), text);
}

console.log('\n# ntdll layout: two gates share one number');
{
  // mov r10,rcx ; mov eax,0x26 ; test byte ptr [0x7ffe0308],1 ; jne +3 ; syscall ; ret ; int 0x2e ; ret
  const code = cat(PROLOGUE, H('4c8bd1 b826000000 f604250803fe7f01 7503 0f05 c3 cd2e c3'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  eq('two sites', r.sites.map((s) => s.instruction), ['syscall', 'int 0x2e']);
  eq('both carry 0x26', r.sites.map((s) => s.number), [0x26, 0x26]);
  ok('NtOpenProcess is 0x26 on x64', r.sites.every((s) => s.resolvesTo.includes('NtOpenProcess')), JSON.stringify(r.sites.map((s) => s.resolvesTo)));
}

console.log('\n# number taken at run time');
{
  // mov r10,rcx ; mov eax, dword ptr [rip+0x100] ; syscall ; ret
  const code = cat(PROLOGUE, H('4c8bd1 8b0500010000 0f05 c3'));
  const r = await S.scanDirectSyscalls(pe(code, { entry: 0x1000 + PROLOGUE.length }), { syscalls: db });
  eq('one site', r.sites.length, 1);
  const s = r.sites[0] || {};
  eq('no constant', s.number, null);
  eq('kind', s.numberKind, 'run time');
  ok('source instruction shown', /mov eax, dword ptr \[rip/.test(s.numberFrom), s.numberFrom);
  eq('summary counts it', r.summary.runtimeNumber, 1);
  eq('entry point is a function start: high confidence', s.confidence, 'high');
  eq('severity high', r.findings[0] && r.findings[0].severity, 'high');
}
{
  // xor eax, eax ; syscall  -> number 0 ; push 0x55 ; pop rax ; syscall -> 0x55
  const code = cat(PROLOGUE, H('4c8bd1 31c0 0f05 c3'), H('4c8bd1 6a55 58 0f05 c3'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  eq('xor and push/pop numbers', r.sites.map((s) => s.number), [0, 0x55]);
}

console.log('\n# stub that jumps to the instruction elsewhere');
{
  // mov r10,rcx ; mov eax,0x3a ; jmp qword ptr [rip+0x200]
  const code = cat(PROLOGUE, H('4c8bd1 b83a000000 ff2500020000'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  eq('no instruction sites', r.sites.length, 0);
  eq('one indirect row', r.indirect.length, 1);
  const s = r.indirect[0] || {};
  eq('number', s.number, 0x3a);
  ok('via jmp', /^jmp qword ptr \[rip/.test(s.via), s.via);
  ok('verdict grammar (singular)', /1 stub that loads a service number and jumps to the instruction elsewhere/.test(r.verdict), r.verdict);
  ok('names', s.names.length > 0);
  ok('detected', r.detected && !!r.finding);
}

console.log('\n# pattern bytes that are not instructions');
{
  // movabs rax, 0x1122334455050f66 ; mov ecx, 0x2ecd050f ; ret, then data after the ret: 0f 05 cd 2e inside a string table
  const code = cat(PROLOGUE, H('48b8660f055544332211 b90f05cd2e c3'), PROLOGUE);
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  eq('immediates are not sites', r.sites.length, 0);
  ok('candidates were seen and rejected', r.summary.rejectedCandidates >= 2, String(r.summary.rejectedCandidates));
  ok('not detected', !r.detected && r.finding === null && r.findings.length === 0);
  ok('text report says none', /No system call instructions/.test(S.formatSyscallScan(r)));
}
{
  // the stub prologue bytes with an impossible number (0x00400000) are not a stub
  const code = cat(PROLOGUE, H('4c8bd1 b800004000 ff2500020000'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  eq('large immediate is not a service number', r.indirect.length, 0);
}

console.log('\n# random bytes in a code section');
{
  let seed = 12345; const rnd = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed >>> 24; };
  const code = new Uint8Array(1024 * 1024); for (let i = 0; i < code.length; i++) code[i] = rnd();
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  ok('byte matches in noise are low confidence only', r.sites.every((s) => s.confidence === 'low'), JSON.stringify(r.sites.filter((s) => s.confidence !== 'low').slice(0, 3)));
  ok('no finding from noise', !r.detected && r.finding === null && r.findings.length === 0 && r.indirect.length === 0, JSON.stringify(r.summary));
}

console.log('\n# win32k table bit');
{
  const code = cat(PROLOGUE, H('4c8bd1 b803100000 0f05 c3'));
  const r = await S.scanDirectSyscalls(pe(code), { syscalls: db });
  const s = r.sites[0] || {};
  eq('number keeps the table bit', s.number, 0x1003);
  eq('table', s.table, nameOf('x64', 0x1003).length ? 'x64 win32k' : '');
  eq('names', s.names.map((n) => n.name).sort(), nameOf('x64', 0x1003).sort());
}

console.log('\n# x86');
{
  // mov eax,0x19 ; mov edx,0x7ffe0300 ; call dword ptr [edx] ; ret 0x18
  // mov eax,0x19 ; mov edx,esp ; sysenter ; ret
  // mov eax,0x19 ; lea edx,[esp+4] ; int 0x2e ; ret
  const code = cat(H('55 8bec 5d c3'), H('b819000000 ba0003fe7f ff12 c21800'), H('b819000000 8bd4 0f34 c3'), H('b819000000 8d542404 cd2e c3'));
  const r = await S.scanDirectSyscalls(pe(code, { x64: false }), { syscalls: db });
  ok('applicable x86', r.applicable && r.arch === 'x86');
  eq('three sites', r.sites.map((s) => s.kind), ['kuser', 'sysenter', 'int2e']);
  eq('numbers', r.sites.map((s) => s.number), [0x19, 0x19, 0x19]);
  eq('x86 table', r.sites.map((s) => s.table), Array(3).fill(nameOf('x86', 0x19).length ? 'x86 ntoskrnl' : ''));
  eq('names', r.sites[0].names.map((n) => n.name).sort(), nameOf('x86', 0x19).sort());
}
{
  // WoW64: mov eax,0x18 ; xor ecx,ecx ; lea edx,[esp+4] ; call dword ptr fs:[0xc0] ; ret -> x64 table
  const code = cat(H('55 8bec 5d c3'), H('b818000000 33c9 8d542404 64ff15c0000000 c3'));
  const r = await S.scanDirectSyscalls(pe(code, { x64: false }), { syscalls: db });
  eq('one site', r.sites.map((s) => s.kind), ['wow64']);
  eq('number', r.sites[0] && r.sites[0].number, 0x18);
  eq('x64 table for the WoW64 gate', r.sites[0] && r.sites[0].table, 'x64 ntoskrnl');
}

console.log('\n# stub module layout (many exported-style Nt stubs) is informational');
{
  // 24 stubs back to back; without an export table they have no Nt names, so this stays a finding
  const parts = [PROLOGUE];
  for (let i = 0; i < 24; i++) parts.push(H(`4c8bd1 b8${(i + 1).toString(16).padStart(2, '0')}000000 0f05 c3`));
  const r = await S.scanDirectSyscalls(pe(cat(...parts)), { syscalls: db });
  eq('24 sites', r.sites.length, 24);
  eq('numbers in order', r.sites.map((s) => s.number), Array.from({ length: 24 }, (_, i) => i + 1));
  ok('not a system module without Nt export names', r.systemModule === false && r.findings[0].severity === 'high');
}

console.log('\n# not applicable');
{
  const r = await S.scanDirectSyscalls(new TextEncoder().encode('just text'));
  ok('plain data', r.applicable === false && r.sites.length === 0 && !r.detected);
  const elf = H('7f454c46020101000000000000000000');
  const r2 = await S.scanDirectSyscalls(elf);
  ok('ELF', r2.applicable === false && !r2.detected);
}

console.log('\n# controls: compiled programs');
{
  const dir = new URL('./fixtures/files-view/', import.meta.url);
  const files = fs.readdirSync(dir).filter((f) => /\.(exe|dll)$/i.test(f));
  ok('control fixtures present', files.length >= 5, String(files.length));
  for (const f of files) {
    const bytes = new Uint8Array(fs.readFileSync(new URL(f, dir)));
    const t0 = Date.now();
    const r = await S.scanDirectSyscalls(bytes, { syscalls: db });
    const ms = Date.now() - t0;
    ok(`${f}: no sites (${r.applicable ? r.arch : 'n/a'}, ${bytes.length} bytes, ${ms} ms, ${r.summary.rejectedCandidates || 0} candidates rejected)`, r.sites.length === 0 && r.indirect.length === 0 && !r.detected, JSON.stringify(r.sites.slice(0, 3)) + JSON.stringify(r.indirect.slice(0, 3)));
  }
}

console.log(`\ntests/syscallScan.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
