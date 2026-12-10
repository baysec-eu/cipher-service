// WinAPI data packs, loader and lookup operations. Run: node tests/winapiData.test.mjs
// Expected values come from the source dataset itself (owner's WinAPI JSON,
// 2024-08-22). When the source file is present on this machine the test also
// rebuilds the packs into a temporary directory (byte-identical = deterministic
// and up to date) and checks every source record against the decoded packs,
// plus 1000 random records field by field.
import { existsSync, readFileSync, mkdtempSync, rmSync, readdirSync } from 'fs';
import { gunzipSync } from 'zlib';
import { execFileSync } from 'child_process';
import { tmpdir } from 'os';
import path from 'path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = process.env.WINAPI_SRC || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/impl/collector/output.json';
const W = await import('../src/lib/winapi/winapiData.js');
const P = await import('../src/lib/winapi/winapiParse.js');
const O = await import('../src/lib/binary/winapiOps.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${g && g.slice(0, 400)}`);
}
async function throwsAsync(fn) { try { await fn(); return false; } catch (e) { return e instanceof Error; } }

// ---------------------------------------------------------------- load + timing
let t = performance.now();
const sys = await W.loadSyscalls();
const tSys = performance.now() - t;
t = performance.now();
const ex = await W.loadExports();
const tEx = performance.now() - t;
t = performance.now();
const ntdll = await W.loadSignatures('ntdll.dll');
const tNtdll = performance.now() - t;
console.log(`decode ms: syscalls ${tSys.toFixed(1)}, exports ${tEx.toFixed(1)}, ntdll shard ${tNtdll.toFixed(1)}`);
ok('cache returns the same SyscallDb object', (await W.loadSyscalls()) === sys);
ok('cache returns the same ExportDb object', (await W.loadExports()) === ex);

eq('PACK_DATE', W.PACK_DATE, '2026-12-09');
eq('syscall pack date header', sys.date, '2026-12-09');
eq('exports pack date header', ex.date, '2026-12-09');
eq('pack version header', [sys.version, ex.version], [W.PACK_VERSION, W.PACK_VERSION]);

// ---------------------------------------------------------------- counts (deduped source)
eq('builds (distinct os/sp, data-driven)', sys.builds.length, 54);
eq('first / last build', [sys.builds[0].label, sys.builds[sys.builds.length - 1].label], ['Windows NT 3.1', 'Windows 11 25H2']);
eq('build ids equal their index', sys.builds.every((b, i) => b.id === i), true);
// Builds are chronological: the known families never interleave out of order.
{
  const fam = (b) => b.os;
  const famOrder = ['Windows NT 3.x', 'Windows NT 4.0', 'Windows 2000', 'Windows XP', 'Windows Server 2003', 'Windows Vista', 'Windows 7', 'Windows 8', 'Windows 10', 'Windows 11 and Server'];
  let lastRank = -1, mono = true;
  for (const b of sys.builds) { const r = famOrder.indexOf(fam(b)); if (r < lastRank) mono = false; lastRank = Math.max(lastRank, r); }
  ok('build families are in chronological order', mono);
  ok('Windows 11 client and Server releases interleave chronologically', sys.builds.map(b => b.label).join('|').includes('Windows Server 23H2|Windows 11 24H2|Windows Server 2025|Windows 11 25H2'));
}
eq('syscall names', sys.allNames().length, 1245);
eq('modules (names unique in source)', ex.modules.length, 375);
eq('records = distinct (module, name)', ex.count, 23064);
eq('modules are lowercase', ex.modules.every(m => m === m.toLowerCase()), true);
{
  const s = new Set(); for (const { name } of ex.all()) s.add(name);
  eq('distinct names', s.size, 23025);
}

// ---------------------------------------------------------------- syscall spot checks
const B = (label) => { const b = sys.builds.find(x => x.label === label); if (!b) throw new Error(label); return b.id; };
const win10 = sys.builds.filter(b => b.os === 'Windows 10').map(b => b.id);
const win11 = sys.builds.filter(b => b.os === 'Windows 11 and Server').map(b => b.id);
{
  const n = (arch, b) => sys.number(arch, 'ntoskrnl', 'NtAllocateVirtualMemory', b);
  eq('NtAllocateVirtualMemory x64 Vista SP0..SP2, 7 SP0/SP1 = 21', ['Windows Vista SP0', 'Windows Vista SP1', 'Windows Vista SP2', 'Windows 7 SP0', 'Windows 7 SP1'].map(l => n('x64', B(l))), [21, 21, 21, 21, 21]);
  eq('NtAllocateVirtualMemory x64 8.0 = 22, 8.1 = 23', [n('x64', B('Windows 8.0')), n('x64', B('Windows 8.1'))], [22, 23]);
  eq('NtAllocateVirtualMemory x64 every Windows 10 build = 24', win10.map(b => n('x64', b)), win10.map(() => 24));
  eq('NtAllocateVirtualMemory x64 every Windows 11 / Server build = 24', win11.map(b => n('x64', b)), win11.map(() => 24));
  eq('NtAllocateVirtualMemory x86 XP SP0..SP3 = 17', ['Windows XP SP0', 'Windows XP SP1', 'Windows XP SP2', 'Windows XP SP3'].map(l => n('x86', B(l))), [17, 17, 17, 17]);
  eq('NtAllocateVirtualMemory x86 7 SP0/SP1 = 19', [n('x86', B('Windows 7 SP0')), n('x86', B('Windows 7 SP1'))], [19, 19]);
  eq('NtAllocateVirtualMemory x86 NT 3.1 = 8, NT 3.51 = 9', [n('x86', B('Windows NT 3.1')), n('x86', B('Windows NT 3.51'))], [8, 9]);
  eq('NtAllocateVirtualMemory x64 24H2 / 25H2 / Server 2025 = 24', ['Windows 11 24H2', 'Windows 11 25H2', 'Windows Server 2025'].map(l => n('x64', B(l))), [24, 24, 24]);
  eq('no x86 table for Windows 11', n('x86', B('Windows 11 25H2')), null);
  eq('number() is case-insensitive', sys.number('x64', 'ntoskrnl', 'ntallocatevirtualmemory', B('Windows 10 22H2')), 24);
  eq('name() reverse lookup', sys.name('x64', 'ntoskrnl', 24, B('Windows 10 22H2')), 'NtAllocateVirtualMemory');
  eq('name() unknown number', sys.name('x64', 'ntoskrnl', 9999, B('Windows 10 22H2')), null);
  const nums = sys.numbers('x64', 'ntoskrnl', 'NtAllocateVirtualMemory').map(e => e.number);
  eq('numbers() x64', nums, [21, 22, 23, 24]);
  const at24 = sys.names('x64', 'ntoskrnl', 24).map(e => e.name);
  ok('names(x64, ntoskrnl, 24) includes NtAllocateVirtualMemory', at24.includes('NtAllocateVirtualMemory'), JSON.stringify(at24));
  eq('x64 0x36 on Windows 10 22H2', sys.name('x64', 'ntoskrnl', 0x36, B('Windows 10 22H2')), 'NtQuerySystemInformation');
  eq('win32k stored with table bit: NtGdiBitBlt x64 Windows 8.1', sys.number('x64', 'win32k', 'NtGdiBitBlt', B('Windows 8.1')), 0x100a);
  const cb = sys.consistentBuilds('x64', [{ table: 'ntoskrnl', number: 24 }, { table: 'ntoskrnl', number: 488 }]);
  eq('consistentBuilds: 488 only on the newest x64 builds', cb.map(b => sys.builds[b].label), ['Windows 11 24H2', 'Windows Server 2025', 'Windows 11 25H2']);
  const cb2 = sys.consistentBuilds('x86', [{ table: 'ntoskrnl', number: 0x1a3 }, { table: 'win32k', number: 0x1131 }]);
  ok('consistentBuilds mixes tables', cb2.includes(B('Windows 10 1507')), JSON.stringify(cb2));
  eq('consistentBuilds empty pairs = every build of the arch', sys.consistentBuilds('x64', []).length, sys.buildsFor('x64', 'ntoskrnl').length);
  const r = sys.ranges('x64', 'ntoskrnl', sys.numbers('x64', 'ntoskrnl', 'NtAllocateVirtualMemory')[3].builds);
  eq('ranges() label', r.map(x => x.label), ['Windows 10 1507 - Windows 11 25H2']);
}

// ---------------------------------------------------------------- exports
eq('modulesOf(RtlCompressChunks)', ex.modulesOf('rtlcompresschunks'), ['ntdll.dll', 'ntoskrnl.exe']);
ok('names(kernel32) without extension', ex.names('KERNEL32').includes('CreateFileW'));
eq('displayName keeps the original spelling', ex.displayName('kernel32.dll'), 'KERNEL32.dll');
eq('unknown module', [ex.resolve('nosuch.dll'), ex.names('nosuch.dll').length], [null, 0]);
ok('resolve is case-insensitive and extension-optional', ex.names('iphlpapi.dll').length >= 197 && ex.resolve('IPHLPAPI') === 'iphlpapi.dll');

// ---------------------------------------------------------------- parser units
eq('parseRet NTSTATUS\\nNTAPI', P.parseRet('NTSTATUS\nNTAPI'), { ret: 'NTSTATUS', callconv: 'NTAPI', attributes: [] });
eq('parseRet NTSTATUS  WINAPI', P.parseRet('NTSTATUS  WINAPI'), { ret: 'NTSTATUS', callconv: 'WINAPI', attributes: [] });
eq('parseRet DECLSPEC_NORETURN', P.parseRet('DECLSPEC_NORETURN\r\nVOID'), { ret: 'VOID', callconv: '', attributes: ['DECLSPEC_NORETURN'] });
const pp = (s) => { const x = P.parseParam(s); return [x.type, x.name, x.annotations, x.broken]; };
eq('param SAL', pp('_In_ HANDLE ProcessHandle'), ['HANDLE', 'ProcessHandle', ['_In_'], false]);
eq('param pointer', pp('_Out_ DWORD *pdwResult'), ['DWORD *', 'pdwResult', ['_Out_'], false]);
eq('param SAL with args', pp('_Out_writes_bytes_(cb) PVOID Buffer'), ['PVOID', 'Buffer', ['_Out_writes_bytes_(cb)'], false]);
eq('param type only', pp('PVOID*'), ['PVOID *', '', [], false]);
eq('param windows-style pointer', pp('*SECURITY_ATTRIBUTES lpSecurityAttributes'), ['*SECURITY_ATTRIBUTES', 'lpSecurityAttributes', [], false]);
eq('param IN OPTIONAL', pp('IN PVOID Base OPTIONAL'), ['PVOID', 'Base', ['IN', 'OPTIONAL'], false]);
eq('param unsigned int', pp('unsigned int'), ['unsigned int', '', [], false]);
eq('param array', pp('WCHAR Name[260]'), ['WCHAR[260]', 'Name', [], false]);
eq('param cut inside annotation', pp('_Inout_ _Outptr_result_buffer_(*RegionSize'), ['', '', [], true]);
eq('linkSource', ['https://github.com/microsoft/windows-rs/tree/x', 'https://github.com/reactos/reactos/blob/a.h', 'https://github.com/winsiderss/phnt/blob/master/ntrtl.h'].map(P.linkSource), ['win32metadata', 'reactos', 'phnt']);

// ---------------------------------------------------------------- signatures
{
  const v = await W.lookupFunction('virtualallocex');
  eq('VirtualAllocEx: one documented kernel32 variant', v.map(s => [s.module, s.name, s.documented, s.source, s.matchedAs]), [['kernel32.dll', 'VirtualAllocEx', true, 'win32metadata', 'exact']]);
  eq('VirtualAllocEx params', v[0].params.map(p => p.name), ['hProcess', 'lpAddress', 'dwSize', 'flAllocationType', 'flProtect']);
  const n = await W.lookupFunction('NtAllocateVirtualMemory');
  eq('NtAllocateVirtualMemory variants', n.length, 2);
  ok('NtAllocateVirtualMemory: all six parameters present, none truncated', n.every(s => !s.truncated) && n.some(s => s.params.length === 6));
  ok('NtAllocateVirtualMemory hasSyscall, undocumented', n.every(s => s.hasSyscall && !s.documented));
  const full = n.find(s => s.params.length === 6 && s.params[0].name === 'ProcessHandle');
  ok('full variant: named parameter with SAL annotation and clean type', full && full.params[1].name === 'BaseAddress' && full.params[1].type === 'PVOID *' && full.params[1].raw.includes('_Outptr_result_buffer_(*RegionSize)'));
  eq('call_conv field populated, ret stays clean', n.map(s => [s.ret, s.callconv]).sort(), [['NTSTATUS', 'NTAPI'], ['NTSTATUS', 'WINAPI']]);
  const cf = await W.lookupFunction('CreateFile');
  eq('CreateFile -> W then A', cf.map(s => [s.name, s.matchedAs]), [['CreateFileW', 'with-W-suffix'], ['CreateFileA', 'with-A-suffix']]);
  const zw = await W.lookupFunction('ZwAllocateVirtualMemoryEx');
  ok('Zw name resolves (exact or twin)', zw.length > 0 && ['exact', 'nt-zw-twin'].includes(zw[0].matchedAs), JSON.stringify(zw.map(s => s.name + ':' + s.matchedAs)));
  const hint = await W.lookupFunction('RtlCompressChunks', 'ntdll');
  eq('moduleHint puts that module first', hint[0].module, 'ntdll.dll');
  eq('unknown function', (await W.lookupFunction('DefinitelyNotAnApi123')).length, 0);
  eq('loadSignatures unknown module', (await W.loadSignatures('nosuch.dll')).size, 0);
  ok('loadSignatures(ntdll) holds NtAllocateVirtualMemory', ntdll.has('ntallocatevirtualmemory'));
  ok('formatPrototype', W.formatPrototype(v[0]).startsWith('*Void VirtualAllocEx(HANDLE hProcess, *Void lpAddress'), W.formatPrototype(v[0]));
}

// ---------------------------------------------------------------- truncation count across all shards
{
  let trunc = 0, variants = 0, recs = 0;
  for (const m of ex.modules) {
    const map = await W.loadSignatures(m);
    for (const sigs of map.values()) { recs++; for (const s of sigs) { variants++; if (s.truncated) trunc++; } }
  }
  eq('records across all shards', recs, 23064);
  eq('signature variants across all shards', variants, 24226);
  console.log(`truncated variants: ${trunc}`);
  eq('refreshed dataset has no truncated parameter lists', trunc, 0);
}

// ---------------------------------------------------------------- operations
{
  const r = await O.winapiLookupReport('NtAllocateVirtualMemory, kernel32!CreateFile\nNoSuchThing');
  ok('winapi_lookup title', r.startsWith('WinAPI Function Lookup\n====='));
  ok('winapi_lookup syscall summary', r.includes('0x0018 (24)     Windows 10 1507 - Windows 11 25H2'), r);
  ok('winapi_lookup shows full prototype (no truncation)', r.includes('ProcessHandle, _Inout_ _Outptr_result_buffer_(*RegionSize) PVOID *BaseAddress') && !r.includes('cut short'));
  ok('winapi_lookup fallback note', r.includes('No exact match; showing CreateFileW, CreateFileA'));
  ok('winapi_lookup not found', r.includes('Not found in the dataset'));
  ok('winapi_lookup counts', r.includes('Found 2 of 3.'));
  const z = await O.winapiLookupReport('ZwOpenProcess');
  ok('Zw lookup shows Nt twin numbers', z.includes('via NtOpenProcess') && z.includes('0x0026 (38)'), z);
  ok('winapi_lookup empty input', (await O.winapiLookupReport('  ,, ')).startsWith('Error: '));
  const s = await O.syscallLookupReport('0x36 x64 Windows 10');
  ok('syscall_lookup title', s.startsWith('System Call Number Lookup\n====='));
  ok('syscall_lookup 0x36 x64 Windows 10', s.includes('NtQuerySystemInformation') && s.includes('Windows 10 1507 - Windows 10 22H2'), s);
  ok('syscall_lookup filter excludes other builds', !s.includes('Windows 7'));
  ok('syscall_lookup win32k table bit note', s.includes('looked up as 0x1036'));
  const d = await O.syscallLookupReport('24 x86 XP');
  ok('syscall_lookup decimal + x86 + XP', d.includes('Windows XP SP0 - Windows XP SP3') && !d.includes('x64 ntoskrnl'), d);
  ok('syscall_lookup Windows 7 filter does not match 1507', !(await O.syscallLookupReport('0x18 x64 windows 7')).includes('1507'));
  ok('syscall_lookup bad number', (await O.syscallLookupReport('hello')).startsWith('Error: '));
  ok('syscall_lookup unknown build filter', (await O.syscallLookupReport('0x10 Windows 95')).startsWith('Error: no build matches'));
  ok('OPS shape', O.OPS.length === 2 && O.OPS.every(o => o.category === 'binary_analysis' && Array.isArray(o.params) && typeof o.func === 'function'));
  const all = [r, z, s, d].join('\n');
  ok('no dashes outside ASCII hyphen', !/[\u2013\u2014]/.test(all));
  ok('no upstream collector names in report text', !/reactos|phnt|windows-rs|win32metadata|github/i.test(all));
}

// ---------------------------------------------------------------- malformed packs
{
  const raw = new Uint8Array(gunzipSync(readFileSync(path.join(ROOT, 'src/lib/winapi/packs/syscalls.bin.gz'))));
  ok('truncated syscall pack throws an Error', await throwsAsync(() => W.decodeSyscalls(raw.subarray(0, raw.length >> 1))));
  ok('wrong magic throws an Error', await throwsAsync(() => W.decodeExports(new Uint8Array([1, 2, 3, 4, 5, 6]))));
  const exRaw = new Uint8Array(gunzipSync(readFileSync(path.join(ROOT, 'src/lib/winapi/packs/exports.bin.gz'))));
  ok('kind mismatch throws an Error', await throwsAsync(() => W.decodeSyscalls(exRaw)));
}

// ---------------------------------------------------------------- source comparison (optional)
if (existsSync(SRC)) {
  const src = JSON.parse(readFileSync(SRC, 'utf8'));
  // Determinism + freshness: rebuild into a temp dir and compare bytes.
  const tmp = mkdtempSync(path.join(tmpdir(), 'winapi-pack-'));
  try {
    execFileSync(process.execPath, [path.join(ROOT, 'scripts/build-winapi-pack.mjs'), SRC, `--out=${tmp}`], { stdio: 'pipe' });
    const a = readdirSync(path.join(ROOT, 'src/lib/winapi/packs')).filter(f => f.endsWith('.bin.gz')).sort();
    const b = readdirSync(path.join(tmp, 'packs')).sort();
    eq('rebuild produces the same file list', b, a);
    ok('rebuild is byte-identical', a.every(f => readFileSync(path.join(ROOT, 'src/lib/winapi/packs', f)).equals(readFileSync(path.join(tmp, 'packs', f)))));
    ok('generated packUrls.js identical', readFileSync(path.join(ROOT, 'src/lib/winapi/packUrls.js'), 'utf8') === readFileSync(path.join(tmp, 'packUrls.js'), 'utf8'));
  } finally { rmSync(tmp, { recursive: true, force: true }); }

  const entries = [];
  for (const m of src.modules) for (const f of m.functions) entries.push({ module: m.module_name, f });
  eq('source entries', entries.length, 24504);
  const shardCache = new Map();
  const sigsOf = async (module, name) => {
    const k = module.toLowerCase();
    if (!shardCache.has(k)) shardCache.set(k, await W.loadSignatures(k));
    return shardCache.get(k).get(name.toLowerCase()) || [];
  };
  const sysRows = (name) => {
    const out = [];
    for (const arch of W.ARCHES) for (const table of W.TABLES) for (const e of sys.numbers(arch, table, name)) for (const b of e.builds) {
      const bb = sys.builds[b];
      out.push([arch, table, bb.os, bb.sp, e.number].join('|'));
    }
    return out.sort();
  };
  const check = async (e) => {
    const { module, f } = e;
    const sigs = await sigsOf(module, f.function_name);
    const cc = typeof f.call_conv === 'string' ? f.call_conv : '';
    const at = Array.isArray(f.attributes) ? f.attributes.map(String) : [];
    const v = sigs.find(s => s.retRaw === f.ret_type && s.callconv === cc && JSON.stringify(s.attributes) === JSON.stringify(at)
      && JSON.stringify(s.params.map(p => p.raw)) === JSON.stringify(f.params) && s.links.includes(f.function_link));
    if (!v) return 'no matching variant';
    if (v.name !== f.function_name) return 'name case';
    if (v.ret !== f.ret_type.replace(/\s+/g, ' ').trim()) return 'ret not clean';
    if (!ex.modulesOf(f.function_name).includes(module.toLowerCase())) return 'exports';
    if (v.documented !== f.function_link.includes('windows-rs')) return 'documented';
    if (v.hasSyscall !== (f.syscalls.length > 0)) return 'hasSyscall';
    if (v.truncated !== f.params.some(p => P.parenBalance(p) !== 0)) return 'truncated';
    const want = [...new Set(f.syscalls.map(s => [s.architecture, s.module_type, s.os_version, s.service_pack, s.syscall_number].join('|')))].sort();
    if (JSON.stringify(sysRows(f.function_name)) !== JSON.stringify(want)) return 'syscall rows';
    return null;
  };
  // 1000 random records (seeded, reproducible).
  let seed = 0x5eed1234;
  const rnd = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed / 2 ** 32; };
  let bad = [];
  for (let i = 0; i < 1000; i++) { const e = entries[Math.floor(rnd() * entries.length)]; const why = await check(e); if (why) bad.push(`${e.module}!${e.f.function_name}: ${why}`); }
  eq('1000 random source records round-trip exactly', bad, []);
  bad = [];
  for (const e of entries) { const why = await check(e); if (why) bad.push(`${e.module}!${e.f.function_name}: ${why}`); }
  eq('all 24230 source entries round-trip exactly', bad.slice(0, 10), []);
  // Deduped counts recomputed from the source.
  const recs = new Set(entries.map(e => e.module.toLowerCase() + '|' + e.f.function_name));
  eq('distinct (module, name) in source = pack records', recs.size, ex.count);
  const sysRowSet = new Set();
  for (const e of entries) for (const s of e.f.syscalls) sysRowSet.add([e.f.function_name, s.architecture, s.module_type, s.os_version, s.service_pack, s.syscall_number].join('|'));
  let packRows = 0;
  for (const n of sys.allNames()) packRows += sysRows(n).length;
  eq('distinct syscall rows in source = pack rows', packRows, sysRowSet.size);
  // Keys that map to more than one name across builds.
  const multi = {};
  for (const arch of W.ARCHES) for (const table of W.TABLES) {
    const nums = new Set();
    for (const n of sys.allNames()) for (const e of sys.numbers(arch, table, n)) nums.add(e.number);
    let m = 0;
    for (const num of nums) if (sys.names(arch, table, num).length > 1) m++;
    multi[`${arch}/${table}`] = `${m} of ${nums.size}`;
  }
  console.log('(arch, table, number) keys with more than one name across builds:', JSON.stringify(multi));
} else {
  console.log(`SKIP  source comparison (${SRC} not found)`);
}

// ---------------------------------------------------------------- Vite SSR path (window polyfilled, as other tests do)
{
  const { createServer } = await import('vite');
  globalThis.window = globalThis.window || {};
  const server = await createServer({ root: ROOT, logLevel: 'silent', server: { middlewareMode: true } });
  try {
    const V = await server.ssrLoadModule('/src/lib/binary/winapiOps.js');
    const r = await V.syscallLookupReport('0x18 x64 Windows 11');
    ok('works through the Vite module graph with window polyfilled', r.includes('NtAllocateVirtualMemory'), r.slice(0, 300));
  } finally { await server.close(); delete globalThis.window; }
}

console.log(`\n${'='.repeat(60)}`);
console.log(`winapiData.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
