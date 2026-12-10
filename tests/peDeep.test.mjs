// Deep PE analysis test. Run: node tests/peDeep.test.mjs
// Fixtures are built with a MinGW cross compiler + resource compiler (icon,
// version info, manifest, RCDATA holding another PE, TLS callbacks, delay
// import, ordinal import, PE32 load configuration) and embedded gzip+base64.
// Expected values were taken from the reference PE libraries, not from this
// implementation.
import { gunzipSync } from 'zlib';
import { createHash } from 'crypto';
const D = await import('../src/lib/binary/peDeep.js');

const FX64_GZ_B64 = `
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
`;

const LC86_GZ_B64 = `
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
`;

// ---------------------------------------------------------------------------
let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${String(g).slice(0, 300)}`);
}
const unb64gz = (s) => new Uint8Array(gunzipSync(Buffer.from(s.replace(/\s+/g, ''), 'base64')));
const md5 = (b) => createHash('md5').update(b).digest('hex');

const fx64 = unb64gz(FX64_GZ_B64);
const lc86 = unb64gz(LC86_GZ_B64);
eq('fixture fx64 decoded', md5(fx64), '8c6ef0f9d5ad3ff8e196639b8a221f56');
eq('fixture lc86 decoded', md5(lc86), '3cfb61630c0ff176a641d7a2f70e06d2');

// ===========================================================================
// fx64.exe: MinGW x64 with icon, version, manifest, RCDATA holding a PE, TLS,
// delay import, ordinal import. Expected values come from the reference PE
// libraries (cross-checked in the scratch harness).
// ===========================================================================
const a = D.analyzePEDeep(fx64);
ok('analyze: no error', !a.error, a.error);
eq('analyze: no warnings except fixture delay-table end', a.warnings.filter((w) => !/Delay-import descriptor #2/.test(w)), []);

// 1. resources
eq('resources: leaf list (type, name, lang, size)',
  a.resources.leaves.map((l) => [l.typeId ?? l.typeName, l.nameId ?? l.name, l.langId, l.size]),
  [[3, 1, 1033, 1128], [3, 2, 1033, 1195], [3, 3, 1033, 9640], [6, 1, 1031, 50], [10, 'PAYLOAD', 1033, 21], [10, 101, 1033, 13824], [14, 1, 1033, 48], [16, 1, 1033, 664], [24, 1, 1033, 1234]]);
const rc = a.resources.leaves.find((l) => l.nameId === 101);
eq('resources: RCDATA 101 sniffed as embedded PE', rc.sniff.kind, 'pe');
ok('resources: RCDATA 101 flagged embedded-executable', rc.flags.includes('embedded-executable'));
eq('resources: language names', [a.resources.leaves[3].lang, a.resources.leaves[3].sublang, a.resources.leaves[0].sublang], ['German', 'GERMAN', 'ENGLISH_US']);
eq('resources: type names', a.resources.leaves.map((l) => l.typeName), ['ICON', 'ICON', 'ICON', 'STRING', 'RCDATA', 'RCDATA', 'GROUP_ICON', 'VERSION', 'MANIFEST']);
eq('resources: named entry PAYLOAD', a.resources.leaves[4].label, 'PAYLOAD');
eq('resources: PAYLOAD sniffed as text', a.resources.leaves[4].sniff.kind, 'text');
eq('resources: embedded PE md5 = inner DLL (fxlib.dll)', rc.md5, 'a688d35e0988c6062aae77b4479e3c09');

// inner PE (fxlib.dll): exports with forwarder and ordinal-only entry
const inner = fx64.subarray(rc.offset, rc.offset + rc.size);
const x = D.peExportsExtra(inner);
eq('exports: inner DLL name', x.dllName, 'fxlib.dll');
eq('exports: list (ordinal, name, rva, forwarder)', x.exports.map((e) => [e.ordinal, e.name, e.rva, e.forwarder]),
  [[5, 'ExitProc', 32842, 'kernel32.ExitProcess'], [6, 'add', 4992, null], [7, null, 4996, null]]);
eq('exports: forwarders / ordinal-only counts', [x.forwarders.length, x.ordinalOnly.length], [1, 1]);
eq('exports: timestamp', x.timeDateStamp, 1796834671);

// 2. version info
const v = a.versionInfo;
eq('version: fixed file/product version', [v.fixed.fileVersion, v.fixed.productVersion], ['1.2.3.4', '5.6.7.8']);
eq('version: flags/os/type', [v.fixed.fileFlagNames, v.fixed.fileOS, v.fixed.fileTypeName], [['PRERELEASE'], 0x40004, 'APP']);
eq('version: string table key', v.stringTables.map((t) => t.key), ['040904b0']);
eq('version: strings', v.stringTables[0].strings.map((s) => s.key + '=' + s.value), [
  'CompanyName=Baysec Test', 'FileDescription=Fixture app', 'FileVersion=1.2.3.4', 'InternalName=fixture',
  'LegalCopyright=(c) 2026', 'OriginalFilename=notfixture.exe', 'ProductName=Fixture', 'ProductVersion=5.6.7.8']);
eq('version: translation', v.translations.map((t) => t.hex), ['040904b0']);

// 3. manifest
const m = a.manifest.summary;
ok('manifest: xml extracted', a.manifest.xml.startsWith('<?xml version="1.0"'));
eq('manifest: execution level / uiAccess', [m.requestedExecutionLevel, m.uiAccess], ['requireAdministrator', 'false']);
eq('manifest: dependent assembly', m.dependentAssemblies.map((d) => d.name + ' ' + d.version), ['Microsoft.Windows.Common-Controls 6.0.0.0']);
eq('manifest: supportedOS', m.supportedOS.map((o) => o.name), ['Windows 10 / Windows 11 / Server 2016+', 'Windows 8.1 / Server 2012 R2']);
eq('manifest: dpi', [m.dpiAware, m.dpiAwareness], ['true/pm', 'PerMonitorV2']);
eq('manifest: own identity', m.assemblyIdentity.name, 'Baysec.Fixture');

// 4. icons: the rebuilt .ico must equal the original .ico fed to the resource compiler
const g = a.icons.groups[0];
eq('icons: group entries', g.entries.map((e) => [e.iconId, e.width, e.height, e.bitCount, e.format]), [[1, 16, 16, 32, 'DIB'], [2, 32, 32, 32, 'PNG'], [3, 48, 48, 32, 'DIB']]);
eq('icons: rebuilt .ico identical to source icon', md5(g.ico), '0c6adf7ac464e3672a06568d2bc961b8');
eq('icons: largest icon', [a.icons.largest.iconId, a.icons.largest.width], [3, 48]);
eq('icons: largest md5 = RT_ICON #3 md5', a.icons.largest.md5, a.resources.leaves[2].md5);

// 5. TLS
eq('tls: callbacks', a.tls.callbacks.map((c) => c.va), ['0x140001460', '0x140001461', '0x1400016c0', '0x140001690']);
eq('tls: callbacks in .text', a.tls.callbacks.map((c) => c.section), ['.text', '.text', '.text', '.text']);

// 6. delay / ordinal imports
eq('delay imports', a.delayImports.map((d) => [d.dll, d.funcs.map((f) => f.name)]), [['user32.dll', ['MessageBoxA']]]);
eq('ordinal import resolved (ws2_32 #23)', a.ordinalImports.map((o) => [o.dll, o.ordinal, o.name]), [['ws2_32.dll', 23, 'socket']]);
eq('resolveOrdinal oleaut32 #2', D.resolveOrdinal('OLEAUT32.dll', 2), 'SysAllocString');
eq('resolveOrdinal unverified ws2_32 #24 -> null', D.resolveOrdinal('ws2_32.dll', 24), null);

// 9. relocs / exceptions
eq('relocs: blocks/types', [a.relocs.blocks, a.relocs.byType], [3, { DIR64: 60, ABSOLUTE: 2 }]);
eq('exceptions: count / range', [a.exceptions.count, a.exceptions.minBegin, a.exceptions.maxEnd], [56, 0x1000, 0x3165]);

// 10. section hashes
const sh = a.sectionHashes.sections;
eq('section md5s', sh.map((s) => s.md5), ['6fc1478bce164f50220eba6e364f9fee', 'cbdde76a0336e9237af0204be33c3b5b', 'b0f36bf217e76aae4ae2f7f186660baa', 'c5740a20cf45e0118d5b5dc25ede9e1b', 'bd02da57bceed0e6edf96fb3d4116d26', 'd41d8cd98f00b204e9800998ecf8427e', 'f29f63f3644a520d34c4d32f83347474', 'bf619eac0cdf3f68d496ea9344137e8b', '8d5bfacf632a1d03397046a725d13f53', '64e35a129278ab0261aa35e1ec78c9ed']);
eq('section sha1 (.text)', sh[0].sha1, '2e73298c712f46d2d6f0a245440c0aee82caa543');
eq('section chi-square (.text, .rsrc)', [sh[0].chiSquare.toFixed(1), sh[8].chiSquare.toFixed(1)], ['117338.3', '827182.2']);
eq('sha1Hex("abc")', D.sha1Hex(new TextEncoder().encode('abc')), 'a9993e364706816aba3e25717850c26c9cd0d89d');

// 11. checksum
eq('checksum: header / computed', [a.checksum.header, a.checksum.computed, a.checksum.matches], [64515, 64515, true]);
// 12. entry point
eq('entry point: offset / section', [a.entryPoint.offset, a.entryPoint.section], [0x800, '.text']);
eq('entry point: first bytes', a.entryPoint.firstBytes.slice(0, 16), '4883ec28488b05f5');

// 15. anomalies
const titles = a.anomalies.map((x) => x.severity + ':' + x.title);
ok('anomaly: embedded PE (high)', titles.includes('high:Embedded PE executable in resources'), titles.join(' | '));
ok('anomaly: TLS callbacks', titles.includes('medium:TLS callbacks present'));
ok('anomaly: OriginalFilename vs InternalName', titles.includes('low:OriginalFilename differs from InternalName'));
ok('anomaly: no checksum mismatch on clean file', !titles.some((t) => /checksum mismatch/.test(t)));

// ===========================================================================
// lc86.exe: PE32 with a load configuration (SafeSEH table, cookie, GuardFlags)
// ===========================================================================
const l = D.analyzePEDeep(lc86);
eq('lc86: load config size / field count', [l.loadConfig.size, l.loadConfig.fieldOrder.length], [92, 25]);
eq('lc86: security cookie / SEH table', [l.loadConfig.fields.SecurityCookie, l.loadConfig.fields.SEHandlerTable], ['0x403014', '0x40300c']);
eq('lc86: SafeSEH handlers', l.loadConfig.seh.handlers, [4112, 4128]);
eq('lc86: GuardFlags decode', [l.loadConfig.guardFlags, l.loadConfig.guardFlagNames, l.loadConfig.cfgFunctionCount], ['0x00010500', ['CF_INSTRUMENTED', 'CF_FUNCTION_TABLE_PRESENT', 'CF_LONGJUMP_TABLE_PRESENT'], 3]);
eq('lc86: checksum mismatch detected (patched after link)', [l.checksum.header, l.checksum.computed, l.checksum.matches], [49258, 65734, false]);
ok('lc86: checksum anomaly', l.anomalies.some((x) => x.title === 'PE checksum mismatch'));

// ===========================================================================
// Rich header checksum: insert a Rich header into the DOS stub (key computed
// independently in Python), then corrupt one byte of the DOS header.
// ===========================================================================
function withRich(src, key) {
  const b = src.slice();
  const dv = new DataView(b.buffer);
  const words = [0x536e6144, 0, 0, 0, 0x00e09eb5, 1, 0x00010000, 4];
  words.forEach((w, i) => dv.setUint32(0x40 + i * 4, (w ^ key) >>> 0, true));
  b.set([0x52, 0x69, 0x63, 0x68], 0x60); dv.setUint32(0x64, key, true);
  for (let i = 0x68; i < 0x80; i++) b[i] = 0;
  return b;
}
const rb = withRich(fx64, 0x42b9151b);
const rich = D.peRich(rb);
eq('rich: valid checksum', [rich.present, rich.valid, rich.key], [true, true, '0x42b9151b']);
eq('rich: product / toolset names', rich.entries.map((e) => [e.product, e.toolset]), [['Utc1800_C', 'VS2013 UPD5 build 40629'], ['Import0', 'Unmarked objects']]);
const rb2 = rb.slice(); rb2[0x10] ^= 0x01;
const rich2 = D.analyzePEDeep(rb2);
eq('rich: corrupted DOS header -> invalid', rich2.rich.valid, false);
ok('rich: invalid anomaly', rich2.anomalies.some((x) => x.title === 'Rich header checksum invalid'));
ok('rich: modified file also fails PE checksum', rich2.anomalies.some((x) => x.title === 'PE checksum mismatch'));

// ===========================================================================
// Anomaly engine on crafted headers
// ===========================================================================
{
  const b = fx64.slice();
  const dv = new DataView(b.buffer);
  const lf = dv.getUint32(0x3c, true);
  const opt = lf + 24, secTab = opt + dv.getUint16(lf + 20, true);
  // make .text writable (RWX), zero the timestamp, push EP outside all sections
  dv.setUint32(secTab + 36, dv.getUint32(secTab + 36, true) | 0x80000000, true);
  dv.setUint32(lf + 8, 0, true);
  dv.setUint32(opt + 16, 0x00ffff00, true);
  // rename section 2 to a packer name
  b.set([0x55, 0x50, 0x58, 0x31, 0, 0, 0, 0], secTab + 40);
  const an = D.analyzePEDeep(b).anomalies.map((x) => x.severity + ':' + x.title);
  ok('anomaly: RWX', an.includes('high:Writable and executable section (RWX)'), an.join(' | '));
  ok('anomaly: EP outside sections', an.includes('high:Entry point outside all sections'));
  ok('anomaly: timestamp zero', an.includes('low:Header timestamp is zero'));
  ok('anomaly: packer section name', an.includes('medium:Section name associated with a known packer'));
  ok('anomaly: checksum mismatch after edit', an.includes('medium:PE checksum mismatch'));
}
{
  // ASLR claimed but relocation directory removed
  const b = fx64.slice();
  const dv = new DataView(b.buffer);
  const lf = dv.getUint32(0x3c, true), opt = lf + 24;
  dv.setUint32(opt + 112 + 5 * 8, 0, true); dv.setUint32(opt + 112 + 5 * 8 + 4, 0, true);
  const an = D.analyzePEDeep(b);
  ok('anomaly: ASLR claimed but relocations stripped', an.anomalies.some((x) => x.title === 'ASLR claimed but relocations stripped'));
}

// ===========================================================================
// Robustness: resource loop, truncation, garbage
// ===========================================================================
{
  const b = fx64.slice();
  const dv = new DataView(b.buffer);
  const rsrcOff = a.sectionHashes.sections.find((s) => s.name === '.rsrc').rawPointer;
  // root entry 0 -> subdirectory pointing back at the root
  dv.setUint32(rsrcOff + 16 + 4, 0x80000000, true);
  const an = D.analyzePEDeep(b);
  ok('robust: resource loop detected', an.warnings.some((w) => /loop/.test(w)), an.warnings.join(' | '));
}
let threw = false;
try {
  for (let n = 0; n < fx64.length; n += 997) { const r = D.analyzePEDeep(fx64.slice(0, n)); if (!r) throw new Error('null'); }
  let seed = 7;
  for (let k = 0; k < 40; k++) {
    const b = fx64.slice();
    for (let i = 0; i < 30; i++) { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; b[seed % 0x600] = seed >>> 24; }
    D.analyzePEDeep(b);
  }
} catch (e) { threw = e; }
ok('robust: truncations and random header mutations never throw', !threw, String(threw && threw.stack));
ok('robust: non-PE gives error', !!D.analyzePEDeep(new Uint8Array([1, 2, 3, 4])).error);

// ===========================================================================
// Report ops
// ===========================================================================
eq('OPS ids', D.OPS.map((o) => o.id), ['pe_resources', 'pe_version_info', 'pe_manifest', 'pe_tls', 'pe_delay_imports', 'pe_debug_directory', 'pe_load_config', 'pe_relocations', 'pe_section_hashes', 'pe_checksum', 'pe_entry_point', 'pe_anomalies', 'pe_rich_header', 'pe_deep']);
const b64 = Buffer.from(fx64).toString('base64');
for (const o of D.OPS) {
  const out = o.func(b64);
  ok(`report ${o.id}: title + rule`, typeof out === 'string' && out.split('\n')[1] === '='.repeat(60) && !out.startsWith('Error'), out.slice(0, 120));
  ok(`report ${o.id}: no dashes or truncation markers`, !/[\u2013\u2014]|\.\.\. \(\d+ more\)/.test(out));
}
ok('report pe_version_info content', D.OPS.find((o) => o.id === 'pe_version_info').func(b64).includes('OriginalFilename: notfixture.exe'));
ok('report pe_checksum MATCH', D.OPS.find((o) => o.id === 'pe_checksum').func(b64).includes('MATCH'));
ok('report pe_load_config lc86', D.OPS.find((o) => o.id === 'pe_load_config').func(Buffer.from(lc86).toString('hex')).includes('SafeSEH handler table 0x40300c, 2 handler(s)'));
ok('report on garbage starts with Error:', D.OPS[0].func('hello world').startsWith('Error: '));
ok('report on empty starts with Error:', D.OPS[13].func('').startsWith('Error: '));

console.log(`\n${'='.repeat(60)}`);
console.log(`peDeep.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
