// Archive contents: executable / script entries the container type normally holds are an observation;
// out-of-place ones (next to documents, shortcuts, double extensions) stay a finding.
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { analyze, entryInfo } from '../src/components/binary/lib/core.js';
import { classifyCodeEntries, containerKind } from '../src/components/binary/lib/archiveKinds.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const FX = path.join(here, 'fixtures', 'archives-kinds');
let pass = 0, fail = 0;
const ok = (n, c, d = '') => { if (c) { pass++; console.log(`PASS  ${n}`); } else { fail++; console.log(`FAIL  ${n}${d ? `  ${d}` : ''}`); } };

async function classify(file) {
  const bytes = new Uint8Array(fs.readFileSync(path.join(FX, file)));
  const r = {};
  await analyze(bytes, file, { loadModule: (p) => import(`../src/lib/${p}`) }, (k, v) => { r[k] = v; });
  const ar = r.archive;
  const info = {};
  for (const e of ar.entries) if (!e.isDir) { try { info[e.index] = entryInfo(bytes, ar, e.index, 64 * 1024 * 1024); } catch { /* unreadable */ } }
  const execs = ar.entries.filter((e) => info[e.index] && ['executable', 'script', 'shortcut'].includes(info[e.index].family));
  return { ...classifyCodeEntries(ar, (r.ident && r.ident.extension) || '', execs, info), execs };
}

const cases = [
  // file, expected container kind, unexpected entries (finding), expected-entry count > 0
  ['app.jar', 'jar', [], true],
  ['xml.tar.zst', 'source', [], true],
  ['decoy-exe.zip', 'other', ['invoice.exe'], false],
  ['decoy-js.zip', 'other', ['invoice.js'], false],
  ['decoy-lnk.zip', 'other', ['report.pdf.lnk'], false],
  ['double-ext.zip', 'other', ['photo.jpg.exe'], false],
  ['jar-with-exe.jar', 'jar', ['payload.exe'], true],
  ['src-with-exe.zip', 'source', ['pkg/tool.exe'], true],
  ['src-with-bat.zip', 'source', ['pkg/run.bat'], true],
  // QA round 7: a JScript dropper padded with source files is not expected code; ordinary packages stay expected
  ['source-with-js.zip', 'source', ['src/update.js'], true],
  ['npm-pkg.zip', 'source', [], true],
  ['py-pkg.zip', 'source', [], true],
];
for (const [file, kind, unexpected, someExpected] of cases) {
  const c = await classify(file);
  ok(`${file}: ${kind} archive, finding for [${unexpected.join(', ')}]${someExpected ? ', the rest an observation' : ''}`,
    c.kind.id === kind && JSON.stringify(c.unexpected.map((e) => e.path).sort()) === JSON.stringify(unexpected.slice().sort()) && (c.expected.length > 0) === someExpected,
    JSON.stringify({ kind: c.kind.id, unexpected: c.unexpected.map((e) => e.path), expected: c.expected.map((e) => e.path) }));
}
// Android package and Python library listings (synthetic: dex / native libraries / bytecode are expected)
{
  const L = (paths) => ({ entries: paths.map((p, i) => ({ index: i, path: p, isDir: false })) });
  const apk = L(['AndroidManifest.xml', 'classes.dex', 'classes2.dex', 'lib/arm64-v8a/libapp.so', 'res/raw/a.bin', 'assets/run.sh']);
  const inf = { 1: { family: 'executable' }, 2: { family: 'executable' }, 3: { family: 'executable' }, 5: { family: 'script' } };
  const c = classifyCodeEntries(apk, 'apk', apk.entries.filter((e) => inf[e.index]), inf);
  ok('apk: dex and lib/<abi>/*.so expected, a shell script in assets is not', c.kind.id === 'apk' && c.expected.length === 3 && c.unexpected.map((e) => e.path).join() === 'assets/run.sh', JSON.stringify(c));
  const py = L(['json/__init__.py', 'json/decoder.py', 'json/__pycache__/decoder.cpython-311.pyc', 'json/tool.py', 'README.md']);
  const pinf = { 0: { family: 'script' }, 1: { family: 'script' }, 2: { family: 'executable' }, 3: { family: 'script' } };
  const p = classifyCodeEntries(py, 'zip', py.entries.filter((e) => pinf[e.index]), pinf);
  ok('python library zip: sources and bytecode expected', p.kind.id === 'source' && p.unexpected.length === 0 && p.expected.length === 4, JSON.stringify(p));
  ok('documents with a jar are not a Java archive (mixed: the jar stays a finding)', containerKind(L(['doc.docx', 'sheet.xlsx', 'book.epub', 'app.jar']), 'zip').id === 'other');
}
// the .bat / .vbs controls of the same round stay findings
for (const f of ['source-with-bat.zip', 'source-with-vbs.zip']) {
  const c = await classify(f);
  ok(`${f}: the launcher script stays a finding`, c.unexpected.length >= 1, JSON.stringify({ kind: c.kind.id, unexpected: c.unexpected.map((e) => e.path) }));
}
console.log(`archiveKinds.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
