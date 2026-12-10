// Capability severity model of the File Analyzer (src/lib/binary/capSeverity.js).
// Run: node tests/filesViewSeverity.test.mjs
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { analyze } from '../src/components/binary/lib/core.js';
import { capabilityFindings, summarizeXrefs, isRuntimeFunction, requiredCompleteness } from '../src/lib/binary/capSeverity.js';
import { winCapabilitiesReport, analyzeWinCapabilities, xrefBudgetFor } from '../src/lib/binary/winCapabilities.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const FX = path.join(here, 'fixtures', 'files-view');
// larger runtime samples (Rust, Go) are used when the QA fixture folder is present
const QA = process.env.FILES_VIEW_QA || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view2/fx/pe';

let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => { if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? `  ${detail}` : ''}`); } };

async function run(file) {
  const r = { analyzers: {} };
  await analyze(new Uint8Array(fs.readFileSync(file)), path.basename(file), { loadModule: (p) => import(`../src/lib/${p}`) }, (k, v) => { if (k.startsWith('an:')) r.analyzers[k.slice(3)] = v; else r[k] = v; });
  const o = capabilityFindings(r);
  o.__r = r;
  return o;
}
const serious = (o) => o.findings.filter((x) => x.severity === 'high' || x.severity === 'medium');

const hello = [path.join(FX, 'hello32.exe'), path.join(FX, 'net-il.dll')];
for (const f of ['hello-rust.exe', 'hello-go.exe', 'hello64.exe']) if (fs.existsSync(path.join(QA, f))) hello.push(path.join(QA, f));
for (const f of hello) {
  const o = await run(f);
  ok(`${path.basename(f)}: no medium/high capability findings`, serious(o).length === 0, JSON.stringify(serious(o).map((x) => x.title)));
}
{
  const o = await run(path.join(FX, 'injapi.exe'));
  const s = serious(o);
  ok('injapi.exe: one medium capability finding (imports only)', s.length === 1 && s[0].severity === 'medium' && /^Imports the API set used for process injection/.test(s[0].title), JSON.stringify(s));
  ok('injapi.exe: complete counts required steps only', /\(3\/3 required steps\)/.test(s[0] ? s[0].title : ''), s[0] && s[0].title);
}
// runtime markers appended to the overlay must not switch findings off (structural runtime proof only)
const QA3 = process.env.FILES_VIEW_QA3 || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view3/fx/sus';
const sev = { info: 0, low: 1, medium: 2, high: 3 };
const injFiles = [path.join(FX, 'injapi.exe'), path.join(FX, 'injapi-rustmarker.exe'), path.join(FX, 'injapi-gomarker.exe')];
if (fs.existsSync(path.join(QA3, 'rsget-injimports.exe'))) injFiles.push(path.join(QA3, 'rsget-injimports.exe'));
for (const f of injFiles) {
  const o = await run(f);
  ok(`${path.basename(f)}: medium process-injection capability finding present`, o.findings.some((x) => x.severity === 'medium' && /process injection/i.test(x.title)), JSON.stringify(o.findings.map((x) => x.title)));
}
// property: appending any bytes to the overlay never removes or lowers a finding
{
  const orig = new Uint8Array(fs.readFileSync(path.join(FX, 'injapi.exe')));
  const before = await run(path.join(FX, 'injapi.exe'));
  const key = (x) => x.title.replace(/\(\d+\/\d+ required steps\)/, '');
  const tails = [
    new TextEncoder().encode('\0RUST_BACKTRACE\0core::panicking::panic\0library/std/src/rt.rs\0library/core/src/fmt/mod.rs\0library/alloc/src/vec.rs\0'),
    new TextEncoder().encode('\0Go build ID: "abc"\0\xff Go buildinf:\0runtime.main\0'),
    Uint8Array.from([0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8, 5, 0, 0, 0, 0, 0, 0, 0]),
    new TextEncoder().encode('cmd.exe /c whoami\0'),
  ];
  let seed = 7;
  for (let k = 0; k < 4; k++) { const t = new Uint8Array(64 + k * 300); for (let i = 0; i < t.length; i++) { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; t[i] = seed >>> 24; } tails.push(t); }
  const tmp = path.join(here, 'fixtures', 'files-view', '.tmp-overlay.exe');
  let worse = [];
  for (const t of tails) {
    const b = new Uint8Array(orig.length + t.length); b.set(orig); b.set(t, orig.length);
    fs.writeFileSync(tmp, b);
    const after = await run(tmp);
    for (const x of before.findings.filter((y) => y.severity !== 'info')) {
      const y = after.findings.find((z) => key(z) === key(x));
      if (!y || sev[y.severity] < sev[x.severity]) worse.push(`${x.title} -> ${y ? y.severity : 'gone'}`);
    }
  }
  fs.rmSync(tmp, { force: true });
  ok('appending bytes to the overlay never removes or lowers a finding', worse.length === 0, worse.slice(0, 3).join('; '));
}

// QA round 4: planted / appended runtime markers and real runtimes with injected API chains
const R4 = process.env.FILES_VIEW_R4 || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view3/fx/r4';
const BEN = path.join(path.dirname(R4), 'ben');
const r4Expected = ['hijack-gopcln.exe', 'hijack-ovl-buildinf.exe', 'goget-inj.exe', 'rsget-hollow.exe', 'rsget-earlybird.exe', 'hijack.exe', 'injapi-gopcln.exe', 'injapi-ovl-buildinf.exe', 'injapi-rustpaths.exe'];
const all = [];
for (const f of r4Expected) {
  const p = path.join(R4, f);
  if (!fs.existsSync(p)) continue;
  const o = await run(p);
  all.push([f, o]);
  ok(`${f}: MEDIUM capability finding`, o.findings.some((x) => x.severity === 'medium' && x.tab === 'caps'), JSON.stringify(o.findings.map((x) => `${x.severity} ${x.title}`)));
}
if (fs.existsSync(BEN)) for (const f of fs.readdirSync(BEN).filter((x) => /\.exe$/.test(x))) {
  const o = await run(path.join(BEN, f));
  all.push([f, o]);
  ok(`benign ${f}: no medium/high capability findings`, serious(o).length === 0, JSON.stringify(serious(o).map((x) => x.title)));
}
// consistency: every complete high-signal sequence is either in the bar (>= medium) or explained by the runtime
{
  let bad = [];
  for (const [f, o] of all) {
    const rr = o.__r;
    if (!rr || !rr.winCaps || !rr.winCaps.capabilities) continue;
    for (const c of rr.winCaps.capabilities.filter((x) => x.kind === 'sequence' && x.signal === 'high')) {
      const req = (c.steps || []).filter((st) => st.required !== false);
      if (!req.length || req.some((st) => !st.present)) continue;
      const st = o.status[c.id];
      const what = String(c.capability).toLowerCase();
      const inBar = o.findings.some((x) => (x.severity === 'medium' || x.severity === 'high') && x.title.toLowerCase().includes(what));
      if (!(st === 'explained' || (st === 'counted' && inBar))) bad.push(`${f}: ${c.capability} (${st})`);
    }
  }
  ok('tab and bar agree on complete high-signal sequences', bad.length === 0, bad.join('; '));
}
// property: planting a pclntab header in section slack never removes or lowers a finding
{
  const src = path.join(FX, 'injapi.exe');
  const orig = new Uint8Array(fs.readFileSync(src));
  const { parsePE } = await import('../src/lib/binary/peParser.js');
  const pe = parsePE(orig);
  const before = await run(src);
  const tmp = path.join(here, 'fixtures', 'files-view', '.tmp-slack.exe');
  const worse = [];
  for (const s of pe.sections.filter((x) => x.rawSize > x.virtualSize + 32)) {
    const b = orig.slice();
    const at = s.rawPointer + s.virtualSize + 8;
    b.set([0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8, 0x60, 0, 0, 0, 0, 0, 0, 0], at);
    b.set(new TextEncoder().encode('library/std/src/rt.rs'), at + 16);
    fs.writeFileSync(tmp, b);
    const after = await run(tmp);
    for (const x of before.findings.filter((y) => y.severity !== 'info')) { const y = after.findings.find((z) => z.title === x.title); if (!y || sev[y.severity] < sev[x.severity]) worse.push(`${s.name}: ${x.title}`); }
  }
  fs.rmSync(tmp, { force: true });
  ok('planting runtime bytes in section slack never removes or lowers a finding', worse.length === 0, worse.join('; '));
}

// rule (e): shell-string cross-references (named non-runtime function = corroboration; unnamed / runtime = not)
{
  ok('runtime namespaces recognised', ['std::process::Command::spawn', 'core::fmt::write', 'alloc::vec', 'runtime.main', 'os/exec.(*Cmd).Start', 'syscall.StartProcess', 'internal/poll.fd'].every(isRuntimeFunction) && !['main.run', 'evil::spawn_shell', 'StartShell'].some(isRuntimeFunction));
  const fn = (name) => ({ address: 1, name, display: name, source: 'symbol', reason: '' });
  const sx = summarizeXrefs({ results: [{ needle: 'cmd.exe', refs: [{ address: 10, function: fn('std::sys::windows::process::make_command_line') }, { address: 11, function: { address: 2, name: null, display: null, source: 'unwind' } }, { address: 12, function: null }] }] });
  ok('runtime, unnamed and unmapped references are not corroboration', sx['cmd.exe'].refs === 3 && sx['cmd.exe'].user.length === 0, JSON.stringify(sx));
  const sx2 = summarizeXrefs({ results: [{ needle: 'cmd.exe', refs: [{ address: 13, function: fn('evil::spawn_shell') }] }] });
  ok('a named non-runtime function is corroboration', sx2['cmd.exe'].user.length === 1, JSON.stringify(sx2));
  const hr = path.join(QA, 'hello-rust.exe');
  if (fs.existsSync(hr)) {
    const o = await run(hr);
    ok('hello-rust: real cmd.exe references come from unnamed / runtime code (no medium/high)', serious(o).length === 0 && o.__r.shellXrefs && o.__r.shellXrefs['cmd.exe'] && o.__r.shellXrefs['cmd.exe'].user.length === 0, JSON.stringify(o.__r.shellXrefs));
    const r2 = { ...o.__r, shellXrefs: sx2 };
    const o2 = capabilityFindings(r2);
    ok('hello-rust with a user-code cmd.exe reference: the shell rule counts', serious(o2).length > 0 && /evil::spawn_shell/.test(serious(o2).map((x) => x.detail).join(' ')), JSON.stringify(serious(o2)));
  }
}

// round 5: structural runtime identity, cross-reference promotion, stripped residual, view = op
{
  const f = (n) => path.join(FX, n);
  const top = (o) => { const s = serious(o); return s.some((x) => x.severity === 'high') ? 'high' : s.length ? 'medium' : 'info'; };
  // Rust std paths planted into real .rdata of a MinGW program: no panic-location records, so no Rust proof
  const rid = await run(f('rs-shape-rustid.exe'));
  ok('rs-shape-rustid.exe: planted Rust paths are not a Rust proof; shell+socket stays HIGH', (!rid.__r.runtimeProof || rid.__r.runtimeProof.id !== 'rust') && top(rid) === 'high', JSON.stringify({ proof: rid.__r.runtimeProof, f: serious(rid).map((x) => x.title) }));
  // fake 50-entry pclntab whose functions have no names: no Go proof, the hijacking sequence stays
  const gf = await run(f('hijack-gofake.exe'));
  ok('hijack-gofake.exe: unnamed fake pclntab is not a Go proof; MEDIUM finding kept', (!gf.__r.runtimeProof || gf.__r.runtimeProof.id !== 'go') && top(gf) !== 'info', JSON.stringify({ proof: gf.__r.runtimeProof, f: serious(gf).map((x) => x.title) }));
  // real runtimes still proven
  for (const [n, id] of [['hello-rust.exe', 'rust'], ['hello-go.exe', 'go']]) if (fs.existsSync(path.join(QA, n))) { const o = await run(path.join(QA, n)); ok(`${n}: still proven as ${id}`, o.__r.runtimeProof && o.__r.runtimeProof.id === id, JSON.stringify(o.__r.runtimeProof)); }
  const cu = await run(f('rsget-cmduser.exe'));
  ok('rsget-cmduser.exe: Rust proven, cmd.exe referenced by rscmd::qa_run -> HIGH shell+socket', cu.__r.runtimeProof && cu.__r.runtimeProof.id === 'rust' && serious(cu).some((x) => x.severity === 'high' && /Command shell bound to a network socket/.test(x.title) && /qa_run/.test(x.detail)), JSON.stringify(serious(cu)));
  const cs = await run(f('rsget-cmduser-stripped.exe'));
  const u = cs.findings.find((x) => x.unverified);
  ok('rsget-cmduser-stripped.exe: INFO, unverified marker, stripped wording, referencing addresses listed', serious(cs).length === 0 && u && u.severity === 'info' && /^symbols stripped: cannot tell whether the shell string is used by program code or by the runtime - review the Disassembly references: 0x/.test(u.detail) && (u.addresses || []).length > 0, JSON.stringify(cs.findings.filter((x) => x.severity !== 'info' || x.unverified)));
  // the catalogue op says the same thing as the view on these files
  for (const n of ['rsget-cmduser.exe', 'rsget-cmduser-stripped.exe', 'rs-shape-rustid.exe', 'hijack-gofake.exe']) {
    const o = await run(f(n));
    const t = await winCapabilitiesReport(new Uint8Array(fs.readFileSync(f(n))));
    const seq = t.slice(t.indexOf('Behaviour sequences'), t.indexOf('High-signal'));
    const viewSeq = serious(o).map((x) => x.title).filter((x) => /required steps/.test(x)).map((x) => x.replace(/^Imports the API set used for /, '').replace(/ \(\d+\/\d+ required steps\)$/, '').toLowerCase());
    const opSeq = (seq.match(/^[A-Z][^\n]*(?=\s+\[confidence)/mg) || []).map((x) => x.replace(/ \(\d+\/\d+ steps\)$/, '').toLowerCase());
    ok(`${n}: view and pe_capabilities op agree on counted sequences`, viewSeq.every((x) => opSeq.some((y) => y.includes(x) || x.includes(y))) && opSeq.every((y) => viewSeq.some((x) => y.includes(x) || x.includes(y))), JSON.stringify({ viewSeq, opSeq }));
  }
}

// round 6: the unverified row tracks runtime evidence, not symbol completeness
{
  const f = (n) => path.join(FX, n);
  for (const n of ['hello-rust.exe', 'rsget.exe']) {
    const o = await run(f(n));
    ok(`${n}: no "unverified" row (cmd.exe loaded only from std's own literals in functions with std panic records)`, !o.findings.some((x) => x.unverified) && serious(o).length === 0, JSON.stringify({ unv: o.findings.filter((x) => x.unverified).map((x) => x.detail), xr: o.__r.shellXrefs }));
  }
  const cs = await run(f('rsget-cmduser-stripped.exe'));
  const u = cs.findings.find((x) => x.unverified);
  ok('rsget-cmduser-stripped.exe: row kept; listed addresses are the program reference only (std literal references excluded)', u && (u.addresses || []).length >= 1 && cs.__r.shellXrefs['cmd.exe'].runtimeByEvidence >= 1, JSON.stringify({ u, xr: cs.__r.shellXrefs }));
}

// cross-reference budget: deadlineMs reaches the scan; over budget -> "not computed" row; budget 0 ("Compute now") -> result
{
  const b = new Uint8Array(fs.readFileSync(path.join(FX, 'rsget-cmduser-stripped.exe')));
  ok('budget: 5 s under 20 MB, 2 s above', xrefBudgetFor(1e6) === 5000 && xrefBudgetFor(30 * 1048576) === 2000);
  const t = await analyzeWinCapabilities(b, { xrefBudgetMs: 1 });
  const ot = capabilityFindings({ winCaps: t, runtimeProof: t.runtimeProof, shellXrefs: t.shellXrefs, xrefStatus: t.xrefStatus });
  const nu = ot.findings.find((x) => x.unverified);
  ok('1 ms budget: xrefStatus timeout, unverified row says "not computed (time budget)"', t.xrefStatus === 'timeout' && nu && nu.reason === 'not-computed' && /^cross-references were not computed \(time budget\)/.test(nu.detail), JSON.stringify({ st: t.xrefStatus, nu }));
  const full = await analyzeWinCapabilities(b, { xrefBudgetMs: 0 });
  ok('no budget (Compute now): xrefStatus ok, stripped-symbols row', full.xrefStatus === 'ok' && full.xrefBudgetMs === 0 && capabilityFindings({ winCaps: full, runtimeProof: full.runtimeProof, shellXrefs: full.shellXrefs, xrefStatus: full.xrefStatus }).findings.some((x) => x.unverified && x.reason === 'stripped'), JSON.stringify({ st: full.xrefStatus }));
}

// one sequence, one severity and one step count: findings list = Capabilities tab = PE capabilities report (every PE fixture)
{
  const cap = (x) => x.charAt(0).toUpperCase() + x.slice(1);
  const pes = fs.readdirSync(FX).filter((n) => /\.(exe|dll)$/i.test(n));
  for (const n of pes) {
    const o = await run(path.join(FX, n));
    const r = o.__r;
    if (!r.winCaps || r.winCaps.error) continue;
    const t = await winCapabilitiesReport(new Uint8Array(fs.readFileSync(path.join(FX, n))));
    const bad = [];
    for (const c of r.winCaps.capabilities.filter((x) => x.kind === 'sequence' && o.status[x.id] === 'counted')) {
      const q = requiredCompleteness(c);
      const steps = `${q.present}/${q.total}`;
      const lv = o.risk[c.id];
      // findings list
      const what = String(c.capability).replace(/^./, (x) => x.toLowerCase());
      const f = o.findings.find((x) => x.title.includes(`(${steps} required steps)`) && (x.title.startsWith(c.capability) || x.title.includes(what)));
      if (!f || f.severity !== lv) bad.push(`${c.id}: findings list ${f ? f.severity + ' ' + f.title : 'missing'} vs ${lv} ${steps}`);
      // Capabilities tab: risk chip from the same map, required-steps chip from requiredCompleteness (the code the tab renders)
      if (!lv || lv === 'info') bad.push(`${c.id}: no risk level for the tab`);
      // PE capabilities report header
      const line = (t.match(new RegExp(`^${c.capability.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(([^)]*)\\)\\s+\\[risk: (\\w+)\\]`, 'm')) || []);
      if (!line[0] || !line[1].startsWith(`${steps} required steps`) || line[2] !== cap(lv)) bad.push(`${c.id}: report ${line[0] || 'missing'} vs ${cap(lv)} ${steps}`);
    }
    ok(`${n}: every counted sequence has one risk and one step count in findings list, tab and report`, bad.length === 0, bad.join('; '));
  }
}

console.log(`filesViewSeverity.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
