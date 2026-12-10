#!/usr/bin/env node
// Builds the WinAPI data packs used by the in-browser WinAPI / syscall lookups:
//   src/lib/winapi/packs/syscalls.bin.gz   syscall number <-> name per arch / table / build
//   src/lib/winapi/packs/exports.bin.gz    function names per module + shard index
//   src/lib/winapi/packs/sig-*.bin.gz      signatures, sharded by module
//   src/lib/winapi/packUrls.js             generated `?url` imports for Vite
//
// Input: the owner's WinAPI dataset (JSON, data dated 2024-08-22), read-only.
// Usage: node scripts/build-winapi-pack.mjs [path/to/output.json] [--stats] [--out=<dir>] [--own=<bytes>] [--group=<bytes>]
//
// Cleaning (every defect is handled, none hidden):
//   - module names are case-folded (6 modules appear with two spellings); the
//     display name is the spelling with more entries (tie: first in code-unit order)
//   - exact duplicate entries are dropped; entries with the same (module, name)
//     become one record holding every distinct signature variant; variants are
//     keyed by (raw return type, raw parameter list) and keep every source link
//   - raw strings are stored verbatim; derived fields (normalised return type,
//     calling convention, parameter type/name, truncated flag, documented/source)
//     are recomputed by src/lib/winapi/winapiParse.js in builder and loader alike
//   - syscall rows are stored once per function name (they are identical on
//     every same-named entry; the builder verifies this and fails otherwise)
//
// Determinism: modules, names and builds are sorted (code-unit order, fixed
// build order); variant and link order follow first appearance in the source;
// gzip level 9 with a zero mtime. Re-running on the same input gives identical bytes.
//
// Syscall pack payload:
//   varint buildCount, per build: string os, string sp, string label
//   front-coded sorted names (every name that has syscall rows)
//   4 groups in order x86/ntoskrnl, x86/win32k, x64/ntoskrnl, x64/win32k:
//     varint nBuilds, build ids (svarint delta), then per name:
//       varint runCount, per run: varint gap (build positions skipped since the
//       previous run), varint length, svarint number delta (from the previous
//       run of this name, the first run from the previous name's first number)
//   win32k numbers are stored as in the source, i.e. WITH the 0x1000 table bit.
// Exports pack payload:
//   varint shardCount, shard ids; varint moduleCount, per module (sorted by key):
//   string displayName, varint shardIndex, front-coded sorted function names
// Signature shard payload:
//   varint linkCount, link strings; varint moduleCount, per module: string key,
//   varint fnCount, per function (same order as exports): varint sharedPrefix,
//   string nameSuffix (front coding), varint
//   (variantCount * 2 + hasSyscall), per variant: varint linkCount, link indices,
//   string rawRet, string callConv (empty if none), varint attrCount, attr
//   strings, varint paramCount, raw param strings

import { readFileSync, writeFileSync, mkdirSync, readdirSync, unlinkSync } from 'fs';
import { gzipSync } from 'zlib';
import { createHash } from 'crypto';
import path from 'path';
import { Writer, KIND, writeFrontCoded, cmp, PACK_VERSION, PACK_DATE } from '../src/lib/winapi/packCodec.js';

const args = process.argv.slice(2);
const SRC = args.find(a => !a.startsWith('--')) || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/impl/collector/output.json';
const STATS = args.includes('--stats');
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const outArg = args.find(a => a.startsWith('--out='));
// --out=<dir> writes packs/ and packUrls.js under <dir> instead of the repository (determinism checks).
const OUT_BASE = outArg ? path.resolve(outArg.slice(6)) : path.join(ROOT, 'src/lib/winapi');
const OUT_DIR = path.join(OUT_BASE, 'packs');

// A module whose shard alone is at least this big (gzip bytes) gets its own
// file; smaller modules are grouped in key order up to GROUP_TARGET bytes.
const argNum = (n, d) => { const a = args.find(x => x.startsWith(`--${n}=`)); return a ? Number(a.split('=')[1]) : d; };
const OWN_SHARD_MIN = argNum('own', 8 * 1024);
const GROUP_TARGET = argNum('group', 16 * 1024);

// The ordered list of Windows builds is derived from the (os_version,
// service_pack) pairs actually present in the source, so new releases appear on
// their own. The data only gives the two strings and no dates, so a stable
// chronological order needs the tables below. They are ordering hints, never a
// gate: a pair that matches nothing here still gets placed (after the known ones
// of its family, or, for an unknown family, after every known family), and the
// builder never fails on an unseen build.

// Windows kernel families, oldest first. Unknown families sort after these, by name.
const FAMILY_ORDER = [
  'Windows NT 3.x', 'Windows NT 4.0', 'Windows 2000', 'Windows XP', 'Windows Server 2003',
  'Windows Vista', 'Windows 7', 'Windows 8', 'Windows 10', 'Windows 11 and Server',
];
// Explicit release order inside a family where a plain parse would get it wrong
// (service packs vs R2, the Windows 10 feature-update calendar, client/server
// interleaving on Windows 11). A release not listed here sorts after the listed
// ones of its family, ordered by the number embedded in its label.
const RELEASE_ORDER = {
  'Windows NT 4.0': ['SP0', 'SP1', 'SP2', 'SP3', 'SP3 TSE', 'SP4', 'SP5', 'SP6'],
  'Windows Server 2003': ['SP0', 'SP1', 'SP2', 'R2', 'R2 SP2'],
  'Windows 10': ['1507', '1511', '1607', '1703', '1709', '1803', '1809', '1903', '1909', '2004', '20H2', '21H1', '21H2', '22H2'],
  'Windows 11 and Server': ['Server 2022', '11 21H2', '11 22H2', '11 23H2', 'Server 23H2', '11 24H2', 'Server 2025', '11 25H2'],
};

function buildLabel(os, sp) {
  if (os === 'Windows 8') return `Windows ${sp}`;            // Windows 8.0 / Windows 8.1
  if (os === 'Windows NT 3.x') return `Windows NT ${sp}`;    // Windows NT 3.1 / 3.5 / 3.51
  if (os === 'Windows 11 and Server') {
    if (/^11\s/.test(sp)) return `Windows ${sp}`;            // Windows 11 24H2
    if (/^Server\s/.test(sp)) return `Windows ${sp}`;        // Windows Server 2025
    return `Windows 11 / ${sp}`;
  }
  return `${os} ${sp}`;
}

// First integer found in a string, for ordering releases not in RELEASE_ORDER.
function spNumber(sp) { const m = String(sp).match(/\d+(\.\d+)?/); return m ? parseFloat(m[0]) : 0; }

// Comparator over (os, sp) pairs. Returns a sort key tuple compared left to right.
function buildKey(os, sp) {
  const fi = FAMILY_ORDER.indexOf(os);
  const famRank = fi >= 0 ? fi : FAMILY_ORDER.length;
  const famTie = fi >= 0 ? '' : os;
  const list = RELEASE_ORDER[os] || [];
  const ri = list.indexOf(sp);
  const known = ri >= 0 ? 0 : 1;
  const relRank = ri >= 0 ? ri : spNumber(sp);
  return [famRank, famTie, known, relRank, sp];
}
function buildCmp(a, b) {
  const ka = buildKey(a[0], a[1]), kb = buildKey(b[0], b[1]);
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] < kb[i]) return -1;
    if (ka[i] > kb[i]) return 1;
  }
  return 0;
}

// Ordered [os, sp, label] from every (os, sp) pair that appears in a syscall row.
function deriveBuilds(modules) {
  const seen = new Map();
  for (const m of modules) for (const f of m.functions) for (const s of f.syscalls || []) {
    const k = `${s.os_version}\u0000${s.service_pack}`;
    if (!seen.has(k)) seen.set(k, [s.os_version, s.service_pack]);
  }
  return [...seen.values()].sort(buildCmp).map(([os, sp]) => [os, sp, buildLabel(os, sp)]);
}

const GROUPS = [['x86', 'ntoskrnl'], ['x86', 'win32k'], ['x64', 'ntoskrnl'], ['x64', 'win32k']];

function gz(bytes) { return gzipSync(bytes, { level: 9, memLevel: 9 }); }
function fail(msg) { console.error(`build-winapi-pack: ${msg}`); process.exit(1); }

const src = JSON.parse(readFileSync(SRC, 'utf8'));
if (!src || !Array.isArray(src.modules)) fail('source has no modules array');

const BUILD_ORDER = deriveBuilds(src.modules);

// ---------------------------------------------------------------- cleaning
const stats = { modulesRaw: src.modules.length, entries: 0, exactDuplicateEntries: 0, sameModuleNameDuplicates: 0, syscallRowsRaw: 0 };
const spellings = new Map(); // key -> Map(spelling -> count)
const records = new Map();   // key -> Map(name -> { variants: [{ ret, params, links: [] }], vkeys: Map })
const seenEntry = new Set();
const sysByName = new Map(); // name -> canonical JSON of rows
const buildIndex = new Map(BUILD_ORDER.map((b, i) => [`${b[0]}|${b[1]}`, i]));

for (const m of src.modules) {
  const key = String(m.module_name).toLowerCase();
  if (!spellings.has(key)) spellings.set(key, new Map());
  const sp = spellings.get(key);
  sp.set(m.module_name, (sp.get(m.module_name) || 0) + m.functions.length);
  if (!records.has(key)) records.set(key, new Map());
  const recs = records.get(key);
  for (const f of m.functions) {
    stats.entries++;
    stats.syscallRowsRaw += f.syscalls.length;
    // New datasets give a clean ret_type plus call_conv and attributes; older
    // ones only a ret_type with the convention glued on (the loader parses that).
    const callConv = typeof f.call_conv === 'string' ? f.call_conv : '';
    const attributes = Array.isArray(f.attributes) ? f.attributes.map(String) : [];
    const ek = key + '\u0000' + JSON.stringify([f.function_name, f.function_link, f.ret_type, f.params, f.syscalls, callConv, attributes]);
    if (seenEntry.has(ek)) { stats.exactDuplicateEntries++; continue; }
    seenEntry.add(ek);
    let rec = recs.get(f.function_name);
    if (!rec) { rec = { variants: [], vkeys: new Map() }; recs.set(f.function_name, rec); } else stats.sameModuleNameDuplicates++;
    const vk = JSON.stringify([f.ret_type, callConv, attributes, f.params]);
    let v = rec.vkeys.get(vk);
    if (!v) { v = { ret: f.ret_type, callConv, attributes, params: f.params.slice(), links: [] }; rec.vkeys.set(vk, v); rec.variants.push(v); }
    if (!v.links.includes(f.function_link)) v.links.push(f.function_link);
    if (f.syscalls.length) {
      const rows = f.syscalls.map(s => {
        const b = buildIndex.get(`${s.os_version}|${s.service_pack}`);
        if (b === undefined) fail(`unknown build ${s.os_version} / ${s.service_pack}`);
        return [s.architecture, s.module_type, b, s.syscall_number];
      });
      const canon = JSON.stringify(rows.map(r => r.join('|')).sort());
      const prev = sysByName.get(f.function_name);
      if (prev && prev.canon !== canon) fail(`syscall rows differ between entries of ${f.function_name}`);
      if (!prev) sysByName.set(f.function_name, { canon, rows });
    }
  }
}

const moduleKeys = [...records.keys()].sort(cmp);
const displayName = new Map();
for (const k of moduleKeys) {
  const arr = [...spellings.get(k)].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
  displayName.set(k, arr[0][0]);
}
let recordCount = 0, variantCount = 0;
for (const k of moduleKeys) for (const r of records.get(k).values()) { recordCount++; variantCount += r.variants.length; }

// ---------------------------------------------------------------- syscalls
const sysNames = [...sysByName.keys()].sort(cmp);
// group -> name -> Map(build -> number)
const sysMaps = GROUPS.map(() => new Map());
let dupRows = 0, conflictRows = 0, uniqueRows = 0;
for (const name of sysNames) {
  for (const [arch, table, b, num] of sysByName.get(name).rows) {
    const g = GROUPS.findIndex(x => x[0] === arch && x[1] === table);
    if (g < 0) fail(`unknown arch/table ${arch}/${table}`);
    if (!sysMaps[g].has(name)) sysMaps[g].set(name, new Map());
    const mm = sysMaps[g].get(name);
    if (mm.has(b)) { if (mm.get(b) === num) dupRows++; else { conflictRows++; fail(`${name} has two numbers on ${arch}/${table}/${BUILD_ORDER[b][2]}`); } continue; }
    mm.set(b, num);
    uniqueRows++;
  }
}
const groupBuilds = sysMaps.map(gm => {
  const s = new Set();
  for (const mm of gm.values()) for (const b of mm.keys()) s.add(b);
  return [...s].sort((a, b) => a - b);
});

const sw = new Writer();
sw.header(KIND.syscalls, PACK_DATE, PACK_VERSION);
sw.varint(BUILD_ORDER.length);
for (const [os, sp, label] of BUILD_ORDER) { sw.str(os); sw.str(sp); sw.str(label); }
writeFrontCoded(sw, sysNames);
let runTotal = 0;
for (let g = 0; g < GROUPS.length; g++) {
  const bl = groupBuilds[g];
  const pos = new Map(bl.map((b, i) => [b, i]));
  sw.varint(bl.length);
  let pb = 0;
  for (const b of bl) { sw.svarint(b - pb); pb = b; }
  let prevFirst = 0;
  for (const name of sysNames) {
    const mm = sysMaps[g].get(name);
    if (!mm) { sw.varint(0); continue; }
    const entries = [...mm].map(([b, n]) => [pos.get(b), n]).sort((a, b) => a[0] - b[0]);
    const runs = [];
    for (const [p, n] of entries) {
      const last = runs[runs.length - 1];
      if (last && last.start + last.len === p && last.num === n) last.len++;
      else runs.push({ start: p, len: 1, num: n });
    }
    sw.varint(runs.length);
    runTotal += runs.length;
    let end = 0, prevNum = prevFirst;
    runs.forEach((r, i) => {
      sw.varint(r.start - end); sw.varint(r.len); sw.svarint(r.num - prevNum);
      end = r.start + r.len; prevNum = r.num;
      if (i === 0) prevFirst = r.num;
    });
  }
}
const syscallsRaw = sw.result();

// ---------------------------------------------------------------- signatures
function encodeShard(keys) {
  const w = new Writer();
  w.header(KIND.signatures, PACK_DATE, PACK_VERSION);
  const links = [];
  const li = new Map();
  for (const k of keys) for (const name of [...records.get(k).keys()].sort(cmp)) for (const v of records.get(k).get(name).variants) for (const l of v.links) if (!li.has(l)) { li.set(l, links.length); links.push(l); }
  w.varint(links.length);
  for (const l of links) w.str(l);
  w.varint(keys.length);
  for (const k of keys) {
    const recs = records.get(k);
    const names = [...recs.keys()].sort(cmp);
    w.str(k);
    w.varint(names.length);
    let prevName = '';
    for (const name of names) {
      const r = recs.get(name);
      let p = 0;
      while (p < prevName.length && p < name.length && prevName.charCodeAt(p) === name.charCodeAt(p)) p++;
      w.varint(p);
      w.str(name.slice(p));
      prevName = name;
      w.varint(r.variants.length * 2 + (sysByName.has(name) ? 1 : 0));
      for (const v of r.variants) {
        w.varint(v.links.length);
        for (const l of v.links) w.varint(li.get(l));
        w.str(v.ret);
        w.str(v.callConv);
        w.varint(v.attributes.length);
        for (const a of v.attributes) w.str(a);
        w.varint(v.params.length);
        for (const p of v.params) w.str(p);
      }
    }
  }
  return w.result();
}

const alone = new Map(moduleKeys.map(k => [k, gz(encodeShard([k])).length]));
const shards = []; // { id, keys }
let cur = null, curSize = 0;
const flush = () => { if (cur) { shards.push(cur); cur = null; curSize = 0; } };
for (const k of moduleKeys) {
  if (alone.get(k) >= OWN_SHARD_MIN) continue;
  if (cur && curSize + alone.get(k) > GROUP_TARGET) flush();
  if (!cur) cur = { keys: [] };
  cur.keys.push(k);
  curSize += alone.get(k);
}
flush();
shards.forEach((s, i) => { s.id = `sig-g${String(i + 1).padStart(2, '0')}`; });
for (const k of moduleKeys) if (alone.get(k) >= OWN_SHARD_MIN) shards.push({ id: `sig-${k.replace(/[^a-z0-9]+/g, '-')}`, keys: [k] });
shards.sort((a, b) => cmp(a.id, b.id));
const shardOf = new Map();
shards.forEach((s, i) => s.keys.forEach(k => shardOf.set(k, i)));

// ---------------------------------------------------------------- exports
const ew = new Writer();
ew.header(KIND.exports, PACK_DATE, PACK_VERSION);
ew.varint(shards.length);
for (const s of shards) ew.str(s.id);
ew.varint(moduleKeys.length);
for (const k of moduleKeys) {
  ew.str(displayName.get(k));
  ew.varint(shardOf.get(k));
  writeFrontCoded(ew, [...records.get(k).keys()].sort(cmp));
}
const exportsRaw = ew.result();

// ---------------------------------------------------------------- write
mkdirSync(OUT_DIR, { recursive: true });
for (const f of readdirSync(OUT_DIR)) if (f.endsWith('.bin.gz')) unlinkSync(path.join(OUT_DIR, f));
const files = [];
const put = (file, raw) => { const g = gz(raw); writeFileSync(path.join(OUT_DIR, file), g); files.push({ file, raw: raw.length, gz: g.length, sha: createHash('sha256').update(g).digest('hex').slice(0, 16) }); return g.length; };
put('syscalls.bin.gz', syscallsRaw);
put('exports.bin.gz', exportsRaw);
const shardInfo = shards.map(s => {
  const raw = encodeShard(s.keys);
  const size = put(`${s.id}.bin.gz`, raw);
  return { id: s.id, modules: s.keys.length, functions: s.keys.reduce((a, k) => a + records.get(k).size, 0), raw: raw.length, gz: size };
});

const ident = s => s.replace(/[^A-Za-z0-9]/g, '_');
const urlJs = [
  '// GENERATED by scripts/build-winapi-pack.mjs - do not edit by hand.',
  '// Resolved by Vite to the hashed URLs of the WinAPI data packs. Imported lazily',
  '// by winapiData.js in the browser only; Node reads the files directly.',
  "import syscallsUrl from './packs/syscalls.bin.gz?url';",
  "import exportsUrl from './packs/exports.bin.gz?url';",
  ...shards.map(s => `import ${ident(s.id)} from './packs/${s.id}.bin.gz?url';`),
  '',
  'export { syscallsUrl, exportsUrl };',
  'export const shardUrls = {',
  ...shards.map(s => `  '${s.id}': ${ident(s.id)},`),
  '};',
  '',
].join('\n');
writeFileSync(path.join(OUT_BASE, 'packUrls.js'), urlJs);

const report = {
  source: SRC, ...stats, modules: moduleKeys.length, records: recordCount, variants: variantCount,
  distinctNames: new Set([].concat(...moduleKeys.map(k => [...records.get(k).keys()]))).size,
  syscallNames: sysNames.length, syscallUniqueRows: uniqueRows, syscallDuplicateRows: dupRows, syscallConflicts: conflictRows, syscallRuns: runTotal,
  groupBuilds: GROUPS.map((g, i) => `${g.join('/')}: ${groupBuilds[i].length}`),
  shards: shards.length,
  totalGz: files.reduce((a, f) => a + f.gz, 0),
};
console.log(JSON.stringify(report, null, 2));
for (const f of files.slice(0, 2)) console.log(`${f.file}\traw ${f.raw}\tgz ${f.gz}\tsha256 ${f.sha}`);
if (STATS) {
  for (const s of shardInfo) console.log(`${s.id}\tmodules ${s.modules}\tfunctions ${s.functions}\traw ${s.raw}\tgz ${s.gz}`);
  console.log('largest modules (own gzip size):');
  for (const [k, v] of [...alone].sort((a, b) => b[1] - a[1]).slice(0, 30)) console.log(`  ${k}\t${v}`);
}
