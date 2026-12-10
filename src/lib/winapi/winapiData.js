// WinAPI data loader (lazy). Packs are static same-origin assets built by
// scripts/build-winapi-pack.mjs from the Baysec WinAPI dataset (data dated
// 2024-08-22). They are fetched only when a WinAPI feature runs and decoded
// with the platform DecompressionStream; in Node (tests) they are read from
// disk and decoded with node:zlib. Nothing derived from an analysed file is
// ever sent anywhere: the only network requests are the pack files themselves.
//
// Works in the browser main thread, in a module Worker and in Node.

import { Reader, KIND, readFrontCoded, cmp, PACK_VERSION, PACK_DATE } from './packCodec.js';
import { parseRet, parseParam, linkSource, isTruncated } from './winapiParse.js';

export { PACK_VERSION, PACK_DATE };

export const ARCHES = ['x86', 'x64'];
export const TABLES = ['ntoskrnl', 'win32k'];
// win32k service numbers are stored exactly as in the source, i.e. including the
// 0x1000 table bit (for example 0x100a, never 0x0a, for a win32k service).
export const WIN32K_TABLE_BIT = 0x1000;
const GROUPS = [['x86', 'ntoskrnl'], ['x86', 'win32k'], ['x64', 'ntoskrnl'], ['x64', 'win32k']];

// Node (also when a test polyfills window/self): read the packs from disk.
// Browser bundles have no `process`, so main thread and Workers take the fetch path.
const isNode = () => typeof process !== 'undefined' && !!(process.versions && process.versions.node);

async function gunzip(bytes) {
  // A server may add Content-Encoding for .gz files; the browser then hands over
  // the already decompressed pack: detect it by its magic.
  if (bytes[0] === 0x42 && bytes[1] === 0x53 && bytes[2] === 0x57 && bytes[3] === 0x41) return bytes;
  if (!(bytes[0] === 0x1f && bytes[1] === 0x8b)) throw new Error('WinAPI data pack is not gzip data.');
  if (typeof DecompressionStream !== 'undefined' && !isNode()) {
    const ds = new DecompressionStream('gzip');
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import(/* @vite-ignore */ 'node:zlib');
  return new Uint8Array(zlib.gunzipSync(bytes));
}

async function fetchPack(file) {
  if (isNode()) {
    const fs = await import(/* @vite-ignore */ 'node:fs');
    return new Uint8Array(fs.readFileSync(new URL(`./packs/${file}`, import.meta.url)));
  }
  const urls = await import('./packUrls.js');
  let url;
  if (file === 'syscalls.bin.gz') url = urls.syscallsUrl;
  else if (file === 'exports.bin.gz') url = urls.exportsUrl;
  else url = urls.shardUrls[file.replace(/\.bin\.gz$/, '')];
  if (!url) throw new Error(`WinAPI data pack ${file} is not part of this build.`);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`WinAPI data pack ${file} could not be loaded (${res.status}).`);
  return new Uint8Array(await res.arrayBuffer());
}

const cache = new Map(); // file -> Promise<decoded>
function cached(file, decode) {
  if (!cache.has(file)) {
    const p = fetchPack(file).then(gunzip).then(decode);
    p.catch(() => cache.delete(file)); // allow a retry after a failed fetch
    cache.set(file, p);
  }
  return cache.get(file);
}

function checkHeader(r, kind) {
  const h = r.header(kind);
  if (h.version !== PACK_VERSION) throw new Error(`WinAPI data pack version ${h.version} does not match loader ${PACK_VERSION}.`);
  return h;
}

// ------------------------------------------------------------------ syscalls

/** Decode the raw (gunzipped) syscall pack into a SyscallDb. Exported for tests. */
export function decodeSyscalls(raw) {
  const r = new Reader(raw);
  const header = checkHeader(r, KIND.syscalls);
  const nb = r.varint();
  const builds = [];
  for (let i = 0; i < nb; i++) builds.push({ id: i, os: r.str(), sp: r.str(), label: r.str() });
  const names = readFrontCoded(r);
  const lowerIdx = new Map(names.map((n, i) => [n.toLowerCase(), i]));
  const groups = new Map();
  for (const [arch, table] of GROUPS) {
    const n = r.varint();
    const buildList = [];
    let b = 0;
    for (let i = 0; i < n; i++) { b += r.svarint(); buildList.push(b); }
    const byName = new Map();   // nameIdx -> [{ number, builds }]
    const byNumber = new Map(); // number -> Map(nameIdx -> builds[])
    const perBuild = new Map(buildList.map(x => [x, new Map()])); // build -> Map(number -> nameIdx)
    let prevFirst = 0;
    for (let ni = 0; ni < names.length; ni++) {
      const runs = r.varint();
      let end = 0, prevNum = prevFirst;
      const nums = new Map();
      for (let k = 0; k < runs; k++) {
        const start = end + r.varint();
        const len = r.varint();
        const num = prevNum + r.svarint();
        if (k === 0) prevFirst = num;
        if (start + len > buildList.length) throw new Error('WinAPI syscall pack is malformed.');
        prevNum = num;
        end = start + len;
        if (!nums.has(num)) nums.set(num, []);
        for (let p = start; p < end; p++) {
          const bid = buildList[p];
          nums.get(num).push(bid);
          perBuild.get(bid).set(num, ni);
        }
      }
      if (nums.size) {
        const list = [...nums].map(([number, bs]) => ({ number, builds: bs.sort((x, y) => x - y) })).sort((x, y) => x.builds[0] - y.builds[0]);
        byName.set(ni, list);
        for (const { number, builds: bs } of list) {
          if (!byNumber.has(number)) byNumber.set(number, new Map());
          byNumber.get(number).set(ni, bs);
        }
      }
    }
    groups.set(`${arch}/${table}`, { buildList, buildSet: new Set(buildList), byName, byNumber, perBuild });
  }
  const g = (arch, table) => groups.get(`${arch}/${table}`) || null;
  const idxOf = (name) => lowerIdx.get(String(name).toLowerCase());
  return {
    date: header.date,
    version: header.version,
    builds,
    /** Every name that has syscall rows (original case, sorted). */
    allNames: () => names.slice(),
    /** Build ids for which the pack has a table for this arch. */
    buildsFor(arch, table) { const x = g(arch, table); return x ? x.buildList.slice() : []; },
    names(arch, table, number) {
      const x = g(arch, table);
      const m = x && x.byNumber.get(Number(number));
      if (!m) return [];
      return [...m].map(([ni, bs]) => ({ name: names[ni], builds: bs.slice() })).sort((a, b) => a.builds[0] - b.builds[0]);
    },
    name(arch, table, number, buildId) {
      const x = g(arch, table);
      const pb = x && x.perBuild.get(buildId);
      const ni = pb && pb.get(Number(number));
      return ni === undefined || ni === null ? null : names[ni];
    },
    number(arch, table, name, buildId) {
      const x = g(arch, table);
      const ni = idxOf(name);
      if (!x || ni === undefined) return null;
      const list = x.byName.get(ni) || [];
      for (const e of list) if (e.builds.includes(buildId)) return e.number;
      return null;
    },
    numbers(arch, table, name) {
      const x = g(arch, table);
      const ni = idxOf(name);
      if (!x || ni === undefined) return [];
      return (x.byName.get(ni) || []).map(e => ({ number: e.number, builds: e.builds.slice() }));
    },
    consistentBuilds(arch, pairs) {
      const ps = Array.isArray(pairs) ? pairs : [];
      const cand = new Set();
      for (const t of TABLES) { const x = g(arch, t); if (x) x.buildList.forEach(b => cand.add(b)); }
      const out = [];
      for (const b of [...cand].sort((p, q) => p - q)) {
        let ok = true;
        for (const { table, number } of ps) {
          const x = g(arch, table);
          if (!x || !x.buildSet.has(b) || !x.perBuild.get(b).has(Number(number))) { ok = false; break; }
        }
        if (ok) out.push(b);
      }
      return out;
    },
    /** Summarise build ids into contiguous ranges of the given arch/table build list. */
    ranges(arch, table, buildIds) {
      const x = g(arch, table);
      const order = x ? x.buildList : builds.map(b => b.id);
      const want = new Set(buildIds);
      const out = [];
      let cur = null;
      for (const b of order) {
        if (want.has(b)) {
          if (cur) { cur.to = b; cur.builds.push(b); } else { cur = { from: b, to: b, builds: [b] }; }
        } else if (cur) { out.push(cur); cur = null; }
      }
      if (cur) out.push(cur);
      // Ids not in this table's build list (should not happen) are listed singly.
      for (const b of buildIds) if (!order.includes(b)) out.push({ from: b, to: b, builds: [b] });
      return out.map(c => ({ ...c, label: c.from === c.to ? builds[c.from].label : `${builds[c.from].label} - ${builds[c.to].label}` }));
    },
  };
}

export function loadSyscalls() { return cached('syscalls.bin.gz', decodeSyscalls); }

// ------------------------------------------------------------------ exports

/** Decode the raw (gunzipped) exports pack into an ExportDb. Exported for tests. */
export function decodeExports(raw) {
  const r = new Reader(raw);
  const header = checkHeader(r, KIND.exports);
  const ns = r.varint();
  const shards = [];
  for (let i = 0; i < ns; i++) shards.push(r.str());
  const nm = r.varint();
  const modules = [];
  const display = new Map();
  const shardOf = new Map();
  const namesOf = new Map();
  const byLower = new Map(); // lowerName -> [moduleKey]
  for (let i = 0; i < nm; i++) {
    const disp = r.str();
    const key = disp.toLowerCase();
    const si = r.varint();
    if (si >= shards.length) throw new Error('WinAPI exports pack is malformed.');
    const list = readFrontCoded(r);
    modules.push(key);
    display.set(key, disp);
    shardOf.set(key, shards[si]);
    namesOf.set(key, list);
    for (const n of list) {
      const l = n.toLowerCase();
      if (!byLower.has(l)) byLower.set(l, []);
      byLower.get(l).push(key);
    }
  }
  const resolve = (module) => {
    const k = String(module || '').toLowerCase().trim();
    if (namesOf.has(k)) return k;
    for (const ext of ['.dll', '.sys', '.exe', '.drv']) if (namesOf.has(k + ext)) return k + ext;
    return null;
  };
  return {
    date: header.date,
    version: header.version,
    modules,
    /** Resolve a module name (case-insensitive, extension optional) to its key, or null. */
    resolve,
    displayName(module) { const k = resolve(module); return k ? display.get(k) : null; },
    shardOf(module) { const k = resolve(module); return k ? shardOf.get(k) : null; },
    names(module) { const k = resolve(module); return k ? namesOf.get(k).slice() : []; },
    *all() { for (const k of modules) for (const name of namesOf.get(k)) yield { module: k, name }; },
    modulesOf(name) { return (byLower.get(String(name).toLowerCase()) || []).slice(); },
    get count() { let c = 0; for (const l of namesOf.values()) c += l.length; return c; },
  };
}

export function loadExports() { return cached('exports.bin.gz', decodeExports); }

// ------------------------------------------------------------------ signatures

function makeSig(module, moduleName, name, v, hasSyscall) {
  // Newer packs carry a clean ret plus call_conv / attributes from the source;
  // older ones only a ret string, so parse the convention out of it as a fallback.
  const parsed = parseRet(v.ret);
  const hasFields = v.callConv !== undefined || (v.attributes && v.attributes.length);
  const ret = hasFields ? v.ret.replace(/\s+/g, ' ').trim() : parsed.ret;
  const callconv = hasFields ? (v.callConv || '') : parsed.callconv;
  const attributes = hasFields ? (v.attributes || []) : parsed.attributes;
  const sources = [...new Set(v.links.map(linkSource))];
  return {
    module,
    moduleName,
    name,
    ret,
    callconv,
    attributes,
    retRaw: v.ret,
    params: v.params.map(p => { const x = parseParam(p); return { raw: x.raw, type: x.type, name: x.name, annotations: x.annotations }; }),
    documented: sources.includes('win32metadata'),
    source: sources.includes('win32metadata') ? 'win32metadata' : sources[0],
    sources,
    links: v.links.slice(),
    truncated: isTruncated(v.params),
    hasSyscall,
  };
}

/** Decode a raw (gunzipped) signature shard: Map(moduleKey -> Map(lowerName -> Sig[])). Exported for tests. */
export function decodeShard(raw, displayNames) {
  const r = new Reader(raw);
  checkHeader(r, KIND.signatures);
  const nl = r.varint();
  const links = [];
  for (let i = 0; i < nl; i++) links.push(r.str());
  const nm = r.varint();
  const out = new Map();
  for (let i = 0; i < nm; i++) {
    const key = r.str();
    const disp = (displayNames && displayNames(key)) || key;
    const nf = r.varint();
    const m = new Map();
    let prev = '';
    for (let f = 0; f < nf; f++) {
      const p = r.varint();
      if (p > prev.length) throw new Error('WinAPI signature pack is malformed.');
      const name = prev.slice(0, p) + r.str();
      prev = name;
      const vc = r.varint();
      const hasSyscall = (vc & 1) === 1;
      const nv = Math.floor(vc / 2);
      const sigs = [];
      for (let k = 0; k < nv; k++) {
        const lc = r.varint();
        const ls = [];
        for (let j = 0; j < lc; j++) {
          const li = r.varint();
          if (li >= links.length) throw new Error('WinAPI signature pack is malformed.');
          ls.push(links[li]);
        }
        const ret = r.str();
        const callConv = r.str();
        const ac = r.varint();
        const attributes = [];
        for (let j = 0; j < ac; j++) attributes.push(r.str());
        const pc = r.varint();
        const params = [];
        for (let j = 0; j < pc; j++) params.push(r.str());
        sigs.push(makeSig(key, disp, name, { links: ls, ret, callConv, attributes, params }, hasSyscall));
      }
      m.set(name.toLowerCase(), sigs);
    }
    out.set(key, m);
  }
  return out;
}

/** Signatures of one module: Map(lowerName -> Sig[]). Unknown module -> empty Map. Only that module's shard is fetched. */
export async function loadSignatures(moduleName) {
  const ex = await loadExports();
  const key = ex.resolve(moduleName);
  if (!key) return new Map();
  const shard = ex.shardOf(key);
  const decoded = await cached(`${shard}.bin.gz`, (raw) => decodeShard(raw, (k) => ex.displayName(k)));
  return decoded.get(key) || new Map();
}

function variantsOf(name) {
  const out = [{ q: name, matchedAs: 'exact' }];
  const fallbacks = [];
  if (/^[A-Za-z_]\w*[a-z0-9_][AW]$/.test(name)) fallbacks.push({ q: name.slice(0, -1), matchedAs: 'without-AW-suffix' });
  else if (/^[A-Za-z_]\w*$/.test(name)) {
    fallbacks.push({ q: `${name}W`, matchedAs: 'with-W-suffix' });
    fallbacks.push({ q: `${name}A`, matchedAs: 'with-A-suffix' });
  }
  if (/^Nt[A-Z]/.test(name)) fallbacks.push({ q: `Zw${name.slice(2)}`, matchedAs: 'nt-zw-twin' });
  else if (/^Zw[A-Z]/.test(name)) fallbacks.push({ q: `Nt${name.slice(2)}`, matchedAs: 'nt-zw-twin' });
  return { exact: out, fallbacks };
}

/**
 * Look a function up by name (case-insensitive). Returns every signature variant
 * from every module that exports the exact name. When there is no exact match,
 * the A/W-stripped name (or the name plus W / A) and the Nt/Zw twin are tried;
 * each Sig carries `matchedAs` ('exact' | 'without-AW-suffix' | 'with-W-suffix' |
 * 'with-A-suffix' | 'nt-zw-twin'). With `moduleHint`, that module's variants come first.
 */
export async function lookupFunction(name, moduleHint) {
  const q = String(name || '').trim();
  if (!q) return [];
  const ex = await loadExports();
  const hintKey = moduleHint ? ex.resolve(moduleHint) : null;
  const { exact, fallbacks } = variantsOf(q);
  const collect = async (cands) => {
    const res = [];
    for (const { q: cq, matchedAs } of cands) {
      for (const mod of ex.modulesOf(cq)) {
        const map = await loadSignatures(mod);
        for (const s of map.get(cq.toLowerCase()) || []) res.push({ ...s, matchedAs });
      }
    }
    return res;
  };
  let res = await collect(exact);
  if (!res.length) res = await collect(fallbacks);
  const rank = (s) => (s.module === hintKey ? 0 : 4) + (s.truncated ? 2 : 0) + (s.documented ? 0 : 1);
  return res
    .map((s, i) => ({ s, i }))
    .sort((a, b) => rank(a.s) - rank(b.s) || cmp(a.s.module, b.s.module) || a.i - b.i)
    .map(x => x.s);
}

/** Format a Sig as a one-line C prototype. */
export function formatPrototype(sig) {
  const head = [sig.attributes && sig.attributes.length ? sig.attributes.join(' ') : '', sig.ret || '', sig.callconv || '', sig.name].filter(Boolean).join(' ');
  const ps = sig.params.map(p => p.raw.replace(/\s+/g, ' ').trim());
  return `${head}(${ps.join(', ')}${sig.truncated ? ' ...' : ''})`;
}

/** Drop decoded packs from memory (tests). */
export function clearWinapiCache() { cache.clear(); }
