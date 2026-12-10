// Disassembly listing for the File Analyzer's Disassembly tab. Runs inside a
// Web Worker. The listing is a compact index (typed arrays: address, size,
// flags, direct target, function id); instruction text is decoded lazily for
// the rows the view asks for, so memory stays small on very large binaries.
// Searches, the observation scan and data cross-references run in bounded
// steps the view drives (progress and cancel live in the view).

import { parseMachO } from '../../../lib/binary/machoParser.js';
import { demangle } from '../../../lib/binary/demangle.js';
import {
  detectFormat, getEngine, imageContext, machoCpuSubtype, SOURCE_LABELS, resolveSelection,
} from '../../../lib/disasm/index.js';
import { buildIndex, decodeRange, findFunctionStarts, thunkNamesOf, exactIndex, containingIdx, toFunctionList, F, HEURISTIC } from '../../../lib/disasm/decode.js';
import { annotate, findingsFor, describeRef } from '../../../lib/disasm/disassemble.js';

const BLOCK = 256;           // instructions per decoded block (the view's row cache is coarser)
const CACHE_BLOCKS = 48;     // decoded blocks kept (LRU)
const FULL_SCAN_LIMIT = 600000; // up to this many instructions the observation scan runs during the build
const SCAN_STEP = 60000;     // instructions per observation-scan step
const SEARCH_STEP = 40000;   // instructions per search step
const MAX_DATA_REFS = 3000000;
const IMPORT_RE = /^[\w.-]+\.(?:dll|drv|sys|exe|ocx|cpl)!(\S+)$/i;

const yieldNow = () => new Promise((r) => setTimeout(r, 0));
// demangled display name; the Rust legacy hash suffix (::h + 16 hex) is dropped
const dm = (n) => { if (!n) return ''; let d; try { d = demangle(n) || n; } catch { d = n; } return d.replace(/::h[0-9a-f]{16}$/, ''); };

class Listing {
  /** Index of the instruction containing `a`, or -1. */
  find(a) { return containingIdx(this, a); }
}

/**
 * Disassemble a whole PE / ELF / Mach-O (or raw bytes when opts.raw is set).
 * onProgress({ fraction, phase }). Returns { summary, listing } or { summary } on failure.
 */
export async function buildListing(bytes, opts = {}, onProgress = () => {}) {
  const eng = await getEngine();
  if (!eng.available) return { summary: { ok: false, unavailable: true } };
  const fmt = opts.raw ? null : detectFormat(bytes);
  const warnings = [];
  let archSel, secs, symbols = new Map(), entry = null, format = fmt, slices = null, slice = null, seeds = [];
  let fnInput = [], heuristics = true, readString = null;
  if (opts.raw || !fmt) {
    const base = Number(opts.base || 0) || 0;
    archSel = { arch: opts.arch || 'x86', mode: opts.mode || '64' };
    secs = [{ name: 'raw', va: base, off: 0, len: bytes.length }];
    entry = base; format = 'raw';
  } else {
    if (fmt === 'macho-fat') {
      const mo = parseMachO(bytes);
      if (!mo.error && mo.fat) {
        slices = (mo.arches || []).map((a) => {
          const st = a.slice && !a.slice.error ? machoCpuSubtype(bytes, a.slice, a.offset) : null;
          return { value: a.cpuName, label: /arm64/i.test(a.cpuName || '') && st != null && (st & 0xff) === 2 ? 'arm64e' : a.cpuName };
        });
      }
    }
    const want = String(opts.sliceCpu || '').toLowerCase();
    const ctx = imageContext(bytes, want ? { sliceCpu: want } : {});
    if (!ctx.ok) return { summary: { ok: false, error: (ctx.warnings || []).join(' ') || 'This file could not be disassembled.' } };
    archSel = ctx.archSel;
    warnings.push(...(ctx.warnings || []));
    symbols = ctx.symbols; seeds = ctx.seeds || []; entry = ctx.entry;
    fnInput = toFunctionList(ctx.functions); heuristics = ctx.heuristics; readString = ctx.readString;
    secs = (ctx.execs || []).map((x) => ({ name: x.name, va: x.va, off: x.bytes.byteOffset - bytes.byteOffset, len: x.bytes.length }));
    format = fmt === 'macho-fat' || fmt === 'macho' ? 'macho' : fmt;
    if (slices) {
      const m = /macho-fat \(([^)]+)\)/.exec(ctx.formatLabel || '');
      const hit = (want && slices.find((x) => String(x.value).toLowerCase() === want)) || (want && slices.find((x) => String(x.value).toLowerCase().includes(want)))
        || (m && slices.find((x) => x.label === m[1] || x.value === m[1])) || slices[0];
      slice = hit ? hit.value : null;
    }
  }
  if (archSel.error) return { summary: { ok: false, error: archSel.error } };
  const sel = resolveSelection(eng.table, archSel.arch, archSel.mode);
  if (sel.error) return { summary: { ok: false, error: sel.error } };

  // ---- compact index, one continuous sweep per section ------------------------
  secs.sort((a, b) => a.va - b.va);
  const bounds = [];
  if (entry != null) bounds.push(entry);
  for (const a of seeds) bounds.push(Number(a));
  for (const f of fnInput) bounds.push(f.address);
  const roots = [];
  if (entry != null) roots.push(entry);
  for (const a of seeds) roots.push(Number(a));
  for (const f of fnInput) if (f.source !== 'section') roots.push(f.address);
  const total = secs.reduce((a, s) => a + s.len, 0) || 1;
  const parts = [];
  let done = 0, last = 0;
  for (const sec of secs) {
    const sb = bytes.subarray(sec.off, sec.off + sec.len);
    const inSec = (a) => a >= sec.va && a < sec.va + sec.len;
    const ix = buildIndex(eng, sel, sb, sec.va, {
      bounds: bounds.filter(inSec), roots: roots.filter(inSec), validate: sec.len <= 4 << 20,
      onProgress: (fr) => { const now = Date.now(); if (now - last > 150) { last = now; onProgress({ fraction: Math.min(1, (done + fr * sec.len) / total), phase: sec.name }); } },
    });
    if (ix.error) { warnings.push(`${sec.name}: ${ix.error}`); continue; }
    if (ix.errors && ix.errors.length) warnings.push(...ix.errors.map((e) => `${sec.name}: ${e}`));
    parts.push({ sec, ix });
    done += sec.len;
    onProgress({ fraction: Math.min(1, done / total), phase: sec.name });
    await yieldNow();
  }
  const L = new Listing();
  const n = parts.reduce((a, p) => a + p.ix.n, 0);
  L.n = n;
  L.addr = new Float64Array(n); L.size = new Uint8Array(n); L.flags = new Uint8Array(n); L.target = new Float64Array(n);
  L.slot = new Map();
  const sections = [];
  let at = 0;
  for (const { sec, ix } of parts) {
    L.addr.set(ix.addr, at); L.size.set(ix.size, at); L.flags.set(ix.flags, at); L.target.set(ix.target, at);
    for (const [i, s] of ix.slot) L.slot.set(at + i, s);
    sections.push({ name: sec.name, va: sec.va, size: sec.len, off: sec.off, start: at, count: ix.n });
    at += ix.n;
  }
  parts.length = 0;
  L.sections = sections;
  L.bytes = bytes; L.sel = sel; L.eng = eng; L.symbols = symbols; L.readString = readString; L.entry = entry; L.seeds = seeds;
  L.syntax = 'intel';

  // ---- names, stubs and function starts ---------------------------------------
  const names = new Map(symbols);
  for (const f of fnInput) if (f.name && !names.has(f.address)) names.set(f.address, f.name);
  const thunkIdx = thunkNamesOf(L, names);
  L.thunks = new Map([...thunkIdx].map(([i, nm]) => [L.addr[i], nm]));
  L.names = names;
  const starts = findFunctionStarts(L, names, fnInput, { entry, seeds, heuristics }, thunkIdx);
  for (const [a, f] of starts) if (f.name && !names.has(a)) names.set(a, f.name);
  const fl = [...starts.values()].sort((a, b) => a.address - b.address);
  // function id of every instruction (the start at or before it)
  L.fnId = new Int32Array(n).fill(-1);
  for (let k = 0, i = 0; i < n; i++) {
    while (k + 1 < fl.length && fl[k + 1].address <= L.addr[i]) k++;
    if (fl.length && fl[k].address <= L.addr[i]) L.fnId[i] = k;
  }
  // direct callers per function
  const calls = new Int32Array(fl.length);
  const startIdx = new Map(fl.map((f, k) => [f.address, k]));
  for (let i = 0; i < n; i++) {
    if (!(L.flags[i] & F.CALL)) continue;
    const t = L.target[i];
    if (t === t) { const k = startIdx.get(t); if (k != null) calls[k]++; }
  }
  L.functions = fl;
  L.startIdx = startIdx;
  L.starts = starts;
  L.cache = new Map();
  L.dataFrom = null; L.dataTo = null; L.dataN = 0;
  L.scanPos = 0; L.scanDone = n === 0; L.findings = []; L.vocab = undefined;

  let entryIndex = entry != null ? exactIndex(L, entry) : -1;
  if (entryIndex < 0 && entry != null) entryIndex = L.find(entry);
  if (entryIndex < 0) { const t = sections.find((s) => /text/i.test(s.name) && s.count); entryIndex = t ? t.start : 0; }

  // observations and data references: during the build for ordinary sizes,
  // otherwise in steps driven by the view (dis.callers { op: 'scan' })
  if (n <= FULL_SCAN_LIMIT) {
    while (!L.scanDone) {
      scanStep(L, SCAN_STEP);
      onProgress({ fraction: 1, phase: 'observations' });
    }
  }

  const fnList = fl.map((f, k) => ({
    address: f.address, name: f.name || '', display: dm(f.name || ''), reason: f.reason, source: f.source || null,
    sourceLabel: (f.source && SOURCE_LABELS[f.source]) || f.reason || '', index: exactIndex(L, f.address), calls: calls[k],
    entry: entry != null && f.address === entry, stub: f.source === 'stub',
  })).filter((f) => f.index >= 0);
  onProgress({ fraction: 1, phase: 'done' });
  const r0 = L.sel;
  return {
    listing: L,
    summary: {
      ok: true, format, arch: archSel.arch, archLabel: [r0.archLabel, r0.modeLabel].filter(Boolean).join(', '), entry, entryIndex,
      total: n, sections, functions: fnList, findings: obsOut(L), scanDone: L.scanDone, slices, slice, warnings,
    },
  };
}

function obsOut(L) { return L.findings.map((f) => ({ ...f, index: exactIndex(L, f.address) >= 0 ? exactIndex(L, f.address) : L.find(f.address) })); }

function sectionOf(L, i) {
  let lo = 0, hi = L.sections.length - 1;
  while (lo <= hi) { const m = (lo + hi) >> 1, s = L.sections[m]; if (i < s.start) hi = m - 1; else if (i >= s.start + s.count) lo = m + 1; else return s; }
  return null;
}
function engineOf(L) {
  if (!L.cs) {
    L.cs = new L.eng.Capstone(L.sel.csArch, L.sel.csMode);
    if (L.sel.syntaxCapable) { try { L.cs.setOption(L.eng.Const.CS_OPT_SYNTAX, L.eng.Const.CS_OPT_SYNTAX_INTEL); } catch { /* default */ } }
  }
  return L.cs;
}

/** Decoded and annotated instructions [i0, i1) (one section at a time). */
function decode(L, i0, i1) {
  const out = [];
  let i = i0;
  while (i < i1) {
    const s = sectionOf(L, i);
    if (!s) break;
    const e = Math.min(i1, s.start + s.count);
    const sb = L.bytes.subarray(s.off, s.off + s.size);
    // decodeRange works on a section-relative view of the index
    const view = { n: s.count, addr: L.addr.subarray(s.start, s.start + s.count), size: L.size.subarray(s.start, s.start + s.count), flags: L.flags.subarray(s.start, s.start + s.count), target: L.target.subarray(s.start, s.start + s.count) };
    const raw = decodeRange(engineOf(L), L.sel, sb, s.va, view, i - s.start, e - s.start);
    const ins = annotate(raw, view, i - s.start, { arch: L.sel.archName, names: L.names, symbols: L.symbols, readString: L.readString, thunks: L.thunks });
    for (const x of ins) out.push(x);
    i = e;
  }
  return out;
}
function block(L, b) {
  let v = L.cache.get(b);
  if (v) { L.cache.delete(b); L.cache.set(b, v); return v; }
  v = decode(L, b * BLOCK, Math.min(L.n, (b + 1) * BLOCK));
  L.cache.set(b, v);
  while (L.cache.size > CACHE_BLOCKS) L.cache.delete(L.cache.keys().next().value);
  return v;
}
function insAt(L, i) { return block(L, Math.floor(i / BLOCK))[i % BLOCK]; }

// import name of a call / jump: through a named slot ("call [IAT]") or to a thunk
function importOf(L, i, ins) {
  const f = L.flags[i];
  if (!(f & (F.CALL | F.BRANCH))) return '';
  if (L.slot.has(i)) { const nm = L.names.get(L.slot.get(i)); if (nm && IMPORT_RE.test(nm)) return nm; }
  const t = L.target[i];
  if (t === t) { const nm = L.thunks.get(t); if (nm && IMPORT_RE.test(nm)) return nm; }
  if (ins && IMPORT_RE.test(ins.comment || '')) return ins.comment;
  return '';
}

/** Rows [from, to) as small objects for the view. */
export function rows(L, from, to) {
  const out = [];
  for (let i = Math.max(0, from); i < Math.min(L.n, to); i++) {
    const x = insAt(L, i);
    const tn = x.targetName || '';
    out.push({ i, a: L.addr[i], s: L.size[i], b: x.bytesHex, m: x.mnemonic, o: x.opStr, c: x.comment || '', cd: x.comment && !/^("|data 0x)/.test(x.comment) ? dm(x.comment) : '', f: L.flags[i], t: x.target, tn, tnd: dm(tn), imp: importOf(L, i, x), fn: L.fnId[i], d: x.dataRef == null ? null : x.dataRef });
  }
  return out;
}

function rowText(L, i, x) {
  return `${x.mnemonic} ${x.opStr} ${x.comment || ''} ${x.targetName || ''} ${dm(x.targetName || '')} ${importOf(L, i, x)}`.toLowerCase();
}

/**
 * One bounded step of a search for q (mnemonic, operands, names, strings).
 * Returns { i, next, scanned, fraction, done }: i >= 0 is the match; otherwise
 * call again with from = next and opts.scanned = scanned until done (the view
 * shows progress and can stop). The search wraps once around the listing.
 */
export function search(L, q, from, backwards, opts = {}) {
  // the worker protocol forwards (q, from, backwards): step state may ride on backwards
  if (backwards && typeof backwards === 'object') { opts = backwards; backwards = !!backwards.back; }
  const s = String(q || '').toLowerCase();
  if (!s || !L.n) return { i: -1, done: true, scanned: 0, fraction: 1 };
  // Pre-filter: once the scan has seen every instruction, a query that cannot
  // occur in instruction text is answered from the names, imports, strings and
  // data references alone, without decoding anything.
  if (L.scanDone && !opts.scanned && !canBeInstructionText(L, s)) {
    const hits = nameHits(L, s);
    if (!hits.length) return { i: -1, done: true, scanned: L.n, fraction: 1, prefiltered: true };
    let best = -1;
    if (!backwards) { best = hits.find((h) => h > from); if (best == null) best = hits[0]; }
    else { for (let k = hits.length - 1; k >= 0; k--) if (hits[k] < from) { best = hits[k]; break; } if (best < 0) best = hits[hits.length - 1]; }
    return { i: best, done: true, scanned: L.n, fraction: 1, prefiltered: true };
  }
  let scanned = opts.scanned || 0;
  let i = from;
  const step = Math.min(SEARCH_STEP, L.n - scanned);
  for (let k = 0; k < step; k++) {
    i = ((backwards ? i - 1 : i + 1) % L.n + L.n) % L.n;
    scanned++;
    if (rowText(L, i, insAt(L, i)).includes(s)) return { i, done: true, scanned, fraction: scanned / L.n };
  }
  if (scanned >= L.n) return { i: -1, done: true, scanned, fraction: 1 };
  return { i: -1, done: false, next: i, scanned, fraction: scanned / L.n };
}

// Can q be a substring of some instruction's mnemonic + operands? Every
// complete word of q must be a word seen in the listing (a word cut by the
// ends of q only a suffix / prefix / part of one); numbers always may.
const TEXT_CHARS = /^[a-z0-9 ,.[\]#+\-*!:{}^_]*$/;
function canBeInstructionText(L, q) {
  if (!L.vocab) return true;
  if (!TEXT_CHARS.test(q)) return false;
  const parts = q.split(/([^a-z0-9_.]+)/);
  const words = [];
  for (let k = 0; k < parts.length; k += 2) if (parts[k]) words.push({ w: parts[k], first: k === 0, last: k === parts.length - 1 });
  const voc = L.vocab;
  for (const { w, first, last } of words) {
    if (/^(0x[0-9a-f]*|[0-9][0-9a-f]*)$/.test(w)) continue;
    if (!first && !last) { if (!voc.has(w)) return false; continue; }
    let ok = false;
    for (const v of voc) { if (first && last ? v.includes(w) : first ? v.endsWith(w) : v.startsWith(w)) { ok = true; break; } }
    if (!ok) return false;
  }
  return true;
}
// rows whose names, import, string or data-reference text contain q (sorted)
function nameHits(L, q) {
  const has = (t) => !!t && (t.toLowerCase().includes(q) || dm(t).toLowerCase().includes(q));
  const tgt = new Set();
  for (const [a, nm] of L.names) if (has(nm)) tgt.add(a);
  for (const [a, nm] of L.thunks) if (has(nm)) tgt.add(a);
  const out = new Set();
  for (let i = 0; i < L.n; i++) {
    const t = L.target[i];
    if (t === t && tgt.has(t) && (L.flags[i] & (F.CALL | F.BRANCH))) out.add(i);
  }
  for (const [i, sl] of L.slot) if (tgt.has(sl)) out.add(i);
  const memo = new Map();
  for (let k = 0; k < L.dataN; k++) {
    const a = L.dataTo[k];
    let m = memo.get(a);
    if (m == null) { m = describeRef(a, L.symbols, L.names, null, L.readString).toLowerCase().includes(q); memo.set(a, m); }
    if (m) out.add(L.dataFrom[k]);
  }
  return [...out].sort((x, y) => x - y);
}

/**
 * callers(L, name)            call sites of an imported or named function
 * callers(L, { op: 'xref', address })  instructions that call, jump to or
 *                             reference `address` (data references come from
 *                             the observation scan)
 * callers(L, { op: 'scan' })  one step of the observation / data-reference scan
 */
export function callers(L, arg) {
  if (arg && typeof arg === 'object') {
    if (arg.op === 'scan') {
      const before = L.findings.length;
      if (!L.scanDone) scanStep(L, SCAN_STEP);
      return { done: L.scanDone, fraction: L.n ? L.scanPos / L.n : 1, findings: obsOut(L).slice(before), total: L.findings.length };
    }
    if (arg.op === 'xref') return xrefs(L, Number(arg.address));
    return [];
  }
  const want = String(arg || '').toLowerCase().replace(/^.*!/, '');
  const base = want.replace(/[aw]$/, '');
  const match = (nm) => { const x = String(nm || '').toLowerCase().replace(/^.*!/, ''); return x && (x === want || x === base || x.replace(/[aw]$/, '') === base); };
  const tset = new Set();
  for (const [a, nm] of L.names) if (match(nm) || match(dm(nm))) tset.add(a);
  for (const [a, nm] of L.thunks) if (match(nm)) tset.add(a);
  const out = [];
  for (let i = 0; i < L.n && out.length < 5000; i++) {
    const f = L.flags[i];
    if (!(f & (F.CALL | F.BRANCH)) || L.thunks.has(L.addr[i])) continue;
    const t = L.target[i];
    if ((t === t && tset.has(t)) || (L.slot.has(i) && tset.has(L.slot.get(i)))) { const x = insAt(L, i); out.push({ i, a: L.addr[i], text: `${x.mnemonic} ${x.opStr}` }); }
  }
  return out;
}

function xrefs(L, a) {
  const out = { address: a, calls: [], jumps: [], data: [], scanDone: L.scanDone };
  const fnName = (i) => { const k = L.fnId[i]; if (k < 0) return ''; const f = L.functions[k]; return dm(f.name) || `sub_${f.address.toString(16)}`; };
  for (let i = 0; i < L.n; i++) {
    const f = L.flags[i];
    if (!(f & (F.CALL | F.BRANCH)) || L.target[i] !== a) continue;
    (f & F.CALL ? out.calls : out.jumps).push(i);
    if (out.calls.length + out.jumps.length > 2000) break;
  }
  for (let k = 0; k < L.dataN && out.data.length < 2000; k++) if (L.dataTo[k] === a) out.data.push(L.dataFrom[k]);
  const item = (i) => ({ i, a: L.addr[i], fn: fnName(i) });
  return { ...out, calls: out.calls.map(item), jumps: out.jumps.map(item), data: out.data.map(item) };
}

// one step of the observation / data-reference scan, ending at a function start
function scanStep(L, budget) {
  if (L.scanDone) return;
  const i0 = L.scanPos;
  const s = sectionOf(L, i0);
  if (!s) { L.scanDone = true; return; }
  let i1 = Math.min(s.start + s.count, i0 + budget);
  if (i1 < s.start + s.count) { const k = L.fnId[i1]; let j = i1; while (j < s.start + s.count && j < i1 + 20000 && L.fnId[j] === k) j++; i1 = j; }
  const ins = decode(L, i0, i1);
  const fs = findingsFor(ins, L.starts, L.sel.archName, { entry: L.entry, seeds: L.seeds, mode: L.sel.modeName, symbols: L.symbols });
  for (const f of fs) L.findings.push(f);
  for (let k = 0; k < ins.length; k++) {
    const d = ins[k].dataRef;
    if (d == null) continue;
    if (!L.dataFrom) { L.dataFrom = new Int32Array(65536); L.dataTo = new Float64Array(65536); }
    if (L.dataN >= MAX_DATA_REFS) break;
    if (L.dataN === L.dataFrom.length) {
      const nf = new Int32Array(L.dataN * 2); nf.set(L.dataFrom); L.dataFrom = nf;
      const nt = new Float64Array(L.dataN * 2); nt.set(L.dataTo); L.dataTo = nt;
    }
    L.dataFrom[L.dataN] = i0 + k; L.dataTo[L.dataN] = d; L.dataN++;
  }
  // words of the instruction text (for the search pre-filter); numbers are not kept
  if (L.vocab !== null) {
    if (!L.vocab) L.vocab = new Set();
    for (const x of ins) {
      for (const w of `${x.mnemonic} ${x.opStr}`.toLowerCase().split(/[^a-z0-9_.]+/)) if (w && !/^(0x[0-9a-f]*|[0-9][0-9a-f]*)$/.test(w)) L.vocab.add(w);
    }
    if (L.vocab.size > 200000) L.vocab = null; // implausible vocabulary: no pre-filter
  }
  L.scanPos = i1;
  if (i1 >= L.n) L.scanDone = true;
}

/** Plain-text listing of rows [from, to]. */
export function text(L, from, to) {
  const lines = [];
  for (let i = Math.max(0, from); i <= Math.min(L.n - 1, to); i++) {
    const x = insAt(L, i);
    const imp = importOf(L, i, x);
    const note = imp || x.targetName || x.comment;
    lines.push(`${L.addr[i].toString(16).padStart(8, '0')}  ${x.bytesHex.padEnd(20)}  ${x.mnemonic} ${x.opStr}${note ? `    ; ${note}` : ''}`);
  }
  return lines.join('\n');
}

export { HEURISTIC, describeRef };
