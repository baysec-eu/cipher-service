/**
 * Windows Jump List parser (category 'forensic_artifacts').
 *
 * *.automaticDestinations-ms: an OLE compound file whose numbered streams are
 * shell links and whose DestList stream (format version 1 on Windows 7 / 8,
 * 3 and 4 on Windows 10 / 11) records, per entry, the path, last access time,
 * access count, pin state, host name and object ids (the file droid is a
 * version 1 UUID carrying a MAC address and a creation time).
 * *.customDestinations-ms: categories of concatenated shell links (tasks and
 * custom categories), each closed by the 0xBABFFBAB footer.
 *
 * Reuses the compound-file reader and the shell-link parser of the document
 * pack. Link scanning is linear in the file size and bounded in count.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { readInput, headMatches, Report, isEmptyInput, warningLines } from './input.js';
import { isCFB, parseCFB, readStream } from '../docs/cfb.js';
import { parseLnk } from '../docs/lnk.js';

const MAX_LINKS = 20000;
const LNK_SIG = [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];

function u16(b, o) { return (o >= 0 && o + 1 < b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o >= 0 && o + 3 < b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
function i32(b, o) { const v = u32(b, o); return v >= 0x80000000 ? v - 0x100000000 : v; }
function u64(b, o) { return BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n); }
function f32(b, o) { return o + 4 <= b.length ? new DataView(b.buffer, b.byteOffset + o, 4).getFloat32(0, true) : 0; }
function wstr(b, o, n) { let s = ''; for (let i = 0; i < n && o + i * 2 + 1 < b.length; i++) s += String.fromCharCode(u16(b, o + i * 2)); return s; }
function astr(b, o, n) { let s = ''; for (let i = 0; i < n && o + i < b.length && b[o + i]; i++) s += String.fromCharCode(b[o + i]); return s; }

function filetime(v) {
  if (v === 0n) return null;
  const d = new Date(Number(v / 10000n) - 11644473600000);
  if (isNaN(d.getTime())) return `(invalid FILETIME 0x${v.toString(16)})`;
  return d.toISOString().slice(0, 19) + '.' + String(Number(v % 10000000n)).padStart(7, '0') + 'Z';
}

/** GUID (little-endian fields) with version 1 decoding. */
export function decodeGuid(b, o) {
  const h = (i) => b[o + i].toString(16).padStart(2, '0');
  const d1 = u32(b, o), d2 = u16(b, o + 4), d3 = u16(b, o + 6);
  const s = `{${d1.toString(16).padStart(8, '0')}-${d2.toString(16).padStart(4, '0')}-${d3.toString(16).padStart(4, '0')}-${h(8)}${h(9)}-${h(10)}${h(11)}${h(12)}${h(13)}${h(14)}${h(15)}}`;
  const version = d3 >> 12;
  const out = { guid: s, version };
  if (version === 1) {
    const t = (BigInt(d3 & 0x0fff) << 48n) | (BigInt(d2) << 32n) | BigInt(d1);
    // UUID time: 100 ns ticks since 1582-10-15; as FILETIME ticks since 1601 that is t - 0x0146bf33e42c000
    out.time = filetime(t - 0x146bf33e42c000n);
    out.clockSeq = ((b[o + 8] & 0x3f) << 8) | b[o + 9];
    out.mac = [10, 11, 12, 13, 14, 15].map(h).join(':');
  }
  return out;
}

function lnkSummary(bytes) {
  const r = parseLnk(bytes);
  if (r.error) return { error: r.error };
  const li = r.linkInfo || {};
  const tracker = (r.extraBlocks || []).find((x) => x.name === 'TrackerDataBlock');
  return {
    target: r.target || '', arguments: r.strings.arguments, description: r.strings.name, workingDir: r.strings.workingDir, iconLocation: r.strings.iconLocation,
    created: filetime(u64(bytes, 0x1c)), accessed: filetime(u64(bytes, 0x24)), modified: filetime(u64(bytes, 0x2c)), fileSize: r.header.fileSize,
    volume: li.volume ? `${li.volume.driveType}, serial ${li.volume.serial}${li.volume.label ? ', label "' + li.volume.label + '"' : ''}` : null,
    network: li.network ? (li.network.netNameUnicode || li.network.netName) : null,
    machineId: tracker && tracker.fields ? tracker.fields.machineId : null,
    endOffset: r.endOffset, warnings: r.warnings,
  };
}

/** Parse a DestList stream. */
export function parseDestList(d) {
  const res = { warnings: [], entries: [] };
  if (d.length < 32) { res.error = `DestList stream is ${d.length} bytes, shorter than its 32-byte header`; return res; }
  res.version = u32(d, 0); res.count = u32(d, 4); res.pinned = u32(d, 8); res.lastEntry = u32(d, 16); res.revision = u64(d, 24);
  const v1 = res.version === 1;
  if (![1, 2, 3, 4, 5, 6].includes(res.version)) res.warnings.push(`unknown DestList version ${res.version}; parsed with the ${res.version > 1 ? 'Windows 10' : 'Windows 7'} layout`);
  let p = 32;
  for (let i = 0; i < res.count; i++) {
    // layout: 88 entry number, 92 unknown, 96 access score (v1 float), 100 last modification FILETIME, 108 pin;
    // v1: 112 path length, 114 path; v2+: 112 unknown, 116 access count, 120 unknown (8), 128 path length, 130 path, 4 trailing bytes
    const pathOff = v1 ? 114 : 130;
    if (p + pathOff > d.length) { res.warnings.push(`entry ${i}: header runs past the end of the stream (${res.count} declared)`); break; }
    const len = u16(d, p + pathOff - 2);
    const size = pathOff + len * 2 + (v1 ? 0 : 4);
    if (p + pathOff + len * 2 > d.length) { res.warnings.push(`entry ${i}: path of ${len} characters runs past the end of the stream`); break; }
    const e = {
      index: i, offset: p,
      volumeDroid: decodeGuid(d, p + 8), fileDroid: decodeGuid(d, p + 24), birthVolumeDroid: decodeGuid(d, p + 40), birthFileDroid: decodeGuid(d, p + 56),
      hostname: astr(d, p + 72, 16), entryId: u32(d, p + 88),
      lastAccess: filetime(u64(d, p + 100)), pin: i32(d, p + 108),
      path: wstr(d, p + pathOff, len),
    };
    if (v1) { e.accessCount = f32(d, p + 96); e.accessScore = true; }
    else e.accessCount = u32(d, p + 116);
    e.stream = e.entryId.toString(16);
    res.entries.push(e);
    p += size;
  }
  if (p < d.length - 3 && res.entries.length === res.count) res.warnings.push(`${d.length - p} bytes after the last DestList entry`);
  return res;
}

/** Shell-link signature finder with a forward cache, so repeated searches stay linear overall. */
function sigFinder(b) {
  let cFrom = -1, cAt = -1;
  return (from) => {
    if (cFrom >= 0 && from >= cFrom && (cAt < 0 || from <= cAt)) return cAt;
    let at = -1;
    outer: for (let i = from; i + LNK_SIG.length <= b.length; i++) {
      if (b[i] !== 0x4c) continue;
      for (let k = 1; k < LNK_SIG.length; k++) if (b[i + k] !== LNK_SIG[k]) continue outer;
      at = i; break;
    }
    cFrom = from; cAt = at;
    return at;
  };
}
function findSig(b, from) { return sigFinder(b)(from); }

/** Parse the shell link at s, bounded by the next link signature. Returns {sum, end}. */
function linkAt(b, s, find) {
  const nx = find(s + 4);
  const end = nx < 0 ? Math.min(b.length, s + (4 << 20)) : nx;
  const sum = lnkSummary(b.subarray(s, end));
  return { sum, end: sum.error ? s + 4 : s + Math.max(4, sum.endOffset) };
}

/** customDestinations-ms */
export function parseCustomDestinations(b) {
  const res = { kind: 'custom', warnings: [], categories: [], links: 0 };
  if (b.length < 12) { res.error = 'File too small to be a customDestinations jump list (12-byte header).'; return res; }
  res.version = u32(b, 0); res.declaredCategories = u32(b, 4);
  const find = sigFinder(b);
  let p = 12;
  const footer = (q) => u32(b, q) === 0xbabffbab;
  const maxCats = Math.min(res.declaredCategories, 1000);
  if (res.declaredCategories > 1000) res.warnings.push(`header declares ${res.declaredCategories} categories; reading at most 1000`);
  for (let c = 0; c < maxCats && p + 4 <= b.length; c++) {
    const type = u32(b, p); p += 4;
    const cat = { index: c, type, typeName: ['custom category', 'known category', 'tasks'][type] || `type ${type}`, entries: [] };
    if (type === 0) { const n = u16(b, p); cat.name = wstr(b, p + 2, n); p += 2 + n * 2; }
    if (type === 1) { cat.knownId = u32(b, p); cat.name = { 1: 'Frequent', 2: 'Recent' }[cat.knownId] || `known category ${cat.knownId}`; p += 4; }
    if (type === 0 || type === 2) {
      const n = u32(b, p); p += 4;
      for (let k = 0; k < n; k++) {
        if (res.links >= MAX_LINKS) { res.warnings.push(`stopped after ${MAX_LINKS} links (limit); the rest of the file from 0x${p.toString(16)} was not examined`); break; }
        const s = find(p);
        if (s < 0) { res.warnings.push(`category ${c}: entry ${k} of ${n}: no shell link found`); break; }
        if (s - p > 16) res.warnings.push(`category ${c}: ${s - p} unexpected bytes before entry ${k} at 0x${p.toString(16)}`);
        const { sum, end } = linkAt(b, s, find);
        res.links++;
        if (sum.error) { res.warnings.push(`category ${c} entry ${k} at 0x${s.toString(16)}: ${sum.error}`); p = end; continue; }
        cat.entries.push({ offset: s, ...sum });
        p = end;
      }
    } else if (type !== 1) { res.warnings.push(`category ${c}: unknown category type ${type} at 0x${(p - 4).toString(16)}; category walk stopped`); res.categories.push(cat); break; }
    if (footer(p)) p += 4; else res.warnings.push(`category ${c}: footer 0xBABFFBAB not found at 0x${p.toString(16)}`);
    res.categories.push(cat);
  }
  if (p < b.length) {
    // links beyond the declared categories (appended or removed categories)
    let s = find(p);
    while (s >= 0) {
      if (res.links >= MAX_LINKS) { res.warnings.push(`stopped after ${MAX_LINKS} links (limit); the rest of the file from 0x${s.toString(16)} was not examined`); break; }
      const { sum, end } = linkAt(b, s, find);
      res.links++;
      if (!sum.error) (res.stray || (res.stray = [])).push({ offset: s, ...sum });
      s = find(end);
    }
  }
  return res;
}

export function parseJumpList(bytes) {
  if (isCFB(bytes)) {
    const res = { kind: 'automatic', warnings: [], streams: [] };
    const cfb = parseCFB(bytes);
    if (!cfb.ok) { res.error = 'Compound file could not be read: ' + (cfb.error || 'unknown error'); return res; }
    for (const w of cfb.warnings || []) res.warnings.push('compound file: ' + w);
    const streams = cfb.entries.filter((e) => e.typeCode === 2);
    const dl = streams.find((e) => e.name === 'DestList');
    if (dl) { res.destList = parseDestList(readStream(cfb, dl) || new Uint8Array(0)); for (const w of res.destList.warnings) res.warnings.push('DestList: ' + w); }
    else res.warnings.push('no DestList stream: entry metadata (access times, counts, pins) unavailable');
    for (const e of streams) {
      if (e.name === 'DestList') continue;
      const data = readStream(cfb, e) || new Uint8Array(0);
      const s = { name: e.name, size: data.length, ...lnkSummary(data) };
      res.streams.push(s);
    }
    const byStream = new Map(res.streams.map((s) => [s.name.toLowerCase(), s]));
    if (res.destList && res.destList.entries) {
      for (const en of res.destList.entries) { en.link = byStream.get(en.stream) || null; if (!en.link) res.warnings.push(`DestList entry ${en.entryId} has no stream "${en.stream}" (removed entry)`); }
      const used = new Set(res.destList.entries.map((e) => e.stream));
      res.orphans = res.streams.filter((s) => !used.has(s.name.toLowerCase()));
    } else res.orphans = res.streams;
    return res;
  }
  const custom = parseCustomDestinations(bytes);
  if (custom.error) return custom;
  if (custom.categories.some((c) => c.entries.length) || (custom.stray && custom.stray.length)) return custom;
  if (custom.version >= 1 && custom.version <= 5 && custom.declaredCategories === 0) { custom.empty = true; return custom; }
  if (custom.version >= 1 && custom.version <= 5 && custom.categories.length) return custom;
  return { error: 'Not a jump list: neither an OLE compound file (automaticDestinations-ms) nor a customDestinations-ms file (format version, categories, shell links).' };
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
function linkLines(L, s, pad) {
  if (s.error) { L.push(pad + 'shell link error: ' + s.error); return; }
  L.push(`${pad}target: ${printable(s.target) || '(not resolved)'}`);
  if (s.arguments !== undefined) L.push(`${pad}arguments: ${printable(s.arguments)}`);
  if (s.description !== undefined) L.push(`${pad}description: ${printable(s.description)}`);
  if (s.workingDir !== undefined) L.push(`${pad}working dir: ${printable(s.workingDir)}`);
  L.push(`${pad}target times: created ${s.created || '-'}, modified ${s.modified || '-'}, accessed ${s.accessed || '-'}; size ${s.fileSize}`);
  if (s.volume) L.push(`${pad}volume: ${printable(s.volume)}`);
  if (s.network) L.push(`${pad}network share: ${printable(s.network)}`);
  if (s.machineId) L.push(`${pad}link machine: ${printable(s.machineId)}`);
}

const isCfbHead = (h) => h.length >= 8 && h[0] === 0xd0 && h[1] === 0xcf && h[2] === 0x11 && h[3] === 0xe0 && h[4] === 0xa1 && h[5] === 0xb1 && h[6] === 0x1a && h[7] === 0xe1;
const isCustomHead = (h) => h.length >= 12 && u32(h, 0) >= 1 && u32(h, 0) <= 5;

export function jumplistParse(input) {
  if (isEmptyInput(input)) return 'Error: no input bytes supplied.';
  if (!headMatches(input, (h) => isCfbHead(h) || isCustomHead(h), 64)) return 'Error: Not a jump list: neither an OLE compound file (automaticDestinations-ms, signature D0 CF 11 E0) nor a customDestinations-ms header (format version 1-5).';
  let bytes; try { bytes = readInput(input, (h) => isCfbHead(h) || isCustomHead(h)); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes || !bytes.length) return 'Error: no input bytes supplied.';
  const res = parseJumpList(bytes);
  if (res.error) return 'Error: ' + res.error;
  const R = new Report();
  const L = [];
  const flush = () => { R.pushAll(L); L.length = 0; return !R.full; };
  if (res.kind === 'automatic') {
    title(L, 'Jump List (automaticDestinations-ms)');
    kv(L, 'File size', fmtSize(bytes.length));
    kv(L, 'Link streams', String(res.streams.length));
    const dl = res.destList;
    if (dl && !dl.error) {
      kv(L, 'DestList', `version ${dl.version} (${dl.version === 1 ? 'Windows 7 / 8' : 'Windows 10 / 11'}), ${dl.count} entries, ${dl.pinned} pinned, last entry id ${dl.lastEntry}`);
      if (dl.version === 1) kv(L, 'Notes', 'version 1 stores an MRU score (a float that ranks entries), not an access count');
      section(L, 'Entries (most recently modified first)');
      const ent = dl.entries.slice().sort((a, b) => String(b.lastAccess || '').localeCompare(String(a.lastAccess || '')));
      for (const e of ent) {
        L.push(`  [${e.entryId} / stream "${e.stream}"] ${printable(e.path)}`);
        L.push(`      last modified ${e.lastAccess || '-'}, ${e.accessScore ? 'MRU score ' + Number(e.accessCount.toPrecision(7)) : 'access count ' + e.accessCount}, ${e.pin >= 0 ? 'PINNED (position ' + e.pin + ')' : 'not pinned'}, host "${printable(e.hostname)}"`);
        const fd = e.fileDroid.version === 1 ? e.fileDroid : e.birthFileDroid;
        if (fd.version === 1) L.push(`      file object id ${fd.guid}: MAC ${fd.mac}, created ${fd.time}`);
        if (e.birthFileDroid.guid !== e.fileDroid.guid) L.push(`      birth object id ${e.birthFileDroid.guid} differs (file moved between volumes or machines)`);
        if (e.link) linkLines(L, e.link, '      '); else L.push('      (stream missing)');
        if (!flush()) break;
      }
    } else if (dl) L.push('  DestList: ' + dl.error);
    if (res.orphans.length) { section(L, 'Link streams without a DestList entry'); for (const s of res.orphans) { L.push(`  stream "${printable(s.name)}" (${s.size} bytes)`); linkLines(L, s, '      '); if (!flush()) break; } }
  } else {
    title(L, 'Jump List (customDestinations-ms)');
    kv(L, 'File size', fmtSize(bytes.length));
    kv(L, 'Categories', `${res.categories.length} (header: ${res.declaredCategories}, format version ${res.version})`);
    if (res.empty) kv(L, 'Notes', 'the list is empty: the header declares no categories');
    for (const c of res.categories) {
      section(L, `Category ${c.index}: ${c.typeName}${c.name ? ' "' + printable(c.name) + '"' : ''} (${c.entries.length} entries)`);
      for (const e of c.entries) { L.push(`  link @0x${e.offset.toString(16)}`); linkLines(L, e, '      '); if (!flush()) break; }
      if (R.full) break;
    }
    if (!R.full && res.stray && res.stray.length) { section(L, `Links outside the declared categories (${res.stray.length})`); for (const e of res.stray) { L.push(`  link @0x${e.offset.toString(16)}`); linkLines(L, e, '      '); if (!flush()) break; } }
  }
  flush();
  for (const w of warningLines(res.warnings, printable)) { L.push(w); if (!flush()) break; }
  flush();
  if (R.full) return R.toString() + '\n\nOutput stopped: the report reached the ' + (R.len / 1048576).toFixed(0) + ' MB limit.';
  return R.toString();
}

export const OPS = guardOps([
  { id: 'jumplist_parse', name: 'Jump List Parse', category: 'forensic_artifacts', func: jumplistParse, params: [] },
]);
export const PARAMS = {};
