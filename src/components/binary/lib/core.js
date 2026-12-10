// Analysis core for the File analyzer. Runs inside a Web Worker (see
// ../analysis.worker.js) and in Node tests. Pure functions over Uint8Array;
// results are emitted piece by piece through `emit(key, value)` so the view
// can render each part as soon as it is ready.

import * as fileIdentifyModule from '../../../lib/binary/fileIdentify.js';
import { computeImphash } from '../../../lib/binary/peParser.js';
import { ssdeepHashBytes } from '../../../lib/forensics/forensicsOps.js';
import { analyzeWinCapabilities, listSuspiciousApis } from '../../../lib/binary/winCapabilities.js';
import { list7z } from './sevenZip.js';
import { proveRuntime } from '../../../lib/binary/runtimeProof.js';
import { detectFormat as utmpDetect } from '../../../lib/artifacts/utmp.js';

const CARVE_OPT_IN = new Set(['ntfs_mft', 'minidump', 'jumplist_auto', 'jumplist_custom', 'regf', 'regf_log', 'sqlite', 'sqlite_wal', 'sqlite_journal', 'evtx', 'prefetch', 'prefetch_mam', 'pcap', 'pcapng', 'snoop', 'ese', 'pst', 'vhd', 'vhdx', 'vmdk', 'qcow', 'vdi', 'iso', 'udf', 'wim', 'dmg']);
import * as sqliteMod from '../../../lib/artifacts/sqlite.js';
import { bruteForceEncodings, decodeBytes, ENCODINGS } from '../../../lib/utilpack/codepages.js';

// Namespace import: the identification module is being extended in parallel.
export function identifyFile(bytes, name) {
  try {
    const fn = fileIdentifyModule.identifyFile || fileIdentifyModule.default;
    if (typeof fn === 'function') return launcherIdent(bytes, fn(bytes, name));
  } catch (e) { /* neutral result below */ }
  return basicIdentify(bytes, name);
}

// One-line launchers (powershell -enc ..., cmd /c, mshta, wscript, rundll32, regsvr32) are scripts,
// not plain text; a script extension on them is not a mismatch.
const LAUNCHERS = [
  [/^\s*(?:"?[^"\n]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?\s+[^\n]*?(?:^|\s)[-/](?:e|ec|en|enc|enco|encodedcommand|c|command|f|file|w|windowstyle|nop|noprofile|noni|noninteractive|ep|executionpolicy)\b/im, 'PowerShell launcher command', 'PowerShell'],
  [/^\s*(?:"?[^"\n]*[\\/])?cmd(?:\.exe)?"?\s+\/[ck]\s/im, 'cmd.exe launcher command', 'Batch'],
  [/^\s*(?:"?[^"\n]*[\\/])?(?:mshta|wscript|cscript|rundll32|regsvr32)(?:\.exe)?"?\s+\S/im, 'Windows script host / LOLBin launcher command', 'Command line'],
];
function launcherIdent(bytes, id) {
  // utmp / wtmp / btmp have no magic: recognised by record-layout plausibility (as the parser's auto-detection)
  if (id && id.family === 'unknown' && bytes.length >= 384) {
    try {
      const fmt = utmpDetect(bytes);
      // the parser's own detection decides (it requires several strong records); no second threshold here
      if (fmt) return { ...id, id: 'utmp', family: 'data', type: fmt === 'macos' ? 'macOS login records (utmpx)' : 'Linux login records (utmp / wtmp / btmp)', mime: 'application/octet-stream', how: `record layout ${fmt} plausible (score ${(utmpDetect.score || 0).toFixed(2)})`, confidence: 'medium' };
    } catch { /* not utmp */ }
  }
  if (!id || id.family !== 'text' || bytes.length > 65536) return id;
  let head = '';
  for (let i = 0; i < Math.min(bytes.length, 4096); i++) head += String.fromCharCode(bytes[i]);
  for (const [re, type, language] of LAUNCHERS) if (re.test(head)) return { ...id, id: 'launcher', family: 'script', type, language, mismatch: null, how: `${id.how ? `${id.how}; ` : ''}launcher syntax on the first line` };
  return id;
}

// Minimal identifier used only while the full identification module is not
// loadable (it is developed in parallel); enough to route the analysis.
export function basicIdentify(b, name = '') {
  const ext = (String(name).match(/\.([A-Za-z0-9_]{1,12})$/) || ['', ''])[1].toLowerCase();
  const R = (family, type, mime, extra = {}) => ({ family, type, mime, extensions: [], detail: '', how: extra.how || 'basic signature check', confidence: 'medium', extension: ext, mismatch: null, secondary: [], ...extra });
  const asc = (o, n) => String.fromCharCode(...b.subarray(o, o + n));
  if (!b.length) return R('unknown', 'Empty file', 'application/octet-stream', { how: 'zero bytes' });
  const k = exeKind(b);
  if (k === 'pe') return R('executable', 'Windows PE executable', 'application/vnd.microsoft.portable-executable', { how: 'MZ header with PE signature' });
  if (k === 'elf') return R('executable', 'ELF executable', 'application/x-elf', { how: 'ELF magic' });
  if (k === 'macho') return R('executable', 'Mach-O binary', 'application/x-mach-binary', { how: 'Mach-O magic' });
  if (b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5)) return R('archive', 'ZIP archive', 'application/zip', { container: 'zip', how: 'PK local header' });
  if (b[0] === 0x1f && b[1] === 0x8b) return R('archive', 'Gzip compressed data', 'application/gzip', { container: 'gzip', how: 'gzip magic 1f 8b' });
  if (b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd) return R('archive', 'Zstandard compressed data', 'application/zstd', { container: 'zstd', how: 'zstd frame magic' });
  if (b.length > 262 && asc(257, 5) === 'ustar') return R('archive', 'TAR archive', 'application/x-tar', { container: 'tar', how: 'ustar magic at 257' });
  if (asc(0, 8) === '\x89PNG\r\n\x1a\n') return R('image', 'PNG image', 'image/png', { how: 'PNG signature' });
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return R('image', 'JPEG image', 'image/jpeg', { how: 'JPEG SOI marker' });
  if (asc(0, 4) === 'GIF8') return R('image', 'GIF image', 'image/gif', { how: 'GIF signature' });
  if (asc(0, 5) === '%PDF-') return R('document', 'PDF document', 'application/pdf', { how: '%PDF- header' });
  if (b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) return R('document', 'OLE2 compound file', 'application/x-ole-storage', { how: 'compound file signature' });
  if (b[0] === 0x4c && b[1] === 0 && b[4] === 0x01 && b[5] === 0x14) return R('shortcut', 'Windows shortcut (LNK)', 'application/x-ms-shortcut', { how: 'shell link header' });
  let bad = 0;
  const n = Math.min(b.length, 65536);
  for (let i = 0; i < n; i++) { const c = b[i]; if (c === 0 || (c < 9 || (c > 13 && c < 32))) bad++; }
  if (bad / n < 0.01) {
    const t = new TextDecoder('utf-8').decode(b.subarray(0, n));
    const lang = { ps1: 'PowerShell script', psm1: 'PowerShell script', bat: 'Windows batch script', cmd: 'Windows batch script', js: 'JavaScript source', vbs: 'VBScript', py: 'Python source', sh: 'Shell script', hta: 'HTML Application (HTA)' }[ext];
    if (/^\s*(<!DOCTYPE html|<html)/i.test(t)) return R('document', 'HTML document', 'text/html', { how: 'HTML markup' });
    if (/^Received:|^From:|^Return-Path:/m.test(t.slice(0, 2000)) && /^Subject:/m.test(t)) return R('email', 'Email message', 'message/rfc822', { how: 'RFC 5322 headers' });
    if (/^-----BEGIN /.test(t.trim())) return R('certificate', 'PEM block', 'application/x-pem-file', { how: 'PEM armor' });
    if (lang) return R('script', lang, 'text/plain', { how: `text with a .${ext} name`, language: lang });
    return R('text', 'Plain text', 'text/plain', { how: 'printable text' });
  }
  return R('unknown', 'Unrecognised binary data', 'application/octet-stream', { how: 'no known signature', confidence: 'low' });
}
import { md5Hex, sha256Hex, bytesToBase64 } from '../../../lib/binary/binUtils.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { parsePE } from '../../../lib/binary/peParser.js';
import { parseELF } from '../../../lib/binary/elfParser.js';
import { parseMachO } from '../../../lib/binary/machoParser.js';
import {
  detectCompilerPackerData, binaryCapabilitiesData, peParse, elfParse, machoParse,
  imphash, richHeaderHash, extractPdbPath, yaraGenerate, detectCompilerPacker, binaryCapabilities,
} from '../../../lib/binary/binaryAnalysis.js';
import { carveScanStrict, stringsFromBytes, entropyBlocks } from '../../../lib/forensics/forensicsOps.js';
import { chunkInspectData } from '../../../lib/steganography/stegFormats.js';
import { openArchive, extractEntry, containerKind, listZip } from './archive.js';

/**
 * Nested archive accounting (zip bombs that nest): peek nested ZIP directories within a budget
 * (64 MB extracted, 3 s) and sum the declared sizes of the leaves across all levels.
 * Returns { total, maxDepth, archives, partial }.
 */
export function nestedExpansion(bytes, listing, budgetBytes = 64 * 1024 * 1024, budgetMs = 3000) {
  const t0 = Date.now();
  let budget = budgetBytes, total = 0, maxDepth = 1, archives = 0, partial = false;
  const walk = (b, l, depth) => {
    for (const e of l.entries) {
      if (e.isDir) continue;
      const size = e.size || 0;
      const maybeArchive = /\.(zip|jar|apk|xpi|nupkg|whl)$/i.test(e.path || '') || (size > 0 && size <= 1024 * 1024);
      if (!maybeArchive || depth >= 64 || e.encrypted || !e.supported) { total += size; continue; }
      if (Date.now() - t0 > budgetMs || budget <= 0 || size > 16 * 1024 * 1024) { total += size; partial = partial || depth < 64; continue; }
      let inner;
      try { inner = extractEntry(b, l, e.index, { limit: Math.min(16 * 1024 * 1024, budget) }).bytes; } catch { total += size; continue; }
      budget -= inner.length;
      let il = null;
      if (inner.length > 22 && inner[0] === 0x50 && inner[1] === 0x4b) { try { il = listZip(inner); } catch { il = null; } }
      if (il && il.entries && il.entries.length) { archives++; maxDepth = Math.max(maxDepth, depth + 1); walk(inner, il, depth + 1); continue; }
      // compressed streams and 7z: declared / header sizes, or a bounded streamed count
      const m = inner;
      if (m.length > 18 && m[0] === 0x1f && m[1] === 0x8b) {
        const isize = (m[m.length - 4] | (m[m.length - 3] << 8) | (m[m.length - 2] << 16)) + m[m.length - 1] * 0x1000000;
        if (isize / m.length <= 1032) { archives++; maxDepth = Math.max(maxDepth, depth + 1); total += isize; continue; }
      }
      if (m.length > 6 && m[0] === 0x37 && m[1] === 0x7a && m[2] === 0xbc && m[3] === 0xaf) {
        try { const l7 = list7z(m); if (l7.entries && l7.entries.length) { archives++; maxDepth = Math.max(maxDepth, depth + 1); total += l7.entries.reduce((x, e) => x + (e.size || 0), 0); continue; } } catch { /* unreadable header */ }
      }
      if ((m.length > 6 && m[0] === 0xfd && m[1] === 0x37 && m[2] === 0x7a && m[3] === 0x58) || (m.length > 4 && m[0] === 0x28 && m[1] === 0xb5 && m[2] === 0x2f && m[3] === 0xfd)) {
        const kind = m[0] === 0xfd ? 'xz' : 'zstd';
        try {
          const lim = Math.max(1, Math.min(budget, 64 * 1024 * 1024));
          const l = openArchive(m, kind, e.path || '', { autoLimit: lim, limit: lim });
          const sz = l.entries && l.entries[0] ? l.entries[0].size : null;
          archives++; maxDepth = Math.max(maxDepth, depth + 1);
          if (sz != null && !l.deferred) total += sz; else { total += lim; partial = true; }
          budget -= Math.min(lim, sz || lim);
          continue;
        } catch { /* fall through */ }
      }
      total += size;
    }
  };
  walk(bytes, listing, 1);
  // overlapping entries: several central-directory entries pointing at one local header (data reused)
  const byOff = new Map();
  for (const e of listing.entries || []) if (!e.isDir && e.localOffset != null) byOff.set(e.localOffset, (byOff.get(e.localOffset) || 0) + 1);
  const shared = [...byOff.values()].filter((n) => n > 1);
  const sharedEntries = shared.reduce((a, n) => a + n, 0);
  return { total, maxDepth, archives, partial, sharedEntries, sharedGroups: shared.length };
}
import { applicableAnalyzers, ANALYZERS } from './analyzerSpecs.js';

const hex = (u8) => Array.from(u8, (x) => x.toString(16).padStart(2, '0')).join('');

export function exeKind(b) {
  if (b.length >= 64 && b[0] === 0x4d && b[1] === 0x5a) {
    const lf = (b[0x3c] | (b[0x3d] << 8) | (b[0x3e] << 16) | (b[0x3f] << 24)) >>> 0;
    if (lf + 4 <= b.length && b[lf] === 0x50 && b[lf + 1] === 0x45 && b[lf + 2] === 0 && b[lf + 3] === 0) return 'pe';
    return null;
  }
  if (b.length >= 52 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'elf';
  if (b.length >= 28) {
    const m = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m)) return 'macho';
    if (m === 0xcafebabe || m === 0xcafebabf) {
      const n = ((b[4] << 24) | (b[5] << 16) | (b[6] << 8) | b[7]) >>> 0;
      if (n >= 1 && n <= 20) return 'macho';
    }
  }
  return null;
}

export async function hashes(bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  let s1 = null, s256 = null;
  if (subtle && bytes.length > 1 << 20) {
    try {
      s1 = hex(new Uint8Array(await subtle.digest('SHA-1', bytes)));
      s256 = hex(new Uint8Array(await subtle.digest('SHA-256', bytes)));
    } catch { s1 = null; s256 = null; }
  }
  return { md5: md5Hex(bytes), sha1: s1 || hex(sha1(bytes)), sha256: s256 || sha256Hex(bytes), size: bytes.length };
}
export function ssdeepOf(bytes) {
  try { return bytes.length ? ssdeepHashBytes(bytes) : null; } catch { return null; }
}

// Make a result safe for postMessage: drop functions, convert Maps and Sets,
// break cycles. Large typed arrays are kept (they clone cheaply).
export function sanitize(v, seen = new WeakSet(), depth = 0) {
  if (v === null || v === undefined) return v;
  const t = typeof v;
  if (t === 'function' || t === 'symbol') return undefined;
  if (t !== 'object') return v;
  if (ArrayBuffer.isView(v)) return v;
  if (v instanceof Date) return v.toISOString();
  // `seen` holds the ancestors only, so shared (non-cyclic) references are kept
  if (seen.has(v) || depth > 40) return '[cycle]';
  seen.add(v);
  let out;
  if (v instanceof Map) { out = {}; for (const [k, x] of v) out[String(k)] = sanitize(x, seen, depth + 1); }
  else if (v instanceof Set) out = Array.from(v, (x) => sanitize(x, seen, depth + 1));
  else if (Array.isArray(v)) out = v.map((x) => sanitize(x, seen, depth + 1));
  else {
    out = {};
    for (const k of Object.keys(v)) {
      if (k === 'model' || k === '_raw') continue;
      const x = sanitize(v[k], seen, depth + 1);
      if (x !== undefined) out[k] = x;
    }
  }
  seen.delete(v);
  return out;
}

// --- scripts and text -------------------------------------------------------

// Single-byte code pages for text that is not UTF-8: scored on a sample, best first.
function guessCodepages(bytes) {
  try {
    const sample = bytes.subarray(0, 65536);
    const cands = bruteForceEncodings(sample).flatMap((g) => g.encodings.map((id) => ({ id, score: g.score })))
      .filter((x) => !/^utf/.test(x.id) && ENCODINGS.some((e) => e.id === x.id && e.kind === 'sbcs')).slice(0, 12);
    // re-rank: high bytes should decode to letters of the script the ASCII part is written in
    let ascii = 0, latin = 0;
    for (const c of sample) if (c < 0x80) { ascii++; if ((c | 32) >= 97 && (c | 32) <= 122) latin++; }
    const latinText = ascii && latin / ascii > 0.4;
    const high = [];
    for (let i = 0; i < sample.length && high.length < 4096; i++) if (sample[i] >= 0x80) high.push(sample[i]);
    const hb = Uint8Array.from(high);
    for (const c of cands) {
      let t = '';
      try { t = decodeBytes(hb, c.id); } catch { c.rank = -1; continue; }
      let lat = 0, other = 0;
      for (const ch of t) { if (/[\u00c0-\u024f]/.test(ch)) lat++; else if (/\p{L}/u.test(ch)) other++; }
      c.rank = latinText ? lat * 2 + other * 0.25 : lat + other;
    }
    cands.sort((a, b) => b.rank - a.rank || b.score - a.score);
    return cands.slice(0, 8);
  } catch { return []; }
}

let lastEncoding = null; // { used, candidates } for the most recent decodeText call
function decodeText(bytes, ident) {
  lastEncoding = null;
  const enc = String((ident && ident.textEncoding) || (ident && ident.detail) || '');
  try {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes.subarray(2));
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes.subarray(2));
    if (/UTF-16LE/i.test(enc)) return new TextDecoder('utf-16le').decode(bytes);
    const t = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return t.replace(/^﻿/, '');
  } catch {
    // not UTF-8: pick the most plausible single-byte code page (Latin-2, Windows-1250, ...)
    const cands = guessCodepages(bytes);
    if (cands.length) {
      try { const t = decodeBytes(bytes, cands[0].id); lastEncoding = { used: cands[0].id, candidates: cands.map((c) => c.id) }; return t; } catch { /* fall through */ }
    }
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 0x8000)));
    lastEncoding = { used: 'iso-8859-1', candidates: [] };
    return s;
  }
}

function tryBase64(s) {
  const clean = s.replace(/\s+/g, '');
  if (clean.length % 4 === 1) return null;
  try {
    const bin = atob(clean.padEnd(Math.ceil(clean.length / 4) * 4, '='));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

function describeDecoded(b) {
  if (!b || !b.length) return null;
  const id = identifyFile(b, '');
  let text = null;
  // UTF-16LE text (PowerShell -EncodedCommand) or plain printable text
  if (b.length >= 4 && b[1] === 0 && b[3] === 0) {
    const t = new TextDecoder('utf-16le').decode(b);
    if (/^[\x09\x0a\x0d\x20-\x7e]*$/.test(t)) text = t;
  }
  if (text === null && id.family !== 'unknown') {
    let printable = 0;
    for (const c of b) if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) printable++;
    if (printable / b.length > 0.95) text = new TextDecoder('utf-8').decode(b);
  }
  return { type: text !== null && id.family === 'unknown' ? 'UTF-16LE text' : id.type, family: id.family, text, length: b.length };
}

export function analyzeScript(bytes, ident) {
  const text = decodeText(bytes, ident);
  const encInfo = lastEncoding;
  const lines = text.split(/\r\n|\r|\n/);
  let longest = 0, longestLine = 0;
  lines.forEach((l, i) => { if (l.length > longest) { longest = l.length; longestLine = i + 1; } });
  const nonSpace = text.replace(/\s/g, '');
  const ind = [];
  const count = (re) => { const m = text.match(re); return m ? m.length : 0; };
  let src = text, layerTag = '';
  const examples = (re, n = 1000000) => { const out = []; let m; const r = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'); while ((m = r.exec(src)) && out.length < n) { out.push({ offset: m.index, text: m[0].length > 400 ? `${m[0].slice(0, 400)} (${m[0].length} chars)` : m[0] }); if (m[0].length === 0) r.lastIndex++; } return out; };
  const add = (name, severity, re, hint) => { const ex = examples(re); if (ex.length) ind.push({ name: `${name}${layerTag}`, severity, count: ex.length, hint, matches: ex, layer: layerTag ? layerTag : undefined }); };
  const rules = () => {
  add('Dynamic code execution', 'high', /\b(?:eval|execScript|ExecuteGlobal|Execute)\s*\(|\bIEX\b|Invoke-Expression|\bInvoke-Command\b|new\s+Function\s*\(|\.Run\s*\(|ShellExecute|WScript\.Shell|Shell\.Application/gi, 'runs code built at run time or starts processes');
  add('Character-code arithmetic', 'medium', /String\.fromCharCode\s*\([^)]{0,2000}\)|\[char\]\s*\(?\s*\d+|\bChrW?\s*\(\s*\d+|\bchr\s*\(\s*\d+\s*[-+*^]/gi, 'builds strings from numeric codes to hide them');
  add('Hex / unicode escapes', 'low', /(?:\\x[0-9a-fA-F]{2}){4,}|(?:\\u[0-9a-fA-F]{4}){3,}|(?:%[0-9a-fA-F]{2}){6,}/g, 'escaped string literals');
  add('Base64 decoding', 'medium', /FromBase64String|atob\s*\(|base64_decode|b64decode|certutil\s+-decode|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}/gi, 'decodes embedded data');
  add('Download primitives', 'high', /DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer|XMLHTTP|WinHttpRequest|urlcache|bitsadmin|curl\s+[-\w]*\s*https?:|wget\s+https?:|URLDownloadToFile/gi, 'fetches content from the network');
  add('String splitting / concatenation', 'low', /(["'])[^"'\n]{1,3}\1\s*\+\s*(["'])[^"'\n]{1,3}\2(?:\s*\+\s*(["'])[^"'\n]{1,3}\3){3,}/g, 'many very short literals glued together');
  add('Caret / backtick escaping', 'low', /(?:\w\^){3,}\w|(?:\w`){3,}\w/g, 'batch caret or PowerShell backtick insertion to break signatures');
  add('Execution policy / hidden window', 'medium', /-(?:ExecutionPolicy|exec|ep)\s+(?:bypass|unrestricted)|-(?:w|win|WindowStyle)\s+(?:hidden|1)\b|(?:^|\s)-(?:nop|NoProfile|noni|NonInteractive)\b|\bvbHide\b|\.Run\s*\(?[^\n)]{1,400}?,\s*0\s*(?:,\s*(?:true|false|-?1|0)\s*)?\)?\s*$|\bSW_HIDE\b|CreateNoWindow\s*=\s*\$?true/gim, 'runs hidden or bypasses policy');
  add('Persistence', 'medium', /CurrentVersion\\Run|schtasks|New-ScheduledTask|Register-ScheduledTask|New-Service|sc\s+create|Startup\\|reg\s+add/gi, 'creates an autostart entry');
  add('Self-deletion', 'medium', /\bdel\b[^\n]{0,40}?(?:"%~f0"|%~f0|"%0"|%0\b)|Remove-Item[^\n]{0,80}\$(?:MyInvocation\.MyCommand\.(?:Path|Definition)|PSCommandPath)|DeleteFile\([^)]*ScriptFullName/gi, 'deletes its own script after running');
  add('Variable substring obfuscation', 'medium', /(?:%[A-Za-z_][\w]*:~-?\d+(?:,-?\d+)?%[^%\n]{0,3}){3,}/g, 'builds commands from characters cut out of environment variables');
  add('Defence evasion', 'medium', /Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|AmsiUtils|amsiInitFailed|Remove-Item\s+.*-Force|wevtutil\s+cl|vssadmin\s+delete/gi, 'tampers with security tooling or logs');
  };
  const findBlobs = (t, depth) => {
    const out = [];
    const b64re = /[A-Za-z0-9+/]{40,}={0,2}/g;
    let m;
    while ((m = b64re.exec(t))) {
      const raw = m[0];
      const dec = tryBase64(raw);
      const d = dec && dec.length >= 16 ? describeDecoded(dec) : null;
      if (d && (d.family !== 'unknown' || d.text)) out.push({ kind: 'Base64', offset: m.index, length: raw.length, decoded: d, bytes: dec, depth });
    }
    const hexre = /(?:0x)?(?:[0-9a-fA-F]{2}[,\s]*){32,}/g;
    while ((m = hexre.exec(t))) {
      const raw = m[0].replace(/0x/g, '').replace(/[,\s]/g, '');
      if (raw.length % 2) continue;
      const dec = new Uint8Array(raw.length / 2);
      for (let i = 0; i < dec.length; i++) dec[i] = parseInt(raw.substr(i * 2, 2), 16);
      const d = describeDecoded(dec);
      if (d && (d.family !== 'unknown' || d.text)) out.push({ kind: 'Hex', offset: m.index, length: m[0].length, decoded: d, bytes: dec, depth });
    }
    return out;
  };
  rules();
  const blobs = findBlobs(text, 1);
  // static deobfuscation (no execution): its result is analyzed like a decoded layer
  const deobLayers = deobfuscateLayers(text, (ident && (ident.language || ident.type)) || '');
  // decoded text layers get the same rules (and, in analyze(), indicator extraction), attributed to their layer
  const layers = [];
  const queue = blobs.filter((b) => b.decoded.text).map((b) => ({ text: b.decoded.text, depth: 1, kind: b.kind }));
  // deobfuscation layers first (in order), then decoded blobs; the final deobfuscated text is analyzed like a decoded layer
  deobLayers.forEach((L, k) => { if (k < deobLayers.length - 1) layers.push({ text: L.text, depth: k + 1, kind: `Deobfuscation: ${L.kind}` }); });
  if (deobLayers.length) queue.unshift({ text: deobLayers[deobLayers.length - 1].text, depth: deobLayers.length, kind: `Deobfuscation: ${deobLayers[deobLayers.length - 1].kind}` });
  while (queue.length && layers.length < 20) {
    const L = queue.shift();
    layers.push(L);
    src = L.text; layerTag = ` (in decoded layer ${L.depth})`;
    rules();
    if (L.depth < 10) for (const b of findBlobs(L.text, L.depth + 1)) { blobs.push(b); if (b.decoded.text) queue.push({ text: b.decoded.text, depth: L.depth + 1, kind: b.kind }); }
    // decoded layers are deobfuscated too, until the final payload (recursion capped at 10 layers)
    if (L.depth < 10 && !/^Deobfuscation/.test(L.kind)) { const d2 = deobfuscate(L.text); if (d2 && d2 !== L.text) queue.push({ text: d2, depth: L.depth + 1, kind: 'Deobfuscation' }); }
  }
  src = text; layerTag = '';
  const symbols = nonSpace.replace(/[A-Za-z0-9]/g, '').length;
  const metrics = {
    characters: text.length, lines: lines.length, longestLine: longest, longestLineNumber: longestLine,
    averageLine: lines.length ? Math.round(text.length / lines.length) : 0,
    symbolRatio: nonSpace.length ? symbols / nonSpace.length : 0,
    whitespaceRatio: text.length ? (text.length - nonSpace.length) / text.length : 0,
  };
  if (longest > 1000) ind.unshift({ name: 'Very long line', severity: longest > 10000 ? 'medium' : 'low', count: 1, hint: `line ${longestLine} has ${longest} characters`, matches: [] });
  if (metrics.symbolRatio > 0.35 && text.length > 200) ind.unshift({ name: 'High symbol density', severity: 'low', count: 1, hint: `${Math.round(metrics.symbolRatio * 100)}% of non-space characters are punctuation`, matches: [] });
  const deobNotes = deobfuscationNotes(text, (ident && (ident.language || ident.type)) || '');
  return { text, encoding: encInfo, metrics, indicators: ind, blobs, layers: layers.map((l) => ({ depth: l.depth, kind: l.kind, text: l.text })), deobNotes, language: (ident && (ident.language || ident.type)) || 'text' };
}

// Static deobfuscation of script text (nothing is executed). Each pass folds escape characters,
// variables assigned once to literals, string concatenation, the -f format operator, reversed
// strings, character-code arrays and arithmetic, environment-variable slicing, .Replace chains,
// JS escapes / unescape / decodeURIComponent and inline Base64; passes repeat until nothing
// changes (at most 10). Folded literals are re-quoted for their language (VBS "", JS \", PS '').
const ENV_DEFAULTS = { comspec: 'C:\\WINDOWS\\system32\\cmd.exe', windir: 'C:\\WINDOWS', systemroot: 'C:\\WINDOWS', public: 'C:\\Users\\Public', programdata: 'C:\\ProgramData', allusersprofile: 'C:\\ProgramData', programfiles: 'C:\\Program Files', commonprogramfiles: 'C:\\Program Files\\Common Files', systemdrive: 'C:', pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC' };

// Constructs whose result depends on run-time data (keys, files, decryption, loaded code): not statically
// decodable. The text is left as it is and a note names the construct.
const NOT_DECODABLE = [
  ['ps', /ConvertTo-SecureString|SecureStringToBSTR|\[(?:System\.)?Security\.SecureString\]/i, 'SecureString decryption'],
  ['ps', /-bxor\b/i, 'XOR with a key computed at run time'],
  ['ps', /\[(?:System\.)?Security\.Cryptography\.|\bCreateDecryptor\s*\(|\bAesManaged\b|\bRijndaelManaged\b/i, 'decryption with a run-time key'],
  ['ps', /\[(?:System\.)?Reflection\.Assembly\]::Load|\bAdd-Type\b/i, 'code loaded or compiled at run time'],
  ['ps', /\bGet-Content\b|\bReadAllBytes\b|\bReadAllText\b/i, 'data read from a file at run time'],
  ['js', /charCodeAt\s*\([^)]*\)\s*\^|\^\s*\w+\.charCodeAt|fromCharCode\s*\([^)]*\^/i, 'XOR with a key computed at run time'],
  ['js', /crypto\.subtle|CryptoJS\.|\bdecrypt\s*\(/i, 'decryption with a run-time key'],
  ['vbs', /\bXor\b/i, 'XOR with a key computed at run time'],
  ['vbs', /CAPICOM|\.Decrypt\b/i, 'decryption with a run-time key'],
];
/** Notes "not statically decodable: <construct>" for a script (nothing is changed for those constructs). */
export function deobfuscationNotes(text, langHint = '') {
  const lang = deobLang(text || '', langHint);
  return [...new Set(NOT_DECODABLE.filter(([l, re]) => l === lang && re.test(text || '')).map(([, , what]) => `not statically decodable: ${what}`))];
}
// variables that appear on a statement with a not-statically-decodable construct keep their name
function opaqueVars(t, lang) {
  const out = new Set();
  for (const line of t.split(/\r?\n|;/)) {
    if (!NOT_DECODABLE.some(([l, re]) => l === lang && re.test(line))) continue;
    for (const m of line.matchAll(lang === 'ps' ? /\$(\w+)/g : /\b([A-Za-z_]\w*)\b/g)) out.add(lang === 'js' ? m[1] : m[1].toLowerCase());
  }
  return out;
}

function deobPass(t, lang) {
  const used = new Set();
  const q = (v) => (lang === 'vbs' ? `"${v.replace(/"/g, '""')}"` : lang === 'js' ? `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` : lang === 'bat' ? v : `'${v.replace(/'/g, "''")}'`);
  const unq = (lit) => { const c = lit[0], inner = lit.slice(1, -1); return c === '"' ? (lang === 'vbs' ? inner.replace(/""/g, '"') : lang === 'js' ? inner.replace(/\\(["'\\])/g, '$1') : inner.replace(/`"/g, '"').replace(/""/g, '"')) : inner.replace(/''/g, "'"); };
  const LIT = lang === 'vbs' ? `"(?:[^"\\n]|"")*"` : lang === 'js' ? `"(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*'` : `'(?:[^'\\n]|'')*'|"(?:[^"\\n\`]|""|\`.)*"`;
  const R = (src, flags = 'gi') => new RegExp(src, flags);
  const codes = (list) => { const out = []; for (const x of String(list).split(/[,\s+]+/)) { if (!x) continue; let n; try { n = /^[\d+\-*()\s]+$/.test(x) ? Function(`"use strict";return (${x})`)() : NaN; } catch { n = NaN; } if (/^0x/i.test(x)) n = parseInt(x, 16); if (!(n >= 0 && n < 0x110000)) return null; out.push(String.fromCodePoint(n)); } return out.join(''); };
  const step = (name, re, fn) => { const n = t.replace(re, (...m) => { const r = fn(...m); return r == null ? m[0] : r; }); if (n !== t) { used.add(name); t = n; } };
  // escapes: PowerShell backticks before letters (not `n `t ... escapes followed by non-letters), cmd carets
  step('escape characters', /`(?=[A-Za-z0-9-])/g, (m, off, str) => (/[0abfnrtv]/.test(str[off + 1]) && !/[A-Za-z]/.test(str[off + 2] || '') ? null : ''));
  step('escape characters', /(\w)\^(?=\w)/g, (m, a) => a);
  // JS string escapes and unescape / decodeURIComponent
  if (lang === 'js') {
    step('JS escapes', /"((?:[^"\\\n]|\\.)*\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{1,3})(?:[^"\\\n]|\\.)*)"/gi, (m, inner) => { try { const v = inner.replace(/\\x([0-9a-f]{2})|\\u([0-9a-f]{4})|\\([0-7]{1,3})|\\(.)/gi, (x, h, u, o, c) => (h ? String.fromCharCode(parseInt(h, 16)) : u ? String.fromCharCode(parseInt(u, 16)) : o ? String.fromCharCode(parseInt(o, 8)) : c)); return q(v); } catch { return null; } });
    step('unescape', /\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')\s*\)/g, (m, lit) => { try { return q(decodeURIComponent(unq(lit).replace(/%(?![0-9a-f]{2})/gi, '%25'))); } catch { return null; } });
    step('character codes', /String\.fromCharCode\s*\(([\d\s,x+\-*()]+)\)/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('reversed string', R(`(${LIT})\\.split\\((['"])\\2\\)\\.reverse\\(\\)\\.join\\((['"])\\3\\)`), (m, lit) => q([...unq(lit)].reverse().join('')));
  }
  if (lang === 'vbs') {
    step('character codes', /ChrW?[ \t]*\([ \t]*[\d+\-* ]+[ \t]*\)(?:[ \t]*&[ \t]*ChrW?[ \t]*\([ \t]*[\d+\-* ]+[ \t]*\))+/gi, (m) => { const d = codes(m.replace(/ChrW?\s*\(|\)|&/gi, ' ')); return d == null ? null : q(d); });
    step('reversed string', R(`StrReverse\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => q([...unq(lit)].reverse().join('')));
  }
  if (lang === 'ps') {
    // variables assigned exactly once to a literal: $a='...'
    const vars = {};
    for (const m of t.matchAll(R(`\\$(\\w+)[ \\t]*=[ \\t]*(${LIT})[ \\t]*(?=[;\\r\\n]|$)`))) { const k = m[1].toLowerCase(); vars[k] = k in vars ? null : unq(m[2]); }
    // any other assignment (compound, non-literal, loop variable) makes the value unknown: stop substituting it
    for (const m of t.matchAll(R(`\\$(\\w+)[ \\t]*([-+*/]?=)(?!=)[ \\t]*([^\\r\\n;]*)`))) { const k = m[1].toLowerCase(); if (m[2] !== '=' || !R(`^(?:${LIT})[ \\t]*$`).test(m[3])) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('reversed string', /\$(\w+)\[-1\.\.-\(\$\1\.Length\)\]/gi, (m, v) => (vars[v.toLowerCase()] != null ? q([...vars[v.toLowerCase()]].reverse().join('')) : null));
    step('variable substitution', /\$(\w+)(?![ \t]*[-+*/]?=(?!=))(?![\w[.:])/g, (m, v) => (vars[v.toLowerCase()] != null ? q(vars[v.toLowerCase()]) : null));
    step('reversed string', R(`(${LIT})\\[-1\\.\\.-\\(?(?:\\d+|\\1\\.Length)\\)?\\]`), (m, lit) => q([...unq(lit)].reverse().join('')));
    step('environment slicing', /\$env:(\w+)\[([\d,\s]+)\]\s*-join\s*(['"])\3/gi, (m, v, idx) => { const val = ENV_DEFAULTS[v.toLowerCase()]; if (!val) return null; return q(idx.split(',').map((x) => val[+x] || '').join('')); });
    step('format operator', R(`(${LIT})\\s*-f\\s*((?:${LIT})(?:\\s*,\\s*(?:${LIT}))*)`), (m, fmt, args) => { const list = [...args.matchAll(R(LIT))].map((x) => unq(x[0])); return q(unq(fmt).replace(/\{(\d+)\}/g, (x, n) => list[+n] ?? x)); });
    step('character codes', /\(\s*\(?([\d\s,]+)\)?\s*\|\s*(?:%|ForEach-Object)\s*\{\s*\[char\]\s*\(?\$_\)?\s*\}\s*\)/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /\[string\]::join\(\s*(['"])\1\s*,\s*(['"][^'"]*['"])\s*\)/gi, (m, e, lit) => lit);
    step('character codes', /\(?\s*\[char\[\]\]\s*\(?([\d\s,x]+)\)?\s*\)?\s*-join\s*(['"])\2/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /-join\s*\(?\s*\[char\[\]\]\s*\(?([\d\s,x]+)\)?\s*\)?/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /(?:\[char\]\s*\(?\s*[\dx+\-* ]+\s*\)?\s*\+?\s*){2,}/gi, (m) => { const d = codes(m.replace(/\[char\]/gi, ' ').replace(/\+(?=\s*\[)/g, ' ')); return d == null ? null : q(d); });
    step('join', R(`-join\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => lit);
    step('.Replace', R(`(${LIT})\\.Replace\\(\\s*(${LIT})\\s*,\\s*(${LIT})\\s*\\)`), (m, a, b, c) => q(unq(a).split(unq(b)).join(unq(c))));
    step('.Replace', R(`(${LIT})\\s*-replace\\s*(${LIT})\\s*,\\s*(${LIT})`), (m, a, b, c) => { try { return q(unq(a).replace(new RegExp(unq(b), 'g'), unq(c))); } catch { return null; } });
  }
  if (lang === 'bat') {
    const vars = { ...ENV_DEFAULTS };
    for (const m of t.matchAll(/\bset\s+"?(\w+)=([^&"\r\n]*)"?/gi)) vars[m[1].toLowerCase()] = m[2];
    step('variable substitution', /%(\w+)%/g, (m, v) => (vars[v.toLowerCase()] != null && !/^(~|\d)/.test(v) ? vars[v.toLowerCase()] : null));
    step('environment slicing', /%(\w+):~(-?\d+)(?:,(-?\d+))?%/g, (m, v, a, b) => { const val = vars[v.toLowerCase()]; if (val == null) return null; let st = +a < 0 ? val.length + +a : +a; let en = b == null ? val.length : +b < 0 ? val.length + +b : st + +b; return val.slice(st, en); });
  }
  // inline Base64 (PowerShell GetString(FromBase64String('...')), atob)
  const b64 = (str) => { try { const raw = atob(str); const u = Uint8Array.from(raw, (c) => c.charCodeAt(0)); const u16 = u.length > 4 && u[1] === 0 && u[3] === 0 ? new TextDecoder('utf-16le').decode(u) : null; const txt = u16 || new TextDecoder('utf-8', { fatal: true }).decode(u); return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(txt) ? txt : null; } catch { return null; } };
  step('Base64', R(`(?:\\[(?:System\\.)?Text\\.Encoding\\]::\\w+\\.GetString\\(\\s*)?\\[(?:System\\.)?Convert\\]::FromBase64String\\(\\s*(${LIT})\\s*\\)(?:\\s*\\))?`), (m, lit) => { const d = b64(unq(lit).replace(/\s/g, '')); return d == null ? null : q(d); });
  step('Base64', R(`\\batob\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => { const d = b64(unq(lit)); return d == null ? null : q(d); });
  // string concatenation of literals (same quoting)
  // literals on one statement only (a VBS line continuation " _" counts as the same statement)
  if (lang !== 'bat') for (let k = 0; k < 6; k++) step('concatenation', R(`(${LIT})[ \\t]*(?:_[ \\t]*\\r?\\n[ \\t]*)?[+&][ \\t]*(?:_[ \\t]*\\r?\\n[ \\t]*)?(${LIT})`), (m, a, b) => q(unq(a) + unq(b)));
  if (lang === 'js') {
    const vars = {};
    for (const m of t.matchAll(R(`\\b(?:var|let|const)\\s+(\\w+)\\s*=\\s*(${LIT})\\s*;`))) { const k = m[1]; vars[k] = k in vars ? null : unq(m[2]); }
    for (const m of t.matchAll(/(?<![\w.])(\w+)[ \t]*([-+*/]=|=(?!=))/g)) { const k = m[1]; if (k in vars && (m[2] !== '=' || !new RegExp(`\\b(?:var|let|const)\\s+${k}\\s*=`).test(t.slice(Math.max(0, m.index - 6), m.index + k.length + 3)))) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('variable substitution', /\beval\s*\(\s*(\w+)\s*\)/g, (m, v) => (vars[v] != null ? `eval(${q(vars[v])})` : null));
  }
  // execution wrappers around a folded literal: show the code they run
  if (lang === 'js') step('payload', R(`\\beval[ \\t]*\\([ \\t]*(${LIT})[ \\t]*\\)`), (m, lit) => unq(lit));
  if (lang === 'ps') {
    step('payload', R(`&[ \\t]*\\(?[ \\t]*(['"])(?:iex|Invoke-Expression)\\1[ \\t]*\\)?[ \\t]*(${LIT})`), (m, qq, lit) => unq(lit));
    step('payload', R(`(?<![\\w'"$-])(?:iex|Invoke-Expression)(?=[ \\t(])[ \\t]*(?:\\([ \\t]*(${LIT})[ \\t]*\\)|(${LIT}))`), (m, a, b) => unq(a || b));
  }
  if (lang === 'vbs') {
    const vars = {};
    for (const m of t.matchAll(R(`^[ \\t]*(\\w+)[ \\t]*=[ \\t]*(${LIT})[ \\t]*\\r?$`, 'gim'))) { const k = m[1].toLowerCase(); vars[k] = k in vars ? null : unq(m[2]); }
    // any other assignment of the variable (non-literal, loop counter) makes its value unknown
    for (const m of t.matchAll(R(`^[ \\t]*(?:Set[ \\t]+|For[ \\t]+)?(\\w+)[ \\t]*=[ \\t]*([^\\r\\n]*)`, 'gim'))) { const k = m[1].toLowerCase(); if (!R(`^(?:${LIT})[ \\t]*$`).test(m[2])) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('variable substitution', /\b(Execute|ExecuteGlobal|Eval)[ \t]+\(?[ \t]*(\w+)[ \t]*\)?[ \t]*$/gim, (m, kw, v) => (vars[v.toLowerCase()] != null ? `${kw} ${q(vars[v.toLowerCase()])}` : null));
    step('payload', R(`\\b(?:Execute|ExecuteGlobal|Eval)[ \\t]*(?:\\([ \\t]*(${LIT})[ \\t]*\\)|(${LIT}))`), (m, a, b) => unq(a || b));
  }
  return { text: t, used: [...used] };
}

function deobLang(text, langHint) {
  return /vb/i.test(langHint) ? 'vbs' : /jscript|javascript|\bjs\b/i.test(langHint) ? 'js' : /batch|cmd/i.test(langHint) ? 'bat' : /powershell/i.test(langHint) ? 'ps'
    : /\bExecute\b|\bChrW?\(|\bDim\b|WScript\.CreateObject/i.test(text) ? 'vbs' : /\bvar\b|\beval\s*\(|function\s*\(/.test(text) ? 'js' : /^\s*@?echo\s+off|^\s*set\s+\w+=|%\w+(?::~[-\d,]+)?%/im.test(text) && !/\$\w+/.test(text) ? 'bat' : 'ps';
}

/** Layers of static deobfuscation: [{ kind (transforms applied), text }], at most 10, each a fixpoint step. */
export function deobfuscateLayers(text, langHint = '') {
  if (!text || text.length > 2 * 1024 * 1024) return [];
  const lang = deobLang(text, langHint);
  const out = [];
  let cur = text;
  for (let k = 0; k < 10; k++) {
    const r = deobPass(cur, lang);
    if (r.text === cur || !r.used.length) break;
    out.push({ kind: r.used.join(', '), text: r.text });
    cur = r.text;
    if (cur.length > 4 * 1024 * 1024) break;
  }
  return out;
}

/** Final deobfuscated text, or null when nothing changed meaningfully. */
export function deobfuscate(text, langHint = '') {
  const L = deobfuscateLayers(text, langHint);
  return L.length ? L[L.length - 1].text : null;
}

// --- main entry -------------------------------------------------------------

const STRINGS_FAMILIES = new Set(['executable', 'script', 'text', 'document', 'email', 'shortcut', 'data', 'unknown', 'certificate', 'disk', 'database']);

export function compressedByDesign(ident, ck) {
  if (ck === 'zip' || ck === 'gzip' || ck === 'zstd') return true;
  if (['image', 'audio', 'video', 'font'].includes(ident.family)) return !/BMP|TIFF|WAV|SVG|icon/i.test(ident.type || '');
  return /7-Zip|RAR|bzip2|XZ|LZ4|Cabinet|compressed|PDF|OOXML/i.test(ident.type || '');
}

/**
 * Analyze one file. opts: { minLen, encoding, entropyBlock, yaraStrings,
 * loadModule(path) -> Promise<module>, cache(listing) }.
 */

export async function analyze(bytes, name, opts, emit) {
  const o = { minLen: 6, encoding: 'ascii', yaraStrings: 20, ...opts };
  const ident = identifyFile(bytes, name);
  const exe = ident.family === 'executable' || ident.family === 'unknown' || ident.mismatch ? exeKind(bytes) : null;
  const ck = containerKind(ident);
  emit('ident', ident);
  const hs = await hashes(bytes);
  emit('hashes', hs);
  const STAGE = { exe: 'executable headers', archive: 'archive listing', image: 'image structure', script: 'script', entropy: 'entropy', strings: 'strings', carve: 'embedded content', detection: 'toolchain', caps: 'capabilities' };
  const step = (key, fn) => { emit('stage', STAGE[key] || key); try { const v = fn(); if (v !== undefined) emit(key, v); return v; } catch (e) { emit(key, { error: String(e && e.message ? e.message : e) }); return null; } };

  let model = null;
  if (exe) {
    model = step('exe', () => {
      const m = exe === 'pe' ? parsePE(bytes) : exe === 'elf' ? parseELF(bytes) : parseMachO(bytes);
      return { kind: exe, model: sanitize(m) };
    });
    if (exe === 'pe' && model && model.model && !model.model.error) {
      try { const ih = computeImphash(model.model.imports); if (ih) emit('imphash', ih); } catch { /* no imports */ }
      try { emit('runtimeProof', proveRuntime(bytes, model.model) || null); } catch { emit('runtimeProof', null); }
    }
  }
  let listing = null;
  if (ck) {
    listing = step('archive', () => {
      const l = openArchive(bytes, ck, name);
      if (o.cache) o.cache(l);
      if (l.kind === 'zip') { try { emit('nested', nestedExpansion(bytes, l)); } catch { /* best effort */ } }
      const { inner, ...rest } = l;
      return sanitize({ ...rest, wrapper: l.wrapper ? { ...l.wrapper, inner: undefined } : undefined });
    });
    if (o.cache && listing && !listing.error) { /* kept by cache */ }
  }
  if (ident.id === 'sevenzip' && !ck) listing = step('archive', () => sanitize(list7z(bytes)));
  let imageInfo = null;
  if (ident.family === 'image') {
    imageInfo = step('image', () => chunkInspectData(bytes));
  }
  let scriptDone = false;
  let scriptLayers = [];
  if (ident.family === 'script' || ident.family === 'text' || (ident.family === 'document' && !ck && /^(HTML|XHTML|XML)|Rich Text/i.test(ident.type)) || ident.family === 'email' || ident.family === 'certificate' || (ident.family === 'data' && /JSON|XML|CSV|INI|YAML/i.test(ident.type))) {
    const sc = step('script', () => { const s = analyzeScript(bytes, ident); return s; });
    scriptDone = !!sc;
    if (sc && Array.isArray(sc.layers)) scriptLayers = sc.layers;
  }
  const bs = o.entropyBlock || Math.max(256, 2 ** Math.ceil(Math.log2(Math.max(1, bytes.length / 4096))));
  step('entropy', () => entropyBlocks(bytes, bs));
  const media = compressedByDesign(ident, ck);
  if (bytes.length && STRINGS_FAMILIES.has(ident.family) && !media && !scriptDone) {
    step('strings', () => stringsFromBytes(bytes, o.minLen, o.encoding));
  }
  // Embedded content: skip the payload of a recognised container. Captures are skipped: their
  // transferred objects are carved per protocol in the capture view (Files tab).
  // formats that legitimately contain other files (filesystems, memory dumps, jump lists, hives,
  // databases, captures): carving is opt-in there (o.carve), otherwise it is noise and slow
  const carveOptIn = CARVE_OPT_IN.has(ident.id) || ['disk', 'database'].includes(ident.family);
  if (carveOptIn && !o.carve) emit('carve', { skipped: true, items: [], reason: ident.type });
  else if (!['pcap', 'pcapng', 'snoop'].includes(ident.id) || o.carve) step('carve', () => {
    const skip = [];
    if (listing && !listing.error && listing.kind === 'zip') skip.push([listing.archiveStart || 0, listing.archiveEnd || bytes.length]);
    if (listing && !listing.error && listing.kind === 'tar') skip.push([0, Math.min(bytes.length, listing.archiveEnd || bytes.length)]);
    // compressed debug sections (zlib DWARF: .zdebug_*, SHF_COMPRESSED, __zdebug_*) are compressed by design
    if (model && model.model && Array.isArray(model.model.sections)) {
      for (const s of model.model.sections) {
        const nm = String(s.name || s.sectname || s.section || '');
        const off = Number(s.rawPointer != null ? s.rawPointer : s.offset), size = Number(s.rawSize != null ? s.rawSize : s.size);
        if ((/zdebug/i.test(nm) || /COMPRESSED/.test(String(s.flags || ''))) && off > 0 && size > 0) skip.push([off, off + size]);
      }
    }
    if (exe === 'elf' && model && model.model && model.model.sections) {
      for (const s of model.model.sections) if (/^\.(z?debug|gnu_debug)/.test(s.name || '') && s.typeName !== 'NOBITS') skip.push([Number(s.offset), Number(s.offset) + Number(s.size)]);
    }
    const r = carveScanStrict(bytes, { skipRanges: skip });
    const self = r.items.find((x) => x.offset === 0);
    // slices of a universal Mach-O are the file itself, not embedded content
    const inSelf = (x) => self && self.type === 'Mach-O universal' && x.type === 'Mach-O' && x.end <= self.end;
    // a PNG's own IDAT stream is zlib data by design, not embedded content
    const idat = imageInfo && Array.isArray(imageInfo.items) ? imageInfo.items.filter((c) => c.type === 'IDAT').map((c) => [c.offset, c.offset + c.length + 12]) : [];
    const inIdat = (x) => /ZLIB/i.test(x.type) && idat.some(([a, z]) => x.offset >= a && x.offset < z);
    return { optedIn: carveOptIn, items: r.items.filter((x) => x.offset !== 0 && !inSelf(x) && !inIdat(x)), self: self || null, trailing: self && self.end < bytes.length ? { offset: self.end, length: bytes.length - self.end } : null };
  });
  if (exe) {
    step('detection', () => detectCompilerPackerData(bytes));
    // PE: rule-based Windows capabilities (sequences + groups); ELF / Mach-O keep the API group table
    if (exe === 'pe') {
      let wcRes = null;
      try { wcRes = sanitize(await analyzeWinCapabilities(bytes)); emit('winCaps', wcRes); } catch (e) { emit('winCaps', { error: String(e && e.message ? e.message : e) }); }
      // severity rule (e): the capabilities analysis cross-references runtime shell literals itself (same result as the
      // PE capabilities report); the view reads it from there
      if (wcRes && !wcRes.error && wcRes.xrefStatus) { emit('shellXrefs', wcRes.shellXrefs || {}); emit('xrefStatus', wcRes.xrefStatus); }
    } else step('caps', () => binaryCapabilitiesData(bytes));
    try { emit('suspicious', sanitize(await listSuspiciousApis(bytes))); } catch (e) { emit('suspicious', { error: String(e && e.message ? e.message : e) }); }
  }
  // analyzers
  const ctx = { ident, family: ident.family, exe, dotnet: !!(model && model.model && model.model.isDotNet), size: bytes.length, name, containerKind: ck, compressedContainer: ck === 'zip' || ck === 'gzip' || ck === 'zstd' };
  const all = bytes.length ? applicableAnalyzers(ctx) : [];
  // Slow scans either run last here or, with o.deferSlow, are left to the caller (runAnalyzer).
  const slow = all.filter((s) => s.slow);
  const specs = [...all.filter((s) => !s.slow), ...(o.deferSlow ? [] : slow)];
  emit('analyzerList', all.map((s) => ({ id: s.id, title: s.title, slow: !!s.slow })));
  let fuzzyDone = false;
  const fuzzy = async () => {
    if (fuzzyDone) return;
    fuzzyDone = true;
    emit('hashes', { ...hs, ssdeep: ssdeepOf(bytes) });
    try { const m = o.loadModule ? await o.loadModule('binary/tlsh.js') : null; emit('tlsh', m && m.tlshHash ? m.tlshHash(bytes) || null : null); } catch { emit('tlsh', null); }
  };
  for (const spec of specs) {
    if (spec.slow) await fuzzy();
    if (!o.loadModule) break;
    emit('stage', spec.title);
    const res = await runSpec(bytes, spec, o.loadModule);
    if (spec.id === 'iocs' && scriptLayers.length && res && res.result && Array.isArray(res.result.indicators)) mergeLayerIocs(res.result, scriptLayers, await o.loadModule('binary/iocScan.js'));
    if (spec.id === 'crypto' && res && res.result && Array.isArray(res.result.immediates)) res.result.immediates = structuredImmediates(res.result.immediates);
    if (spec.id === 'iocs' && ident.id === 'sqlite' && res && res.result && Array.isArray(res.result.indicators)) perCellIocs(res.result, bytes, await o.loadModule('binary/iocScan.js'), !!o.sqliteAllCells);
    emit(`an:${spec.id}`, res);
  }
  await fuzzy();
  return { ident, exe, ck };
}

// A single 4-byte constant matches random data by chance (1 in 4 billion per position, so a
// 300 MB file has dozens). Report an algorithm only when at least two different constants of the
// same family occur within 4 KB of each other.
function structuredImmediates(list) {
  const fam = new Map();
  for (const x of list) { if (!fam.has(x.family)) fam.set(x.family, []); fam.get(x.family).push(x); }
  const out = [];
  for (const items of fam.values()) {
    const pts = items.flatMap((x) => (x.offsets || []).map((o) => ({ o, v: x.value })));
    pts.sort((a, b) => a.o - b.o);
    let ok = false;
    for (let i = 0; i < pts.length && !ok; i++) for (let j = i + 1; j < pts.length && pts[j].o - pts[i].o <= 4096; j++) if (pts[j].v !== pts[i].v) { ok = true; break; }
    if (ok) out.push(...items);
  }
  return out;
}

// SQLite: text cells sit back to back in a record, so a raw scan glues a URL to the next cell
// ("https://example.org/p24Page"). Network indicators are re-extracted from each cell value.
function perCellIocs(result, bytes, mod, all = false) {
  if (!mod || typeof mod.extractIocs !== 'function') return;
  let SQL;
  try { SQL = sqliteMod; } catch { return; }
  if (!SQL || typeof SQL.parseSqlite !== 'function' || typeof SQL.walkTable !== 'function') return;
  const db = SQL.parseSqlite(bytes);
  if (!db.ok) return;
  const cells = [];
  // every text cell is read; the indicator scan runs in chunks (one call over 200,000 joined cells costs
  // minutes, chunks of 2,000 cost milliseconds each) and stops at a time budget unless "Scan all" (o.sqliteAllCells)
  for (const t of db.schema.filter((x) => x.type === 'table' && x.rootpage)) {
    try { for (const row of SQL.walkTable(db.ctx, t.rootpage, [])) for (const v of row.values) if (v && typeof v === 'object' && 'text' in v && v.text) cells.push(v.text); } catch { /* damaged table */ }
  }
  const NET = new Set(['url', 'domain', 'email', 'ipv4', 'ipv6', 'onion']);
  const budgetMs = all ? Infinity : 5000;
  const t0 = Date.now();
  const enc = new TextEncoder();
  const found = new Map();
  let scanned = 0, stopped = false;
  for (let k = 0; k < cells.length; k += 2000) {
    const r = mod.extractIocs(enc.encode(cells.slice(k, k + 2000).join('\n')));
    for (const i of r.indicators || []) {
      if (!NET.has(i.category)) continue;
      const key = `${i.category}\u0001${i.value}`;
      if (!found.has(key)) found.set(key, { ...i, tags: [...(i.tags || []), 'per cell'], occurrences: [] });
    }
    scanned = Math.min(cells.length, k + 2000);
    if (scanned < cells.length && Date.now() - t0 > budgetMs) { stopped = true; break; }
  }
  result.cellScan = { cells: scanned, total: cells.length, stopped, ms: Date.now() - t0 };
  const kept = result.indicators.filter((i) => !NET.has(i.category));
  result.indicators = [...kept, ...found.values()];
  result.counts = {};
  for (const i of result.indicators) result.counts[i.category] = (result.counts[i.category] || 0) + 1;
}

// Indicators found in decoded script layers, merged into the indicator result and tagged with their layer.
function mergeLayerIocs(result, layers, mod) {
  if (!mod || typeof mod.extractIocs !== 'function') return;
  const have = new Set(result.indicators.map((i) => `${i.category}|${i.value}`));
  for (const L of layers) {
    let r;
    try { r = mod.extractIocs(new TextEncoder().encode(L.text)); } catch { continue; }
    for (const i of r.indicators || []) {
      const k = `${i.category}|${i.value}`;
      const tag = `decoded layer ${L.depth}`;
      if (have.has(k)) { const x = result.indicators.find((y) => `${y.category}|${y.value}` === k); if (x && !x.tags.includes(tag)) x.tags.push(tag); continue; }
      have.add(k);
      result.indicators.push({ ...i, tags: [...(i.tags || []), tag], occurrences: [] });
      if (result.counts) result.counts[i.category] = (result.counts[i.category] || 0) + 1;
    }
  }
}

async function runSpec(bytes, spec, loadModule, onProgress) {
  let mod = null;
  let modPath = null;
  for (const p of spec.modules) { try { mod = await loadModule(p); } catch { mod = null; } if (mod) { modPath = p; break; } }
  if (!mod) return { missing: true };
  const fnName = spec.fns.find((f) => typeof mod[f] === 'function');
  let result = null, error = null;
  if (fnName) {
    try { result = sanitize(await (spec.progress && onProgress ? mod[fnName](bytes, { onProgress }) : mod[fnName](bytes))); } catch (e) { error = String(e && e.message ? e.message : e); }
  }
  return { module: modPath, fn: fnName || null, result, error, hasReports: Array.isArray(mod.OPS) && mod.OPS.length > 0 };
}

/** Run one analyzer by id (used for the deferred slow scans). onProgress({ phase, fraction }) if the analyzer reports it. */
export async function runAnalyzer(bytes, id, loadModule, onProgress) {
  const spec = ANALYZERS.find((a) => a.id === id);
  if (!spec) return { missing: true };
  return runSpec(bytes, spec, loadModule, onProgress);
}

/** Text reports (the catalogue operations) for the Raw tab. */
export async function textReports(bytes, name, opts) {
  const o = { minLen: 6, encoding: 'ascii', yaraStrings: 20, ...opts };
  const exe = exeKind(bytes);
  const input = `data:application/octet-stream;base64,${bytesToBase64(bytes)}`;
  const out = [];
  const add = (title, fn) => { try { out.push({ title, text: String(fn()) }); } catch (e) { out.push({ title, text: `Error: ${e && e.message ? e.message : e}` }); } };
  if (exe === 'pe') add('PE headers', () => peParse(input));
  if (exe === 'elf') add('ELF headers', () => elfParse(input));
  if (exe === 'macho') add('Mach-O headers', () => machoParse(input));
  if (exe) {
    add('Compiler / packer detection', () => detectCompilerPacker(input));
    add('Capabilities', () => binaryCapabilities(input));
  }
  if (exe === 'pe') {
    add('Import hash', () => imphash(input));
    add('Rich header hash', () => richHeaderHash(input));
    add('PDB / build path', () => extractPdbPath(input));
  }
  if (exe) {
    const rule = String(name || 'sample').replace(/\.[^.]+$/, '').replace(/[^A-Za-z0-9_]/g, '_');
    add('YARA rule draft', () => yaraGenerate(input, /^[A-Za-z_]/.test(rule) ? rule.slice(0, 60) : `rule_${rule}`.slice(0, 60), o.yaraStrings, o.minLen, true, o.encoding !== 'ascii'));
  }
  if (opts && opts.loadModule && Array.isArray(opts.analyzerModules)) {
    for (const p of opts.analyzerModules) {
      let mod = null;
      try { mod = await opts.loadModule(p); } catch { mod = null; }
      if (!mod || !Array.isArray(mod.OPS)) continue;
      for (const op of mod.OPS) {
        if (op.params && op.params.length) continue;
        try { const r = await op.func(input); out.push({ title: op.name, text: String(r) }); } catch (e) { out.push({ title: op.name, text: `Error: ${e && e.message ? e.message : e}` }); }
      }
    }
  }
  return out;
}

/** Extract an archive entry, identify it and hash it. */
export function entryInfo(bytes, listing, index, limit) {
  const e = listing.entries[index];
  const r = extractEntry(bytes, listing, index, { limit });
  const id = identifyFile(r.bytes, e.name);
  const shellExec = ['script', 'text'].includes(id.family) && r.bytes.length <= 4 * 1048576 ? scriptShellExec(r.bytes) : null;
  return { index, type: id.type, family: id.family, mismatch: !!(id.mismatch && id.mismatch.severity === 'high') || !!id.doubleExtension, sha256: sha256Hex(r.bytes), md5: md5Hex(r.bytes), realSize: r.bytes.length, warnings: r.warnings, ...(shellExec ? { shellExec } : {}) };
}

// Shell / command execution in a script entry (Windows Script Host objects, Run / Exec, encoded PowerShell,
// cmd /c, eval of decoded data). Returns the first indicator found, or null. Build tooling (child_process) is
// not on the list: it is ordinary in source packages.
const SHELL_EXEC = [
  [/new\s+ActiveXObject\s*\(/i, 'ActiveXObject'],
  [/WScript\.Shell|Shell\.Application|WScript\.CreateObject/i, 'Windows Script Host shell object'],
  [/\.(?:Run|Exec|ShellExecute)\s*\(\s*["'`]?\s*(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)/i, 'Run / Exec of a command interpreter'],
  [/\bpowershell(?:\.exe)?\b[^\n]{0,120}\s-(?:e|en|enc|enco|encodedcommand)\s/i, 'encoded PowerShell'],
  [/\bcmd(?:\.exe)?["'`]?\s+\/[ck]\s/i, 'cmd /c'],
  [/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode|Buffer\.from)\s*\(/i, 'eval of decoded data'],
  [/\bnew\s+Function\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/i, 'Function() of decoded data'],
];
export function scriptShellExec(bytes) {
  let t = '';
  for (let i = 0; i < bytes.length; i += 0x8000) t += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  for (const [re, what] of SHELL_EXEC) if (re.test(t)) return what;
  return null;
}

export { extractEntry, openArchive };
