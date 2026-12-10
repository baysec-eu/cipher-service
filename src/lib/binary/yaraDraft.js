/**
 * YARA rule drafting: string selection and rule assembly for yara_generate.
 *
 * Strings are chosen for being rare and specific, not merely long:
 *   - text inside the certificate table, the manifest and the version resource
 *     is never used (it is boilerplate shared by every signed / versioned file),
 *   - imported DLL and function names are never used (the imphash covers them),
 *   - library / runtime boilerplate is removed with an embedded stoplist: a
 *     Bloom filter of strings that occur in several unrelated benign files
 *     (built by scripts from a benign PE / ELF / Mach-O corpus, see
 *     yaraStoplist.js), plus a few structural patterns (namespaces, attribute
 *     names, api-ms-win-* names, the DOS stub message, certificate words),
 *   - random printable runs from code or compressed data are rejected,
 *   - the rest is scored by kind (PDB path, URL, IP, e-mail, paths, mutex
 *     names, registry keys, GUIDs, format strings, file names, identifiers).
 * The condition combines the file magic, a file-size bound, N of the selected
 * strings and, only when it is not a known-generic value, the imphash.
 * Every generated rule is self-checked against the sample (each string occurs
 * with the declared encoding and the condition holds).
 */

import { STOPLIST_BLOOM, STOPLIST_BITS, STOPLIST_HASHES, STOPLIST_INFO, GENERIC_IMPHASHES } from './yaraStoplist.js';

export const MAX_STRING_CHARS = 96;
const MAX_CANDIDATE_CHARS = 4096;

// ---------------------------------------------------------------------------
// stoplist (Bloom filter over FNV-1a / double hashing)
// ---------------------------------------------------------------------------
let BLOOM = null;
function bloomBits() {
  if (BLOOM) return BLOOM;
  if (!STOPLIST_BLOOM) { BLOOM = new Uint8Array(0); return BLOOM; }
  const bin = typeof atob === 'function' ? atob(STOPLIST_BLOOM) : Buffer.from(STOPLIST_BLOOM, 'base64').toString('binary');
  BLOOM = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) BLOOM[i] = bin.charCodeAt(i);
  return BLOOM;
}
export function fnv1a(s, seed = 0x811c9dc5) {
  let h = seed >>> 0;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i) & 0xffff; h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}
/** Bloom-filter positions of a string (shared by the generator script and the lookup). */
export function bloomPositions(s, m = STOPLIST_BITS, k = STOPLIST_HASHES) {
  const h1 = fnv1a(s), h2 = fnv1a(s, 0x01234567) | 1;
  const out = [];
  for (let i = 0; i < k; i++) out.push(((h1 + Math.imul(i, h2)) >>> 0) % m);
  return out;
}
export function inStoplist(s) {
  const b = bloomBits();
  if (!b.length) return false;
  for (const p of bloomPositions(s)) if (!(b[p >>> 3] & (1 << (p & 7)))) return false;
  return true;
}
export { STOPLIST_INFO, GENERIC_IMPHASHES };

// ---------------------------------------------------------------------------
// structural boilerplate patterns (no data needed)
// ---------------------------------------------------------------------------
const BOILERPLATE = [
  /This program (?:cannot|must) be run/i,
  /^(?:api|ext)-ms-win-/i,
  /^(?:System|Microsoft|Windows|mscorlib|netstandard|Internal|Interop|FxResources)\.[A-Za-z]/,
  /^[A-Z][A-Za-z]+Attribute$/,
  /urn:schemas-microsoft-com|assemblyIdentity|requestedExecutionLevel|requestedPrivileges|supportedOS|dpiAware|xmlns(?::\w+)?=/i,
  /\b(?:crl|ocsp|certificate|code ?signing|time-?stamp(?:ing)?|root (?:ca|certificate)|certification authority)\b/i,
  /\b(?:VeriSign|DigiCert|Symantec|thawte|GlobalSign|Sectigo|Comodo|Entrust|GoDaddy|Starfield|USERTrust)\b/,
  /^\$Info: This file is packed with the UPX|^\$Id: UPX |^UPX!$/,
  /^(?:GCC|clang|Apple clang|rustc|Go build ID): /,
  /^GCC: \(/,
  /^Mingw-w64 runtime failure|pseudo relocation|^Address %p has no image-section|VirtualQuery failed for|VirtualProtect failed with code/,
  /^(?:Argument (?:domain|singularity) error|Overflow range error|Partial loss of significance|Total loss of significance|The result is too small to be represented)/,
  /^(?:Copyright|\(c\)|All rights reserved)/i,
  /^[!-~]?(?:\.text|\.rdata|\.data|\.pdata|\.xdata|\.reloc|\.rsrc|\.idata|\.edata|\.tls|\.bss|\.CRT)\b/
];

// Random printable runs (instruction bytes, compressed data) instead of text.
export function looksLikeNoise(t) {
  const n = t.length;
  if (n < 4) return true;
  let letters = 0, digits = 0, spaces = 0, punct = 0, trans = 0, prev = -1, maxRun = 1, run = 1;
  for (let i = 0; i < n; i++) {
    const c = t.charCodeAt(i);
    let cls;
    if (c >= 97 && c <= 122) { letters++; cls = 0; }
    else if (c >= 65 && c <= 90) { letters++; cls = 1; }
    else if (c >= 48 && c <= 57) { digits++; cls = 2; }
    else if (c === 32) { spaces++; cls = 3; }
    else { punct++; cls = 4; }
    if (prev >= 0 && cls !== prev) trans++;
    prev = cls;
    if (i && t[i] === t[i - 1]) { run++; if (run > maxRun) maxRun = run; } else run = 1;
  }
  if (maxRun >= 4 && maxRun * 2 >= n) return true;
  if (letters + digits < n * 0.6) return true;
  if (trans > n * 0.45) return true;
  // needs a word-like piece: 3+ lowercase letters or an all-caps word of 4+, or a clear structure (path, URL, number formats)
  if (!/[a-z]{3,}|[A-Z]{4,}|[A-Z][a-z]{2,}/.test(t)) return true;
  const vowels = (t.match(/[aeiouyAEIOUY]/g) || []).length;
  if (letters >= 6 && vowels < letters * 0.15) return true;
  // instruction-like runs: push/mov prologues decoded as text ("AWAVAUATVWSH", "UAWAVAUATVWSH")
  if (n <= 24 && /^[ASTUVWH]+$/.test(t)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// categories and scores
// ---------------------------------------------------------------------------
const CATS = [
  { cat: 'PDB path', score: 10, re: /\.pdb$/i },
  { cat: 'URL', score: 9, re: /\b(?:https?|ftps?|wss?|smb|file):\/\/[^\s"'<>]{3,}/i },
  { cat: 'e-mail', score: 8, re: /^[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+$/ },
  { cat: 'IPv4', score: 8, re: /(?:^|[^\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{2,5})?(?![\d.])/ },
  { cat: 'mutex / kernel object', score: 7, re: /^(?:Global|Local|Session\\\d+)\\./ },
  { cat: 'named pipe', score: 7, re: /\\\\\.\\pipe\\/i },
  { cat: 'Windows path', score: 7, re: /(?:^|[^A-Za-z])[A-Za-z]:\\[^\\]|^\\\\[\w.-]+\\|%(?:APPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|LOCALAPPDATA|WINDIR|SYSTEMROOT)%/i },
  { cat: 'Unix path', score: 6, re: /(?:^|\s)\/(?:home|Users|tmp|var|etc|opt|root|dev\/shm|Library|private)\/[\w.-]/ },
  { cat: 'registry key', score: 6, re: /^(?:HKEY_|HKLM\\|HKCU\\)|^(?:Software|SYSTEM)\\[\w ]+\\/i },
  { cat: 'GUID', score: 6, re: /\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b/ },
  { cat: 'user agent', score: 6, re: /^Mozilla\/\d|(?:curl|Wget|python-requests|Go-http-client)\//i },
  { cat: 'file name', score: 5, re: /\b[\w-]{2,}\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|hta|dat|bin|tmp|log|cfg|ini|json|txt|php|aspx?|jsp|zip|rar|7z|lnk|scr)\b/i },
  { cat: 'format string', score: 5, re: /%[-+ #0-9.]*(?:l{0,2}|h|z|I64)[sdiuxXpcSf]/ },
  { cat: 'domain', score: 5, re: /^(?:[a-z0-9-]{2,63}\.)+(?:com|net|org|info|biz|ru|cn|io|xyz|top|online|site|club|pw|tk|cc|su|onion)$/i }
];

function categorize(t) {
  for (const c of CATS) if (c.re.test(t)) return c;
  return null;
}

function scoreString(t, cat, region) {
  let s = cat ? cat.score : 2;
  const words = t.match(/[A-Za-z][a-z]{2,}/g) || [];
  if (!cat) {
    // identifiers and messages: more distinct words and mixed structure are more specific
    s += Math.min(2, words.length * 0.4);
    if (/[a-z][A-Z]|_[a-z]|[a-z]_/.test(t)) s += 0.5; // camelCase / snake_case identifiers
    if (words.length <= 1 && t.length < 10) s -= 1;
  }
  s += Math.min(t.length, 64) / 64;
  if (region === 'data') s += 0.5;
  else if (region === 'code') s -= 0.5;
  return s;
}

// ---------------------------------------------------------------------------
// string extraction with offsets (ASCII and UTF-16LE), no caps
// ---------------------------------------------------------------------------
function runsAscii(bytes, minLen, cb) {
  let st = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const c = i < bytes.length ? bytes[i] : -1;
    if (c >= 0x20 && c <= 0x7e) { if (st < 0) st = i; }
    else {
      if (st >= 0 && i - st >= minLen) cb(st, i);
      st = -1;
    }
  }
}
function runsWide(bytes, minLen, cb) {
  for (let a = 0; a < 2; a++) {
    let st = -1;
    for (let i = a; i + 1 <= bytes.length; i += 2) {
      const ok = i + 1 < bytes.length && bytes[i + 1] === 0 && bytes[i] >= 0x20 && bytes[i] <= 0x7e;
      if (ok) { if (st < 0) st = i; }
      else {
        if (st >= 0 && (i - st) / 2 >= minLen) cb(st, i);
        st = -1;
      }
    }
  }
}
function textAscii(bytes, s, e) {
  let out = '';
  for (let k = s; k < e; k += 0x4000) out += String.fromCharCode.apply(null, bytes.subarray(k, Math.min(e, k + 0x4000)));
  return out;
}
function textWide(bytes, s, e) {
  const codes = [];
  for (let k = s; k < e; k += 2) codes.push(bytes[k]);
  let out = '';
  for (let k = 0; k < codes.length; k += 0x4000) out += String.fromCharCode.apply(null, codes.slice(k, k + 0x4000));
  return out;
}

/**
 * Candidate strings of the sample with exclusions applied.
 * ctx: { format, excluded: [[from, to, why]], importNames: Set(lowercase), regionAt(offset) -> 'code'|'data'|'other' }
 * -> { candidates: [{ text, enc, offset, category, score }], stats: { total, excludedRegion, excludedImport, boilerplate, noise, stoplisted } }
 */
export function yaraCandidates(bytes, ctx, minLen = 6, { useStoplist = true, keepImportNames = false } = {}) {
  const stats = { total: 0, excludedRegion: 0, excludedImport: 0, boilerplate: 0, noise: 0, stoplisted: 0 };
  const ex = (ctx.excluded || []).slice().sort((a, b) => a[0] - b[0]);
  const inExcluded = (s, e) => { for (const r of ex) { if (r[0] >= e) break; if (s < r[1] && e > r[0]) return true; } return false; };
  const byText = new Map();
  const consider = (s, e, enc) => {
    stats.total++;
    if (inExcluded(s, e)) { stats.excludedRegion++; return; }
    const raw = enc === 'ascii' ? textAscii(bytes, s, e) : textWide(bytes, s, e);
    const t = raw.trim();
    if (t.length < minLen) return;
    if (t.length > MAX_CANDIDATE_CHARS) { stats.tooLong = (stats.tooLong || 0) + 1; return; } // text blobs, not rule strings
    const lower = t.toLowerCase();
    if (!keepImportNames && ctx.importNames && ctx.importNames.has(lower)) { stats.excludedImport++; return; }
    if (BOILERPLATE.some((re) => re.test(t))) { stats.boilerplate++; return; }
    let cat = categorize(t);
    // a format specifier inside random bytes ("`%p ha") is not a message
    if (cat && cat.cat === 'format string' && !/[A-Za-z]{3,}/.test(t.replace(/%[-+ #0-9.]*(?:l{0,2}|h|z|I64)[sdiuxXpcSf]/g, ' '))) cat = null;
    if (!cat && looksLikeNoise(t)) { stats.noise++; return; }
    if (useStoplist && inStoplist(t)) { stats.stoplisted++; return; }
    const prev = byText.get(t);
    if (prev) { if (prev.enc !== enc && !prev.encs.includes(enc)) prev.encs.push(enc); return; }
    const off = s + (enc === 'ascii' ? raw.indexOf(t) : 2 * raw.indexOf(t));
    const region = ctx.regionAt ? ctx.regionAt(off) : 'other';
    byText.set(t, { text: t, enc, encs: [enc], offset: off, category: cat ? cat.cat : 'text', score: scoreString(t, cat, region), region });
  };
  runsAscii(bytes, minLen, (s, e) => consider(s, e, 'ascii'));
  runsWide(bytes, minLen, (s, e) => consider(s, e, 'wide'));
  return { candidates: [...byText.values()], stats };
}

/** Pick up to `max` strings: best score first, no duplicates or substrings of picked ones (case-insensitive). */
export function pickStrings(candidates, max) {
  const sorted = candidates.slice().sort((a, b) => b.score - a.score || a.offset - b.offset);
  const picked = [];
  const lows = [];
  for (const c of sorted) {
    if (picked.length >= max) break;
    const t = c.text.length > MAX_STRING_CHARS ? c.text.slice(0, MAX_STRING_CHARS) : c.text;
    const l = t.toLowerCase();
    if (lows.some((x) => x.includes(l) || l.includes(x))) continue;
    lows.push(l);
    picked.push({ ...c, text: t, truncatedFrom: c.text.length > MAX_STRING_CHARS ? c.text.length : null });
  }
  return picked;
}

export function escapeYaraText(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x5c) out += '\\\\';
    else if (c === 0x22) out += '\\"';
    else if (c >= 0x20 && c <= 0x7e) out += s[i];
    else out += '\\x' + (c & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

function encodeFor(t, enc) {
  if (enc === 'ascii') { const b = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i) & 0xff; return b; }
  const b = new Uint8Array(t.length * 2); for (let i = 0; i < t.length; i++) b[2 * i] = t.charCodeAt(i) & 0xff; return b;
}
export function occurs(bytes, needle) {
  if (!needle.length) return false;
  const n0 = needle[0];
  for (let i = bytes.indexOf(n0); i >= 0 && i + needle.length <= bytes.length; i = bytes.indexOf(n0, i + 1)) {
    let ok = true;
    for (let k = 1; k < needle.length; k++) if (bytes[i + k] !== needle[k]) { ok = false; break; }
    if (ok) return true;
  }
  return false;
}
export function stringPresent(bytes, s) {
  return s.encs.some((e) => occurs(bytes, encodeFor(s.text, e)));
}
