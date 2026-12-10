/**
 * Shared helpers for the file triage modules (pdf, lnk, eml, containers, apk,
 * scriptDeobf). Pure JS, browser + Node. Every reader is bounds-checked and
 * never throws on malformed input; callers collect `warnings` instead.
 */

import pako from 'pako';
import { md5, sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { toBytes, bytesToHex, bytesToBase64 } from '../binary/binUtils.js';
import { isWhitespaceCode, trimEndChars } from '../util/trimEnd.js';

export { toBytes, bytesToHex, bytesToBase64 };

// ---------------------------------------------------------------------------
// hashes / sniffing / payload export
// ---------------------------------------------------------------------------
export function hashes(bytes) {
  return { md5: bytesToHex(md5(bytes)), sha1: bytesToHex(sha1(bytes)), sha256: bytesToHex(sha256(bytes)) };
}

const MAGICS = [
  [[0x4d, 0x5a], 'PE executable (MZ)', 'application/x-msdownload', 'executable'],
  [[0x7f, 0x45, 0x4c, 0x46], 'ELF executable', 'application/x-elf', 'executable'],
  [[0xcf, 0xfa, 0xed, 0xfe], 'Mach-O executable', 'application/x-mach-binary', 'executable'],
  [[0xce, 0xfa, 0xed, 0xfe], 'Mach-O executable', 'application/x-mach-binary', 'executable'],
  [[0xca, 0xfe, 0xba, 0xbe], 'Java class or universal Mach-O', 'application/java-vm', 'executable'],
  [[0x25, 0x50, 0x44, 0x46], 'PDF document', 'application/pdf', 'document'],
  [[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], 'OLE2 compound file (legacy Office / MSI / MSG)', 'application/x-ole-storage', 'document'],
  [[0x50, 0x4b, 0x03, 0x04], 'ZIP archive (or OOXML / JAR / APK)', 'application/zip', 'archive'],
  [[0x50, 0x4b, 0x05, 0x06], 'ZIP archive (empty)', 'application/zip', 'archive'],
  [[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00], 'RAR5 archive', 'application/vnd.rar', 'archive'],
  [[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00], 'RAR4 archive', 'application/vnd.rar', 'archive'],
  [[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], '7z archive', 'application/x-7z-compressed', 'archive'],
  [[0x1f, 0x8b], 'gzip data', 'application/gzip', 'archive'],
  [[0x4d, 0x53, 0x43, 0x46], 'Microsoft Cabinet (CAB)', 'application/vnd.ms-cab-compressed', 'archive'],
  [[0x42, 0x5a, 0x68], 'bzip2 data', 'application/x-bzip2', 'archive'],
  [[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], 'xz data', 'application/x-xz', 'archive'],
  [[0x28, 0xb5, 0x2f, 0xfd], 'zstd data', 'application/zstd', 'archive'],
  [[0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], 'Windows shortcut (LNK)', 'application/x-ms-shortcut', 'script'],
  [[0x76, 0x68, 0x64, 0x78, 0x66, 0x69, 0x6c, 0x65], 'VHDX disk image', 'application/octet-stream', 'archive'],
  [[0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78], 'VHD disk image (footer copy at start)', 'application/octet-stream', 'archive'],
  [[0x78, 0x9f, 0x3e, 0x22], 'TNEF (winmail.dat)', 'application/ms-tnef', 'document'],
  [[0x64, 0x65, 0x78, 0x0a], 'Android DEX', 'application/octet-stream', 'executable'],
  [[0x03, 0x00, 0x08, 0x00], 'Android binary XML', 'application/octet-stream', 'document'],
  [[0x89, 0x50, 0x4e, 0x47], 'PNG image', 'image/png', 'image'],
  [[0xff, 0xd8, 0xff], 'JPEG image', 'image/jpeg', 'image'],
  [[0x47, 0x49, 0x46, 0x38], 'GIF image', 'image/gif', 'image'],
  [[0x7b, 0x5c, 0x72, 0x74, 0x66], 'RTF document', 'application/rtf', 'document'],
  [[0x49, 0x54, 0x53, 0x46], 'Compiled HTML help (CHM)', 'application/vnd.ms-htmlhelp', 'executable'],
];

/** Identify a payload by its leading bytes. Returns {label, mime, kind}. */
export function sniffMagic(bytes) {
  if (!bytes || bytes.length === 0) return { label: 'empty', mime: 'application/octet-stream', kind: 'empty' };
  for (const [sig, label, mime, kind] of MAGICS) {
    if (bytes.length < sig.length) continue;
    let okk = true;
    for (let i = 0; i < sig.length; i++) if (bytes[i] !== sig[i]) { okk = false; break; }
    if (okk) return { label, mime, kind };
  }
  if (bytes.length > 0x8006 && latin1(bytes, 0x8001, 0x8006) === 'CD001') return { label: 'ISO 9660 image', mime: 'application/x-iso9660-image', kind: 'archive' };
  if (bytes.length >= 512 && latin1(bytes, bytes.length - 512, bytes.length - 504) === 'conectix') return { label: 'VHD disk image', mime: 'application/octet-stream', kind: 'archive' };
  const head = latin1(bytes, 0, Math.min(bytes.length, 512)).toLowerCase();
  if (/^#!/.test(head)) return { label: 'script with shebang', mime: 'text/x-script', kind: 'script' };
  if (/^\s*<(\?xml|html|!doctype html|hta:application)/.test(head) || head.includes('<html')) return { label: 'HTML / XML text', mime: 'text/html', kind: 'document' };
  if (/^(mime-version|received|from|return-path|delivered-to|x-[a-z-]+):/m.test(head) && /\n(subject|from|to|date):/i.test('\n' + head)) return { label: 'email message', mime: 'message/rfc822', kind: 'document' };
  let printableCount = 0;
  const n = Math.min(bytes.length, 1024);
  for (let i = 0; i < n; i++) { const c = bytes[i]; if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f) || c >= 0x80) printableCount++; }
  if (printableCount / n > 0.97) return { label: 'text', mime: 'text/plain', kind: 'text' };
  return { label: 'unknown binary data', mime: 'application/octet-stream', kind: 'unknown' };
}

export function toDataUrl(bytes, mime = 'application/octet-stream') {
  return 'data:' + (mime || 'application/octet-stream') + ';base64,' + bytesToBase64(bytes);
}

// ---------------------------------------------------------------------------
// text decoding
// ---------------------------------------------------------------------------
export function latin1(bytes, start = 0, end = bytes.length) {
  start = Math.max(0, start); end = Math.min(bytes.length, end);
  let s = '';
  for (let i = start; i < end; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(end, i + 0x8000)));
  return s;
}

export function latin1ToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

export function utf16le(bytes, start = 0, end = bytes.length, stopAtNul = false) {
  start = Math.max(0, start); end = Math.min(bytes.length, end);
  let s = '';
  for (let i = start; i + 1 < end; i += 2) {
    const c = bytes[i] | (bytes[i + 1] << 8);
    if (stopAtNul && c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

export function utf16be(bytes, start = 0, end = bytes.length, stopAtNul = false) {
  let s = '';
  for (let i = Math.max(0, start); i + 1 < end && i + 1 < bytes.length; i += 2) {
    const c = (bytes[i] << 8) | bytes[i + 1];
    if (stopAtNul && c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

export function utf8(bytes, start = 0, end = bytes.length) {
  try { return new TextDecoder('utf-8').decode(bytes.subarray(Math.max(0, start), Math.min(bytes.length, end))); } catch { return latin1(bytes, start, end); }
}

/** Decode bytes in a named charset; unknown charsets fall back to UTF-8. */
export function decodeCharset(bytes, charset) {
  const cs = String(charset || 'utf-8').trim().toLowerCase().replace(/^"|"$/g, '');
  if (cs === 'us-ascii' || cs === 'ascii') return latin1(bytes);
  if (cs === 'utf-16le') return utf16le(bytes);
  if (cs === 'utf-16be') return utf16be(bytes);
  try { return new TextDecoder(cs, { fatal: false }).decode(bytes); } catch { /* unsupported label */ }
  return utf8(bytes);
}

// ---------------------------------------------------------------------------
// decompression (synchronous; pako is a pure-JS inflate already in the project)
// ---------------------------------------------------------------------------
/**
 * Inflate zlib (or raw deflate when `raw`). Tolerant: a truncated or corrupt
 * stream returns whatever was produced before the error plus an `error` string.
 */
export function inflate(data, raw = false) {
  const inf = new pako.Inflate({ raw });
  const chunks = [];
  inf.onData = (c) => chunks.push(c);
  let error = null;
  try { inf.push(data, true); } catch (e) { error = e.message; }
  if (inf.err && !error) error = inf.msg || ('inflate error ' + inf.err);
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  if (!raw && error && total === 0) {
    const r = inflate(data, true);
    if (!r.error || r.data.length) return r;
  }
  if (!error && !inf.ended && data.length) error = 'incomplete deflate stream';
  return { data: out, error };
}

export function gunzip(data) {
  try { return { data: pako.ungzip(data), error: null }; } catch (e) { return { data: new Uint8Array(0), error: e.message }; }
}

// ---------------------------------------------------------------------------
// little readers
// ---------------------------------------------------------------------------
export function u16le(b, o) { return o >= 0 && o + 2 <= b.length ? (b[o] | (b[o + 1] << 8)) : 0; }
export function u32le(b, o) { return o >= 0 && o + 4 <= b.length ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000) : 0; }
export function u64le(b, o) { return u32le(b, o) + u32le(b, o + 4) * 0x100000000; }
export function u16be(b, o) { return o >= 0 && o + 2 <= b.length ? ((b[o] << 8) | b[o + 1]) : 0; }
export function u32be(b, o) { return o >= 0 && o + 4 <= b.length ? (b[o] * 0x1000000 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) : 0; }
export function u64be(b, o) { return u32be(b, o) * 0x100000000 + u32be(b, o + 4); }

/** Windows FILETIME (100ns since 1601) at offset -> ISO string or null. */
export function filetime(b, o) {
  const lo = u32le(b, o), hi = u32le(b, o + 4);
  if (lo === 0 && hi === 0) return null;
  const ms = (hi * 4294967296 + lo) / 10000 - 11644473600000;
  const d = new Date(ms);
  if (isNaN(d.getTime()) || ms < -62135596800000 || ms > 253402300799000) return null;
  return d.toISOString();
}

export function dosDateTime(date, time) {
  const y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31;
  const h = time >> 11, mi = (time >> 5) & 63, s = (time & 31) * 2;
  const pad = (n) => String(n).padStart(2, '0');
  return `${y}-${pad(mo)}-${pad(d)} ${pad(h)}:${pad(mi)}:${pad(s)}`;
}

export function guidLE(b, o) {
  if (o < 0 || o + 16 > b.length) return '';
  const h = (i) => b[o + i].toString(16).padStart(2, '0');
  return ('{' + h(3) + h(2) + h(1) + h(0) + '-' + h(5) + h(4) + '-' + h(7) + h(6) + '-' + h(8) + h(9) + '-' + h(10) + h(11) + h(12) + h(13) + h(14) + h(15) + '}').toUpperCase();
}

// ---------------------------------------------------------------------------
// report helpers
// ---------------------------------------------------------------------------
export function title(L, t) { L.push(t); L.push('='.repeat(60)); }
export function section(L, t) { L.push(''); L.push(t); L.push('-'.repeat(60)); }
export function kv(L, k, v, w = 22) { L.push((k + ':').padEnd(w) + ' ' + (v === undefined || v === null || v === '' ? '(none)' : v)); }
export function fmtSize(n) { return n + ' bytes' + (n >= 1024 ? ' (' + (n / 1024 < 1024 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(2) + ' MiB') + ')' : ''); }

/** Decode the catalogue input; returns {bytes} or {error} report string. */
export function inputBytes(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return { error: 'Error: could not decode input bytes: ' + e.message }; }
  if (!bytes || bytes.length === 0) return { error: 'Error: no input bytes supplied.' };
  return { bytes };
}

/** Run a report function and convert any unexpected exception into an Error string. */
export function safeReport(fn) {
  try { return fn(); } catch (e) { return 'Error: unexpected failure while parsing: ' + (e && e.message ? e.message : String(e)); }
}

/**
 * Wrap catalogue op descriptors so a sync or async op never throws or rejects:
 * any unexpected failure becomes an "Error: ..." report string.
 */
export function guardOps(ops) {
  const msg = (id, e) => 'Error: ' + id + ' could not finish on this input (' + (e && e.message ? e.message : String(e)) + '). The file is probably truncated or damaged.';
  return ops.map((o) => {
    if (typeof o.func !== 'function' || o.func.__guarded) return o;
    const inner = o.func;
    const func = function (...args) {
      try {
        const r = inner.apply(this, args);
        if (r && typeof r.then === 'function') return r.then((v) => v, (e) => msg(o.id, e));
        return r;
      } catch (e) { return msg(o.id, e); }
    };
    func.__guarded = true;
    return { ...o, func };
  });
}

export function pushWarnings(L, warnings) {
  if (warnings && warnings.length) {
    section(L, 'Parser warnings');
    // identical warnings (one per repeated structure, or the same warning
    // collected by two passes) are printed once with a count
    const counts = new Map();
    for (const w of warnings) counts.set(w, (counts.get(w) || 0) + 1);
    for (const [w, n] of counts) L.push('  ! ' + w + (n > 1 ? '  (x' + n + ')' : ''));
  }
}

export function pushFindings(L, findings) {
  section(L, 'Findings');
  if (!findings || !findings.length) { L.push('  (no suspicious indicators)'); return; }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sorted = findings.slice().sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  for (const f of sorted) L.push('  [' + f.severity.toUpperCase() + '] ' + f.message);
}

/** Printable one-line view of a string (escape control characters, keep everything). */
export function printable(s) {
  return String(s).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, (c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

export function hexdump(d, base = 0) {
  const out = [];
  for (let o = 0; o < d.length; o += 16) {
    const row = d.subarray(o, o + 16);
    out.push((base + o).toString(16).padStart(8, '0') + '  ' + Array.from(row).map((x) => x.toString(16).padStart(2, '0')).join(' ').padEnd(48) + '  ' + Array.from(row).map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''));
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// ZIP reader (used for JAR / APK; tolerant: central directory first, then
// local headers by scanning when the directory is missing)
// ---------------------------------------------------------------------------
export function parseZip(bytes) {
  const warnings = [];
  const entries = [];
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65557); i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 5 && bytes[i + 3] === 6) { eocd = i; break; }
  }
  if (eocd >= 0) {
    const count = u16le(bytes, eocd + 10);
    const cdSize = u32le(bytes, eocd + 12);
    let cdOff = u32le(bytes, eocd + 16);
    if (cdOff + cdSize > eocd) { warnings.push('central directory offset beyond the end record; adjusting for prepended data'); cdOff = eocd - cdSize; }
    let p = cdOff;
    for (let k = 0; k < count && p + 46 <= bytes.length; k++) {
      if (u32le(bytes, p) !== 0x02014b50) { warnings.push('central directory entry ' + k + ' has a bad signature'); break; }
      const flags = u16le(bytes, p + 8), method = u16le(bytes, p + 10);
      const time = u16le(bytes, p + 12), date = u16le(bytes, p + 14);
      const crc = u32le(bytes, p + 16), csize = u32le(bytes, p + 20), size = u32le(bytes, p + 24);
      const nlen = u16le(bytes, p + 28), elen = u16le(bytes, p + 30), clen = u16le(bytes, p + 32);
      const lho = u32le(bytes, p + 42);
      const nameBytes = bytes.subarray(p + 46, p + 46 + nlen);
      const name = (flags & 0x800) ? utf8(nameBytes) : latin1(nameBytes);
      entries.push({ name, flags, method, crc, compressedSize: csize, size, localHeaderOffset: lho, modified: dosDateTime(date, time), encrypted: !!(flags & 1) });
      p += 46 + nlen + elen + clen;
    }
    return { entries, warnings, centralDirectoryOffset: cdOff, eocdOffset: eocd };
  }
  warnings.push('no end of central directory record; scanning local file headers');
  for (let p = 0; p + 30 <= bytes.length; p++) {
    if (bytes[p] !== 0x50 || bytes[p + 1] !== 0x4b || bytes[p + 2] !== 3 || bytes[p + 3] !== 4) continue;
    const flags = u16le(bytes, p + 6), method = u16le(bytes, p + 8);
    const csize = u32le(bytes, p + 18), size = u32le(bytes, p + 22);
    const nlen = u16le(bytes, p + 26), elen = u16le(bytes, p + 28);
    const name = latin1(bytes, p + 30, p + 30 + nlen);
    entries.push({ name, flags, method, crc: u32le(bytes, p + 14), compressedSize: csize, size, localHeaderOffset: p, modified: dosDateTime(u16le(bytes, p + 12), u16le(bytes, p + 10)), encrypted: !!(flags & 1) });
    p += 29 + nlen + elen + (csize > 0 ? csize : 0);
  }
  return { entries, warnings, centralDirectoryOffset: -1, eocdOffset: -1 };
}

/** Return {data} with the decompressed bytes of a parsed ZIP entry, or {error}. */
export function zipEntryData(bytes, e) {
  const p = e.localHeaderOffset;
  if (u32le(bytes, p) !== 0x04034b50) return { error: 'bad local header signature for ' + e.name };
  const nlen = u16le(bytes, p + 26), elen = u16le(bytes, p + 28);
  const start = p + 30 + nlen + elen;
  const comp = bytes.subarray(start, Math.min(bytes.length, start + e.compressedSize));
  if (e.encrypted) return { error: 'entry is encrypted' };
  if (e.method === 0) return { data: comp };
  if (e.method === 8) {
    const r = inflate(comp, true);
    return r.error && !r.data.length ? { error: r.error } : { data: r.data, warning: r.error };
  }
  return { error: 'unsupported compression method ' + e.method };
}

export function findZipEntry(zip, name) {
  return zip.entries.find((e) => e.name === name) || zip.entries.find((e) => e.name.toLowerCase() === String(name).toLowerCase());
}

// Extensions considered risky in attachments / containers
export const EXEC_EXT = ['exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'msi', 'msp', 'msc', 'sys', 'drv', 'ocx', 'jar', 'apk', 'dex', 'elf', 'appx', 'msix', 'appref-ms', 'application', 'xll', 'gadget'];
export const SCRIPT_EXT = ['js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'wsc', 'hta', 'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'lnk', 'url', 'scf', 'reg', 'inf', 'sct', 'chm', 'py', 'sh', 'command', 'iqy', 'slk', 'settingcontent-ms', 'library-ms', 'search-ms', 'svg', 'html', 'htm', 'shtml', 'xhtml'];
export const ARCHIVE_EXT = ['zip', 'rar', '7z', 'iso', 'img', 'vhd', 'vhdx', 'cab', 'gz', 'tgz', 'tar', 'ace', 'arj', 'lzh', 'xz', 'bz2', 'z', 'udf', 'r00', 'r01'];
export const DOC_EXT = ['doc', 'docx', 'docm', 'dot', 'dotm', 'xls', 'xlsx', 'xlsm', 'xlsb', 'xlam', 'ppt', 'pptx', 'pptm', 'rtf', 'pdf', 'one', 'odt', 'ods', 'msg', 'eml'];
const DECOY_EXT = DOC_EXT.concat(['jpg', 'jpeg', 'png', 'gif', 'txt', 'mp3', 'mp4', 'zip', 'rar', 'csv']);

export function classifyName(name) {
  const raw = String(name || '');
  const lower = trimEndChars(raw.toLowerCase(), (c) => c === 46 || isWhitespaceCode(c));
  const parts = lower.split('.');
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const prev = parts.length > 2 ? parts[parts.length - 2].trim() : '';
  const flags = [];
  if (EXEC_EXT.includes(ext)) flags.push('executable');
  if (SCRIPT_EXT.includes(ext)) flags.push('script');
  if (ARCHIVE_EXT.includes(ext)) flags.push('archive');
  if (DOC_EXT.includes(ext) && /m$/.test(ext)) flags.push('macro-enabled document');
  if (prev && DECOY_EXT.includes(prev) && (EXEC_EXT.includes(ext) || SCRIPT_EXT.includes(ext) || ARCHIVE_EXT.includes(ext))) flags.push('double extension');
  if (/[‮‭‏‎⁦-⁩]/.test(raw)) flags.push('bidirectional control character in name');
  if (/\s{4,}\.[a-z0-9]+$/i.test(raw)) flags.push('whitespace padding before extension');
  return { ext, flags };
}
