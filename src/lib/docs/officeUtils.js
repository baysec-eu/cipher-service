/**
 * Shared helpers for the Office document analysis modules: hashing, magic
 * sniffing, tolerant decompression, ZIP access and small formatting helpers.
 */

import { unzipSync, unzlibSync, inflateSync, Unzlib, Inflate } from 'fflate';
import { sha1 } from '@noble/hashes/legacy.js';
import { md5Hex, sha256Hex, bytesToHex } from '../binary/binUtils.js';

export { md5Hex, sha256Hex, bytesToHex };

export function sha1Hex(bytes) { return bytesToHex(sha1(bytes)); }

export function hashes(bytes) {
  return { md5: md5Hex(bytes), sha1: sha1Hex(bytes), sha256: sha256Hex(bytes) };
}

export const u16 = (b, o) => (o >= 0 && o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
export const u32 = (b, o) => (o >= 0 && o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
export const u64n = (b, o) => u32(b, o) + u32(b, o + 4) * 4294967296;

export function latin1(b, start = 0, end = b.length) {
  let s = '';
  for (let i = start; i < end && i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}

export function utf16le(b, start = 0, end = b.length) {
  let s = '';
  for (let i = start; i + 1 < end && i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | (b[i + 1] << 8));
  return s;
}

export function utf8(b) {
  try { return new TextDecoder('utf-8').decode(b); } catch { return latin1(b); }
}

/** Zero-terminated ANSI string at offset; returns { str, next }. */
export function cstr(b, o, max = b.length) {
  let e = o;
  while (e < b.length && e < o + max && b[e] !== 0) e++;
  return { str: latin1(b, o, e), next: e + 1 };
}

/** Inflate that tolerates a missing end of stream (returns what decodes). */
export function tolerantInflate(data, zlib = true) {
  try { return { data: zlib ? unzlibSync(data) : inflateSync(data), complete: true }; } catch (e) { /* streaming fallback */ }
  const parts = [];
  try {
    const s = zlib ? new Unzlib((c) => parts.push(c)) : new Inflate((c) => parts.push(c));
    s.push(data, false);
  } catch (e) { /* keep what we have */ }
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let p = 0;
  for (const c of parts) { out.set(c, p); p += c.length; }
  return { data: out, complete: false };
}

/** ZIP read. Returns { entries: {name: Uint8Array}, error? } */
export function readZip(bytes) {
  try { return { entries: unzipSync(bytes) }; } catch (e) { return { entries: null, error: e.message || String(e) }; }
}

export function isZip(b) { return b && b.length >= 4 && b[0] === 0x50 && b[1] === 0x4B && (b[2] === 3 || b[2] === 5 || b[2] === 7) ; }

const MAGICS = [
  [[0x4D, 0x5A], 'PE/MZ executable (EXE/DLL)'],
  [[0x7F, 0x45, 0x4C, 0x46], 'ELF executable'],
  [[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], 'OLE2 Compound File (legacy Office / MSI)'],
  [[0x50, 0x4B, 0x03, 0x04], 'ZIP archive (or OOXML / JAR / APK)'],
  [[0x25, 0x50, 0x44, 0x46], 'PDF document'],
  [[0x7B, 0x5C, 0x72, 0x74], 'RTF document'],
  [[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], 'Windows shortcut (LNK)'],
  [[0x4D, 0x53, 0x43, 0x46], 'Microsoft Cabinet (CAB)'],
  [[0x52, 0x61, 0x72, 0x21], 'RAR archive'],
  [[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], '7-Zip archive'],
  [[0x1F, 0x8B], 'GZIP data'],
  [[0x89, 0x50, 0x4E, 0x47], 'PNG image'],
  [[0xFF, 0xD8, 0xFF], 'JPEG image'],
  [[0x47, 0x49, 0x46, 0x38], 'GIF image'],
  [[0x42, 0x4D], 'BMP image (or text starting with BM)'],
  [[0xCA, 0xFE, 0xBA, 0xBE], 'Java class / Mach-O universal'],
  [[0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D], 'OneNote section'],
  [[0x49, 0x54, 0x53, 0x46], 'Compiled HTML Help (CHM)'],
  [[0x23, 0x21], 'Script with shebang'],
  [[0x3C, 0x3F, 0x78, 0x6D, 0x6C], 'XML document'],
  [[0x01, 0x00, 0x09, 0x00, 0x00, 0x03], 'Windows Metafile (WMF)'],
  [[0xD7, 0xCD, 0xC6, 0x9A], 'Placeable Windows Metafile (WMF)'],
  [[0x01, 0x00, 0x00, 0x00], 'EMF / little-endian structure (uncertain)'],
];

/** Best-effort file type sniff from leading bytes. */
export function sniffMagic(b) {
  if (!b || !b.length) return 'empty';
  for (const [sig, name] of MAGICS) {
    if (b.length >= sig.length && sig.every((v, i) => b[i] === v)) return name;
  }
  const head = latin1(b, 0, Math.min(b.length, 512)).toLowerCase();
  if (/^\s*<(!doctype html|html|script)/.test(head)) return 'HTML / script';
  if (/^\s*<\?xml|^\s*</.test(head)) return 'XML / markup';
  if (/(powershell|cmd(\.exe)?\s*\/c|wscript|cscript|createobject|function\s|var\s|dim\s|set\s)/.test(head)) return 'Text (script-like)';
  let printable = 0;
  const n = Math.min(b.length, 512);
  for (let i = 0; i < n; i++) { const c = b[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) printable++; }
  if (printable / n > 0.95) return 'Text';
  return 'Unknown binary data';
}

export function hexdump(b, max = b.length) {
  const L = [];
  for (let o = 0; o < Math.min(b.length, max); o += 16) {
    const row = b.subarray(o, Math.min(o + 16, b.length));
    const hx = Array.from(row, (x) => x.toString(16).padStart(2, '0')).join(' ');
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    L.push(o.toString(16).padStart(8, '0') + '  ' + hx.padEnd(48) + '  ' + asc);
  }
  return L.join('\n');
}

export function printable(s) {
  let out = '';
  for (const ch of String(s)) {
    const c = ch.charCodeAt(0);
    out += c < 0x20 ? '\\x' + c.toString(16).padStart(2, '0') : ch;
  }
  return out;
}

/** Decode XML character entities (the common five plus numeric). */
export function xmlUnescape(s) {
  return String(s).replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (m, e) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try { return String.fromCodePoint(cp); } catch { return m; }
    }
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[e];
  });
}

/** Parse attributes of an XML start tag string into an object (local names, prefixes kept as given). */
export function xmlAttrs(tag) {
  const out = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(tag))) out[m[1]] = xmlUnescape(m[3] != null ? m[3] : m[4]);
  return out;
}

/** Return all start tags (with attributes) whose local name matches. */
export function xmlFindTags(xml, localName) {
  const re = new RegExp('<(?:[A-Za-z_][\\w.-]*:)?' + localName + '(?=[\\s/>])[^>]*>', 'g');
  const out = [];
  let m;
  while ((m = re.exec(xml))) out.push({ tag: m[0], index: m.index, attrs: xmlAttrs(m[0]) });
  return out;
}

/** Text content of the first element with this local name. */
export function xmlText(xml, localName) {
  const re = new RegExp('<(?:[A-Za-z_][\\w.-]*:)?' + localName + '(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z_][\\w.-]*:)?' + localName + '>');
  const m = re.exec(xml);
  return m ? xmlUnescape(m[1].replace(/<[^>]+>/g, '')) : null;
}

export function sevRank(s) { return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[s] ?? 0; }

export function fmtHashes(h, indent = '    ') {
  return [`${indent}MD5:     ${h.md5}`, `${indent}SHA-1:   ${h.sha1}`, `${indent}SHA-256: ${h.sha256}`];
}
