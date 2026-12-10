// Archive and container formats: ZIP, TAR, and GZIP member inspection.
// Browser-safe: ZIP/GZIP via fflate (pure JS), TAR via a from-scratch
// 512-byte-header reader/writer (the ustar format is simple enough to not
// warrant a dependency).
//
// String I/O convention (same as the zstd ops): binary archives are carried as
// hex by default (optionally base64). Decode ops auto-detect hex vs base64 so a
// create op's output feeds straight back into the matching extract op.
//
// Reversible pairs: zip_create <-> unzip_extract, tar_create <-> tar_extract.
// Analyzers (one-way): unzip_list, tar_list, gzip_info.

import { zipSync, unzipSync, strToU8, strFromU8 } from 'fflate';
import { toBytes } from '../binary/binUtils.js';

// -------------------------------------------------------------------------
// byte <-> string helpers
// -------------------------------------------------------------------------
function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function hexToBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

function toBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const isHex = (s) => /^[0-9a-fA-F\s]+$/.test(s) && s.replace(/\s+/g, '').length % 2 === 0;
const isB64 = (s) => /^[A-Za-z0-9+/=\s]+$/.test(s) && s.replace(/\s+/g, '').length % 4 === 0;

// Parse an incoming archive string. The shared toBytes helper handles hex,
// base64 and "data:...;base64," URLs (and falls back to raw utf8).
function parseArchiveInput(input) {
  const s = String(input || '').trim();
  if (!s) return new Uint8Array();
  return toBytes(s);
}

function formatBytes(bytes, fmt) {
  return (String(fmt || 'hex').toLowerCase() === 'base64') ? toBase64(bytes) : toHex(bytes);
}

function bytesToText(bytes, as) {
  if (String(as || 'text').toLowerCase() === 'hex') return toHex(bytes);
  return new TextDecoder().decode(bytes);
}

// =========================================================================
// ZIP (fflate)
// =========================================================================
export function zipCreate(input, filename, outputFormat) {
  const name = (filename && String(filename).trim()) || 'file.txt';
  const data = strToU8(String(input === undefined || input === null ? '' : input));
  const zipped = zipSync({ [name]: data }, { level: 6 });
  return formatBytes(zipped, outputFormat);
}

function readZipEntries(input) {
  const bytes = parseArchiveInput(input);
  if (bytes.length === 0) throw new Error('No ZIP data supplied');
  return unzipSync(bytes);
}

export function unzipList(input) {
  const entries = readZipEntries(input);
  const names = Object.keys(entries);
  if (names.length === 0) return 'ZIP archive contains no entries.';
  const lines = ['ZIP archive: ' + names.length + ' entr' + (names.length === 1 ? 'y' : 'ies'), ''];
  for (const name of names) {
    lines.push(entries[name].length + '\t' + name);
  }
  return lines.join('\n');
}

export function unzipExtract(input, entryName, extractAs) {
  const entries = readZipEntries(input);
  const names = Object.keys(entries);
  if (names.length === 0) throw new Error('ZIP archive contains no entries');
  const wanted = entryName && String(entryName).trim();
  const name = wanted || names[0];
  if (!(name in entries)) {
    throw new Error('Entry "' + name + '" not found. Available: ' + names.join(', '));
  }
  return bytesToText(entries[name], extractAs);
}

// =========================================================================
// TAR (from-scratch ustar reader/writer)
// =========================================================================
const BLOCK = 512;

function writeOctal(view, offset, len, value) {
  // len includes the terminating NUL; write (len-1) octal digits then NUL.
  const s = value.toString(8).padStart(len - 1, '0') + '\0';
  for (let i = 0; i < len; i++) view[offset + i] = s.charCodeAt(i) & 0xff;
}

function writeString(view, offset, len, str) {
  for (let i = 0; i < len; i++) {
    view[offset + i] = i < str.length ? (str.charCodeAt(i) & 0xff) : 0;
  }
}

export function tarCreate(input, filename, outputFormat) {
  const name = (filename && String(filename).trim()) || 'file.txt';
  const data = new TextEncoder().encode(String(input === undefined || input === null ? '' : input));
  const dataBlocks = Math.ceil(data.length / BLOCK);
  const total = BLOCK + dataBlocks * BLOCK + 2 * BLOCK; // header + data + 2 zero blocks
  const out = new Uint8Array(total);

  writeString(out, 0, 100, name);          // name
  writeOctal(out, 100, 8, 0o644);          // mode
  writeOctal(out, 108, 8, 0);              // uid
  writeOctal(out, 116, 8, 0);              // gid
  writeOctal(out, 124, 12, data.length);   // size
  writeOctal(out, 136, 12, 0);             // mtime (epoch; deterministic output)
  out[156] = '0'.charCodeAt(0);            // typeflag: regular file
  writeString(out, 257, 6, 'ustar');       // magic "ustar\0"
  out[257 + 5] = 0;
  out[263] = '0'.charCodeAt(0);            // version "00"
  out[264] = '0'.charCodeAt(0);

  // checksum: fill field with spaces, sum all header bytes, then write octal.
  for (let i = 148; i < 156; i++) out[i] = 0x20;
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += out[i];
  const chk = sum.toString(8).padStart(6, '0');
  for (let i = 0; i < 6; i++) out[148 + i] = chk.charCodeAt(i);
  out[154] = 0;     // NUL
  out[155] = 0x20;  // space

  out.set(data, BLOCK);
  return formatBytes(out, outputFormat);
}

function readTarString(bytes, offset, len) {
  let end = offset;
  const limit = offset + len;
  while (end < limit && bytes[end] !== 0) end++;
  return new TextDecoder().decode(bytes.subarray(offset, end));
}

// A tar header's stored checksum must equal the sum of all 512 header bytes
// with the 8-byte checksum field counted as spaces. This rejects ZIP/other
// data that happens to fill 512-byte blocks.
function tarChecksumOk(bytes, offset) {
  if (offset + BLOCK > bytes.length) return false;
  const stored = readTarString(bytes, offset + 148, 8).trim().replace(/[^0-7]/g, '');
  if (!stored) return false;
  const want = parseInt(stored, 8);
  let unsigned = 0;
  let signed = 0;
  for (let i = 0; i < BLOCK; i++) {
    const b = (i >= 148 && i < 156) ? 0x20 : bytes[offset + i];
    unsigned += b;
    signed += (b < 128 ? b : b - 256);
  }
  return want === unsigned || want === (signed >>> 0) || want === signed;
}

function isZeroBlock(bytes, offset) {
  for (let i = 0; i < BLOCK; i++) {
    if (offset + i >= bytes.length) return true;
    if (bytes[offset + i] !== 0) return false;
  }
  return true;
}

function parseTar(input) {
  const bytes = parseArchiveInput(input);
  if (bytes.length === 0) throw new Error('No TAR data supplied');
  // Validate the first header before trusting the stream, so non-TAR input
  // (e.g. a ZIP) is rejected instead of yielding phantom entries.
  if (bytes.length < BLOCK || !tarChecksumOk(bytes, 0)) {
    throw new Error('Not a TAR archive (no valid ustar header / checksum mismatch)');
  }
  const entries = [];
  let offset = 0;
  while (offset + BLOCK <= bytes.length) {
    if (isZeroBlock(bytes, offset)) break; // end-of-archive marker
    if (!tarChecksumOk(bytes, offset)) {
      throw new Error('Corrupt TAR: header checksum mismatch at offset ' + offset);
    }
    const name = readTarString(bytes, offset, 100);
    const prefix = readTarString(bytes, offset + 345, 155);
    const fullName = prefix ? prefix + '/' + name : name;
    const sizeStr = readTarString(bytes, offset + 124, 12).trim().replace(/[^0-7]/g, '');
    const size = sizeStr ? parseInt(sizeStr, 8) : 0;
    const typeflag = String.fromCharCode(bytes[offset + 156] || 0x30);
    const dataStart = offset + BLOCK;
    const data = bytes.subarray(dataStart, dataStart + size);
    entries.push({ name: fullName, size, typeflag, data });
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
  }
  return entries;
}

const TAR_TYPE = {
  '0': 'file', '\0': 'file', '1': 'hard link', '2': 'symlink',
  '3': 'char device', '4': 'block device', '5': 'directory',
  '6': 'FIFO', '7': 'contiguous', 'g': 'pax global', 'x': 'pax', 'L': 'long name'
};

export function tarList(input) {
  const entries = parseTar(input);
  if (entries.length === 0) return 'TAR archive contains no entries.';
  const lines = ['TAR archive: ' + entries.length + ' entr' + (entries.length === 1 ? 'y' : 'ies'), ''];
  for (const e of entries) {
    const type = TAR_TYPE[e.typeflag] || ('type ' + e.typeflag);
    lines.push(e.size + '\t' + type + '\t' + e.name);
  }
  return lines.join('\n');
}

export function tarExtract(input, entryName, extractAs) {
  const entries = parseTar(input);
  const files = entries.filter(e => e.typeflag === '0' || e.typeflag === '\0');
  if (files.length === 0) throw new Error('TAR archive contains no file entries');
  const wanted = entryName && String(entryName).trim();
  let entry;
  if (wanted) {
    entry = entries.find(e => e.name === wanted);
    if (!entry) throw new Error('Entry "' + wanted + '" not found. Available: ' + entries.map(e => e.name).join(', '));
  } else {
    entry = files[0];
  }
  return bytesToText(entry.data, extractAs);
}

// =========================================================================
// GZIP member inspection (RFC 1952) - analyzer
// =========================================================================
const GZIP_OS = {
  0: 'FAT (MS-DOS/Windows)', 1: 'Amiga', 2: 'VMS', 3: 'Unix', 4: 'VM/CMS',
  5: 'Atari TOS', 6: 'HPFS (OS/2)', 7: 'Macintosh', 8: 'Z-System', 9: 'CP/M',
  10: 'TOPS-20', 11: 'NTFS', 12: 'QDOS', 13: 'Acorn RISCOS', 255: 'unknown'
};

export function gzipInfo(input) {
  const b = parseArchiveInput(input);
  if (b.length < 18) throw new Error('Input too short to be a gzip member');
  if (b[0] !== 0x1f || b[1] !== 0x8b) throw new Error('Not a gzip member (bad magic ' + toHex(b.subarray(0, 2)) + ')');

  const cm = b[2];
  const flg = b[3];
  const mtime = (b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24)) >>> 0;
  const xfl = b[8];
  const os = b[9];

  const flags = [];
  if (flg & 1) flags.push('FTEXT');
  if (flg & 2) flags.push('FHCRC');
  if (flg & 4) flags.push('FEXTRA');
  if (flg & 8) flags.push('FNAME');
  if (flg & 16) flags.push('FCOMMENT');

  const lines = [];
  lines.push('Format: gzip (RFC 1952)');
  lines.push('Compression method: ' + (cm === 8 ? 'deflate (8)' : ('reserved/unknown (' + cm + ')')));
  lines.push('Flags: ' + (flags.length ? flags.join(', ') : 'none') + ' (0x' + flg.toString(16).padStart(2, '0') + ')');
  lines.push('Modification time: ' + (mtime === 0 ? 'not set' : new Date(mtime * 1000).toISOString()));
  lines.push('Extra flags (XFL): ' + xfl + (xfl === 2 ? ' (max compression)' : xfl === 4 ? ' (fastest)' : ''));
  lines.push('Operating system: ' + (GZIP_OS[os] || ('unknown (' + os + ')')));

  let p = 10;
  if (flg & 4) { // FEXTRA
    const xlen = b[p] | (b[p + 1] << 8);
    lines.push('Extra field length: ' + xlen + ' bytes');
    p += 2 + xlen;
  }
  if (flg & 8) { // FNAME (null-terminated latin-1)
    let end = p;
    while (end < b.length && b[end] !== 0) end++;
    lines.push('Original filename: ' + new TextDecoder('latin1').decode(b.subarray(p, end)));
    p = end + 1;
  }
  if (flg & 16) { // FCOMMENT
    let end = p;
    while (end < b.length && b[end] !== 0) end++;
    lines.push('Comment: ' + new TextDecoder('latin1').decode(b.subarray(p, end)));
    p = end + 1;
  }
  if (flg & 2) { // FHCRC
    lines.push('Header CRC16: 0x' + ((b[p] | (b[p + 1] << 8)) >>> 0).toString(16).padStart(4, '0'));
    p += 2;
  }

  // Trailer: CRC32 (LE) + ISIZE (LE, original size mod 2^32)
  const crc32 = (b[b.length - 8] | (b[b.length - 7] << 8) | (b[b.length - 6] << 16) | (b[b.length - 5] << 24)) >>> 0;
  const isize = (b[b.length - 4] | (b[b.length - 3] << 8) | (b[b.length - 2] << 16) | (b[b.length - 1] << 24)) >>> 0;
  lines.push('Payload CRC32: 0x' + crc32.toString(16).padStart(8, '0'));
  lines.push('Uncompressed size (mod 2^32): ' + isize + ' bytes');
  lines.push('Compressed member size: ' + b.length + ' bytes');

  return lines.join('\n');
}
