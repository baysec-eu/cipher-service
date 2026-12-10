// In-memory archive reading for the File Analyzer: list and extract entries of
// ZIP (stored, deflate, zstd; ZipCrypto and WinZip AES decryption), TAR (ustar,
// GNU long names, pax), gzip (multi-member) and Zstandard. Pure JS, runs in the
// browser, in a worker and in Node. Every decompression is bounded by an output
// limit so a decompression bomb cannot exhaust memory or hang the page.

import pako from 'pako';
import { Decompress as ZstdDecompress } from 'fzstd';
import { xzDecompress } from '../../../lib/compress/lzma.js';
import { ecb } from '@noble/ciphers/aes.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';

export const DEFAULT_LIMIT = 512 * 1024 * 1024;

export class ArchiveError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.code = code;
    Object.assign(this, extra);
  }
}

const u16 = (b, o) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b, o) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 0x100000000;

// --- CRC-32 -----------------------------------------------------------------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
export function crc32(b, from = 0, to = b.length) {
  let c = 0xffffffff;
  for (let i = from; i < to; i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const crcUpdate = (c, byte) => (CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8)) >>> 0;

// --- bounded decompression --------------------------------------------------

function concat(chunks, total) {
  if (chunks.length === 1 && chunks[0].length === total) return chunks[0];
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}

/**
 * Inflate a deflate (raw) or zlib stream, never producing more than `limit`
 * bytes. Returns { out, consumed } where consumed is the number of input bytes
 * that belong to the stream (exact; lets callers find where the stream ends).
 */
export function inflateBounded(data, { raw = true, limit = DEFAULT_LIMIT, from = 0 } = {}) {
  const inf = new pako.Inflate({ raw, chunkSize: 65536 });
  const chunks = [];
  let total = 0;
  inf.onData = (chunk) => {
    total += chunk.length;
    if (total > limit) throw new ArchiveError('TOO_BIG', `Output exceeds the ${limit} byte limit`, { limit });
    chunks.push(chunk);
  };
  inf.onEnd = () => {};
  const STEP = 1 << 20;
  let pos = from;
  let consumed = -1;
  while (pos < data.length) {
    const end = Math.min(data.length, pos + STEP);
    inf.push(data.subarray(pos, end), end >= data.length);
    if (inf.err) throw new ArchiveError('CORRUPT', `Corrupt deflate data: ${inf.msg || inf.err}`);
    if (inf.ended) { consumed = end - inf.strm.avail_in - from; break; }
    pos = end;
  }
  if (consumed < 0) throw new ArchiveError('TRUNCATED', 'Compressed stream ends before its end marker');
  return { out: concat(chunks, total), consumed };
}

export function zstdBounded(data, limit = DEFAULT_LIMIT) {
  const chunks = [];
  let total = 0;
  const d = new ZstdDecompress((chunk) => {
    total += chunk.length;
    if (total > limit) throw new ArchiveError('TOO_BIG', `Output exceeds the ${limit} byte limit`, { limit });
    chunks.push(chunk);
  });
  const STEP = 1 << 20;
  try {
    for (let pos = 0; pos < data.length; pos += STEP) d.push(data.subarray(pos, Math.min(data.length, pos + STEP)), pos + STEP >= data.length);
  } catch (e) {
    if (e instanceof ArchiveError) throw e;
    throw new ArchiveError('CORRUPT', `Corrupt Zstandard data: ${e && e.message ? e.message : e}`);
  }
  return concat(chunks, total);
}

// --- ZIP --------------------------------------------------------------------

const ZIP_METHODS = {
  0: 'stored', 1: 'shrunk', 6: 'imploded', 8: 'deflate', 9: 'deflate64', 12: 'bzip2', 14: 'LZMA',
  19: 'LZ77', 93: 'zstd', 95: 'xz', 96: 'JPEG', 97: 'WavPack', 98: 'PPMd', 99: 'AES',
};
const SUPPORTED_METHODS = new Set([0, 8, 93]);

function decodeName(bytes, utf8Flag) {
  if (utf8Flag) return new TextDecoder('utf-8').decode(bytes);
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { /* fall back */ }
  let s = '';
  for (const c of bytes) s += String.fromCharCode(c);
  return s;
}

function dosTime(date, time) {
  if (!date) return null;
  const y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31;
  const h = time >> 11, mi = (time >> 5) & 63, s = (time & 31) * 2;
  if (mo < 1 || mo > 12 || d < 1) return null;
  return `${y}-${String(mo).padStart(2, '0')}-${String(d).padStart(2, '0')} ${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function parseExtra(b, from, len, e) {
  let p = from;
  const end = Math.min(b.length, from + len);
  while (p + 4 <= end) {
    const id = u16(b, p), sz = u16(b, p + 2), d = p + 4;
    if (d + sz > end) break;
    if (id === 0x0001) {
      let q = d;
      if (e.size === 0xffffffff && q + 8 <= d + sz) { e.size = u64(b, q); q += 8; }
      if (e.csize === 0xffffffff && q + 8 <= d + sz) { e.csize = u64(b, q); q += 8; }
      if (e.localOffset === 0xffffffff && q + 8 <= d + sz) { e.localOffset = u64(b, q); q += 8; }
    } else if (id === 0x9901 && sz >= 7) {
      e.aes = { version: u16(b, d), strength: b[d + 4], method: u16(b, d + 5) };
    } else if (id === 0x5455 && sz >= 5 && (b[d] & 1)) {
      const t = u32(b, d + 1);
      if (t) e.mtime = new Date(t * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
    }
    p = d + sz;
  }
}

function findEocd(b) {
  const min = Math.max(0, b.length - 65557);
  for (let i = b.length - 22; i >= min; i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) {
      const commentLen = u16(b, i + 20);
      if (i + 22 + commentLen <= b.length) return i;
    }
  }
  return -1;
}

/** Two entries with the same path: the second silently overwrites (or hides) the first on extraction. */
function markDuplicates(entries) {
  const seen = new Map();
  for (const e of entries) {
    if (e.isDir) continue;
    const k = String(e.path).replace(/\\/g, '/').toLowerCase();
    if (seen.has(k)) { const first = seen.get(k); for (const x of [first, e]) if (!x.pathWarnings.includes('duplicate name')) x.pathWarnings.push('duplicate name'); }
    else seen.set(k, e);
  }
}

/** .xz stream, bounded output (the repo's LZMA2 decoder). */
function xzBounded(bytes, limit) {
  try {
    const r = xzDecompress(bytes, { maxOutput: limit });
    return r && r.data ? r.data : r;
  } catch (e) {
    if (/limit|too large|exceed/i.test(String(e && e.message))) throw new ArchiveError('TOO_BIG', `Decompresses to more than ${limit} bytes`);
    throw new ArchiveError('CORRUPT', `xz stream could not be decoded: ${e && e.message ? e.message : e}`);
  }
}

function finishEntry(e) {
  e.isDir = /\/$/.test(e.path) && e.size === 0;
  const parts = e.path.replace(/\/+$/, '').split('/');
  e.name = parts[parts.length - 1] || e.path;
  e.encrypted = !!(e.flags & 1);
  const realMethod = e.method === 99 && e.aes ? e.aes.method : e.method;
  e.methodName = ZIP_METHODS[e.method] === 'AES' && e.aes ? `${ZIP_METHODS[realMethod] || `method ${realMethod}`}` : (ZIP_METHODS[e.method] || `method ${e.method}`);
  e.encryption = !e.encrypted ? '' : e.aes ? `AES-${[0, 128, 192, 256][e.aes.strength] || '?'}` : (e.flags & 0x40) ? 'strong encryption (unsupported)' : 'ZipCrypto';
  e.supported = SUPPORTED_METHODS.has(realMethod) && !(e.flags & 0x40);
  const warn = [];
  if (/(^|[\\/])\.\.([\\/]|$)/.test(e.path)) warn.push('path traversal (..)');
  if (/^(\\\\|\/\/)/.test(e.path)) warn.push('UNC path');
  else if (/^([\\/]|[A-Za-z]:)/.test(e.path)) warn.push('absolute path');
  if (/[‪-‮⁦-⁩]/.test(e.path)) warn.push('text direction control characters in name');
  e.pathWarnings = warn;
  return e;
}

export function listZip(b, base = 0) {
  const warnings = [];
  const entries = [];
  let comment = '';
  let eocd = findEocd(b);
  let cdOffset = -1, cdCount = 0;
  if (eocd >= 0) {
    cdCount = u16(b, eocd + 10);
    let cdSize = u32(b, eocd + 12);
    cdOffset = u32(b, eocd + 16);
    const cl = u16(b, eocd + 20);
    comment = decodeName(b.subarray(eocd + 22, eocd + 22 + cl), true);
    // ZIP64 locator right before the EOCD
    const loc = eocd - 20;
    if (loc >= 0 && u32(b, loc) === 0x07064b50) {
      const z64 = u64(b, loc + 8);
      if (z64 + 56 <= b.length && u32(b, z64) === 0x06064b50) {
        cdCount = u64(b, z64 + 32);
        cdSize = u64(b, z64 + 40);
        cdOffset = u64(b, z64 + 48);
      }
    }
    // Data prepended to the archive (self-extractors) shifts every offset.
    const expected = eocd - cdSize;
    if (u32(b, cdOffset) !== 0x02014b50 && expected >= 0 && u32(b, expected) === 0x02014b50) {
      warnings.push(`${expected - cdOffset} bytes precede the archive (prepended data, e.g. a self-extractor stub); offsets adjusted.`);
      base = expected - cdOffset;
      cdOffset = expected;
    } else if (base === 0 && cdOffset + cdSize < eocd && u32(b, cdOffset) === 0x02014b50) {
      // fine
    }
  }
  if (cdOffset >= 0 && u32(b, cdOffset) === 0x02014b50) {
    let p = cdOffset;
    let guard = 0;
    while (p + 46 <= b.length && u32(b, p) === 0x02014b50) {
      if (++guard > 10_000_000) { warnings.push('Central directory entry count is absurd; stopped.'); break; }
      const flags = u16(b, p + 8);
      const nameLen = u16(b, p + 28), extraLen = u16(b, p + 30), commLen = u16(b, p + 32);
      const e = {
        index: entries.length,
        versionMadeBy: u16(b, p + 4), versionNeeded: u16(b, p + 6), flags, method: u16(b, p + 10),
        mtime: dosTime(u16(b, p + 14), u16(b, p + 12)), dosTime: u16(b, p + 12),
        crc: u32(b, p + 16), csize: u32(b, p + 20), size: u32(b, p + 24),
        externalAttr: u32(b, p + 38), localOffset: u32(b, p + 42),
        path: decodeName(b.subarray(p + 46, p + 46 + nameLen), flags & 0x800),
        comment: commLen ? decodeName(b.subarray(p + 46 + nameLen + extraLen, p + 46 + nameLen + extraLen + commLen), flags & 0x800) : '',
      };
      parseExtra(b, p + 46 + nameLen, extraLen, e);
      e.localOffset += base;
      entries.push(finishEntry(e));
      p += 46 + nameLen + extraLen + commLen;
    }
    if (cdCount && entries.length !== cdCount && cdCount !== 0xffff) warnings.push(`End record declares ${cdCount} entries, central directory holds ${entries.length}.`);
  } else {
    warnings.push('No central directory found (truncated or damaged archive); entries were recovered from local headers.');
    let p = 0;
    while (p + 30 <= b.length) {
      if (!(b[p] === 0x50 && b[p + 1] === 0x4b && b[p + 2] === 3 && b[p + 3] === 4)) { p++; continue; }
      const flags = u16(b, p + 6);
      const nameLen = u16(b, p + 26), extraLen = u16(b, p + 28);
      if (nameLen === 0 || nameLen > 4096 || p + 30 + nameLen > b.length) { p++; continue; }
      const e = {
        index: entries.length, versionNeeded: u16(b, p + 4), flags, method: u16(b, p + 8),
        mtime: dosTime(u16(b, p + 12), u16(b, p + 10)), dosTime: u16(b, p + 10),
        crc: u32(b, p + 14), csize: u32(b, p + 18), size: u32(b, p + 22), localOffset: p,
        path: decodeName(b.subarray(p + 30, p + 30 + nameLen), flags & 0x800), comment: '',
      };
      parseExtra(b, p + 30 + nameLen, extraLen, e);
      if (flags & 8) {
        e.sizeUnknown = true;
        warnings.push(`${e.path}: sizes are stored after the data (data descriptor); extraction scans for the end of the stream.`);
      }
      entries.push(finishEntry(e));
      p += 30 + nameLen + extraLen + (flags & 8 ? 0 : e.csize);
      if (flags & 8) p++;
    }
  }
  for (const e of entries) {
    const lo = e.localOffset;
    if (u32(b, lo) !== 0x04034b50) { e.dataOffset = -1; e.error = 'local header missing at the recorded offset'; continue; }
    const ln = u16(b, lo + 26), le = u16(b, lo + 28);
    e.dataOffset = lo + 30 + ln + le;
    if (e.sizeUnknown) e.csize = Math.max(0, b.length - e.dataOffset);
    if (e.dataOffset + e.csize > b.length) e.error = 'entry data runs past the end of the file';
  }
  const end = eocd >= 0 ? eocd + 22 + u16(b, eocd + 20) : b.length;
  markDuplicates(entries);
  return { kind: 'zip', entries, warnings, comment, archiveEnd: end, archiveStart: base };
}

// ZipCrypto (traditional PKWARE) decryption.
function zipCryptoDecrypt(data, password, check) {
  let k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
  const upd = (c) => {
    k0 = crcUpdate(k0, c);
    k1 = (Math.imul((k1 + (k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
    k2 = crcUpdate(k2, k1 >>> 24);
  };
  for (const c of new TextEncoder().encode(password)) upd(c);
  const out = new Uint8Array(Math.max(0, data.length - 12));
  for (let i = 0; i < data.length; i++) {
    const t = (k2 | 2) & 0xffff;
    const p = data[i] ^ ((Math.imul(t, t ^ 1) >>> 8) & 0xff);
    upd(p);
    if (i < 12) {
      if (i === 11 && p !== check) return null;
    } else out[i - 12] = p;
  }
  return out;
}

function aesDecrypt(data, password, strength) {
  const keyLen = [0, 16, 24, 32][strength];
  if (!keyLen) throw new ArchiveError('UNSUPPORTED', `Unknown AES strength ${strength}`);
  const saltLen = keyLen / 2;
  if (data.length < saltLen + 2 + 10) throw new ArchiveError('CORRUPT', 'AES entry is too short');
  const salt = data.subarray(0, saltLen);
  const verifier = data.subarray(saltLen, saltLen + 2);
  const dk = pbkdf2(sha1, new TextEncoder().encode(password), salt, { c: 1000, dkLen: keyLen * 2 + 2 });
  if (dk[keyLen * 2] !== verifier[0] || dk[keyLen * 2 + 1] !== verifier[1]) return null;
  const encKey = dk.subarray(0, keyLen), authKey = dk.subarray(keyLen, keyLen * 2);
  const cipher = data.subarray(saltLen + 2, data.length - 10);
  const mac = hmac(sha1, authKey, cipher).subarray(0, 10);
  const stored = data.subarray(data.length - 10);
  const macOk = mac.every((v, i) => v === stored[i]);
  // CTR mode with a little-endian counter starting at 1.
  const blocks = Math.ceil(cipher.length / 16);
  const ctr = new Uint8Array(blocks * 16);
  for (let i = 0; i < blocks; i++) {
    let n = i + 1;
    for (let j = 0; j < 8 && n > 0; j++) { ctr[i * 16 + j] = n & 0xff; n = Math.floor(n / 256); }
  }
  const ks = ecb(encKey, { disablePadding: true }).encrypt(ctr);
  const out = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) out[i] = cipher[i] ^ ks[i];
  return { out, macOk };
}

function extractZipEntry(b, listing, e, { password, limit }) {
  if (e.isDir) return { bytes: new Uint8Array(0), warnings: [] };
  if (e.dataOffset < 0) throw new ArchiveError('CORRUPT', e.error || 'Entry data not found');
  const warnings = [];
  let data = b.subarray(e.dataOffset, Math.min(b.length, e.dataOffset + e.csize));
  let method = e.method;
  let checkCrc = true;
  if (e.encrypted) {
    if (password == null || password === '') throw new ArchiveError('PASSWORD', `${e.path} is encrypted (${e.encryption}); a password is needed.`);
    if (e.aes) {
      const r = aesDecrypt(data, password, e.aes.strength);
      if (!r) throw new ArchiveError('BAD_PASSWORD', 'Wrong password (AES verifier mismatch).');
      if (!r.macOk) warnings.push('AES authentication code does not match: the data was modified or the password collides.');
      data = r.out;
      method = e.aes.method;
      if (e.aes.version === 2) checkCrc = false;
    } else if (e.flags & 0x40) {
      throw new ArchiveError('UNSUPPORTED', 'Strong encryption (PKWARE SES) is not supported.');
    } else {
      const check = (e.flags & 8) ? (e.dosTime >>> 8) & 0xff : (e.crc >>> 24) & 0xff;
      const r = zipCryptoDecrypt(data, password, check);
      if (!r) throw new ArchiveError('BAD_PASSWORD', 'Wrong password (ZipCrypto check byte mismatch).');
      data = r;
    }
  }
  const declared = e.size || 0;
  const cap = Math.min(limit, Math.max(declared, 1) + 0); // never more than declared or the limit
  let out;
  if (method === 0) {
    out = data;
    if (!e.sizeUnknown && out.length !== declared) warnings.push(`Stored size ${out.length} differs from declared ${declared}.`);
  } else if (method === 8) {
    const lim = e.sizeUnknown ? limit : Math.min(limit, declared);
    try {
      out = inflateBounded(data, { raw: true, limit: lim }).out;
    } catch (err) {
      if (err.code === 'TOO_BIG' && !e.sizeUnknown && lim === declared && declared < limit) {
        throw new ArchiveError('LIES', `${e.path} inflates to more than its declared ${declared} bytes; the header is forged (decompression bomb pattern). Stopped.`);
      }
      throw err;
    }
  } else if (method === 93) {
    out = zstdBounded(data, e.sizeUnknown ? limit : Math.min(limit, Math.max(cap, declared)));
  } else {
    throw new ArchiveError('UNSUPPORTED', `Compression method ${e.methodName} is not supported in the browser.`);
  }
  if (checkCrc && !e.sizeUnknown && e.crc && crc32(out) !== e.crc) warnings.push(`CRC-32 mismatch: stored ${e.crc.toString(16).padStart(8, '0')}, computed ${crc32(out).toString(16).padStart(8, '0')}.`);
  return { bytes: out, warnings };
}

// --- TAR --------------------------------------------------------------------

const TAR_TYPES = { '0': 'file', '\0': 'file', '1': 'hard link', '2': 'symlink', '3': 'char device', '4': 'block device', '5': 'directory', '6': 'FIFO', '7': 'contiguous file' };

function tarStr(b, o, n) {
  let e = o;
  while (e < o + n && e < b.length && b[e] !== 0) e++;
  return new TextDecoder('utf-8').decode(b.subarray(o, e));
}
function tarNum(b, o, n) {
  if (b[o] & 0x80) { // base-256
    let v = 0;
    for (let i = 1; i < n; i++) v = v * 256 + b[o + i];
    return v;
  }
  const s = tarStr(b, o, n).trim();
  return s ? parseInt(s, 8) || 0 : 0;
}
export function tarChecksumOk(b, o = 0) {
  if (o + 512 > b.length) return false;
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : b[o + i];
  const stored = tarNum(b, o + 148, 8);
  return stored === sum && sum !== 256;
}
export function looksLikeTar(b) {
  return b.length >= 512 && tarChecksumOk(b, 0);
}

export function listTar(b) {
  const entries = [];
  const warnings = [];
  let p = 0;
  let longName = null, pax = {};
  let guard = 0;
  while (p + 512 <= b.length) {
    if (++guard > 5_000_000) { warnings.push('Absurd number of TAR headers; stopped.'); break; }
    let zero = true;
    for (let i = 0; i < 512; i++) if (b[p + i]) { zero = false; break; }
    if (zero) break;
    if (!tarChecksumOk(b, p)) { warnings.push(`Header checksum mismatch at offset ${p}; stopped reading.`); break; }
    const type = String.fromCharCode(b[p + 156] || 0x30);
    const size = tarNum(b, p + 124, 12);
    const data = p + 512;
    const next = data + Math.ceil(size / 512) * 512;
    if (type === 'L') { longName = tarStr(b, data, size); p = next; continue; }
    if (type === 'x' || type === 'g') {
      const txt = new TextDecoder('utf-8').decode(b.subarray(data, Math.min(b.length, data + size)));
      const rec = {};
      for (const line of txt.split('\n')) { const m = line.match(/^\d+ ([^=]+)=(.*)$/); if (m) rec[m[1]] = m[2]; }
      if (type === 'x') pax = rec;
      p = next;
      continue;
    }
    const prefix = b[p + 257] === 0x75 ? tarStr(b, p + 345, 155) : '';
    let path = longName || pax.path || (prefix ? `${prefix}/${tarStr(b, p, 100)}` : tarStr(b, p, 100));
    const realSize = pax.size ? parseInt(pax.size, 10) : size;
    const mt = pax.mtime ? parseFloat(pax.mtime) : tarNum(b, p + 136, 12);
    const e = {
      index: entries.length, path, size: realSize, csize: realSize, method: 0,
      methodName: TAR_TYPES[type] || `type ${type}`, typeflag: type,
      mtime: mt ? new Date(mt * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : null,
      mode: tarNum(b, p + 100, 8).toString(8), owner: tarStr(b, p + 265, 32) || String(tarNum(b, p + 108, 8)),
      linkName: tarStr(b, p + 157, 100), dataOffset: data, flags: 0, supported: true, encrypted: false, encryption: '',
    };
    if (data + realSize > b.length) e.error = 'entry data runs past the end of the archive';
    if (e.linkName) e.note = `-> ${e.linkName}`;
    finishEntry(e);
    e.encrypted = false;
    e.methodName = TAR_TYPES[type] || `type ${type}`;
    e.isDir = type === '5';
    e.supported = type === '0' || type === '\0' || type === '7';
    // links, special files and permission bits that extraction would apply
    if ((type === '1' || type === '2') && e.linkName) {
      if (/^([\\/]|[A-Za-z]:)/.test(e.linkName)) e.pathWarnings.push(`${TAR_TYPES[type]} to absolute path ${e.linkName}`);
      if (/(^|[\\/])\.\.([\\/]|$)/.test(e.linkName)) e.pathWarnings.push(`${TAR_TYPES[type]} escapes with ..`);
    }
    if (type === '3' || type === '4') e.pathWarnings.push(TAR_TYPES[type]);
    if (type === '6') e.pathWarnings.push('FIFO');
    const mode = tarNum(b, p + 100, 8);
    if (mode & 0o4000) e.pathWarnings.push(`setuid (mode ${mode.toString(8)})`);
    if (mode & 0o2000) e.pathWarnings.push(`setgid (mode ${mode.toString(8)})`);
    entries.push(e);
    longName = null; pax = {};
    p = data + Math.ceil(realSize / 512) * 512;
  }
  markDuplicates(entries);
  return { kind: 'tar', entries, warnings, archiveEnd: Math.min(b.length, p + 1024) };
}

function extractTarEntry(b, listing, e) {
  if (e.isDir || !e.supported) return { bytes: new Uint8Array(0), warnings: e.supported ? [] : [`${e.methodName} has no data`] };
  return { bytes: b.subarray(e.dataOffset, Math.min(b.length, e.dataOffset + e.size)), warnings: e.error ? [e.error] : [] };
}

// --- gzip -------------------------------------------------------------------

export function parseGzipHeader(b, o = 0) {
  if (o + 18 > b.length || b[o] !== 0x1f || b[o + 1] !== 0x8b || b[o + 2] !== 8) return null;
  const flg = b[o + 3];
  if (flg & 0xe0) return null;
  let p = o + 10;
  const h = { mtime: u32(b, o + 4), os: b[o + 9], name: '', comment: '' };
  if (flg & 4) { const xl = u16(b, p); p += 2 + xl; }
  if (flg & 8) { const s = p; while (p < b.length && b[p]) p++; h.name = decodeName(b.subarray(s, p), false); p++; }
  if (flg & 16) { const s = p; while (p < b.length && b[p]) p++; h.comment = decodeName(b.subarray(s, p), false); p++; }
  if (flg & 2) p += 2;
  if (p >= b.length) return null;
  h.dataOffset = p;
  return h;
}

export function gunzipBounded(b, limit = DEFAULT_LIMIT) {
  const parts = [];
  let total = 0;
  let o = 0;
  const warnings = [];
  let members = 0;
  while (o < b.length) {
    const h = parseGzipHeader(b, o);
    if (!h) {
      if (members === 0) throw new ArchiveError('CORRUPT', 'Not a gzip stream');
      warnings.push(`${b.length - o} bytes of non-gzip data follow the last member (offset ${o}).`);
      break;
    }
    const { out, consumed } = inflateBounded(b, { raw: true, limit: limit - total, from: h.dataOffset });
    parts.push(out);
    total += out.length;
    members++;
    const tr = h.dataOffset + consumed;
    if (tr + 8 <= b.length) {
      const crc = u32(b, tr), isize = u32(b, tr + 4);
      if (crc !== crc32(out)) warnings.push(`Member ${members}: CRC-32 mismatch.`);
      if (isize !== (out.length >>> 0) % 0x100000000) warnings.push(`Member ${members}: size field mismatch.`);
    } else warnings.push(`Member ${members}: trailer missing (truncated).`);
    o = tr + 8;
    while (o < b.length && b[o] === 0 && o < b.length) o++; // zero padding
  }
  return { bytes: concat(parts, total), warnings, members };
}

// --- dispatch ---------------------------------------------------------------

const baseName = (n) => String(n || '').split(/[\\/]/).pop();

/**
 * Inspect a container and return its listing.
 * kind: 'zip' | 'tar' | 'gzip' | 'zstd'
 * For gzip / zstd the payload is decompressed straight away when it is small
 * enough (`autoLimit`); a TAR inside is listed directly.
 */
export function openArchive(bytes, kind, fileName = '', { autoLimit = 256 * 1024 * 1024, limit = DEFAULT_LIMIT } = {}) {
  if (kind === 'zip') {
    const l = listZip(bytes);
    l.label = 'ZIP';
    return l;
  }
  if (kind === 'tar') { const l = listTar(bytes); l.label = 'TAR'; return l; }
  if (kind === 'gzip' || kind === 'zstd' || kind === 'xz') {
    const isGz = kind === 'gzip';
    const isXz = kind === 'xz';
    const h = isGz ? parseGzipHeader(bytes, 0) : null;
    const declared = isGz ? u32(bytes, bytes.length - 4) : isXz ? null : zstdFrameSize(bytes);
    const inner = (h && h.name) || baseName(fileName).replace(/\.(t?gz|gzip|zst|zstd|tzst|xz|txz)$/i, (m) => (/^\.t/i.test(m) ? '.tar' : '')) || 'data';
    const wrapper = { kind, label: isGz ? 'gzip' : isXz ? 'xz' : 'Zstandard', warnings: [], header: h, declaredSize: declared };
    const one = {
      index: 0, path: inner, name: inner, size: declared, csize: bytes.length, method: isGz ? 8 : 93,
      methodName: isGz ? 'deflate' : isXz ? 'xz (LZMA2)' : 'zstd', mtime: h && h.mtime ? new Date(h.mtime * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : null,
      encrypted: false, encryption: '', supported: true, isDir: false, pathWarnings: [], sizeNote: isGz ? 'declared in trailer (modulo 4 GiB)' : (declared == null ? 'not stored in frame header' : ''),
    };
    // ISIZE is the last 4 bytes: of a cut stream that is arbitrary data. Deflate cannot exceed about
    // 1032:1, so a declared size beyond that is not trusted: the stream is most likely truncated.
    if (isGz && declared != null && bytes.length > 18 && declared / Math.max(1, bytes.length - 18) > 1032) {
      one.size = null;
      one.sizeNote = 'unknown: the trailer is not plausible for this stream (truncated gzip stream?)';
      wrapper.warnings.push(`Trailer declares ${declared} bytes, more than deflate can produce from ${bytes.length} bytes: truncated gzip stream, size not trusted.`);
      wrapper.truncated = true;
    }
    if (declared != null && declared > autoLimit && one.size != null) {
      wrapper.entries = [one];
      wrapper.deferred = true;
      return wrapper;
    }
    let dec;
    try {
      dec = isGz ? gunzipBounded(bytes, Math.min(limit, autoLimit)) : isXz ? { bytes: xzBounded(bytes, Math.min(limit, autoLimit)), warnings: [] } : { bytes: zstdBounded(bytes, Math.min(limit, autoLimit)), warnings: [] };
    } catch (e) {
      wrapper.entries = [one];
      wrapper.deferred = true;
      wrapper.warnings.push(e.code === 'TOO_BIG' ? `Decompresses to more than ${autoLimit} bytes; expand it explicitly.` : e.message);
      return wrapper;
    }
    wrapper.warnings.push(...dec.warnings);
    one.size = dec.bytes.length;
    one.sizeNote = '';
    if (looksLikeTar(dec.bytes)) {
      const t = listTar(dec.bytes);
      return { ...t, label: `TAR (${wrapper.label} compressed)`, wrapper, inner: dec.bytes, warnings: [...wrapper.warnings, ...t.warnings], compressedSize: bytes.length };
    }
    wrapper.entries = [one];
    wrapper.inner = dec.bytes;
    return wrapper;
  }
  throw new ArchiveError('UNSUPPORTED', `No reader for ${kind}`);
}

export function zstdFrameSize(b) {
  if (b.length < 6 || u32(b, 0) !== 0xfd2fb528) return null;
  const fhd = b[4];
  const fcsFlag = fhd >> 6, single = (fhd >> 5) & 1, dictFlag = fhd & 3;
  let p = 5 + (single ? 0 : 1) + [0, 1, 2, 4][dictFlag];
  const size = [single ? 1 : 0, 2, 4, 8][fcsFlag];
  if (!size || p + size > b.length) return null;
  if (size === 1) return b[p];
  if (size === 2) return u16(b, p) + 256;
  if (size === 4) return u32(b, p);
  return u64(b, p);
}

/** Extract entry `index` from a listing produced by openArchive. */
export function extractEntry(bytes, listing, index, { password, limit = DEFAULT_LIMIT } = {}) {
  const e = listing.entries[index];
  if (!e) throw new ArchiveError('NOT_FOUND', `No entry ${index}`);
  if (listing.kind === 'zip') return extractZipEntry(bytes, listing, e, { password, limit });
  if (listing.kind === 'tar') return extractTarEntry(listing.inner || bytes, listing, e);
  if (listing.kind === 'gzip' || listing.kind === 'zstd' || listing.kind === 'xz') {
    if (listing.inner) return { bytes: listing.inner, warnings: [] };
    if (listing.kind === 'gzip') { const r = gunzipBounded(bytes, limit); return { bytes: r.bytes, warnings: r.warnings }; }
    if (listing.kind === 'xz') return { bytes: xzBounded(bytes, limit), warnings: [] };
    return { bytes: zstdBounded(bytes, limit), warnings: [] };
  }
  throw new ArchiveError('UNSUPPORTED', `No reader for ${listing.kind}`);
}

export function containerKind(ident) {
  if (!ident) return null;
  if (ident.container && ['zip', 'tar', 'gzip', 'zstd', 'xz'].includes(ident.container)) return ident.container;
  const t = String(ident.type || '');
  if (/^Gzip/i.test(t) || /gzip/i.test(t) && ident.family === 'archive') return 'gzip';
  if (/Zstandard/i.test(t)) return 'zstd';
  if (/^TAR/i.test(t)) return 'tar';
  if (ident.mime === 'application/zip' || /\(OOXML\)|JAR|APK|IPA|OpenDocument|VSIX|NuGet|ZIP/.test(t)) return 'zip';
  return null;
}
