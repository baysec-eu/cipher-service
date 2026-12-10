/**
 * Byte sniffing helpers (pure): signature detection, printable ratio, and the
 * 32-bit length-header framing used by common LSB embedders.
 */
import pakoV from 'pako';

export function printableRatio(bytes, n = bytes.length) {
  const len = Math.min(n, bytes.length);
  if (!len) return 0;
  let p = 0;
  for (let i = 0; i < len; i++) { const b = bytes[i]; if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) p++; }
  return p / len;
}

function latin1Text(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x4000) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 0x4000)));
  return s;
}

/** Decode as UTF-8 when it is valid, otherwise latin1. */
export function bytesToText(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (e) { return latin1Text(bytes); }
}

// Magic-byte signatures (offset 0 unless stated).
const MAGICS = [
  { name: 'PNG image', ext: 'png', mime: 'image/png', sig: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] },
  { name: 'JPEG image', ext: 'jpg', mime: 'image/jpeg', sig: [0xFF, 0xD8, 0xFF] },
  { name: 'GIF image', ext: 'gif', mime: 'image/gif', sig: [0x47, 0x49, 0x46, 0x38] },
  { name: 'BMP image', ext: 'bmp', mime: 'image/bmp', sig: [0x42, 0x4D], weak: true },
  { name: 'WebP image', ext: 'webp', mime: 'image/webp', sig: [0x52, 0x49, 0x46, 0x46], at8: [0x57, 0x45, 0x42, 0x50] },
  { name: 'WAV audio', ext: 'wav', mime: 'audio/wav', sig: [0x52, 0x49, 0x46, 0x46], at8: [0x57, 0x41, 0x56, 0x45] },
  { name: 'RIFF container', ext: 'riff', mime: 'application/octet-stream', sig: [0x52, 0x49, 0x46, 0x46] },
  { name: 'PDF document', ext: 'pdf', mime: 'application/pdf', sig: [0x25, 0x50, 0x44, 0x46] },
  { name: 'ZIP archive', ext: 'zip', mime: 'application/zip', sig: [0x50, 0x4B, 0x03, 0x04] },
  { name: 'ZIP (empty)', ext: 'zip', mime: 'application/zip', sig: [0x50, 0x4B, 0x05, 0x06] },
  { name: 'RAR archive', ext: 'rar', mime: 'application/vnd.rar', sig: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07] },
  { name: '7z archive', ext: '7z', mime: 'application/x-7z-compressed', sig: [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] },
  { name: 'GZIP data', ext: 'gz', mime: 'application/gzip', sig: [0x1F, 0x8B, 0x08] },
  { name: 'BZIP2 data', ext: 'bz2', mime: 'application/x-bzip2', sig: [0x42, 0x5A, 0x68, 0x39] },
  { name: 'XZ data', ext: 'xz', mime: 'application/x-xz', sig: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] },
  { name: 'Zstandard data', ext: 'zst', mime: 'application/zstd', sig: [0x28, 0xB5, 0x2F, 0xFD] },
  { name: 'ELF executable', ext: 'elf', mime: 'application/x-elf', sig: [0x7F, 0x45, 0x4C, 0x46] },
  { name: 'Windows executable (MZ)', ext: 'exe', mime: 'application/vnd.microsoft.portable-executable', sig: [0x4D, 0x5A], weak: true },
  { name: 'Mach-O binary', ext: 'macho', mime: 'application/octet-stream', sig: [0xCF, 0xFA, 0xED, 0xFE] },
  { name: 'Java class', ext: 'class', mime: 'application/java-vm', sig: [0xCA, 0xFE, 0xBA, 0xBE] },
  { name: 'SQLite database', ext: 'sqlite', mime: 'application/vnd.sqlite3', sig: [0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66] },
  { name: 'OGG media', ext: 'ogg', mime: 'audio/ogg', sig: [0x4F, 0x67, 0x67, 0x53] },
  { name: 'FLAC audio', ext: 'flac', mime: 'audio/flac', sig: [0x66, 0x4C, 0x61, 0x43] },
  { name: 'MP3 audio (ID3)', ext: 'mp3', mime: 'audio/mpeg', sig: [0x49, 0x44, 0x33] },
  { name: 'TIFF image', ext: 'tif', mime: 'image/tiff', sig: [0x49, 0x49, 0x2A, 0x00] },
  { name: 'TIFF image', ext: 'tif', mime: 'image/tiff', sig: [0x4D, 0x4D, 0x00, 0x2A] },
  { name: 'PGP / OpenPGP armored', ext: 'asc', mime: 'text/plain', text: '-----BEGIN PGP' },
  { name: 'PEM block', ext: 'pem', mime: 'text/plain', text: '-----BEGIN ' },
  { name: 'File container (this app)', ext: 'txt', mime: 'text/plain', text: 'STGF1:' },
];

/** Identify bytes by signature. Returns { name, ext, mime, weak } or null. */
export function detectMagic(bytes) {
  if (!bytes || bytes.length < 2) return null;
  for (const m of MAGICS) {
    if (m.text) {
      if (bytes.length < m.text.length) continue;
      let okm = true;
      for (let i = 0; i < m.text.length; i++) if (bytes[i] !== m.text.charCodeAt(i)) { okm = false; break; }
      if (okm) return m;
      continue;
    }
    if (bytes.length < m.sig.length) continue;
    let okm = true;
    for (let i = 0; i < m.sig.length; i++) if (bytes[i] !== m.sig[i]) { okm = false; break; }
    if (!okm) continue;
    if (m.at8) {
      if (bytes.length < 12) continue;
      let ok8 = true;
      for (let i = 0; i < 4; i++) if (bytes[8 + i] !== m.at8[i]) { ok8 = false; break; }
      if (!ok8) continue;
    }
    return m;
  }
  return null;
}

/**
 * Detect the "32-bit big-endian length + payload" framing used by this app's
 * LSB embedders (and many CTF tools). Returns { length, payload } when the
 * length is plausible and the payload looks like text or a known file.
 */
export function detectLengthPrefix(bytes, totalCapacityBytes) {
  if (!bytes || bytes.length < 5) return null;
  const len = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  const cap = totalCapacityBytes != null ? totalCapacityBytes - 4 : bytes.length - 4;
  if (len < 1 || len > cap) return null;
  const avail = bytes.subarray(4, 4 + Math.min(len, bytes.length - 4));
  const magic = detectMagic(avail);
  const pr = printableRatio(avail, 256);
  const utf8ok = (() => { try { new TextDecoder('utf-8', { fatal: true }).decode(avail.subarray(0, Math.min(avail.length, 512))); return true; } catch (e) { return false; } })();
  if ((magic && !magic.weak) || pr > 0.9 || (utf8ok && pr > 0.75)) {
    return { length: len, complete: avail.length === len, payload: avail, magic };
  }
  return null;
}


// ---------------------------------------------------------------------------
// Text quality: known flag formats and dictionary-clean text (for "Hit" verdicts)
// ---------------------------------------------------------------------------
const COMMON_WORDS = new Set(('the be to of and a in that have it for not on with he as you do at this but his by from they we say her she or an will my one all would there their what so up out if about who get which go me when make can like time no just him know take people into year your good some could them see other than then now look only come its over think also back after use two how our work first well way even new want because any these give day most us is are was were been has had did said very much more such here where why while each through down off again still should must may might between under never always every find tell ask seem feel try leave call keep let put mean begin show hear play run move live believe hold bring happen write provide sit stand lose pay meet include continue set learn change lead understand watch follow stop create speak read allow add spend grow open walk win offer remember love consider appear buy wait serve die send expect build stay fall cut reach kill remain secret message hidden flag password key data file text code hello world test quick brown fox jumps lazy dog this note meeting noon cover ordinary nothing see move along line image audio signal answer welcome thanks please yes'
).split(/\s+/));

export const FLAG_RE = /\b(?:[A-Za-z0-9_]{0,12}(?:ctf|flag|key|secret|pico|htb|thm|hack|sec|cyber)[A-Za-z0-9_]{0,12})\{[^{}\s]{2,120}\}/i;

/** Fraction of 3+-letter tokens that are common English words. */
export function dictionaryScore(text) {
  const toks = String(text).toLowerCase().match(/[a-z]{3,}/g) || [];
  if (!toks.length) return { words: 0, tokens: 0, ratio: 0 };
  const words = toks.filter((t) => COMMON_WORDS.has(t)).length;
  return { words, tokens: toks.length, ratio: words / toks.length };
}

/** Verified text: a known flag format, or text that is mostly dictionary words. */
export function verifiedText(text) {
  const t = String(text || '');
  if (FLAG_RE.test(t)) return { ok: true, why: 'flag format' };
  const d = dictionaryScore(t);
  if (d.words >= 3 && d.ratio >= 0.6) return { ok: true, why: `${d.words} dictionary words` };
  return { ok: false, why: d.words ? `${d.words} of ${d.tokens} tokens are words` : 'no words' };
}

/**
 * Every flag-format string found in any analyser result (strings, byte arrays
 * as latin1, nested objects), including base64-wrapped flags. Bounded walk.
 */
export function findFlags(value, limit = 5) {
  const out = new Set();
  let budget = 4000;
  const test = (t) => {
    if (!t || out.size >= limit) return;
    const m = String(t).match(new RegExp(FLAG_RE.source, 'gi'));
    if (m) for (const x of m) out.add(x.slice(0, 160));
    // base64-wrapped flags (e.g. in EXIF Artist or a PNG text chunk)
    const b64 = String(t).match(/[A-Za-z0-9+/]{16,}={0,2}/g);
    if (b64) for (const tok of b64.slice(0, 20)) {
      try { const d = atob(tok.length % 4 ? tok + '='.repeat(4 - (tok.length % 4)) : tok); const fm = d.match(FLAG_RE); if (fm) out.add(`${fm[0].slice(0, 160)} (base64)`); } catch (e) { /* not base64 */ }
    }
  };
  const walk = (v, depth) => {
    if (out.size >= limit || budget-- <= 0 || v == null || depth > 6) return;
    if (typeof v === 'string') { test(v); return; }
    if (v instanceof Uint8Array) { let s = ''; const n = Math.min(v.length, 262144); for (let i = 0; i < n; i++) s += String.fromCharCode(v[i]); test(s); return; }
    if (Array.isArray(v)) { for (const x of v.slice(0, 2000)) walk(x, depth + 1); return; }
    if (typeof v === 'object') for (const k of Object.keys(v)) walk(v[k], depth + 1);
  };
  walk(value, 0);
  return [...out];
}

/** Text judged by code points (UTF-8 letters and emoji are text), as the own-embedding analyser does. */
export function isTextLike(str) {
  if (typeof str !== 'string' || !str.length) return false;
  const cps = Array.from(str);
  if (cps.includes('\uFFFD')) return false;
  const ok = cps.filter((c) => c === '\t' || c === '\n' || c === '\r' || !/[\p{Cc}\p{Cn}\p{Co}\p{Cs}]/u.test(c)).length;
  return ok / cps.length >= 0.9;
}

// ---------------------------------------------------------------------------
// Structural payload validation: a signature alone is never a payload.
// validatePayload(type, bytes) -> { ok, why }. type: carver type ('ZIP', 'JPEG', ...) or a
// detectMagic name ('ZIP archive', 'JPEG image', ...). Unknown types are not validated.
// ---------------------------------------------------------------------------
const V_CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const vcrc = (b, s, e) => { let c = 0xffffffff; for (let i = s; i < e; i++) c = V_CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const le16 = (b, o) => b[o] | (b[o + 1] << 8);
const le32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const sig = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
function inflates(b, from, raw, minOut = 1) {
  try {
    const inf = new pakoV.Inflate({ raw }); let out = 0;
    inf.onData = (c) => { out += c.length; };
    inf.push(b.subarray(from, Math.min(b.length, from + 262144)), false);
    return !inf.err && out >= Math.min(minOut, 1);
  } catch (e) { return false; }
}
const VALIDATORS = {
  ZIP(b) {
    if (!sig(b, 0, 'PK\x03\x04') || b.length < 30) return 'no local header';
    const method = le16(b, 8), nl = le16(b, 26), xl = le16(b, 28), cs = le32(b, 18), us = le32(b, 22), crc = le32(b, 14), fl = le16(b, 6);
    if (![0, 8, 12, 14, 93, 95, 98, 99].includes(method) || !nl || nl > 1024 || 30 + nl + xl > b.length) return 'implausible local header';
    for (let i = 30; i < 30 + nl; i++) if (b[i] < 0x20 && b[i] !== 0) return 'file name not text';
    // end of central directory with consistent counts
    for (let i = b.length - 22; i >= Math.max(30, b.length - 65557); i--) {
      if (sig(b, i, 'PK\x05\x06')) { const cdSize = le32(b, i + 12), cdOff = le32(b, i + 16); const delta = i - cdSize - cdOff; if (delta >= 0 && sig(b, i - cdSize, 'PK\x01\x02')) return null; }
    }
    // or the first entry decodes
    const d0 = 30 + nl + xl;
    if (!(fl & 8) && d0 + cs <= b.length) {
      if (method === 0 && cs === us && vcrc(b, d0, d0 + cs) === crc) return null;
      if (method === 8) { try { const out = pakoV.inflateRaw(b.subarray(d0, d0 + cs)); if (out.length === us && vcrc(out, 0, out.length) === crc) return null; } catch (e) { /* fall through */ } }
    }
    return 'no consistent central directory and the first entry does not decode';
  },
  JPEG(b) {
    if (!(b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff)) return 'no SOI';
    let o = 2, tables = 0;
    while (o + 4 <= b.length) {
      if (b[o] !== 0xff) return 'broken marker chain';
      const m = b[o + 1];
      if (m === 0xff) { o++; continue; }
      if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { o += 2; continue; }
      const len = (b[o + 2] << 8) | b[o + 3];
      if (len < 2 || o + 2 + len > b.length) return 'segment runs past the data';
      if (m === 0xdb || m === 0xc4 || (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc)) tables++;
      if (m === 0xda) { if (!tables) return 'scan without tables'; const rest = b.length - (o + 2 + len); for (let i = o + 2 + len; i + 1 < b.length; i++) if (b[i] === 0xff && b[i + 1] === 0xd9) return null; return rest >= 64 ? null : 'scan too short'; }
      o += 2 + len;
    }
    return 'no scan';
  },
  PNG(b) {
    if (!sig(b, 0, '\x89PNG\r\n\x1a\n') || b.length < 33) return 'no signature';
    if (be32(b, 8) !== 13 || !sig(b, 12, 'IHDR') || vcrc(b, 12, 29) !== be32(b, 29)) return 'IHDR CRC fails';
    const n = 33; if (n + 12 <= b.length) { const L = be32(b, n); if (n + 12 + L <= b.length && vcrc(b, n + 4, n + 8 + L) !== be32(b, n + 8 + L)) return 'second chunk CRC fails'; }
    return null;
  },
  GIF(b) {
    if (!(sig(b, 0, 'GIF87a') || sig(b, 0, 'GIF89a')) || b.length < 14) return 'no header';
    if (!le16(b, 6) || !le16(b, 8)) return 'zero size';
    const gct = b[10] & 0x80 ? 3 * (1 << ((b[10] & 7) + 1)) : 0; const nb = b[13 + gct];
    return [0x21, 0x2c, 0x3b].includes(nb) ? null : 'no block after the screen descriptor';
  },
  PDF(b) {
    if (!sig(b, 0, '%PDF-')) return 'no header';
    const s = new TextDecoder('latin1').decode(b.subarray(0, Math.min(b.length, 1 << 20)));
    return /\bstartxref\b|\bxref\b|\d+\s+\d+\s+obj\b/.test(s) ? null : 'no object or xref';
  },
  GZIP(b) { if (!(b[0] === 0x1f && b[1] === 0x8b && b[2] === 8) || b[3] & 0xe0) return 'bad header'; let p = 10; if (b[3] & 4) p += 2 + le16(b, 10); if (b[3] & 8) { while (p < b.length && b[p]) p++; p++; } if (b[3] & 16) { while (p < b.length && b[p]) p++; p++; } if (b[3] & 2) p += 2; return inflates(b, p, true) ? null : 'deflate stream fails'; },
  ZLIB(b) { if ((b[0] & 15) !== 8 || ((b[0] << 8) | b[1]) % 31) return 'bad header'; return inflates(b, 0, false) ? null : 'deflate stream fails'; },
  '7Z'(b) { if (!sig(b, 0, '7z\xbc\xaf\x27\x1c') || b.length < 32) return 'no header'; return vcrc(b, 12, 32) === le32(b, 8) ? null : 'start header CRC fails'; },
  RAR(b) { if (!sig(b, 0, 'Rar!\x1a\x07')) return 'no header'; return b.length > 20 ? null : 'too short'; },
  ELF(b) { if (!sig(b, 0, '\x7fELF') || ![1, 2].includes(b[4]) || ![1, 2].includes(b[5]) || b[6] !== 1) return 'bad ident'; const ph = b[4] === 2 ? le32(b, 32) : le32(b, 28); return ph && ph < b.length ? null : 'program headers outside the data'; },
  PE(b) { if (!sig(b, 0, 'MZ') || b.length < 64) return 'no MZ'; const o = le32(b, 60); return o > 0 && o + 4 <= b.length && sig(b, o, 'PE\0\0') ? null : 'no PE header'; },
  'MACH-O'(b) { const m = le32(b, 0); if (![0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m)) return 'no magic'; const n = le32(b, 16), sz = le32(b, 20); return n > 0 && n < 1000 && sz < b.length ? null : 'load commands implausible'; },
  SQLITE(b) { if (!sig(b, 0, 'SQLite format 3\0')) return 'no header'; const ps = (b[16] << 8) | b[17]; return ps === 1 || (ps >= 512 && (ps & (ps - 1)) === 0) ? null : 'page size invalid'; },
  OLE2(b) { if (!sig(b, 0, '\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1')) return 'no header'; return le16(b, 28) === 0xfffe && [9, 12].includes(le16(b, 30)) ? null : 'header fields invalid'; },
  BMP(b) { if (!sig(b, 0, 'BM') || b.length < 26) return 'no header'; const dib = le32(b, 14), off = le32(b, 10); return [12, 40, 52, 56, 108, 124].includes(dib) && off < b.length ? null : 'header fields invalid'; },
  RIFF(b) { if (!sig(b, 0, 'RIFF')) return 'no header'; const t = new TextDecoder('latin1').decode(b.subarray(8, 12)); return /^[\x20-\x7e]{4}$/.test(t) && le32(b, 4) >= 4 && /^[\x20-\x7e]{4}$/.test(new TextDecoder('latin1').decode(b.subarray(12, 16))) ? null : 'form type / first chunk invalid'; },
  OGG(b) { if (!sig(b, 0, 'OggS') || b[4] !== 0 || b.length < 28) return 'no page'; const n = b[26]; let L = 27 + n; for (let i = 0; i < n; i++) L += b[27 + i]; if (L > b.length) return 'page runs past the data'; const c = b.slice(0, L); c[22] = c[23] = c[24] = c[25] = 0; let r = 0; for (let i = 0; i < L; i++) { r ^= c[i] << 24; for (let k = 0; k < 8; k++) r = r & 0x80000000 ? ((r << 1) ^ 0x04c11db7) >>> 0 : (r << 1) >>> 0; } return r >>> 0 === le32(b, 22) ? null : 'page CRC fails'; },
  TIFF(b) { const le = sig(b, 0, 'II*\0'), bem = sig(b, 0, 'MM\0*'); if (!le && !bem) return 'no header'; const o = le ? le32(b, 4) : be32(b, 4); if (o < 8 || o + 2 > b.length) return 'IFD outside the data'; const n = le ? le16(b, o) : (b[o] << 8) | b[o + 1]; return n > 0 && n < 512 && o + 2 + n * 12 <= b.length ? null : 'IFD implausible'; },
  FLAC(b) { if (!sig(b, 0, 'fLaC')) return 'no marker'; return (b[4] & 0x7f) === 0 && ((b[5] << 16) | (b[6] << 8) | b[7]) === 34 ? null : 'no STREAMINFO'; },
};
const ALIAS = [[/zip/i, 'ZIP'], [/jpe?g/i, 'JPEG'], [/png/i, 'PNG'], [/gif/i, 'GIF'], [/pdf/i, 'PDF'], [/gzip/i, 'GZIP'], [/zlib/i, 'ZLIB'], [/7z/i, '7Z'], [/rar/i, 'RAR'], [/elf/i, 'ELF'], [/\bpe\b|mz|windows executable/i, 'PE'], [/mach-?o/i, 'MACH-O'], [/sqlite/i, 'SQLITE'], [/ole/i, 'OLE2'], [/bmp/i, 'BMP'], [/wav|riff|webp|avi/i, 'RIFF'], [/ogg/i, 'OGG'], [/tiff/i, 'TIFF'], [/flac/i, 'FLAC']];
export function validatePayload(type, bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  const t = String(type || '');
  const key = VALIDATORS[t.toUpperCase()] ? t.toUpperCase() : (ALIAS.find(([re]) => re.test(t)) || [])[1];
  if (!key) return { ok: false, why: `no validator for ${t || 'unknown type'}` };
  try { const why = VALIDATORS[key](b); return why ? { ok: false, why, type: key } : { ok: true, type: key }; } catch (e) { return { ok: false, why: e.message, type: key }; }
}
/**
 * Text payload. Language-independent: strict UTF-8, printable >= 0.95, and either
 *  - a flag pattern (with atStart, also a short word{...} at the very start of an extracted stream), or
 *  - natural-text structure: >= 16 characters, >= 3 spaces, letters (any script) >= 60% of the non-space
 *    characters, average word length 2-12, >= 70% of the words mostly letters.
 * English / Polish dictionary words only raise confidence (they also pass shorter texts).
 */
export function validateText(text, { atStart = false } = {}) {
  const s = typeof text === 'string' ? text : (() => { try { return new TextDecoder('utf-8', { fatal: true }).decode(text); } catch (e) { return null; } })();
  if (s == null) return { ok: false, why: 'not UTF-8' };
  if (atStart && /^[A-Za-z0-9_]{1,16}\{[^{}\s]{1,120}\}/.test(s)) return { ok: true, flag: true, why: 'flag pattern at the start of the stream' };
  if (s.length < 8) return { ok: false, why: 'shorter than 8 characters' };
  const cps = Array.from(s); const pr = cps.filter((c) => c === '\t' || c === '\n' || c === '\r' || !/[\p{Cc}\p{Cn}\p{Co}\p{Cs}]/u.test(c)).length / cps.length;
  if (pr < 0.95) return { ok: false, why: 'not printable' };
  if (FLAG_RE.test(s)) return { ok: true, flag: true, why: 'flag format' };
  const v = verifiedText(s); if (v.ok) return { ok: true, why: v.why };
  const words = s.trim().split(/\s+/), nonSpace = cps.filter((c) => !/\s/.test(c)), letters = nonSpace.filter((c) => /\p{L}/u.test(c)).length;
  const avg = nonSpace.length / Math.max(1, words.length), wordy = words.filter((w) => (w.match(/\p{L}/gu) || []).length >= w.length * 0.7).length / words.length;
  if (cps.length >= 16 && words.length >= 4 && letters >= nonSpace.length * 0.6 && avg >= 2 && avg <= 12 && wordy >= 0.7) return { ok: true, why: `natural-language text (${words.length} words)` };
  return { ok: false, why: 'no flag, words or text structure' };
}

/** The leading text of an extracted byte stream (decoded up to the first control / invalid byte). */
export function leadingText(bytes, max = 4096) {
  const d = bytes instanceof Uint8Array ? bytes.subarray(0, max) : new Uint8Array(bytes || []).subarray(0, max);
  const t = new TextDecoder('utf-8', { fatal: false }).decode(d);
  const m = /^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufffd]*/.exec(t);
  return m ? m[0] : '';
}
