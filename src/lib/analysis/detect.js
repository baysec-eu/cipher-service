import { trimEndSet } from '../util/trimEnd.js';
// Universal "detect everything" analyzer (CyberChef "Magic" style).
//
// Takes an input string (text, hex, or base64 of binary) and returns a
// readable, ranked report of everything it can identify across:
//   - ENCODINGS  (charset + structure + validity)
//   - BINARY MAGIC / file + serialization formats
//   - CRYPTO ARTIFACTS (PEM, SSH keys, JWT/JWE, PGP, OpenSSL Salted, etc.)
//   - HASHES (crypt-prefix and length/charset candidates)
//   - IoC / TEXT (IPv4/IPv6/domain/URL/email/MAC/UUID) + Shannon entropy
//
// Pure, browser-safe ESM. No imports from magic.js/hashes.js - this module
// keeps its own self-contained signature/hash tables on purpose.

// ----------------------------------------------------------------------------
// Confidence ranking
// ----------------------------------------------------------------------------
const CONF = { certain: 3, likely: 2, possible: 1 };

// ----------------------------------------------------------------------------
// Low-level byte helpers (self-contained, no external deps)
// ----------------------------------------------------------------------------
function latin1ToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

function utf8ToBytes(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
  // Fallback manual UTF-8
  const out = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
    else { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
  }
  return new Uint8Array(out);
}

function bytesToHex(bytes, max) {
  let s = '';
  const n = max ? Math.min(bytes.length, max) : bytes.length;
  for (let i = 0; i < n; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function hexToBytes(hex) {
  const clean = hex.replace(/[\s:]/g, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function base64ToBytes(str, urlSafe) {
  let s = str.replace(/\s/g, '');
  if (urlSafe) s = s.replace(/-/g, '+').replace(/_/g, '/');
  s = trimEndSet(s, '=');
  if (s.length === 0) return new Uint8Array(0);
  const lookup = {};
  for (let i = 0; i < B64_STD.length; i++) lookup[B64_STD[i]] = i;
  for (const ch of s) if (!(ch in lookup)) return null;
  const out = [];
  let buf = 0, bits = 0;
  for (const ch of s) {
    buf = (buf << 6) | lookup[ch];
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
  }
  return new Uint8Array(out);
}

function shannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  const counts = new Array(256).fill(0);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / bytes.length;
    e -= p * Math.log2(p);
  }
  return e;
}

function printablePreview(bytes, max = 64) {
  let s = '';
  const n = Math.min(bytes.length, max);
  for (let i = 0; i < n; i++) {
    const b = bytes[i];
    if (b === 0x09) s += '\\t';
    else if (b === 0x0a) s += '\\n';
    else if (b === 0x0d) s += '\\r';
    else if (b >= 0x20 && b <= 0x7e) s += String.fromCharCode(b);
    else s += '\\x' + b.toString(16).padStart(2, '0');
  }
  if (bytes.length > max) s += '...';
  return s;
}

function utf8Preview(bytes, max = 64) {
  try {
    if (typeof TextDecoder !== 'undefined') {
      const txt = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, max * 4));
      // only keep it if it is mostly sensible text
      let printable = 0;
      for (const ch of txt) { const c = ch.codePointAt(0); if (c >= 0x20 || c === 9 || c === 10 || c === 13) printable++; }
      if (txt.length && printable / txt.length > 0.85) {
        return txt.slice(0, max).replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t') + (txt.length > max ? '...' : '');
      }
    }
  } catch (_) { /* fall through */ }
  return printablePreview(bytes, max);
}

// ----------------------------------------------------------------------------
// Morse / decimal / binary preview decoders (self-contained)
// ----------------------------------------------------------------------------
const MORSE_MAP = {
  '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
  '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
  '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
  '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
  '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
  '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7',
  '---..': '8', '----.': '9'
};
function morsePreview(str) {
  try {
    const words = str.trim().split(/\s*\/\s*|\s{2,}/);
    const out = words.map(w => w.trim().split(/\s+/).map(c => MORSE_MAP[c] || '?').join('')).join(' ');
    return out;
  } catch (_) { return null; }
}

// ----------------------------------------------------------------------------
// Main engine
// ----------------------------------------------------------------------------
// filter: 'all' | 'crypto'  (crypto -> crypto artifacts + hashes + entropy only)
function analyze(input, inputFormat = 'auto', verbose = false, filter = 'all') {
  const findings = [];
  const add = (category, name, confidence, detail, extra) => {
    findings.push({ category, name, confidence, detail: detail || '', ...(extra || {}) });
  };

  const text = String(input == null ? '' : input);
  const trimmed = text.trim();

  // Build candidate binary representations ---------------------------------
  const reps = []; // { source, bytes }
  const rawBytes = latin1ToBytes(text);
  const looksHex = /^[0-9a-fA-F\s:]+$/.test(trimmed) && trimmed.replace(/[\s:]/g, '').length >= 4 && trimmed.replace(/[\s:]/g, '').length % 2 === 0;
  const looksB64 = /^[A-Za-z0-9+/\s]+={0,2}$/.test(trimmed) && trimEndSet(trimmed.replace(/\s/g, ''), '=').length >= 4;
  const looksB64Url = /^[A-Za-z0-9_-]+={0,2}$/.test(trimmed) && /[-_]/.test(trimmed) && trimmed.replace(/\s/g, '').length >= 4;

  if (inputFormat === 'hex') {
    const b = hexToBytes(trimmed); if (b) reps.push({ source: 'hex', bytes: b });
  } else if (inputFormat === 'base64') {
    const b = base64ToBytes(trimmed, false) || base64ToBytes(trimmed, true); if (b) reps.push({ source: 'base64', bytes: b });
  } else if (inputFormat === 'text') {
    reps.push({ source: 'raw', bytes: rawBytes });
  } else {
    // auto: offer whichever representations are plausible
    reps.push({ source: 'raw', bytes: rawBytes });
    // Uploaded binary files arrive as a base64 data URL: decode the payload so
    // file magic (executables, archives, media) is detected on the real bytes.
    const dataUrl = trimmed.match(/^data:([^,;]*)[^,]*;base64,([A-Za-z0-9+/=\s]+)$/);
    if (dataUrl) {
      const b = base64ToBytes(dataUrl[2], false);
      if (b && b.length) reps.push({ source: 'data URL', bytes: b });
    }
    if (looksHex) { const b = hexToBytes(trimmed); if (b) reps.push({ source: 'hex', bytes: b }); }
    if (looksB64) { const b = base64ToBytes(trimmed, false); if (b && b.length) reps.push({ source: 'base64', bytes: b }); }
    else if (looksB64Url) { const b = base64ToBytes(trimmed, true); if (b && b.length) reps.push({ source: 'base64url', bytes: b }); }
  }

  // Pick the "underlying bytes" used for entropy + magic preview:
  // prefer a decoded representation over raw text when input is hex/base64.
  let underlying = reps.find(r => r.source !== 'raw') || reps[0] || { source: 'raw', bytes: rawBytes };

  const runEncodings = filter === 'all';
  const runIoc = filter === 'all';
  const runMagic = true; // crypto magic (ASN.1/keys) partly overlaps; keep full magic for 'all'
  const runCrypto = true;
  const runHashes = true;

  // ========================================================================
  // ENCODINGS
  // ========================================================================
  if (runEncodings && trimmed.length > 0) detectEncodings(trimmed, add);

  // ========================================================================
  // BINARY MAGIC + serialization (per representation)
  // ========================================================================
  for (const rep of reps) {
    detectMagic(rep.bytes, rep.source, add, filter);
  }
  // PHP-serialized / Python-pickle are better detected on the text/raw bytes
  detectTextSerialization(trimmed, rawBytes, add, filter);

  // ========================================================================
  // CRYPTO ARTIFACTS
  // ========================================================================
  if (runCrypto) detectCryptoArtifacts(trimmed, reps, add);

  // ========================================================================
  // HASHES
  // ========================================================================
  if (runHashes) detectHashes(trimmed, add);

  // ========================================================================
  // IoC / TEXT
  // ========================================================================
  if (runIoc) detectIoC(trimmed, add);

  // ========================================================================
  // ENTROPY (reported whenever there are bytes to measure)
  // ========================================================================
  const ent = shannonEntropy(underlying.bytes);
  let entClass, entConf;
  if (underlying.bytes.length === 0) { /* nothing to measure */ }
  else if (underlying.bytes.length < 8) { entClass = 'input too short to classify'; entConf = 'possible'; }
  else if (ent >= 7.5) { entClass = 'high entropy -> likely encrypted or compressed'; entConf = 'likely'; }
  else if (ent >= 5.0) { entClass = 'mid entropy -> possibly encoded or binary'; entConf = 'possible'; }
  else { entClass = 'low entropy -> likely plain text'; entConf = 'likely'; }
  if (underlying.bytes.length > 0) add('ENTROPY', `Shannon entropy ${ent.toFixed(3)} bits/byte (${underlying.source})`, entConf, entClass);

  // Sort: by confidence desc, keep insertion order within same confidence
  const order = { ENCODING: 0, MAGIC: 1, SERIALIZATION: 2, CRYPTO: 3, HASH: 4, IOC: 5, ENTROPY: 6 };
  const stable = findings.map((f, i) => ({ f, i }));
  stable.sort((a, b) => {
    const c = (CONF[b.f.confidence] || 0) - (CONF[a.f.confidence] || 0);
    if (c !== 0) return c;
    const o = (order[a.f.category] ?? 9) - (order[b.f.category] ?? 9);
    if (o !== 0) return o;
    return a.i - b.i;
  });

  return { findings: stable.map(s => s.f), entropy: ent, underlying, report: formatReport(stable.map(s => s.f), { input: text, filter, verbose, entropy: ent, underlying, reps }) };
}

// ----------------------------------------------------------------------------
// ENCODINGS
// ----------------------------------------------------------------------------
function detectEncodings(t, add) {
  const noWs = t.replace(/\s/g, '');

  // JSON
  if ((t[0] === '{' || t[0] === '[')) {
    try { JSON.parse(t); add('ENCODING', 'JSON', 'certain', 'parses as valid JSON', { suggest: 'json_validate', preview: t.slice(0, 64) }); }
    catch (_) { if (/[:{}\[\]",]/.test(t)) add('ENCODING', 'JSON', 'possible', 'looks like JSON but does not parse', { suggest: 'json_validate' }); }
  }

  // XML / HTML
  if (/^<\?xml/i.test(t) || /^<([a-zA-Z][\w:-]*)[\s>]/.test(t)) {
    const certain = /^<\?xml/i.test(t) || /<\/[a-zA-Z][\w:-]*>/.test(t);
    add('ENCODING', 'XML/HTML markup', certain ? 'likely' : 'possible', 'angle-bracket tag structure', { suggest: 'xml_beautify', preview: t.slice(0, 64) });
  }

  // JWT (header.payload.sig) and JWE (5 segments)
  const segs = t.split('.');
  if (segs.length === 3 && segs.every(s => /^[A-Za-z0-9_-]+$/.test(s)) && segs[0].length >= 4) {
    try {
      const hdrBytes = base64ToBytes(segs[0], true);
      const hdr = JSON.parse(new TextDecoder().decode(hdrBytes));
      if (hdr && (hdr.alg || hdr.typ)) {
        add('ENCODING', 'JWT (JSON Web Token)', 'certain', `header alg=${hdr.alg || '?'} typ=${hdr.typ || '?'}`, { suggest: 'jwt_decode', preview: JSON.stringify(hdr).slice(0, 80) });
      }
    } catch (_) { /* not a JWT */ }
  }
  if (segs.length === 5 && segs.every(s => /^[A-Za-z0-9_-]*$/.test(s))) {
    add('ENCODING', 'JWE (JSON Web Encryption, 5 segments)', 'likely', 'five base64url segments', { suggest: 'jwt_decode' });
  }

  // Base64URL (distinct charset)
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(noWs) && /[-_]/.test(noWs) && trimEndSet(noWs, '=').length >= 4) {
    const b = base64ToBytes(noWs, true);
    if (b) add('ENCODING', 'Base64URL', scoreBytes(b, 'likely'), 'URL-safe base64 charset (- _)', { suggest: 'base64_url_decode', preview: utf8Preview(b, 48) });
  }
  // Base64 (standard)
  else if (/^[A-Za-z0-9+/]+={0,2}$/.test(noWs) && trimEndSet(noWs, '=').length >= 4 && trimEndSet(noWs, '=').length % 4 !== 1) {
    const b = base64ToBytes(noWs, false);
    if (b && b.length) {
      const hasMix = /[A-Z]/.test(noWs) && /[a-z0-9]/.test(noWs);
      let conf = scoreBytes(b, hasMix ? 'likely' : 'possible');
      if (/=$/.test(noWs)) conf = scoreBytes(b, 'likely');
      add('ENCODING', 'Base64', conf, 'standard base64 charset', { suggest: 'base64_decode', preview: utf8Preview(b, 48) });
    }
  }

  // Base32
  if (/^[A-Z2-7]+=*$/.test(noWs) && noWs.length >= 8 && noWs.length % 8 === 0) {
    add('ENCODING', 'Base32 (RFC 4648)', 'likely', 'A-Z 2-7 charset, length multiple of 8', { suggest: 'base32_decode' });
  }

  // Base16 / hex
  if (/^[0-9a-fA-F]+$/.test(noWs) && noWs.length >= 2 && noWs.length % 2 === 0) {
    const b = hexToBytes(noWs);
    const conf = noWs.length >= 8 ? 'likely' : 'possible';
    if (b) add('ENCODING', 'Base16 / Hexadecimal', conf, `${noWs.length / 2} bytes`, { suggest: 'base16_decode', preview: utf8Preview(b, 48) });
  }

  // Base58 (no 0 O I l, no +/)
  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(noWs) && noWs.length >= 8 && !/^[0-9a-fA-F]+$/.test(noWs)) {
    add('ENCODING', 'Base58', 'possible', 'Base58 charset (Bitcoin/IPFS style)', { suggest: 'base58_decode' });
  }

  // Base85 / ASCII85
  if (/^<~[\s\S]*~>$/.test(t) || (/^[\x21-\x75]+$/.test(noWs) && noWs.length >= 5 && /[!#$%&()*+;<=>?@^_`{|}~]/.test(noWs))) {
    add('ENCODING', 'Base85 / ASCII85', /^<~/.test(t) ? 'likely' : 'possible', 'ASCII85 charset' + (/^<~/.test(t) ? ' with <~ ~> wrapper' : ''), { suggest: 'ascii85_decode' });
  }

  // URL-encoded + double
  if (/%[0-9a-fA-F]{2}/.test(t)) {
    const doubled = /%25[0-9a-fA-F]{2}/.test(t);
    add('ENCODING', 'URL / percent-encoded', 'likely', 'contains %XX sequences', { suggest: 'url_decode' });
    if (doubled) add('ENCODING', 'Double URL-encoded', 'possible', 'contains %25XX (encoded percent)', { suggest: 'double_url_decode' });
  }

  // Quoted-Printable
  if (/=[0-9A-F]{2}/.test(t) && (/=\r?\n/.test(t) || (t.match(/=[0-9A-F]{2}/g) || []).length >= 2) && !/^[0-9a-fA-F]+$/.test(noWs)) {
    add('ENCODING', 'Quoted-Printable', 'possible', 'contains =XX escapes', { suggest: 'quoted_printable_decode' });
  }

  // HTML entities
  if (/&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);/.test(t)) {
    add('ENCODING', 'HTML entities', 'likely', 'contains &...; entity references', { suggest: 'html_entities_decode' });
  }

  // Binary (0/1 runs)
  const binNoWs = t.replace(/\s/g, '');
  if (/^[01]+$/.test(binNoWs) && binNoWs.length >= 8 && binNoWs.length % 8 === 0) {
    const bytes = [];
    for (let i = 0; i < binNoWs.length; i += 8) bytes.push(parseInt(binNoWs.substr(i, 8), 2));
    add('ENCODING', 'Binary (bit string)', 'likely', `${bytes.length} bytes of 0/1 digits`, { suggest: 'binary_decode', preview: printablePreview(new Uint8Array(bytes), 48) });
  }

  // Decimal byte list
  else if (/^[\d]+(\s*[,\s]\s*\d+)+$/.test(t.trim())) {
    const nums = t.trim().split(/[,\s]+/).map(Number);
    if (nums.length && nums.every(n => n >= 0 && n <= 255)) {
      add('ENCODING', 'Decimal byte list', 'likely', `${nums.length} values 0-255`, { suggest: 'decimal_decode', preview: printablePreview(new Uint8Array(nums), 48) });
    }
  }

  // Morse
  if (/^[.\-\s/]+$/.test(t.trim()) && /\./.test(t) && /-/.test(t)) {
    const dec = morsePreview(t);
    add('ENCODING', 'Morse code', 'likely', 'dot/dash characters', { suggest: 'morse_decode', preview: dec ? dec.slice(0, 48) : undefined });
  }
}

function scoreBytes(bytes, base) {
  // promote confidence if decoded bytes look like printable text or known magic
  if (!bytes || !bytes.length) return base;
  const hex = bytesToHex(bytes, 4);
  if (/^(1f8b|789c|7801|78da|504b|8950|ffd8|25504446|377abcaf|28b52ffd)/.test(hex)) return 'certain';
  let printable = 0;
  for (let i = 0; i < bytes.length; i++) { const b = bytes[i]; if ((b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13) printable++; }
  if (printable / bytes.length > 0.9) return 'certain';
  return base;
}

// ----------------------------------------------------------------------------
// BINARY MAGIC
// ----------------------------------------------------------------------------
function detectMagic(bytes, source, add, filter) {
  if (!bytes || bytes.length < 2) return;
  const h = bytesToHex(bytes, 20);
  const tag = source === 'raw' ? '' : ` (decoded from ${source})`;
  const isCrypto = filter === 'crypto';

  const nonCryptoHit = (name, conf, detail, extra) => { if (!isCrypto) add('MAGIC', name, conf, detail + tag, extra); };

  // Compression
  if (h.startsWith('1f8b')) nonCryptoHit('gzip', 'certain', 'magic 1f 8b', { suggest: 'gzip_decompress' });
  else if (/^78(01|5e|9c|da)/.test(h)) {
    const ok = ((bytes[0] << 8) | bytes[1]) % 31 === 0;
    nonCryptoHit('zlib stream', ok ? 'certain' : 'likely', `magic 78 ${h.substr(2, 2)}` + (ok ? ', valid FCHECK' : ''), { suggest: 'deflate_decompress' });
  }
  else if (h.startsWith('28b52ffd')) nonCryptoHit('Zstandard (zstd)', 'certain', 'magic 28 b5 2f fd', {});
  else if (h.startsWith('425a68')) nonCryptoHit('bzip2', 'certain', "magic 'BZh'", {});
  else if (h.startsWith('fd377a585a00')) nonCryptoHit('xz', 'certain', 'magic fd 37 7a 58 5a 00', {});
  else if (h.startsWith('377abcaf271c')) nonCryptoHit('7-Zip', 'certain', "magic '7z'", {});
  else if (h.startsWith('04224d18') || h.startsWith('184d2204')) nonCryptoHit('LZ4 frame', 'likely', 'LZ4 magic', {});

  // Documents / media
  if (h.startsWith('25504446')) nonCryptoHit('PDF', 'certain', "magic '%PDF'", {});
  if (h.startsWith('89504e470d0a1a0a')) nonCryptoHit('PNG', 'certain', 'PNG 8-byte signature', {});
  else if (h.startsWith('ffd8ff')) nonCryptoHit('JPEG', 'certain', 'magic ff d8 ff', {});
  if (h.startsWith('474946383961') || h.startsWith('474946383761')) nonCryptoHit('GIF', 'certain', "magic 'GIF87a/89a'", {});
  if (/^52494646.{8}57454250/.test(h)) nonCryptoHit('WebP', 'certain', 'RIFF....WEBP', {});

  // Archives / executables
  if (h.startsWith('504b0304') || h.startsWith('504b0506') || h.startsWith('504b0708')) nonCryptoHit('ZIP (or ZIP-based: docx/jar/apk)', 'certain', "magic 'PK'", {});
  if (h.startsWith('7f454c46')) {
    const cls = bytes[4] === 2 ? '64-bit' : bytes[4] === 1 ? '32-bit' : 'unknown class';
    const end = bytes[5] === 2 ? 'big-endian' : 'little-endian';
    nonCryptoHit('ELF executable', 'certain', `magic 7f 'ELF', ${cls}, ${end}`, { suggest: 'elf_parse' });
  }
  if (h.startsWith('4d5a')) {
    // A real PE has 'PE\0\0' at the offset stored in e_lfanew (0x3c).
    let detail = "magic 'MZ'";
    let conf = 'likely';
    let name = 'DOS / PE executable (MZ)';
    if (bytes.length >= 0x40) {
      const lfanew = (bytes[0x3c] | (bytes[0x3d] << 8) | (bytes[0x3e] << 16) | (bytes[0x3f] << 24)) >>> 0;
      if (lfanew + 26 <= bytes.length && bytes[lfanew] === 0x50 && bytes[lfanew + 1] === 0x45 && bytes[lfanew + 2] === 0 && bytes[lfanew + 3] === 0) {
        const machine = bytes[lfanew + 4] | (bytes[lfanew + 5] << 8);
        const optMagic = bytes[lfanew + 24] | (bytes[lfanew + 25] << 8);
        const chars = bytes[lfanew + 22] | (bytes[lfanew + 23] << 8);
        const arch = { 0x14c: 'x86', 0x8664: 'x64', 0x1c0: 'ARM', 0x1c4: 'ARMv7', 0xaa64: 'ARM64' }[machine] || ('machine 0x' + machine.toString(16));
        const fmt = optMagic === 0x20b ? 'PE32+' : optMagic === 0x10b ? 'PE32' : 'PE';
        name = `Windows ${fmt} ${(chars & 0x2000) ? 'DLL' : 'executable'} (${arch})`;
        detail = "magic 'MZ' and 'PE' signature at e_lfanew";
        conf = 'certain';
      }
    }
    nonCryptoHit(name, conf, detail, { suggest: 'pe_parse' });
  }
  if (/^(feedface|feedfacf|cefaedfe|cffaedfe)/.test(h)) nonCryptoHit('Mach-O executable', 'certain', 'Mach-O magic', { suggest: 'macho_parse' });
  if (h.startsWith('cafebabe') || h.startsWith('cafebabf')) {
    // Both a Java class file and a Mach-O universal binary start with ca fe ba be.
    // In a universal binary the next uint32 is a small architecture count; in a
    // class file it is minor/major version (major >= 45).
    const n = bytes.length >= 8 ? ((bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7]) >>> 0 : 0;
    if (n >= 1 && n <= 30) nonCryptoHit('Mach-O universal binary', 'likely', `fat header, ${n} architecture(s)`, { suggest: 'macho_parse' });
    else nonCryptoHit('Java class file', 'likely', 'magic ca fe ba be', {});
  }
  if (h.startsWith('53514c69746520666f726d6174203300')) nonCryptoHit('SQLite 3 database', 'certain', "magic 'SQLite format 3'", {});

  // Serialization binary formats
  // ASN.1 DER: SEQUENCE (0x30) with definite length
  if (bytes[0] === 0x30 && (bytes[1] === 0x81 || bytes[1] === 0x82 || bytes[1] === 0x83 || (bytes[1] < 0x80 && bytes.length > 2))) {
    const conf = (bytes[1] === 0x82 || bytes[1] === 0x81) ? 'likely' : 'possible';
    add('SERIALIZATION', 'ASN.1 DER (SEQUENCE)', conf, 'starts with 0x30 definite-length' + tag, { suggest: 'asn1_der_decode' });
  }
  // Java serialized stream
  if (h.startsWith('aced0005')) add('SERIALIZATION', 'Java serialized object', 'certain', 'magic ac ed 00 05' + tag, {});
  // BSON: int32 LE total length == bytes.length
  if (bytes.length >= 5 && !isCrypto) {
    const len = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24);
    if (len === bytes.length && bytes[bytes.length - 1] === 0x00) {
      add('SERIALIZATION', 'BSON document', 'likely', `int32 length ${len} matches size` + tag, { suggest: 'bson_decode' });
    }
  }
  // CBOR: initial byte major type heuristics (map/array/tagged)
  if (!isCrypto && bytes.length >= 2) {
    const mt = bytes[0] >> 5;
    if ((mt === 4 || mt === 5 || mt === 6) && bytes[0] !== 0x80 && bytes[0] !== 0xa0) {
      add('SERIALIZATION', 'CBOR (possible)', 'possible', `initial byte 0x${bytes[0].toString(16)} major type ${mt}` + tag, { suggest: 'cbor_decode' });
    }
  }
  // MessagePack: fixmap/fixarray/fixstr ranges
  if (!isCrypto && bytes.length >= 2) {
    const b0 = bytes[0];
    if ((b0 >= 0x80 && b0 <= 0x8f) || (b0 >= 0x90 && b0 <= 0x9f) || b0 === 0xdc || b0 === 0xdd || b0 === 0xde || b0 === 0xdf) {
      add('SERIALIZATION', 'MessagePack (possible)', 'possible', `initial byte 0x${b0.toString(16)}` + tag, { suggest: 'messagepack_decode' });
    }
  }
  // Python pickle: proto opcode 0x80 then protocol version, ends with '.' (0x2e)
  if (!isCrypto && bytes[0] === 0x80 && bytes[1] >= 1 && bytes[1] <= 5 && bytes[bytes.length - 1] === 0x2e) {
    add('SERIALIZATION', 'Python pickle', 'likely', `protocol ${bytes[1]}, STOP opcode present` + tag, {});
  }
}

function detectTextSerialization(t, rawBytes, add, filter) {
  // PHP serialized: O:int:"Class":.., a:int:{, s:int:"..", i:int;, d:float;, b:0/1;
  if (/^(O:\d+:"[^"]*":\d+:\{|a:\d+:\{|s:\d+:"|i:-?\d+;|d:-?[\d.eE+]+;|b:[01];|N;)/.test(t)) {
    add('SERIALIZATION', 'PHP serialized data', 'likely', 'PHP serialize() grammar', { suggest: 'php_decode' });
  }
  // Java serialized in base64 (rO0 == ac ed 00)
  if (/^rO0[A-Za-z0-9+/]/.test(t)) {
    add('SERIALIZATION', 'Java serialized object (base64)', 'likely', "base64 begins 'rO0' (ac ed 00)", { suggest: 'base64_decode' });
  }
  // Python pickle in raw text form rarely useful, covered in detectMagic
}

// ----------------------------------------------------------------------------
// CRYPTO ARTIFACTS
// ----------------------------------------------------------------------------
function detectCryptoArtifacts(t, reps, add) {
  // PEM blocks
  const pemRe = /-----BEGIN ([A-Z0-9 ]+?)-----/g;
  let m;
  const seen = new Set();
  while ((m = pemRe.exec(t)) !== null) {
    const label = m[1].trim();
    if (seen.has(label)) continue;
    seen.add(label);
    let name = `PEM block: ${label}`;
    let suggest = 'base64_decode';
    let detail = 'PEM armored (base64 body -> DER)';
    const up = label.toUpperCase();
    if (up.includes('CERTIFICATE REQUEST')) { name = 'PKCS#10 Certificate Signing Request (CSR)'; suggest = 'asn1_der_decode'; }
    else if (up === 'CERTIFICATE' || up === 'TRUSTED CERTIFICATE' || up === 'X509 CERTIFICATE') { name = 'X.509 certificate (PEM)'; suggest = 'asn1_der_decode'; }
    else if (up.includes('PRIVATE KEY')) {
      if (up.includes('OPENSSH')) name = 'OpenSSH private key (openssh-key-v1)';
      else if (up.includes('RSA')) name = 'RSA private key (PKCS#1)';
      else if (up.includes('EC')) name = 'EC private key (SEC1)';
      else if (up.includes('ENCRYPTED')) name = 'Encrypted private key (PKCS#8)';
      else name = 'Private key (PKCS#8)';
      suggest = 'asn1_der_decode';
    }
    else if (up.includes('PUBLIC KEY')) { name = 'Public key (X.509 SubjectPublicKeyInfo)'; suggest = 'asn1_der_decode'; }
    else if (up.includes('PGP')) { name = 'PGP/GPG armored block'; suggest = undefined; detail = 'OpenPGP ASCII armor'; }
    add('CRYPTO', name, 'certain', detail, suggest ? { suggest } : {});
  }

  // OpenSSH public keys
  if (/^(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519|sk-ecdsa-sha2)\s+[A-Za-z0-9+/]+={0,2}/.test(t)) {
    const kt = t.split(/\s+/)[0];
    add('CRYPTO', `OpenSSH public key (${kt})`, 'certain', 'authorized_keys format', {});
  }
  // OpenSSH private key base64 body (openssh-key-v1)
  if (/^b3BlbnNzaC1rZXkt/.test(t.replace(/\s/g, ''))) {
    add('CRYPTO', 'OpenSSH private key (openssh-key-v1)', 'certain', "base64 begins 'openssh-key-v1'", { suggest: 'base64_decode' });
  }
  // PuTTY ppk
  if (/^PuTTY-User-Key-File-\d/.test(t)) {
    add('CRYPTO', 'PuTTY private key (.ppk)', 'certain', 'PuTTY key file header', {});
  }
  // PGP armored (non-PEM-regex catch / message blocks)
  if (/-----BEGIN PGP (MESSAGE|SIGNATURE|PUBLIC KEY BLOCK|PRIVATE KEY BLOCK)-----/.test(t) && !seen.size) {
    add('CRYPTO', 'PGP/GPG armored block', 'certain', 'OpenPGP ASCII armor', {});
  }
  // OpenSSL "Salted__" ciphertext
  const noWs = t.replace(/\s/g, '');
  if (/^U2FsdGVkX1/.test(noWs)) {
    add('CRYPTO', 'OpenSSL encrypted data (Salted__)', 'certain', "base64 begins 'Salted__' (openssl enc)", { suggest: 'base64_decode' });
  } else {
    for (const rep of reps) {
      if (rep.bytes.length >= 16 && bytesToHex(rep.bytes, 8) === '53616c7465645f5f') {
        add('CRYPTO', 'OpenSSL encrypted data (Salted__)', 'certain', "magic 'Salted__'", {});
        break;
      }
    }
  }

  // JWT / JWE already added under ENCODING; add crypto-side note with alg if present
  const segs = t.split('.');
  if (segs.length === 3 && segs.every(s => /^[A-Za-z0-9_-]+$/.test(s))) {
    try {
      const hdr = JSON.parse(new TextDecoder().decode(base64ToBytes(segs[0], true)));
      if (hdr && hdr.alg) add('CRYPTO', `JWT signed/encoded with alg=${hdr.alg}`, 'certain', hdr.alg === 'none' ? 'UNSIGNED (alg=none)' : 'JSON Web Token', { suggest: 'jwt_decode' });
    } catch (_) { /* ignore */ }
  }

  // High-entropy opaque blob -> likely encrypted
  const under = reps.find(r => r.source !== 'raw') || reps[0];
  if (under && under.bytes.length >= 32) {
    const e = shannonEntropy(under.bytes);
    const alreadyStructured = /-----BEGIN|U2FsdGVk|^b3BlbnNz/.test(noWs);
    if (e >= 7.5 && !alreadyStructured) {
      add('CRYPTO', 'High-entropy opaque blob -> likely encrypted/random', 'possible', `entropy ${e.toFixed(2)} bits/byte, no recognizable structure`, {});
    }
  }
}

// ----------------------------------------------------------------------------
// HASHES
// ----------------------------------------------------------------------------
function detectHashes(t, add) {
  const s = t.trim();

  // Prefix / modular-crypt-format based (certain)
  const prefixes = [
    [/^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/, 'bcrypt'],
    [/^\$2[abxy]\$/, 'bcrypt (malformed length)'],
    [/^\$1\$/, 'md5crypt (Unix)'],
    [/^\$5\$/, 'sha256crypt (Unix)'],
    [/^\$6\$/, 'sha512crypt (Unix)'],
    [/^\$argon2(id|i|d)\$/, 'Argon2'],
    [/^\$y\$/, 'yescrypt'],
    [/^\$7\$/, 'scrypt (crypt format)'],
    [/^\$gy\$/, 'gost-yescrypt'],
    [/^pbkdf2_sha256\$/, 'Django PBKDF2-SHA256'],
    [/^pbkdf2_sha1\$/, 'Django PBKDF2-SHA1'],
    [/^\$pbkdf2-sha(256|512|1)\$/, 'PBKDF2 (passlib)'],
    [/^\$P\$[./A-Za-z0-9]{31}$/, 'phpass (WordPress/phpBB)'],
    [/^\$H\$[./A-Za-z0-9]{31}$/, 'phpass (Drupal/legacy)'],
    [/^\{SSHA\}/, 'LDAP {SSHA} (salted SHA-1)'],
    [/^\{SHA\}/, 'LDAP {SHA}'],
    [/^\{SSHA256\}/, 'LDAP {SSHA256}'],
    [/^\{SMD5\}/, 'LDAP {SMD5}'],
    [/^\{MD5\}/, 'LDAP {MD5}'],
    [/^\{CRYPT\}/, 'LDAP {CRYPT}'],
    [/^\$krb5tgs\$/, 'Kerberos 5 TGS-REP (krb5tgs)'],
    [/^\$krb5asrep\$/, 'Kerberos 5 AS-REP (krb5asrep)'],
    [/^\$krb5pa\$/, 'Kerberos 5 PA-ENC-TIMESTAMP'],
    [/^\$sha1\$/, 'Atlassian/sha1 crypt'],
    [/^\$NT\$/, 'NT hash (prefixed)'],
    [/^sha256:\d+:/, 'PBKDF2 (Werkzeug sha256)'],
    [/^\$pdf\$/, 'PDF document (hashcat)'],
    [/^\$office\$/, 'MS Office document (hashcat)'],
    [/^\$zip\$|^\$pkzip\$|^\$zip2\$/, 'ZIP archive (hashcat)'],
    [/^\$ml\$/, 'macOS PBKDF2 (ml)'],
    [/^\$pbkdf2-hmac-sha256\$/, 'PBKDF2-HMAC-SHA256'],
  ];
  for (const [re, name] of prefixes) {
    if (re.test(s)) { add('HASH', name, 'certain', 'identified by crypt prefix', {}); return; }
  }

  // MySQL formats
  if (/^\*[0-9A-F]{40}$/i.test(s)) { add('HASH', 'MySQL 4.1+ (SHA1(SHA1(pw)))', 'certain', "'*' + 40 hex", {}); return; }
  if (/^[0-9a-f]{16}$/i.test(s)) { add('HASH', 'MySQL <4.1 (old password) candidate', 'possible', '16 hex digits', {}); }

  // Length + charset based (candidates)
  if (/^[0-9a-fA-F]+$/.test(s)) {
    const map = {
      32: ['MD5', 'MD4', 'NTLM', 'MD2', 'LM (half)'],
      40: ['SHA-1', 'RIPEMD-160', 'HAVAL-160'],
      56: ['SHA-224', 'SHA3-224', 'BLAKE2s-224'],
      64: ['SHA-256', 'SHA3-256', 'BLAKE2s-256', 'RIPEMD-256', 'Keccak-256'],
      80: ['RIPEMD-320'],
      96: ['SHA-384', 'SHA3-384'],
      128: ['SHA-512', 'SHA3-512', 'BLAKE2b-512', 'Whirlpool', 'Keccak-512'],
    };
    const cands = map[s.length];
    if (cands) {
      const suggest = s.length === 32 ? 'md5' : s.length === 40 ? 'sha1' : s.length === 64 ? 'sha256' : undefined;
      add('HASH', `${s.length}-hex hash candidate: ${cands.join(' / ')}`, 'possible', 'classified by length + hex charset', suggest ? { suggest } : {});
    }
  }
  // Base64 hash candidates (e.g. 44-char == 32 bytes SHA-256)
  if (/^[A-Za-z0-9+/]{43}=$/.test(s)) add('HASH', 'Base64 SHA-256 candidate (32 bytes)', 'possible', '43 base64 chars + padding', {});
  if (/^[A-Za-z0-9+/]{27}=$/.test(s)) add('HASH', 'Base64 SHA-1 candidate (20 bytes)', 'possible', '27 base64 chars + padding', {});
}

// ----------------------------------------------------------------------------
// IoC / TEXT
// ----------------------------------------------------------------------------
function detectIoC(t, add) {
  const checks = [
    { re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/, name: 'IPv4 address', suggest: 'extract_ips' },
    { re: /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b/, name: 'IPv6 address', suggest: 'extract_ips', guard: (m) => (m.match(/:/g) || []).length >= 2 && /[0-9a-fA-F]/.test(m) },
    { re: /\bhttps?:\/\/[^\s"'<>]+/i, name: 'URL', suggest: 'extract_urls' },
    { re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/, name: 'Email address', suggest: 'extract_emails' },
    { re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/, name: 'MAC address', suggest: 'extract_macs' },
    { re: /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/, name: 'UUID', suggest: 'extract_uuids' },
    { re: /\b(?=.{4,253}\b)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|eu|pl|gov|edu|co|info|dev|xyz|ru|cn|de|uk)\b/, name: 'Domain name', suggest: 'extract_domains' },
  ];
  for (const c of checks) {
    const m = t.match(c.re);
    if (m && (!c.guard || c.guard(m[0]))) {
      add('IOC', c.name, 'likely', `example: ${m[0].slice(0, 60)}`, { suggest: c.suggest });
    }
  }
}

// ----------------------------------------------------------------------------
// Report formatting
// ----------------------------------------------------------------------------
function formatReport(findings, ctx) {
  const lines = [];
  const title = ctx.filter === 'crypto' ? 'CRYPTO ARTIFACT DETECTION' : 'INPUT DETECTION REPORT (Magic)';
  lines.push(title);
  lines.push('='.repeat(title.length));
  lines.push(`Input length: ${ctx.input.length} chars`);
  if (ctx.verbose) {
    lines.push(`Representations analyzed: ${ctx.reps.map(r => `${r.source}(${r.bytes.length}B)`).join(', ')}`);
  }
  lines.push('');

  if (findings.length === 0) {
    lines.push('No recognizable encodings, formats, crypto artifacts, hashes or IoC found.');
    return lines.join('\n');
  }

  const groups = {};
  for (const f of findings) { (groups[f.category] = groups[f.category] || []).push(f); }
  const catOrder = ['ENCODING', 'MAGIC', 'SERIALIZATION', 'CRYPTO', 'HASH', 'IOC', 'ENTROPY'];
  const labelFor = { ENCODING: 'Encodings', MAGIC: 'Binary / file magic', SERIALIZATION: 'Serialization formats', CRYPTO: 'Crypto artifacts', HASH: 'Hash candidates', IOC: 'Indicators of compromise / text', ENTROPY: 'Entropy' };

  for (const cat of catOrder) {
    const arr = groups[cat];
    if (!arr || !arr.length) continue;
    lines.push(`[${labelFor[cat] || cat}]`);
    for (const f of arr) {
      let line = `  (${f.confidence}) ${f.name}`;
      if (f.detail) line += ` - ${f.detail}`;
      lines.push(line);
      if (f.preview !== undefined && f.preview !== null && f.preview !== '') lines.push(`      preview: ${f.preview}`);
      if (f.suggest) lines.push(`      next op: ${f.suggest}`);
    }
    lines.push('');
  }
  return ((t) => (t.endsWith('\n') ? trimEndSet(t, '\n') + '\n' : t))(lines.join('\n'));
}

// ----------------------------------------------------------------------------
// Public operation entry points (positional args match index.js registration)
// ----------------------------------------------------------------------------
export function detectInput(input, inputFormat, verbose) {
  return analyze(input, inputFormat || 'auto', verbose === true || verbose === 'true', 'all');
}

export function cryptoDetect(input, inputFormat, verbose) {
  return analyze(input, inputFormat || 'auto', verbose === true || verbose === 'true', 'crypto');
}

// variants returning the plain report string (used by op registration)
export function detectInputReport(input, inputFormat, verbose) {
  return detectInput(input, inputFormat, verbose).report;
}
export function cryptoDetectReport(input, inputFormat, verbose) {
  return cryptoDetect(input, inputFormat, verbose).report;
}

// Expose internals for tests / advanced callers
export const _internal = { analyze, shannonEntropy, base64ToBytes, hexToBytes };

export default { detectInput, cryptoDetect, detectInputReport, cryptoDetectReport };
