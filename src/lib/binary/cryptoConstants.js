/**
 * Cryptographic constant scanner: finds well-known algorithm tables and magic
 * values (AES, DES, Blowfish, MD5, SHA-1/2, CRC, ChaCha/Salsa, TEA, RC5/RC6,
 * Base64/Base32 alphabets, deflate tables, curve parameters, SM4, Camellia,
 * Serpent, Twofish) in any binary, in both byte orders for word tables.
 *
 * All tables are generated at first use by cryptoConstantTables.js.
 */

import { toBytes, hex } from './binUtils.js';
import * as G from './cryptoConstantTables.js';
import { fileImages, sectionOfOffset } from './binLayout.js';

// ---------------------------------------------------------------------------
// pattern construction
// ---------------------------------------------------------------------------
function packWords(values, size, le) {
  const out = new Uint8Array(values.length * size);
  for (let i = 0; i < values.length; i++) {
    let v = BigInt.asUintN(size * 8, BigInt(values[i]));
    for (let k = 0; k < size; k++) {
      const byte = Number((v >> BigInt(8 * k)) & 0xffn);
      out[i * size + (le ? k : size - 1 - k)] = byte;
    }
  }
  return out;
}
function bigToBytes(v, len, le) {
  const out = new Uint8Array(len);
  for (let k = 0; k < len; k++) out[le ? k : len - 1 - k] = Number((v >> BigInt(8 * k)) & 0xffn);
  return out;
}
const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const utf16 = (s) => { const o = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) o[i * 2] = s.charCodeAt(i); return o; };

let PATTERNS = null;
let IMMEDIATES = null;

function buildPatterns() {
  const P = [];
  const I = [];
  // values: array of numbers / BigInts; size: entry size in bytes
  const table = (name, family, values, size, opts = {}) => {
    const total = values.length;
    const minEntries = opts.full ? total : Math.min(total, opts.minEntries || 16);
    const variants = [];
    if (size === 1) variants.push(['bytes', packWords(values, 1, true)]);
    else {
      variants.push(['little-endian', packWords(values, size, true)]);
      variants.push(['big-endian', packWords(values, size, false)]);
      if (size === 8) {
        // 64-bit constants stored as pairs of 32-bit words (high word first), common in 32-bit code
        const pairs = [];
        for (const v of values) { const b = BigInt(v); pairs.push(Number(b >> 32n), Number(b & 0xffffffffn)); }
        variants.push(['32-bit word pairs, high first, little-endian', packWords(pairs, 4, true)]);
      }
    }
    if (opts.widen) {
      // small-value tables are also commonly declared as wider integers
      for (const w of opts.widen) {
        variants.push([`${w * 8}-bit little-endian`, packWords(values, w, true)]);
        variants.push([`${w * 8}-bit big-endian`, packWords(values, w, false)]);
      }
    }
    const seen = new Set();
    for (const [variant, bytes] of variants) {
      const key = Array.from(bytes.subarray(0, 64)).join(',') + ':' + bytes.length;
      if (seen.has(key)) continue; // byte-symmetric tables yield identical variants
      seen.add(key);
      const entry = bytes.length / total;
      P.push({ name, family, variant, bytes, entrySize: entry, totalEntries: total, minBytes: minEntries * entry, confidence: opts.confidence || 'high' });
    }
  };
  const str = (name, family, s, opts = {}) => {
    P.push({ name, family, variant: 'ASCII', bytes: ascii(s), entrySize: 1, totalEntries: s.length, minBytes: s.length, confidence: opts.confidence || 'high', string: true });
    P.push({ name, family, variant: 'UTF-16LE', bytes: utf16(s), entrySize: 2, totalEntries: s.length, minBytes: s.length * 2, confidence: opts.confidence || 'high', string: true });
  };
  const scalar = (name, family, v, len) => {
    for (const le of [false, true]) {
      P.push({ name, family, variant: le ? 'little-endian bytes' : 'big-endian bytes', bytes: bigToBytes(v, len, le), entrySize: 1, totalEntries: len, minBytes: len, confidence: 'high' });
    }
  };
  const imm = (name, family, value) => I.push({ name, family, value: value >>> 0 });

  // AES
  const aes = G.aesTables();
  table('AES S-box', 'AES', Array.from(aes.sbox), 1);
  table('AES inverse S-box', 'AES', Array.from(aes.isbox), 1);
  for (let k = 0; k < 4; k++) table(`AES encryption T-table Te${k}`, 'AES', aes.te[k], 4);
  for (let k = 0; k < 4; k++) table(`AES decryption T-table Td${k}`, 'AES', aes.td[k], 4);
  table('AES Rcon (bytes)', 'AES', aes.rcon, 1, { full: true, widen: [4] });
  table('AES Rcon (high byte of 32-bit word)', 'AES', aes.rcon.map((r) => (r << 24) >>> 0), 4, { full: true });

  // DES
  const sAll = [].concat(...G.DES_S);
  table('DES S-boxes (S1-S8, row major)', 'DES', sAll, 1, { minEntries: 32, widen: [4] });
  const sRaw = [].concat(...[0, 1, 2, 3, 4, 5, 6, 7].map((b) => G.desSRawIndexed(b)));
  table('DES S-boxes (S1-S8, indexed by 6-bit input)', 'DES', sRaw, 1, { minEntries: 32, widen: [4] });
  const sp = G.desSPTables();
  table('DES combined S-box/P tables (SP1-SP8)', 'DES', [].concat(...sp), 4, { minEntries: 16 });
  const rotl1 = (w) => ((w << 1) | (w >>> 31)) >>> 0;
  table('DES combined S-box/P tables (SP1-SP8, rotated layout)', 'DES', [].concat(...sp).map(rotl1), 4, { minEntries: 16 });
  const perm = (nm, arr) => {
    table(`DES ${nm} (1-based)`, 'DES', arr, 1, { full: true, widen: [4] });
    table(`DES ${nm} (0-based)`, 'DES', arr.map((v) => v - 1), 1, { full: true, widen: [4] });
  };
  perm('initial permutation IP', G.desIP());
  perm('final permutation FP', G.desFP());
  perm('expansion table E', G.desE());
  perm('permutation P', G.DES_P);
  perm('permuted choice PC-1', G.DES_PC1);
  perm('permuted choice PC-2', G.DES_PC2);

  // Blowfish
  const bf = G.blowfishTables();
  table('Blowfish P-array (pi digits)', 'Blowfish', bf.p, 4, { full: true });
  for (let k = 0; k < 4; k++) table(`Blowfish S-box ${k + 1} (pi digits)`, 'Blowfish', bf.s[k], 4, { minEntries: 16 });

  // MD5
  table('MD5 sine table K[0..63]', 'MD5', G.md5K(), 4, { minEntries: 8 });
  table('MD5 / MD4 initial state', 'MD5', G.md5Init(), 4, { full: true });
  // SHA
  table('SHA-1 initial state', 'SHA-1', G.sha1Init(), 4, { full: true });
  table('SHA-1 round constants', 'SHA-1', G.sha1K(), 4, { full: true });
  table('SHA-1 round constants (each repeated 4 times, SIMD layout)', 'SHA-1', [].concat(...G.sha1K().map((k) => [k, k, k, k])), 4, { full: true });
  table('SHA-256 round constants K', 'SHA-256', G.sha256K(), 4, { minEntries: 8 });
  table('SHA-256 initial state', 'SHA-256', G.sha256Init(), 4, { full: true });
  table('SHA-224 initial state', 'SHA-256', G.sha224Init(), 4, { full: true });
  table('SHA-512 round constants K', 'SHA-512', G.sha512K(), 8, { minEntries: 4 });
  table('SHA-512 initial state', 'SHA-512', G.sha512Init(), 8, { full: true });
  table('SHA-384 initial state', 'SHA-512', G.sha384Init(), 8, { full: true });

  // CRC
  table('CRC-32 (IEEE 802.3, reflected 0xEDB88320) table', 'CRC', G.crcTableReflected(0xedb88320, 32), 4);
  table('CRC-32 (MSB-first 0x04C11DB7, BZIP2/MPEG-2) table', 'CRC', G.crcTableNormal(0x04c11db7, 32), 4);
  table('CRC-32C (Castagnoli, reflected 0x82F63B78) table', 'CRC', G.crcTableReflected(0x82f63b78, 32), 4);
  table('CRC-16 (CCITT 0x1021, MSB-first) table', 'CRC', G.crcTableNormal(0x1021, 16), 2);
  table('CRC-16 (ARC/IBM, reflected 0xA001) table', 'CRC', G.crcTableReflected(0xa001, 16), 2);
  table('CRC-16 (CCITT reflected 0x8408, X.25/Kermit) table', 'CRC', G.crcTableReflected(0x8408, 16), 2);

  // stream ciphers
  str('ChaCha/Salsa20 sigma "expand 32-byte k"', 'ChaCha/Salsa20', 'expand 32-byte k');
  str('ChaCha/Salsa20 tau "expand 16-byte k"', 'ChaCha/Salsa20', 'expand 16-byte k');

  // alphabets
  str('Base64 standard alphabet', 'Encoding', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
  str('Base64 URL-safe alphabet', 'Encoding', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_');
  str('Base32 alphabet (RFC 4648)', 'Encoding', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
  str('Base32hex alphabet (RFC 4648)', 'Encoding', '0123456789ABCDEFGHIJKLMNOPQRSTUV');

  // deflate
  const d = G.deflateTables();
  table('Deflate length base table', 'Deflate/zlib', d.lenBase, 2, { full: true, widen: [4] });
  table('Deflate length extra-bits table', 'Deflate/zlib', d.lenExtra, 1, { full: true, widen: [2, 4] });
  table('Deflate distance base table', 'Deflate/zlib', d.distBase, 2, { full: true, widen: [4] });
  table('Deflate distance extra-bits table', 'Deflate/zlib', d.distExtra, 1, { full: true, widen: [2, 4] });
  table('Deflate code-length code order', 'Deflate/zlib', d.clOrder, 1, { full: true, widen: [2, 4] });

  // elliptic curves
  for (const c of G.curveParams()) scalar(c.name, 'Elliptic curve', c.v, 32);

  // SM4
  table('SM4 S-box', 'SM4', G.SM4_SBOX, 1);
  table('SM4 system parameter FK', 'SM4', G.SM4_FK, 4, { full: true });
  table('SM4 fixed parameter CK', 'SM4', G.sm4CK(), 4, { minEntries: 8 });
  // Camellia
  const cam = G.camelliaTables();
  table('Camellia S-box 1', 'Camellia', cam.s1, 1);
  table('Camellia S-box 2', 'Camellia', cam.s2, 1);
  table('Camellia S-box 3', 'Camellia', cam.s3, 1);
  table('Camellia S-box 4', 'Camellia', cam.s4, 1);
  table('Camellia key schedule sigma constants', 'Camellia', cam.sigma, 8, { minEntries: 2 });
  // Serpent
  table('Serpent S-boxes S0-S7 (4-bit entries)', 'Serpent', [].concat(...G.SERPENT_SBOX), 1, { minEntries: 32 });
  // Twofish
  const tf = G.twofishTables();
  table('Twofish q0 permutation', 'Twofish', tf.q0, 1);
  table('Twofish q1 permutation', 'Twofish', tf.q1, 1);
  for (let j = 0; j < 4; j++) {
    table(`Twofish MDS column ${j} table`, 'Twofish', tf.mdsCol[j], 4);
    table(`Twofish MDS column ${j} combined with q0`, 'Twofish', tf.q0.map((x) => tf.mdsCol[j][x]), 4);
    table(`Twofish MDS column ${j} combined with q1`, 'Twofish', tf.q1.map((x) => tf.mdsCol[j][x]), 4);
  }

  // single 32-bit values commonly seen as code immediates
  const rc = G.rc5Magic();
  imm('Golden ratio 0x9E3779B9 (TEA/XTEA/XXTEA delta, RC5/RC6 Q32, Serpent key schedule)', 'TEA/RC5/RC6', rc.Q);
  imm('TEA/XTEA negated delta 0x61C88647', 'TEA', (-rc.Q) >>> 0);
  imm('TEA decryption start sum (delta * 32)', 'TEA', Math.imul(rc.Q, 32) >>> 0);
  imm('RC5/RC6 magic P32 0xB7E15163', 'RC5/RC6', rc.P);
  G.md5Init().forEach((v, i) => imm(`MD5/SHA-1 initial state word ${i}`, 'MD5/SHA-1', v));
  imm('SHA-1 initial state word 4', 'SHA-1', 0xc3d2e1f0);
  G.sha1K().forEach((v, i) => imm(`SHA-1 round constant K${i} (also used by MD4/RIPEMD-160 when K0/K1)`, 'SHA-1', v));
  G.sha256Init().forEach((v, i) => imm(`SHA-256 initial state word ${i} (high half also SHA-512)`, 'SHA-256', v));
  imm('CRC-32 reflected polynomial 0xEDB88320', 'CRC', 0xedb88320);
  imm('CRC-32C reflected polynomial 0x82F63B78', 'CRC', 0x82f63b78);

  // anchor selection: earliest 4-byte window with at least 3 distinct byte values
  for (const p of P) {
    let a = 0;
    const lim = Math.max(0, Math.min(p.bytes.length, p.minBytes) - 4);
    for (let k = 0; k <= lim; k++) {
      const s = new Set([p.bytes[k], p.bytes[k + 1], p.bytes[k + 2], p.bytes[k + 3]]);
      if (s.size >= 3) { a = k; break; }
    }
    p.anchor = a;
    p.key = (p.bytes[a] | (p.bytes[a + 1] << 8) | (p.bytes[a + 2] << 16) | (p.bytes[a + 3] << 24)) >>> 0;
  }
  PATTERNS = P;
  IMMEDIATES = I;
}

// ---------------------------------------------------------------------------
// custom Base64 alphabet detection: 64 distinct bytes from the Base64 symbol
// set (or URL-safe set) in any order other than the standard ones
// ---------------------------------------------------------------------------
const STD64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function findCustomBase64(bytes) {
  const out = [];
  const charsetFor = (extra) => { const s = new Uint8Array(256); for (const c of STD64.slice(0, 62) + extra) s[c.charCodeAt(0)] = 1; return s; };
  for (const [label, set] of [['standard symbol set (+ /)', charsetFor('+/')], ['URL-safe symbol set (- _)', charsetFor('-_')]]) {
    const cnt = new Uint16Array(256);
    let dup = 0, bad = 0;
    const W = 64;
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      if (!set[c]) bad++; else { if (cnt[c] === 1) dup++; cnt[c]++; }
      if (i >= W) {
        const o = bytes[i - W];
        if (!set[o]) bad--; else { cnt[o]--; if (cnt[o] === 1) dup--; }
      }
      if (i >= W - 1 && bad === 0 && dup === 0) {
        const start = i - W + 1;
        let s = '';
        for (let k = start; k <= i; k++) s += String.fromCharCode(bytes[k]);
        if (s !== STD64 && s !== URL64) out.push({ offset: start, alphabet: s, symbolSet: label });
      }
    }
  }
  return out;
}

/**
 * Scan for cryptographic constants.
 * @returns {{ format, hits: [{name, family, offset, length, variant, matchedEntries, totalEntries, complete, confidence, section, alsoContains}],
 *            immediates: [{name, family, value, offsets: number[], sections: string[]}], customAlphabets: [{offset, alphabet, symbolSet, section}], warnings }}
 */
export function scanCryptoConstants(bytes) {
  if (!PATTERNS) buildPatterns();
  const warnings = [];
  const byKey = new Map();
  const lowFilter = new Uint8Array(65536);
  for (const p of PATTERNS) {
    if (!byKey.has(p.key)) byKey.set(p.key, []);
    byKey.get(p.key).push(p);
    lowFilter[p.key & 0xffff] = 1;
  }
  const immByVal = new Map();
  for (const im of IMMEDIATES) {
    for (const le of [true, false]) {
      const v = le ? im.value : (((im.value & 0xff) << 24) | ((im.value & 0xff00) << 8) | ((im.value >>> 8) & 0xff00) | (im.value >>> 24)) >>> 0;
      if (!immByVal.has(v)) immByVal.set(v, []);
      immByVal.get(v).push({ im, order: le ? 'little-endian' : 'big-endian' });
      lowFilter[v & 0xffff] = 1;
    }
  }
  let raw = [];
  const immHits = new Map();
  const n = bytes.length;
  for (let i = 0; i + 4 <= n; i++) {
    const lo = bytes[i] | (bytes[i + 1] << 8);
    if (!lowFilter[lo]) continue;
    const key = (lo | (bytes[i + 2] << 16) | (bytes[i + 3] << 24)) >>> 0;
    const list = byKey.get(key);
    if (list) {
      for (const p of list) {
        const start = i - p.anchor;
        if (start < 0) continue;
        let m = 0;
        const L = p.bytes.length;
        while (m < L && start + m < n && bytes[start + m] === p.bytes[m]) m++;
        if (m >= p.minBytes) {
          const matchedEntries = Math.floor(m / p.entrySize);
          raw.push({ name: p.name, family: p.family, offset: start, length: matchedEntries * p.entrySize, variant: p.variant, matchedEntries, totalEntries: p.totalEntries, complete: matchedEntries === p.totalEntries, confidence: p.confidence });
        }
      }
    }
    const il = immByVal.get(key);
    if (il) {
      for (const { im, order } of il) {
        const k = im.name + '|' + order;
        if (!immHits.has(k)) immHits.set(k, { name: im.name, family: im.family, value: '0x' + im.value.toString(16).padStart(8, '0'), byteOrder: order, offsets: [] });
        immHits.get(k).offsets.push(i);
      }
    }
  }
  // de-duplicate identical hits (same name, offset, variant) and drop hits fully inside a longer hit
  const uniq = new Map();
  for (const h of raw) uniq.set(h.name + '|' + h.offset + '|' + h.variant, h);
  raw = [...uniq.values()].sort((a, b) => a.offset - b.offset || b.length - a.length);
  // the same bytes matched by two descriptions (e.g. Rcon as widened bytes and as words) - keep one, name the other
  const sameSpan = new Map();
  raw = raw.filter((h) => {
    const k = h.offset + ':' + h.length;
    const first = sameSpan.get(k);
    if (first) { (first.equivalentTo = first.equivalentTo || []).push(h.name + ' (' + h.variant + ')'); return false; }
    sameSpan.set(k, h);
    return true;
  });
  const hits = [];
  for (const h of raw) {
    const container = raw.find((o) => o !== h && o.offset <= h.offset && o.offset + o.length >= h.offset + h.length && o.length > h.length);
    if (container) { (container.alsoContains = container.alsoContains || []).push(h.name); continue; }
    // a small-value table matched again a few bytes away in the other byte order is the same table
    const twin = hits.find((o) => o.name === h.name && o.variant !== h.variant && h.offset < o.offset + o.length && o.offset < h.offset + h.length);
    if (twin) {
      const es = Math.max(1, Math.round(h.length / Math.max(1, h.matchedEntries)));
      if (h.offset % es === 0 && twin.offset % es !== 0) hits[hits.indexOf(twin)] = h;
      continue;
    }
    hits.push(h);
  }
  // immediates that lie inside a table hit are part of that table - drop those offsets
  const insideTable = (off) => hits.some((h) => off >= h.offset && off < h.offset + h.length);
  const immediates = [];
  for (const im of immHits.values()) {
    im.offsets = im.offsets.filter((o) => !insideTable(o));
    if (im.offsets.length) immediates.push(im);
  }

  const customAlphabets = findCustomBase64(bytes);

  // section attribution
  let layout = null;
  try { layout = fileImages(bytes); if (layout.warnings.length) warnings.push(...layout.warnings); } catch (e) { warnings.push('Section lookup failed: ' + e.message); }
  const sec = (o) => (layout && layout.images.length ? sectionOfOffset(layout, o) : null);
  for (const h of hits) h.section = sec(h.offset);
  for (const im of immediates) im.sections = im.offsets.map(sec);
  for (const c of customAlphabets) c.section = sec(c.offset);
  return { format: layout ? layout.format : 'raw', hits, immediates, customAlphabets, warnings };
}

// ===========================================================================
// report
// ===========================================================================
export function cryptoConstantsReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = scanCryptoConstants(bytes); } catch (e) { return 'Error: crypto constant scan failed: ' + e.message; }
  const L = ['Cryptographic Constant Scan', '='.repeat(60)];
  L.push(`Input:      ${bytes.length} bytes (${r.format === 'raw' ? 'raw data' : r.format.toUpperCase()})`);
  const fams = [...new Set(r.hits.map((h) => h.family))];
  L.push(`Algorithms: ${fams.length ? fams.join(', ') : '(no constant tables found)'}`);
  L.push('');
  L.push(`Constant tables and values (${r.hits.length})`);
  L.push('-'.repeat(60));
  if (!r.hits.length) L.push('  none');
  for (const h of r.hits) {
    const part = h.complete ? 'complete' : `partial: ${h.matchedEntries} of ${h.totalEntries} entries`;
    L.push(`  ${hex(h.offset, 8)}  ${h.name}`);
    L.push(`              ${h.variant}, ${h.length} bytes, ${part}${h.section ? ', section ' + h.section : ''}`);
    if (h.equivalentTo) L.push(`              (same bytes also match: ${h.equivalentTo.join('; ')})`);
    if (h.alsoContains) L.push(`              (also contains: ${[...new Set(h.alsoContains)].join('; ')})`);
  }
  L.push('');
  L.push(`Single 32-bit constants (code immediates / scattered values) (${r.immediates.length})`);
  L.push('-'.repeat(60));
  if (!r.immediates.length) L.push('  none');
  for (const im of r.immediates) {
    L.push(`  ${im.value} ${im.byteOrder}  ${im.name}  [low confidence on its own]`);
    L.push(`      ${im.offsets.length} occurrence(s): ` + im.offsets.map((o, i) => hex(o) + (im.sections[i] ? ' (' + im.sections[i] + ')' : '')).join(', '));
  }
  L.push('');
  L.push(`Custom Base64 alphabets (${r.customAlphabets.length})`);
  L.push('-'.repeat(60));
  if (!r.customAlphabets.length) L.push('  none');
  for (const c of r.customAlphabets) L.push(`  ${hex(c.offset, 8)}  ${c.alphabet}  (${c.symbolSet}${c.section ? ', section ' + c.section : ''})`);
  if (r.warnings.length) { L.push(''); L.push('Warnings'); L.push('-'.repeat(60)); for (const w of r.warnings) L.push('  ' + w); }
  return L.join('\n');
}

export const OPS = [
  { id: 'crypto_constants', name: 'Crypto Constants Scan', category: 'binary_analysis', func: cryptoConstantsReport, params: [] }
];
