// Text steganography decoders: six-symbol zero-width format with LZ compression and
// AES-256-CTR / HMAC layer, generic zero-width brute forcer, trailing-whitespace
// 3-bit runs with Huffman + ICE, Bacon in typeface/case carriers, acrostic sweeps,
// whitespace and line-ending bit channels, homoglyph bit channel, HTML/CSS hidden text.

import { ctr } from '@noble/ciphers/aes.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { decodeBitStream } from './snowCodec.js';
import { utf8Strict, utf8Enc, printableRatio, scoreBytes, textLikelihood, latin1, segmentCoverage, languageEvidence } from './common.js';
import { unicodeTagsDecode, vsSmuggleDecode } from '../security/unicodeStego.js';

// ---------------------------------------------------------------------------
// Six zero-width symbol format (U+200C U+200D U+2061 U+2062 U+2063 U+2064)
// ---------------------------------------------------------------------------

export const SC_ZWC = ['‌', '‍', '⁡', '⁢', '⁣', '⁤'];

/** LZ-UTF8 block decompression (one-shot, as the reference library does it). */
export function lzutf8Decompress(input) {
  const out = [];
  for (let p = 0; p < input.length; p++) {
    const v = input[p];
    if (v >>> 6 !== 3) { out.push(v); continue; }
    const id = v >>> 5;
    if (p === input.length - 1 || (p === input.length - 2 && id === 7)) break;
    if (input[p + 1] >>> 7 === 1) { out.push(v); continue; }
    const len = v & 31;
    let dist;
    if (id === 6) { dist = input[p + 1]; p += 1; } else { dist = (input[p + 1] << 8) | input[p + 2]; p += 2; }
    const start = out.length - dist;
    if (start < 0) throw new Error('LZ match distance points before the start of the output');
    for (let i = 0; i < len; i++) out.push(out[start + i]);
  }
  // drop a truncated trailing multi-byte UTF-8 sequence like the reference
  for (let off = 1; off <= 4 && out.length - off >= 0; off++) {
    const x = out[out.length - off];
    if ((off < 4 && x >>> 3 === 30) || (off < 3 && x >>> 4 === 14) || (off < 2 && x >>> 5 === 6)) { out.length -= off; break; }
  }
  return Uint8Array.from(out);
}

/** Locate the invisible stream: the last space-separated word containing the symbols, cut at its first visible char (as the reference does). */
export function scDetach(text) {
  let found = '';
  for (const word of String(text).split(' ')) {
    const chars = word.split('');
    if (chars.some((c) => SC_ZWC.includes(c))) {
      const limit = chars.findIndex((c) => !SC_ZWC.includes(c));
      found = word.slice(0, limit);
    }
  }
  return found;
}

const SC_TABLE = [[0, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]];

export function scParse(text) {
  const det = scDetach(text);
  if (!det) return { error: 'no stream of the six zero-width symbols found' };
  const flag = SC_ZWC.indexOf(det[0]);
  const [a, b] = SC_TABLE[flag];
  const s = det.slice(1).split(SC_ZWC[5]).join(SC_ZWC[b] + SC_ZWC[b]).split(SC_ZWC[4]).join(SC_ZWC[a] + SC_ZWC[a]);
  const encFlag = SC_ZWC.indexOf(s[0]);
  if (encFlag < 0 || encFlag > 2) return { error: `stream flag symbol index ${encFlag} is not 0..2` };
  let bits = '';
  for (const ch of s.slice(1)) { const i = SC_ZWC.indexOf(ch); if (i < 0 || i > 3) return { error: 'unexpected symbol inside the stream' }; bits += i.toString(2).padStart(2, '0'); }
  const bytes = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return { encrypted: encFlag <= 1, integrity: encFlag === 0, data: bytes, symbols: det.length };
}

function scFinish(bytes) {
  const comp = bytes.map((x) => (~x) & 0xff);
  const raw = lzutf8Decompress(comp);
  return { bytes: raw, text: new TextDecoder().decode(raw) };
}

/** Reveal; returns { text, encrypted, integrity, hmacOk } or { error }. */
export function stegcloakReveal(text, password = '') {
  const p = scParse(text);
  if (p.error) return p;
  let data = p.data;
  let hmacOk = null;
  if (p.encrypted) {
    if (password == null) return { ...p, error: 'payload is encrypted: password needed' };
    if (data.length < 8 + (p.integrity ? 32 : 0)) return { ...p, error: 'encrypted payload too short' };
    const salt = data.subarray(0, 8);
    const ivKey = pbkdf2(sha512, utf8Enc.encode(password), salt, { c: 10000, dkLen: 48 });
    const iv = ivKey.subarray(0, 16), key = ivKey.subarray(16);
    const body = data.subarray(p.integrity ? 40 : 8);
    const dec = ctr(key, iv).decrypt(body);
    if (p.integrity) {
      const mac = hmac(sha256, key, dec);
      const tag = data.subarray(8, 40);
      hmacOk = mac.every((v, i) => v === tag[i]);
      if (!hmacOk) return { encrypted: true, integrity: true, hmacOk: false, error: 'HMAC check failed: wrong password or damaged payload' };
    }
    data = dec;
  }
  try {
    const r = scFinish(data);
    const ok = utf8Strict(r.bytes) != null;
    return { encrypted: p.encrypted, integrity: p.integrity, hmacOk, text: r.text, plausible: ok && printableRatio(r.bytes) > 0.8 };
  } catch (e) {
    return { encrypted: p.encrypted, integrity: p.integrity, error: 'decompression failed (wrong password?): ' + e.message };
  }
}

// ---------------------------------------------------------------------------
// Generic zero-width brute forcer
// ---------------------------------------------------------------------------

export const INVISIBLES = [0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e, 0x034f, 0x00ad, 0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0x115f, 0x1160, 0x3164, 0xffa0];
const INV_SET = new Set(INVISIBLES);

function permutationsOf(arr) {
  if (arr.length <= 1) return [arr.slice()];
  const out = [];
  arr.forEach((x, i) => { for (const p of permutationsOf(arr.slice(0, i).concat(arr.slice(i + 1)))) out.push([x, ...p]); });
  return out;
}
function combinations(arr, k) {
  const out = [];
  const rec = (s, cur) => { if (cur.length === k) { out.push(cur.slice()); return; } for (let i = s; i < arr.length; i++) { cur.push(arr[i]); rec(i + 1, cur); cur.pop(); } };
  rec(0, []);
  return out;
}

function digitsToBytes(digits, base, msbFirst) {
  if (base === 2 || base === 4 || base === 16) {
    const per = Math.log2(base);
    const bits = [];
    for (const d of digits) for (let i = per - 1; i >= 0; i--) bits.push((d >> i) & 1);
    const out = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < out.length; i++) { let v = 0; for (let k = 0; k < 8; k++) { const b = bits[i * 8 + k]; v = msbFirst ? (v << 1) | b : v | (b << k); } out[i] = v; }
    return out;
  }
  // fixed-width base-N per byte
  const per = Math.ceil(8 / Math.log2(base) - 1e-9);
  const out = new Uint8Array(Math.floor(digits.length / per));
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let k = 0; k < per; k++) { const d = digits[i * per + (msbFirst ? k : per - 1 - k)]; v = v * base + d; }
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

/**
 * Brute-force decode of invisible characters. opts: { symbols (array of code points or null = auto),
 * maxAlphabet (2..6), separators (try one symbol as group separator), top }.
 * Returns ranked [{ alphabet:[cp...], assignment, separator, base, order, bytes, text, score }].
 */
export function zeroWidthBrute(text, opts = {}) {
  const s = String(text);
  const seq = [];
  const counts = new Map();
  for (const ch of s) { const cp = ch.codePointAt(0); if (opts.symbols ? opts.symbols.includes(cp) : INV_SET.has(cp)) { seq.push(cp); counts.set(cp, (counts.get(cp) || 0) + 1); } }
  const special = [];
  let tagN = 0, vsN = 0;
  for (const ch of s) { const cp = ch.codePointAt(0); if (cp >= 0xe0000 && cp <= 0xe007f) tagN++; else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) vsN++; }
  if (tagN) { const t = unicodeTagsDecode(s); special.push({ kind: 'Unicode tag characters (U+E0000 block, ASCII smuggling)', symbols: tagN, text: t, bytes: utf8Enc.encode(t), score: 200 }); }
  if (vsN) { let t = ''; try { t = vsSmuggleDecode(s); } catch { t = ''; } special.push({ kind: 'variation selectors (byte smuggling, U+FE00-FE0F / U+E0100-E01EF)', symbols: vsN, text: t, bytes: utf8Enc.encode(t), score: 190 }); }
  if (!seq.length) return { symbolsFound: [], results: [], special };
  const present = [...counts.keys()].sort((a, b) => counts.get(b) - counts.get(a));
  const maxA = Math.min(6, Math.max(2, opts.maxAlphabet || 6));
  const results = [];
  const seen = new Set();
  const tryDigits = (digits, base, meta) => {
    for (const msb of [true, false]) {
      const bytes = digitsToBytes(digits, base, msb);
      if (!bytes || bytes.length < 1) continue;
      const key = latin1(bytes);
      if (seen.has(key)) continue;
      seen.add(key);
      const sc = scoreBytes(bytes);
      const t = utf8Strict(bytes);
      let score = sc.score;
      if (t != null && printableRatio(bytes) > 0.9) score += 20;
      results.push({ ...meta, base, order: msb ? 'MSB first' : 'LSB first', bytes, text: t, score, labels: sc.labels });
    }
  };
  for (let k = 2; k <= Math.min(maxA, present.length); k++) {
    for (const alpha of combinations(present.slice(0, Math.min(present.length, 8)), k)) {
      // drop symbols not in the alphabet entirely (treated as noise) unless used as separator
      for (const sepIdx of [-1, ...(opts.separators === false ? [] : alpha.map((_, i) => i))]) {
        const digitsAlpha = sepIdx >= 0 ? alpha.filter((_, i) => i !== sepIdx) : alpha;
        const base = digitsAlpha.length;
        if (base < 2) continue;
        if (base > 6) continue;
        const perms = permutationsOf(digitsAlpha);
        for (const perm of perms) {
          const map = new Map(perm.map((cp, i) => [cp, i]));
          if (sepIdx >= 0) {
            // groups separated by the separator symbol; each group = one byte in binary
            const sep = alpha[sepIdx];
            const groups = [];
            let cur = [];
            for (const cp of seq) { if (cp === sep) { if (cur.length) groups.push(cur); cur = []; } else if (map.has(cp)) cur.push(map.get(cp)); }
            if (cur.length) groups.push(cur);
            if (base === 2 && groups.length) {
              const bytes = [];
              let okG = true;
              for (const g of groups) { if (g.length > 8 * 4) { okG = false; break; } let v = 0; for (const d of g) v = v * 2 + d; bytes.push(v); }
              if (okG && bytes.every((v) => v <= 0x10ffff)) {
                const asBytes = bytes.every((v) => v < 256) ? Uint8Array.from(bytes) : utf8Enc.encode(String.fromCodePoint(...bytes));
                const key = 'g' + latin1(asBytes);
                if (!seen.has(key)) {
                  seen.add(key);
                  const sc = scoreBytes(asBytes);
                  const t = utf8Strict(asBytes);
                  results.push({ alphabet: perm.map(hexcp), separator: hexcp(sep), base: 2, order: 'groups (variable length, MSB first)', bytes: asBytes, text: t, score: sc.score + (t != null && printableRatio(asBytes) > 0.9 ? 20 : 0), labels: sc.labels });
                }
              }
            }
            continue;
          }
          const digits = [];
          for (const cp of seq) if (map.has(cp)) digits.push(map.get(cp));
          tryDigits(digits, base, { alphabet: perm.map(hexcp), separator: null });
        }
      }
    }
  }
  results.sort((a, b) => b.score - a.score);
  return { symbolsFound: present.map((cp) => ({ codePoint: hexcp(cp), count: counts.get(cp) })), total: seq.length, results: opts.top ? results.slice(0, opts.top) : results, special };
}

function hexcp(cp) { return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'); }

// ---------------------------------------------------------------------------
// Trailing-whitespace 3-bit runs (start tab, 0..7 spaces separated by tabs)
// ---------------------------------------------------------------------------

export function snowBits(text) {
  const bits = [];
  let started = false;
  const warnings = [];
  for (const rawLine of String(text).split('\n')) {
    let line = rawLine;
    const cr = line.indexOf('\r'); if (cr >= 0) line = line.slice(0, cr);
    let last = -1;
    for (let i = 0; i < line.length; i++) { const c = line[i]; if (c !== ' ' && c !== '\t') last = -1; else if (last < 0) last = i; }
    if (last < 0) continue;
    let ws = line.slice(last);
    if (!started && ws[0] === ' ') continue;
    if (!started && ws[0] === '\t') { started = true; ws = ws.slice(1); if (!ws.length) continue; }
    let spc = 0;
    const flush = () => { if (spc > 7) { warnings.push(`illegal run of ${spc} spaces`); spc &= 7; } bits.push(spc & 1, (spc >> 1) & 1, (spc >> 2) & 1); spc = 0; };
    for (const c of ws) { if (c === ' ') spc++; else { flush(); } }
    if (spc > 0) flush();
  }
  return { bits, started, warnings };
}

export function snowDecode(text, { password = null, compressed = 'auto' } = {}) {
  const { bits, started, warnings } = snowBits(text);
  if (!started) return { error: 'no start tab found in trailing whitespace (no data in this format)' };
  const modes = compressed === 'auto' ? [false, true] : [!!compressed];
  const out = [];
  for (const c of modes) {
    const r = decodeBitStream(bits, { password, compressed: c });
    const t = utf8Strict(r.bytes);
    out.push({ compressed: c, bytes: r.bytes, text: t, residualBits: r.residualBits, error: r.error, score: (t != null ? 30 : 0) + Math.round(printableRatio(r.bytes) * 50) - (r.error ? 40 : 0) - (r.residualBits > 7 ? 10 : 0) });
  }
  out.sort((a, b) => b.score - a.score);
  return { bits: bits.length, warnings, candidates: out };
}

// ---------------------------------------------------------------------------
// Bacon cipher in text carriers
// ---------------------------------------------------------------------------

const BACON26 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const BACON24 = 'ABCDEFGHIKLMNOPQRSTUWXYZ'; // I=J, U=V

/** Classify each letter of the carrier into A/B by the chosen attribute. */
export function baconClasses(text, carrier = 'case') {
  const s = String(text);
  const cls = [];
  if (carrier === 'case') { for (const ch of s) if (/\p{L}/u.test(ch)) cls.push(ch === ch.toUpperCase() && ch !== ch.toLowerCase() ? 1 : 0); return cls; }
  if (carrier === 'markdown' || carrier === 'html') {
    // letters inside **..**/__..__/<b>/<strong> or *..*/_.._/<i>/<em> are B
    const re = carrier === 'markdown' ? /(\*\*|__)(.+?)\1|(\*|_)(.+?)\3|([^*_]+)/gs : /<(b|strong|i|em|u)\b[^>]*>(.*?)<\/\1>|([^<]+)|<[^>]*>/gis;
    let m;
    while ((m = re.exec(s))) {
      const styled = carrier === 'markdown' ? (m[2] || m[4]) : m[2];
      const plain = carrier === 'markdown' ? m[5] : m[3];
      if (styled) for (const ch of styled.replace(/<[^>]*>/g, '')) { if (/\p{L}/u.test(ch)) cls.push(1); }
      if (plain) for (const ch of plain) { if (/\p{L}/u.test(ch)) cls.push(0); }
    }
    return cls;
  }
  if (carrier === 'unicode-styles') {
    // Mathematical alphanumeric (bold/italic/script...) letters = B, plain letters = A
    for (const ch of s) { const cp = ch.codePointAt(0); if (cp >= 0x1d400 && cp <= 0x1d6a3) cls.push(1); else if (/\p{L}/u.test(ch)) cls.push(0); }
    return cls;
  }
  if (carrier === 'ab') { for (const ch of s.toUpperCase()) { if (ch === 'A' || ch === '0') cls.push(0); else if (ch === 'B' || ch === '1') cls.push(1); } return cls; }
  throw new Error(`unknown carrier "${carrier}" (case, markdown, html, unicode-styles, ab)`);
}

export function baconDecodeClasses(cls, variant = 26, invert = false) {
  const alpha = variant === 24 ? BACON24 : BACON26;
  let out = '';
  for (let i = 0; i + 5 <= cls.length; i += 5) {
    let v = 0; for (let k = 0; k < 5; k++) v = v * 2 + (invert ? 1 - cls[i + k] : cls[i + k]);
    out += v < alpha.length ? alpha[v] : '?';
  }
  return out;
}

export function baconSweep(text, carriers = ['case', 'markdown', 'html', 'unicode-styles', 'ab']) {
  const res = [];
  for (const c of carriers) {
    let cls;
    try { cls = baconClasses(text, c); } catch { continue; }
    if (cls.length < 5 || cls.every((x) => x === cls[0])) continue;
    for (const variant of [26, 24]) for (const inv of [false, true]) {
      const t = baconDecodeClasses(cls, variant, inv);
      const q = (t.match(/\?/g) || []).length;
      const seg = segmentCoverage(t.replace(/\?/g, ''));
      res.push({ carrier: c, variant, mapping: inv ? 'A=marked, B=plain' : 'A=plain, B=marked', letters: cls.length, leftover: cls.length % 5, text: t, words: seg.words, score: Math.round(seg.coverage * 100) - q * 10 + (t.length >= 6 ? 0 : -20) });
    }
  }
  res.sort((a, b) => b.score - a.score);
  return res;
}

// ---------------------------------------------------------------------------
// Acrostic / telestich / null-cipher sweeps
// ---------------------------------------------------------------------------

function units(text, unit) {
  const s = String(text);
  if (unit === 'line') return s.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  if (unit === 'sentence') return s.split(/(?<=[.!?])\s+/).map((x) => x.trim()).filter(Boolean);
  if (unit === 'paragraph') return s.split(/\r?\n\s*\r?\n/).map((x) => x.trim()).filter(Boolean);
  return s.split(/[^\p{L}\p{N}']+/u).filter(Boolean); // word
}

function letterAt(u, pos) {
  const letters = Array.from(u).filter((c) => /[\p{L}\p{N}]/u.test(c));
  if (!letters.length) return '';
  if (pos === 'first') return letters[0];
  if (pos === 'last') return letters[letters.length - 1];
  const n = +pos;
  return n >= 1 && n <= letters.length ? letters[n - 1] : '';
}

/** Sweep: unit (word/line/sentence/paragraph) x position (first/last/2..maxN) x skip (every k-th unit, offset). */
function ordinal(n) { const s = ['th', 'st', 'nd', 'rd'], v = n % 100; return n + (s[(v - 20) % 10] || s[v] || s[0]); }

/** Score by dictionary coverage (forward or reversed) and flag words; classic placements get a priority bonus. */
function scoreAcrostic(c) {
  const fw = segmentCoverage(c.text), rv = c.reversed ? segmentCoverage(c.reversed) : { coverage: 0, words: [] };
  const useRev = rv.coverage > fw.coverage + 0.15;
  const seg = useRev ? rv : fw;
  const flagWord = /flag|ctf|key|secret|hidden|password/i.test(useRev ? c.reversed : c.text) ? 15 : 0;
  const classic = c.step === 1 && ((c.unit === 'line' && (c.position === 'first letter' || c.position === 'last letter')) || (c.unit === 'word' && c.position === 'first letter') || (c.unit === 'sentence' && c.position === 'first letter')) ? 10 : 0;
  const lenOk = c.text.length >= 5 ? 0 : -25;
  c.score = Math.round(seg.coverage * 100) + flagWord + classic + lenOk;
  c.words = seg.words; c.readReversed = useRev;
  return c;
}

export function acrosticSweep(text, opts = {}) {
  const maxN = opts.maxN === undefined || opts.maxN === null || Number.isNaN(opts.maxN) ? 4 : opts.maxN;
  if (maxN < 1) throw new Error(`Max letter position must be at least 1 (got ${maxN})`);
  const out = [];
  for (const unit of ['word', 'line', 'sentence', 'paragraph']) {
    const us = units(text, unit);
    if (us.length < 3) continue;
    const positions = ['first', 'last', ...Array.from({ length: maxN - 1 }, (_, i) => String(i + 2))];
    for (const pos of positions) for (let step = 1; step <= (unit === 'word' ? 4 : 2); step++) for (let off = 0; off < step; off++) {
      let s = '';
      for (let i = off; i < us.length; i += step) s += letterAt(us[i], pos);
      if (s.length < 3) continue;
      const name = { first: 'first letter', last: 'last letter' }[pos] || `letter ${pos}`;
      out.push(scoreAcrostic({ unit, position: name, step, offset: off, text: s, reversed: Array.from(s).reverse().join('') }));
    }
  }
  // every n-th character
  const chars = Array.from(String(text)).filter((c) => /[\p{L}]/u.test(c));
  for (let n = 2; n <= Math.min(12, chars.length >> 1); n++) for (let off = 0; off < n; off++) {
    let s = ''; for (let i = off; i < chars.length; i += n) s += chars[i];
    out.push(scoreAcrostic({ unit: 'letter', position: `every ${ordinal(n)} letter`, step: n, offset: off, text: s }));
  }
  out.sort((a, b) => b.score - a.score);
  return out;
}

// ---------------------------------------------------------------------------
// Whitespace and line-ending bit channels
// ---------------------------------------------------------------------------

function bitsToBytes(bits, msbFirst = true) {
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) { let v = 0; for (let k = 0; k < 8; k++) { const b = bits[i * 8 + k]; v = msbFirst ? (v << 1) | b : v | (b << k); } out[i] = v; }
  return out;
}

/** Collect channels: trailing space/tab per char, trailing run parity, inter-word single/double space, space vs tab gaps, CRLF vs LF. */
export function whitespaceChannels(raw) {
  const s = String(raw);
  const chans = {};
  // trailing whitespace chars: space=0 tab=1
  const lines = s.split('\n');
  const tr = [];
  const trLen = [];
  for (const l of lines) { const m = /[ \t]+\r?$/.exec(l); if (m) { for (const c of m[0]) { if (c === ' ') tr.push(0); else if (c === '\t') tr.push(1); } trLen.push(m[0].replace('\r', '').length); } else trLen.push(0); }
  chans['trailing space=0 / tab=1'] = tr;
  chans['trailing present per line (1 = has trailing whitespace)'] = trLen.map((n) => (n ? 1 : 0));
  // inter-word gaps
  const gaps = [];
  const gapsTab = [];
  for (const l of lines) for (const m of l.replace(/\r$/, '').trimEnd().replace(/^\s+/, '').matchAll(/[ \t]+/g)) { gaps.push(m[0].length > 1 ? 1 : 0); gapsTab.push(m[0].includes('\t') ? 1 : 0); }
  chans['inter-word gap single=0 / double=1'] = gaps;
  if (gapsTab.some((x) => x)) chans['inter-word gap space=0 / tab=1'] = gapsTab;
  // line endings
  const le = [];
  for (let i = 0; i < s.length; i++) if (s[i] === '\n') le.push(i > 0 && s[i - 1] === '\r' ? 1 : 0);
  if (le.some((x) => x) && le.some((x) => !x)) chans['line ending LF=0 / CRLF=1'] = le;
  const res = [];
  for (const [name, bits] of Object.entries(chans)) {
    if (bits.length < 8 || !bits.some((x) => x)) continue;
    for (const msb of [true, false]) for (const inv of [false, true]) {
      const bb = inv ? bits.map((x) => 1 - x) : bits;
      const bytes = bitsToBytes(bb, msb);
      const sc = scoreBytes(bytes);
      res.push({ channel: name + (inv ? ' (inverted)' : ''), order: msb ? 'MSB first' : 'LSB first', bits: bits.length, bytes, text: utf8Strict(bytes), score: sc.score, labels: sc.labels });
    }
  }
  res.sort((a, b) => b.score - a.score);
  return res;
}

// ---------------------------------------------------------------------------
// Homoglyph bit channel
// ---------------------------------------------------------------------------

/** Lookalike -> ASCII skeleton (Cyrillic, Greek, fullwidth, Latin small capitals and other common confusables). */
export const HOMOGLYPHS = (() => {
  const m = new Map();
  const add = (s, a) => { for (let i = 0; i < s.length; i++) m.set(s[i], a[i]); };
  add('аеорсуххѕіјһԁԛԝ', 'aeopcyxxsijhdqw');
  add('АВЕКМНОРСТУХІЈЅԌԚԜ', 'ABEKMHOPCTYXIJSGQW');
  add('ΑΒΕΖΗΙΚΜΝΟΡΤΥΧοναρτικυ', 'ABEZHIKMNOPTYXovaptiku');
  add('ɑɡɩʟꞮᴀʙᴄᴅᴇɢʜɪᴊᴋᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ', 'agiLIABCDEGHIJKMNOPRSTUVWYZ');
  for (let c = 0x21; c < 0x7f; c++) m.set(String.fromCharCode(0xff00 + c - 0x20), String.fromCharCode(c));
  return m;
})();

/**
 * Decode bits from lookalike substitutions. mode 'eligible': only letters that have a lookalike (ASCII original = 0, lookalike = 1);
 * mode 'all': every letter (ASCII = 0, non-ASCII lookalike = 1).
 */
export const HOMOGLYPH_SETS = {
  all: null,
  'cyrillic-common': new Map(Object.entries({ '\u0430': 'a', '\u0441': 'c', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0445': 'x', '\u0443': 'y', '\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E', '\u041d': 'H', '\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P', '\u0422': 'T', '\u0425': 'X' })),
  greek: new Map(Object.entries({ '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X', '\u03bf': 'o', '\u03bd': 'v', '\u03b1': 'a' })),
};

/** Try every lookalike set and both position modes; best decoding first. */
export function homoglyphAuto(text) {
  const out = [];
  for (const set of Object.keys(HOMOGLYPH_SETS)) for (const mode of ['eligible', 'all']) {
    const r = homoglyphChannel(text, mode, set);
    for (const c of r.candidates) out.push({ set, mode, substitutions: r.substitutions.length, bits: r.bits, ...c });
  }
  out.sort((a, b) => b.score - a.score);
  return out;
}

export function homoglyphChannel(text, mode = 'eligible', set = 'all') {
  const table = HOMOGLYPH_SETS[set] || HOMOGLYPHS;
  const eligible = new Set(table.values());
  const bits = [];
  const positions = [];
  let i = 0;
  for (const ch of String(text)) {
    if (table.has(ch)) { bits.push(1); positions.push({ index: i, char: ch, cp: hexcp(ch.codePointAt(0)), lookalikeOf: table.get(ch) }); }
    else if (/[A-Za-z]/.test(ch) && (mode === 'all' || eligible.has(ch))) bits.push(0);
    i += ch.length;
  }
  const res = [];
  if (positions.length) {
    for (const msb of [true, false]) {
      const bytes = bitsToBytes(bits, msb);
      const sc = scoreBytes(bytes);
      res.push({ order: msb ? 'MSB first' : 'LSB first', bytes, text: utf8Strict(bytes), score: sc.score, labels: sc.labels });
    }
    res.sort((a, b) => b.score - a.score);
  }
  return { substitutions: positions, bits: bits.length, candidates: res };
}

// ---------------------------------------------------------------------------
// HTML / CSS hidden text finder
// ---------------------------------------------------------------------------

function cssProps(style) {
  const out = {};
  for (const decl of String(style || '').split(';')) { const i = decl.indexOf(':'); if (i > 0) out[decl.slice(0, i).trim().toLowerCase()] = decl.slice(i + 1).trim().toLowerCase(); }
  return out;
}

function normColor(c) {
  if (!c) return null;
  const t = c.replace(/\s+/g, '').replace(/!important$/, '');
  const named = { white: '#ffffff', black: '#000000', red: '#ff0000', transparent: 'transparent' };
  if (named[t]) return named[t];
  let m;
  if ((m = /^#([0-9a-f]{3})$/.exec(t))) return '#' + m[1].split('').map((x) => x + x).join('');
  if ((m = /^#([0-9a-f]{6})/.exec(t))) return '#' + m[1];
  if ((m = /^rgba?\((\d+),(\d+),(\d+)/.exec(t))) return '#' + [m[1], m[2], m[3]].map((x) => (+x).toString(16).padStart(2, '0')).join('');
  return t;
}

function hiddenReasons(props, attrs) {
  const r = [];
  if (props.display === 'none') r.push('display:none');
  if (props.visibility === 'hidden' || props.visibility === 'collapse') r.push('visibility:hidden');
  if (props['font-size'] && /^0(px|em|rem|pt|%)?$/.test(props['font-size'])) r.push('font-size:0');
  if (props.opacity && parseFloat(props.opacity) === 0) r.push('opacity:0');
  if ((props.width && /^0/.test(props.width)) || (props.height && /^0/.test(props.height))) if (/hidden/.test(props.overflow || '') || props.height === '0' || props.width === '0') r.push('zero size');
  if (props['text-indent'] && /^-\d{3,}/.test(props['text-indent'])) r.push('text-indent off-screen');
  if ((props.left && /^-\d{3,}/.test(props.left)) || (props.top && /^-\d{3,}/.test(props.top))) r.push('positioned off-screen');
  if (props.clip && /rect\(0/.test(props.clip)) r.push('clip rect(0)');
  if (props['clip-path'] && /inset\(50%|circle\(0/.test(props['clip-path'])) r.push('clip-path hides content');
  const fg = normColor(props.color), bg = normColor(props['background-color'] || props.background);
  if (fg && bg && fg === bg) r.push(`same colour text and background (${fg})`);
  if (fg === 'transparent') r.push('transparent text');
  if (attrs.hidden !== undefined) r.push('hidden attribute');
  if (attrs['aria-hidden'] === 'true') r.push('aria-hidden');
  return r;
}

function parseAttrs(s) {
  const attrs = {};
  const order = [];
  for (const m of s.matchAll(/([^\s=/>]+)(?:\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
    const k = m[1].toLowerCase();
    attrs[k] = m[3] ?? m[4] ?? m[5] ?? '';
    order.push(k);
  }
  return { attrs, order };
}

/** Find hidden-text candidates in HTML/CSS source. Returns { candidates:[{kind, reason, text, offset}], attributeOrders }. */
export function htmlHiddenText(html) {
  const s = String(html);
  const cands = [];
  // comments
  for (const m of s.matchAll(/<!--([\s\S]*?)-->/g)) cands.push({ kind: 'comment', reason: 'HTML comment', text: m[1].trim(), offset: m.index });
  // CSS rules that hide classes/ids
  const hiddenSelectors = [];
  for (const st of s.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) {
    for (const cm of st[1].matchAll(/\/\*([\s\S]*?)\*\//g)) cands.push({ kind: 'css-comment', reason: 'CSS comment', text: cm[1].trim(), offset: st.index });
    for (const rule of st[1].replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^}]*)\}/g)) {
      const props = cssProps(rule[2]);
      const why = hiddenReasons(props, {});
      if (props.content && /^["']/.test(props.content)) cands.push({ kind: 'css-content', reason: `generated content in ${rule[1].trim()}`, text: props.content, offset: st.index });
      if (why.length) for (const sel of rule[1].split(',')) hiddenSelectors.push({ sel: sel.trim(), why });
    }
  }
  const selMatch = (tag, attrs) => {
    const out = [];
    const classes = (attrs.class || '').split(/\s+/).filter(Boolean);
    for (const { sel, why } of hiddenSelectors) {
      const m = /^([a-z0-9]*)(#[\w-]+)?((?:\.[\w-]+)*)$/i.exec(sel);
      if (!m) continue;
      if (m[1] && m[1].toLowerCase() !== tag) continue;
      if (m[2] && attrs.id !== m[2].slice(1)) continue;
      if (m[3] && !m[3].split('.').filter(Boolean).every((c) => classes.includes(c))) continue;
      if (!m[1] && !m[2] && !m[3]) continue;
      out.push(...why.map((w) => `${w} via CSS rule "${sel}"`));
    }
    return out;
  };
  // elements: walk tags with a stack, attribute text of hidden subtrees
  const attributeOrders = new Map();
  const tagRe = /<(\/?)([a-zA-Z][\w:-]*)([^>]*?)(\/?)>/g;
  const stack = [];
  let last = 0;
  let m;
  const VOID = new Set(['br', 'img', 'input', 'meta', 'link', 'hr', 'area', 'base', 'col', 'embed', 'source', 'track', 'wbr', 'param']);
  const textSince = (from, to) => s.slice(from, to).replace(/<!--[\s\S]*?-->/g, '');
  while ((m = tagRe.exec(s))) {
    const txt = textSince(last, m.index);
    if (txt.trim() && stack.some((e) => e.reasons.length)) {
      const h = stack.filter((e) => e.reasons.length).pop();
      h.text += txt;
    }
    last = m.index + m[0].length;
    const closing = m[1] === '/';
    const tag = m[2].toLowerCase();
    if (closing) {
      for (let i = stack.length - 1; i >= 0; i--) if (stack[i].tag === tag) {
        const done = stack.splice(i);
        for (const e of done) if (e.reasons.length && e.text.trim()) cands.push({ kind: 'element', reason: `<${e.tag}> ${e.reasons.join(', ')}`, text: decodeEntities(e.text.replace(/\s+/g, ' ').trim()), offset: e.offset });
        break;
      }
      continue;
    }
    const { attrs, order } = parseAttrs(m[3]);
    const key = tag;
    if (!attributeOrders.has(key)) attributeOrders.set(key, new Map());
    const ok = order.join(' ');
    attributeOrders.get(key).set(ok, (attributeOrders.get(key).get(ok) || 0) + 1);
    const reasons = hiddenReasons(cssProps(attrs.style), attrs).concat(selMatch(tag, attrs));
    if (tag === 'input' && (attrs.type || '').toLowerCase() === 'hidden' && attrs.value) cands.push({ kind: 'hidden-input', reason: `<input type=hidden name="${attrs.name || ''}">`, text: attrs.value, offset: m.index });
    if (tag === 'meta' && attrs.content && !/charset|viewport/i.test(attrs.name || attrs['http-equiv'] || '')) cands.push({ kind: 'meta', reason: `<meta ${attrs.name ? 'name=' + attrs.name : attrs.property ? 'property=' + attrs.property : ''}>`, text: attrs.content, offset: m.index });
    for (const [k, v] of Object.entries(attrs)) {
      if (/^data-/.test(k) && v) cands.push({ kind: 'data-attribute', reason: `<${tag} ${k}>`, text: v, offset: m.index });
      if ((k === 'title' || k === 'alt') && v && reasons.length) cands.push({ kind: 'attribute', reason: `<${tag} ${k}> on hidden element`, text: v, offset: m.index });
    }
    if (tag === 'template' || tag === 'noscript') reasons.push(`<${tag}> content is not rendered`);
    if (!VOID.has(tag) && m[4] !== '/') stack.push({ tag, reasons, text: '', offset: m.index });
  }
  // invisible characters inside the HTML
  const inv = [...s].filter((c) => INV_SET.has(c.codePointAt(0))).length;
  if (inv) cands.push({ kind: 'invisible-characters', reason: `${inv} zero-width / invisible characters in the source (try the zero-width brute force)`, text: '', offset: -1 });
  // attribute-order variability (each tag with more than one ordering of the same attribute set)
  const orders = [];
  for (const [tag, mp] of attributeOrders) {
    const bySet = new Map();
    for (const [o, n] of mp) { const set = o.split(' ').sort().join(' '); if (!bySet.has(set)) bySet.set(set, []); bySet.get(set).push({ order: o, count: n }); }
    for (const [set, list] of bySet) if (list.length > 1 && set) orders.push({ tag, attributes: set, orderings: list });
  }
  return { candidates: cands, attributeOrders: orders };
}

function decodeEntities(t) {
  return t.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d))
    .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}
