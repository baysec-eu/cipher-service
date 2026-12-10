// Pure-JavaScript Brotli (RFC 7932) decompressor. Runs in the browser and in Node.
//
// Covers the whole format except the non-standard large-window extension:
// uncompressed / metadata / compressed meta-blocks, window sizes 10..24,
// simple and complex prefix codes, block switching for literals, insert&copy
// commands and distances, context modeling (LSB6, MSB6, UTF8, Signed), distance
// codes with NPOSTFIX / NDIRECT, the last-distance ring buffer and static
// dictionary references with all 121 word transforms.
//
// The whole output is kept in one growable buffer, which also serves as the
// sliding window (back-references never reach further than the window size).
//
// Usage: brotliDecompress(bytes, { maxOutput }) -> Uint8Array
// Throws Error('brotli: ...') on corrupt or truncated input, or when the output
// would exceed maxOutput (default 512 MiB).

import { getBrotliDictionary } from './brotliDict.js';

const DEFAULT_MAX_OUTPUT = 512 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Static tables (RFC 7932 sections 3.5, 5, 6, 7.1, 8, Appendix B)
// ---------------------------------------------------------------------------

// Order in which code length code lengths are stored (section 3.5).
const CODE_LENGTH_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
// Fixed variable-length code for code length code lengths, indexed by 4 peeked bits.
const CLC_LEN = [2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4];
const CLC_VAL = [0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5];

// Block count codes (section 6).
const BLOCK_LEN_BASE = [
  1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497,
  753, 1265, 2289, 4337, 8433, 16625,
];
const BLOCK_LEN_EXTRA = [
  2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24,
];

// Insert and copy length codes (section 5).
const INSERT_BASE = [
  0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114,
  6210, 22594,
];
const INSERT_EXTRA = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24];
const COPY_BASE = [
  2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094,
  2118,
];
const COPY_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24];
// Insert&copy symbol cell (sym >> 6) -> insert / copy code base.
const CELL_INSERT = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
const CELL_COPY = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];

// Pre-decoded insert&copy symbols: [insertBase, insertExtra, copyBase, copyExtra, implicitDist0].
const CMD_INS_BASE = new Int32Array(704);
const CMD_INS_EXTRA = new Uint8Array(704);
const CMD_COPY_BASE = new Int32Array(704);
const CMD_COPY_EXTRA = new Uint8Array(704);
for (let s = 0; s < 704; s++) {
  const cell = s >> 6;
  const ic = CELL_INSERT[cell] + ((s >> 3) & 7);
  const cc = CELL_COPY[cell] + (s & 7);
  CMD_INS_BASE[s] = INSERT_BASE[ic];
  CMD_INS_EXTRA[s] = INSERT_EXTRA[ic];
  CMD_COPY_BASE[s] = COPY_BASE[cc];
  CMD_COPY_EXTRA[s] = COPY_EXTRA[cc];
}

// Literal context lookup (section 7.1). For context mode m the context id is
// CTX_LUT[m*512 + p1] | CTX_LUT[m*512 + 256 + p2].
const CTX_LUT = (() => {
  const t = new Uint8Array(2048);
  // UTF8 tables Lut0 / Lut1
  const lut0 = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
  ];
  const lut1 = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
  ];
  for (let i = 0; i < 256; i++) {
    // mode 0: LSB6
    t[i] = i & 0x3f;
    t[256 + i] = 0;
    // mode 1: MSB6
    t[512 + i] = i >> 2;
    t[768 + i] = 0;
    // mode 2: UTF8
    t[1024 + i] = i < 128 ? lut0[i] : i < 192 ? (i & 1) : 2 + (i & 1);
    t[1280 + i] = i < 128 ? lut1[i] : i < 224 ? 0 : 2;
    // mode 3: Signed
    const l2 = i === 0 ? 0 : i < 16 ? 1 : i < 64 ? 2 : i < 128 ? 3 : i < 192 ? 4 : i < 240 ? 5 : i < 255 ? 6 : 7;
    t[1536 + i] = l2 << 3;
    t[1792 + i] = l2;
  }
  return t;
})();

// Static dictionary geometry (section 8): log2 of word count per length 0..24.
const NDBITS = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5];
const DOFFSET = new Int32Array(25);
for (let l = 4, o = 0; l < 25; l++) { DOFFSET[l] = o; o += l << NDBITS[l]; }

// Transform types (Appendix B): 0 identity, 1..9 omit last N, 10 uppercase
// first, 11 uppercase all, 12..20 omit first 1..9.
// [prefix, type, suffix]; strings hold byte values as char codes.
const TRANSFORMS_RAW = [
  ['', 0, ''], ['', 0, ' '], [' ', 0, ' '], ['', 12, ''], ['', 10, ' '], ['', 0, ' the '],
  [' ', 0, ''], ['s ', 0, ' '], ['', 0, ' of '], ['', 10, ''], ['', 0, ' and '], ['', 13, ''],
  ['', 1, ''], [', ', 0, ' '], ['', 0, ', '], [' ', 10, ' '], ['', 0, ' in '], ['', 0, ' to '],
  ['e ', 0, ' '], ['', 0, '"'], ['', 0, '.'], ['', 0, '">'], ['', 0, '\n'], ['', 3, ''],
  ['', 0, ']'], ['', 0, ' for '], ['', 14, ''], ['', 2, ''], ['', 0, ' a '], ['', 0, ' that '],
  [' ', 10, ''], ['', 0, '. '], ['.', 0, ''], [' ', 0, ', '], ['', 15, ''], ['', 0, ' with '],
  ['', 0, '\''], ['', 0, ' from '], ['', 0, ' by '], ['', 16, ''], ['', 17, ''],
  [' the ', 0, ''], ['', 4, ''], ['', 0, '. The '], ['', 11, ''], ['', 0, ' on '],
  ['', 0, ' as '], ['', 0, ' is '], ['', 7, ''], ['', 1, 'ing '], ['', 0, '\n\t'],
  ['', 0, ':'], [' ', 0, '. '], ['', 0, 'ed '], ['', 20, ''], ['', 18, ''], ['', 6, ''],
  ['', 0, '('], ['', 10, ', '], ['', 8, ''], ['', 0, ' at '], ['', 0, 'ly '],
  [' the ', 0, ' of '], ['', 5, ''], ['', 9, ''], [' ', 10, ', '], ['', 10, '"'],
  ['.', 0, '('], ['', 11, ' '], ['', 10, '">'], ['', 0, '="'], [' ', 0, '.'], ['.com/', 0, ''],
  [' the ', 0, ' of the '], ['', 10, '\''], ['', 0, '. This '], ['', 0, ','], ['.', 0, ' '],
  ['', 10, '('], ['', 10, '.'], ['', 0, ' not '], [' ', 0, '="'], ['', 0, 'er '],
  [' ', 11, ' '], ['', 0, 'al '], [' ', 11, ''], ['', 0, '=\''], ['', 11, '"'], ['', 10, '. '],
  [' ', 0, '('], ['', 0, 'ful '], [' ', 10, '. '], ['', 0, 'ive '], ['', 0, 'less '],
  ['', 11, '\''], ['', 0, 'est '], [' ', 10, '.'], ['', 11, '">'], [' ', 0, '=\''],
  ['', 10, ','], ['', 0, 'ize '], ['', 11, '.'], ['\xc2\xa0', 0, ''], [' ', 0, ','],
  ['', 10, '="'], ['', 11, '="'], ['', 0, 'ous '], ['', 11, ', '], ['', 10, '=\''],
  [' ', 10, ','], [' ', 11, '="'], [' ', 11, ', '], ['', 11, ','], ['', 11, '('],
  ['', 11, '. '], [' ', 11, '.'], ['', 11, '=\''], [' ', 11, '. '], [' ', 10, '="'],
  [' ', 11, '=\''], [' ', 10, '=\''],
];
const strBytes = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const TRANSFORMS = TRANSFORMS_RAW.map(([p, t, s]) => ({ prefix: strBytes(p), type: t, suffix: strBytes(s) }));
const NUM_TRANSFORMS = TRANSFORMS.length; // 121

/**
 * Applies transform `tid` to dictionary word dict[off .. off+len) and writes the
 * result into out at op. Returns the number of bytes written.
 * Mirrors the reference TransformDictionaryWord (including UTF-8 aware uppercasing).
 */
function transformWord(out, op, dict, off, len, tid) {
  const tr = TRANSFORMS[tid];
  const start = op;
  const pre = tr.prefix;
  for (let i = 0; i < pre.length; i++) out[op++] = pre[i];
  const t = tr.type;
  let n = len;
  if (t >= 1 && t <= 9) n -= t;
  else if (t >= 12 && t <= 20) { const skip = t - 11; off += skip; n -= skip; }
  const wstart = op;
  for (let i = 0; i < n; i++) out[op++] = dict[off + i];
  if (t === 10 && n > 0) {
    toUpper(out, wstart, op);
  } else if (t === 11) {
    let i = wstart;
    let rem = n;
    while (rem > 0) {
      const step = toUpper(out, i, op);
      i += step;
      rem -= step;
    }
  }
  const suf = tr.suffix;
  for (let i = 0; i < suf.length; i++) out[op++] = suf[i];
  return op - start;
}

// Reference ToUpperCase: flips case of one (possibly multi-byte) character.
// Bytes past `end` belong to the suffix area and are rewritten afterwards, so
// writes there are harmless; they are skipped to keep the buffer clean.
function toUpper(p, i, end) {
  const c = p[i];
  if (c < 0xc0) {
    if (c >= 97 && c <= 122) p[i] = c ^ 32;
    return 1;
  }
  if (c < 0xe0) {
    if (i + 1 < end) p[i + 1] ^= 32;
    return 2;
  }
  if (i + 2 < end) p[i + 2] ^= 5;
  return 3;
}

// ---------------------------------------------------------------------------
// Prefix code tables
// ---------------------------------------------------------------------------
// A table is an Int32Array with a 256-entry root indexed by the next 8 input bits.
// Leaf entry: (codeLength << 16) | symbol (always >= 0).
// Link entry (codes longer than 8 bits): -1 - (subTableOffset * 16 + subBits);
// the sub-table is indexed by the following subBits bits and holds leaf entries
// with the full code length.

const ROOT_BITS = 8;
const MAX_CODE_LEN = 15;

function fail(msg) {
  throw new Error('brotli: ' + msg);
}

/** Builds a decoding table from code lengths (0 = unused). Validates completeness. */
function buildTable(lengths, alphabetSize) {
  const count = new Int32Array(MAX_CODE_LEN + 1);
  let used = 0;
  let lastSym = 0;
  for (let s = 0; s < alphabetSize; s++) {
    const l = lengths[s];
    if (l) { count[l]++; used++; lastSym = s; }
  }
  if (used === 0) fail('empty prefix code');
  if (used === 1) {
    // A lone symbol is encoded with zero bits.
    const t = new Int32Array(256);
    t.fill(lastSym);
    return t;
  }
  let kraft = 0;
  let maxLen = 0;
  for (let l = 1; l <= MAX_CODE_LEN; l++) {
    kraft += count[l] << (MAX_CODE_LEN - l);
    if (count[l]) maxLen = l;
  }
  if (kraft !== 1 << MAX_CODE_LEN) fail('incomplete or oversubscribed prefix code');

  const next = new Int32Array(MAX_CODE_LEN + 2);
  let code = 0;
  for (let l = 1; l <= MAX_CODE_LEN; l++) {
    code = (code + count[l - 1]) << 1;
    next[l] = code;
  }
  // Canonical codes, bit-reversed for the LSB-first bit reader.
  const revs = new Int32Array(alphabetSize);
  for (let s = 0; s < alphabetSize; s++) {
    const l = lengths[s];
    if (!l) continue;
    let c = next[l]++;
    let r = 0;
    for (let i = 0; i < l; i++) { r = (r << 1) | (c & 1); c >>= 1; }
    revs[s] = r;
  }

  if (maxLen <= ROOT_BITS) {
    const t = new Int32Array(256);
    for (let s = 0; s < alphabetSize; s++) {
      const l = lengths[s];
      if (!l) continue;
      const e = (l << 16) | s;
      for (let r = revs[s]; r < 256; r += 1 << l) t[r] = e;
    }
    return t;
  }

  const subBits = new Int32Array(256);
  for (let s = 0; s < alphabetSize; s++) {
    const l = lengths[s];
    if (l > ROOT_BITS) {
      const p = revs[s] & 255;
      if (l - ROOT_BITS > subBits[p]) subBits[p] = l - ROOT_BITS;
    }
  }
  const subOff = new Int32Array(256);
  let size = 256;
  for (let p = 0; p < 256; p++) {
    if (subBits[p]) { subOff[p] = size; size += 1 << subBits[p]; }
  }
  const t = new Int32Array(size);
  for (let p = 0; p < 256; p++) {
    if (subBits[p]) t[p] = -1 - (subOff[p] * 16 + subBits[p]);
  }
  for (let s = 0; s < alphabetSize; s++) {
    const l = lengths[s];
    if (!l) continue;
    const e = (l << 16) | s;
    const r0 = revs[s];
    if (l <= ROOT_BITS) {
      for (let r = r0; r < 256; r += 1 << l) t[r] = e;
    } else {
      const p = r0 & 255;
      const sb = subBits[p];
      const base = subOff[p];
      const sl = l - ROOT_BITS;
      for (let r = r0 >>> ROOT_BITS; r < 1 << sb; r += 1 << sl) t[base + r] = e;
    }
  }
  return t;
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

/**
 * Decompresses a complete Brotli stream.
 * @param {Uint8Array} bytes
 * @param {{maxOutput?: number}} [opts]
 * @returns {Uint8Array}
 */
export function brotliDecompress(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) {
    if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
    else if (ArrayBuffer.isView(bytes)) bytes = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    else throw new TypeError('brotliDecompress: expected a Uint8Array');
  }
  const maxOutput = opts && opts.maxOutput != null ? Math.max(0, Math.floor(opts.maxOutput)) : DEFAULT_MAX_OUTPUT;
  const src = bytes;
  const srcLen = src.length;
  if (srcLen === 0) fail('empty input');

  // ---- bit reader (LSB first, up to 32 buffered bits) ----
  let buf = 0;
  let cnt = 0;
  let pos = 0;

  function fill() {
    while (cnt <= 24) {
      buf |= (pos < srcLen ? src[pos] : 0) << cnt;
      pos++;
      cnt += 8;
    }
    // Zero padding past the end is allowed into the buffer, but consuming it is not.
    if (pos > srcLen && pos * 8 - cnt > srcLen * 8) fail('truncated input');
  }
  function bits(n) {
    if (cnt < n) fill();
    const v = buf & ((1 << n) - 1);
    buf >>>= n;
    cnt -= n;
    return v;
  }
  function sym(t) {
    if (cnt < 15) fill();
    let e = t[buf & 255];
    if (e < 0) {
      const x = -1 - e;
      e = t[(x >> 4) + ((buf >>> 8) & ((1 << (x & 15)) - 1))];
    }
    const l = e >>> 16;
    buf >>>= l;
    cnt -= l;
    return e & 0xffff;
  }
  function alignToByte() {
    const r = cnt & 7;
    if (r) {
      if (bits(r) !== 0) fail('non-zero padding bits');
    }
  }
  // After alignToByte(): hand back buffered whole bytes so pos is the next byte.
  function unbuffer() {
    pos -= cnt >> 3;
    buf = 0;
    cnt = 0;
    if (pos > srcLen) fail('truncated input');
  }
  function varLenUint8() {
    if (!bits(1)) return 0;
    const n = bits(3);
    if (n === 0) return 1;
    return (1 << n) + bits(n);
  }

  // ---- output ----
  let out = new Uint8Array(Math.min(maxOutput + 64, Math.max(1 << 16, srcLen * 4)));
  let op = 0;
  function reserve(n) {
    const need = op + n;
    if (need <= out.length) return;
    let cap = out.length * 2;
    if (cap < need) cap = need;
    if (cap > maxOutput + 64) cap = maxOutput + 64;
    const nb = new Uint8Array(cap);
    nb.set(out.subarray(0, op));
    out = nb;
  }

  // ---- prefix code reading (section 3) ----
  function readPrefixCode(alphabetSize) {
    const lengths = new Uint8Array(alphabetSize);
    const hskip = bits(2);
    if (hskip === 1) {
      // Simple prefix code
      let abits = 0;
      while ((1 << abits) < alphabetSize) abits++;
      const nsym = bits(2) + 1;
      const syms = [];
      for (let i = 0; i < nsym; i++) {
        const s = bits(abits);
        if (s >= alphabetSize) fail('simple prefix code symbol out of range');
        for (let j = 0; j < i; j++) if (syms[j] === s) fail('duplicate symbol in simple prefix code');
        syms.push(s);
      }
      if (nsym === 1) {
        const t = new Int32Array(256);
        t.fill(syms[0]);
        return t;
      }
      if (nsym === 2) { lengths[syms[0]] = 1; lengths[syms[1]] = 1; }
      else if (nsym === 3) { lengths[syms[0]] = 1; lengths[syms[1]] = 2; lengths[syms[2]] = 2; }
      else if (bits(1) === 0) { for (let i = 0; i < 4; i++) lengths[syms[i]] = 2; }
      else { lengths[syms[0]] = 1; lengths[syms[1]] = 2; lengths[syms[2]] = 3; lengths[syms[3]] = 3; }
      return buildTable(lengths, alphabetSize);
    }

    // Complex prefix code: code length code lengths first.
    const clcl = new Uint8Array(18);
    let space = 32;
    let numCodes = 0;
    for (let i = hskip; i < 18; i++) {
      if (cnt < 4) fill();
      const p = buf & 15;
      const v = CLC_VAL[p];
      buf >>>= CLC_LEN[p];
      cnt -= CLC_LEN[p];
      clcl[CODE_LENGTH_ORDER[i]] = v;
      if (v !== 0) {
        space -= 32 >> v;
        numCodes++;
        if (space <= 0) break;
      }
    }
    if (!(numCodes === 1 || space === 0)) fail('invalid code length code');
    const clTable = buildTable(clcl, 18);

    let s = 0;
    let prevLen = 8;
    let repeat = 0;
    let repeatLen = 0;
    space = 32768;
    while (s < alphabetSize && space > 0) {
      const c = sym(clTable);
      if (c < 16) {
        repeat = 0;
        lengths[s++] = c;
        if (c !== 0) {
          prevLen = c;
          space -= 32768 >> c;
        }
      } else {
        const extra = c === 16 ? 2 : 3;
        const newLen = c === 16 ? prevLen : 0;
        if (repeatLen !== newLen) { repeat = 0; repeatLen = newLen; }
        const old = repeat;
        if (repeat > 0) { repeat -= 2; repeat <<= extra; }
        repeat += bits(extra) + 3;
        const delta = repeat - old;
        if (s + delta > alphabetSize) fail('code length repeat overflows alphabet');
        for (let k = 0; k < delta; k++) lengths[s++] = repeatLen;
        if (repeatLen !== 0) space -= delta << (15 - repeatLen);
      }
    }
    if (space !== 0) fail('invalid prefix code lengths');
    return buildTable(lengths, alphabetSize);
  }

  function readBlockLength(t) {
    const c = sym(t);
    return BLOCK_LEN_BASE[c] + bits(BLOCK_LEN_EXTRA[c]);
  }

  // Context map (section 7.3)
  function readContextMap(size, ntrees) {
    const map = new Uint8Array(size);
    if (ntrees < 2) return map;
    let rleMax = 0;
    if (bits(1)) rleMax = bits(4) + 1;
    const t = readPrefixCode(ntrees + rleMax);
    let i = 0;
    while (i < size) {
      const c = sym(t);
      if (c === 0) {
        map[i++] = 0;
      } else if (c <= rleMax) {
        let reps = (1 << c) + bits(c);
        if (i + reps > size) fail('context map run overflows');
        while (reps--) map[i++] = 0;
      } else {
        map[i++] = c - rleMax;
      }
    }
    if (bits(1)) {
      // Inverse move-to-front
      const mtf = new Uint8Array(256);
      for (let k = 0; k < 256; k++) mtf[k] = k;
      for (let k = 0; k < size; k++) {
        const idx = map[k];
        const v = mtf[idx];
        map[k] = v;
        if (idx) {
          mtf.copyWithin(1, 0, idx);
          mtf[0] = v;
        }
      }
    }
    return map;
  }

  // ---- stream header: window size ----
  let wbits;
  if (bits(1) === 0) {
    wbits = 16;
  } else {
    const n = bits(3);
    if (n !== 0) {
      wbits = 17 + n;
    } else {
      const m = bits(3);
      if (m === 1) fail('large-window streams are not supported');
      wbits = m === 0 ? 17 : 8 + m;
    }
  }
  const maxBackward = (1 << wbits) - 16;

  // Persistent state across meta-blocks
  const distRb = [16, 15, 11, 4]; // distRb[distIdx & 3] is the last distance
  let distIdx = 3;
  let dict = null;

  let last = false;
  while (!last) {
    // ---- meta-block header (section 9.2) ----
    last = bits(1) === 1;
    if (last && bits(1) === 1) break; // ISLASTEMPTY
    const mnib = bits(2);
    if (mnib === 3) {
      // Metadata block
      if (last) fail('metadata block marked as last');
      if (bits(1) !== 0) fail('reserved bit set');
      const skipBytes = bits(2);
      let skipLen = 0;
      for (let i = 0; i < skipBytes; i++) {
        const b = bits(8);
        if (i + 1 === skipBytes && skipBytes > 1 && b === 0) fail('exuberant metadata length');
        skipLen |= b << (8 * i);
      }
      if (skipBytes) skipLen += 1;
      alignToByte();
      unbuffer();
      if (pos + skipLen > srcLen) fail('truncated input');
      pos += skipLen;
      continue;
    }
    const nibbles = mnib + 4;
    let mlen = 0;
    for (let i = 0; i < nibbles; i++) {
      const nb = bits(4);
      if (i + 1 === nibbles && nibbles > 4 && nb === 0) fail('exuberant meta-block length nibble');
      mlen |= nb << (4 * i);
    }
    mlen += 1;
    if (op + mlen > maxOutput) fail(`output exceeds maxOutput (${maxOutput} bytes)`);

    if (!last && bits(1) === 1) {
      // Uncompressed meta-block
      alignToByte();
      unbuffer();
      if (pos + mlen > srcLen) fail('truncated input');
      reserve(mlen);
      out.set(src.subarray(pos, pos + mlen), op);
      op += mlen;
      pos += mlen;
      continue;
    }

    reserve(mlen + 64);

    // ---- compressed meta-block header ----
    const nbltypes = [1, 1, 1];
    const typeTrees = [null, null, null];
    const lenTrees = [null, null, null];
    const blen = [1 << 28, 1 << 28, 1 << 28];
    for (let c = 0; c < 3; c++) {
      nbltypes[c] = varLenUint8() + 1;
      if (nbltypes[c] >= 2) {
        typeTrees[c] = readPrefixCode(nbltypes[c] + 2);
        lenTrees[c] = readPrefixCode(26);
        blen[c] = readBlockLength(lenTrees[c]);
      }
    }
    const npostfix = bits(2);
    const ndirect = bits(4) << npostfix;
    const postfixMask = (1 << npostfix) - 1;
    const cmodes = new Uint8Array(nbltypes[0]);
    for (let i = 0; i < nbltypes[0]; i++) cmodes[i] = bits(2);
    const ntreesL = varLenUint8() + 1;
    const litMap = readContextMap(64 * nbltypes[0], ntreesL);
    const ntreesD = varLenUint8() + 1;
    const distMap = readContextMap(4 * nbltypes[2], ntreesD);
    const litTrees = new Array(ntreesL);
    for (let i = 0; i < ntreesL; i++) litTrees[i] = readPrefixCode(256);
    const cmdTrees = new Array(nbltypes[1]);
    for (let i = 0; i < nbltypes[1]; i++) cmdTrees[i] = readPrefixCode(704);
    const distAlphabet = 16 + ndirect + (48 << npostfix);
    const distTrees = new Array(ntreesD);
    for (let i = 0; i < ntreesD; i++) distTrees[i] = readPrefixCode(distAlphabet);

    // Block type state per category: [last, secondLast]
    const btLast = [0, 0, 0];
    const btPrev = [1, 1, 1];
    function nextBlockType(c) {
      const code = sym(typeTrees[c]);
      let t;
      if (code === 0) t = btPrev[c];
      else if (code === 1) t = btLast[c] + 1;
      else t = code - 2;
      if (t >= nbltypes[c]) t -= nbltypes[c];
      btPrev[c] = btLast[c];
      btLast[c] = t;
      blen[c] = readBlockLength(lenTrees[c]);
      return t;
    }

    let litType = 0;
    let litCtxBase = 0;
    let ctxOff = cmodes[0] * 512;
    let cmdTree = cmdTrees[0];
    let distCtxBase = 0;
    let blenL = blen[0];
    let blenI = blen[1];
    let blenD = blen[2];

    let remaining = mlen;
    let p1 = op > 0 ? out[op - 1] : 0;
    let p2 = op > 1 ? out[op - 2] : 0;

    while (remaining > 0) {
      if (blenI === 0) {
        cmdTree = cmdTrees[nextBlockType(1)];
        blenI = blen[1];
      }
      blenI--;
      const cmd = sym(cmdTree);
      const insertLen = CMD_INS_BASE[cmd] + (CMD_INS_EXTRA[cmd] ? bits(CMD_INS_EXTRA[cmd]) : 0);
      const copyLen = CMD_COPY_BASE[cmd] + (CMD_COPY_EXTRA[cmd] ? bits(CMD_COPY_EXTRA[cmd]) : 0);

      if (insertLen > remaining) fail('insert length exceeds meta-block length');
      for (let k = 0; k < insertLen; k++) {
        if (blenL === 0) {
          litType = nextBlockType(0);
          litCtxBase = litType * 64;
          ctxOff = cmodes[litType] * 512;
          blenL = blen[0];
        }
        blenL--;
        const ctx = CTX_LUT[ctxOff + p1] | CTX_LUT[ctxOff + 256 + p2];
        const b = sym(litTrees[litMap[litCtxBase + ctx]]);
        out[op++] = b;
        p2 = p1;
        p1 = b;
      }
      remaining -= insertLen;
      if (remaining === 0) break;

      // ---- distance ----
      let distance;
      let dcode;
      if (cmd < 128) {
        dcode = 0;
        distance = distRb[distIdx & 3];
      } else {
        if (blenD === 0) {
          distCtxBase = nextBlockType(2) * 4;
          blenD = blen[2];
        }
        blenD--;
        const dctx = copyLen > 4 ? 3 : copyLen - 2;
        dcode = sym(distTrees[distMap[distCtxBase + dctx]]);
        if (dcode < 16) {
          if (dcode < 4) {
            distance = distRb[(distIdx - dcode) & 3];
          } else {
            const base = distRb[(distIdx - (dcode < 10 ? 0 : 1)) & 3];
            const k = (dcode - 4) % 6; // 0:-1 1:+1 2:-2 3:+2 4:-3 5:+3
            const delta = (k >> 1) + 1;
            distance = k & 1 ? base + delta : base - delta;
            if (distance <= 0) fail('invalid distance');
          }
        } else if (dcode < 16 + ndirect) {
          distance = dcode - 15;
        } else {
          const x = dcode - ndirect - 16;
          const ndistbits = 1 + (x >> (npostfix + 1));
          const hcode = x >> npostfix;
          const lcode = x & postfixMask;
          const offset = ((2 + (hcode & 1)) << ndistbits) - 4;
          distance = ((offset + bits(ndistbits)) << npostfix) + lcode + ndirect + 1;
        }
      }

      const maxDistance = op < maxBackward ? op : maxBackward;
      if (distance <= maxDistance) {
        if (dcode !== 0) distRb[++distIdx & 3] = distance;
        if (copyLen > remaining) fail('copy length exceeds meta-block length');
        let from = op - distance;
        if (distance >= copyLen) {
          out.copyWithin(op, from, from + copyLen);
          op += copyLen;
        } else {
          for (let k = 0; k < copyLen; k++) out[op++] = out[from++];
        }
        remaining -= copyLen;
      } else {
        // Static dictionary reference (section 8)
        if (copyLen < 4 || copyLen > 24) fail('invalid dictionary word length');
        const wordId = distance - maxDistance - 1;
        const nb = NDBITS[copyLen];
        const idx = wordId & ((1 << nb) - 1);
        const tid = wordId >>> nb;
        if (tid >= NUM_TRANSFORMS) fail('invalid dictionary transform');
        if (!dict) dict = getBrotliDictionary();
        const n = transformWord(out, op, dict, DOFFSET[copyLen] + idx * copyLen, copyLen, tid);
        if (n > remaining) fail('dictionary word exceeds meta-block length');
        op += n;
        remaining -= n;
      }
      p1 = op > 0 ? out[op - 1] : 0;
      p2 = op > 1 ? out[op - 2] : 0;
    }
  }

  // Trailing bits of the final byte must be zero; bytes after the stream are ignored.
  alignToByte();
  if (pos * 8 - cnt > srcLen * 8) fail('truncated input');
  return op === out.length ? out : out.slice(0, op);
}

export default brotliDecompress;
