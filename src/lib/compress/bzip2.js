// bzip2: decoder (multi-stream, randomised blocks, block and stream CRC checks)
// and encoder (RLE1, BWT by prefix doubling, MTF/RLE2, multi-table Huffman).
// Pure JS, browser and Node.

import { OutBuf, fail, hexOff, DEFAULT_LIMIT } from './common.js';

// bzip2 uses the non-reflected CRC-32 (polynomial 0x04C11DB7).
const BZ_CRC = new Int32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i << 24;
  for (let k = 0; k < 8; k++) c = c & 0x80000000 ? (c << 1) ^ 0x04C11DB7 : c << 1;
  BZ_CRC[i] = c;
}
function bzCrc(d, s, e, crc = 0xFFFFFFFF) {
  let c = crc;
  for (let i = s; i < e; i++) c = (c << 8) ^ BZ_CRC[((c >>> 24) ^ d[i]) & 0xff];
  return c;
}

// Randomisation table used by obsolete (0.9.0) randomised blocks.
const R_NUMS = new Uint16Array([
  619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
  278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
  684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
  882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
  911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
  184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
  970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
  680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
  737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
  249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268, 926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
  946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
  457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
  497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
  150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
  745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
  780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
]);

const BLOCK_MAGIC_HI = 0x314159, BLOCK_MAGIC_LO = 0x265359;
const EOS_MAGIC_HI = 0x177245, EOS_MAGIC_LO = 0x385090;
const hex32 = (v) => (v >>> 0).toString(16).padStart(8, '0');

class BitReader {
  constructor(inp, pos) {
    this.inp = inp;
    this.len = inp.length;
    this.pos = pos;
    this.buf = 0;
    this.cnt = 0;
  }

  bitPos() { return this.pos * 8 - this.cnt; }

  where() {
    const bp = this.bitPos();
    return `offset ${hexOff(bp >>> 3)} bit ${bp & 7}`;
  }

  checkEnd() {
    if ((this.pos - this.len) * 8 > this.cnt) {
      fail(`truncated bzip2 data: stream ends at offset ${hexOff(this.len)} before the end-of-stream marker`, this.len);
    }
  }

  fill(n) {
    while (this.cnt < n) {
      this.buf = ((this.buf << 8) | (this.pos < this.len ? this.inp[this.pos] : 0)) >>> 0;
      this.pos++;
      this.cnt += 8;
    }
  }

  bits(n) {
    if (this.cnt < n) this.fill(n);
    this.cnt -= n;
    const v = (this.buf >>> this.cnt) & ((1 << n) - 1);
    if (this.pos > this.len) this.checkEnd();
    return v;
  }

  bit() { return this.bits(1); }

  alignByte() { this.cnt -= this.cnt & 7; }
}

function buildTable(lens, alphaSize, br, t) {
  let minLen = 32, maxLen = 0;
  for (let i = 0; i < alphaSize; i++) { if (lens[i] > maxLen) maxLen = lens[i]; if (lens[i] < minLen) minLen = lens[i]; }
  const count = new Int32Array(22);
  for (let i = 0; i < alphaSize; i++) count[lens[i]]++;
  const perm = new Int32Array(alphaSize);
  const idx = new Int32Array(22);
  let k = 0;
  for (let l = minLen; l <= maxLen; l++) { idx[l] = k; for (let i = 0; i < alphaSize; i++) if (lens[i] === l) perm[k++] = i; }
  const first = new Int32Array(22), lim = new Int32Array(22);
  let code = 0;
  for (let l = minLen; l <= maxLen; l++) {
    first[l] = code;
    code += count[l];
    lim[l] = code;
    code <<= 1;
  }
  // 10-bit fast lookup: entry = (sym << 5) | len, 0 = slow path
  const fast = new Int32Array(1024);
  for (let l = minLen; l <= Math.min(maxLen, 10); l++) {
    for (let c = first[l]; c < lim[l]; c++) {
      const sym = perm[idx[l] + c - first[l]];
      const sh = 10 - l;
      const s0 = c << sh;
      if (s0 >= 1024) break;
      for (let j = 0; j < (1 << sh); j++) if (fast[s0 + j] === 0) fast[s0 + j] = (sym << 5) | l;
    }
  }
  return { minLen, maxLen, perm, idx, first, lim, fast, t };
}

function decodeSym(br, tb) {
  if (br.cnt < 20) br.fill(20);
  const v = (br.buf >>> (br.cnt - 20)) & 0xFFFFF;
  const f = tb.fast[v >>> 10];
  if (f !== 0) {
    br.cnt -= f & 31;
    return f >>> 5;
  }
  for (let l = tb.minLen; l <= tb.maxLen; l++) {
    const c = v >>> (20 - l);
    if (c < tb.lim[l]) {
      br.cnt -= l;
      return tb.perm[tb.idx[l] + c - tb.first[l]];
    }
  }
  fail(`corrupt bzip2 data: invalid Huffman code (table ${tb.t}) at ${br.where()}`, br.bitPos() >>> 3);
  return -1;
}

function decodeBlock(br, out, tt, blockMax, verify, info) {
  const blockBit = br.bitPos() - 48;
  const storedCrc = ((br.bits(16) << 16) | br.bits(16)) >>> 0;
  const randomised = br.bit();
  const origPtr = br.bits(24);
  const inUse16 = br.bits(16);
  const seqToUnseq = new Uint8Array(256);
  let nInUse = 0;
  for (let i = 0; i < 16; i++) {
    if (inUse16 & (0x8000 >>> i)) {
      const m = br.bits(16);
      for (let j = 0; j < 16; j++) if (m & (0x8000 >>> j)) seqToUnseq[nInUse++] = i * 16 + j;
    }
  }
  if (nInUse === 0) fail(`corrupt bzip2 block: no symbols in use at ${br.where()}`, br.bitPos() >>> 3);
  const alphaSize = nInUse + 2;
  const nGroups = br.bits(3);
  if (nGroups < 2 || nGroups > 6) fail(`corrupt bzip2 block: ${nGroups} Huffman tables (must be 2-6) at ${br.where()}`, br.bitPos() >>> 3);
  const nSelectors = br.bits(15);
  if (nSelectors < 1) fail(`corrupt bzip2 block: zero selectors at ${br.where()}`, br.bitPos() >>> 3);
  const selectors = new Uint8Array(nSelectors);
  const mtfG = [0, 1, 2, 3, 4, 5];
  for (let i = 0; i < nSelectors; i++) {
    let j = 0;
    while (br.bit()) {
      j++;
      if (j >= nGroups) fail(`corrupt bzip2 block: selector ${i} out of range at ${br.where()}`, br.bitPos() >>> 3);
    }
    const v = mtfG[j];
    for (let k = j; k > 0; k--) mtfG[k] = mtfG[k - 1];
    mtfG[0] = v;
    selectors[i] = v;
  }
  const tables = [];
  const lens = new Uint8Array(alphaSize);
  for (let t = 0; t < nGroups; t++) {
    let curr = br.bits(5);
    for (let i = 0; i < alphaSize; i++) {
      for (;;) {
        if (curr < 1 || curr > 20) fail(`corrupt bzip2 block: Huffman code length ${curr} out of range (table ${t}, symbol ${i}) at ${br.where()}`, br.bitPos() >>> 3);
        if (!br.bit()) break;
        curr += br.bit() ? -1 : 1;
      }
      lens[i] = curr;
    }
    tables.push(buildTable(lens, alphaSize, br, t));
  }
  // Huffman + RLE2 + MTF
  const EOB = nInUse + 1;
  const mtf = new Uint8Array(256);
  for (let i = 0; i < 256; i++) mtf[i] = i;
  const unzftab = new Int32Array(256);
  let nblock = 0;
  let groupNo = -1, groupPos = 0;
  let tb = null;
  let runLen = 0, runPos = 0;
  for (;;) {
    if (groupPos === 0) {
      groupNo++;
      if (groupNo >= nSelectors) fail(`corrupt bzip2 block: data runs past the ${nSelectors} selectors at ${br.where()}`, br.bitPos() >>> 3);
      groupPos = 50;
      tb = tables[selectors[groupNo]];
    }
    groupPos--;
    const sym = decodeSym(br, tb);
    if (br.pos > br.len) br.checkEnd();
    if (sym <= 1) {
      if (runLen === 0) runPos = 1;
      runLen += (sym + 1) * runPos;
      runPos <<= 1;
      if (runLen > blockMax) fail(`corrupt bzip2 block: run of ${runLen} exceeds the block size at ${br.where()}`, br.bitPos() >>> 3);
      continue;
    }
    if (runLen > 0) {
      if (nblock + runLen > blockMax) fail(`corrupt bzip2 block: more than ${blockMax} symbols at ${br.where()}`, br.bitPos() >>> 3);
      const uc = seqToUnseq[mtf[0]];
      unzftab[uc] += runLen;
      tt.fill(uc, nblock, nblock + runLen);
      nblock += runLen;
      runLen = 0;
    }
    if (sym === EOB) break;
    const j = sym - 1;
    if (j >= nInUse) fail(`corrupt bzip2 block: MTF index ${j} out of range at ${br.where()}`, br.bitPos() >>> 3);
    const v = mtf[j];
    mtf.copyWithin(1, 0, j);
    mtf[0] = v;
    const uc = seqToUnseq[v];
    unzftab[uc]++;
    if (nblock >= blockMax) fail(`corrupt bzip2 block: more than ${blockMax} symbols at ${br.where()}`, br.bitPos() >>> 3);
    tt[nblock++] = uc;
  }
  if (origPtr >= nblock) fail(`corrupt bzip2 block: origin pointer ${origPtr} outside block of ${nblock} bytes (block at offset ${hexOff(blockBit >>> 3)})`, blockBit >>> 3);
  // inverse BWT
  const cftab = new Int32Array(257);
  for (let i = 0; i < 256; i++) cftab[i + 1] = cftab[i] + unzftab[i];
  for (let i = 0; i < nblock; i++) {
    const uc = tt[i] & 0xff;
    tt[cftab[uc]] |= i << 8;
    cftab[uc]++;
  }
  let tPos = tt[origPtr] >>> 8;
  const outStart = out.pos;
  out.inOffset = br.bitPos() >>> 3;
  let rNToGo = 0, rTPos = 0;
  let last = -1, run = 0;
  out.ensure(Math.min(nblock, out.limit - out.pos));
  let buf = out.buf, op = out.pos;
  for (let k = 0; k < nblock; k++) {
    tPos = tt[tPos];
    let ch = tPos & 0xff;
    tPos >>>= 8;
    if (randomised) {
      if (rNToGo === 0) { rNToGo = R_NUMS[rTPos]; rTPos++; if (rTPos === 512) rTPos = 0; }
      rNToGo--;
      if (rNToGo === 1) ch ^= 1;
    }
    if (run === 4) {
      if (ch > 0) {
        if (op + ch > buf.length) { out.pos = op; out.ensure(ch + (nblock - k)); buf = out.buf; }
        buf.fill(last, op, op + ch);
        op += ch;
      }
      run = 0;
      continue;
    }
    if (ch === last) run++;
    else { last = ch; run = 1; }
    if (op >= buf.length) { out.pos = op; out.ensure(1 + (nblock - k)); buf = out.buf; }
    buf[op++] = ch;
  }
  out.pos = op;
  const crc = ~bzCrc(out.buf, outStart, out.pos) >>> 0;
  if (crc !== storedCrc) {
    info.crcOk = false;
    if (verify) fail(`bzip2 block ${info.blocks + 1} CRC mismatch (block at offset ${hexOff(blockBit >>> 3)} bit ${blockBit & 7}): stored ${hex32(storedCrc)}, computed ${hex32(crc)}`, blockBit >>> 3);
  }
  if (randomised) info.randomised++;
  return crc;
}

export function bzip2Decompress(bytes, opts = {}) {
  const verify = opts.verify !== false;
  const d = bytes;
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  const out = new OutBuf(limit, d.length * 5);
  const info = { streams: 0, blocks: 0, blockSize: null, crcOk: true, randomised: 0, trailing: 0 };
  let p = 0;
  let tt = null, ttLevel = 0;
  for (;;) {
    if (d.length - p < 4) fail(`truncated bzip2 header at offset ${hexOff(p)}`, p);
    if (d[p] !== 0x42 || d[p + 1] !== 0x5A || d[p + 2] !== 0x68) fail(`not a bzip2 stream: expected "BZh" at offset ${hexOff(p)}`, p);
    const lv = d[p + 3] - 0x30;
    if (lv < 1 || lv > 9) fail(`corrupt bzip2 header: block size byte 0x${d[p + 3].toString(16)} at offset ${hexOff(p + 3)} (expected '1'-'9')`, p + 3);
    if (info.blockSize == null) info.blockSize = lv * 100000;
    const blockMax = lv * 100000;
    if (!tt || ttLevel < lv) { tt = new Uint32Array(blockMax); ttLevel = lv; }
    const br = new BitReader(d, p + 4);
    let combined = 0;
    for (;;) {
      const at = br.bitPos();
      const hi = br.bits(24), lo = br.bits(24);
      if (hi === BLOCK_MAGIC_HI && lo === BLOCK_MAGIC_LO) {
        const crc = decodeBlock(br, out, tt, blockMax, verify, info);
        combined = (((combined << 1) | (combined >>> 31)) ^ crc) >>> 0;
        info.blocks++;
      } else if (hi === EOS_MAGIC_HI && lo === EOS_MAGIC_LO) {
        const stored = ((br.bits(16) << 16) | br.bits(16)) >>> 0;
        if (stored !== combined) {
          info.crcOk = false;
          if (verify) fail(`bzip2 stream CRC mismatch at ${br.where()}: stored ${hex32(stored)}, computed ${hex32(combined)}`, br.bitPos() >>> 3);
        }
        br.alignByte();
        br.checkEnd();
        p = br.bitPos() >>> 3;
        break;
      } else {
        fail(`corrupt bzip2 data: expected block or end-of-stream marker at offset ${hexOff(at >>> 3)} bit ${at & 7}`, at >>> 3);
      }
    }
    info.streams++;
    if (d.length - p >= 4 && d[p] === 0x42 && d[p + 1] === 0x5A && d[p + 2] === 0x68 && d[p + 3] >= 0x31 && d[p + 3] <= 0x39) continue;
    info.trailing = d.length - p;
    break;
  }
  return { data: out.result(), consumed: p, info };
}

// ===========================================================================
// Encoder
// ===========================================================================
class BitWriter {
  constructor(cap) {
    this.out = new Uint8Array(Math.max(1024, cap));
    this.n = 0;
    this.buf = 0;
    this.cnt = 0;
  }

  w(nbits, v) {
    this.buf = (this.buf << nbits) | v;
    this.cnt += nbits;
    while (this.cnt >= 8) {
      if (this.n >= this.out.length) { const nb = new Uint8Array(this.out.length * 2); nb.set(this.out); this.out = nb; }
      this.cnt -= 8;
      this.out[this.n++] = (this.buf >>> this.cnt) & 0xff;
    }
  }

  w32(v) { this.w(16, (v >>> 16) & 0xffff); this.w(16, v & 0xffff); }

  finish() {
    if (this.cnt > 0) this.w(8 - this.cnt, 0);
    return this.out.slice(0, this.n);
  }
}

// Suffix array by induced sorting (SA-IS). s ends with a unique smallest sentinel 0.
function getBuckets(s, bkt, n, K, end) {
  bkt.fill(0, 0, K);
  for (let i = 0; i < n; i++) bkt[s[i]]++;
  let sum = 0;
  for (let i = 0; i < K; i++) { sum += bkt[i]; bkt[i] = end ? sum : sum - bkt[i]; }
}

function induceL(t, SA, s, bkt, n, K) {
  getBuckets(s, bkt, n, K, false);
  for (let i = 0; i < n; i++) { const j = SA[i] - 1; if (j >= 0 && !t[j]) SA[bkt[s[j]]++] = j; }
}

function induceS(t, SA, s, bkt, n, K) {
  getBuckets(s, bkt, n, K, true);
  for (let i = n - 1; i >= 0; i--) { const j = SA[i] - 1; if (j >= 0 && t[j]) SA[--bkt[s[j]]] = j; }
}

function sais(s, SA, n, K) {
  const t = new Uint8Array(n);
  t[n - 1] = 1;
  if (n > 1) t[n - 2] = 0;
  for (let i = n - 3; i >= 0; i--) t[i] = (s[i] < s[i + 1] || (s[i] === s[i + 1] && t[i + 1])) ? 1 : 0;
  const isLMS = (i) => i > 0 && t[i] === 1 && t[i - 1] === 0;
  const bkt = new Int32Array(K);
  getBuckets(s, bkt, n, K, true);
  SA.fill(-1, 0, n);
  for (let i = 1; i < n; i++) if (isLMS(i)) SA[--bkt[s[i]]] = i;
  induceL(t, SA, s, bkt, n, K);
  induceS(t, SA, s, bkt, n, K);
  let n1 = 0;
  for (let i = 0; i < n; i++) if (isLMS(SA[i])) SA[n1++] = SA[i];
  SA.fill(-1, n1, n);
  let name = 0, prev = -1;
  for (let i = 0; i < n1; i++) {
    const pos = SA[i];
    let diff = false;
    for (let d = 0; d < n; d++) {
      if (prev === -1 || s[pos + d] !== s[prev + d] || t[pos + d] !== t[prev + d]) { diff = true; break; }
      if (d > 0 && (isLMS(pos + d) || isLMS(prev + d))) break;
    }
    if (diff) { name++; prev = pos; }
    SA[n1 + (pos >> 1)] = name - 1;
  }
  for (let i = n - 1, j = n - 1; i >= n1; i--) if (SA[i] >= 0) SA[j--] = SA[i];
  const s1 = SA.subarray(n - n1, n);
  const SA1 = SA.subarray(0, n1);
  if (name < n1) sais(s1.slice(), SA1, n1, name);
  else for (let i = 0; i < n1; i++) SA1[s1[i]] = i;
  getBuckets(s, bkt, n, K, true);
  for (let i = 1, j = 0; i < n; i++) if (isLMS(i)) s1[j++] = i;
  for (let i = 0; i < n1; i++) SA1[i] = s1[SA1[i]];
  SA.fill(-1, n1, n);
  for (let i = n1 - 1; i >= 0; i--) { const j = SA[i]; SA[i] = -1; SA[--bkt[s[j]]] = j; }
  induceL(t, SA, s, bkt, n, K);
  induceS(t, SA, s, bkt, n, K);
}

/** Sort cyclic rotations via the suffix array of s+s; returns { last, origPtr }. */
function bwt(s, n) {
  const m = 2 * n + 1;
  const ss = new Int32Array(m);
  for (let i = 0; i < n; i++) { ss[i] = s[i] + 1; ss[i + n] = s[i] + 1; }
  ss[m - 1] = 0;
  const SA = new Int32Array(m);
  sais(ss, SA, m, 257);
  const last = new Uint8Array(n);
  let origPtr = 0, t = 0;
  for (let k = 0; k < m; k++) {
    const i = SA[k];
    if (i >= n) continue;
    if (i === 0) { origPtr = t; last[t++] = s[n - 1]; } else last[t++] = s[i - 1];
  }
  return { last, origPtr };
}

/** Huffman code lengths limited to maxLen (bzip2's scaling approach). */
function makeCodeLengths(freq, alphaSize, maxLen) {
  const lens = new Uint8Array(alphaSize);
  const w = new Float64Array(alphaSize);
  for (let i = 0; i < alphaSize; i++) w[i] = freq[i] === 0 ? 1 : freq[i];
  for (;;) {
    // build Huffman tree with a simple binary heap
    const nNodes = alphaSize * 2;
    const weight = new Float64Array(nNodes), parent = new Int32Array(nNodes).fill(-1), depth = new Int32Array(nNodes);
    const heap = [];
    const less = (a, b) => weight[a] < weight[b] || (weight[a] === weight[b] && depth[a] < depth[b]);
    const up = (i) => { while (i > 0) { const pi = (i - 1) >> 1; if (less(heap[i], heap[pi])) { const t = heap[i]; heap[i] = heap[pi]; heap[pi] = t; i = pi; } else break; } };
    const down = (i) => { for (;;) { const l = 2 * i + 1, r = l + 1; let m = i; if (l < heap.length && less(heap[l], heap[m])) m = l; if (r < heap.length && less(heap[r], heap[m])) m = r; if (m === i) break; const t = heap[i]; heap[i] = heap[m]; heap[m] = t; i = m; } };
    for (let i = 0; i < alphaSize; i++) { weight[i] = w[i]; heap.push(i); up(heap.length - 1); }
    let next = alphaSize;
    while (heap.length > 1) {
      const a = heap[0]; heap[0] = heap[heap.length - 1]; heap.pop(); down(0);
      const b = heap[0]; heap[0] = heap[heap.length - 1]; heap.pop(); down(0);
      weight[next] = weight[a] + weight[b];
      depth[next] = 1 + Math.max(depth[a], depth[b]);
      parent[a] = next; parent[b] = next;
      heap.push(next); up(heap.length - 1);
      next++;
    }
    let tooLong = false;
    for (let i = 0; i < alphaSize; i++) {
      let l = 0, k = i;
      while (parent[k] >= 0) { k = parent[k]; l++; }
      if (l === 0) l = 1;
      lens[i] = l;
      if (l > maxLen) tooLong = true;
    }
    if (!tooLong) return lens;
    for (let i = 0; i < alphaSize; i++) w[i] = 1 + Math.floor(w[i] / 2);
  }
}

function encodeBlock(bw, block, nb, blockCrc) {
  const { last, origPtr } = bwt(block, nb);
  const inUse = new Uint8Array(256);
  for (let i = 0; i < nb; i++) inUse[block[i]] = 1;
  const unseqToSeq = new Uint8Array(256);
  let nInUse = 0;
  for (let i = 0; i < 256; i++) if (inUse[i]) unseqToSeq[i] = nInUse++;
  const alphaSize = nInUse + 2;
  const EOB = nInUse + 1;
  const mtfv = new Uint16Array(nb + 1);
  const mtfFreq = new Int32Array(258);
  let nMTF = 0;
  const yy = new Uint8Array(256);
  for (let i = 0; i < nInUse; i++) yy[i] = i;
  let zPend = 0;
  const flushRun = () => {
    zPend--;
    for (;;) {
      const s = zPend & 1;
      mtfv[nMTF++] = s; mtfFreq[s]++;
      if (zPend < 2) break;
      zPend = (zPend - 2) >> 1;
    }
    zPend = 0;
  };
  for (let i = 0; i < nb; i++) {
    const ll = unseqToSeq[last[i]];
    if (yy[0] === ll) { zPend++; continue; }
    if (zPend > 0) flushRun();
    let j = 1;
    while (yy[j] !== ll) j++;
    yy.copyWithin(1, 0, j);
    yy[0] = ll;
    mtfv[nMTF++] = j + 1;
    mtfFreq[j + 1]++;
  }
  if (zPend > 0) flushRun();
  mtfv[nMTF++] = EOB;
  mtfFreq[EOB]++;

  const nGroups = nMTF < 200 ? 2 : nMTF < 600 ? 3 : nMTF < 1200 ? 4 : nMTF < 2400 ? 5 : 6;
  const len = [];
  for (let t = 0; t < nGroups; t++) len.push(new Uint8Array(alphaSize));
  {
    let nPart = nGroups, remF = nMTF, gs = 0;
    while (nPart > 0) {
      const tFreq = remF / nPart;
      let ge = gs - 1, aFreq = 0;
      while (aFreq < tFreq && ge < alphaSize - 1) { ge++; aFreq += mtfFreq[ge]; }
      if (ge > gs && nPart !== nGroups && nPart !== 1 && ((nGroups - nPart) % 2 === 1)) { aFreq -= mtfFreq[ge]; ge--; }
      for (let v = 0; v < alphaSize; v++) len[nPart - 1][v] = (v >= gs && v <= ge) ? 0 : 15;
      nPart--;
      gs = ge + 1;
      remF -= aFreq;
    }
  }
  const nSelectors = Math.ceil(nMTF / 50);
  const selector = new Uint8Array(nSelectors);
  for (let iter = 0; iter < 4; iter++) {
    const rfreq = [];
    for (let t = 0; t < nGroups; t++) rfreq.push(new Int32Array(alphaSize));
    let sel = 0;
    for (let gs = 0; gs < nMTF; gs += 50) {
      const ge = Math.min(gs + 50, nMTF);
      let bt = 0, bc = Infinity;
      for (let t = 0; t < nGroups; t++) {
        const L = len[t];
        let c = 0;
        for (let i = gs; i < ge; i++) c += L[mtfv[i]];
        if (c < bc) { bc = c; bt = t; }
      }
      selector[sel++] = bt;
      const F = rfreq[bt];
      for (let i = gs; i < ge; i++) F[mtfv[i]]++;
    }
    for (let t = 0; t < nGroups; t++) len[t] = makeCodeLengths(rfreq[t], alphaSize, 17);
  }
  const codes = [];
  for (let t = 0; t < nGroups; t++) {
    const L = len[t];
    let minL = 32, maxL = 0;
    for (let i = 0; i < alphaSize; i++) { if (L[i] > maxL) maxL = L[i]; if (L[i] < minL) minL = L[i]; }
    const C = new Int32Array(alphaSize);
    let vec = 0;
    for (let n = minL; n <= maxL; n++) { for (let i = 0; i < alphaSize; i++) if (L[i] === n) C[i] = vec++; vec <<= 1; }
    codes.push(C);
  }
  // write block
  bw.w(24, BLOCK_MAGIC_HI); bw.w(24, BLOCK_MAGIC_LO);
  bw.w32(blockCrc);
  bw.w(1, 0);
  bw.w(24, origPtr);
  let inUse16 = 0;
  for (let i = 0; i < 16; i++) { for (let j = 0; j < 16; j++) if (inUse[i * 16 + j]) { inUse16 |= 0x8000 >>> i; break; } }
  bw.w(16, inUse16);
  for (let i = 0; i < 16; i++) {
    if (!(inUse16 & (0x8000 >>> i))) continue;
    let m = 0;
    for (let j = 0; j < 16; j++) if (inUse[i * 16 + j]) m |= 0x8000 >>> j;
    bw.w(16, m);
  }
  bw.w(3, nGroups);
  bw.w(15, nSelectors);
  const pos = [0, 1, 2, 3, 4, 5];
  for (let i = 0; i < nSelectors; i++) {
    const v = selector[i];
    let j = 0;
    while (pos[j] !== v) j++;
    for (let k = j; k > 0; k--) pos[k] = pos[k - 1];
    pos[0] = v;
    for (let k = 0; k < j; k++) bw.w(1, 1);
    bw.w(1, 0);
  }
  for (let t = 0; t < nGroups; t++) {
    const L = len[t];
    let curr = L[0];
    bw.w(5, curr);
    for (let i = 0; i < alphaSize; i++) {
      while (curr < L[i]) { bw.w(2, 2); curr++; }
      while (curr > L[i]) { bw.w(2, 3); curr--; }
      bw.w(1, 0);
    }
  }
  let sel = 0;
  for (let gs = 0; gs < nMTF; gs += 50) {
    const ge = Math.min(gs + 50, nMTF);
    const t = selector[sel++];
    const L = len[t], C = codes[t];
    for (let i = gs; i < ge; i++) { const s = mtfv[i]; bw.w(L[s], C[s]); }
  }
}

export function bzip2Compress(bytes, opts = {}) {
  const level = Math.max(1, Math.min(9, (opts.level == null ? 9 : opts.level) | 0));
  const d = bytes;
  const n = d.length;
  const blockMax = level * 100000 - 19;
  const bw = new BitWriter((n >>> 1) + 1024);
  bw.w(8, 0x42); bw.w(8, 0x5A); bw.w(8, 0x68); bw.w(8, 0x30 + level);
  let combined = 0;
  const block = new Uint8Array(blockMax + 8);
  let p = 0;
  while (p < n) {
    const start = p;
    let nb = 0;
    while (p < n) {
      const ch = d[p];
      let r = 1;
      while (r < 259 && p + r < n && d[p + r] === ch) r++;
      if (r >= 4) {
        if (nb + 5 > blockMax) break;
        block[nb++] = ch; block[nb++] = ch; block[nb++] = ch; block[nb++] = ch;
        block[nb++] = r - 4;
      } else {
        if (nb + r > blockMax) break;
        for (let k = 0; k < r; k++) block[nb++] = ch;
      }
      p += r;
    }
    const crc = ~bzCrc(d, start, p) >>> 0;
    combined = (((combined << 1) | (combined >>> 31)) ^ crc) >>> 0;
    encodeBlock(bw, block, nb, crc);
  }
  bw.w(24, EOS_MAGIC_HI); bw.w(24, EOS_MAGIC_LO);
  bw.w32(combined);
  return bw.finish();
}

// Exposed for tests: build a randomised block stream (obsolete format) from raw data.
export function _bzip2CompressRandomised(bytes) {
  const d = bytes;
  const n = d.length;
  if (n === 0 || n > 899981) throw new Error('test helper handles 1..899981 bytes without long runs');
  const bw = new BitWriter(n + 1024);
  bw.w(8, 0x42); bw.w(8, 0x5A); bw.w(8, 0x68); bw.w(8, 0x39);
  // RLE1 (data assumed to have runs < 4 is not required; do the standard pass)
  const block = [];
  for (let p = 0; p < n;) {
    const ch = d[p];
    let r = 1;
    while (r < 259 && p + r < n && d[p + r] === ch) r++;
    if (r >= 4) block.push(ch, ch, ch, ch, r - 4); else for (let k = 0; k < r; k++) block.push(ch);
    p += r;
  }
  const blk = Uint8Array.from(block);
  let rNToGo = 0, rTPos = 0;
  for (let i = 0; i < blk.length; i++) {
    if (rNToGo === 0) { rNToGo = R_NUMS[rTPos]; rTPos++; if (rTPos === 512) rTPos = 0; }
    rNToGo--;
    if (rNToGo === 1) blk[i] ^= 1;
  }
  const crc = ~bzCrc(d, 0, n) >>> 0;
  const start = bw.n;
  encodeBlock(bw, blk, blk.length, crc);
  // set the randomised bit: block layout is magic(48) crc(32) rand(1) -> bit 80 after block start
  const bitIndex = start * 8 + 80;
  const outBytes = (() => { bw.w(24, EOS_MAGIC_HI); bw.w(24, EOS_MAGIC_LO); bw.w32(((0 << 1) ^ crc) >>> 0); return bw.finish(); })();
  outBytes[bitIndex >>> 3] |= 0x80 >>> (bitIndex & 7);
  return outBytes;
}
