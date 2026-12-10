// LZMA family: LZMA (.lzma alone), raw LZMA2 chunk streams and the XZ container.
// Decoder and encoder (range coder, hash-chain match finder, fast heuristic parser).
// Pure JS, browser and Node.

import { sha256 } from '@noble/hashes/sha2.js';
import { OutBuf, CompressError, fail, hexOff, crc32, crc64Hex, u32le, DEFAULT_LIMIT } from './common.js';

// ---------------------------------------------------------------------------
// Probability model layout (one Uint16Array, offsets below)
// ---------------------------------------------------------------------------
const IS_MATCH = 0;        // 12 states x 16 posStates
const IS_REP = 192;
const IS_REP_G0 = 204;
const IS_REP_G1 = 216;
const IS_REP_G2 = 228;
const IS_REP0_LONG = 240;  // 12 x 16
const POS_SLOT = 432;      // 4 x 64
const SPEC_POS = 688;      // 114
const ALIGN = 802;         // 16
const LEN = 818;           // 514: choice, choice2, low[16][8], mid[16][8], high[256]
const REP_LEN = 1332;      // 514
const LITERAL = 1846;      // 0x300 << (lc + lp)
const MATCH_MIN = 2;
const MATCH_MAX = 273;

function newProbs(lc, lp) {
  const p = new Uint16Array(LITERAL + (0x300 << (lc + lp)));
  p.fill(1024);
  return p;
}

function decodeProps(b, off) {
  if (b > 224) fail(`invalid LZMA properties byte 0x${b.toString(16)} (must be <= 0xE0)`, off);
  const lc = b % 9;
  const r = (b / 9) | 0;
  return { lc, lp: r % 5, pb: (r / 5) | 0 };
}

function lzma2DictSize(p) {
  if (p > 40) return -1;
  if (p === 40) return 0xFFFFFFFF;
  return (2 | (p & 1)) * Math.pow(2, (p >>> 1) + 11);
}

// ---------------------------------------------------------------------------
// Range decoder (eager normalisation, so the input position is exact at the end)
// ---------------------------------------------------------------------------
class RangeDecoder {
  init(inp, pos, end, what) {
    this.inp = inp;
    this.end = end;
    this.what = what;
    if (end - pos < 5) fail(`truncated ${what}: range coder needs 5 bytes at offset ${hexOff(pos)}, ${Math.max(0, end - pos)} available`, pos);
    if (inp[pos] !== 0) fail(`corrupt ${what}: first range coder byte must be 0, found 0x${inp[pos].toString(16)}`, pos);
    this.code = ((inp[pos + 1] << 24) | (inp[pos + 2] << 16) | (inp[pos + 3] << 8) | inp[pos + 4]) >>> 0;
    this.range = 0xFFFFFFFF;
    this.pos = pos + 5;
  }

  more() {
    if (this.pos >= this.end) {
      fail(`truncated ${this.what}: compressed data ends at offset ${hexOff(this.pos)} in the middle of a symbol`, this.pos);
    }
    this.range = (this.range * 256) >>> 0;
    this.code = (this.code * 256 + this.inp[this.pos++]) >>> 0;
  }

  bit(p, i) {
    const prob = p[i];
    const bound = (this.range >>> 11) * prob;
    let b;
    if (this.code < bound) {
      this.range = bound;
      p[i] = prob + ((2048 - prob) >>> 5);
      b = 0;
    } else {
      this.range -= bound;
      this.code -= bound;
      p[i] = prob - (prob >>> 5);
      b = 1;
    }
    if (this.range < 0x1000000) this.more();
    return b;
  }

  tree(p, off, bits) {
    let m = 1;
    for (let i = 0; i < bits; i++) m = (m << 1) | this.bit(p, off + m);
    return m - (1 << bits);
  }

  rtree(p, off, bits) {
    let m = 1, sym = 0;
    for (let i = 0; i < bits; i++) {
      const b = this.bit(p, off + m);
      m = (m << 1) | b;
      sym |= b << i;
    }
    return sym;
  }

  direct(n) {
    let r = 0;
    for (let i = 0; i < n; i++) {
      this.range = this.range >>> 1;
      let b = 0;
      if (this.code >= this.range) { this.code -= this.range; b = 1; }
      r = r * 2 + b;
      if (this.range < 0x1000000) this.more();
    }
    return r;
  }
}

// ---------------------------------------------------------------------------
// LZMA decoder core (output goes to an OutBuf; the dictionary is the output)
// ---------------------------------------------------------------------------
class LzmaDecoder {
  constructor(out, dictSize) {
    this.out = out;
    this.dictSize = Math.max(4096, dictSize);
    this.dictStart = out.pos;
    this.rc = new RangeDecoder();
    this.pendingLen = 0;
  }

  setProps(lc, lp, pb) {
    this.lc = lc; this.lp = lp; this.pb = pb;
    this.probs = newProbs(lc, lp);
    this.resetState();
  }

  resetState() {
    this.probs.fill(1024);
    this.state = 0;
    this.rep0 = 0; this.rep1 = 0; this.rep2 = 0; this.rep3 = 0;
    this.pendingLen = 0;
  }

  resetDict() {
    this.dictStart = this.out.pos;
    this.pendingLen = 0;
  }

  distError(dist, what) {
    const avail = this.out.pos - this.dictStart;
    fail(`corrupt ${what}: match distance ${dist + 1} exceeds ${avail < this.dictSize ? 'the ' + avail + ' bytes decoded so far' : 'the dictionary size ' + this.dictSize}`, this.rc.pos);
  }

  /**
   * Decode symbols until the output reaches `limit` (absolute position, -1 = no limit)
   * or an end marker is found. Returns true when the end marker was decoded.
   */
  run(limit, allowEnd, what) {
    const rc = this.rc;
    const P = this.probs;
    const out = this.out;
    const lc = this.lc, lpMask = (1 << this.lp) - 1, pbMask = (1 << this.pb) - 1;
    const dictSize = this.dictSize;
    const dictStart = this.dictStart;
    let state = this.state, rep0 = this.rep0, rep1 = this.rep1, rep2 = this.rep2, rep3 = this.rep3;
    let buf = out.buf;
    let pos = out.pos;
    const lim = limit < 0 ? Infinity : limit;

    const copy = (len) => {
      let n = len;
      if (pos + n > lim) { this.pendingLen = pos + n - lim; n = lim - pos; }
      if (pos + n > buf.length) { out.pos = pos; out.inOffset = rc.pos; out.ensure(n); buf = out.buf; }
      let s = pos - rep0 - 1;
      if (rep0 + 1 >= n) { buf.copyWithin(pos, s, s + n); pos += n; } else { for (let i = 0; i < n; i++) buf[pos++] = buf[s++]; }
    };

    if (this.pendingLen > 0) {
      const n = this.pendingLen;
      this.pendingLen = 0;
      copy(n);
    }

    let eos = false;
    while (pos < lim) {
      const rel = pos - dictStart;
      const posState = rel & pbMask;
      if (rc.bit(P, IS_MATCH + (state << 4) + posState) === 0) {
        // literal
        const prev = rel > 0 ? buf[pos - 1] : 0;
        const base = LITERAL + 0x300 * (((rel & lpMask) << lc) + (prev >>> (8 - lc)));
        let sym = 1;
        if (state < 7) {
          do { sym = (sym << 1) | rc.bit(P, base + sym); } while (sym < 0x100);
          state = state < 4 ? 0 : state - 3;
        } else {
          let matchByte = buf[pos - rep0 - 1] << 1;
          let offset = 0x100;
          do {
            const matchBit = matchByte & offset;
            matchByte <<= 1;
            if (rc.bit(P, base + offset + matchBit + sym)) { sym = (sym << 1) | 1; offset = matchBit; }
            else { sym <<= 1; offset ^= matchBit; }
          } while (sym < 0x100);
          state = state < 10 ? state - 3 : state - 6;
        }
        if (pos >= buf.length) { out.pos = pos; out.inOffset = rc.pos; out.ensure(1); buf = out.buf; }
        buf[pos++] = sym & 0xff;
        continue;
      }
      let len;
      if (rc.bit(P, IS_REP + state) === 0) {
        // simple match
        len = this.decodeLen(LEN, posState);
        state = state < 7 ? 7 : 10;
        const lenState = len - 2 < 3 ? len - 2 : 3;
        const slot = rc.tree(P, POS_SLOT + (lenState << 6), 6);
        let dist;
        if (slot < 4) dist = slot;
        else {
          const nd = (slot >>> 1) - 1;
          dist = (2 | (slot & 1)) * Math.pow(2, nd);
          if (slot < 14) dist += rc.rtree(P, SPEC_POS + dist - slot - 1, nd);
          else dist += rc.direct(nd - 4) * 16 + rc.rtree(P, ALIGN, 4);
        }
        if (dist === 0xFFFFFFFF) {
          if (!allowEnd) fail(`corrupt ${what}: unexpected end marker`, rc.pos);
          eos = true;
          break;
        }
        rep3 = rep2; rep2 = rep1; rep1 = rep0; rep0 = dist;
        if (dist >= pos - dictStart || dist >= dictSize) { this.rc.pos = rc.pos; out.pos = pos; this.distError(dist, what); }
      } else {
        if (rc.bit(P, IS_REP_G0 + state) === 0) {
          if (rc.bit(P, IS_REP0_LONG + (state << 4) + posState) === 0) {
            // short rep
            if (rep0 >= pos - dictStart) { out.pos = pos; this.distError(rep0, what); }
            state = state < 7 ? 9 : 11;
            if (pos >= buf.length) { out.pos = pos; out.inOffset = rc.pos; out.ensure(1); buf = out.buf; }
            buf[pos] = buf[pos - rep0 - 1];
            pos++;
            continue;
          }
        } else {
          let dist;
          if (rc.bit(P, IS_REP_G1 + state) === 0) dist = rep1;
          else {
            if (rc.bit(P, IS_REP_G2 + state) === 0) dist = rep2;
            else { dist = rep3; rep3 = rep2; }
            rep2 = rep1;
          }
          rep1 = rep0;
          rep0 = dist;
        }
        len = this.decodeLen(REP_LEN, posState);
        state = state < 7 ? 8 : 11;
        if (rep0 >= pos - dictStart) { out.pos = pos; this.distError(rep0, what); }
      }
      copy(len);
    }
    out.pos = pos;
    this.state = state; this.rep0 = rep0; this.rep1 = rep1; this.rep2 = rep2; this.rep3 = rep3;
    return eos;
  }

  decodeLen(base, posState) {
    const rc = this.rc, P = this.probs;
    if (rc.bit(P, base) === 0) return 2 + rc.tree(P, base + 2 + (posState << 3), 3);
    if (rc.bit(P, base + 1) === 0) return 10 + rc.tree(P, base + 130 + (posState << 3), 3);
    return 18 + rc.tree(P, base + 258, 8);
  }
}

function makeOut(opts, hint) {
  const limit = opts && opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  return new OutBuf(limit, hint);
}

// ---------------------------------------------------------------------------
// .lzma (LZMA alone)
// ---------------------------------------------------------------------------
export function lzmaAloneDecompress(bytes, opts = {}) {
  const d = bytes;
  if (d.length < 13) fail(`truncated .lzma header: need 13 bytes, got ${d.length}`, d.length);
  const { lc, lp, pb } = decodeProps(d[0], 0);
  const dictSize = u32le(d, 1);
  const lo = u32le(d, 5), hi = u32le(d, 9);
  let declared = null;
  if (!(lo === 0xFFFFFFFF && hi === 0xFFFFFFFF)) {
    if (hi >= 0x200000) fail(`implausible uncompressed size in .lzma header (high dword 0x${hi.toString(16)})`, 9);
    declared = hi * 4294967296 + lo;
  }
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  const out = makeOut(opts, declared != null ? Math.min(declared, limit, d.length * 64 + 65536) : d.length * 4);
  const dec = new LzmaDecoder(out, dictSize);
  dec.setProps(lc, lp, pb);
  let endMarker = false;
  if (declared === 0) {
    // a range coder init (5 bytes) still follows
    dec.rc.init(d, 13, d.length, 'LZMA data');
  } else {
    dec.rc.init(d, 13, d.length, 'LZMA data');
    endMarker = dec.run(declared == null ? -1 : declared, true, 'LZMA data');
    if (declared != null && !endMarker && dec.pendingLen > 0) {
      fail(`corrupt LZMA data: last match runs ${dec.pendingLen} bytes past the declared size ${declared}`, dec.rc.pos);
    }
    if (declared != null && endMarker && out.pos !== declared) {
      fail(`corrupt LZMA data: end marker after ${out.pos} bytes but header declares ${declared}`, dec.rc.pos);
    }
  }
  return {
    data: out.result(),
    consumed: dec.rc.pos,
    info: { lc, lp, pb, dictSize, declaredSize: declared, endMarker, rcFinished: dec.rc.code === 0 },
  };
}

// ---------------------------------------------------------------------------
// LZMA2
// ---------------------------------------------------------------------------
function lzma2DecodeInto(inp, start, end, out, dictSize) {
  const dec = new LzmaDecoder(out, dictSize);
  let p = start;
  let needDictReset = true, needProps = true;
  let chunks = 0, lzmaChunks = 0, rawChunks = 0;
  let props = null;
  for (;;) {
    if (p >= end) fail(`truncated LZMA2 data: missing chunk control byte (end marker 0x00) at offset ${hexOff(p)}`, p);
    const ctl = inp[p];
    if (ctl === 0) { p++; break; }
    if (ctl >= 0xE0 || ctl === 1) { needProps = true; needDictReset = false; dec.resetDict(); }
    else if (needDictReset) fail(`corrupt LZMA2 data: first chunk must reset the dictionary (control 0x${ctl.toString(16)})`, p);
    if (ctl >= 0x80) {
      if (end - p < 5) fail(`truncated LZMA2 chunk header at offset ${hexOff(p)}`, p);
      const unpacked = ((ctl & 0x1f) << 16) + (inp[p + 1] << 8) + inp[p + 2] + 1;
      const packed = (inp[p + 3] << 8) + inp[p + 4] + 1;
      let q = p + 5;
      if (ctl >= 0xC0) {
        if (q >= end) fail(`truncated LZMA2 chunk header (properties byte) at offset ${hexOff(q)}`, q);
        const pr = decodeProps(inp[q], q);
        if (pr.lc + pr.lp > 4) fail(`corrupt LZMA2 properties at offset ${hexOff(q)}: lc + lp = ${pr.lc + pr.lp} exceeds 4`, q);
        props = pr;
        dec.setProps(pr.lc, pr.lp, pr.pb);
        needProps = false;
        q++;
      } else if (needProps) {
        fail(`corrupt LZMA2 data: chunk at offset ${hexOff(p)} needs properties but has control 0x${ctl.toString(16)}`, p);
      } else if (ctl >= 0xA0) {
        dec.resetState();
      }
      if (q + packed > end) fail(`truncated LZMA2 chunk at offset ${hexOff(p)}: needs ${packed} compressed bytes, ${end - q} available`, end);
      dec.rc.init(inp, q, q + packed, 'LZMA2 chunk');
      const target = out.pos + unpacked;
      dec.run(target, false, 'LZMA2 chunk');
      if (dec.pendingLen > 0) {
        // a match may continue into the next chunk; keep it pending
      }
      if (dec.rc.pos !== q + packed) {
        fail(`corrupt LZMA2 chunk at offset ${hexOff(p)}: decoded ${unpacked} bytes using ${dec.rc.pos - q} of ${packed} compressed bytes`, dec.rc.pos);
      }
      p = q + packed;
      lzmaChunks++;
    } else if (ctl === 1 || ctl === 2) {
      if (end - p < 3) fail(`truncated LZMA2 uncompressed chunk header at offset ${hexOff(p)}`, p);
      const size = (inp[p + 1] << 8) + inp[p + 2] + 1;
      if (p + 3 + size > end) fail(`truncated LZMA2 uncompressed chunk at offset ${hexOff(p)}: needs ${size} bytes, ${end - p - 3} available`, end);
      if (dec.pendingLen > 0) fail(`corrupt LZMA2 data: uncompressed chunk at offset ${hexOff(p)} interrupts a match`, p);
      out.inOffset = p;
      out.pushBytes(inp, p + 3, p + 3 + size);
      p += 3 + size;
      rawChunks++;
    } else {
      fail(`corrupt LZMA2 data: invalid chunk control byte 0x${ctl.toString(16)} at offset ${hexOff(p)}`, p);
    }
    chunks++;
  }
  if (dec.pendingLen > 0) fail(`corrupt LZMA2 data: stream ends inside a match (${dec.pendingLen} bytes missing)`, p);
  return { end: p, chunks, lzmaChunks, rawChunks, props };
}

export function lzma2Decompress(bytes, opts = {}) {
  const dictSize = opts.dictSize > 0 ? opts.dictSize : 0xFFFFFFFF;
  const out = makeOut(opts, bytes.length * 4);
  const r = lzma2DecodeInto(bytes, 0, bytes.length, out, dictSize);
  return {
    data: out.result(),
    consumed: r.end,
    info: { chunks: r.chunks, lzmaChunks: r.lzmaChunks, uncompressedChunks: r.rawChunks, lc: r.props ? r.props.lc : null, lp: r.props ? r.props.lp : null, pb: r.props ? r.props.pb : null, dictSize: opts.dictSize || null },
  };
}

// ---------------------------------------------------------------------------
// Branch converters (decode direction) and Delta, applied in place
// ---------------------------------------------------------------------------
const FILTER_NAMES = {
  0x03: 'Delta', 0x04: 'x86 BCJ', 0x05: 'PowerPC BCJ', 0x06: 'IA-64 BCJ', 0x07: 'ARM BCJ',
  0x08: 'ARM-Thumb BCJ', 0x09: 'SPARC BCJ', 0x0A: 'ARM64 BCJ', 0x0B: 'RISC-V BCJ', 0x21: 'LZMA2',
};

function deltaDecode(b, s, e, dist) {
  for (let i = s + dist; i < e; i++) b[i] = (b[i] + b[i - dist]) & 0xff;
}

const test86 = (b) => b === 0 || b === 0xff;
function x86Decode(buf, s, e, startPos) {
  const ALLOWED = [true, true, true, false, true, false, false, false];
  const BITNUM = [0, 1, 2, 2, 3, 3, 3, 3];
  const size = e - s;
  if (size < 5) return;
  let prevMask = 0;
  let prevPos = (startPos - 5) >>> 0;
  const nowPos = startPos >>> 0;
  const limit = size - 5;
  let i = 0;
  while (i <= limit) {
    let b = buf[s + i];
    if (b !== 0xE8 && b !== 0xE9) { i++; continue; }
    const offset = (nowPos + i - prevPos) >>> 0;
    prevPos = (nowPos + i) >>> 0;
    if (offset > 5) prevMask = 0;
    else for (let k = 0; k < offset; k++) { prevMask &= 0x77; prevMask <<= 1; }
    b = buf[s + i + 4];
    if (test86(b) && ALLOWED[(prevMask >>> 1) & 7] && (prevMask >>> 1) < 0x10) {
      let src = ((b << 24) | (buf[s + i + 3] << 16) | (buf[s + i + 2] << 8) | buf[s + i + 1]) >>> 0;
      let dest;
      for (;;) {
        dest = (src - (nowPos + i + 5)) >>> 0;
        if (prevMask === 0) break;
        const idx = BITNUM[prevMask >>> 1];
        b = (dest >>> (24 - idx * 8)) & 0xff;
        if (!test86(b)) break;
        src = (dest ^ (Math.pow(2, 32 - idx * 8) - 1)) >>> 0;
      }
      buf[s + i + 4] = ((dest >>> 24) & 1) ? 0xff : 0;
      buf[s + i + 3] = (dest >>> 16) & 0xff;
      buf[s + i + 2] = (dest >>> 8) & 0xff;
      buf[s + i + 1] = dest & 0xff;
      i += 5;
      prevMask = 0;
    } else {
      i++;
      prevMask |= 1;
      if (test86(b)) prevMask |= 0x10;
    }
  }
}

function armDecode(b, s, e, now) {
  for (let i = 0; s + i + 4 <= e; i += 4) {
    const p = s + i;
    if (b[p + 3] === 0xEB) {
      const src = ((b[p + 2] << 16) | (b[p + 1] << 8) | b[p]) * 4;
      const dest = ((src - (now + i + 8)) >>> 0) >>> 2;
      b[p + 2] = (dest >>> 16) & 0xff; b[p + 1] = (dest >>> 8) & 0xff; b[p] = dest & 0xff;
    }
  }
}

function armThumbDecode(b, s, e, now) {
  for (let i = 0; s + i + 4 <= e; i += 2) {
    const p = s + i;
    if ((b[p + 1] & 0xF8) === 0xF0 && (b[p + 3] & 0xF8) === 0xF8) {
      const src = (((b[p + 1] & 7) << 19) | (b[p] << 11) | ((b[p + 3] & 7) << 8) | b[p + 2]) * 2;
      const dest = ((src - (now + i + 4)) >>> 0) >>> 1;
      b[p + 1] = 0xF0 | ((dest >>> 19) & 7);
      b[p] = (dest >>> 11) & 0xff;
      b[p + 3] = 0xF8 | ((dest >>> 8) & 7);
      b[p + 2] = dest & 0xff;
      i += 2;
    }
  }
}

function ppcDecode(b, s, e, now) {
  for (let i = 0; s + i + 4 <= e; i += 4) {
    const p = s + i;
    if ((b[p] >>> 2) === 0x12 && (b[p + 3] & 3) === 1) {
      const src = (((b[p] & 3) << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | (b[p + 3] & ~3)) >>> 0;
      const dest = (src - (now + i)) >>> 0;
      b[p] = 0x48 | ((dest >>> 24) & 3);
      b[p + 1] = (dest >>> 16) & 0xff;
      b[p + 2] = (dest >>> 8) & 0xff;
      b[p + 3] = (b[p + 3] & 3) | (dest & 0xfc);
    }
  }
}

function sparcDecode(b, s, e, now) {
  for (let i = 0; s + i + 4 <= e; i += 4) {
    const p = s + i;
    if ((b[p] === 0x40 && (b[p + 1] & 0xC0) === 0) || (b[p] === 0x7F && (b[p + 1] & 0xC0) === 0xC0)) {
      let src = ((b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]) >>> 0;
      src = (src * 4) >>> 0;
      let dest = ((src - (now + i)) >>> 0) >>> 2;
      dest = ((((0 - ((dest >>> 22) & 1)) << 22) & 0x3FFFFFFF) | (dest & 0x3FFFFF) | 0x40000000) >>> 0;
      b[p] = dest >>> 24; b[p + 1] = (dest >>> 16) & 0xff; b[p + 2] = (dest >>> 8) & 0xff; b[p + 3] = dest & 0xff;
    }
  }
}

function arm64Decode(b, s, e, now) {
  for (let i = 0; s + i + 4 <= e; i += 4) {
    const p = s + i;
    let pc = (now + i) >>> 0;
    let instr = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    if ((instr >>> 26) === 0x25) {
      const src = instr;
      pc = (0 - (pc >>> 2)) >>> 0;
      instr = (0x94000000 | ((src + pc) & 0x03FFFFFF)) >>> 0;
    } else if (((instr & 0x9F000000) >>> 0) === 0x90000000) {
      const src = ((instr >>> 29) & 3) | ((instr >>> 3) & 0x001FFFFC);
      if (((src + 0x00020000) & 0x001C0000) !== 0) continue;
      instr = (instr & 0x9000001F) >>> 0;
      pc = (0 - (pc >>> 12)) >>> 0;
      const dest = (src + pc) >>> 0;
      instr = (instr | ((dest & 3) << 29) | ((dest & 0x0003FFFC) << 3) | ((0 - (dest & 0x00020000)) & 0x00E00000)) >>> 0;
    } else continue;
    b[p] = instr & 0xff; b[p + 1] = (instr >>> 8) & 0xff; b[p + 2] = (instr >>> 16) & 0xff; b[p + 3] = instr >>> 24;
  }
}

function applyFilter(f, buf, s, e) {
  const start = f.startOffset || 0;
  switch (f.id) {
    case 0x03: deltaDecode(buf, s, e, f.distance); break;
    case 0x04: x86Decode(buf, s, e, start); break;
    case 0x05: ppcDecode(buf, s, e, start); break;
    case 0x07: armDecode(buf, s, e, start); break;
    case 0x08: armThumbDecode(buf, s, e, start); break;
    case 0x09: sparcDecode(buf, s, e, start); break;
    case 0x0A: arm64Decode(buf, s, e, start); break;
    default: break;
  }
}

// ---------------------------------------------------------------------------
// XZ container
// ---------------------------------------------------------------------------
const XZ_MAGIC = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const CHECK_NAMES = { 0: 'none', 1: 'crc32', 4: 'crc64', 10: 'sha256' };
function checkSize(t) {
  if (t === 0) return 0;
  return 4 << Math.floor((t - 1) / 3);
}

function readVli(d, pos, end, what) {
  let v = 0, mul = 1;
  for (let i = 0; i < 9; i++) {
    if (pos + i >= end) fail(`truncated ${what}: variable-length integer runs past offset ${hexOff(end)}`, pos + i);
    const b = d[pos + i];
    v += (b & 0x7f) * mul;
    if (!(b & 0x80)) {
      if (i > 0 && b === 0) fail(`corrupt ${what}: non-minimal variable-length integer at offset ${hexOff(pos)}`, pos);
      if (v > Number.MAX_SAFE_INTEGER) fail(`${what}: integer at offset ${hexOff(pos)} too large`, pos);
      return [v, pos + i + 1];
    }
    mul *= 128;
  }
  fail(`corrupt ${what}: variable-length integer at offset ${hexOff(pos)} longer than 9 bytes`, pos);
  return null;
}

const hex32 = (v) => (v >>> 0).toString(16).padStart(8, '0');
const toHex = (d, s, e) => { let r = ''; for (let i = s; i < e; i++) r += d[i].toString(16).padStart(2, '0'); return r; };

function computeCheck(type, data, s, e) {
  switch (type) {
    case 1: { const c = crc32(data, 0, s, e); return toHex(new Uint8Array([c & 0xff, (c >>> 8) & 0xff, (c >>> 16) & 0xff, c >>> 24]), 0, 4); }
    case 4: { const h = crc64Hex(data, s, e); let r = ''; for (let i = 14; i >= 0; i -= 2) r += h.substr(i, 2); return r; }
    case 10: { const h = sha256(data.subarray(s, e)); return toHex(h, 0, h.length); }
    default: return null;
  }
}

function decodeXzStream(d, p0, out, verify, info) {
  let p = p0;
  if (d.length - p < 12) fail(`truncated XZ stream header at offset ${hexOff(p)}`, p);
  for (let i = 0; i < 6; i++) if (d[p + i] !== XZ_MAGIC[i]) fail(`not an XZ stream: bad magic at offset ${hexOff(p)}`, p);
  if (d[p + 6] !== 0 || (d[p + 7] & 0xF0)) fail(`unsupported XZ stream flags 0x${d[p + 6].toString(16)}${d[p + 7].toString(16).padStart(2, '0')} at offset ${hexOff(p + 6)}`, p + 6);
  const hcrc = crc32(d, 0, p + 6, p + 8);
  if (hcrc !== u32le(d, p + 8)) fail(`XZ stream header CRC32 mismatch at offset ${hexOff(p + 8)}: stored ${hex32(u32le(d, p + 8))}, computed ${hex32(hcrc)}`, p + 8);
  const checkType = d[p + 7] & 0x0F;
  const cSize = checkSize(checkType);
  const flags0 = d[p + 6], flags1 = d[p + 7];
  info.check = CHECK_NAMES[checkType] || `type ${checkType} (not verified)`;
  p += 12;
  const records = [];
  for (;;) {
    if (p >= d.length) fail(`truncated XZ stream: missing block header or index at offset ${hexOff(p)}`, p);
    if (d[p] === 0) break; // index indicator
    const blockStart = p;
    const hsize = (d[p] + 1) * 4;
    if (p + hsize > d.length) fail(`truncated XZ block header at offset ${hexOff(p)}: needs ${hsize} bytes`, d.length);
    const bcrc = crc32(d, 0, p, p + hsize - 4);
    if (bcrc !== u32le(d, p + hsize - 4)) fail(`XZ block header CRC32 mismatch at offset ${hexOff(p + hsize - 4)}: stored ${hex32(u32le(d, p + hsize - 4))}, computed ${hex32(bcrc)}`, p + hsize - 4);
    const bflags = d[p + 1];
    if (bflags & 0x3C) fail(`unsupported XZ block flags 0x${bflags.toString(16)} at offset ${hexOff(p + 1)}`, p + 1);
    const nf = (bflags & 3) + 1;
    const hend = p + hsize - 4;
    let q = p + 2;
    let compSize = null, uncSize = null;
    if (bflags & 0x40) { [compSize, q] = readVli(d, q, hend, 'XZ block header'); if (compSize === 0) fail(`corrupt XZ block header: compressed size 0 at offset ${hexOff(p)}`, p); }
    if (bflags & 0x80) [uncSize, q] = readVli(d, q, hend, 'XZ block header');
    const filters = [];
    for (let i = 0; i < nf; i++) {
      let id, ps;
      const fo = q;
      [id, q] = readVli(d, q, hend, 'XZ filter flags');
      [ps, q] = readVli(d, q, hend, 'XZ filter flags');
      if (q + ps > hend) fail(`truncated XZ filter properties at offset ${hexOff(q)}`, q);
      const props = d.subarray(q, q + ps);
      q += ps;
      const f = { id, name: FILTER_NAMES[id] || `0x${id.toString(16)}` };
      const last = i === nf - 1;
      if (last && id !== 0x21) fail(`unsupported XZ filter chain: last filter is ${f.name}, expected LZMA2`, fo);
      if (!last && id === 0x21) fail(`corrupt XZ filter chain: LZMA2 must be the last filter`, fo);
      if (id === 0x21) {
        if (ps !== 1) fail(`corrupt LZMA2 filter properties size ${ps} at offset ${hexOff(fo)}`, fo);
        const ds = lzma2DictSize(props[0] & 0x3F);
        if (ds < 0 || (props[0] & 0xC0)) fail(`corrupt LZMA2 dictionary size byte 0x${props[0].toString(16)} at offset ${hexOff(q - 1)}`, q - 1);
        f.dictSize = ds;
      } else if (id === 0x03) {
        if (ps !== 1) fail(`corrupt Delta filter properties at offset ${hexOff(fo)}`, fo);
        f.distance = props[0] + 1;
      } else if ([0x04, 0x05, 0x07, 0x08, 0x09, 0x0A].includes(id)) {
        if (ps === 4) f.startOffset = u32le(props, 0);
        else if (ps !== 0) fail(`corrupt ${f.name} filter properties size ${ps} at offset ${hexOff(fo)}`, fo);
      } else {
        fail(`unsupported XZ filter ${f.name} (id 0x${id.toString(16)}) at offset ${hexOff(fo)}`, fo);
      }
      filters.push(f);
    }
    for (let i = q; i < hend; i++) if (d[i] !== 0) fail(`corrupt XZ block header: non-zero padding at offset ${hexOff(i)}`, i);
    const dataStart = p + hsize;
    const dataEnd = compSize != null ? dataStart + compSize : d.length;
    if (dataEnd > d.length) fail(`truncated XZ block at offset ${hexOff(blockStart)}: header declares ${compSize} compressed bytes, ${d.length - dataStart} available`, d.length);
    const outStart = out.pos;
    const lz = filters[filters.length - 1];
    const r = lzma2DecodeInto(d, dataStart, dataEnd, out, lz.dictSize);
    const realComp = r.end - dataStart;
    if (compSize != null && realComp !== compSize) fail(`corrupt XZ block at offset ${hexOff(blockStart)}: LZMA2 data ends after ${realComp} bytes but header declares ${compSize}`, r.end);
    const realUnc = out.pos - outStart;
    if (uncSize != null && realUnc !== uncSize) fail(`corrupt XZ block at offset ${hexOff(blockStart)}: decoded ${realUnc} bytes but header declares ${uncSize}`, r.end);
    for (let i = filters.length - 2; i >= 0; i--) applyFilter(filters[i], out.buf, outStart, out.pos);
    p = r.end;
    while (realComp % 4 !== 0 && (p - dataStart) % 4 !== 0) {
      if (p >= d.length) fail(`truncated XZ block padding at offset ${hexOff(p)}`, p);
      if (d[p] !== 0) fail(`corrupt XZ block padding: non-zero byte at offset ${hexOff(p)}`, p);
      p++;
    }
    if (p + cSize > d.length) fail(`truncated XZ block check at offset ${hexOff(p)}: needs ${cSize} bytes`, d.length);
    const stored = toHex(d, p, p + cSize);
    const computed = computeCheck(checkType, out.buf, outStart, out.pos);
    if (computed != null) {
      if (computed !== stored) {
        info.checkOk = false;
        if (verify) fail(`${CHECK_NAMES[checkType].toUpperCase()} check mismatch in XZ block ${info.blocks + 1} at offset ${hexOff(p)}: stored ${stored}, computed ${computed}`, p);
      }
    } else if (checkType !== 0) {
      info.checkOk = info.checkOk === false ? false : null;
    }
    p += cSize;
    records.push({ unpadded: hsize + realComp + cSize, unc: realUnc });
    info.blocks++;
    const chain = filters.map((f) => f.name + (f.dictSize ? ` (dict ${f.dictSize})` : f.distance ? ` (distance ${f.distance})` : f.startOffset ? ` (start 0x${f.startOffset.toString(16)})` : '')).join(' + ');
    if (!info.filters.includes(chain)) info.filters.push(chain);
  }
  // Index
  const idxStart = p;
  let q = p + 1;
  let count;
  [count, q] = readVli(d, q, d.length, 'XZ index');
  if (count !== records.length) fail(`corrupt XZ index at offset ${hexOff(idxStart)}: lists ${count} blocks, stream has ${records.length}`, idxStart);
  for (let i = 0; i < count; i++) {
    let up, un;
    const ro = q;
    [up, q] = readVli(d, q, d.length, 'XZ index');
    [un, q] = readVli(d, q, d.length, 'XZ index');
    if (up !== records[i].unpadded || un !== records[i].unc) {
      fail(`corrupt XZ index record ${i} at offset ${hexOff(ro)}: sizes ${up}/${un} do not match block ${records[i].unpadded}/${records[i].unc}`, ro);
    }
  }
  while ((q - idxStart) % 4 !== 0) {
    if (q >= d.length) fail(`truncated XZ index padding at offset ${hexOff(q)}`, q);
    if (d[q] !== 0) fail(`corrupt XZ index padding at offset ${hexOff(q)}`, q);
    q++;
  }
  if (q + 4 > d.length) fail(`truncated XZ index CRC32 at offset ${hexOff(q)}`, q);
  const icrc = crc32(d, 0, idxStart, q);
  if (icrc !== u32le(d, q)) fail(`XZ index CRC32 mismatch at offset ${hexOff(q)}: stored ${hex32(u32le(d, q))}, computed ${hex32(icrc)}`, q);
  q += 4;
  const indexSize = q - idxStart;
  // Footer
  if (q + 12 > d.length) fail(`truncated XZ stream footer at offset ${hexOff(q)}: needs 12 bytes, ${d.length - q} available`, q);
  const fcrc = crc32(d, 0, q + 4, q + 10);
  if (fcrc !== u32le(d, q)) fail(`XZ stream footer CRC32 mismatch at offset ${hexOff(q)}`, q);
  const backward = (u32le(d, q + 4) + 1) * 4;
  if (backward !== indexSize) fail(`corrupt XZ stream footer at offset ${hexOff(q)}: backward size ${backward} does not match index size ${indexSize}`, q + 4);
  if (d[q + 8] !== flags0 || d[q + 9] !== flags1) fail(`corrupt XZ stream footer at offset ${hexOff(q + 8)}: flags differ from the stream header`, q + 8);
  if (d[q + 10] !== 0x59 || d[q + 11] !== 0x5A) fail(`corrupt XZ stream footer: missing 'YZ' magic at offset ${hexOff(q + 10)}`, q + 10);
  return q + 12;
}

export function xzDecompress(bytes, opts = {}) {
  const verify = opts.verify !== false;
  const d = bytes;
  const out = makeOut(opts, d.length * 4);
  const info = { streams: 0, blocks: 0, check: null, checkOk: true, filters: [], padding: 0, trailing: 0 };
  let p = 0;
  const checks = new Set();
  for (;;) {
    p = decodeXzStream(d, p, out, verify, info);
    checks.add(info.check);
    info.streams++;
    // stream padding
    let z = p;
    while (z < d.length && d[z] === 0) z++;
    const padLen = z - p;
    if (padLen % 4 === 0 && z + 6 <= d.length && XZ_MAGIC.every((m, i) => d[z + i] === m)) {
      info.padding += padLen;
      p = z;
      continue;
    }
    if (z === d.length && padLen % 4 === 0) { info.padding += padLen; p = z; }
    info.trailing = d.length - p;
    break;
  }
  info.check = [...checks].join(', ');
  if (info.blocks === 0) info.checkOk = null;
  return { data: out.result(), consumed: p, info };
}

// ===========================================================================
// Encoder
// ===========================================================================
class RangeEncoder {
  constructor(cap = 65536) {
    this.buf = new Uint8Array(cap);
    this.n = 0;
    this.reset();
  }

  reset() {
    this.low = 0;
    this.range = 0xFFFFFFFF;
    this.cache = 0;
    this.cacheSize = 1;
    this.n = 0;
  }

  out(b) {
    if (this.n >= this.buf.length) { const nb = new Uint8Array(this.buf.length * 2); nb.set(this.buf); this.buf = nb; }
    this.buf[this.n++] = b;
  }

  shiftLow() {
    const low = this.low;
    if (low < 0xFF000000 || low >= 0x100000000) {
      const carry = low >= 0x100000000 ? 1 : 0;
      let temp = this.cache;
      do { this.out((temp + carry) & 0xff); temp = 0xff; } while (--this.cacheSize !== 0);
      this.cache = (low >>> 24) & 0xff;
    }
    this.cacheSize++;
    this.low = (low & 0x00FFFFFF) * 256;
  }

  bit(p, i, b) {
    const prob = p[i];
    const bound = (this.range >>> 11) * prob;
    if (b === 0) { this.range = bound; p[i] = prob + ((2048 - prob) >>> 5); }
    else { this.low += bound; this.range -= bound; p[i] = prob - (prob >>> 5); }
    if (this.range < 0x1000000) { this.range = (this.range * 256) >>> 0; this.shiftLow(); }
  }

  tree(p, off, bits, sym) {
    let m = 1;
    for (let i = bits - 1; i >= 0; i--) { const b = (sym >>> i) & 1; this.bit(p, off + m, b); m = (m << 1) | b; }
  }

  rtree(p, off, bits, sym) {
    let m = 1;
    for (let i = 0; i < bits; i++) { const b = sym & 1; sym >>>= 1; this.bit(p, off + m, b); m = (m << 1) | b; }
  }

  direct(v, n) {
    for (let i = n - 1; i >= 0; i--) {
      this.range = this.range >>> 1;
      if (Math.floor(v / Math.pow(2, i)) & 1) this.low += this.range;
      if (this.range < 0x1000000) { this.range = (this.range * 256) >>> 0; this.shiftLow(); }
    }
  }

  flush() { for (let i = 0; i < 5; i++) this.shiftLow(); }

  /** Bytes the stream would occupy if flushed now (upper bound). */
  pending() { return this.n + this.cacheSize + 5; }
}

const LEVELS = [
  // dictSize, niceLen, depth
  [1 << 18, 32, 4],
  [1 << 20, 64, 8],
  [1 << 21, 64, 16],
  [1 << 22, 96, 24],
  [1 << 22, 128, 32],
  [1 << 23, 128, 48],
  [1 << 23, 192, 64],
  [1 << 24, 273, 96],
  [1 << 25, 273, 128],
  [1 << 26, 273, 192],
];

function posSlotOf(dist) {
  if (dist < 4) return dist;
  const lg = 31 - Math.clz32(dist);
  return (lg << 1) | ((dist >>> (lg - 1)) & 1);
}

class LzmaEncoder {
  constructor(data, opts) {
    const level = Math.max(0, Math.min(9, opts.level == null ? 6 : opts.level | 0));
    const [lvDict, nice, depth] = LEVELS[level];
    this.d = data;
    this.n = data.length;
    this.lc = opts.lc == null ? 3 : opts.lc;
    this.lp = opts.lp == null ? 0 : opts.lp;
    this.pb = opts.pb == null ? 2 : opts.pb;
    let dict = opts.dictSize > 0 ? opts.dictSize : lvDict;
    // The header declares the preset (or requested) dictionary size, as xz /
    // lzma do (-0: 256 KiB ... -9: 64 MiB); the match window below is capped
    // to the input, which any decoder with that dictionary accepts.
    this.headerDictSize = Math.max(4096, Math.min(dict, 0xFFFFFFFF));
    // no point in a window larger than the input
    let need = 4096;
    while (need < this.n && need < dict) need *= 2;
    this.dictSize = Math.max(4096, Math.min(dict, need));
    this.nice = Math.min(MATCH_MAX, opts.niceLen || nice);
    this.depth = opts.depth || depth;
    let w = 1;
    while (w < Math.min(this.dictSize, Math.max(this.n, 1))) w *= 2;
    this.wMask = w - 1;
    this.maxDelta = Math.min(this.dictSize, w - 1);
    this.hashBits = Math.max(12, Math.min(20, 32 - Math.clz32(Math.max(this.n, 1)) - 1));
    this.h2 = new Int32Array(65536).fill(-1);
    this.h3 = new Int32Array(65536).fill(-1);
    this.h4 = new Int32Array(1 << this.hashBits).fill(-1);
    this.chain = new Int32Array(w);
    this.inserted = 0;
    this.mLenA = new Int32Array(300); this.mDistA = new Int32Array(300); this.mCountA = 0;
    this.mLenB = new Int32Array(300); this.mDistB = new Int32Array(300); this.mCountB = 0;
    this.cachePos = -1;
    this.rc = new RangeEncoder(Math.max(65536, Math.min(this.n + 1024, 1 << 24)));
    this.probs = newProbs(this.lc, this.lp);
    this.resetModel();
  }

  resetModel() {
    this.probs.fill(1024);
    this.state = 0;
    this.reps = [0, 0, 0, 0];
  }

  insert(pos) {
    const d = this.d;
    if (pos + 4 > this.n) return;
    const v2 = d[pos] | (d[pos + 1] << 8);
    const v3 = Math.imul(v2 | (d[pos + 2] << 16), 0x9E3779B1) >>> 16;
    const v4 = Math.imul(v2 | (d[pos + 2] << 16) | (d[pos + 3] << 24), 0x9E3779B1) >>> (32 - this.hashBits);
    this.chain[pos & this.wMask] = this.h4[v4];
    this.h4[v4] = pos;
    this.h2[v2] = pos;
    this.h3[v3] = pos;
  }

  matchLen(a, b, limit) {
    const d = this.d;
    let l = 0;
    while (l < limit && d[a + l] === d[b + l]) l++;
    return l;
  }

  // Find matches at pos (pos must equal this.inserted); inserts pos. Results in A buffers.
  find(pos, lens, dists) {
    const d = this.d;
    let count = 0;
    const avail = this.n - pos;
    const limit = avail < MATCH_MAX ? avail : MATCH_MAX;
    if (avail < 4) { this.inserted = pos + 1; return 0; }
    const v2 = d[pos] | (d[pos + 1] << 8);
    const v3 = Math.imul(v2 | (d[pos + 2] << 16), 0x9E3779B1) >>> 16;
    const v4 = Math.imul(v2 | (d[pos + 2] << 16) | (d[pos + 3] << 24), 0x9E3779B1) >>> (32 - this.hashBits);
    const maxDelta = this.maxDelta;
    const nice = this.nice;
    let best = 1;
    let c = this.h2[v2];
    let lastCand = -1;
    if (c >= 0 && pos - c <= maxDelta) {
      const l = this.matchLen(pos, c, limit);
      if (l > best) { best = l; lens[count] = l; dists[count] = pos - c - 1; count++; }
      lastCand = c;
    }
    c = this.h3[v3];
    if (c >= 0 && c !== lastCand && pos - c <= maxDelta && d[c] === d[pos]) {
      const l = this.matchLen(pos, c, limit);
      if (l > best) { best = l; lens[count] = l; dists[count] = pos - c - 1; count++; }
    }
    c = this.h4[v4];
    // insert pos now
    this.chain[pos & this.wMask] = c;
    this.h4[v4] = pos;
    this.h2[v2] = pos;
    this.h3[v3] = pos;
    this.inserted = pos + 1;
    if (best < nice) {
      let depth = this.depth;
      const chain = this.chain, wMask = this.wMask;
      while (c >= 0 && depth-- > 0) {
        const delta = pos - c;
        if (delta > maxDelta || delta <= 0) break;
        if (d[c + best] === d[pos + best] && d[c] === d[pos]) {
          const l = this.matchLen(pos, c, limit);
          if (l > best) {
            best = l; lens[count] = l; dists[count] = delta - 1; count++;
            if (l >= nice) break;
          }
        }
        const nc = chain[c & wMask];
        if (nc >= c) break;
        c = nc;
      }
    }
    return count;
  }

  // Decision for position pos. Sets this.kind (0 lit, 1 match, 2 rep, 3 shortrep), this.len, this.arg.
  decide(pos) {
    const d = this.d;
    let lens, dists, count;
    if (this.cachePos === pos) {
      // swap A/B
      let t = this.mLenA; this.mLenA = this.mLenB; this.mLenB = t;
      t = this.mDistA; this.mDistA = this.mDistB; this.mDistB = t;
      this.mCountA = this.mCountB;
      this.cachePos = -1;
    } else {
      while (this.inserted < pos) this.insert(this.inserted++);
      this.mCountA = this.find(pos, this.mLenA, this.mDistA);
    }
    lens = this.mLenA; dists = this.mDistA; count = this.mCountA;
    const avail = this.n - pos;
    if (avail < 2) { this.kind = 0; this.len = 1; return; }
    const limit = avail < MATCH_MAX ? avail : MATCH_MAX;
    const nice = this.nice;
    const reps = this.reps;
    let repLen = 0, repIdx = 0;
    for (let i = 0; i < 4; i++) {
      const src = pos - reps[i] - 1;
      if (src < 0) continue;
      if (d[src] !== d[pos] || d[src + 1] !== d[pos + 1]) continue;
      const l = this.matchLen(pos, src, limit);
      if (l >= nice) { this.kind = 2; this.len = l; this.arg = i; return; }
      if (l > repLen) { repLen = l; repIdx = i; }
    }
    let mainLen = 0, mainDist = 0;
    if (count > 0) {
      mainLen = lens[count - 1];
      mainDist = dists[count - 1];
      if (mainLen >= nice) { this.kind = 1; this.len = mainLen; this.arg = mainDist; return; }
      while (count > 1 && mainLen === lens[count - 2] + 1) {
        if (!((mainDist >>> 7) > dists[count - 2])) break;
        count--;
        mainLen = lens[count - 1];
        mainDist = dists[count - 1];
      }
      if (mainLen === 2 && mainDist >= 0x80) mainLen = 1;
    }
    if (repLen >= 2) {
      if (repLen + 1 >= mainLen || (repLen + 2 >= mainLen && mainDist >= (1 << 9)) || (repLen + 3 >= mainLen && mainDist >= (1 << 15))) {
        this.kind = 2; this.len = repLen; this.arg = repIdx; return;
      }
    }
    if (mainLen < 2 || avail <= 2) {
      this.lit(pos);
      return;
    }
    // look ahead one byte
    while (this.inserted < pos + 1) this.insert(this.inserted++);
    this.mCountB = this.find(pos + 1, this.mLenB, this.mDistB);
    this.cachePos = pos + 1;
    if (this.mCountB > 0) {
      const newLen = this.mLenB[this.mCountB - 1];
      const newDist = this.mDistB[this.mCountB - 1];
      if ((newLen >= mainLen && newDist < mainDist)
        || (newLen === mainLen + 1 && !((newDist >>> 7) > mainDist))
        || newLen > mainLen + 1
        || (newLen + 1 >= mainLen && mainLen >= 3 && (mainDist >>> 7) > newDist)) {
        this.lit(pos);
        return;
      }
    }
    const lim2 = Math.max(mainLen - 1, 2);
    for (let i = 0; i < 4; i++) {
      const src = pos + 1 - reps[i] - 1;
      if (src < 0) continue;
      if (pos + 1 + lim2 <= this.n && this.matchLen(pos + 1, src, lim2) === lim2) { this.lit(pos); return; }
    }
    this.kind = 1; this.len = mainLen; this.arg = mainDist;
  }

  lit(pos) {
    const src = pos - this.reps[0] - 1;
    if (src >= 0 && this.d[src] === this.d[pos] && this.state >= 7) { this.kind = 3; this.len = 1; return; }
    this.kind = 0; this.len = 1;
  }

  encodeLen(base, len, posState) {
    const rc = this.rc, P = this.probs;
    const l = len - 2;
    if (l < 8) { rc.bit(P, base, 0); rc.tree(P, base + 2 + (posState << 3), 3, l); }
    else if (l < 16) { rc.bit(P, base, 1); rc.bit(P, base + 1, 0); rc.tree(P, base + 130 + (posState << 3), 3, l - 8); }
    else { rc.bit(P, base, 1); rc.bit(P, base + 1, 1); rc.tree(P, base + 258, 8, l - 16); }
  }

  /** Encode the decision at pos; rel = position relative to the dictionary start (for posState). */
  emit(pos) {
    const rc = this.rc, P = this.probs, d = this.d;
    const posState = pos & ((1 << this.pb) - 1);
    const st = this.state;
    const reps = this.reps;
    if (this.kind === 0) {
      rc.bit(P, IS_MATCH + (st << 4) + posState, 0);
      const prev = pos > 0 ? d[pos - 1] : 0;
      const base = LITERAL + 0x300 * (((pos & ((1 << this.lp) - 1)) << this.lc) + (prev >>> (8 - this.lc)));
      const byte = d[pos];
      if (st < 7) {
        rc.tree(P, base, 8, byte);
        this.state = st < 4 ? 0 : st - 3;
      } else {
        let matchByte = d[pos - reps[0] - 1] << 1;
        let offset = 0x100;
        let sym = 1;
        for (let i = 7; i >= 0; i--) {
          const bit = (byte >>> i) & 1;
          const matchBit = matchByte & offset;
          matchByte <<= 1;
          rc.bit(P, base + offset + matchBit + sym, bit);
          sym = (sym << 1) | bit;
          if (bit) offset = matchBit; else offset ^= matchBit;
        }
        this.state = st < 10 ? st - 3 : st - 6;
      }
      return;
    }
    rc.bit(P, IS_MATCH + (st << 4) + posState, 1);
    if (this.kind === 1) {
      rc.bit(P, IS_REP + st, 0);
      const len = this.len, dist = this.arg;
      this.encodeLen(LEN, len, posState);
      const lenState = len - 2 < 3 ? len - 2 : 3;
      const slot = posSlotOf(dist);
      rc.tree(P, POS_SLOT + (lenState << 6), 6, slot);
      if (slot >= 4) {
        const nd = (slot >>> 1) - 1;
        const base = (2 | (slot & 1)) << nd;
        const red = dist - base;
        if (slot < 14) rc.rtree(P, SPEC_POS + base - slot - 1, nd, red);
        else { rc.direct(red >>> 4, nd - 4); rc.rtree(P, ALIGN, 4, red & 15); }
      }
      reps[3] = reps[2]; reps[2] = reps[1]; reps[1] = reps[0]; reps[0] = dist;
      this.state = st < 7 ? 7 : 10;
      return;
    }
    rc.bit(P, IS_REP + st, 1);
    if (this.kind === 3) {
      rc.bit(P, IS_REP_G0 + st, 0);
      rc.bit(P, IS_REP0_LONG + (st << 4) + posState, 0);
      this.state = st < 7 ? 9 : 11;
      return;
    }
    const idx = this.arg;
    if (idx === 0) {
      rc.bit(P, IS_REP_G0 + st, 0);
      rc.bit(P, IS_REP0_LONG + (st << 4) + posState, 1);
    } else {
      rc.bit(P, IS_REP_G0 + st, 1);
      const dist = reps[idx];
      if (idx === 1) rc.bit(P, IS_REP_G1 + st, 0);
      else {
        rc.bit(P, IS_REP_G1 + st, 1);
        rc.bit(P, IS_REP_G2 + st, idx === 3 ? 1 : 0);
        if (idx === 3) reps[3] = reps[2];
        reps[2] = reps[1];
      }
      reps[1] = reps[0];
      reps[0] = dist;
    }
    this.encodeLen(REP_LEN, this.len, posState);
    this.state = st < 7 ? 8 : 11;
  }

  propsByte() { return (this.pb * 5 + this.lp) * 9 + this.lc; }
}

/** .lzma alone: header with known size, no end marker. */
export function lzmaAloneCompress(bytes, opts = {}) {
  const enc = new LzmaEncoder(bytes, opts);
  const n = bytes.length;
  const rc = enc.rc;
  let pos = 0;
  while (pos < n) {
    enc.decide(pos);
    enc.emit(pos);
    pos += enc.len;
  }
  rc.flush();
  const out = new Uint8Array(13 + rc.n);
  out[0] = enc.propsByte();
  const ds = enc.headerDictSize;
  out[1] = ds & 0xff; out[2] = (ds >>> 8) & 0xff; out[3] = (ds >>> 16) & 0xff; out[4] = (ds >>> 24) & 0xff;
  let sz = n;
  for (let i = 0; i < 8; i++) { out[5 + i] = sz % 256; sz = Math.floor(sz / 256); }
  out.set(rc.buf.subarray(0, rc.n), 13);
  return out;
}

function dictPropFor(size) {
  for (let p = 0; p < 40; p++) if (lzma2DictSize(p) >= size) return p;
  return 40;
}

/** Raw LZMA2 chunk stream (ends with 0x00). Returns { data, dictProp }. */
export function lzma2Compress(bytes, opts = {}) {
  const enc = new LzmaEncoder(bytes, opts);
  if (enc.lc + enc.lp > 4) throw new CompressError('LZMA2 requires lc + lp <= 4');
  const n = bytes.length;
  const rc = enc.rc;
  const parts = [];
  let total = 0;
  const push = (a) => { parts.push(a); total += a.length; };
  let pos = 0;
  let first = true, needProps = true, needStateReset = false;
  const MAX_UNC = (1 << 21) - MATCH_MAX - 1;
  const MAX_COMP = 65536 - 64;
  while (pos < n) {
    const start = pos;
    rc.reset();
    while (pos < n && pos - start < MAX_UNC && rc.pending() < MAX_COMP) {
      enc.decide(pos);
      if (pos - start + enc.len > (1 << 21)) {
        // keep the chunk within 2 MiB: shorten the decision
        enc.kind = 0; enc.len = 1;
        if (enc.cachePos === pos + 1) { /* cache stays valid */ }
      }
      enc.emit(pos);
      pos += enc.len;
    }
    rc.flush();
    const unc = pos - start;
    const comp = rc.n;
    if (comp + 6 >= unc + 3 * Math.ceil(unc / 65536)) {
      for (let s = start; s < pos; s += 65536) {
        const e = Math.min(pos, s + 65536);
        const h = new Uint8Array(3);
        h[0] = first ? 1 : 2;
        h[1] = ((e - s - 1) >>> 8) & 0xff; h[2] = (e - s - 1) & 0xff;
        push(h);
        push(bytes.subarray(s, e));
        if (first) { first = false; needProps = true; }
      }
      enc.resetModel();
      needStateReset = true;
    } else {
      const reset = first ? 3 : needProps ? 2 : needStateReset ? 1 : 0;
      const h = new Uint8Array(reset >= 2 ? 6 : 5);
      h[0] = 0x80 | (reset << 5) | (((unc - 1) >>> 16) & 0x1f);
      h[1] = ((unc - 1) >>> 8) & 0xff; h[2] = (unc - 1) & 0xff;
      h[3] = ((comp - 1) >>> 8) & 0xff; h[4] = (comp - 1) & 0xff;
      if (reset >= 2) h[5] = enc.propsByte();
      push(h);
      push(rc.buf.slice(0, comp));
      first = false; needProps = false; needStateReset = false;
    }
  }
  push(new Uint8Array([0]));
  const data = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { data.set(p, o); o += p.length; }
  return { data, dictProp: dictPropFor(enc.headerDictSize), dictSize: enc.headerDictSize };
}

function vli(v) {
  const a = [];
  while (v >= 0x80) { a.push((v % 128) | 0x80); v = Math.floor(v / 128); }
  a.push(v);
  return a;
}

const CHECK_IDS = { none: 0, crc32: 1, crc64: 4, sha256: 10 };

export function xzCompress(bytes, opts = {}) {
  const checkName = (opts.check || 'crc64').toLowerCase();
  const checkType = CHECK_IDS[checkName];
  if (checkType == null) throw new CompressError(`unknown XZ check type "${opts.check}" (use none, crc32, crc64 or sha256)`);
  const cSize = checkSize(checkType);
  const parts = [];
  const flags = [0, checkType];
  const sh = [...XZ_MAGIC, ...flags];
  const shc = crc32(new Uint8Array(flags));
  sh.push(shc & 0xff, (shc >>> 8) & 0xff, (shc >>> 16) & 0xff, shc >>> 24);
  parts.push(new Uint8Array(sh));
  const records = [];
  if (bytes.length > 0) {
    const lz = lzma2Compress(bytes, opts);
    const hdr = [0, 0xC0, ...vli(lz.data.length), ...vli(bytes.length), 0x21, 1, lz.dictProp];
    while ((hdr.length + 4) % 4 !== 0) hdr.push(0);
    hdr[0] = (hdr.length + 4) / 4 - 1;
    const hc = crc32(new Uint8Array(hdr));
    hdr.push(hc & 0xff, (hc >>> 8) & 0xff, (hc >>> 16) & 0xff, hc >>> 24);
    parts.push(new Uint8Array(hdr));
    parts.push(lz.data);
    const pad = (4 - (lz.data.length % 4)) % 4;
    if (pad) parts.push(new Uint8Array(pad));
    if (cSize) {
      const hex = computeCheck(checkType, bytes, 0, bytes.length);
      const ck = new Uint8Array(cSize);
      for (let i = 0; i < cSize; i++) ck[i] = parseInt(hex.substr(i * 2, 2), 16);
      parts.push(ck);
    }
    records.push([hdr.length + lz.data.length + cSize, bytes.length]);
  }
  const idx = [0, ...vli(records.length)];
  for (const [u, n] of records) idx.push(...vli(u), ...vli(n));
  while (idx.length % 4 !== 0) idx.push(0);
  const ic = crc32(new Uint8Array(idx));
  idx.push(ic & 0xff, (ic >>> 8) & 0xff, (ic >>> 16) & 0xff, ic >>> 24);
  parts.push(new Uint8Array(idx));
  const bw = idx.length / 4 - 1;
  const ft = [bw & 0xff, (bw >>> 8) & 0xff, (bw >>> 16) & 0xff, bw >>> 24, ...flags];
  const fc = crc32(new Uint8Array(ft));
  parts.push(new Uint8Array([fc & 0xff, (fc >>> 8) & 0xff, (fc >>> 16) & 0xff, fc >>> 24, ...ft, 0x59, 0x5A]));
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
