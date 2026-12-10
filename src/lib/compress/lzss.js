// LZSS codecs: Okumura LZSS.C (also Apple complzss), Nintendo LZ77 types 0x10
// and 0x11, and a custom parameterisation of the flag-byte LZSS family.

import { OutBuf, CompressError, OutputLimitError, fail, hexOff, DEFAULT_LIMIT } from './common.js';

const OKUMURA = {
  windowBits: 12, lengthBits: 4, threshold: 2, fill: 0x20, initPos: null,
  flagOrder: 'lsb', literalBit: 1, offsetMode: 'absolute', layout: 'okumura',
};

/** Resolve a custom/okumura configuration with defaults and validation. */
export function lzssConfig(opts = {}) {
  const preset = opts.preset || 'okumura';
  const src = preset === 'okumura' ? { ...OKUMURA } : { ...OKUMURA, ...stripUndef(opts) };
  const wb = int(src.windowBits, 12), lb = int(src.lengthBits, 4);
  const layout = src.layout || 'okumura';
  if (layout === 'okumura') {
    if (wb !== 12 || lb !== 4) throw new CompressError('the "okumura" token layout needs 12 window bits and 4 length bits; use layout "be" or "le" for other splits', null, 'param');
  } else if (layout === 'be' || layout === 'le') {
    if (wb + lb !== 16 || wb < 1 || lb < 1) throw new CompressError(`window bits + length bits must be 16 for a 2-byte token (got ${wb} + ${lb})`, null, 'param');
  } else {
    throw new CompressError(`unknown token layout "${layout}" (expected okumura, be or le)`, null, 'param');
  }
  const threshold = int(src.threshold, 2);
  if (threshold < 0 || threshold > 16) throw new CompressError(`threshold must be 0..16, got ${src.threshold}`, null, 'param');
  const N = 1 << wb;
  const minMatch = threshold + 1;
  const maxMatch = (1 << lb) - 1 + minMatch;
  const F = maxMatch;
  let initPos = src.initPos == null || src.initPos === '' ? N - F : int(src.initPos, N - F);
  initPos = ((initPos % N) + N) % N;
  const fill = int(src.fill, 0x20) & 0xff;
  const flagOrder = src.flagOrder === 'msb' ? 'msb' : 'lsb';
  const literalBit = Number(src.literalBit) === 0 ? 0 : 1;
  const offsetMode = src.offsetMode === 'relative' ? 'relative' : 'absolute';
  return { preset, windowBits: wb, lengthBits: lb, N, mask: N - 1, threshold, minMatch, maxMatch, F, initPos, fill, flagOrder, literalBit, offsetMode, layout };
}

function stripUndef(o) {
  const r = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '') r[k] = v;
  return r;
}
function int(v, d) {
  if (v === undefined || v === null || v === '') return d;
  const n = typeof v === 'string' && /^0x/i.test(v.trim()) ? parseInt(v, 16) : Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : d;
}

// ---------------------------------------------------------------------------
// Flag-byte LZSS (okumura / custom)
// ---------------------------------------------------------------------------
function flagDecode(bytes, cfg, opts) {
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  const want = opts.outputSize == null || opts.outputSize === '' || Number(opts.outputSize) < 0 ? null : Number(opts.outputSize);
  const { N, mask, minMatch, lengthBits, layout, offsetMode, literalBit } = cfg;
  const lsb = cfg.flagOrder === 'lsb';
  const ring = new Uint8Array(N).fill(cfg.fill);
  let r = cfg.initPos;
  const out = new OutBuf(limit, want != null ? Math.min(want, limit) : Math.min(limit, bytes.length * 3));
  const end = bytes.length;
  let ip = 0, flags = 0, bits = 0, literals = 0, matches = 0;
  const lenMask = (1 << lengthBits) - 1;
  for (;;) {
    if (want != null && out.pos >= want) break;
    if (bits === 0) {
      if (ip >= end) break;
      flags = bytes[ip++]; bits = 8;
    }
    const bit = lsb ? (flags & 1) : ((flags >> 7) & 1);
    flags = lsb ? flags >> 1 : (flags << 1) & 0xff;
    bits--;
    if (ip >= end) break; // unused flag bits at the end of the stream
    out.inOffset = ip;
    if (bit === literalBit) {
      const c = bytes[ip++];
      out.push(c);
      ring[r] = c; r = (r + 1) & mask;
      literals++;
    } else {
      if (ip + 1 >= end) fail(`truncated input: match token at offset ${hexOff(ip)} needs 2 bytes but only 1 remains`, ip);
      const b0 = bytes[ip], b1 = bytes[ip + 1];
      let off, lenField;
      if (layout === 'okumura') { off = b0 | ((b1 & 0xf0) << 4); lenField = b1 & 0x0f; }
      else {
        const v = layout === 'be' ? (b0 << 8) | b1 : b0 | (b1 << 8);
        off = v >>> lengthBits; lenField = v & lenMask;
      }
      const len = lenField + minMatch;
      const src = offsetMode === 'absolute' ? off : (r - (off + 1)) & mask;
      if (want != null && out.pos + len > want) {
        fail(`match of ${len} bytes at offset ${hexOff(ip)} runs past the declared output size ${want}`, ip);
      }
      ip += 2;
      out.ensure(len);
      const ob = out.buf;
      let op = out.pos;
      for (let k = 0; k < len; k++) {
        const c = ring[(src + k) & mask];
        ob[op++] = c;
        ring[r] = c; r = (r + 1) & mask;
      }
      out.pos = op;
      matches++;
    }
  }
  if (want != null && out.pos < want) {
    fail(`truncated input: stream ends at offset ${hexOff(end)} after ${out.pos} of ${want} declared output bytes`, end);
  }
  return { data: out.result(), consumed: ip, info: { preset: cfg.preset, literals, matches, config: publicCfg(cfg) } };
}

function publicCfg(c) {
  return {
    windowBits: c.windowBits, lengthBits: c.lengthBits, threshold: c.threshold, minMatch: c.minMatch, maxMatch: c.maxMatch,
    fill: c.fill, initPos: c.initPos, flagOrder: c.flagOrder, literalBit: c.literalBit, offsetMode: c.offsetMode, layout: c.layout,
  };
}

// Hash-chain matcher over a virtual buffer (fill prefix + data).
class Matcher {
  constructor(buf, maxDist, minMatch, maxChain = 256) {
    this.buf = buf;
    this.maxDist = maxDist;
    this.minMatch = minMatch;
    this.hlen = Math.min(3, Math.max(2, minMatch));
    this.head = new Int32Array(1 << 16).fill(-1);
    this.prev = new Int32Array(buf.length);
    this.maxChain = maxChain;
  }
  hash(i) {
    const b = this.buf;
    return this.hlen === 3
      ? ((b[i] << 8) ^ (b[i + 1] << 4) ^ b[i + 2] ^ (b[i] << 13)) & 0xffff
      : ((b[i] << 8) | b[i + 1]) & 0xffff;
  }
  insert(i) {
    if (i + this.hlen > this.buf.length) return;
    const h = this.hash(i);
    this.prev[i] = this.head[h];
    this.head[h] = i;
  }
  // Longest match for position i (i must not be inserted yet). Returns [len, dist].
  find(i, maxLen) {
    const b = this.buf;
    if (i + this.hlen > b.length || maxLen < this.minMatch) return [0, 0];
    let cand = this.head[this.hash(i)];
    let best = 0, bestDist = 0, chain = this.maxChain;
    const lim = i - this.maxDist;
    while (cand >= 0 && cand >= lim && chain-- > 0) {
      if (b[cand + best] === b[i + best] && b[cand] === b[i]) {
        let l = 0;
        while (l < maxLen && b[cand + l] === b[i + l]) l++;
        if (l > best) { best = l; bestDist = i - cand; if (l >= maxLen) break; }
      }
      cand = this.prev[cand];
    }
    return best >= this.minMatch ? [best, bestDist] : [0, 0];
  }
}

class TokenWriter {
  constructor(hint) {
    this.buf = new Uint8Array(Math.max(64, hint));
    this.pos = 0;
  }
  ensure(n) {
    if (this.pos + n > this.buf.length) {
      let c = this.buf.length * 2;
      while (c < this.pos + n) c *= 2;
      const nb = new Uint8Array(c); nb.set(this.buf); this.buf = nb;
    }
  }
  result() { return this.buf.slice(0, this.pos); }
}

function flagEncode(bytes, cfg) {
  const { N, mask, minMatch, maxMatch, lengthBits, layout, offsetMode, literalBit } = cfg;
  const lsb = cfg.flagOrder === 'lsb';
  // Absolute ring offsets: stay out of the look-ahead area like LZSS.C (N - F).
  const maxDist = offsetMode === 'absolute' ? N - cfg.F : N;
  const pre = maxDist;
  const vb = new Uint8Array(pre + bytes.length);
  vb.fill(cfg.fill, 0, pre);
  vb.set(bytes, pre);
  const m = new Matcher(vb, maxDist, minMatch);
  for (let i = 0; i < pre; i++) m.insert(i);
  const w = new TokenWriter(bytes.length + (bytes.length >> 3) + 16);
  let flagPos = -1, flagCount = 8, flags = 0;
  const flushFlag = () => { if (flagPos >= 0) w.buf[flagPos] = flags; };
  const startItem = (isLit) => {
    if (flagCount === 8) {
      flushFlag();
      w.ensure(1); flagPos = w.pos++; flags = 0; flagCount = 0;
    }
    const bit = isLit ? literalBit : 1 - literalBit;
    if (bit) flags |= lsb ? (1 << flagCount) : (0x80 >> flagCount);
    flagCount++;
  };
  let i = pre;
  const end = vb.length;
  while (i < end) {
    const [len, dist] = m.find(i, Math.min(maxMatch, end - i));
    const r = (cfg.initPos + (i - pre)) & mask;
    if (len >= minMatch) {
      startItem(false);
      const off = offsetMode === 'absolute' ? (r - dist) & mask : dist - 1;
      const lf = len - minMatch;
      w.ensure(2);
      if (layout === 'okumura') { w.buf[w.pos++] = off & 0xff; w.buf[w.pos++] = ((off >> 4) & 0xf0) | lf; }
      else {
        const v = (off << lengthBits) | lf;
        if (layout === 'be') { w.buf[w.pos++] = (v >> 8) & 0xff; w.buf[w.pos++] = v & 0xff; }
        else { w.buf[w.pos++] = v & 0xff; w.buf[w.pos++] = (v >> 8) & 0xff; }
      }
      for (let k = 0; k < len; k++) m.insert(i + k);
      i += len;
    } else {
      startItem(true);
      w.ensure(1);
      w.buf[w.pos++] = vb[i];
      m.insert(i);
      i++;
    }
  }
  flushFlag();
  return w.result();
}

// ---------------------------------------------------------------------------
// Nintendo LZ77 type 0x10 / 0x11
// ---------------------------------------------------------------------------
function ninHeader(bytes, type) {
  if (bytes.length < 4) fail(`truncated input: header needs 4 bytes, got ${bytes.length}`, 0);
  if (bytes[0] !== type) fail(`not an LZ${type === 0x10 ? '10' : '11'} stream: expected type byte 0x${type.toString(16)}, found 0x${bytes[0].toString(16).padStart(2, '0')}`, 0);
  let size = bytes[1] | (bytes[2] << 8) | (bytes[3] << 16);
  let p = 4;
  if (size === 0) {
    // Size 0 introduces a 32-bit extended size; a bare 4-byte header is an empty stream.
    if (bytes.length === 4) return { size: 0, p: 4 };
    if (bytes.length < 8) fail('truncated input: extended size header needs 8 bytes', 4);
    size = (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0;
    p = 8;
  }
  return { size, p };
}

function ninDecode(bytes, type, opts) {
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  const { size, p: start } = ninHeader(bytes, type);
  if (size > limit) {
    throw new OutputLimitError(limit, 0, 1);
  }
  const out = new OutBuf(limit, Math.max(1, size));
  out.ensure(size);
  const b = out.buf;
  let op = 0, ip = start;
  const end = bytes.length;
  let literals = 0, matches = 0;
  const trunc = () => fail(`truncated input: stream ends at offset ${hexOff(end)} after ${op} of ${size} declared output bytes`, Math.min(ip, end));
  while (op < size) {
    if (ip >= end) trunc();
    const flags = bytes[ip++];
    for (let k = 0; k < 8 && op < size; k++) {
      if (flags & (0x80 >> k)) {
        const at = ip;
        let len, disp;
        if (ip + 1 >= end) trunc();
        const b0 = bytes[ip];
        if (type === 0x10) {
          len = (b0 >> 4) + 3;
          disp = (((b0 & 0xf) << 8) | bytes[ip + 1]) + 1;
          ip += 2;
        } else {
          const ind = b0 >> 4;
          if (ind === 0) {
            if (ip + 2 >= end) trunc();
            len = (((b0 & 0xf) << 4) | (bytes[ip + 1] >> 4)) + 0x11;
            disp = (((bytes[ip + 1] & 0xf) << 8) | bytes[ip + 2]) + 1;
            ip += 3;
          } else if (ind === 1) {
            if (ip + 3 >= end) trunc();
            len = (((b0 & 0xf) << 12) | (bytes[ip + 1] << 4) | (bytes[ip + 2] >> 4)) + 0x111;
            disp = (((bytes[ip + 2] & 0xf) << 8) | bytes[ip + 3]) + 1;
            ip += 4;
          } else {
            len = ind + 1;
            disp = (((b0 & 0xf) << 8) | bytes[ip + 1]) + 1;
            ip += 2;
          }
        }
        if (disp > op) fail(`match at offset ${hexOff(at)} reaches ${disp} bytes back but only ${op} bytes have been produced`, at);
        if (op + len > size) fail(`match of ${len} bytes at offset ${hexOff(at)} runs past the declared size ${size}`, at);
        let s = op - disp;
        for (let j = 0; j < len; j++) b[op++] = b[s++];
        matches++;
      } else {
        if (ip >= end) trunc();
        b[op++] = bytes[ip++];
        literals++;
      }
    }
  }
  out.pos = op;
  return { data: out.result(), consumed: ip, info: { preset: type === 0x10 ? 'lz10' : 'lz11', declaredSize: size, literals, matches } };
}

function ninEncode(bytes, type) {
  const size = bytes.length;
  const hdr = size <= 0xffffff && size > 0
    ? [type, size & 0xff, (size >> 8) & 0xff, (size >> 16) & 0xff]
    : [type, 0, 0, 0, size & 0xff, (size >>> 8) & 0xff, (size >>> 16) & 0xff, (size >>> 24) & 0xff];
  if (size === 0) hdr.length = 4; // empty: 24-bit size 0, no extended field
  const maxMatch = type === 0x10 ? 18 : 0x10110;
  const m = new Matcher(bytes, 4096, 3, 128);
  const w = new TokenWriter(size + (size >> 3) + 16);
  w.ensure(hdr.length);
  for (const x of hdr) w.buf[w.pos++] = x;
  let i = 0, flagPos = -1, flagCount = 8;
  while (i < size) {
    if (flagCount === 8) { w.ensure(1); flagPos = w.pos++; w.buf[flagPos] = 0; flagCount = 0; }
    const [len, dist] = m.find(i, Math.min(maxMatch, size - i));
    if (len >= 3) {
      w.buf[flagPos] |= 0x80 >> flagCount;
      const d = dist - 1;
      w.ensure(4);
      if (type === 0x10) {
        w.buf[w.pos++] = ((len - 3) << 4) | (d >> 8);
        w.buf[w.pos++] = d & 0xff;
      } else if (len <= 0x10) {
        w.buf[w.pos++] = ((len - 1) << 4) | (d >> 8);
        w.buf[w.pos++] = d & 0xff;
      } else if (len <= 0x110) {
        const l = len - 0x11;
        w.buf[w.pos++] = l >> 4;
        w.buf[w.pos++] = ((l & 0xf) << 4) | (d >> 8);
        w.buf[w.pos++] = d & 0xff;
      } else {
        const l = len - 0x111;
        w.buf[w.pos++] = 0x10 | (l >> 12);
        w.buf[w.pos++] = (l >> 4) & 0xff;
        w.buf[w.pos++] = ((l & 0xf) << 4) | (d >> 8);
        w.buf[w.pos++] = d & 0xff;
      }
      for (let k = 0; k < len; k++) m.insert(i + k);
      i += len;
    } else {
      w.ensure(1);
      w.buf[w.pos++] = bytes[i];
      m.insert(i);
      i++;
    }
    flagCount++;
  }
  // Pad to a 4-byte boundary as the reference tools do.
  while (w.pos % 4) { w.ensure(1); w.buf[w.pos++] = 0; }
  return w.result();
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
export function lzssDecompress(bytes, opts = {}) {
  const preset = opts.preset || 'okumura';
  if (preset === 'lz10') return ninDecode(bytes, 0x10, opts);
  if (preset === 'lz11') return ninDecode(bytes, 0x11, opts);
  if (preset !== 'okumura' && preset !== 'custom') throw new CompressError(`unknown LZSS preset "${preset}" (expected okumura, lz10, lz11 or custom)`, null, 'param');
  return flagDecode(bytes, lzssConfig(opts), opts);
}

export function lzssCompress(bytes, opts = {}) {
  const preset = opts.preset || 'okumura';
  if (preset === 'lz10') return ninEncode(bytes, 0x10);
  if (preset === 'lz11') return ninEncode(bytes, 0x11);
  if (preset !== 'okumura' && preset !== 'custom') throw new CompressError(`unknown LZSS preset "${preset}" (expected okumura, lz10, lz11 or custom)`, null, 'param');
  return flagEncode(bytes, lzssConfig(opts));
}
