// LZW codecs: Unix compress(1) .Z, GIF, TIFF and PDF LZWDecode.
// .Z: LSB-first codes, 9..maxbits, CLEAR=256 in block mode, and the classic
// group alignment (after a width change or CLEAR the stream skips to the next
// multiple of n_bits*8 bits of the old width, counted from the last such point).
// GIF: LSB-first, clear = 2^minCodeSize, EOI = clear+1, 12-bit max, deferred clear.
// TIFF / PDF: MSB-first, clear 256, EOI 257, early change (TIFF 1, PDF EarlyChange).

import { OutBuf, CompressError, fail, hexOff, DEFAULT_LIMIT } from './common.js';

// ---------------------------------------------------------------------------
// Bit reading
// ---------------------------------------------------------------------------
function readLSB(b, p, n) {
  const i = p >>> 3;
  const w = (b[i] | ((b[i + 1] | 0) << 8) | ((b[i + 2] | 0) << 16)) >>> 0;
  return (w >>> (p & 7)) & ((1 << n) - 1);
}

function readMSB(b, p, n) {
  const i = p >>> 3;
  const w = ((b[i] << 16) | ((b[i + 1] | 0) << 8) | (b[i + 2] | 0)) >>> 0;
  return (w >>> (24 - (p & 7) - n)) & ((1 << n) - 1);
}

class BitWriter {
  constructor(msb, hint = 1024) {
    this.msb = msb;
    this.buf = new Uint8Array(Math.max(64, hint));
    this.pos = 0; // bit position
  }
  grow(bits) {
    const needBytes = ((this.pos + bits + 7) >>> 3) + 4;
    if (needBytes > this.buf.length) {
      let cap = this.buf.length * 2;
      while (cap < needBytes) cap *= 2;
      const nb = new Uint8Array(cap);
      nb.set(this.buf);
      this.buf = nb;
    }
  }
  write(code, n) {
    this.grow(n);
    const b = this.buf;
    if (this.msb) {
      for (let k = n - 1; k >= 0; k--) {
        if ((code >>> k) & 1) b[this.pos >>> 3] |= 0x80 >>> (this.pos & 7);
        this.pos++;
      }
    } else {
      let p = this.pos;
      let v = code;
      let left = n;
      while (left > 0) {
        const i = p >>> 3, sh = p & 7;
        const take = Math.min(8 - sh, left);
        b[i] |= (v & ((1 << take) - 1)) << sh;
        v >>>= take; left -= take; p += take;
      }
      this.pos = p;
    }
  }
  alignTo(base, group) {
    const rel = this.pos - base;
    const r = rel % group;
    if (r) { this.grow(group - r); this.pos += group - r; }
  }
  bytes() {
    return this.buf.slice(0, (this.pos + 7) >>> 3);
  }
}

// Writes the string for `code` (chain prefix/suffix) to out; returns first byte.
function emitString(out, code, prefix, suffix, length) {
  const L = length[code];
  out.ensure(L);
  const b = out.buf;
  let p = out.pos + L - 1;
  let c = code;
  while (c >= 0 && p >= out.pos) {
    b[p--] = suffix[c];
    c = prefix[c];
  }
  out.pos += L;
  return b[out.pos - L];
}

// ---------------------------------------------------------------------------
// Unix compress(1) .Z
// ---------------------------------------------------------------------------
function zDecompress(bytes, opts) {
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  if (bytes.length < 3) fail(`truncated input: .Z header needs 3 bytes, got ${bytes.length}`, 0);
  if (bytes[0] !== 0x1f || bytes[1] !== 0x9d) {
    fail(`not a compress(1) .Z stream: expected magic 1F 9D, found ${bytes[0].toString(16).padStart(2, '0').toUpperCase()} ${bytes[1].toString(16).padStart(2, '0').toUpperCase()}`, 0);
  }
  const flags = bytes[2];
  const maxbits = flags & 0x1f;
  const block = (flags & 0x80) !== 0;
  if (flags & 0x60) fail(`reserved flag bits set in .Z header byte 0x${flags.toString(16)}`, 2);
  if (maxbits < 9 || maxbits > 16) fail(`unsupported .Z max code width ${maxbits} bits (expected 9..16)`, 2);
  const maxmax = 1 << maxbits;
  const prefix = new Int32Array(maxmax);
  const suffix = new Uint8Array(maxmax);
  const length = new Int32Array(maxmax);
  for (let i = 0; i < 256; i++) { prefix[i] = -1; suffix[i] = i; length[i] = 1; }

  const out = new OutBuf(limit, Math.min(limit, bytes.length * 4));
  const total = bytes.length * 8;
  let pos = 24, base = 24;
  let n = 9;
  // compress(1) starts with maxcode 511 even for -b 9, so a full 9-bit table widens
  // codes to 10 bits; uncompress mirrors this, and so do we.
  let maxcode = (1 << n) - 1;
  let free = block ? 257 : 256;
  let old = -1, fin = 0;
  let codes = 0, clears = 0;
  // .Z has no end marker: the stream ends where the input ends. When other data
  // follows, the first impossible code marks the end (codes read from the trailing
  // bytes before that point cannot be told apart and stay in the output).
  let goodBits = 24, goodOut = 0, stoppedAt = null;
  const stopOr = (msg, at) => {
    if (codes <= 1) fail(msg, at);
    stoppedAt = { offset: Math.ceil(goodBits / 8), reason: msg };
  };
  for (;;) {
    if (free > maxcode) {
      const g = n * 8;
      const r = (pos - base) % g;
      if (r) pos += g - r;
      base = pos;
      n++;
      maxcode = n === maxbits ? maxmax : (1 << n) - 1;
    }
    if (pos + n > total) break;
    const codeAt = pos;
    const code = readLSB(bytes, pos, n);
    pos += n;
    codes++;
    out.inOffset = codeAt >>> 3;
    if (old === -1) {
      if (code >= 256) { stopOr(`invalid first code ${code} (must be a literal below 256) at bit ${codeAt}`, codeAt >>> 3); break; }
      out.push(code);
      old = code; fin = code;
      goodBits = pos; goodOut = out.pos;
      continue;
    }
    if (code === 256 && block) {
      clears++;
      const g = n * 8;
      const r = (pos - base) % g;
      if (r) pos += g - r;
      base = pos;
      n = 9;
      maxcode = (1 << n) - 1;
      free = 257;
      old = -1;
      goodBits = pos; goodOut = out.pos;
      continue;
    }
    if (code < free) {
      fin = emitString(out, code, prefix, suffix, length);
    } else if (code === free) {
      const f = emitString(out, old, prefix, suffix, length);
      out.push(fin);
      fin = f;
    } else {
      stopOr(`invalid code ${code} (next free code is ${free}) at bit ${codeAt}`, codeAt >>> 3);
      break;
    }
    if (free < maxmax) {
      prefix[free] = old; suffix[free] = fin; length[free] = length[old] + 1;
      free++;
    }
    old = code;
    goodBits = pos; goodOut = out.pos;
  }
  if (stoppedAt) out.pos = goodOut;
  const consumed = stoppedAt ? stoppedAt.offset : bytes.length;
  return {
    data: out.result(),
    consumed,
    info: { variant: 'compress', maxBits: maxbits, blockMode: block, codes, clears, trailing: bytes.length - consumed, stoppedAt },
  };
}

// Open-addressing dictionary keyed by (prefix code, byte) with generation stamps.
class Dict {
  constructor(bits = 18) {
    this.size = 1 << bits;
    this.mask = this.size - 1;
    this.keys = new Int32Array(this.size);
    this.vals = new Int32Array(this.size);
    this.gen = new Uint32Array(this.size);
    this.g = 1;
  }
  clear() { this.g++; }
  slot(key) {
    let h = (Math.imul(key, 0x9E3779B1) >>> 14) & this.mask;
    while (this.gen[h] === this.g && this.keys[h] !== key) h = (h + 1) & this.mask;
    return h;
  }
  get(key) {
    const h = this.slot(key);
    return this.gen[h] === this.g ? this.vals[h] : -1;
  }
  set(key, v) {
    const h = this.slot(key);
    this.gen[h] = this.g; this.keys[h] = key; this.vals[h] = v;
  }
}

function zCompress(bytes, opts) {
  let maxbits = opts.maxBits == null ? 16 : opts.maxBits | 0;
  if (maxbits < 9 || maxbits > 16) throw new CompressError(`max code width must be 9..16 bits, got ${opts.maxBits}`, null, 'param');
  const block = opts.blockMode !== false;
  const maxmax = 1 << maxbits;
  const w = new BitWriter(false, bytes.length + 64);
  w.buf[0] = 0x1f; w.buf[1] = 0x9d; w.buf[2] = maxbits | (block ? 0x80 : 0);
  w.pos = 24;
  if (bytes.length === 0) return w.bytes();
  let base = 24, n = 9;
  let maxcode = (1 << n) - 1; // see zDecompress: -b 9 widens to 10-bit codes like compress(1)
  let free = block ? 257 : 256;
  let clearFlag = false;
  const dict = new Dict(18);
  const CHECK_GAP = 10000;
  let checkpoint = CHECK_GAP, ratio = 0;

  const output = (code) => {
    w.write(code, n);
    if (free > maxcode || clearFlag) {
      w.alignTo(base, n * 8);
      base = w.pos;
      if (clearFlag) {
        n = 9; maxcode = (1 << n) - 1; clearFlag = false;
      } else {
        n++;
        maxcode = n === maxbits ? maxmax : (1 << n) - 1;
      }
    }
  };

  let ent = bytes[0];
  for (let i = 1; i < bytes.length; i++) {
    const c = bytes[i];
    const key = (ent << 8) | c;
    const v = dict.get(key);
    if (v >= 0) { ent = v; continue; }
    output(ent);
    ent = c;
    if (free < maxmax) {
      dict.set(key, free++);
      if (free === maxmax && maxbits === 9 && block) {
        // -b 9 portability: compress(1) and uncompress widen to 10-bit codes when the
        // 9-bit table fills, other readers (7-Zip) do not. Clearing the table before
        // that point keeps every code 9 bits wide, so both readings agree.
        dict.clear();
        free = 257;
        clearFlag = true;
        output(256);
      }
    } else if (block && i + 1 >= checkpoint) {
      // compress(1) style: clear when the ratio stops improving.
      checkpoint = i + 1 + CHECK_GAP;
      const outBytes = Math.max(1, w.pos >>> 3);
      const rat = (i + 1) / outBytes;
      if (rat > ratio) {
        ratio = rat;
      } else {
        ratio = 0;
        dict.clear();
        free = 257;
        clearFlag = true;
        output(256);
      }
    }
  }
  output(ent);
  return w.bytes();
}

// ---------------------------------------------------------------------------
// Table LZW (GIF, TIFF, PDF)
// ---------------------------------------------------------------------------
function tableDecode(data, cfg, out, mapOff) {
  const { msb, minBits, clear, eoi, early, allowMissingEnd } = cfg;
  const MAXB = 12, TABLE = 4096;
  const read = msb ? readMSB : readLSB;
  const prefix = new Int32Array(TABLE);
  const suffix = new Uint8Array(TABLE);
  const length = new Int32Array(TABLE);
  for (let i = 0; i < clear; i++) { prefix[i] = -1; suffix[i] = i & 0xff; length[i] = 1; }
  const firstFree = eoi + 1;
  const total = data.length * 8;
  let pos = 0, size = minBits, next = firstFree, old = -1, fin = 0;
  let codes = 0, clears = 0, ended = false;
  while (true) {
    if (pos + size > total) break;
    const codeAt = pos;
    const code = read(data, pos, size);
    pos += size;
    codes++;
    out.inOffset = mapOff(codeAt >>> 3);
    if (code === clear) {
      clears++;
      size = minBits; next = firstFree; old = -1;
      continue;
    }
    if (code === eoi) { ended = true; break; }
    if (old === -1) {
      if (code >= clear) fail(`invalid code ${code} after clear (expected a literal below ${clear}) at bit ${codeAt}`, mapOff(codeAt >>> 3));
      out.push(code);
      old = code; fin = code;
      continue;
    }
    if (code < next && (code < clear || code > eoi)) {
      fin = emitString(out, code, prefix, suffix, length);
    } else if (code === next && next < TABLE) {
      const f = emitString(out, old, prefix, suffix, length);
      out.push(fin);
      fin = f;
    } else {
      fail(`invalid code ${code} (next free code is ${next}) at bit ${codeAt}`, mapOff(codeAt >>> 3));
    }
    if (next < TABLE) {
      prefix[next] = old; suffix[next] = fin; length[next] = length[old] + 1;
      next++;
    }
    if (next + early >= (1 << size) && size < MAXB) size++;
    old = code;
  }
  if (!ended && !allowMissingEnd) {
    fail(`truncated input: stream ends at offset ${hexOff(mapOff(data.length))} without an end-of-information code (${eoi}) after ${out.pos} output bytes`, mapOff(data.length));
  }
  return { consumed: (pos + 7) >>> 3, codes, clears, ended };
}

function tableEncode(bytes, cfg) {
  const { msb, minBits, clear, eoi, early, fullAt } = cfg;
  const w = new BitWriter(msb, bytes.length + 64);
  const firstFree = eoi + 1;
  let size = minBits, next = firstFree;
  const dict = new Dict(16);
  w.write(clear, size);
  let cur = -1;
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c >= clear) throw new CompressError(`byte value ${c} at offset ${i} does not fit the ${minBits - 1}-bit alphabet (min code size)`, i, 'input');
    if (cur < 0) { cur = c; continue; }
    const key = (cur << 8) | c;
    const v = dict.get(key);
    if (v >= 0) { cur = v; continue; }
    w.write(cur, size);
    dict.set(key, next++);
    if (next >= fullAt) {
      w.write(clear, size);
      dict.clear();
      size = minBits; next = firstFree;
    } else if (next - 1 + early >= (1 << size) && size < 12) {
      size++;
    }
    cur = c;
  }
  if (cur >= 0) {
    w.write(cur, size);
    next++;
    if (next - 1 + early >= (1 << size) && size < 12) size++;
  }
  w.write(eoi, size);
  return w.bytes();
}

function variantCfg(variant, opts, bytes) {
  if (variant === 'gif') {
    const m = opts.minCodeSize == null ? 8 : opts.minCodeSize | 0;
    if (m < 2 || m > 11) throw new CompressError(`GIF minimum code size must be 2..11, got ${opts.minCodeSize}`, null, 'param');
    return { msb: false, minBits: m + 1, clear: 1 << m, eoi: (1 << m) + 1, early: 0, fullAt: 4095 };
  }
  const early = opts.earlyChange == null ? 1 : (Number(opts.earlyChange) ? 1 : 0);
  if (variant === 'tiff' && bytes && bytes.length >= 2 && bytes[0] === 0 && (bytes[1] & 1)) {
    // Old-style (pre TIFF 5.0) LZW: LSB-first codes, no early change.
    return { msb: false, minBits: 9, clear: 256, eoi: 257, early: 0, fullAt: 4094, compat: true };
  }
  return { msb: true, minBits: 9, clear: 256, eoi: 257, early, fullAt: 4094 };
}

// GIF image data framing: [min code size] [len][bytes]... [0]
function parseGifBlocks(bytes) {
  if (bytes.length < 1) fail('truncated input: missing GIF minimum code size byte', 0);
  const minCodeSize = bytes[0];
  let p = 1;
  const starts = []; // [dataOffset, inputOffset]
  let total = 0;
  const parts = [];
  for (;;) {
    if (p >= bytes.length) fail(`truncated input: GIF sub-block length byte missing at offset ${hexOff(p)} (no 0 terminator)`, p);
    const len = bytes[p++];
    if (len === 0) break;
    if (p + len > bytes.length) fail(`truncated input: GIF sub-block of ${len} bytes at offset ${hexOff(p - 1)} runs past the end`, p - 1);
    starts.push([total, p]);
    parts.push(bytes.subarray(p, p + len));
    total += len;
    p += len;
  }
  const data = new Uint8Array(total);
  let o = 0;
  for (const s of parts) { data.set(s, o); o += s.length; }
  const map = (off) => {
    if (!starts.length) return p - 1;
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid][0] <= off) lo = mid; else hi = mid - 1;
    }
    return starts[lo][1] + (off - starts[lo][0]);
  };
  return { minCodeSize, data, consumed: p, map };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
export function lzwDecompress(bytes, opts = {}) {
  const variant = opts.variant || 'compress';
  const limit = opts.maxOutput > 0 ? opts.maxOutput : DEFAULT_LIMIT;
  if (variant === 'compress') return zDecompress(bytes, { maxOutput: limit });
  if (!['gif', 'tiff', 'pdf'].includes(variant)) throw new CompressError(`unknown LZW variant "${variant}" (expected compress, gif, tiff or pdf)`, null, 'param');
  let data = bytes, map = (o) => o, blocks = null;
  let o2 = opts;
  if (variant === 'gif' && opts.gifSubBlocks) {
    blocks = parseGifBlocks(bytes);
    data = blocks.data; map = blocks.map;
    o2 = { ...opts, minCodeSize: blocks.minCodeSize };
  }
  const cfg = variantCfg(variant, o2, data);
  const out = new OutBuf(limit, Math.min(limit, data.length * 4));
  const r = tableDecode(data, { ...cfg, allowMissingEnd: !!opts.allowMissingEnd }, out, map);
  return {
    data: out.result(),
    consumed: blocks ? blocks.consumed : r.consumed,
    info: {
      variant, bitOrder: cfg.msb ? 'msb' : 'lsb', minCodeSize: cfg.minBits - 1, earlyChange: cfg.early,
      compat: !!cfg.compat, codes: r.codes, clears: r.clears, endCode: r.ended,
    },
  };
}

export function lzwCompress(bytes, opts = {}) {
  const variant = opts.variant || 'compress';
  if (variant === 'compress') return zCompress(bytes, opts);
  if (!['gif', 'tiff', 'pdf'].includes(variant)) throw new CompressError(`unknown LZW variant "${variant}" (expected compress, gif, tiff or pdf)`, null, 'param');
  const cfg = variantCfg(variant, opts, null);
  const raw = tableEncode(bytes, cfg);
  if (variant === 'gif' && opts.gifSubBlocks) {
    const nBlocks = Math.ceil(raw.length / 255);
    const out = new Uint8Array(1 + raw.length + nBlocks + 1);
    out[0] = cfg.minBits - 1;
    let o = 1;
    for (let i = 0; i < raw.length; i += 255) {
      const len = Math.min(255, raw.length - i);
      out[o++] = len;
      out.set(raw.subarray(i, i + len), o);
      o += len;
    }
    out[o] = 0;
    return out;
  }
  return raw;
}
