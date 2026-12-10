// Windows compression formats from [MS-XCA]: LZNT1 (RtlDecompressBuffer format 2),
// Plain LZ77 "XPRESS" (format 3) and LZ77+Huffman "XPRESS Huffman" (format 4).
// Decoders throw CompressError with the input offset of the problem; output size is
// bounded by OutBuf (decompression-bomb guard). Pure JS, browser and Node.

import { OutBuf, CompressError, fail, hexOff, DEFAULT_LIMIT } from './common.js';

// ---------------------------------------------------------------------------
// Shared LZ77 match finder (hash chains on 3-byte prefixes)
// ---------------------------------------------------------------------------
const HASH_BITS = 15;
const HASH_SIZE = 1 << HASH_BITS;

function hash3(d, i) {
  return (((d[i] << 16) | (d[i + 1] << 8) | d[i + 2]) * 0x9E3779B1 >>> (32 - HASH_BITS));
}

class MatchFinder {
  constructor(data, maxDist, maxChain = 48) {
    this.d = data;
    this.maxDist = maxDist;
    this.maxChain = maxChain;
    this.head = new Int32Array(HASH_SIZE).fill(-1);
    this.prev = new Int32Array(data.length);
    this.next = 0; // next position to insert
  }

  reset() {
    this.head.fill(-1);
  }

  insertUpTo(pos) {
    const d = this.d;
    const lim = d.length - 2;
    for (let i = this.next; i < pos; i++) {
      if (i < lim) {
        const h = hash3(d, i);
        this.prev[i] = this.head[h];
        this.head[h] = i;
      }
    }
    if (pos > this.next) this.next = pos;
  }

  /** Longest match at pos; candidates restricted to [minPos, pos). Returns [len, dist]. */
  find(pos, maxLen, minPos) {
    const d = this.d;
    this.insertUpTo(pos);
    if (pos + 3 > d.length || maxLen < 3) return [0, 0];
    let bestLen = 2, bestDist = 0;
    const lowest = Math.max(minPos, pos - this.maxDist);
    let cand = this.head[hash3(d, pos)];
    let chain = this.maxChain;
    const lim = Math.min(maxLen, d.length - pos);
    while (cand >= lowest && chain-- > 0) {
      if (d[cand + bestLen] === d[pos + bestLen] && d[cand] === d[pos] && d[cand + 1] === d[pos + 1]) {
        let l = 0;
        while (l < lim && d[cand + l] === d[pos + l]) l++;
        if (l > bestLen) {
          bestLen = l; bestDist = pos - cand;
          if (l >= lim) break;
        }
      }
      cand = this.prev[cand];
    }
    return bestLen >= 3 ? [bestLen, bestDist] : [0, 0];
  }
}

// ---------------------------------------------------------------------------
// LZNT1
// ---------------------------------------------------------------------------
function lznt1DispBits(u) {
  // Largest M in [4..12] with 2^(M-1) < U, else 4 ([MS-XCA] 2.5.1.4).
  let m = 4;
  while (m < 12 && (1 << m) < u) m++;
  return m;
}

/**
 * LZNT1 decompression. Chunks: 16-bit header (bit 15 compressed, bits 14-12 signature 3,
 * bits 11-0 size - 3). Header 0x0000 ends the buffer. As Windows does, a non-final chunk
 * that yields fewer than 4096 bytes is zero-filled to 4096 (option padChunks).
 */
export function lznt1Decompress(bytes, opts = {}) {
  const { maxOutput = DEFAULT_LIMIT, padChunks = true } = opts;
  const d = bytes;
  const n = d.length;
  const out = new OutBuf(maxOutput, Math.min(n * 4, maxOutput));
  let pos = 0;
  let chunks = 0, uncompressedChunks = 0, paddedChunks = 0;
  let endMarker = false;
  let stoppedBy = 'input end';
  const warnings = [];

  while (pos < n) {
    if (pos + 2 > n) fail(`truncated input: chunk header at offset ${hexOff(pos)} needs 2 bytes, 1 remains`, pos);
    const hdr = d[pos] | (d[pos + 1] << 8);
    if (hdr === 0) { endMarker = true; stoppedBy = 'end-of-buffer marker'; pos += 2; break; }
    const sig = (hdr >> 12) & 7;
    if (sig !== 3) {
      if (chunks === 0) fail(`invalid LZNT1 chunk header 0x${hdr.toString(16).padStart(4, '0')} at offset ${hexOff(pos)}: signature ${sig}, expected 3`, pos);
      stoppedBy = `non-chunk header 0x${hdr.toString(16).padStart(4, '0')} at offset ${pos}`;
      warnings.push(`stopped at offset ${pos}: header 0x${hdr.toString(16).padStart(4, '0')} has signature ${sig}, not 3; trailing ${n - pos} bytes ignored`);
      break;
    }
    const chunkStart = pos;
    const chunkEnd = pos + (hdr & 0xfff) + 3;
    if (chunkEnd > n) fail(`truncated input: chunk at offset ${hexOff(pos)} declares ${chunkEnd - pos} bytes but only ${n - pos} remain`, pos);
    // Zero-fill the previous chunk to 4096 bytes if it was short (Windows behaviour).
    if (chunks > 0 && padChunks) {
      const rem = out.pos % 4096;
      if (rem) {
        const fill = 4096 - rem;
        out.ensure(fill);
        out.buf.fill(0, out.pos, out.pos + fill);
        out.pos += fill;
        paddedChunks++;
      }
    }
    chunks++;
    pos += 2;
    out.inOffset = pos;
    const outStart = out.pos;
    if (!(hdr & 0x8000)) {
      uncompressedChunks++;
      out.pushBytes(d, pos, chunkEnd);
      pos = chunkEnd;
      continue;
    }
    while (pos < chunkEnd) {
      const flags = d[pos++];
      for (let bit = 0; bit < 8 && pos < chunkEnd; bit++) {
        if (!(flags & (1 << bit))) {
          if (out.pos - outStart >= 4096) fail(`chunk at offset ${hexOff(chunkStart)} decompresses to more than 4096 bytes (literal at offset ${pos})`, pos);
          out.push(d[pos++]);
          continue;
        }
        if (pos + 2 > chunkEnd) fail(`compressed word at offset ${hexOff(pos)} crosses the end of the chunk at offset ${chunkEnd}`, pos);
        const word = d[pos] | (d[pos + 1] << 8);
        const u = out.pos - outStart;
        if (u === 0) fail(`compressed word at offset ${hexOff(pos)} appears before any data in the chunk`, pos);
        const m = lznt1DispBits(u);
        const disp = (word >>> (16 - m)) + 1;
        const len = (word & ((1 << (16 - m)) - 1)) + 3;
        if (disp > u) fail(`back-reference distance ${disp} at offset ${hexOff(pos)} exceeds the ${u} bytes decoded in this chunk`, pos);
        if (u + len > 4096) fail(`back-reference at offset ${hexOff(pos)} makes the chunk exceed 4096 bytes`, pos);
        out.inOffset = pos;
        out.copy(disp, len);
        pos += 2;
      }
    }
  }
  return {
    data: out.result(),
    consumed: pos,
    info: { chunks, uncompressedChunks, paddedChunks, endMarker, stoppedBy, warnings },
  };
}

function lznt1CompressChunk(d, start, end, mf) {
  // Returns compressed chunk body (without header) or null if not smaller.
  const len = end - start;
  const body = new Uint8Array(len + Math.ceil(len / 8) + 8);
  let o = 0;
  let flagPos = 0, flagBit = 8, flags = 0;
  let p = start;
  mf.reset();
  mf.next = start;
  while (p < end) {
    if (flagBit === 8) {
      if (flagBit === 8 && o > 0) body[flagPos] = flags;
      flagPos = o++; flags = 0; flagBit = 0;
    }
    const u = p - start;
    const m = lznt1DispBits(u);
    const maxLen = (1 << (16 - m)) - 1 + 3;
    const maxDisp = 1 << m;
    let [ml, md] = u > 0 ? mf.find(p, Math.min(maxLen, end - p), start) : [0, 0];
    if (ml >= 3 && md <= maxDisp && md <= u) {
      const word = ((md - 1) << (16 - m)) | (ml - 3);
      body[o++] = word & 0xff; body[o++] = word >>> 8;
      flags |= 1 << flagBit;
      p += ml;
    } else {
      body[o++] = d[p++];
    }
    flagBit++;
    if (o >= len) return null;
  }
  body[flagPos] = flags;
  return o < len ? body.subarray(0, o) : null;
}

/**
 * LZNT1 compression in 4096-byte chunks; a chunk that does not shrink is stored
 * uncompressed. Appends the 0x0000 end-of-buffer marker unless terminator=false.
 */
export function lznt1Compress(bytes, opts = {}) {
  const { terminator = true } = opts;
  const d = bytes;
  const parts = [];
  let total = 0;
  const mf = new MatchFinder(d, 4096, 64);
  for (let s = 0; s < d.length; s += 4096) {
    const e = Math.min(d.length, s + 4096);
    const body = lznt1CompressChunk(d, s, e, mf);
    let chunk;
    if (body) {
      chunk = new Uint8Array(body.length + 2);
      const h = 0xB000 | (body.length + 2 - 3);
      chunk[0] = h & 0xff; chunk[1] = h >>> 8;
      chunk.set(body, 2);
    } else {
      chunk = new Uint8Array(e - s + 2);
      const h = 0x3000 | (e - s - 1);
      chunk[0] = h & 0xff; chunk[1] = h >>> 8;
      chunk.set(d.subarray(s, e), 2);
    }
    parts.push(chunk); total += chunk.length;
  }
  if (terminator) { parts.push(new Uint8Array(2)); total += 2; }
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// ---------------------------------------------------------------------------
// Plain LZ77 (XPRESS)
// ---------------------------------------------------------------------------
/**
 * [MS-XCA] 2.4 Plain LZ77 decompression. Ends when a match flag is met with the input
 * exhausted (the encoder pads unused flag bits with ones), when the input ends exactly
 * at a flag word, or when outputSize bytes have been produced.
 */
export function xpressDecompress(bytes, opts = {}) {
  const { maxOutput = DEFAULT_LIMIT } = opts;
  const outputSize = opts.outputSize != null && opts.outputSize !== '' && Number(opts.outputSize) >= 0 ? Number(opts.outputSize) : null;
  const d = bytes;
  const n = d.length;
  const out = new OutBuf(maxOutput, outputSize != null ? Math.min(outputSize, maxOutput) : Math.min(n * 4, maxOutput));
  let pos = 0, flags = 0, flagCount = 0, halfByte = 0;
  let stoppedBy = null;
  while (true) {
    if (outputSize != null && out.pos >= outputSize) { stoppedBy = 'declared output size reached'; break; }
    if (flagCount === 0) {
      if (pos === n) { stoppedBy = 'input ended at a flag word'; break; }
      if (pos + 4 > n) fail(`truncated input: flag word at offset ${hexOff(pos)} needs 4 bytes, ${n - pos} remain`, pos);
      flags = (d[pos] | (d[pos + 1] << 8) | (d[pos + 2] << 16) | (d[pos + 3] << 24)) >>> 0;
      pos += 4;
      flagCount = 32;
    }
    flagCount--;
    if (!((flags >>> flagCount) & 1)) {
      if (pos >= n) fail(`truncated input: literal expected at offset ${hexOff(pos)} but the input has ended (output ${out.pos} bytes)`, pos);
      out.push(d[pos++]);
      continue;
    }
    if (pos === n) { stoppedBy = 'end of input at match flag'; break; }
    const at = pos;
    if (pos + 2 > n) fail(`truncated input: match at offset ${hexOff(pos)} needs 2 bytes, 1 remains`, pos);
    const mb = d[pos] | (d[pos + 1] << 8);
    pos += 2;
    let len = mb & 7;
    const dist = (mb >>> 3) + 1;
    if (len === 7) {
      if (halfByte === 0) {
        if (pos >= n) fail(`truncated input: length nibble expected at offset ${hexOff(pos)}`, pos);
        len = d[pos] & 15;
        halfByte = pos;
        pos++;
      } else {
        len = d[halfByte] >>> 4;
        halfByte = 0;
      }
      if (len === 15) {
        if (pos >= n) fail(`truncated input: length byte expected at offset ${hexOff(pos)}`, pos);
        len = d[pos++];
        if (len === 255) {
          if (pos + 2 > n) fail(`truncated input: 16-bit length expected at offset ${hexOff(pos)}`, pos);
          len = d[pos] | (d[pos + 1] << 8);
          pos += 2;
          if (len === 0) {
            if (pos + 4 > n) fail(`truncated input: 32-bit length expected at offset ${hexOff(pos)}`, pos);
            len = (d[pos] | (d[pos + 1] << 8) | (d[pos + 2] << 16) | (d[pos + 3] << 24)) >>> 0;
            pos += 4;
          }
          if (len < 22) fail(`invalid long match length ${len} at offset ${hexOff(at)} (must be at least 22)`, at);
          len -= 22;
        }
        len += 15;
      }
      len += 7;
    }
    len += 3;
    if (dist > out.pos) fail(`back-reference distance ${dist} at offset ${hexOff(at)} exceeds the ${out.pos} bytes decoded so far`, at);
    if (outputSize != null && out.pos + len > outputSize) len = outputSize - out.pos;
    out.inOffset = at;
    out.copy(dist, len);
  }
  return { data: out.result(), consumed: pos, info: { stoppedBy, outputSize } };
}

/** [MS-XCA] 2.3 Plain LZ77 compression (window 8192, hash-chain match finder). */
export function xpressCompress(bytes) {
  const d = bytes;
  const n = d.length;
  let out = new Uint8Array(n + Math.ceil(n / 32) * 4 + 64);
  let o = 4;
  let flags = 0, flagCount = 0, flagPos = 0, halfByte = 0;
  const ensure = (k) => {
    if (o + k > out.length) { const nb = new Uint8Array(out.length * 2 + k); nb.set(out); out = nb; }
  };
  const w32 = (at, v) => { out[at] = v & 0xff; out[at + 1] = (v >>> 8) & 0xff; out[at + 2] = (v >>> 16) & 0xff; out[at + 3] = (v >>> 24) & 0xff; };
  const pushFlag = (bit) => {
    flags = ((flags << 1) | bit) >>> 0;
    if (++flagCount === 32) {
      w32(flagPos, flags);
      flagCount = 0; flags = 0;
      ensure(4);
      flagPos = o; o += 4;
    }
  };
  const mf = new MatchFinder(d, 8192, 48);
  let p = 0;
  while (p < n) {
    const [ml, md] = mf.find(p, n - p, 0);
    ensure(16);
    if (ml < 3) {
      out[o++] = d[p++];
      pushFlag(0);
      continue;
    }
    let len = ml - 3;
    let word = (md - 1) << 3;
    if (len < 7) {
      word |= len;
      out[o++] = word & 0xff; out[o++] = word >>> 8;
    } else {
      word |= 7;
      out[o++] = word & 0xff; out[o++] = word >>> 8;
      len -= 7;
      let extra = false;
      if (halfByte === 0) {
        halfByte = o;
        if (len < 15) { out[o++] = len; } else { out[o++] = 15; extra = true; }
      } else {
        if (len < 15) { out[halfByte] |= len << 4; } else { out[halfByte] |= 15 << 4; extra = true; }
        halfByte = 0;
      }
      if (extra) {
        len -= 15;
        if (len < 255) {
          out[o++] = len;
        } else {
          out[o++] = 255;
          len += 7 + 15;
          if (len < 65536) {
            out[o++] = len & 0xff; out[o++] = len >>> 8;
          } else {
            out[o++] = 0; out[o++] = 0;
            w32(o, len); o += 4;
          }
        }
      }
    }
    pushFlag(1);
    p += ml;
  }
  // Remaining flag bits are ones (32 - FlagCount bits).
  const rem = 32 - flagCount;
  const fin = rem === 32 ? 0xFFFFFFFF : (((flags << rem) >>> 0) | ((1 << rem) - 1)) >>> 0;
  w32(flagPos, fin);
  return out.slice(0, o);
}

// ---------------------------------------------------------------------------
// LZ77+Huffman (XPRESS Huffman)
// ---------------------------------------------------------------------------
function buildDecodeTable(d, base) {
  // Returns { table: Uint16Array(32768) symbols, lens: Uint8Array(512) } or throws.
  const lens = new Uint8Array(512);
  for (let i = 0; i < 256; i++) {
    lens[2 * i] = d[base + i] & 15;
    lens[2 * i + 1] = d[base + i] >>> 4;
  }
  const table = new Uint16Array(32768);
  let cur = 0;
  for (let bl = 1; bl <= 15; bl++) {
    const cnt = 1 << (15 - bl);
    for (let s = 0; s < 512; s++) {
      if (lens[s] !== bl) continue;
      if (cur + cnt > 32768) fail(`invalid Huffman table at offset ${hexOff(base)}: code lengths oversubscribe the code space`, base);
      table.fill(s, cur, cur + cnt);
      cur += cnt;
    }
  }
  if (cur !== 32768) fail(`invalid Huffman table at offset ${hexOff(base)}: code lengths do not fill the code space (${cur}/32768)`, base);
  return { table, lens };
}

/**
 * [MS-XCA] 2.2 LZ77+Huffman decompression. With outputSize the stream ends when that
 * many bytes are produced (the format's normal contract). Without it, decoding ends at
 * the end-of-stream symbol 256 found once the input is fully read with only zero
 * padding left, or at an exact block boundary where the input ends.
 */
export function xpressHuffmanDecompress(bytes, opts = {}) {
  const { maxOutput = DEFAULT_LIMIT } = opts;
  const outputSize = opts.outputSize != null && opts.outputSize !== '' && Number(opts.outputSize) >= 0 ? Number(opts.outputSize) : null;
  const d = bytes;
  const n = d.length;
  const out = new OutBuf(maxOutput, outputSize != null ? Math.min(outputSize, maxOutput) : Math.min(n * 4, maxOutput));
  let pos = 0;
  let blocks = 0;
  let stoppedBy = null;
  const warnings = [];

  const rd16 = (p) => (p + 1 < n ? d[p] | (d[p + 1] << 8) : p < n ? d[p] : 0);

  outer:
  while (true) {
    if (outputSize != null && out.pos >= outputSize) { stoppedBy = 'declared output size reached'; break; }
    if (n - pos < 256) {
      if (outputSize == null && pos >= n) { stoppedBy = 'input ended at a block boundary'; break; }
      if (outputSize != null) fail(`truncated input: Huffman table for block ${blocks + 1} at offset ${hexOff(pos)} needs 256 bytes, ${Math.max(0, n - pos)} remain (output ${out.pos} of ${outputSize} bytes)`, pos);
      fail(`truncated input: Huffman table for block ${blocks + 1} at offset ${hexOff(pos)} needs 256 bytes, ${Math.max(0, n - pos)} remain`, pos);
    }
    const tableAt = pos;
    const { table, lens } = buildDecodeTable(d, pos);
    blocks++;
    pos += 256;
    // Real bits available in the register (bits loaded from inside the input).
    let avail = 0;
    let bits = rd16(pos);
    avail += Math.max(0, Math.min(16, (n - pos) * 8));
    pos += 2;
    bits = ((bits << 16) | rd16(pos)) >>> 0;
    avail += Math.max(0, Math.min(16, (n - pos) * 8));
    pos += 2;
    let extra = 16;
    const blockEnd = out.pos + 65536;

    const consume = (k, what, at) => {
      if (k > avail) fail(`truncated input: ${what} needs bits beyond the end of the input (offset ${n}) in block ${blocks} (table at offset ${tableAt}, output ${out.pos} bytes)`, Math.min(at, n));
      bits = (bits << k) >>> 0;
      avail -= k;
      extra -= k;
      if (extra < 0) {
        bits = (bits | (rd16(pos) << (-extra))) >>> 0;
        avail += Math.max(0, Math.min(16, (n - pos) * 8));
        extra += 16;
        pos += 2;
      }
    };

    while (true) {
      if (outputSize != null && out.pos >= outputSize) { stoppedBy = 'declared output size reached'; break outer; }
      if (out.pos >= blockEnd) break;
      const symAt = pos;
      const sym = table[bits >>> 17];
      consume(lens[sym], 'Huffman symbol', symAt);
      if (sym < 256) {
        out.push(sym);
        continue;
      }
      if (sym === 256 && outputSize == null && pos >= n && bits === 0) {
        stoppedBy = 'end-of-stream symbol';
        break outer;
      }
      const s = sym - 256;
      let len = s & 15;
      const obits = s >>> 4;
      if (len === 15) {
        if (pos >= n) fail(`truncated input: extra length byte expected at offset ${hexOff(pos)}`, pos);
        len = d[pos++];
        if (len === 255) {
          if (pos + 2 > n) fail(`truncated input: 16-bit match length expected at offset ${hexOff(pos)}`, pos);
          len = d[pos] | (d[pos + 1] << 8);
          pos += 2;
          if (len === 0) {
            if (pos + 4 > n) fail(`truncated input: 32-bit match length expected at offset ${hexOff(pos)}`, pos);
            len = (d[pos] | (d[pos + 1] << 8) | (d[pos + 2] << 16) | (d[pos + 3] << 24)) >>> 0;
            pos += 4;
          }
          if (len < 15) fail(`invalid long match length ${len} before offset ${hexOff(pos)}`, pos - 2);
          len -= 15;
        }
        len += 15;
      }
      len += 3;
      let dist = 1 << obits;
      if (obits) {
        dist += bits >>> (32 - obits);
        consume(obits, 'match distance bits', pos);
      }
      if (dist > out.pos) fail(`back-reference distance ${dist} near offset ${hexOff(symAt)} exceeds the ${out.pos} bytes decoded so far`, symAt);
      if (outputSize != null && out.pos + len > outputSize) {
        warnings.push(`last match truncated from ${len} to ${outputSize - out.pos} bytes at the declared output size`);
        len = outputSize - out.pos;
      }
      out.inOffset = symAt;
      out.copy(dist, len);
    }
  }
  return { data: out.result(), consumed: Math.min(pos, n), info: { blocks, stoppedBy, outputSize, warnings } };
}

// Huffman code lengths limited to 15 bits; then lengths are reassigned so that symbols
// sorted by (frequency, symbol) ascending receive lengths in descending order.
function huffmanLengths(freq, maxBits) {
  const syms = [];
  for (let i = 0; i < freq.length; i++) if (freq[i] > 0) syms.push(i);
  const lens = new Uint8Array(freq.length);
  if (syms.length === 0) return lens;
  if (syms.length === 1) {
    // A single code cannot fill the code space; pair it with a dummy symbol.
    const other = syms[0] === 0 ? 1 : 0;
    lens[syms[0]] = 1; lens[other] = 1;
    return lens;
  }
  syms.sort((a, b) => freq[a] - freq[b] || a - b);
  // Two-queue Huffman on sorted leaves.
  const m = syms.length;
  const weight = new Float64Array(2 * m);
  const parent = new Int32Array(2 * m).fill(-1);
  for (let i = 0; i < m; i++) weight[i] = freq[syms[i]];
  let li = 0, ni = m, nEnd = m;
  const pick = () => {
    if (li < m && (ni >= nEnd || weight[li] <= weight[ni])) return li++;
    return ni++;
  };
  for (let k = 0; k < m - 1; k++) {
    const a = pick(), b = pick();
    weight[nEnd] = weight[a] + weight[b];
    parent[a] = nEnd; parent[b] = nEnd;
    nEnd++;
  }
  const depth = new Int32Array(2 * m);
  for (let i = nEnd - 2; i >= 0; i--) depth[i] = depth[parent[i]] + 1;
  const lenList = [];
  for (let i = 0; i < m; i++) lenList.push(depth[i]);
  // Limit lengths (Kraft-based adjustment).
  let over = false;
  for (const l of lenList) if (l > maxBits) over = true;
  if (over) {
    for (let i = 0; i < m; i++) if (lenList[i] > maxBits) lenList[i] = maxBits;
    let kraft = 0;
    for (const l of lenList) kraft += 2 ** (maxBits - l);
    const cap = 2 ** maxBits;
    // Lengthen the shortest-but-not-max codes until the code fits.
    lenList.sort((a, b) => b - a);
    while (kraft > cap) {
      for (let i = 0; i < m && kraft > cap; i++) {
        if (lenList[i] < maxBits) {
          kraft -= 2 ** (maxBits - lenList[i] - 1);
          lenList[i]++;
        }
      }
    }
    // Use spare space by shortening the longest codes where possible.
    for (let i = 0; i < m; i++) {
      while (lenList[i] > 1 && kraft + 2 ** (maxBits - lenList[i]) <= cap) {
        kraft += 2 ** (maxBits - lenList[i]);
        lenList[i]--;
      }
    }
  }
  lenList.sort((a, b) => b - a);
  for (let i = 0; i < m; i++) lens[syms[i]] = lenList[i];
  return lens;
}

function canonicalCodes(lens) {
  const codes = new Uint16Array(lens.length);
  let code = 0;
  for (let bl = 1; bl <= 15; bl++) {
    for (let s = 0; s < lens.length; s++) {
      if (lens[s] === bl) codes[s] = code++;
    }
    code <<= 1;
  }
  return codes;
}

function highBit(x) {
  return 31 - Math.clz32(x);
}

/**
 * [MS-XCA] 2.1 LZ77+Huffman compression: 64 KB blocks, each with its own 256-byte
 * table, bits written per the spec's WriteBits/FlushBits; symbol 256 ends the stream.
 */
export function xpressHuffmanCompress(bytes) {
  const d = bytes;
  const n = d.length;
  let out = new Uint8Array(Math.max(1024, n + (n >> 3) + 1024));
  let o = 0;
  const ensure = (k) => {
    if (o + k + 8 > out.length) { const nb = new Uint8Array(out.length * 2 + k + 8); nb.set(out); out = nb; }
  };
  const mf = new MatchFinder(d, 65535, 48);
  const MAXLEN = 65535 + 3;
  let start = 0;
  // Token buffers reused per block.
  let tokLen = new Int32Array(65536 + 8); // 0 = literal
  let tokVal = new Int32Array(65536 + 8); // literal byte or distance
  do {
    const end = Math.min(n, start + 65536);
    // EOF goes in the final block unless that block is a full 64 KB (see below).
    const last = end >= n && end - start < 65536;
    const freq = new Uint32Array(512);
    let nt = 0;
    let p = start;
    while (p < end) {
      const [ml, md] = mf.find(p, Math.min(MAXLEN, end - p), 0);
      if (ml >= 3) {
        tokLen[nt] = ml; tokVal[nt] = md; nt++;
        freq[256 + Math.min(ml - 3, 15) + 16 * highBit(md)]++;
        p += ml;
      } else {
        tokLen[nt] = 0; tokVal[nt] = d[p]; nt++;
        freq[d[p]]++;
        p++;
      }
    }
    if (last) freq[256]++;
    const lens = huffmanLengths(freq, 15);
    const codes = canonicalCodes(lens);
    ensure(256 + 4 + nt * 8);
    const base = o;
    for (let i = 0; i < 256; i++) out[base + i] = lens[2 * i] | (lens[2 * i + 1] << 4);
    let p1 = base + 256, p2 = base + 258;
    o = base + 260;
    let freeBits = 16, next = 0;
    const writeBits = (k, v) => {
      if (k === 0) return;
      if (freeBits >= k) {
        freeBits -= k;
        next = ((next << k) | v) >>> 0;
      } else {
        next = ((next << freeBits) | (v >>> (k - freeBits))) >>> 0;
        freeBits -= k;
        out[p1] = next & 0xff; out[p1 + 1] = (next >>> 8) & 0xff;
        p1 = p2; p2 = o; o += 2;
        freeBits += 16;
        next = v >>> 0;
      }
    };
    for (let t = 0; t < nt; t++) {
      if (tokLen[t] === 0) {
        const s = tokVal[t];
        writeBits(lens[s], codes[s]);
        continue;
      }
      const dist = tokVal[t];
      let len = tokLen[t] - 3;
      const hb = highBit(dist);
      const s = 256 + Math.min(len, 15) + 16 * hb;
      writeBits(lens[s], codes[s]);
      if (len >= 15) {
        len -= 15;
        if (len < 255) {
          out[o++] = len;
        } else {
          out[o++] = 255;
          len += 15;
          out[o++] = len & 0xff; out[o++] = len >>> 8; // len < 65536 by MAXLEN
        }
      }
      writeBits(hb, dist - (1 << hb));
    }
    if (last) writeBits(lens[256], codes[256]);
    // FlushBits
    next = (next << freeBits) >>> 0;
    out[p1] = next & 0xff; out[p1 + 1] = (next >>> 8) & 0xff;
    out[p2] = 0; out[p2 + 1] = 0;
    start = end;
  } while (start < n);
  if (n > 0 && n % 65536 === 0) {
    // The last full block ended exactly at its 64 KB limit, where a decoder starts a new
    // block, so the end-of-stream symbol gets a block of its own (codes: 256 and a dummy).
    ensure(260);
    out.fill(0, o, o + 256);
    out[o] = 0x01; // symbol 0, length 1 (dummy)
    out[o + 128] = 0x01; // symbol 256, length 1
    // canonical: symbol 0 -> code 0, symbol 256 -> code 1; write bit '1' then flush
    out[o + 256] = 0x00; out[o + 257] = 0x80; out[o + 258] = 0; out[o + 259] = 0;
    o += 260;
  }
  return out.slice(0, o);
}

export const _internal = { lznt1DispBits, huffmanLengths };
