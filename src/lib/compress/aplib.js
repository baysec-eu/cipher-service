// aPLib (raw stream and 'AP32' safe header) decode + encode.
import { OutBuf, fail, hexOff, crc32, u32le, DEFAULT_LIMIT } from './common.js';

function parseHeader(bytes) {
  if (bytes.length >= 24 && bytes[0] === 0x41 && bytes[1] === 0x50 && bytes[2] === 0x33 && bytes[3] === 0x32) {
    const headerSize = u32le(bytes, 4);
    if (headerSize < 24 || headerSize > bytes.length) fail(`AP32 header size ${headerSize} at offset 4 is invalid (input is ${bytes.length} bytes)`, 4);
    return {
      headerSize,
      packedSize: u32le(bytes, 8),
      packedCrc: u32le(bytes, 12),
      origSize: u32le(bytes, 16),
      origCrc: u32le(bytes, 20),
    };
  }
  return null;
}

/** Decode a raw aPLib stream starting at `start`. */
function depack(src, start, out, endLimit) {
  const end = endLimit;
  let ip = start;
  let tag = 0, bits = 0;
  let lwm = 0, r0 = 0;
  let instrPos = start;
  const getbit = () => {
    if (bits === 0) {
      if (ip >= end) fail(`truncated aPLib stream: tag byte expected at offset ${hexOff(ip)} (no end marker found)`, ip);
      tag = src[ip++];
      bits = 8;
    }
    bits--;
    return (tag >> bits) & 1;
  };
  const getgamma = () => {
    let r = 1;
    let guard = 0;
    do {
      r = r * 2 + getbit();
      if (++guard > 32) fail(`aPLib gamma code at offset ${hexOff(instrPos)} exceeds 32 bits`, instrPos);
    } while (getbit());
    return r;
  };
  const byte = () => {
    if (ip >= end) fail(`truncated aPLib stream: data byte expected at offset ${hexOff(ip)}`, ip);
    return src[ip++];
  };
  const copy = (offs, len) => {
    if (offs <= 0 || offs > out.pos) fail(`aPLib match near offset ${hexOff(instrPos)} points ${offs} bytes back but only ${out.pos} bytes were produced`, instrPos);
    out.inOffset = instrPos;
    out.copy(offs, len);
  };
  if (ip >= end) fail('empty aPLib stream', ip);
  out.push(src[ip++]);
  while (true) {
    instrPos = ip;
    if (!getbit()) {
      out.push(byte());
      lwm = 0;
      continue;
    }
    if (!getbit()) {
      // 10: gamma-coded offset
      let offs = getgamma();
      if (lwm === 0 && offs === 2) {
        const len = getgamma();
        copy(r0, len);
      } else {
        offs -= lwm === 0 ? 3 : 2;
        if (offs > 0xFFFFFF) fail(`aPLib offset too large near offset ${hexOff(instrPos)}`, instrPos);
        offs = offs * 256 + byte();
        let len = getgamma();
        if (offs >= 32000) len++;
        if (offs >= 1280) len++;
        if (offs < 128) len += 2;
        copy(offs, len);
        r0 = offs;
      }
      lwm = 1;
      continue;
    }
    if (!getbit()) {
      // 110: one-byte offset, length 2-3, offset 0 ends the stream
      const b = byte();
      const len = 2 + (b & 1);
      const offs = b >> 1;
      if (offs === 0) break;
      copy(offs, len);
      r0 = offs;
      lwm = 1;
      continue;
    }
    // 111: 4-bit offset, single byte (offset 0 writes a zero byte)
    let offs = 0;
    for (let i = 0; i < 4; i++) offs = offs * 2 + getbit();
    if (offs) {
      if (offs > out.pos) fail(`aPLib short match near offset ${hexOff(instrPos)} points ${offs} bytes back but only ${out.pos} bytes were produced`, instrPos);
      out.push(out.buf[out.pos - offs]);
    } else {
      out.push(0);
    }
    lwm = 0;
  }
  return ip;
}

export function aplibDecompress(bytes, { maxOutput = DEFAULT_LIMIT, verify = true } = {}) {
  const header = parseHeader(bytes);
  if (bytes.length === 0) return { data: new Uint8Array(0), consumed: 0, info: { header: null } };
  let start = 0, end = bytes.length;
  if (header) {
    start = header.headerSize;
    if (start + header.packedSize > bytes.length) fail(`truncated AP32 data: header declares ${header.packedSize} packed bytes at offset ${hexOff(start)} but only ${bytes.length - start} remain`, start);
    end = start + header.packedSize;
    header.packedCrcOk = crc32(bytes, 0, start, end) === header.packedCrc;
    if (verify && !header.packedCrcOk) fail(`AP32 packed data CRC32 mismatch (header offset 12): stored 0x${header.packedCrc.toString(16)}, computed 0x${crc32(bytes, 0, start, end).toString(16)}`, 12);
  }
  const out = new OutBuf(maxOutput, header ? header.origSize : bytes.length * 3);
  const consumed = depack(bytes, start, out, end);
  const data = out.result();
  if (header) {
    if (data.length !== header.origSize) fail(`AP32 original size mismatch: header says ${header.origSize}, decoded ${data.length}`, 16);
    header.origCrcOk = crc32(data) === header.origCrc;
    if (verify && !header.origCrcOk) fail(`AP32 original data CRC32 mismatch (header offset 20): stored 0x${header.origCrc.toString(16)}, computed 0x${crc32(data).toString(16)}`, 20);
    header.crcOk = header.packedCrcOk && header.origCrcOk;
  }
  return { data, consumed, info: { header } };
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------
const HLOG = 16;
const WINDOW = 1 << 20;
const DEPTH = 48;

const gammaBits = (v) => 2 * (31 - Math.clz32(v));

export function aplibCompress(bytes, { header = false } = {}) {
  const n = bytes.length;
  let out = new Uint8Array(Math.max(64, n + (n >> 3) + 64));
  let o = 0;
  let tagPos = -1, bitsLeft = 0;
  const grow = () => { const nb = new Uint8Array(out.length * 2); nb.set(out); out = nb; };
  const putByte = (b) => { if (o >= out.length) grow(); out[o++] = b; };
  const putBit = (b) => {
    if (bitsLeft === 0) { tagPos = o; putByte(0); bitsLeft = 8; }
    bitsLeft--;
    if (b) out[tagPos] |= 1 << bitsLeft;
  };
  const putGamma = (v) => {
    const top = 31 - Math.clz32(v);
    for (let i = top - 1; i >= 0; i--) {
      putBit((v >>> i) & 1);
      putBit(i > 0 ? 1 : 0);
    }
  };

  if (n > 0) {
    const head = new Int32Array(1 << HLOG).fill(-1);
    const prev = new Int32Array(Math.min(n, WINDOW));
    const wmask = prev.length - 1;
    const pow2 = (prev.length & (prev.length - 1)) === 0;
    const hashAt = (i) => (Math.imul((bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2], 0x9E3779B1) >>> (32 - HLOG));
    const insert = (i) => {
      if (i + 2 >= n) return;
      const h = hashAt(i);
      prev[pow2 ? (i & wmask) : (i % prev.length)] = head[h];
      head[h] = i;
    };
    const matchLen = (a, b, max) => { let l = 0; while (l < max && bytes[a + l] === bytes[b + l]) l++; return l; };

    const last1 = new Int32Array(256).fill(-1);
    const last2 = new Int32Array(65536).fill(-1);
    putByte(bytes[0]);
    insert(0);
    last1[bytes[0]] = 0;
    if (n > 1) last2[(bytes[0] << 8) | bytes[1]] = 0;
    let lwm = 0, r0 = 0;
    let i = 1;
    while (i < n) {
      const maxLen = n - i;
      // repeat offset candidate
      let repLen = 0;
      if (lwm === 0 && r0 > 0 && r0 <= i) repLen = matchLen(i - r0, i, maxLen);
      // hash chain search
      let bestLen = 0, bestOff = 0;
      if (i + 2 < n) {
        let cand = head[hashAt(i)];
        let depth = DEPTH;
        while (cand >= 0 && depth-- > 0 && i - cand <= WINDOW && i - cand <= prev.length) {
          if (bytes[cand + bestLen] === bytes[i + bestLen]) {
            const l = matchLen(cand, i, maxLen);
            if (l > bestLen) { bestLen = l; bestOff = i - cand; if (l === maxLen) break; }
          }
          const nxt = prev[pow2 ? (cand & wmask) : (cand % prev.length)];
          if (nxt >= cand) break;
          cand = nxt;
        }
      }
      // short (1-byte) offset form for length 2-3
      let short23 = 0;
      if (i + 1 < n) {
        const p2 = last2[(bytes[i] << 8) | bytes[i + 1]];
        if (p2 >= 0 && i - p2 < 128) short23 = i - p2;
      }
      // evaluate cost of the normal match
      let normalCost = Infinity, normalLen = 0;
      if (bestLen >= 2) {
        const adj = (bestOff >= 32000 ? 1 : 0) + (bestOff >= 1280 ? 1 : 0) + (bestOff < 128 ? 2 : 0);
        if (bestLen - adj >= 2) {
          normalLen = bestLen;
          normalCost = 2 + gammaBits((bestOff >>> 8) + (lwm === 0 ? 3 : 2)) + 8 + gammaBits(bestLen - adj);
        }
      }
      let choice = 'lit', len = 1;
      let bestRate = 9; // bits per byte for a literal
      if (repLen >= 2) {
        const c = 2 + gammaBits(2) + gammaBits(repLen);
        if (c / repLen < bestRate) { bestRate = c / repLen; choice = 'rep'; len = repLen; }
      }
      if (normalLen && normalCost / normalLen < bestRate) { bestRate = normalCost / normalLen; choice = 'normal'; len = normalLen; }
      if (short23) {
        const l3 = i + 2 < n && bytes[i - short23 + 2] === bytes[i + 2] ? 3 : 2;
        if (11 / l3 < bestRate) { bestRate = 11 / l3; choice = 'short'; len = l3; }
      }
      if (choice === 'lit') {
        // single byte via 4-bit offset (7 bits) beats a literal (9 bits)
        let off4 = -1;
        if (bytes[i] === 0) off4 = 0;
        else { const p1 = last1[bytes[i]]; if (p1 >= 0 && i - p1 <= 15) off4 = i - p1; }
        if (off4 >= 0) {
          putBit(1); putBit(1); putBit(1);
          for (let b = 3; b >= 0; b--) putBit((off4 >> b) & 1);
        } else {
          putBit(0); putByte(bytes[i]);
        }
        lwm = 0;
      } else if (choice === 'rep') {
        putBit(1); putBit(0); putGamma(2); putGamma(len);
        lwm = 1;
      } else if (choice === 'normal') {
        const adj = (bestOff >= 32000 ? 1 : 0) + (bestOff >= 1280 ? 1 : 0) + (bestOff < 128 ? 2 : 0);
        putBit(1); putBit(0);
        putGamma((bestOff >>> 8) + (lwm === 0 ? 3 : 2));
        putByte(bestOff & 255);
        putGamma(len - adj);
        r0 = bestOff; lwm = 1;
      } else {
        putBit(1); putBit(1); putBit(0);
        putByte((short23 << 1) | (len - 2));
        r0 = short23; lwm = 1;
      }
      for (let k = 0; k < len; k++) {
        const q = i + k;
        insert(q);
        last1[bytes[q]] = q;
        if (q + 1 < n) last2[(bytes[q] << 8) | bytes[q + 1]] = q;
      }
      i += len;
    }
    // end marker
    putBit(1); putBit(1); putBit(0); putByte(0);
  }
  let packed = out.slice(0, o);
  if (!header) return packed;
  const res = new Uint8Array(24 + packed.length);
  const w = (p, v) => { res[p] = v & 255; res[p + 1] = (v >>> 8) & 255; res[p + 2] = (v >>> 16) & 255; res[p + 3] = (v >>> 24) & 255; };
  res.set([0x41, 0x50, 0x33, 0x32]);
  w(4, 24); w(8, packed.length); w(12, crc32(packed)); w(16, n); w(20, crc32(bytes));
  res.set(packed, 24);
  return res;
}
