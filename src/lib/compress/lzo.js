// LZO1X decoder (compatible with LZO1X-1, -1(15), -999 output) and a simple
// greedy LZO1X encoder (M2/M3/M4 matches only, valid for any LZO1X decoder).
import { OutBuf, fail, hexOff, DEFAULT_LIMIT } from './common.js';

export function lzo1xDecompress(bytes, { maxOutput = DEFAULT_LIMIT, outputSize } = {}) {
  const src = bytes;
  const end = src.length;
  const out = new OutBuf(maxOutput, outputSize || end * 3);
  let ip = 0;
  let t = 0;
  let distPos = 0; // input offset of the current instruction, for errors

  const need = (n, what) => {
    if (ip + n > end) fail(`truncated LZO1X stream: ${what} needs ${n} bytes at offset ${hexOff(ip)} (no end-of-stream marker found)`, ip);
  };
  const lits = (n) => {
    need(n, `${n} literals`);
    out.inOffset = ip;
    out.pushBytes(src, ip, ip + n);
    ip += n;
  };
  const copyBack = (dist, n) => {
    if (dist <= 0 || dist > out.pos) fail(`LZO1X match at offset ${hexOff(distPos)} points ${dist} bytes back but only ${out.pos} bytes were produced`, distPos);
    out.inOffset = distPos;
    out.copy(dist, n);
  };
  const zeroRun = (base) => {
    let n = 0;
    const start = ip;
    while (true) {
      need(1, 'length extension');
      if (src[ip] !== 0) break;
      ip++;
      n += 255;
      if (n > 0x7fffffff) fail(`LZO1X length extension at offset ${hexOff(start)} is too long`, start);
    }
    return n + base + src[ip++];
  };

  if (end === 0) fail('empty input: LZO1X stream must end with the marker 11 00 00', 0);
  // state: 0 = after match with no trailing literals, 1..3 = after short literals, 4 = after literal run
  let state;
  distPos = 0;
  if (src[0] > 17) {
    t = src[ip++] - 17;
    lits(t);
    state = t < 4 ? t : 4;
  } else {
    state = 0;
  }
  while (true) {
    need(1, 'instruction');
    distPos = ip;
    t = src[ip++];
    if (t < 16) {
      if (state === 0) {
        // literal run
        let n = t;
        if (n === 0) n = zeroRun(15);
        lits(n + 3);
        state = 4;
        continue;
      }
      need(1, 'match distance');
      if (state === 4) {
        // M1 after a literal run: 3 bytes, distance 0x801..0xc00
        const dist = 1 + 0x800 + (t >> 2) + (src[ip++] << 2);
        copyBack(dist, 3);
      } else {
        const dist = 1 + (t >> 2) + (src[ip++] << 2);
        copyBack(dist, 2);
      }
    } else if (t >= 64) {
      need(1, 'match distance');
      const dist = 1 + ((t >> 2) & 7) + (src[ip++] << 3);
      copyBack(dist, (t >> 5) + 1);
    } else if (t >= 32) {
      let n = t & 31;
      if (n === 0) n = zeroRun(31);
      need(2, 'match distance');
      const v = src[ip] | (src[ip + 1] << 8);
      ip += 2;
      copyBack(1 + (v >> 2), n + 2);
    } else {
      let dist = (t & 8) << 11;
      let n = t & 7;
      if (n === 0) n = zeroRun(7);
      need(2, 'match distance');
      const v = src[ip] | (src[ip + 1] << 8);
      ip += 2;
      dist += v >> 2;
      if (dist === 0) {
        // end of stream marker
        if (n !== 1) fail(`malformed LZO1X end-of-stream marker at offset ${hexOff(distPos)}`, distPos);
        break;
      }
      copyBack(dist + 0x4000, n + 2);
    }
    // trailing literal count lives in the low 2 bits of the last distance byte
    const s = src[ip - 2] & 3;
    if (s) lits(s);
    state = s;
  }
  if (outputSize != null && outputSize > 0 && out.pos !== outputSize) {
    fail(`LZO1X stream decoded to ${out.pos} bytes but ${outputSize} were expected`, ip);
  }
  return { data: out.result(), consumed: ip, info: { trailing: end - ip } };
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------
const HLOG = 15;
const MAX_DIST = 0xBFFF;

export function lzo1xCompress(bytes) {
  const n = bytes.length;
  const out = new Uint8Array(n + Math.ceil(n / 16) + 64 + 3);
  let o = 0;
  const table = new Int32Array(1 << HLOG).fill(-1);
  let lastDistByte = -1; // index in out of the byte holding the trailing-literal bits
  let litStart = 0;
  const emitExt = (val, base) => {
    // val > base: emit 0 then the remainder in 255-steps
    let rem = val - base;
    out[o++] = 0;
    while (rem > 255) { out[o++] = 0; rem -= 255; }
    out[o++] = rem;
  };
  const emitLits = (upto) => {
    const L = upto - litStart;
    if (L === 0) return;
    if (lastDistByte < 0) {
      // start of stream
      if (L <= 238) out[o++] = 17 + L;
      else if (L - 3 <= 15) out[o++] = L - 3;
      else emitExt(L - 3, 15);
    } else if (L <= 3) {
      out[lastDistByte] |= L;
    } else if (L - 3 <= 15) {
      out[o++] = L - 3;
    } else {
      emitExt(L - 3, 15);
    }
    out.set(bytes.subarray(litStart, upto), o);
    o += L;
    litStart = upto;
  };
  const emitMatch = (dist, len) => {
    if (len <= 8 && dist <= 0x800) {
      const d = dist - 1;
      out[o++] = ((len - 1) << 5) | ((d & 7) << 2);
      lastDistByte = o - 1;
      out[o++] = d >> 3;
    } else if (dist <= 0x4000) {
      if (len - 2 <= 31) out[o++] = 32 | (len - 2);
      else { out[o++] = 32; let rem = len - 2 - 31; while (rem > 255) { out[o++] = 0; rem -= 255; } out[o++] = rem; }
      const v = (dist - 1) << 2;
      lastDistByte = o;
      out[o++] = v & 255; out[o++] = v >> 8;
    } else {
      const d = dist - 0x4000;
      const hi = (d & 0x4000) >> 11;
      if (len - 2 <= 7) out[o++] = 16 | hi | (len - 2);
      else { out[o++] = 16 | hi; let rem = len - 2 - 7; while (rem > 255) { out[o++] = 0; rem -= 255; } out[o++] = rem; }
      const v = (d & 0x3fff) << 2;
      lastDistByte = o;
      out[o++] = v & 255; out[o++] = v >> 8;
    }
  };
  let ip = 0;
  // the first instruction cannot be a match, so the first byte is always literal
  if (n > 0) ip = 1;
  while (ip + 4 <= n) {
    const v = bytes[ip] | (bytes[ip + 1] << 8) | (bytes[ip + 2] << 16) | (bytes[ip + 3] << 24);
    const h = Math.imul(v, 0x9E3779B1) >>> (32 - HLOG);
    const ref = table[h];
    table[h] = ip;
    if (ref >= 0 && ip - ref <= MAX_DIST && bytes[ref] === bytes[ip] && bytes[ref + 1] === bytes[ip + 1] && bytes[ref + 2] === bytes[ip + 2] && bytes[ref + 3] === bytes[ip + 3]) {
      let len = 4;
      while (ip + len < n && bytes[ref + len] === bytes[ip + len]) len++;
      emitLits(ip);
      emitMatch(ip - ref, len);
      ip += len;
      litStart = ip;
      continue;
    }
    ip++;
  }
  emitLits(n);
  out[o++] = 0x11; out[o++] = 0; out[o++] = 0;
  return out.slice(0, o);
}
