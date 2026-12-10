// LZF (liblzf) raw format, decode + encode.
import { OutBuf, fail, hexOff, DEFAULT_LIMIT } from './common.js';

export function lzfDecompress(bytes, { maxOutput = DEFAULT_LIMIT, outputSize } = {}) {
  const out = new OutBuf(maxOutput, outputSize || bytes.length * 3);
  const end = bytes.length;
  let ip = 0;
  while (ip < end) {
    const cpos = ip;
    const c = bytes[ip++];
    if (c < 32) {
      const n = c + 1;
      if (ip + n > end) fail(`truncated LZF literal run: ${n} bytes at offset ${hexOff(ip)} but only ${end - ip} remain`, ip);
      out.inOffset = cpos;
      out.pushBytes(bytes, ip, ip + n);
      ip += n;
    } else {
      let len = c >>> 5;
      if (len === 7) {
        if (ip >= end) fail(`truncated LZF back reference at offset ${hexOff(cpos)}`, cpos);
        len += bytes[ip++];
      }
      if (ip >= end) fail(`truncated LZF back reference at offset ${hexOff(cpos)}`, cpos);
      const dist = ((c & 31) << 8) + bytes[ip++] + 1;
      if (dist > out.pos) fail(`LZF back reference at offset ${hexOff(cpos)} points ${dist} bytes back but only ${out.pos} bytes were produced`, cpos);
      out.inOffset = cpos;
      out.copy(dist, len + 2);
    }
  }
  if (outputSize != null && outputSize > 0 && out.pos !== outputSize) {
    fail(`LZF data decoded to ${out.pos} bytes but ${outputSize} were expected`, end);
  }
  return { data: out.result(), consumed: end, info: {} };
}

const HLOG = 16;
const MAX_LIT = 32, MAX_OFF = 8192, MAX_REF = 264;

export function lzfCompress(bytes) {
  const n = bytes.length;
  const out = new Uint8Array(n + Math.ceil(n / 32) + 16);
  const table = new Int32Array(1 << HLOG).fill(-1);
  let o = 0;
  let litStart = 0;
  const flushLits = (upto) => {
    while (litStart < upto) {
      const k = Math.min(MAX_LIT, upto - litStart);
      out[o++] = k - 1;
      out.set(bytes.subarray(litStart, litStart + k), o);
      o += k;
      litStart += k;
    }
  };
  let ip = 0;
  while (ip + 2 < n) {
    const v = (bytes[ip] << 16) | (bytes[ip + 1] << 8) | bytes[ip + 2];
    const h = Math.imul(v, 0x9E3779B1) >>> (32 - HLOG);
    const ref = table[h];
    table[h] = ip;
    const dist = ip - ref;
    if (ref >= 0 && dist <= MAX_OFF && bytes[ref] === bytes[ip] && bytes[ref + 1] === bytes[ip + 1] && bytes[ref + 2] === bytes[ip + 2]) {
      let len = 3;
      const maxLen = Math.min(MAX_REF, n - ip);
      while (len < maxLen && bytes[ref + len] === bytes[ip + len]) len++;
      flushLits(ip);
      const l = len - 2, d = dist - 1;
      if (l < 7) out[o++] = (l << 5) | (d >> 8);
      else { out[o++] = (7 << 5) | (d >> 8); out[o++] = l - 7; }
      out[o++] = d & 255;
      // index the positions inside the match
      const stop = Math.min(ip + len, n - 2);
      for (let k = ip + 1; k < stop; k++) {
        const vv = (bytes[k] << 16) | (bytes[k + 1] << 8) | bytes[k + 2];
        table[Math.imul(vv, 0x9E3779B1) >>> (32 - HLOG)] = k;
      }
      ip += len;
      litStart = ip;
      continue;
    }
    ip++;
  }
  flushLits(n);
  return out.slice(0, o);
}
