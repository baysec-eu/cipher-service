// Bit/byte-level building blocks - browser-safe pure ESM.
// Low-level reversible transforms a user can chain to build their own data
// paths. Byte data arrives and leaves as a hex string; bit-string ops use
// explicit '0'/'1' text. These intentionally do NOT duplicate the XOR/AND/OR/
// NOT/shift/rotate ops already in bitwise.js - they add width-aware rotation,
// reordering, Gray code, bit/byte conversions, interleaving and concatenation.

import { hexToBytes, bytesToHex, cleanHex } from './gf.js';
import { describePositions } from '../decoder/invalidChars.js';

// MSB-first bit <-> byte helpers.
function bytesToBitArray(bytes) {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 0; b < 8; b++) bits[i * 8 + b] = (bytes[i] >> (7 - b)) & 1;
  }
  return bits;
}
function bitArrayToBytes(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) out[i >> 3] |= 1 << (7 - (i & 7));
  }
  return out;
}

// Reverse the whole bit sequence of the input. Self-inverse.
export function bit_reverse(input) {
  const bits = bytesToBitArray(hexToBytes(input));
  bits.reverse();
  return bytesToHex(bitArrayToBytes(bits));
}

// Swap the high and low nibble of every byte. Self-inverse.
export function nibble_swap(input) {
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = ((a[i] << 4) | (a[i] >> 4)) & 0xff;
  return bytesToHex(out);
}

// Reverse byte order (endianness swap). Self-inverse.
export function byte_reverse(input) {
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[a.length - 1 - i];
  return bytesToHex(out);
}

// Empty -> 8; an explicit width below 1 (e.g. 0) is an error, not the default.
function clampWidth(w) {
  const n = parseInt(w, 10);
  if (isNaN(n)) return 8;
  if (n < 1) throw new Error(`Bit width must be at least 1 (got ${n})`);
  return n;
}

function rotateWithin(input, amount, bitWidth, dir) {
  const bits = bytesToBitArray(hexToBytes(input));
  const w = clampWidth(bitWidth);
  let amt = parseInt(amount, 10);
  if (isNaN(amt)) amt = 1; // default 1 when the amount is empty
  amt = ((amt % w) + w) % w;
  const groups = Math.floor(bits.length / w);
  for (let g = 0; g < groups; g++) {
    const start = g * w;
    const src = bits.slice(start, start + w);
    for (let i = 0; i < w; i++) {
      const from = dir === 'left' ? (i + amt) % w : (i - amt + w) % w;
      bits[start + i] = src[from];
    }
  }
  return bytesToHex(bitArrayToBytes(bits));
}

// Rotate each bitWidth-bit group left by `rotateAmount`. Inverse: rotate right.
export function rotate_bits_left(input, rotateAmount, bitWidth) {
  return rotateWithin(input, rotateAmount, bitWidth, 'left');
}
export function rotate_bits_right(input, rotateAmount, bitWidth) {
  return rotateWithin(input, rotateAmount, bitWidth, 'right');
}

// Population count (number of set bits) across the input. One-way analysis.
export function popcount(input) {
  const a = hexToBytes(input);
  let count = 0;
  for (let i = 0; i < a.length; i++) {
    let v = a[i];
    while (v) { count += v & 1; v >>= 1; }
  }
  return String(count);
}

// Overall parity bit (XOR of all bits). One-way analysis.
export function parity(input) {
  const a = hexToBytes(input);
  let p = 0;
  for (let i = 0; i < a.length; i++) {
    let v = a[i];
    while (v) { p ^= v & 1; v >>= 1; }
  }
  return String(p);
}

// Per-byte Gray code encode/decode. Inverse pair.
// Hex input for the Gray code ops: whitespace, separators and 0x / \x
// prefixes are fine; any other character is an error instead of being dropped.
function strictHexBytes(input, opName) {
  const text = String(input ?? '');
  const pre = text.replace(/0x/gi, '  ').replace(/\\x/gi, '  ');
  const bad = [];
  Array.from(pre).forEach((c, i) => { if (!/[0-9a-fA-F\s:,;\-_]/.test(c)) bad.push(i + 1); });
  if (bad.length) {
    throw new Error(`${opName} expects hex bytes; ${bad.length} invalid character(s) at position(s) ${describePositions(bad)}`);
  }
  return hexToBytes(input);
}

export function gray_encode(input) {
  const a = strictHexBytes(input, 'Gray Encode');
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ (a[i] >> 1);
  return bytesToHex(out);
}
export function gray_decode(input) {
  const a = strictHexBytes(input, 'Gray Decode');
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    let g = a[i];
    let b = g;
    while (g >>= 1) b ^= g;
    out[i] = b & 0xff;
  }
  return bytesToHex(out);
}

// hex bytes -> MSB-first '0'/'1' bit string, and back. Inverse pair.
export function bytes_to_bits(input) {
  const bits = bytesToBitArray(hexToBytes(input));
  let s = '';
  for (let i = 0; i < bits.length; i++) s += bits[i] ? '1' : '0';
  return s;
}
export function bits_to_bytes(input) {
  const str = String(input == null ? '' : input).replace(/[^01]/g, '');
  const bits = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bits[i] = str[i] === '1' ? 1 : 0;
  return bytesToHex(bitArrayToBytes(bits));
}

// Pack/unpack fixed-width symbols. unpack_bits: hex -> space-separated decimal
// symbols of bitsPerSymbol bits each (MSB-first). pack_bits reverses it. Round-
// trips exactly when bitsPerSymbol divides the total bit count.
function clampSymbolBits(v) {
  const n = parseInt(v, 10);
  if (isNaN(n)) return 8;
  if (n < 1 || n > 32) throw new Error(`Bits per symbol must be between 1 and 32 (got ${n})`);
  return n;
}
export function unpack_bits(input, bitsPerSymbol) {
  const w = clampSymbolBits(bitsPerSymbol);
  const bits = bytesToBitArray(hexToBytes(input));
  const symbols = [];
  for (let i = 0; i < bits.length; i += w) {
    let val = 0;
    for (let j = 0; j < w; j++) {
      val = (val << 1) | (i + j < bits.length ? bits[i + j] : 0);
    }
    symbols.push(val >>> 0);
  }
  return symbols.join(' ');
}
export function pack_bits(input, bitsPerSymbol) {
  const w = clampSymbolBits(bitsPerSymbol);
  const symbols = String(input == null ? '' : input)
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter((x) => x.length > 0)
    .map((x) => parseInt(x, 10) >>> 0);
  const bits = new Uint8Array(symbols.length * w);
  for (let s = 0; s < symbols.length; s++) {
    for (let j = 0; j < w; j++) {
      bits[s * w + j] = (symbols[s] >> (w - 1 - j)) & 1;
    }
  }
  return bytesToHex(bitArrayToBytes(bits));
}

// Block interleaver: write row-wise into an N-column matrix, read column-wise.
// deinterleave reverses it. Requires the byte count divisible by the column
// count so the rectangle is full (and the transform is exactly invertible).
function clampColumns(v) {
  const n = parseInt(v, 10);
  if (isNaN(n)) return 2;
  if (n < 1) throw new Error(`Columns must be at least 1 (got ${n})`);
  return n;
}
export function interleave(input, interleaveColumns) {
  const a = hexToBytes(input);
  const cols = clampColumns(interleaveColumns);
  if (a.length % cols !== 0) {
    throw new Error(`interleave needs the byte count (${a.length}) divisible by columns (${cols})`);
  }
  const rows = a.length / cols;
  const out = new Uint8Array(a.length);
  let k = 0;
  for (let c = 0; c < cols; c++) {
    for (let r = 0; r < rows; r++) out[k++] = a[r * cols + c];
  }
  return bytesToHex(out);
}
export function deinterleave(input, interleaveColumns) {
  const a = hexToBytes(input);
  const cols = clampColumns(interleaveColumns);
  if (a.length % cols !== 0) {
    throw new Error(`deinterleave needs the byte count (${a.length}) divisible by columns (${cols})`);
  }
  const rows = a.length / cols;
  const out = new Uint8Array(a.length);
  let k = 0;
  for (let c = 0; c < cols; c++) {
    for (let r = 0; r < rows; r++) out[r * cols + c] = a[k++];
  }
  return bytesToHex(out);
}

// Concatenate two hex blocks (input then operandB) at byte level.
export function bitwise_concat(input, operandB) {
  return (cleanHex(input) + cleanHex(operandB)).toLowerCase();
}
