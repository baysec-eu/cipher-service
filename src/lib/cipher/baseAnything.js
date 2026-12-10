// Base-N custom radix, Base45 (RFC 9285) and Z85 (ZeroMQ RFC 32).
// The existing BaseX op already does arbitrary custom alphabets via big-integer
// conversion; base_anything adds the convenience of a numeric radix (2-64) with
// an auto-generated standard alphabet, and optional custom alphabet override.

const STD64 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/';

// Empty -> 64; an explicit radix must be 2..64 (0 is an error, not the default).
function radixOf(radix) {
  if (radix === undefined || radix === null || String(radix).trim() === '') return 64;
  const r = parseInt(radix, 10);
  if (!Number.isFinite(r) || r < 2 || r > 64) throw new Error(`Radix must be between 2 and 64 (got ${radix})`);
  return r;
}

// ---- Base-N custom radix (big-integer, leading-zero preserving) ----
export function baseAnythingEncode(input, radix, customAlphabet) {
  const alphabet = (customAlphabet && customAlphabet.length >= 2) ? customAlphabet : STD64.slice(0, radixOf(radix));
  if (alphabet.length < 2) throw new Error('Radix/alphabet must be at least 2');
  const base = BigInt(alphabet.length);
  const bytes = new TextEncoder().encode(String(input ?? ''));
  if (bytes.length === 0) return '';
  let zeros = 0;
  for (const b of bytes) { if (b === 0) zeros++; else break; }
  let num = 0n;
  for (const b of bytes) num = num * 256n + BigInt(b);
  let out = '';
  while (num > 0n) { out = alphabet[Number(num % base)] + out; num = num / base; }
  return alphabet[0].repeat(zeros) + out;
}

export function baseAnythingDecode(input, radix, customAlphabet) {
  const alphabet = (customAlphabet && customAlphabet.length >= 2) ? customAlphabet : STD64.slice(0, radixOf(radix));
  if (alphabet.length < 2) throw new Error('Radix/alphabet must be at least 2');
  const s = String(input ?? '');
  if (!s) return '';
  const base = BigInt(alphabet.length);
  let zeros = 0;
  for (const c of s) { if (c === alphabet[0]) zeros++; else break; }
  let num = 0n;
  for (const c of s) {
    const v = alphabet.indexOf(c);
    if (v === -1) throw new Error(`Invalid character '${c}' for radix ${alphabet.length}`);
    num = num * base + BigInt(v);
  }
  const bytes = [];
  while (num > 0n) { bytes.unshift(Number(num % 256n)); num = num / 256n; }
  const arr = new Uint8Array(zeros + bytes.length);
  arr.set(bytes, zeros);
  return new TextDecoder().decode(arr);
}

// ---- Base45 (RFC 9285) ----
const B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

export function base45Encode(input) {
  const bytes = new TextEncoder().encode(String(input ?? ''));
  let out = '';
  for (let i = 0; i < bytes.length; i += 2) {
    if (i + 1 < bytes.length) {
      let n = bytes[i] * 256 + bytes[i + 1];
      const c = n % 45; n = (n - c) / 45;
      const d = n % 45; n = (n - d) / 45;
      const e = n % 45;
      out += B45[c] + B45[d] + B45[e];
    } else {
      let n = bytes[i];
      const c = n % 45; n = (n - c) / 45;
      const d = n % 45;
      out += B45[c] + B45[d];
    }
  }
  return out;
}

export function base45Decode(input) {
  const s = String(input ?? '');
  if (!s) return '';
  const vals = [];
  for (const ch of s) {
    const v = B45.indexOf(ch);
    if (v === -1) throw new Error(`Invalid Base45 character '${ch}'`);
    vals.push(v);
  }
  const bytes = [];
  for (let i = 0; i < vals.length; i += 3) {
    if (i + 2 < vals.length) {
      const n = vals[i] + vals[i + 1] * 45 + vals[i + 2] * 45 * 45;
      if (n > 0xFFFF) throw new Error('Invalid Base45 group (overflow)');
      bytes.push((n >> 8) & 0xFF, n & 0xFF);
    } else if (i + 1 < vals.length) {
      const n = vals[i] + vals[i + 1] * 45;
      if (n > 0xFF) throw new Error('Invalid Base45 trailing group (overflow)');
      bytes.push(n & 0xFF);
    } else {
      throw new Error('Invalid Base45 length (leftover single character)');
    }
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// ---- Z85 (ZeroMQ) ----
const Z85 = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';

// Byte-level codecs (input/output length must be multiple of 4 / 5).
export function z85EncodeBytes(bytes) {
  if (bytes.length % 4 !== 0) throw new Error('Z85 input must be a multiple of 4 bytes');
  let out = '';
  for (let i = 0; i < bytes.length; i += 4) {
    let value = ((bytes[i] * 256 + bytes[i + 1]) * 256 + bytes[i + 2]) * 256 + bytes[i + 3];
    const chars = [];
    for (let j = 0; j < 5; j++) { chars.unshift(Z85[value % 85]); value = Math.floor(value / 85); }
    out += chars.join('');
  }
  return out;
}

export function z85DecodeBytes(str) {
  const s = String(str || '');
  if (s.length % 5 !== 0) throw new Error('Z85 string must be a multiple of 5 characters');
  const bytes = [];
  for (let i = 0; i < s.length; i += 5) {
    let value = 0;
    for (let j = 0; j < 5; j++) {
      const v = Z85.indexOf(s[i + j]);
      if (v === -1) throw new Error(`Invalid Z85 character '${s[i + j]}'`);
      value = value * 85 + v;
    }
    bytes.push((value >>> 24) & 0xFF, (value >>> 16) & 0xFF, (value >>> 8) & 0xFF, value & 0xFF);
  }
  return Uint8Array.from(bytes);
}

// String ops: UTF-8 bytes padded with NUL to a multiple of 4; the byte count is
// stored as a leading char so decode restores the exact original length.
export function z85Encode(input) {
  const raw = new TextEncoder().encode(String(input ?? ''));
  const pad = (4 - (raw.length % 4)) % 4;
  const padded = new Uint8Array(raw.length + pad);
  padded.set(raw);
  // prefix: one Z85 char for the pad count (0-3)
  return Z85[pad] + z85EncodeBytes(padded);
}

export function z85Decode(input) {
  const s = String(input ?? '');
  if (!s) return '';
  const pad = Z85.indexOf(s[0]);
  if (pad < 0 || pad > 3) throw new Error('Invalid Z85 length prefix');
  const bytes = z85DecodeBytes(s.slice(1));
  const end = bytes.length - pad;
  return new TextDecoder().decode(bytes.slice(0, end));
}
