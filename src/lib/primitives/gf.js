// GF(2^8) finite-field primitives - browser-safe pure ESM.
// These are the arithmetic building blocks for byte-oriented ciphers (AES and
// friends). All operation wrappers take a hex string and return a hex string so
// they chain cleanly in the recipe/graph engine. The low-level *Byte helpers
// operate on plain numbers (0..255) and are reused by blockPrimitives.js.

// --- hex helpers ---------------------------------------------------------
export function cleanHex(s) {
  return String(s == null ? '' : s).replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '');
}

export function hexToBytes(s) {
  let h = cleanHex(s);
  if (h.length % 2) h = '0' + h;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function bytesToHex(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}

// Parse an irreducible-polynomial parameter. Accepts 0x-hex, plain decimal or a
// number. Defaults to the AES field polynomial x^8+x^4+x^3+x+1 = 0x11b.
export function parsePoly(v) {
  if (v == null || v === '') return 0x11b;
  if (typeof v === 'number') return v & 0x1ff;
  const str = String(v).trim().toLowerCase();
  if (str.startsWith('0x')) {
    const n = parseInt(str.slice(2), 16);
    return isNaN(n) ? 0x11b : n;
  }
  const n = parseInt(str, 10);
  return isNaN(n) ? 0x11b : n;
}

// --- core field arithmetic (numbers) -------------------------------------
// Russian-peasant multiplication in GF(2^8) with reduction modulo `poly`.
export function gfMulByte(a, b, poly = 0x11b) {
  a &= 0xff;
  b &= 0xff;
  const reduce = poly & 0xff; // low 8 bits of the polynomial (0x1b for AES)
  let result = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) result ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= reduce;
    b >>= 1;
  }
  return result & 0xff;
}

// Multiplicative inverse in GF(2^8); 0 maps to 0 by AES convention.
export function gfInvByte(a, poly = 0x11b) {
  a &= 0xff;
  if (a === 0) return 0;
  for (let i = 1; i < 256; i++) {
    if (gfMulByte(a, i, poly) === 1) return i;
  }
  return 0;
}

// Exponentiation by squaring in GF(2^8). 0^0 = 1, 0^(>0) = 0.
export function gfPowByte(a, e, poly = 0x11b) {
  a &= 0xff;
  let exp = e >>> 0;
  let result = 1;
  let base = a;
  while (exp > 0) {
    if (exp & 1) result = gfMulByte(result, base, poly);
    base = gfMulByte(base, base, poly);
    exp >>>= 1;
  }
  return result & 0xff;
}

// --- operation wrappers (hex string in / hex string out) -----------------

// Multiply every input byte by a single operand byte in the field.
export function gf_mul(input, operandB, polynomial) {
  const poly = parsePoly(polynomial);
  const a = hexToBytes(input);
  const b = hexToBytes(operandB);
  const mult = b.length ? b[0] : 0;
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = gfMulByte(a[i], mult, poly);
  return bytesToHex(out);
}

// Multiplicative inverse of every input byte.
export function gf_inverse(input, polynomial) {
  const poly = parsePoly(polynomial);
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = gfInvByte(a[i], poly);
  return bytesToHex(out);
}

// Field addition == bitwise XOR. operandB repeats over the input length.
export function gf_add(input, operandB) {
  const a = hexToBytes(input);
  const b = hexToBytes(operandB);
  if (b.length === 0) return bytesToHex(a);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i % b.length];
  return bytesToHex(out);
}

// Raise every input byte to an exponent in the field.
export function gf_pow(input, gfExponent, polynomial) {
  const poly = parsePoly(polynomial);
  const e = parseInt(gfExponent, 10);
  const exp = isNaN(e) ? 0 : e;
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = gfPowByte(a[i], exp, poly);
  return bytesToHex(out);
}
