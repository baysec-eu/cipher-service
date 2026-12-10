/**
 * Number theory for cryptanalysis work (BigInt throughout) and exact column
 * statistics for delimiter-separated numbers. Every operation accepts decimal
 * and 0x-prefixed hexadecimal integers.
 */

import { toBytes, bytesToHex, bytesToBase64 } from '../binary/binUtils.js';
import { trimEndSet, trimSet } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// parsing
// ---------------------------------------------------------------------------
// Digit separators accepted inside a number: underscore, apostrophe, no-break / thin / narrow spaces.
// Plain spaces separate numbers.
const DIGIT_SEP = /[_'\u00a0\u2009\u202f]/g;
export function parseBig(s) {
  const t = String(s).trim().replace(DIGIT_SEP, '');
  if (/^[+-]?0x[0-9a-f]+$/i.test(t)) { const neg = t[0] === '-'; const v = BigInt(t.replace(/^[+-]/, '')); return neg ? -v : v; }
  if (/^[+-]?0b[01]+$/i.test(t)) { const neg = t[0] === '-'; const v = BigInt(t.replace(/^[+-]/, '')); return neg ? -v : v; }
  if (/^[+-]?\d+$/.test(t)) return BigInt(t);
  return null;
}
/**
 * Split text into integers. Separators: whitespace, commas, semicolons, newlines, parentheses,
 * '^', '=', '≡' and the word "mod"; "name=value" prefixes are ignored.
 * Returns { values, bad }.
 */
export function parseList(text) {
  const src = String(text == null ? '' : text).replace(/\b[a-z]\w*\s*[=:]/gi, ' ');
  // plain ASCII whitespace separates numbers; no-break / thin spaces are digit separators
  const toks = src.split(/[ \t\r\n\f\v,;()[\]{}^=≡]+|\bmod\b/i).filter(Boolean);
  const values = [], bad = [];
  for (const t of toks) {
    if (/^(?:mod|x|pow|gcd|lcm)$/i.test(t)) continue;
    const v = parseBig(t);
    if (v === null) bad.push(t); else values.push(v);
  }
  return { values, bad };
}
const NUM_RE = "[+-]?(?:0x[0-9a-f_'\u00a0\u2009\u202f]+|0b[01_]+|\\d[\\d_'\u00a0\u2009\u202f]*)";
/**
 * Parse congruences. Accepted forms, separated by newlines, commas or semicolons:
 * "r mod m", "x = r mod m", "x ≡ r (mod m)", "(r, m)", "r m" (and "r, m" one per line).
 * Returns { pairs } or { error }.
 */
export function parseCongruences(text) {
  const src = String(text == null ? '' : text).trim();
  if (!src) return { error: 'no congruences given' };
  const pairs = [];
  const modRe = new RegExp(`(?:x\\s*[=≡]\\s*)?(${NUM_RE})\\s*\\(?\\s*mod\\s*(${NUM_RE})\\s*\\)?|\\(\\s*(${NUM_RE})\\s*[,;\\s]\\s*(${NUM_RE})\\s*\\)`, 'gi');
  if (/mod|\(/i.test(src)) {
    let rest = src;
    for (const m of src.matchAll(modRe)) {
      const r = parseBig(m[1] ?? m[3]), mm = parseBig(m[2] ?? m[4]);
      if (r === null || mm === null) return { error: `cannot read "${m[0]}"` };
      pairs.push([r, mm]);
      rest = rest.replace(m[0], ' ');
    }
    const left = rest.replace(/[\s,;]+/g, '');
    if (left) return { error: `cannot read "${left.slice(0, 60)}" as a congruence` };
    return pairs.length ? { pairs } : { error: 'no congruences found' };
  }
  // no "mod" keyword: one "r m" / "r, m" pair per line, else a flat list read in pairs
  const lines = src.split(/\n|;/).map((l) => l.trim()).filter(Boolean);
  const perLine = lines.map((l) => parseList(l));
  if (lines.length > 1 && perLine.every((p) => !p.bad.length && p.values.length === 2)) return { pairs: perLine.map((p) => p.values) };
  const all = parseList(src);
  if (all.bad.length) return { error: `not an integer: ${all.bad.join(', ')}` };
  if (all.values.length < 2 || all.values.length % 2) return { error: `expected residue/modulus pairs, found ${all.values.length} number(s)` };
  for (let i = 0; i < all.values.length; i += 2) pairs.push([all.values[i], all.values[i + 1]]);
  return { pairs };
}

// ---------------------------------------------------------------------------
// core arithmetic
// ---------------------------------------------------------------------------
const abs = (a) => (a < 0n ? -a : a);
export const mod = (a, m) => { const r = a % m; return r < 0n ? r + (m < 0n ? -m : m) : r; };
export function gcd(a, b) { a = abs(a); b = abs(b); while (b) [a, b] = [b, a % b]; return a; }
export function lcm(a, b) { if (a === 0n || b === 0n) return 0n; return abs(a / gcd(a, b) * b); }
/** Extended GCD: returns { g, x, y } with a*x + b*y = g >= 0. */
export function egcd(a, b) {
  let [r0, r1] = [a, b], [s0, s1] = [1n, 0n], [t0, t1] = [0n, 1n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; [t0, t1] = [t1, t0 - q * t1]; }
  if (r0 < 0n) { r0 = -r0; s0 = -s0; t0 = -t0; }
  return { g: r0, x: s0, y: t0 };
}
export function modInverse(a, m) {
  if (m <= 0n) throw new Error('modulus must be positive');
  const { g, x } = egcd(mod(a, m), m);
  if (g !== 1n) return null;
  return mod(x, m);
}
export function modPow(b, e, m) {
  if (m <= 0n) throw new Error('modulus must be positive');
  if (m === 1n) return 0n;
  if (e < 0n) { const inv = modInverse(b, m); if (inv === null) throw new Error('base is not invertible, negative exponent impossible'); b = inv; e = -e; }
  let r = 1n; b = mod(b, m);
  while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; }
  return r;
}
export const bitLength = (n) => (n === 0n ? 0 : abs(n).toString(2).length);

/** Integer k-th root: { root: floor(n^(1/k)), exact } (n >= 0). */
export function iroot(n, k) {
  if (k < 1n) throw new Error('root degree must be >= 1');
  if (n < 0n) {
    if (k % 2n === 0n) throw new Error('even root of a negative number');
    const r = iroot(-n, k); return { root: -r.root, exact: r.exact };
  }
  if (n < 2n) return { root: n, exact: true };
  const K = Number(k);
  // initial guess above the root
  let x = 1n << BigInt(Math.ceil(bitLength(n) / K));
  for (;;) {
    const y = ((k - 1n) * x + n / x ** (k - 1n)) / k;
    if (y >= x) break;
    x = y;
  }
  while (x ** k > n) x--;
  while ((x + 1n) ** k <= n) x++;
  return { root: x, exact: x ** k === n };
}

// ---------------------------------------------------------------------------
// primality
// ---------------------------------------------------------------------------
const SMALL_PRIMES = [];
{ const lim = 2000; const sieve = new Uint8Array(lim + 1); for (let i = 2; i <= lim; i++) { if (!sieve[i]) { SMALL_PRIMES.push(BigInt(i)); for (let j = i * i; j <= lim; j += i) sieve[j] = 1; } } }

function millerRabin(n, a) {
  let d = n - 1n, s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s++; }
  let x = modPow(a, d, n);
  if (x === 1n || x === n - 1n) return true;
  for (let i = 1; i < s; i++) { x = x * x % n; if (x === n - 1n) return true; if (x === 1n) return false; }
  return false;
}
export function jacobi(a, n) {
  if (n <= 0n || (n & 1n) === 0n) throw new Error('Jacobi symbol needs an odd positive modulus');
  a = mod(a, n);
  let t = 1;
  while (a !== 0n) {
    while ((a & 1n) === 0n) { a >>= 1n; const r = n % 8n; if (r === 3n || r === 5n) t = -t; }
    [a, n] = [n, a];
    if (a % 4n === 3n && n % 4n === 3n) t = -t;
    a %= n;
  }
  return n === 1n ? t : 0;
}
function isSquare(n) { if (n < 0n) return false; return iroot(n, 2n).exact; }
function strongLucas(n) {
  // Selfridge method A
  let D = 5n;
  for (let i = 0; ; i++) {
    const j = jacobi(D, n);
    if (j === -1) break;
    if (j === 0 && abs(D) !== n) return false;
    D = D > 0n ? -(D + 2n) : -(D - 2n);
    if (i === 20 && isSquare(n)) return false;
  }
  const P = 1n, Q = (1n - D) / 4n;
  let d = n + 1n, s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s++; }
  // binary Lucas sequence U_d, V_d mod n
  let U = 1n, V = P, Qk = mod(Q, n);
  const inv2 = (n + 1n) / 2n;
  const bits = d.toString(2);
  for (let i = 1; i < bits.length; i++) {
    U = U * V % n;
    V = mod(V * V - 2n * Qk, n);
    Qk = Qk * Qk % n;
    if (bits[i] === '1') {
      const U2 = mod((P * U + V) * inv2, n);
      const V2 = mod((D * U + P * V) * inv2, n);
      U = U2; V = V2; Qk = Qk * mod(Q, n) % n;
    }
  }
  if (U === 0n || V === 0n) return true;
  for (let r = 1; r < s; r++) {
    V = mod(V * V - 2n * Qk, n);
    Qk = Qk * Qk % n;
    if (V === 0n) return true;
  }
  return false;
}
const MR_DET_BOUND = 3317044064679887385961981n; // first 13 prime bases are deterministic below this
/** Primality: { prime, method, factor? } */
export function isPrime(n) {
  if (n < 2n) return { prime: false, method: 'n < 2' };
  for (const p of SMALL_PRIMES) { if (n === p) return { prime: true, method: 'small prime table' }; if (n % p === 0n) return { prime: false, method: 'trial division', factor: p }; }
  if (n < 2000n * 2000n) return { prime: true, method: 'trial division (no factor up to sqrt)' };
  if (n < MR_DET_BOUND) {
    for (const a of SMALL_PRIMES.slice(0, 13)) if (!millerRabin(n, a)) return { prime: false, method: `Miller-Rabin witness ${a}` };
    return { prime: true, method: 'deterministic Miller-Rabin (13 prime bases, n < 3.3e24)' };
  }
  if (!millerRabin(n, 2n)) return { prime: false, method: 'Miller-Rabin witness 2' };
  if (!strongLucas(n)) return { prime: false, method: 'strong Lucas test (BPSW)' };
  return { prime: true, method: 'BPSW probable prime (no known counterexample)' };
}
export function nextPrime(n) {
  if (n < 2n) return 2n;
  let c = n + 1n;
  if (c > 2n && (c & 1n) === 0n) c++;
  while (!isPrime(c).prime) c += c === 2n ? 1n : 2n;
  return c;
}
export function prevPrime(n) {
  if (n <= 2n) return null;
  if (n === 3n) return 2n;
  let c = n - 1n;
  if ((c & 1n) === 0n) c--;
  while (c >= 3n && !isPrime(c).prime) c -= 2n;
  return c >= 2n ? c : 2n;
}

// ---------------------------------------------------------------------------
// CRT, discrete log, square roots, continued fractions
// ---------------------------------------------------------------------------
/** Generalised CRT (non-coprime moduli allowed). Returns { x, m } or { error }. */
export function crt(pairs) {
  let x = 0n, m = 1n;
  for (const [r, mi] of pairs) {
    if (mi <= 0n) return { error: `modulus ${mi} must be positive` };
    const { g, x: p } = egcd(m, mi);
    const diff = mod(r, mi) - x;
    if (diff % g !== 0n) return { error: `congruences x = ${x} (mod ${m}) and x = ${r} (mod ${mi}) are inconsistent` };
    const l = m / g * mi;
    x = mod(x + m * mod(diff / g * p, mi / g), l);
    m = l;
  }
  return { x, m };
}

/** Baby-step giant-step: smallest x >= 0 with g^x = h (mod p), searching x < bound. */
export function discreteLog(g, h, p, bound) {
  g = mod(g, p); h = mod(h, p);
  if (h === 1n % p) return { x: 0n, steps: 0 };
  const m = iroot(bound - 1n, 2n).root + 1n;
  const table = new Map();
  let e = 1n % p;
  for (let j = 0n; j < m; j++) { const k = e.toString(); if (!table.has(k)) table.set(k, j); e = e * g % p; }
  const factor = modInverse(modPow(g, m, p), p);
  if (factor === null) return { error: 'g is not invertible modulo p' };
  let gamma = h;
  for (let i = 0n; i < m; i++) {
    const j = table.get(gamma.toString());
    if (j !== undefined) return { x: i * m + j, steps: Number(m * 2n) };
    gamma = gamma * factor % p;
  }
  return { x: null, steps: Number(m * 2n) };
}

/** Tonelli-Shanks: square roots of a modulo an odd prime p (or p = 2). Returns array of roots. */
export function sqrtMod(a, p) {
  a = mod(a, p);
  if (p === 2n) return [a];
  if (a === 0n) return [0n];
  if (modPow(a, (p - 1n) / 2n, p) !== 1n) return [];
  let q = p - 1n, s = 0n;
  while ((q & 1n) === 0n) { q >>= 1n; s++; }
  if (s === 1n) { const r = modPow(a, (p + 1n) / 4n, p); return [r, p - r].sort((x, y) => (x < y ? -1 : 1)); }
  let z = 2n;
  while (modPow(z, (p - 1n) / 2n, p) !== p - 1n) z++;
  let M = s, c = modPow(z, q, p), t = modPow(a, q, p), R = modPow(a, (q + 1n) / 2n, p);
  while (t !== 1n) {
    let i = 0n, t2 = t;
    while (t2 !== 1n) { t2 = t2 * t2 % p; i++; if (i === M) return []; }
    const b = modPow(c, 1n << (M - i - 1n), p);
    M = i; c = b * b % p; t = t * c % p; R = R * b % p;
  }
  return [R, p - R].sort((x, y) => (x < y ? -1 : 1));
}

/** Continued fraction of num/den and its convergents. */
export function continuedFraction(num, den) {
  if (den === 0n) throw new Error('denominator is zero');
  if (den < 0n) { num = -num; den = -den; }
  const terms = [];
  let a = num, b = den;
  while (b !== 0n) {
    let q = a / b; if (a % b !== 0n && a < 0n) q -= 1n; // floor
    terms.push(q);
    [a, b] = [b, a - q * b];
  }
  const conv = [];
  let [h0, h1, k0, k1] = [0n, 1n, 1n, 0n];
  for (const q of terms) { [h0, h1] = [h1, q * h1 + h0]; [k0, k1] = [k1, q * k1 + k0]; conv.push([h1, k1]); }
  return { terms, convergents: conv };
}

// ---------------------------------------------------------------------------
// integer <-> bytes
// ---------------------------------------------------------------------------
export function bigToBytes(n, endian = 'big', length = 0, signed = false) {
  let v = n;
  if (v < 0n) {
    if (!signed) throw new Error('negative value needs signed (two\'s complement) output');
    const needed = Math.ceil((bitLength(-v - 1n) + 1) / 8) || 1;
    if (length && needed > length) throw new Error(`value needs ${needed} bytes, more than the requested ${length}`);
    const bytesNeeded = Math.max(length, needed);
    v = (1n << BigInt(bytesNeeded * 8)) + v;
    length = bytesNeeded;
  }
  let hex = v.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let bytes = hex === '00' && v === 0n ? [0] : hex.match(/../g).map((x) => parseInt(x, 16));
  if (signed && n > 0n && bytes[0] & 0x80) bytes.unshift(0);
  if (length) {
    if (bytes.length > length) throw new Error(`value needs ${bytes.length} bytes, more than the requested ${length}`);
    while (bytes.length < length) bytes.unshift(signed && n < 0n ? 0xff : 0);
  }
  if (endian === 'little') bytes.reverse();
  return Uint8Array.from(bytes);
}
export function bytesToBig(bytes, endian = 'big', signed = false) {
  const b = endian === 'little' ? [...bytes].reverse() : [...bytes];
  if (!b.length) return 0n;
  let v = BigInt('0x' + b.map((x) => x.toString(16).padStart(2, '0')).join(''));
  if (signed && b[0] & 0x80) v -= 1n << BigInt(b.length * 8);
  return v;
}

// ---------------------------------------------------------------------------
// statistics on a column of numbers
// ---------------------------------------------------------------------------
/** Split one CSV line on a delimiter, honouring double quotes ("a,b" and "" escapes). */
function splitCsv(line, delim) {
  if (delim instanceof RegExp) return trimSet(line, ' \t').split(delim);
  const out = []; let cur = '', q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    // quotes are kept in the field so the number parser knows the field was quoted
    if (q) { if (c === '"') { if (line[i + 1] === '"') { cur += '""'; i++; } else { q = false; cur += c; } } else cur += c; }
    else if (c === '"') { q = true; cur += c; }
    else if (line.startsWith(delim, i)) { out.push(cur); cur = ''; i += delim.length - 1; }
    else cur += c;
  }
  out.push(cur);
  return out;
}
const THOUSANDS = { none: '', space: ' ', comma: ',', dot: '.', apostrophe: "'", underscore: '_' };
/**
 * Parse a number field into { int, scale } (value = int / 10^scale) using explicit separators.
 * No-break, thin and narrow spaces are always digit-group separators.
 */
function parseField(raw, decimal, thousands, notes) {
  const quoted = /^\s*".*"\s*$/.test(raw);
  let t = raw.trim().replace(/^"|"$/g, '').replace(/[\u00a0\u2009\u202f]/g, '');
  // a quoted CSV field such as "1,000" or "1.000,5" carries its own digit grouping
  if (quoted && (thousands === 'auto' || thousands === 'none')) {
    const grp = decimal === 'comma' ? /^[+-]?\d{1,3}(\.\d{3})+(,\d+)?$/ : /^[+-]?\d{1,3}(,\d{3})+(\.\d+)?$/;
    if (grp.test(t)) { t = t.split(decimal === 'comma' ? '.' : ',').join(''); if (notes && ![...notes].some((x) => x.startsWith('digit grouping'))) notes.add(`digit grouping inside quoted fields removed (e.g. "${raw.trim().replace(/^"|"$/g, '')}")`); }
  }
  if (thousands && thousands !== 'none') t = t.split(THOUSANDS[thousands]).join('');
  const hx = parseBig(t);
  if (hx !== null && !/[.,]/.test(t)) return { int: hx, scale: 0 };
  const dec = decimal === 'comma' ? ',' : '.';
  if (decimal === 'comma' && t.includes('.')) return null;
  const m = t.match(new RegExp(`^([+-]?)(\\d*)(?:\\${dec}(\\d+))?(?:[eE]([+-]?\\d+))?$`));
  if (!m || (!m[2] && !m[3])) return null;
  const frac = m[3] || '';
  let int = BigInt((m[1] === '-' ? '-' : '') + (m[2] || '0') + frac), scale = frac.length;
  if (m[4]) { const e = parseInt(m[4], 10); if (e >= scale) { int *= 10n ** BigInt(e - scale); scale = 0; } else scale -= e; }
  return { int, scale };
}
function fmtScaled(v, scale) {
  if (scale === 0) return v.toString();
  const neg = v < 0n; const s = abs(v).toString().padStart(scale + 1, '0');
  const frac = trimEndSet(s.slice(-scale), '0');
  return (neg ? '-' : '') + s.slice(0, -scale) + (frac ? '.' + frac : '');
}
/** Exact rational num/den as a decimal with up to `digits` decimals (rounded, trailing zeros trimmed). */
function ratToDecimal(num, den, digits = 15) {
  if (den < 0n) { num = -num; den = -den; }
  const scaled = num * 10n ** BigInt(digits);
  let q = scaled / den; const r = scaled % den;
  if (abs(r) * 2n >= den) q += num < 0n ? -1n : 1n;
  return fmtScaled(q, digits);
}
const sig = (x) => (Number.isFinite(x) ? String(Number(x.toPrecision(15))) : String(x));

/**
 * Column statistics.
 * @param delimiter 'auto' | ',' | ';' | 'tab' | 'space' | '|'
 * @param column 1-based column; 0 = every field
 * @param decimal 'auto' | 'dot' | 'comma'
 * @param thousands 'auto' | 'none' | 'space' | 'comma' | 'dot' | 'apostrophe' | 'underscore'
 * @param product 'off' | 'scientific' | 'exact'
 */
export function columnStats(text, delimiter = 'auto', column = 1, skipHeader = false, decimal = 'auto', thousands = 'auto', product = 'off') {
  const lines = String(text).split(/\r?\n/).filter((l) => l.trim() !== '');
  if (skipHeader) lines.shift();
  const resolved = [];
  const colNum = column === '' || column === null || column === undefined ? 1 : Number(column);
  if (!Number.isInteger(colNum) || colNum < 0) return { error: `column must be a whole number >= 0 (0 = every field), got "${column}"`, skipped: [] };
  // decimal separator
  let dec = decimal;
  if (dec === 'auto') {
    const commaDecimal = lines.length > 0 && lines.every((l) => /^\s*[+-]?\d+,\d+\s*$/.test(l) || /^\s*[+-]?\d+\s*$/.test(l)) && lines.some((l) => /,/.test(l));
    const semicolonData = lines.some((l) => l.includes(';')) && lines.some((l) => /\d,\d/.test(l)) && !lines.some((l) => /\d\.\d/.test(l));
    dec = commaDecimal || semicolonData ? 'comma' : 'dot';
    resolved.push(dec === 'comma' ? 'decimal separator: comma (every number uses "d,d" and no field delimiter fits better)' : 'decimal separator: dot');
  } else resolved.push(`decimal separator: ${dec} (parameter)`);
  // delimiter
  let delim;
  if (delimiter === 'auto') {
    const sample = lines.slice(0, 50).join('\n');
    if (sample.includes('\t')) delim = '\t';
    else if (sample.includes(';')) delim = ';';
    else if (sample.includes(',') && dec !== 'comma') delim = ',';
    else if (sample.includes('|')) delim = '|';
    else delim = /[ \t]+/;
    resolved.push(`field delimiter: ${delim === '\t' ? 'tab' : delim instanceof RegExp ? 'whitespace' : `"${delim}"`} (auto)`);
  } else {
    delim = delimiter === 'tab' ? '\t' : delimiter === 'space' ? /[ \t]+/ : delimiter;
    resolved.push(`field delimiter: ${delimiter} (parameter)`);
  }
  if (dec === 'comma' && delim === ',') return { error: 'comma cannot be both the decimal separator and the field delimiter', skipped: [] };
  // thousands separator
  let th = thousands;
  if (th === 'auto') {
    th = 'none';
    resolved.push('thousands separator: none, except no-break / thin spaces' + (delim instanceof RegExp ? '; a plain space separates fields, so "1 000" is two numbers (set the thousands separator to space to join them)' : ''));
  } else {
    if (th === 'space' && delim instanceof RegExp) delim = null; // whole line is one value per field set
    if (th === 'comma' && delim === ',') return { error: 'comma cannot be both the thousands separator and the field delimiter', skipped: [] };
    if (THOUSANDS[th] === undefined) return { error: `unknown thousands separator "${th}"`, skipped: [] };
    resolved.push(`thousands separator: ${th} (parameter)`);
  }
  if (delim === null) { delim = '\u0000'; resolved.push('fields: one value per line (space is the thousands separator)'); }
  const values = [], skipped = [];
  const groupNotes = new Set();
  lines.forEach((line, i) => {
    const fields = splitCsv(line, delim);
    const pick = colNum === 0 ? fields : [fields[colNum - 1]];
    for (const f of pick) {
      if (f === undefined || f.trim() === '') { if (colNum !== 0) skipped.push({ line: i + 1 + (skipHeader ? 1 : 0), value: '(missing)' }); continue; }
      const p = parseField(f, dec, th, groupNotes);
      if (p) values.push(p); else skipped.push({ line: i + 1 + (skipHeader ? 1 : 0), value: f.trim() });
    }
  });
  resolved.push(...groupNotes);
  if (!values.length) return { error: 'no numeric values found', skipped, resolved };
  const n = values.length;
  const S = Math.max(...values.map((v) => v.scale));
  const ints = values.map((v) => v.int * 10n ** BigInt(S - v.scale)); // all scaled to 10^S
  let sum = 0n; for (const x of ints) sum += x;
  const sorted = [...ints].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  const medNum = n % 2 ? sorted[(n - 1) / 2] * 2n : sorted[n / 2 - 1] + sorted[n / 2]; // median * 2
  const scaleDen = 10n ** BigInt(S);
  // variance exactly: (n*sum(x^2) - sum^2) / n^2 in units of 10^-2S
  let sumSq = 0n; for (const x of ints) sumSq += x * x;
  const varNumPop = n * 1 === 0 ? 0n : (BigInt(n) * sumSq - sum * sum);
  const varPop = Number(varNumPop) / Number(BigInt(n) * BigInt(n)) / Number(scaleDen * scaleDen);
  const varSample = n > 1 ? Number(varNumPop) / Number(BigInt(n) * BigInt(n - 1)) / Number(scaleDen * scaleDen) : null;
  const out = {
    count: n, sum: fmtScaled(sum, S), mean: ratToDecimal(sum, BigInt(n) * scaleDen), median: ratToDecimal(medNum, 2n * scaleDen),
    min: fmtScaled(sorted[0], S), max: fmtScaled(sorted[n - 1], S),
    stdevPop: sig(Math.sqrt(varPop)), stdevSample: varSample === null ? null : sig(Math.sqrt(varSample)), exact: true, skipped, resolved,
  };
  if (product !== 'off') {
    if (product === 'exact') { let prod = 1n, ps = 0; for (const v of values) { prod *= v.int; ps += v.scale; } out.product = fmtScaled(prod, ps); }
    else {
      // scientific form from summed logarithms (about 10 significant digits); exact on request
      let neg = false, zero = false, lg = 0, comp = 0, ex = 0;
      for (const v of values) {
        if (v.int === 0n) { zero = true; break; }
        if (v.int < 0n) neg = !neg;
        const d = abs(v.int).toString();
        ex += (d.length - Math.min(17, d.length)) - v.scale; // integer part kept separately (exact)
        const y = Math.log10(Number(d.slice(0, 17))) - comp; const t = lg + y; comp = (t - lg) - y; lg = t; // Kahan sum
      }
      lg += ex;
      if (zero) out.product = '0';
      else {
        let e = Math.floor(lg); let mant = 10 ** (lg - e);
        if (mant >= 9.9999999999995) { mant = 1; e += 1; }
        out.product = `${neg ? '-' : ''}${Number(mant.toPrecision(10))}e${e >= 0 ? '+' : ''}${e}`;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// report operations
// ---------------------------------------------------------------------------
const show = (v) => `${v} (${v < 0n ? '-0x' + (-v).toString(16) : '0x' + v.toString(16)})`;
// count: exact number of integers, or [min] for list operations (no upper bound)
function needInts(input, count, names) {
  const { values, bad } = parseList(input);
  if (bad.length) return { error: `Error: not an integer: ${bad.join(', ')}. Expected decimal or 0x hex values.` };
  const min = Array.isArray(count) ? count[0] : count;
  if (values.length < min) return { error: `Error: expected ${Array.isArray(count) ? 'at least ' : ''}${min} integer${min === 1 ? '' : 's'} (${names}), found ${values.length}.` };
  if (!Array.isArray(count) && values.length > count) return { error: `Error: expected exactly ${count} integers (${names}), found ${values.length}: ${values.join(' ')}. Remove the extra values.` };
  return { values };
}
const guard = (fn) => (...args) => { try { return fn(...args); } catch (e) { return 'Error: ' + e.message; } };

export const modPowOp = guard((input) => {
  const r = needInts(input, 3, 'base exponent modulus'); if (r.error) return r.error;
  const [b, e, m] = r.values;
  if (m <= 0n) return 'Error: modulus must be positive.';
  return show(modPow(b, e, m));
});
export const modInverseOp = guard((input) => {
  const r = needInts(input, 2, 'a modulus'); if (r.error) return r.error;
  const [a, m] = r.values;
  if (m <= 0n) return 'Error: modulus must be positive.';
  const inv = modInverse(a, m);
  if (inv === null) return `Error: ${a} has no inverse modulo ${m} (gcd = ${gcd(a, m)}).`;
  return show(inv);
});
export const egcdOp = guard((input) => {
  const r = needInts(input, 2, 'a b'); if (r.error) return r.error;
  const [a, b] = r.values;
  const { g, x, y } = egcd(a, b);
  return [`gcd = ${g}`, `x   = ${x}`, `y   = ${y}`, `check: ${a}*(${x}) + ${b}*(${y}) = ${a * x + b * y}`].join('\n');
});
export const gcdLcmOp = guard((input) => {
  const r = needInts(input, [2], 'two or more integers'); if (r.error) return r.error;
  const g = r.values.reduce((a, b) => gcd(a, b));
  const l = r.values.reduce((a, b) => lcm(a, b));
  return `gcd = ${g}\nlcm = ${l}`;
});
export const crtOp = guard((input) => {
  const p = parseCongruences(input);
  if (p.error) return `Error: ${p.error}. Expected congruences such as "2 mod 3, 3 mod 5", "x ≡ 2 (mod 3)", "(2, 3)" or "2 3" per line.`;
  const res = crt(p.pairs);
  if (res.error) return 'Error: ' + res.error;
  return `x = ${res.x} (mod ${res.m})\n${show(res.x)}`;
});
export const irootOp = guard((input, k = 2) => {
  const r = needInts(input, [1], 'n'); if (r.error) return r.error;
  const kk = parseBig(String(k)); if (kk === null || kk < 1n) return 'Error: root degree must be an integer >= 1.';
  const out = r.values.map((n) => { const { root, exact } = iroot(n, kk); return `${n}: floor root = ${root}${exact ? '  (exact)' : `  (not exact, remainder ${n - root ** kk})`}`; });
  return out.join('\n');
});
export const isPrimeOp = guard((input) => {
  const r = needInts(input, [1], 'n'); if (r.error) return r.error;
  return r.values.map((n) => {
    if (n < 0n) return `${n}: not applicable - primality is defined for integers greater than 1`;
    if (n < 2n) return `${n}: neither prime nor composite`;
    const p = isPrime(n);
    return `${n}: ${p.prime ? 'PRIME' : 'composite'} - ${p.method}${p.factor ? ` (divisible by ${p.factor})` : ''}`;
  }).join('\n');
});
export const nextPrimeOp = guard((input, direction = 'next') => {
  const r = needInts(input, [1], 'n'); if (r.error) return r.error;
  return r.values.map((n) => { const p = direction === 'previous' ? prevPrime(n) : nextPrime(n); return p === null ? `${n}: no prime below` : String(p); }).join('\n');
});
export const discreteLogOp = guard((input, limitBits = 40) => {
  const r = needInts(input, 3, 'g h p'); if (r.error) return r.error;
  const [g, h, p] = r.values;
  if (p < 2n) return 'Error: modulus must be >= 2.';
  const lb = Number(limitBits) || 40;
  if (lb > 50) return 'Error: the search limit is capped at 2^50 (memory grows with the square root).';
  const bound = p - 1n < (1n << BigInt(lb)) ? p - 1n : 1n << BigInt(lb);
  const res = discreteLog(g, h, p, bound + 1n);
  if (res.error) return 'Error: ' + res.error;
  if (res.x === null) return `No solution with 0 <= x <= ${bound}${bound < p - 1n ? ` (search limited to 2^${lb}; raise the limit or the group is larger than the limit)` : ' (h is not in the subgroup generated by g)'}.`;
  return `x = ${res.x}\ncheck: ${g}^${res.x} mod ${p} = ${modPow(g, res.x, p)}\nbaby-step giant-step, about ${res.steps} group operations, limit 2^${lb}`;
});
export const jacobiOp = guard((input) => {
  const r = needInts(input, 2, 'a n'); if (r.error) return r.error;
  const [a, n] = r.values;
  if (n <= 0n || (n & 1n) === 0n) return 'Error: n must be an odd positive integer.';
  const j = jacobi(a, n);
  const pr = isPrime(n).prime;
  return `(${a} / ${n}) = ${j}` + (pr ? `\nn is prime, so this is the Legendre symbol: ${j === 1 ? 'a is a quadratic residue' : j === -1 ? 'a is a non-residue' : 'a = 0 mod n'}` : '\nn is composite: Jacobi symbol (1 does not guarantee a square root exists)');
});
export const sqrtModOp = guard((input) => {
  const r = needInts(input, 2, 'a p'); if (r.error) return r.error;
  const [a, p] = r.values;
  if (p < 2n || !isPrime(p).prime) return 'Error: p must be prime.';
  const roots = sqrtMod(a, p);
  if (!roots.length) return `No square root: ${a} is a quadratic non-residue modulo ${p}.`;
  return [...new Set(roots.map(String))].join('\n');
});
export const continuedFractionOp = guard((input) => {
  const s = String(input || '').trim();
  let num, den;
  const fr = s.match(/^(\S+)\s*[/\s,]\s*(\S+)$/);
  if (fr && parseBig(fr[1]) !== null && parseBig(fr[2]) !== null) { num = parseBig(fr[1]); den = parseBig(fr[2]); }
  else {
    const dm = s.match(/^([+-]?)(\d*)\.(\d+)$/);
    if (dm) { den = 10n ** BigInt(dm[3].length); num = BigInt(dm[1] + (dm[2] || '0') + dm[3]); }
    else if (parseBig(s) !== null) { num = parseBig(s); den = 1n; }
    else return 'Error: expected a fraction "a/b", two integers "a b" (e.g. e and N for a Wiener attempt) or a decimal.';
  }
  if (den === 0n) return 'Error: denominator is zero.';
  const { terms, convergents } = continuedFraction(num, den);
  const L = [`[${terms.join('; ')}]`, '', 'Convergents (k / d):'];
  convergents.forEach(([h, k], i) => L.push(`${String(i).padStart(3)}: ${h} / ${k}`));
  return L.join('\n');
});
export const intToBytesOp = guard((input, endian = 'big', length = 0, outFormat = 'hex', signed = false) => {
  const r = needInts(input, 1, 'n'); if (r.error) return r.error;
  const b = bigToBytes(r.values[0], endian, Number(length) || 0, signed === true || signed === 'true');
  switch (outFormat) {
    case 'base64': return bytesToBase64(b);
    case 'text': return new TextDecoder('utf-8').decode(b);
    case 'latin1': return String.fromCharCode(...b);
    default: return bytesToHex(b);
  }
});
export const bytesToIntOp = guard((input, endian = 'big', inFormat = 'auto', signed = false) => {
  const s = String(input == null ? '' : input);
  let bytes;
  if (inFormat === 'text') bytes = new TextEncoder().encode(s);
  else if (inFormat === 'hex') { const c = s.replace(/^0x/i, '').replace(/[\s:]/g, ''); if (!/^([0-9a-f]{2})+$/i.test(c)) return 'Error: expected an even number of hex digits.'; bytes = Uint8Array.from(c.match(/../g).map((x) => parseInt(x, 16))); }
  else if (inFormat === 'base64') { try { bytes = Uint8Array.from(atob(s.replace(/\s+/g, '')), (c) => c.charCodeAt(0)); } catch { return 'Error: invalid base64.'; } }
  else bytes = toBytes(s);
  if (!bytes.length) return 'Error: no input bytes.';
  return show(bytesToBig(bytes, endian, signed === true || signed === 'true'));
});
export const columnStatsOp = guard((input, delimiter = 'auto', column = 1, skipHeader = false, decimal = 'auto', thousands = 'auto', product = 'off') => {
  const r = columnStats(input, delimiter, column, skipHeader === true || skipHeader === 'true', decimal || 'auto', thousands || 'auto', product || 'off');
  if (r.error) return 'Error: ' + r.error + (r.skipped && r.skipped.length ? ` (${r.skipped.length} non-numeric fields)` : '');
  const L = ['Column Statistics', '='.repeat(60), `count:          ${r.count}`, `sum:            ${r.sum} (exact)`];
  if (r.product !== undefined) L.push(`product:        ${r.product}${product === 'exact' ? ' (exact)' : ' (scientific, about 10 significant digits; choose exact for every digit)'}`);
  L.push(`mean:           ${r.mean}`, `median:         ${r.median}`, `min:            ${r.min}`, `max:            ${r.max}`, `stdev (pop):    ${r.stdevPop}`, `stdev (sample): ${r.stdevSample === null ? 'n/a (one value)' : r.stdevSample}`);
  L.push('Parsing:');
  for (const x of r.resolved) L.push('  ' + x);
  if (r.skipped.length) { L.push(`skipped:        ${r.skipped.length} non-numeric field(s)`); for (const s of r.skipped) L.push(`  line ${s.line}: ${s.value}`); }
  return L.join('\n');
});

// ---------------------------------------------------------------------------
// catalogue
// ---------------------------------------------------------------------------
export const PARAMS = {
  utilNtRootDegree: { type: 'number', label: 'Root degree k', description: 'Compute floor(n^(1/k))', default: 2, min: 1 },
  utilNtDirection: { type: 'select', label: 'Direction', description: 'Next or previous prime', default: 'next', options: [{ value: 'next', label: 'Next prime' }, { value: 'previous', label: 'Previous prime' }] },
  utilNtDlogLimit: { type: 'number', label: 'Search limit (bits)', description: 'Search exponents below 2^bits (max 50)', default: 40, min: 1, max: 50 },
  utilNtEndian: { type: 'select', label: 'Byte order', description: 'Big-endian (network) or little-endian', default: 'big', options: [{ value: 'big', label: 'Big-endian' }, { value: 'little', label: 'Little-endian' }] },
  utilNtLength: { type: 'number', label: 'Byte length', description: 'Pad to this many bytes (0 = minimal)', default: 0, min: 0 },
  utilNtSigned: { type: 'boolean', label: 'Signed (two\'s complement)', description: 'Treat as signed two\'s complement', default: false },
  utilNtBytesOut: { type: 'select', label: 'Output format', description: 'Format of the bytes', default: 'hex', options: [{ value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' }, { value: 'text', label: 'UTF-8 text' }, { value: 'latin1', label: 'Text (one char per byte)' }] },
  utilNtBytesIn: { type: 'select', label: 'Input format', description: 'How the bytes are given', default: 'auto', options: [{ value: 'auto', label: 'Auto (hex, base64, data URL, else text)' }, { value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' }, { value: 'text', label: 'UTF-8 text' }] },
  utilStatDelimiter: { type: 'select', label: 'Delimiter', description: 'Field separator', default: 'auto', options: [{ value: 'auto', label: 'Auto (comma, semicolon, tab, space)' }, { value: ',', label: 'Comma' }, { value: ';', label: 'Semicolon' }, { value: 'tab', label: 'Tab' }, { value: 'space', label: 'Whitespace' }, { value: '|', label: 'Pipe' }] },
  utilStatColumn: { type: 'number', label: 'Column', description: '1-based column number (0 = every field)', default: 1, min: 0 },
  utilStatHeader: { type: 'boolean', label: 'Skip header row', description: 'Ignore the first line', default: false },
  utilStatDecimal: { type: 'select', label: 'Decimal separator', description: 'Character before the fraction digits', default: 'auto', options: [{ value: 'auto', label: 'Auto (assumption printed)' }, { value: 'dot', label: 'Dot (1.5)' }, { value: 'comma', label: 'Comma (1,5)' }] },
  utilStatThousands: { type: 'select', label: 'Thousands separator', description: 'Digit-group separator inside numbers', default: 'auto', options: [{ value: 'auto', label: 'Auto (no-break / thin spaces only)' }, { value: 'none', label: 'None' }, { value: 'space', label: 'Space (1 000)' }, { value: 'comma', label: 'Comma (1,000)' }, { value: 'dot', label: 'Dot (1.000)' }, { value: 'apostrophe', label: "Apostrophe (1'000)" }, { value: 'underscore', label: 'Underscore (1_000)' }] },
  utilStatProduct: { type: 'select', label: 'Product', description: 'Compute the product of all values', default: 'off', options: [{ value: 'off', label: 'Off' }, { value: 'scientific', label: 'Scientific notation' }, { value: 'exact', label: 'Exact (can be very long)' }] },
};

export const OPS = [
  { id: 'util_mod_pow', name: 'Modular Exponentiation', category: 'arithmetic', func: modPowOp, params: [] },
  { id: 'util_mod_inverse', name: 'Modular Inverse', category: 'arithmetic', func: modInverseOp, params: [] },
  { id: 'util_egcd', name: 'Extended GCD', category: 'arithmetic', func: egcdOp, params: [] },
  { id: 'util_gcd_lcm', name: 'GCD / LCM', category: 'arithmetic', func: gcdLcmOp, params: [] },
  { id: 'util_crt', name: 'Chinese Remainder Theorem', category: 'arithmetic', func: crtOp, params: [] },
  { id: 'util_integer_root', name: 'Integer N-th Root', category: 'arithmetic', func: irootOp, params: ['utilNtRootDegree'] },
  { id: 'util_is_prime', name: 'Primality Test', category: 'arithmetic', func: isPrimeOp, params: [] },
  { id: 'util_next_prime', name: 'Next / Previous Prime', category: 'arithmetic', func: nextPrimeOp, params: ['utilNtDirection'] },
  { id: 'util_discrete_log', name: 'Discrete Log (BSGS)', category: 'arithmetic', func: discreteLogOp, params: ['utilNtDlogLimit'] },
  { id: 'util_jacobi', name: 'Legendre / Jacobi Symbol', category: 'arithmetic', func: jacobiOp, params: [] },
  { id: 'util_sqrt_mod', name: 'Modular Square Root', category: 'arithmetic', func: sqrtModOp, params: [] },
  { id: 'util_continued_fraction', name: 'Continued Fraction', category: 'arithmetic', func: continuedFractionOp, params: [] },
  { id: 'util_int_to_bytes', name: 'Integer to Bytes', category: 'arithmetic', func: intToBytesOp, params: ['utilNtEndian', 'utilNtLength', 'utilNtBytesOut', 'utilNtSigned'] },
  { id: 'util_bytes_to_int', name: 'Bytes to Integer', category: 'arithmetic', func: bytesToIntOp, params: ['utilNtEndian', 'utilNtBytesIn', 'utilNtSigned'] },
  { id: 'util_column_stats', name: 'Column Statistics', category: 'utility', func: columnStatsOp, params: ['utilStatDelimiter', 'utilStatColumn', 'utilStatHeader', 'utilStatDecimal', 'utilStatThousands', 'utilStatProduct'] },
];
for (const op of OPS) op.type = 'analysis';
