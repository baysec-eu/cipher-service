// RSA attack suite (CTF / pentest). BigInt only; every mode is size/time
// bounded so the browser tab cannot be hung. Each mode recovers a factor or
// the plaintext and returns a string report.
//
// Modes: fermat (close primes), wiener (small private exponent), common_modulus
// (same n, coprime e1/e2), hastad (small e, k recipients), pollard_p_minus_1.

// ---- BigInt helpers ----
function toBig(v, label) {
  if (v === undefined || v === null || String(v).trim() === '') {
    throw new Error(`${label} is required`);
  }
  let s = String(v).trim().replace(/[\s_]/g, '');
  try {
    if (/^0x/i.test(s)) return BigInt(s);
    if (/^[0-9]+$/.test(s)) return BigInt(s);
    if (/^[0-9a-f]+$/i.test(s)) return BigInt('0x' + s); // bare hex fallback
  } catch { /* fallthrough */ }
  throw new Error(`${label} must be a decimal or hex integer`);
}

function abs(a) { return a < 0n ? -a : a; }
function gcd(a, b) { a = abs(a); b = abs(b); while (b) { [a, b] = [b, a % b]; } return a; }

function egcd(a, b) {
  let [old_r, r] = [a, b];
  let [old_s, s] = [1n, 0n];
  let [old_t, t] = [0n, 1n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
    [old_t, t] = [t, old_t - q * t];
  }
  return [old_r, old_s, old_t]; // gcd, x, y with a*x + b*y = gcd
}

function mod(a, m) { return ((a % m) + m) % m; }

function modinv(a, m) {
  const [g, x] = egcd(mod(a, m), m);
  if (g !== 1n) throw new Error('modular inverse does not exist (values not coprime)');
  return mod(x, m);
}

function modpow(base, exp, m) {
  base = mod(base, m);
  let result = 1n;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}

// integer sqrt (floor)
function isqrt(n) {
  if (n < 0n) throw new Error('isqrt of negative');
  if (n < 2n) return n;
  let x = BigInt(Math.floor(Math.sqrt(Number(n)))) || 1n;
  // Newton refine
  while (x > 0n) {
    const y = (x + n / x) >> 1n;
    if (y >= x) break;
    x = y;
  }
  while (x * x > n) x -= 1n;
  while ((x + 1n) * (x + 1n) <= n) x += 1n;
  return x;
}

function isPerfectSquare(n) {
  if (n < 0n) return false;
  const r = isqrt(n);
  return r * r === n;
}

// integer k-th root (floor) via binary search
function iroot(n, k) {
  if (n < 0n) throw new Error('iroot of negative');
  if (n < 2n) return n;
  let lo = 1n, hi = 1n;
  while (hi ** k <= n) hi <<= 1n;
  while (lo < hi) {
    const mid = (lo + hi + 1n) >> 1n;
    if (mid ** k <= n) lo = mid; else hi = mid - 1n;
  }
  return lo;
}

const bitLen = (n) => n.toString(2).length;

// integer -> big-endian bytes -> ascii (best effort) + hex
function describeMessage(m) {
  if (m <= 0n) return { hex: '0x0', ascii: '', dec: m.toString() };
  let hex = m.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.substr(i, 2), 16));
  let ascii = '';
  let printable = true;
  for (const b of bytes) {
    if (b >= 32 && b < 127) ascii += String.fromCharCode(b);
    else if (b === 10 || b === 9 || b === 13) ascii += String.fromCharCode(b);
    else { printable = false; ascii += '.'; }
  }
  return { hex: '0x' + hex, ascii, dec: m.toString(), printable };
}

function splitList(s) {
  return String(s || '').split(/[\s,;]+/).filter((x) => x.length > 0);
}

// ---------------------------------------------------------------------------
// Fermat factorization (primes close together)
// ---------------------------------------------------------------------------
function fermat(params) {
  const n = toBig(params.rsaN, 'modulus (rsaN)');
  if (n % 2n === 0n) return { p: 2n, q: n / 2n, iters: 0 };
  const MAX = 5_000_000;
  let a = isqrt(n);
  if (a * a < n) a += 1n;
  let iters = 0;
  while (iters < MAX) {
    const b2 = a * a - n;
    if (isPerfectSquare(b2)) {
      const b = isqrt(b2);
      return { p: a - b, q: a + b, iters };
    }
    a += 1n;
    iters++;
  }
  throw new Error(`Fermat did not converge in ${MAX} iterations (primes are not close enough)`);
}

// ---------------------------------------------------------------------------
// Wiener's attack (small private exponent d)
// ---------------------------------------------------------------------------
function continuedFraction(num, den) {
  const cf = [];
  while (den !== 0n && cf.length < 10000) {
    const q = num / den;
    cf.push(q);
    [num, den] = [den, num - q * den];
  }
  return cf;
}
function convergents(cf) {
  const out = [];
  let h0 = 0n, h1 = 1n, k0 = 1n, k1 = 0n;
  for (const a of cf) {
    const h = a * h1 + h0;
    const k = a * k1 + k0;
    out.push([h, k]);
    h0 = h1; h1 = h; k0 = k1; k1 = k;
  }
  return out;
}
function wiener(params) {
  const n = toBig(params.rsaN, 'modulus (rsaN)');
  const e = toBig(params.rsaE, 'public exponent (rsaE)');
  const cf = continuedFraction(e, n);
  const convs = convergents(cf);
  for (const [k, d] of convs) {
    if (k === 0n) continue;
    // e*d - 1 = k*phi  =>  phi = (e*d - 1)/k
    if ((e * d - 1n) % k !== 0n) continue;
    const phi = (e * d - 1n) / k;
    // n = p*q, phi = n - (p+q) + 1  => s = p+q = n - phi + 1, solve x^2 - s x + n = 0
    const s = n - phi + 1n;
    const disc = s * s - 4n * n;
    if (disc < 0n) continue;
    if (!isPerfectSquare(disc)) continue;
    const r = isqrt(disc);
    const p = (s + r) / 2n;
    const q = (s - r) / 2n;
    if (p * q === n) return { d, p, q, phi };
  }
  throw new Error('Wiener attack failed: d is not small enough (d < n^0.25 required)');
}

// ---------------------------------------------------------------------------
// Common modulus attack (same n, two coprime exponents, two ciphertexts)
// ---------------------------------------------------------------------------
function commonModulus(params) {
  const n = toBig(params.rsaN, 'modulus (rsaN)');
  const e1 = toBig(params.rsaE1, 'exponent 1 (rsaE1)');
  const e2 = toBig(params.rsaE2, 'exponent 2 (rsaE2)');
  const c1 = toBig(params.rsaC1, 'ciphertext 1 (rsaC1)');
  const c2 = toBig(params.rsaC2, 'ciphertext 2 (rsaC2)');
  const [g, a, b] = egcd(e1, e2);
  if (g !== 1n) throw new Error('exponents must be coprime (gcd(e1,e2) = 1)');
  // m = c1^a * c2^b mod n, handling negative exponents via inverses
  let part1, part2;
  if (a < 0n) part1 = modpow(modinv(c1, n), -a, n); else part1 = modpow(c1, a, n);
  if (b < 0n) part2 = modpow(modinv(c2, n), -b, n); else part2 = modpow(c2, b, n);
  const m = mod(part1 * part2, n);
  return { m, a, b };
}

// ---------------------------------------------------------------------------
// Hastad broadcast attack (small e, k recipients, same message)
// ---------------------------------------------------------------------------
function crt(residues, moduli) {
  let N = 1n;
  for (const m of moduli) N *= m;
  let x = 0n;
  for (let i = 0; i < moduli.length; i++) {
    const Ni = N / moduli[i];
    const inv = modinv(Ni, moduli[i]);
    x = mod(x + residues[i] * Ni * inv, N);
  }
  return { x, N };
}
function hastad(params) {
  const e = toBig(params.rsaE || '3', 'public exponent (rsaE)');
  const moduli = splitList(params.rsaModuli).map((v) => toBig(v, 'modulus list (rsaModuli)'));
  const cts = splitList(params.rsaCts).map((v) => toBig(v, 'ciphertext list (rsaCts)'));
  if (moduli.length < Number(e)) {
    throw new Error(`Hastad needs at least e=${e} (modulus, ciphertext) pairs; got ${moduli.length}`);
  }
  if (moduli.length !== cts.length) {
    throw new Error(`modulus count (${moduli.length}) must equal ciphertext count (${cts.length})`);
  }
  // coprimality check
  for (let i = 0; i < moduli.length; i++) {
    for (let j = i + 1; j < moduli.length; j++) {
      if (gcd(moduli[i], moduli[j]) !== 1n) throw new Error('moduli must be pairwise coprime');
    }
  }
  const { x } = crt(cts.slice(0, Number(e)), moduli.slice(0, Number(e)));
  const m = iroot(x, e);
  if (m ** e !== x) {
    throw new Error('integer e-th root failed - the message may be padded, or e does not match the recipient count');
  }
  return { m, used: Number(e) };
}

// ---------------------------------------------------------------------------
// Pollard p-1 (a factor p where p-1 is smooth)
// ---------------------------------------------------------------------------
function pollardPminus1(params) {
  const n = toBig(params.rsaN, 'modulus (rsaN)');
  let B = parseInt(params.rsaBound, 10);
  if (!Number.isFinite(B) || B < 2) B = 100000;
  if (B > 5_000_000) B = 5_000_000;
  let a = 2n;
  for (let j = 2; j <= B; j++) {
    a = modpow(a, BigInt(j), n);
    if (a === 1n) {
      // a collapsed to 1: back off one step and search that window per-factor
      throw new Error('Pollard p-1 overshot (both factors absorbed at once); try a smaller bound');
    }
    const g = gcd(a - 1n, n);
    if (g > 1n && g < n) return { p: g, q: n / g, bound: j };
    if (g === n) throw new Error('Pollard p-1 overshot (g = n); try a smaller bound');
  }
  const g = gcd(a - 1n, n);
  if (g > 1n && g < n) return { p: g, q: n / g, bound: B };
  throw new Error(`Pollard p-1 found no factor up to B=${B} (p-1 not smooth enough)`);
}

// ---------------------------------------------------------------------------
// optional private-key derivation / decryption, shared by factoring modes
// ---------------------------------------------------------------------------
function tryRecover(p, q, params, lines) {
  const n = p * q;
  lines.push(`p = ${p}`);
  lines.push(`q = ${q}`);
  lines.push(`n = ${n} (${bitLen(n)} bits)`);
  if (params.rsaE && String(params.rsaE).trim()) {
    const e = toBig(params.rsaE, 'public exponent (rsaE)');
    const phi = (p - 1n) * (q - 1n);
    try {
      const d = modinv(e, phi);
      lines.push('');
      lines.push(`e = ${e}`);
      lines.push(`d = ${d}`);
      if (params.rsaC && String(params.rsaC).trim()) {
        const c = toBig(params.rsaC, 'ciphertext (rsaC)');
        const m = modpow(c, d, n);
        const info = describeMessage(m);
        lines.push('');
        lines.push(`Decrypted m (dec)  : ${info.dec}`);
        lines.push(`Decrypted m (hex)  : ${info.hex}`);
        lines.push(`Decrypted m (ascii): ${info.ascii}`);
      }
    } catch (err) {
      lines.push(`(could not derive d: ${err.message})`);
    }
  }
}

export function rsaAttacks(input, rsaMode, rsaN, rsaE, rsaC, rsaE1, rsaE2, rsaC1, rsaC2, rsaModuli, rsaCts, rsaBound) {
  const params = { rsaN, rsaE, rsaC, rsaE1, rsaE2, rsaC1, rsaC2, rsaModuli, rsaCts, rsaBound };
  // allow the primary value to also come from the Input box for single-value modes
  const modeKey = String(rsaMode || 'fermat').toLowerCase().replace(/[\s-]/g, '_');
  const inp = String(input || '').trim();
  if (inp && !params.rsaN && (modeKey === 'fermat' || modeKey === 'wiener' || modeKey === 'pollard_p_minus_1' || modeKey === 'common_modulus')) {
    params.rsaN = inp;
  }

  const lines = [];
  lines.push(`=== RSA Attack Suite: ${modeKey} ===`);
  lines.push('');

  try {
  switch (modeKey) {
    case 'fermat': {
      const { p, q, iters } = fermat(params);
      lines.push(`Fermat factorization succeeded in ${iters} step(s).`);
      lines.push('');
      tryRecover(p, q, params, lines);
      break;
    }
    case 'wiener': {
      const { d, p, q, phi } = wiener(params);
      lines.push('Wiener attack succeeded (small private exponent).');
      lines.push('');
      lines.push(`Recovered d = ${d}`);
      lines.push(`phi(n)      = ${phi}`);
      lines.push('');
      tryRecover(p, q, params, lines);
      break;
    }
    case 'common_modulus': {
      const { m, a, b } = commonModulus(params);
      const info = describeMessage(m);
      lines.push('Common-modulus attack succeeded.');
      lines.push(`Bezout coefficients: a = ${a}, b = ${b}`);
      lines.push('');
      lines.push(`Recovered m (dec)  : ${info.dec}`);
      lines.push(`Recovered m (hex)  : ${info.hex}`);
      lines.push(`Recovered m (ascii): ${info.ascii}`);
      break;
    }
    case 'hastad': {
      const { m, used } = hastad(params);
      const info = describeMessage(m);
      lines.push(`Hastad broadcast attack succeeded using ${used} ciphertext(s).`);
      lines.push('');
      lines.push(`Recovered m (dec)  : ${info.dec}`);
      lines.push(`Recovered m (hex)  : ${info.hex}`);
      lines.push(`Recovered m (ascii): ${info.ascii}`);
      break;
    }
    case 'pollard_p_minus_1':
    case 'pollard': {
      const { p, q, bound } = pollardPminus1(params);
      lines.push(`Pollard p-1 found a factor at bound ${bound}.`);
      lines.push('');
      tryRecover(p, q, params, lines);
      break;
    }
    default:
      throw new Error(`unknown RSA attack mode: ${rsaMode}`);
  }
  } catch (err) {
    lines.push('Attack did not succeed: ' + err.message);
    lines.push('');
    lines.push('This mode did not apply to the given modulus/input. Fermat needs primes that are close together; Wiener needs a small private exponent d; pollard_p_minus_1 needs a smooth p-1; common_modulus / hastad need the matching multi-ciphertext inputs. Try another mode or input.');
  }
  return lines.join('\n');
}
