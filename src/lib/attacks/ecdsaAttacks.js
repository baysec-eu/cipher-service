// ECDSA nonce-reuse private-key recovery.
//
// If the same nonce k is used to sign two different messages, the two
// signatures share r (= x-coord of kG). Then:
//   s1 = k^-1 (h1 + r d),  s2 = k^-1 (h2 + r d)   (mod n)
//   => k = (h1 - h2) / (s1 - s2)  (mod n)
//   => d = (s1 k - h1) / r        (mod n)
// A single reused nonce leaks the long-term private key. BigInt only; the
// curve order comes from @noble/curves.

import { p256, p384, p521 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';

const CURVES = {
  'p-256': { curve: p256, name: 'P-256 (secp256r1)' },
  'p-384': { curve: p384, name: 'P-384 (secp384r1)' },
  'p-521': { curve: p521, name: 'P-521 (secp521r1)' },
  'secp256k1': { curve: secp256k1, name: 'secp256k1' },
};

function normalizeCurve(name) {
  const key = String(name || 'P-256').toLowerCase().replace(/\s/g, '');
  const map = {
    'p-256': 'p-256', 'p256': 'p-256', 'secp256r1': 'p-256', 'prime256v1': 'p-256',
    'p-384': 'p-384', 'p384': 'p-384', 'secp384r1': 'p-384',
    'p-521': 'p-521', 'p521': 'p-521', 'secp521r1': 'p-521',
    'secp256k1': 'secp256k1', 'k256': 'secp256k1',
  };
  const resolved = map[key];
  if (!resolved) throw new Error(`unsupported curve: ${name}`);
  return resolved;
}

function toBig(v, label) {
  if (v === undefined || v === null || String(v).trim() === '') throw new Error(`${label} is required`);
  const s = String(v).trim().replace(/[\s_]/g, '');
  try {
    if (/^0x/i.test(s)) return BigInt(s);
    if (/^[0-9]+$/.test(s)) return BigInt(s);
    if (/^[0-9a-f]+$/i.test(s)) return BigInt('0x' + s);
  } catch { /* fallthrough */ }
  throw new Error(`${label} must be a decimal or hex integer`);
}

function mod(a, m) { return ((a % m) + m) % m; }
function egcd(a, b) {
  let [or, r] = [a, b], [os, s] = [1n, 0n], [ot, t] = [0n, 1n];
  while (r !== 0n) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; [ot, t] = [t, ot - q * t]; }
  return [or, os, ot];
}
function modinv(a, m) {
  const [g, x] = egcd(mod(a, m), m);
  if (g !== 1n) throw new Error('no modular inverse (values share a factor with the curve order)');
  return mod(x, m);
}

export function ecdsaNonceReuse(input, ecdsaR, ecdsaS1, ecdsaS2, ecdsaH1, ecdsaH2, ecdsaCurve) {
  const curveKey = normalizeCurve(ecdsaCurve);
  const { curve, name } = CURVES[curveKey];
  const n = curve.Point.Fn.ORDER;

  const r = mod(toBig(ecdsaR, 'r'), n);
  const s1 = mod(toBig(ecdsaS1, 's1'), n);
  const s2 = mod(toBig(ecdsaS2, 's2'), n);
  const h1 = mod(toBig(ecdsaH1, 'h1 (message hash 1)'), n);
  const h2 = mod(toBig(ecdsaH2, 'h2 (message hash 2)'), n);

  if (r === 0n) throw new Error('r must be non-zero');
  if (s1 === s2) throw new Error('s1 == s2: the two signatures are identical (need two DIFFERENT messages signed with the same nonce)');

  // k = (h1 - h2) / (s1 - s2) mod n
  const k = mod((h1 - h2) * modinv(mod(s1 - s2, n), n), n);
  // d = (s1*k - h1) / r mod n
  const d = mod((s1 * k - h1) * modinv(r, n), n);

  // sanity: both signatures must be reproducible from recovered (k, d)
  const check1 = mod(modinv(k, n) * (h1 + r * d), n);
  const check2 = mod(modinv(k, n) * (h2 + r * d), n);
  const consistent = check1 === s1 && check2 === s2;

  const byteLen = Math.ceil(n.toString(16).length / 2);
  const hx = (v) => '0x' + v.toString(16).padStart(byteLen * 2, '0');

  const lines = [];
  lines.push(`=== ECDSA Nonce-Reuse Recovery (${name}) ===`);
  lines.push('');
  lines.push(`Shared r : ${hx(r)}`);
  lines.push(`s1       : ${hx(s1)}`);
  lines.push(`s2       : ${hx(s2)}`);
  lines.push(`h1       : ${hx(h1)}`);
  lines.push(`h2       : ${hx(h2)}`);
  lines.push('');
  lines.push(`Recovered nonce k   :`);
  lines.push(`  hex : ${hx(k)}`);
  lines.push(`  dec : ${k.toString()}`);
  lines.push('');
  lines.push(`Recovered private d :`);
  lines.push(`  hex : ${hx(d)}`);
  lines.push(`  dec : ${d.toString()}`);
  lines.push('');
  lines.push(consistent
    ? 'VERIFIED: both signatures reproduce from the recovered (k, d).'
    : 'WARNING: recovered (k, d) did not reproduce both signatures - check that r is shared and hashes/s-values are correct.');
  return lines.join('\n');
}
