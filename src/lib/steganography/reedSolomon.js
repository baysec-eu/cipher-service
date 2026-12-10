/**
 * Reed-Solomon over GF(256) (primitive polynomial 0x11d, generator roots alpha^0..alpha^(nsym-1)):
 * systematic encoder and an errors-and-erasures decoder (Berlekamp-Massey, Chien search, Forney).
 * Shortened codewords (length <= 255). Pure, deterministic.
 */
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const div = (a, b) => { if (!b) throw new Error('GF div by 0'); return a ? EXP[(LOG[a] + 255 - LOG[b]) % 255] : 0; };
const polyMul = (p, q) => { const r = new Uint8Array(p.length + q.length - 1); for (let i = 0; i < p.length; i++) for (let j = 0; j < q.length; j++) r[i + j] ^= mul(p[i], q[j]); return r; };
// polynomials as arrays, highest degree first
const polyEval = (p, x) => { let y = p[0]; for (let i = 1; i < p.length; i++) y = mul(y, x) ^ p[i]; return y; };

const genCache = new Map();
function generator(nsym) {
  let g = genCache.get(nsym);
  if (!g) { g = new Uint8Array([1]); for (let i = 0; i < nsym; i++) g = polyMul(g, new Uint8Array([1, EXP[i]])); genCache.set(nsym, g); }
  return g;
}

/** data (k bytes) -> codeword (k + nsym bytes), k + nsym <= 255. */
export function rsEncode(data, nsym) {
  if (data.length + nsym > 255) throw new Error('RS codeword longer than 255');
  const g = generator(nsym), out = new Uint8Array(data.length + nsym);
  out.set(data);
  for (let i = 0; i < data.length; i++) { const c = out[i]; if (c) for (let j = 1; j < g.length; j++) out[i + j] ^= mul(g[j], c); }
  out.set(data);
  return out;
}

/**
 * Decode in place. erasures: positions known to be unreliable (optional).
 * @returns {{ data: Uint8Array, corrected: number } | null} null when uncorrectable.
 */
export function rsDecode(codeword, nsym, erasures = []) {
  const n = codeword.length, msg = Uint8Array.from(codeword);
  const synd = new Uint8Array(nsym); let any = false;
  for (let i = 0; i < nsym; i++) { synd[i] = polyEval(msg, EXP[i]); if (synd[i]) any = true; }
  if (!any) return { data: msg.subarray(0, n - nsym), corrected: 0 };
  if (erasures.length > nsym) return null;
  // erasure locator
  let eloc = new Uint8Array([1]);
  for (const p of erasures) eloc = polyMul(eloc, new Uint8Array([EXP[n - 1 - p], 1]));
  // Berlekamp-Massey on the modified syndromes (low-first representation)
  const S = Array.from(synd);
  let Lam = Array.from(eloc).reverse(); // low-first
  let B = Lam.slice(), L = erasures.length, m = 1, b = 1;
  for (let r = erasures.length; r < nsym; r++) {
    let d = S[r];
    for (let i = 1; i <= L && i < Lam.length; i++) d ^= mul(Lam[i], S[r - i]);
    if (d === 0) { m++; continue; }
    const coef = div(d, b), T = Lam.slice();
    const shifted = new Array(m).fill(0).concat(B.map((x) => mul(x, coef)));
    const len = Math.max(Lam.length, shifted.length); const nl = new Array(len).fill(0);
    for (let i = 0; i < len; i++) nl[i] = (Lam[i] || 0) ^ (shifted[i] || 0);
    Lam = nl;
    if (2 * L <= r + erasures.length) { L = r + 1 + erasures.length - L; B = T; b = d; m = 1; } else m++;
  }
  while (Lam.length > 1 && Lam[Lam.length - 1] === 0) Lam.pop();
  const nerr = Lam.length - 1;
  if (2 * nerr - erasures.length > nsym) return null;
  // Chien search: roots X^-1, position p with X = alpha^(n-1-p)
  const pos = [];
  for (let p = 0; p < n; p++) {
    const xinv = EXP[(255 - (n - 1 - p)) % 255];
    let v = 0, xp = 1; for (let i = 0; i < Lam.length; i++) { v ^= mul(Lam[i], xp); xp = mul(xp, xinv); }
    if (v === 0) pos.push(p);
  }
  if (pos.length !== nerr) return null;
  // error evaluator Omega = (S(x) Lambda(x)) mod x^nsym, low-first
  const Om = new Array(nsym).fill(0);
  for (let i = 0; i < nsym; i++) for (let j = 0; j < Lam.length && j <= i; j++) Om[i] ^= mul(S[i - j], Lam[j]);
  // Forney: e = X * Omega(X^-1) / Lambda'(X^-1)   (generator roots start at alpha^0)
  for (const p of pos) {
    const X = EXP[n - 1 - p], xinv = div(1, X);
    let om = 0, xp = 1; for (let i = 0; i < nsym; i++) { om ^= mul(Om[i], xp); xp = mul(xp, xinv); }
    let dl = 0; xp = 1; for (let i = 1; i < Lam.length; i += 2) { dl ^= mul(Lam[i], xp); xp = mul(xp, mul(xinv, xinv)); }
    if (!dl) return null;
    msg[p] ^= mul(X, div(om, dl));
  }
  for (let i = 0; i < nsym; i++) if (polyEval(msg, EXP[i])) return null;
  return { data: msg.subarray(0, n - nsym), corrected: pos.length };
}
