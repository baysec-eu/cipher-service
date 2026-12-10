function gcd(x, y) {
  x = Math.abs(x);
  y = Math.abs(y);
  while (y) {
    [x, y] = [y, x % y];
  }
  return x;
}

export function affineCipherDecode(s, a = 5, b = 8) {
  a = parseInt(a, 10);
  b = parseInt(b, 10);
  if (!Number.isFinite(a) || !Number.isFinite(b)) {
    throw new Error('Affine cipher requires integer parameters a and b');
  }
  if (gcd(a, 26) !== 1) {
    throw new Error(`Affine cipher 'a' value ${a} must be coprime with 26 (try 1,3,5,7,9,11,15,17,19,21,23,25)`);
  }

  // Modular multiplicative inverse of a mod 26
  const modInverse = (val, m) => {
    val = ((val % m) + m) % m;
    for (let x = 1; x < m; x++) {
      if ((val * x) % m === 1) return x;
    }
    return 1;
  };

  const aInverse = modInverse(a, 26);
  const bb = ((b % 26) + 26) % 26;

  return Array.from(s).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;

    const base = c <= 'Z' ? 65 : 97;
    const y = c.charCodeAt(0) - base;
    const decoded = (aInverse * ((y - bb + 26) % 26)) % 26;
    return String.fromCharCode(base + decoded);
  }).join('');
}
