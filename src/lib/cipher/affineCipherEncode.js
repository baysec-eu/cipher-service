function gcd(x, y) {
  x = Math.abs(x);
  y = Math.abs(y);
  while (y) {
    [x, y] = [y, x % y];
  }
  return x;
}

export function affineCipherEncode(s, a = 5, b = 8) {
  a = parseInt(a, 10);
  b = parseInt(b, 10);
  if (!Number.isFinite(a) || !Number.isFinite(b)) {
    throw new Error('Affine cipher requires integer parameters a and b');
  }
  if (gcd(a, 26) !== 1) {
    throw new Error(`Affine cipher 'a' value ${a} must be coprime with 26 (try 1,3,5,7,9,11,15,17,19,21,23,25)`);
  }

  const bb = ((b % 26) + 26) % 26;

  return Array.from(s).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;

    const base = c <= 'Z' ? 65 : 97;
    const x = c.charCodeAt(0) - base;
    const encoded = (a * x + bb) % 26;
    return String.fromCharCode(base + encoded);
  }).join('');
}
