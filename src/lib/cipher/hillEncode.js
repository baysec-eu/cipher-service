// Hill cipher (2x2 key matrix, mod 26).
// The key is read as letters A=0..Z=25 filling the matrix row by row:
//   [ k0 k1 ]
//   [ k2 k3 ]
// Only letters are enciphered; the plaintext is uppercased and padded with 'X'
// to an even length. Non-invertible keys (det not coprime with 26) throw.

function gcd(x, y) {
  x = Math.abs(x);
  y = Math.abs(y);
  while (y) {
    [x, y] = [y, x % y];
  }
  return x;
}

export function hillKeyMatrix(keyStr) {
  const letters = String(keyStr || '').toUpperCase().replace(/[^A-Z]/g, '');
  const key = letters.length >= 4 ? letters : 'HILL'; // default invertible key
  const m = [
    key.charCodeAt(0) - 65,
    key.charCodeAt(1) - 65,
    key.charCodeAt(2) - 65,
    key.charCodeAt(3) - 65
  ];
  const det = ((m[0] * m[3] - m[1] * m[2]) % 26 + 26) % 26;
  if (gcd(det, 26) !== 1) {
    throw new Error(`Hill cipher key matrix is not invertible mod 26 (determinant ${det} must be coprime with 26)`);
  }
  return m;
}

export function hillEncode(s, keyStr = "HILL") {
  const m = hillKeyMatrix(keyStr);
  let text = String(s).toUpperCase().replace(/[^A-Z]/g, '');
  if (text.length === 0) return '';
  if (text.length % 2 === 1) text += 'X';

  let result = '';
  for (let i = 0; i < text.length; i += 2) {
    const p0 = text.charCodeAt(i) - 65;
    const p1 = text.charCodeAt(i + 1) - 65;
    const c0 = (m[0] * p0 + m[1] * p1) % 26;
    const c1 = (m[2] * p0 + m[3] * p1) % 26;
    result += String.fromCharCode(65 + c0) + String.fromCharCode(65 + c1);
  }
  return result;
}
