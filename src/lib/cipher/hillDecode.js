import { hillKeyMatrix } from './hillEncode.js';

function modInverse(val, m) {
  val = ((val % m) + m) % m;
  for (let x = 1; x < m; x++) {
    if ((val * x) % m === 1) return x;
  }
  throw new Error(`No modular inverse for ${val} mod ${m}`);
}

export function hillDecode(s, keyStr = "HILL") {
  const m = hillKeyMatrix(keyStr);
  const det = ((m[0] * m[3] - m[1] * m[2]) % 26 + 26) % 26;
  const detInv = modInverse(det, 26);

  // Inverse matrix mod 26 =  detInv * [ d -b ; -c a ]
  const inv = [
    (detInv * m[3]) % 26,
    (detInv * (-m[1] + 26 * 26)) % 26,
    (detInv * (-m[2] + 26 * 26)) % 26,
    (detInv * m[0]) % 26
  ];

  const text = String(s).toUpperCase().replace(/[^A-Z]/g, '');
  if (text.length === 0) return '';

  let result = '';
  for (let i = 0; i + 1 < text.length; i += 2) {
    const c0 = text.charCodeAt(i) - 65;
    const c1 = text.charCodeAt(i + 1) - 65;
    const p0 = (inv[0] * c0 + inv[1] * c1) % 26;
    const p1 = (inv[2] * c0 + inv[3] * c1) % 26;
    result += String.fromCharCode(65 + p0) + String.fromCharCode(65 + p1);
  }
  return result;
}
