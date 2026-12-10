import { polybiusSquare } from './polybiusEncode.js';

// Nihilist cipher. Both plaintext and the additive keyword are encoded as
// two-digit Polybius numbers (row*10 + col, digits 1-5). The ciphertext number
// is plaintextNumber + keyNumber. Output is space-separated numbers.

export function nihilistEncode(s, keyStr = "KEY", squareKey = "") {
  const { coords } = polybiusSquare(squareKey);
  const num = ch => {
    const rc = coords[ch];
    return rc ? rc[0] * 10 + rc[1] : null;
  };

  const keyLetters = String(keyStr || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '') || 'KEY';
  const keyNums = Array.from(keyLetters).map(num).filter(n => n !== null);
  if (keyNums.length === 0) keyNums.push(0);

  const text = String(s).toUpperCase().replace(/J/g, 'I');
  const out = [];
  let k = 0;
  for (const ch of text) {
    const n = num(ch);
    if (n === null) continue;
    out.push(n + keyNums[k % keyNums.length]);
    k++;
  }
  return out.join(' ');
}
