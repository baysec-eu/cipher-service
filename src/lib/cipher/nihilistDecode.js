import { polybiusSquare } from './polybiusEncode.js';

export function nihilistDecode(s, keyStr = "KEY", squareKey = "") {
  const { square, coords } = polybiusSquare(squareKey);
  const num = ch => {
    const rc = coords[ch];
    return rc ? rc[0] * 10 + rc[1] : null;
  };

  const keyLetters = String(keyStr || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '') || 'KEY';
  const keyNums = Array.from(keyLetters).map(num).filter(n => n !== null);
  if (keyNums.length === 0) keyNums.push(0);

  const nums = String(s).trim().split(/\s+/).filter(Boolean).map(n => parseInt(n, 10)).filter(n => !isNaN(n));
  let result = '';
  let k = 0;
  for (const cipherNum of nums) {
    const plainNum = cipherNum - keyNums[k % keyNums.length];
    k++;
    const row = Math.floor(plainNum / 10) - 1;
    const col = (plainNum % 10) - 1;
    const pos = row * 5 + col;
    if (row >= 0 && row < 5 && col >= 0 && col < 5 && pos < 25) {
      result += square[pos];
    }
  }
  return result;
}
