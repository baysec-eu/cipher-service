import { polybiusSquare } from './polybiusEncode.js';

export function polybiusDecode(s, keyStr = "") {
  const { square } = polybiusSquare(keyStr);
  const digits = String(s).replace(/[^1-5]/g, '');
  let result = '';
  for (let i = 0; i + 1 < digits.length; i += 2) {
    const row = parseInt(digits[i], 10) - 1;
    const col = parseInt(digits[i + 1], 10) - 1;
    const pos = row * 5 + col;
    if (pos >= 0 && pos < 25) result += square[pos];
  }
  return result;
}
