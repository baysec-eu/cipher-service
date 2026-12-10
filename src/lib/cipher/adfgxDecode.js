import { columnarDecode } from './columnarDecode.js';
import { adfgxSquare } from './adfgxEncode.js';

const LABELS = "ADFGX";

export function adfgxDecode(s, squareKey = "", transKey = "CIPHER") {
  const { square } = adfgxSquare(squareKey);
  const cipher = String(s).toUpperCase().replace(/[^ADFGX]/g, '');
  if (cipher.length === 0) return '';

  const key = String(transKey || '').toUpperCase().replace(/[^A-Z]/g, '') || 'CIPHER';
  const fractionated = columnarDecode(cipher, key);

  let result = '';
  for (let i = 0; i + 1 < fractionated.length; i += 2) {
    const row = LABELS.indexOf(fractionated[i]);
    const col = LABELS.indexOf(fractionated[i + 1]);
    if (row < 0 || col < 0) continue;
    result += square[row * 5 + col];
  }
  return result;
}
