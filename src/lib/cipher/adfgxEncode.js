import { columnarEncode } from './columnarEncode.js';

const LABELS = "ADFGX";
const ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // 25 letters, J merged into I

export function adfgxSquare(squareKey) {
  const cleanKey = (String(squareKey || '') + ALPHABET).toUpperCase().replace(/J/g, 'I');
  const square = [];
  const used = new Set();
  for (const ch of cleanKey) {
    if (!used.has(ch) && ALPHABET.includes(ch)) {
      square.push(ch);
      used.add(ch);
    }
  }
  const coords = {};
  for (let i = 0; i < 25; i++) {
    coords[square[i]] = [Math.floor(i / 5), i % 5];
  }
  return { square, coords };
}

export function adfgxEncode(s, squareKey = "", transKey = "CIPHER") {
  const { coords } = adfgxSquare(squareKey);
  const text = String(s).toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  if (text.length === 0) return '';

  let fractionated = '';
  for (const ch of text) {
    const rc = coords[ch];
    if (!rc) continue;
    fractionated += LABELS[rc[0]] + LABELS[rc[1]];
  }

  const key = String(transKey || '').toUpperCase().replace(/[^A-Z]/g, '') || 'CIPHER';
  return columnarEncode(fractionated, key);
}
