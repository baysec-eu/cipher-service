// Polybius square cipher (5x5, I/J merged, configurable key).
// Each letter becomes a row-column pair of digits 1-5. Output is a continuous
// digit string. J is treated as I.

const ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ";

export function polybiusSquare(keyStr) {
  const cleanKey = (String(keyStr || '') + ALPHABET).toUpperCase().replace(/J/g, 'I');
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
    coords[square[i]] = [(Math.floor(i / 5) + 1), (i % 5) + 1];
  }
  return { square, coords };
}

export function polybiusEncode(s, keyStr = "") {
  const { coords } = polybiusSquare(keyStr);
  const text = String(s).toUpperCase().replace(/J/g, 'I');
  let result = '';
  for (const ch of text) {
    const rc = coords[ch];
    if (rc) result += `${rc[0]}${rc[1]}`;
  }
  return result;
}
