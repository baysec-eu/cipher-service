function buildSquare(keyStr) {
  const alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // J merged into I
  const cleanKey = (String(keyStr || '') + alphabet).toUpperCase().replace(/J/g, 'I');
  const square = [];
  const used = new Set();
  for (const char of cleanKey) {
    if (!used.has(char) && alphabet.includes(char)) {
      square.push(char);
      used.add(char);
    }
  }
  const coords = {};
  const reverseCoords = {};
  for (let i = 0; i < 25; i++) {
    const row = Math.floor(i / 5) + 1;
    const col = (i % 5) + 1;
    coords[square[i]] = [row, col];
    reverseCoords[`${row},${col}`] = square[i];
  }
  return { coords, reverseCoords };
}

export function bifidEncode(s, keyStr = "MONARCHY", period = 0) {
  const { coords, reverseCoords } = buildSquare(keyStr);

  const text = String(s).toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  if (text.length === 0) return '';

  let p = parseInt(period, 10);
  if (!Number.isFinite(p) || p <= 0) p = text.length; // whole message as one block

  let result = '';
  for (let start = 0; start < text.length; start += p) {
    const block = text.slice(start, start + p);
    const rows = [];
    const cols = [];
    for (const char of block) {
      const rc = coords[char];
      rows.push(rc[0]);
      cols.push(rc[1]);
    }
    const combined = [...rows, ...cols];
    for (let i = 0; i < combined.length; i += 2) {
      result += reverseCoords[`${combined[i]},${combined[i + 1]}`] || '';
    }
  }
  return result;
}
