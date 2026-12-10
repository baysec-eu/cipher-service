// Columnar transposition cipher (keyword based, irregular / ragged).
// All characters are preserved (including spaces and unicode) so that
// encode/decode round-trip exactly for arbitrary input.

export function columnarOrder(keyword) {
  const chars = Array.from(String(keyword || '') || 'KEY');
  return chars
    .map((ch, i) => [ch, i])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]))
    .map(pair => pair[1]);
}

export function columnarEncode(s, keyword = "KEY") {
  const chars = Array.from(String(s));
  const keyStr = String(keyword || '') || 'KEY';
  const key = Array.from(keyStr);
  const cols = key.length;
  if (cols < 2 || chars.length === 0) return String(s);

  const order = columnarOrder(keyStr);

  // Columns in original order; fill row-major.
  const columns = Array.from({ length: cols }, () => []);
  chars.forEach((ch, i) => {
    columns[i % cols].push(ch);
  });

  // Read columns in keyword-sorted order.
  let result = '';
  for (const col of order) {
    result += columns[col].join('');
  }
  return result;
}
