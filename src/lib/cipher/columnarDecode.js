import { columnarOrder } from './columnarEncode.js';

export function columnarDecode(s, keyword = "KEY") {
  const chars = Array.from(String(s));
  const keyStr = String(keyword || '') || 'KEY';
  const key = Array.from(keyStr);
  const cols = key.length;
  const n = chars.length;
  if (cols < 2 || n === 0) return String(s);

  const order = columnarOrder(keyStr);

  // Length of each original column after row-major fill.
  const base = Math.floor(n / cols);
  const extra = n % cols;
  const colLengths = new Array(cols);
  for (let c = 0; c < cols; c++) {
    colLengths[c] = base + (c < extra ? 1 : 0);
  }

  // Distribute ciphertext back into columns following the read order.
  const columns = new Array(cols);
  let idx = 0;
  for (const col of order) {
    const len = colLengths[col];
    columns[col] = chars.slice(idx, idx + len);
    idx += len;
  }

  // Read row-major to recover the plaintext.
  const rows = base + (extra > 0 ? 1 : 0);
  let result = '';
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      if (r < colLengths[c]) {
        result += columns[c][r];
      }
    }
  }
  return result;
}
