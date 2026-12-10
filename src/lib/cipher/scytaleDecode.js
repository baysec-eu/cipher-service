export function scytaleDecode(s, key = 4) {
  const chars = Array.from(String(s));
  const n = chars.length;
  let cols = parseInt(key, 10);
  if (!Number.isFinite(cols)) cols = 4;
  // 1 column (or more columns than characters) leaves the text as is; 0 or
  // negative is an error, not a silent pass-through.
  if (cols < 1) throw new Error(`Rows/diameter must be at least 1 (got ${cols})`);
  cols = Math.min(cols, Math.max(chars.length, 1));
  if (cols < 2) return String(s);
  if (n === 0) return '';

  const base = Math.floor(n / cols);
  const extra = n % cols;
  const colLengths = new Array(cols);
  for (let c = 0; c < cols; c++) {
    colLengths[c] = base + (c < extra ? 1 : 0);
  }

  const columns = new Array(cols);
  let idx = 0;
  for (let c = 0; c < cols; c++) {
    columns[c] = chars.slice(idx, idx + colLengths[c]);
    idx += colLengths[c];
  }

  const rows = base + (extra > 0 ? 1 : 0);
  let result = '';
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      if (r < colLengths[c]) result += columns[c][r];
    }
  }
  return result;
}
