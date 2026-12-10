// Scytale transposition cipher. The key is the number of columns (the number
// of letters that wrap around one turn of the rod). Text is written row by row
// and read column by column. All characters are preserved for exact round-trip.

export function scytaleEncode(s, key = 4) {
  const chars = Array.from(String(s));
  let cols = parseInt(key, 10);
  if (!Number.isFinite(cols)) cols = 4;
  // 1 column (or more columns than characters) leaves the text as is; 0 or
  // negative is an error, not a silent pass-through.
  if (cols < 1) throw new Error(`Rows/diameter must be at least 1 (got ${cols})`);
  cols = Math.min(cols, Math.max(chars.length, 1));
  if (cols < 2) return String(s);
  if (chars.length === 0) return '';

  const columns = Array.from({ length: cols }, () => []);
  chars.forEach((ch, i) => {
    columns[i % cols].push(ch);
  });
  return columns.map(c => c.join('')).join('');
}
