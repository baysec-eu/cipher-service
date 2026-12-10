export function decodeDecimalPacked(s) {
  try {
    if (!s || !s.trim()) return '';
    const bytes = s.trim().split(/[,\s]+/).filter(Boolean).map(dec => parseInt(dec, 10) & 0xff);
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
