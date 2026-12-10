export function decodeBinarySpaced(s) {
  try {
    if (!s || !s.trim()) return '';
    const bytes = s.trim().split(/\s+/).map(bin => parseInt(bin, 2) & 0xff);
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
