export function decodeOctal(s) {
  try {
    if (!s || !s.trim()) return '';
    const bytes = s.trim().split(/\s+/).map(oct => parseInt(oct, 8) & 0xff);
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
