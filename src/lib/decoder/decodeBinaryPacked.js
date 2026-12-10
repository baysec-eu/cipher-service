export function decodeBinaryPacked(s) {
  try {
    const cleaned = (s || '').replace(/\s+/g, '');
    if (!cleaned) return '';
    const chunks = cleaned.match(/.{1,8}/g) || [];
    const bytes = chunks.map(bin => parseInt(bin, 2) & 0xff);
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
