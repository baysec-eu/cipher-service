export function decodeAsciiHex(s) {
  try {
    const cleaned = (s || '').replace(/[^0-9A-Fa-f]/g, '');
    if (!cleaned) return '';
    const bytes = (cleaned.match(/.{1,2}/g) || []).map(hex => parseInt(hex, 16));
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
