export function decodeBase32Hex(s) {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
  const cleanInput = s.toUpperCase().replace(/[^0-9A-V]/g, '');
  if (cleanInput.length === 0) return '';

  const bytes = [];
  let buffer = 0;
  let bitsLeft = 0;

  for (const char of cleanInput) {
    const value = alphabet.indexOf(char);
    if (value === -1) continue;
    buffer = (buffer << 5) | value;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bytes.push((buffer >> (bitsLeft - 8)) & 255);
      bitsLeft -= 8;
    }
  }

  return new TextDecoder().decode(new Uint8Array(bytes));
}
