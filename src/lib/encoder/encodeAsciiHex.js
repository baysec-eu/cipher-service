export function encodeAsciiHex(s) {
  return Array.from(new TextEncoder().encode(s))
    .map(b => b.toString(16).toUpperCase().padStart(2, '0'))
    .join('');
}
