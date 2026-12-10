export function urlencodeAllChars(s) {
  // Percent-encode every UTF-8 byte (reversible by the standard URL decoder).
  return Array.from(new TextEncoder().encode(s))
    .map(b => '%' + b.toString(16).toUpperCase().padStart(2, '0'))
    .join('');
}
