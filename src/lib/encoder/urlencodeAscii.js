export function urlencodeAscii(s) {
  // Percent-encode every byte of the UTF-8 representation so the output is a
  // valid percent-encoding that the standard URL decoder reverses exactly.
  return Array.from(new TextEncoder().encode(s))
    .map(b => '%' + b.toString(16).toUpperCase().padStart(2, '0'))
    .join('');
}
