export function xmlEncode(s) {
  // Numeric hex character references, one per Unicode code point.
  return Array.from(s)
    .map(c => `&#x${c.codePointAt(0).toString(16).toUpperCase()};`)
    .join('');
}
