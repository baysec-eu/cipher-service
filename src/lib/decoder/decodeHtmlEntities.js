export function decodeHtmlEntities(s) {
  const entities = {
    '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#x27;': "'",
    '&apos;': "'", '&nbsp;': ' ', '&copy;': '©', '&reg;': '®', '&trade;': '™'
  };

  let result = s;

  // Named entities (do these before generic numeric handling).
  for (const [entity, char] of Object.entries(entities)) {
    result = result.split(entity).join(char);
  }

  const fromCp = (cp) => {
    try { return String.fromCodePoint(cp); } catch { return ''; }
  };

  // Numeric entities (hex) by code point.
  result = result.replace(/&#x([0-9A-Fa-f]+);?/g, (match, hex) => fromCp(parseInt(hex, 16)));

  // Numeric entities (decimal) by code point.
  result = result.replace(/&#(\d+);?/g, (match, dec) => fromCp(parseInt(dec, 10)));

  return result;
}
