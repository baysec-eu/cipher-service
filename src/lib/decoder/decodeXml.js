export function decodeXml(s) {
  const fromCp = (cp) => {
    try { return String.fromCodePoint(cp); } catch { return ''; }
  };
  return s
    .replace(/&#x([0-9A-Fa-f]+);?/g, (match, hex) => fromCp(parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (match, dec) => fromCp(parseInt(dec, 10)));
}
