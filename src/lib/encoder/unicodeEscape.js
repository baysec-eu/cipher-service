export function unicodeEscape(s) {
  // Emit one \uXXXX per UTF-16 code unit so surrogate pairs round-trip.
  let result = '';
  for (let i = 0; i < s.length; i++) {
    result += '\\u' + s.charCodeAt(i).toString(16).padStart(4, '0');
  }
  return result;
}
