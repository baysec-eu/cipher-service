export function unicodeEscapeMixed(s) {
  // Alternate \xXX (for bytes < 256) and \uXXXX per UTF-16 code unit.
  let result = '';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (i % 2 === 0 && code < 256) {
      result += '\\x' + code.toString(16).padStart(2, '0');
    } else {
      result += '\\u' + code.toString(16).padStart(4, '0');
    }
  }
  return result;
}
