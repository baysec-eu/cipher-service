export function jsUnicodeEscape(s) {
  let result = '';
  for (let i = 0; i < s.length; i++) {
    result += '\\u' + s.charCodeAt(i).toString(16).padStart(4, '0');
  }
  return result;
}
