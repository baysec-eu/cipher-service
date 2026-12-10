// A1Z26 encode. Letters become 1-26 separated by single spaces; a space in the
// plaintext becomes the token "/"; every other character is kept as an escaped
// token "\c" (newline "\n", tab "\t", carriage return "\r") so digits and
// punctuation in the plaintext survive a decode round trip.
export function a1z26Encode(s) {
  const tokens = [];
  for (const c of Array.from(String(s ?? '').toUpperCase())) {
    if (c >= 'A' && c <= 'Z') tokens.push(String(c.charCodeAt(0) - 64));
    else if (c === ' ') tokens.push('/');
    else if (c === '\n') tokens.push('\\n');
    else if (c === '\t') tokens.push('\\t');
    else if (c === '\r') tokens.push('\\r');
    else tokens.push('\\' + c);
  }
  return tokens.join(' ');
}
