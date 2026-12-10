// Percent-encode only alphanumeric characters (letters, and digits when
// includeDigits is true), leaving everything else - '.', '/', '..', '-', '_'
// and all other punctuation - literal. Multibyte letters are encoded as their
// individual UTF-8 bytes. Reversible by the standard URL decoder.
// Example: "/a1/.." -> "/%61%31/.."
export function urlencodeLettersOnly(s, includeDigits = true) {
  const re = includeDigits ? /[\p{L}\p{Nd}]/u : /\p{L}/u;
  let out = '';
  for (const ch of s) {
    if (re.test(ch)) {
      for (const b of new TextEncoder().encode(ch)) {
        out += '%' + b.toString(16).toUpperCase().padStart(2, '0');
      }
    } else {
      out += ch;
    }
  }
  return out;
}
