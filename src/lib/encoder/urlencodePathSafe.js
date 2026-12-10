// Percent-encode everything except path structure: unreserved characters
// (A-Z a-z 0-9 - _ ~) plus '/' and '.' are preserved so that '..' and path
// separators survive intact, while every other character (and multibyte UTF-8
// bytes) is percent-encoded. Reversible by the standard URL decoder.
// Example: "../../etc/passwd" is unchanged; a space becomes %20.
export function urlencodePathSafe(s, uppercase = true) {
  let out = '';
  for (const ch of s) {
    if (/[A-Za-z0-9\-_~./]/.test(ch)) {
      out += ch;
    } else {
      for (const b of new TextEncoder().encode(ch)) {
        const h = b.toString(16).padStart(2, '0');
        out += '%' + (uppercase ? h.toUpperCase() : h);
      }
    }
  }
  return out;
}
