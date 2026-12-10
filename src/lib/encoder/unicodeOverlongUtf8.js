export function unicodeOverlongUtf8(s) {
  // Encodes ASCII code points (< 128) as an overlong 2-byte UTF-8 sequence
  // (a classic WAF/validator bypass); other characters use normal encoding.
  return Array.from(s).map(c => {
    const code = c.codePointAt(0);
    if (code < 128) {
      const b1 = (code >> 6) | 0xC0;
      const b2 = (code & 0x3F) | 0x80;
      return '%' + b1.toString(16).toUpperCase().padStart(2, '0') +
             '%' + b2.toString(16).toUpperCase().padStart(2, '0');
    }
    return encodeURIComponent(c);
  }).join('');
}
