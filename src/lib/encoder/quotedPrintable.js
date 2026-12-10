// Quoted-Printable (RFC 2045), operating on the UTF-8 byte stream so that
// multibyte and binary input round-trips correctly through the decoder.

export function quotedPrintableEncode(input) {
  const bytes = new TextEncoder().encode(input);
  let result = '';
  let lineLen = 0;

  const append = (chunk) => {
    // Soft line break if the line would exceed 76 columns (incl. trailing '=').
    if (lineLen + chunk.length > 75) {
      result += '=\r\n';
      lineLen = 0;
    }
    result += chunk;
    lineLen += chunk.length;
  };

  for (let i = 0; i < bytes.length; i++) {
    const code = bytes[i];

    // Preserve a native CRLF (bytes 13,10) as a hard line break.
    if (code === 13 && bytes[i + 1] === 10) {
      result += '\r\n';
      lineLen = 0;
      i++;
      continue;
    }

    if ((code >= 33 && code <= 126 && code !== 61) || code === 9 || code === 32) {
      append(String.fromCharCode(code));
    } else {
      append('=' + code.toString(16).toUpperCase().padStart(2, '0'));
    }
  }

  return result;
}

export function quotedPrintableDecode(input) {
  // Remove soft line breaks first.
  const cleaned = input.replace(/=\r\n/g, '').replace(/=\n/g, '');
  const bytes = [];

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === '=' && /[0-9A-Fa-f]{2}/.test(cleaned.substr(i + 1, 2))) {
      bytes.push(parseInt(cleaned.substr(i + 1, 2), 16));
      i += 2;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
    }
  }

  return new TextDecoder().decode(new Uint8Array(bytes));
}
