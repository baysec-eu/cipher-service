export function decodeBencode(s) {
  try {
    const colonIndex = s.indexOf(':');
    if (colonIndex === -1) return s;

    const length = parseInt(s.substring(0, colonIndex), 10);
    if (isNaN(length)) return s;

    // Bencode length counts bytes, so slice on the UTF-8 byte stream.
    const restBytes = new TextEncoder().encode(s.substring(colonIndex + 1));
    const content = restBytes.slice(0, length);
    return new TextDecoder().decode(content);
  } catch {
    return s;
  }
}
