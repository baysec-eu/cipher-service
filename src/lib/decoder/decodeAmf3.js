// Read an AMF3 U29 variable-length integer (1-4 bytes).
function readU29(bytes, offset) {
  let value = 0;
  for (let i = 0; i < 3; i++) {
    const byte = bytes[offset++];
    if (byte === undefined) break;
    if (i < 2) {
      value = (value << 7) | (byte & 0x7f);
      if (!(byte & 0x80)) return { value, offset };
    } else {
      // Third byte: if its high bit is set, a fourth (full 8-bit) byte follows.
      if (byte & 0x80) {
        value = (value << 7) | (byte & 0x7f);
        const fourth = bytes[offset++] ?? 0;
        value = (value << 8) | fourth;
      } else {
        value = (value << 7) | (byte & 0x7f);
      }
      return { value, offset };
    }
  }
  return { value, offset };
}

export function decodeAmf3(s) {
  try {
    const bytes = s.match(/.{2}/g)?.map(hex => parseInt(hex, 16)) || [];
    if (bytes.length < 2 || bytes[0] !== 0x06) return s; // Not an AMF3 string

    const { value, offset } = readU29(bytes, 1);
    const length = value >> 1; // strip the inline/reference flag bit

    const content = bytes.slice(offset, offset + length);
    return new TextDecoder().decode(new Uint8Array(content));
  } catch {
    return s;
  }
}
