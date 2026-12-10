export function decodeAvro(s) {
  try {
    const bytes = s.match(/.{2}/g)?.map(hex => parseInt(hex, 16)) || [];
    if (bytes.length === 0) return s;

    let offset = 0;
    let raw = 0;
    let shift = 0;

    // Decode the zig-zag variable-length long.
    while (offset < bytes.length) {
      const byte = bytes[offset++];
      raw |= (byte & 0x7f) << shift;
      if (!(byte & 0x80)) break;
      shift += 7;
    }

    const length = (raw >>> 1) ^ -(raw & 1); // un-zigzag

    const content = bytes.slice(offset, offset + length);
    return new TextDecoder().decode(new Uint8Array(content));
  } catch {
    return s;
  }
}
