export function encodeAvro(s) {
  const bytes = new TextEncoder().encode(s);

  // Avro encodes a string's length as a zig-zag variable-length long.
  let zigzag = bytes.length << 1; // (n << 1) ^ (n >> 63); n >= 0 so just n*2
  const result = [];
  do {
    let b = zigzag & 0x7f;
    zigzag >>>= 7;
    if (zigzag !== 0) b |= 0x80;
    result.push(b);
  } while (zigzag !== 0);

  result.push(...bytes);

  return new Uint8Array(result).reduce((acc, byte) => acc + byte.toString(16).padStart(2, '0'), '');
}
