// AMF3 string: marker 0x06 followed by a U29 length-with-flag, then UTF-8 bytes.
// The U29 value is (byteLength << 1) | 1 (inline, not a reference).
function writeU29(v) {
  const out = [];
  v &= 0x1fffffff;
  if (v < 0x80) {
    out.push(v);
  } else if (v < 0x4000) {
    out.push((v >> 7) | 0x80, v & 0x7f);
  } else if (v < 0x200000) {
    out.push((v >> 14) | 0x80, ((v >> 7) & 0x7f) | 0x80, v & 0x7f);
  } else {
    out.push((v >> 22) | 0x80, ((v >> 15) & 0x7f) | 0x80, ((v >> 8) & 0x7f) | 0x80, v & 0xff);
  }
  return out;
}

export function encodeAmf3(s) {
  const bytes = new TextEncoder().encode(s);
  const result = [0x06, ...writeU29((bytes.length << 1) | 1), ...bytes];
  return new Uint8Array(result).reduce((acc, byte) => acc + byte.toString(16).padStart(2, '0'), '');
}
