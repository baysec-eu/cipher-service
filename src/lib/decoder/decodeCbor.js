// CBOR Decode: hex of one CBOR text string (major type 3) -> the text.
// Whitespace, ":" separators and a leading 0x are accepted. Anything else is
// an error naming the problem (never an empty result). Other CBOR items are
// left to the CBOR Viewer.
export function decodeCbor(s) {
  const text = String(s ?? '');
  if (!text.trim()) return text;
  const hex = text.trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
  const badAt = hex.search(/[^0-9a-fA-F]/);
  if (badAt >= 0) throw new Error(`Not CBOR hex: "${hex[badAt]}" is not a hex digit (enter CBOR as hex, e.g. 6161)`);
  if (hex.length % 2) throw new Error(`Not CBOR hex: odd number of hex digits (${hex.length})`);
  const bytes = hex.match(/.{2}/g).map(h => parseInt(h, 16));

  let offset = 0;
  const type = bytes[offset++];
  const major = type >> 5;
  if (major !== 3) {
    throw new Error(`CBOR Decode reads a text string (major type 3); first byte 0x${type.toString(16).padStart(2, '0')} is major type ${major} - use CBOR Viewer`);
  }
  const info = type & 0x1f;
  const need = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info <= 23 ? 0 : -1;
  if (need < 0) throw new Error(`CBOR text string length form 0x${info.toString(16)} is not supported`);
  if (bytes.length < 1 + need) throw new Error('CBOR truncated: length field is incomplete');
  let length = info <= 23 ? info : 0;
  for (let i = 0; i < need; i++) length = length * 256 + bytes[offset++];
  if (bytes.length < offset + length) {
    throw new Error(`CBOR truncated: text string needs ${length} byte(s), ${bytes.length - offset} present`);
  }
  return new TextDecoder().decode(new Uint8Array(bytes.slice(offset, offset + length)));
}
