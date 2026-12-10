export function xorCipherMultiKeyDecode(s, keyStr = "key") {
  // XOR is symmetric, so decoding is the same as encoding
  // key bytes: UTF-8 of the text (default), or bytes read per Key format
  const key = keyStr instanceof Uint8Array ? keyStr : new TextEncoder().encode(keyStr);
  return Array.from(s).map((c, i) => 
    String.fromCharCode(c.charCodeAt(0) ^ key[i % key.length])
  ).join('');
}
