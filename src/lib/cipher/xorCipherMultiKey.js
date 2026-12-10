export function xorCipherMultiKey(s, keyStr = "key") {
  // key bytes: UTF-8 of the text (default), or bytes read per Key format
  const key = keyStr instanceof Uint8Array ? keyStr : new TextEncoder().encode(keyStr);
  return Array.from(s).map((c, i) => 
    String.fromCharCode(c.charCodeAt(0) ^ key[i % key.length])
  ).join('');
}