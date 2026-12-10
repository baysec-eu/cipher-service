// Byte-level RC4 core (symmetric). Takes and returns Uint8Array.
export function rc4Bytes(keyBytes, dataBytes) {
  if (!keyBytes || keyBytes.length === 0) {
    throw new Error('RC4 key must not be empty');
  }

  // Key-scheduling algorithm (KSA)
  const S = Array.from({ length: 256 }, (_, i) => i);
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + S[i] + keyBytes[i % keyBytes.length]) % 256;
    [S[i], S[j]] = [S[j], S[i]];
  }

  // Pseudo-random generation algorithm (PRGA)
  const result = new Uint8Array(dataBytes.length);
  let i = 0;
  j = 0;
  for (let k = 0; k < dataBytes.length; k++) {
    i = (i + 1) % 256;
    j = (j + S[i]) % 256;
    [S[i], S[j]] = [S[j], S[i]];
    const keyStreamByte = S[(S[i] + S[j]) % 256];
    result[k] = dataBytes[k] ^ keyStreamByte;
  }
  return result;
}

// Backward-compatible string API: UTF-8 plaintext + string key -> hex ciphertext.
export function rc4Encrypt(plaintext, key) {
  const keyArray = new TextEncoder().encode(key);
  const plaintextArray = new TextEncoder().encode(plaintext);
  const result = rc4Bytes(keyArray, plaintextArray);
  return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
}