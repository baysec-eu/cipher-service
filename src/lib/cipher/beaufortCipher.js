// Beaufort cipher: reciprocal (encryption and decryption are the same operation).
// C = (K - P) mod 26. The key advances only on alphabetic characters, matching
// the Vigenere convention, so mixed input round-trips consistently.
export function beaufortCipher(s, keyStr = "KEY") {
  const cleanKey = String(keyStr).toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  let keyIndex = 0;
  return Array.from(s).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;

    const base = c <= 'Z' ? 65 : 97;
    const keyBase = cleanKey.charCodeAt(keyIndex % cleanKey.length) - 65;
    const shift = (keyBase - (c.charCodeAt(0) - base) + 26) % 26;
    keyIndex++;
    return String.fromCharCode(base + shift);
  }).join('');
}
