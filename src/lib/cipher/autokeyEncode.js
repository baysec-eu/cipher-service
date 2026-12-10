// Autokey (Vigenere) cipher - plaintext autokey variant.
// The running key is the primer keyword followed by the plaintext itself.
// Key advances only on alphabetic characters; case and non-letters preserved.

export function autokeyEncode(s, keyStr = "KEY") {
  const primer = String(keyStr || '').toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  const keystream = Array.from(primer);
  let keyIndex = 0;

  return Array.from(String(s)).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;
    const base = c <= 'Z' ? 65 : 97;
    const p = c.charCodeAt(0) - base;
    const k = keystream[keyIndex].charCodeAt(0) - 65;
    keystream.push(String.fromCharCode(65 + p)); // append plaintext letter
    keyIndex++;
    return String.fromCharCode(base + ((p + k) % 26));
  }).join('');
}
