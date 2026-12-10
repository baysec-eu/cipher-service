// Autokey (Vigenere) cipher decode - plaintext autokey variant.
export function autokeyDecode(s, keyStr = "KEY") {
  const primer = String(keyStr || '').toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  const keystream = Array.from(primer);
  let keyIndex = 0;

  return Array.from(String(s)).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;
    const base = c <= 'Z' ? 65 : 97;
    const ci = c.charCodeAt(0) - base;
    const k = keystream[keyIndex].charCodeAt(0) - 65;
    const p = (ci - k + 26) % 26;
    keystream.push(String.fromCharCode(65 + p)); // append recovered plaintext letter
    keyIndex++;
    return String.fromCharCode(base + p);
  }).join('');
}
