export function gronsfeldDecode(s, keyStr = "12345") {
  const digits = String(keyStr || '').replace(/[^0-9]/g, '') || '12345';
  let keyIndex = 0;
  return Array.from(String(s)).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;
    const base = c <= 'Z' ? 65 : 97;
    const shift = parseInt(digits[keyIndex % digits.length], 10);
    keyIndex++;
    return String.fromCharCode(base + ((c.charCodeAt(0) - base - shift + 26) % 26));
  }).join('');
}
