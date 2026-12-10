export function runningKeyDecode(s, keyStr = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG") {
  const keyLetters = String(keyStr || '').toUpperCase().replace(/[^A-Z]/g, '') || 'A';
  let keyIndex = 0;
  return Array.from(String(s)).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;
    const base = c <= 'Z' ? 65 : 97;
    const k = keyLetters.charCodeAt(keyIndex % keyLetters.length) - 65;
    keyIndex++;
    return String.fromCharCode(base + ((c.charCodeAt(0) - base - k + 26) % 26));
  }).join('');
}
