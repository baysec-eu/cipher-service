// Porta cipher: polyalphabetic and reciprocal (encrypt and decrypt are the
// same operation). Each key letter selects one of 13 reciprocal alphabets.
// Key advances only on alphabetic characters; case and non-letters preserved.
//
// Formula (standard Porta tableau), with t = floor(keyLetter / 2):
//   x in 0..12  -> 13 + ((x + t) mod 13)
//   x in 13..25 -> ((x - 13 - t) mod 13)
export function portaCipher(s, keyStr = "KEY") {
  const cleanKey = String(keyStr || '').toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  let keyIndex = 0;

  return Array.from(String(s)).map(c => {
    if (!/[A-Za-z]/.test(c)) return c;

    const base = c <= 'Z' ? 65 : 97;
    const x = c.charCodeAt(0) - base;
    const t = Math.floor((cleanKey.charCodeAt(keyIndex % cleanKey.length) - 65) / 2);
    keyIndex++;

    let out;
    if (x < 13) {
      out = 13 + (((x + t) % 13 + 13) % 13);
    } else {
      out = (((x - 13 - t) % 13) + 13) % 13;
    }
    return String.fromCharCode(base + out);
  }).join('');
}
