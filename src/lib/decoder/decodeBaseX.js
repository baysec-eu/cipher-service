export function decodeBaseX(s, alphabet) {
  try {
    if (!alphabet || alphabet.length < 2) {
      throw new Error('Alphabet must contain at least 2 characters');
    }
    if (!s) return '';

    const base = BigInt(alphabet.length);

    let zeros = 0;
    for (const c of s) { if (c === alphabet[0]) zeros++; else break; }

    let num = 0n;
    for (const char of s) {
      const value = alphabet.indexOf(char);
      if (value === -1) throw new Error('Invalid character');
      num = num * base + BigInt(value);
    }

    const bytes = [];
    while (num > 0n) {
      bytes.unshift(Number(num % 256n));
      num = num / 256n;
    }

    const out = new Uint8Array(zeros + bytes.length);
    out.set(bytes, zeros);
    return new TextDecoder().decode(out);
  } catch {
    return s;
  }
}
