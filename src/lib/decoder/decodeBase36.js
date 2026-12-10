export function decodeBase36(s) {
  try {
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (!s) return '';
    const upper = s.toUpperCase();

    let zeros = 0;
    for (const c of upper) { if (c === alphabet[0]) zeros++; else break; }

    let num = 0n;
    for (const char of upper) {
      const value = alphabet.indexOf(char);
      if (value === -1) throw new Error('Invalid character');
      num = num * 36n + BigInt(value);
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
