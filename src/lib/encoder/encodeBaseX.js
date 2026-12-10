export function encodeBaseX(s, alphabet) {
  if (!alphabet || alphabet.length < 2) {
    throw new Error('Alphabet must contain at least 2 characters');
  }

  const base = BigInt(alphabet.length);
  const bytes = new TextEncoder().encode(s);
  if (bytes.length === 0) return '';

  let zeros = 0;
  for (const b of bytes) { if (b === 0) zeros++; else break; }

  let num = 0n;
  for (const b of bytes) num = num * 256n + BigInt(b);

  let result = '';
  while (num > 0n) {
    result = alphabet[Number(num % base)] + result;
    num = num / base;
  }

  return alphabet[0].repeat(zeros) + result;
}
