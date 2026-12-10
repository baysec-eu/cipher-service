export function encodeBase62(s) {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  const bytes = new TextEncoder().encode(s);
  if (bytes.length === 0) return '';

  let zeros = 0;
  for (const b of bytes) { if (b === 0) zeros++; else break; }

  let num = 0n;
  for (const b of bytes) num = num * 256n + BigInt(b);

  let result = '';
  while (num > 0n) {
    result = alphabet[Number(num % 62n)] + result;
    num = num / 62n;
  }

  return alphabet[0].repeat(zeros) + result;
}
