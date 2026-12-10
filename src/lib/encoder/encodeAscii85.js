export function encodeAscii85(s) {
  const bytes = new TextEncoder().encode(s);
  let result = '';

  for (let i = 0; i < bytes.length; i += 4) {
    const chunkSize = Math.min(4, bytes.length - i);

    // Pack up to 4 bytes into an unsigned 32-bit value (use multiplication to
    // stay in the safe-integer range; bit shifts would overflow to signed).
    let chunk = 0;
    for (let j = 0; j < 4; j++) {
      chunk = chunk * 256 + (j < chunkSize ? bytes[i + j] : 0);
    }

    // Special case: four zero bytes encode as 'z' (only for full chunks).
    if (chunk === 0 && chunkSize === 4) {
      result += 'z';
      continue;
    }

    // Convert to 5 base-85 digits (most significant first).
    const encoded = new Array(5);
    for (let k = 4; k >= 0; k--) {
      encoded[k] = String.fromCharCode(33 + (chunk % 85));
      chunk = Math.floor(chunk / 85);
    }

    // A partial chunk of n bytes emits n + 1 characters.
    result += (chunkSize < 4 ? encoded.slice(0, chunkSize + 1) : encoded).join('');
  }

  return '<~' + result + '~>';
}
