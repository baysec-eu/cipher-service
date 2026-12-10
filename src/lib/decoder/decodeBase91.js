export function decodeBase91(s) {
  try {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"';
    const lookup = {};
    for (let i = 0; i < alphabet.length; i++) lookup[alphabet[i]] = i;

    const bytes = [];
    let v = -1;
    let b = 0;
    let n = 0;

    for (const ch of s) {
      const d = lookup[ch];
      if (d === undefined) continue; // ignore non-alphabet chars

      if (v < 0) {
        v = d;
      } else {
        v += d * 91;
        b |= v << n;
        n += (v & 8191) > 88 ? 13 : 14;
        do {
          bytes.push(b & 255);
          b >>= 8;
          n -= 8;
        } while (n > 7);
        v = -1;
      }
    }

    // Flush trailing single symbol.
    if (v > -1) {
      bytes.push((b | (v << n)) & 255);
    }

    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
