// MurmurHash3 (x86, 32-bit) via the imurmurhash library.
// Non-cryptographic. Input is UTF-8 encoded to a byte (latin1) string so multibyte text
// hashes over its real bytes. Reference vector: murmur3_x86_32("abc", seed=0) = 0xb3dd93fa.
import MurmurHash3 from 'imurmurhash';

function toByteString(input) {
  const bytes = new TextEncoder().encode(typeof input === 'string' ? input : String(input));
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

export function murmur3_x86_32(input, seed = 0) {
  const s = toByteString(input);
  const h = MurmurHash3(s, parseInt(seed) || 0).result() >>> 0;
  return h.toString(16).padStart(8, '0');
}
