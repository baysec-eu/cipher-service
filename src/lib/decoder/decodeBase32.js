import { scanChars, ignoredNote, withNotes } from './invalidChars.js';
import { trimEndEqualsPadding } from '../util/trimEnd.js';

// Base32 decode (RFC 4648 alphabet, case-insensitive, padding optional).
// Whitespace, "-" and trailing "=" are accepted; other characters are ignored
// and reported. Input with no base32 data is an error.
export function decodeBase32(s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const text = String(s ?? '');
  if (!text.trim()) return '';
  const body = trimEndEqualsPadding(text);
  const { kept, bad, badChars } = scanChars(body, c => alphabet.includes(c.toUpperCase()), c => /[\s\-]/.test(c));
  if (!kept) throw new Error('Not base32: no characters from the base32 alphabet (A-Z, 2-7)');

  const bytes = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (const char of kept.toUpperCase()) {
    buffer = ((buffer << 5) | alphabet.indexOf(char)) & 0xffff;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bytes.push((buffer >> (bitsLeft - 8)) & 255);
      bitsLeft -= 8;
    }
  }
  if (!bytes.length) throw new Error('Not base32: too few characters to form a byte');
  return withNotes(new TextDecoder().decode(new Uint8Array(bytes)), [ignoredNote(bad, badChars, 'base32')]);
}
