import { scanChars, ignoredNote, withNotes } from './invalidChars.js';

// Hex decode. Whitespace, ":", ",", "-", "_", "0x" and "\x" prefixes are
// accepted; other characters are ignored and reported, and a dangling nibble
// is reported too. Input with no hex digits is an error.
export function decodeHex(s) {
  const text = String(s ?? '');
  if (!text.trim()) return '';
  // drop 0x / \x prefixes (keep string length aligned by replacing with spaces)
  const pre = text.replace(/0x/gi, '  ').replace(/\\x/gi, '  ');
  const { kept, bad, badChars } = scanChars(
    pre,
    c => /[0-9a-fA-F]/.test(c),
    c => /[\s:,;\-_]/.test(c)
  );
  if (!kept) throw new Error('Not hex: no hex digits in the input');
  const notes = [ignoredNote(bad, badChars, 'hex')];
  let hex = kept;
  if (hex.length % 2) {
    notes.push(`[note: odd number of hex digits; the last nibble "${hex.slice(-1)}" was dropped]`);
    hex = hex.slice(0, -1);
  }
  const bytes = new Uint8Array((hex.match(/../g) || []).map(h => parseInt(h, 16)));
  return withNotes(new TextDecoder().decode(bytes), notes);
}
