import { scanChars, ignoredNote, withNotes } from './invalidChars.js';
import { trimEndEqualsPadding } from '../util/trimEnd.js';

// Base64 decode (standard and URL-safe alphabets, padding optional).
// Whitespace and trailing "=" padding are accepted; any other character outside
// the alphabet is ignored and reported. Input with no base64 data is an error.
export function decodeBase64(s) {
  const text = String(s ?? '');
  if (!text.trim()) return '';
  const body = trimEndEqualsPadding(text);
  const { kept, bad, badChars } = scanChars(
    body,
    c => /[A-Za-z0-9+/\-_]/.test(c),
    c => /\s/.test(c)
  );
  if (!kept) throw new Error('Not base64: no characters from the base64 alphabet');
  const notes = [ignoredNote(bad, badChars, 'base64')];
  let b64 = kept.replace(/-/g, '+').replace(/_/g, '/');
  if (b64.length % 4 === 1) {
    notes.push('[note: 1 trailing base64 character did not form a full byte and was dropped]');
    b64 = b64.slice(0, -1);
  }
  if (!b64) throw new Error('Not base64: too few characters to form a byte');
  b64 += '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  return withNotes(new TextDecoder('utf-8').decode(bytes), notes);
}
