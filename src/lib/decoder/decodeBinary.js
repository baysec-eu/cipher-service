import { scanChars, ignoredNote, withNotes } from './invalidChars.js';

// Binary decode. Groups separated by whitespace / "," / ":" / "-" are bytes
// (1-8 bits each, so 7-bit ASCII groups work); a single unbroken run is split
// into 8-bit bytes. Characters other than 0/1 and separators are ignored and
// reported; bits that do not form a whole byte are reported. Nothing valid is
// an error.
export function decodeBinary(s) {
  const text = String(s ?? '');
  if (!text.trim()) return '';
  const notes = [];
  const { bad, badChars } = scanChars(text, c => c === '0' || c === '1', c => /[\s,:;\-_]/.test(c));
  notes.push(ignoredNote(bad, badChars, 'binary'));
  const groups = text.split(/[\s,:;\-_]+/).map(g => g.replace(/[^01]/g, '')).filter(Boolean);
  if (!groups.length) throw new Error('Not binary: no 0/1 digits in the input');
  const bytes = [];
  if (groups.length === 1 || groups.some(g => g.length > 8)) {
    const stream = groups.join('');
    const whole = stream.length - (stream.length % 8);
    for (let i = 0; i < whole; i += 8) bytes.push(parseInt(stream.slice(i, i + 8), 2));
    const rest = stream.length % 8;
    if (!bytes.length) {
      throw new Error(`Not a whole byte: ${stream.length} bit(s) given; binary decode needs groups of 8 bits (e.g. ${stream.padStart(8, '0')})`);
    }
    if (rest) notes.push(`[note: ${rest} trailing bit(s) "${stream.slice(whole)}" did not form a whole byte and were dropped]`);
  } else {
    for (const g of groups) bytes.push(parseInt(g, 2));
  }
  return withNotes(new TextDecoder().decode(new Uint8Array(bytes)), notes);
}
