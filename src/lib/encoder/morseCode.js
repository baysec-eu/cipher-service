import { scanChars, describePositions, ignoredNote, withNotes } from '../decoder/invalidChars.js';

const MORSE_MAP = {
  'A': '.-',    'B': '-...',  'C': '-.-.',  'D': '-..',
  'E': '.',     'F': '..-.',  'G': '--.',   'H': '....',
  'I': '..',    'J': '.---',  'K': '-.-',   'L': '.-..',
  'M': '--',    'N': '-.',    'O': '---',   'P': '.--.',
  'Q': '--.-',  'R': '.-.',   'S': '...',   'T': '-',
  'U': '..-',   'V': '...-',  'W': '.--',   'X': '-..-',
  'Y': '-.--',  'Z': '--..',

  '0': '-----', '1': '.----', '2': '..---', '3': '...--',
  '4': '....-', '5': '.....', '6': '-....', '7': '--...',
  '8': '---..', '9': '----.',

  '.': '.-.-.-',  ',': '--..--',  '?': '..--..',  "'": '.----.',
  '!': '-.-.--',  '"': '.-..-.', '/': '-..-.',   '(': '-.--.',
  ')': '-.--.-',  '&': '.-...',  ':': '---...',  ';': '-.-.-.',
  '=': '-...-',   '+': '.-.-.',  '-': '-....-',  '_': '..--.-',
  '$': '...-..-', '@': '.--.-.',
};

const REVERSE_MORSE = Object.fromEntries(
  Object.entries(MORSE_MAP).map(([k, v]) => [v, k])
);

export function morseEncode(input) {
  return input
    .toUpperCase()
    .split('')
    .map(ch => {
      if (ch === ' ') return '/';
      return MORSE_MAP[ch] || '';
    })
    .filter(Boolean)
    .join(' ');
}

export function morseDecode(input) {
  const text = String(input ?? '');
  // Only . - / and whitespace are Morse; anything else is reported.
  const { bad, badChars } = scanChars(text, c => c === '.' || c === '-' || c === '/', c => /\s/.test(c));
  const unknown = [];
  const out = text
    .replace(/\r?\n/g, ' / ')
    .split(/ \/ |  /)
    .map(word =>
      word
        .split(' ')
        .map(code => {
          const ch = REVERSE_MORSE[code];
          if (ch) return ch;
          if (/^[.-]+$/.test(code)) unknown.push(code);
          return '';
        })
        .join('')
    )
    .join(' ');
  if (!out.trim() && (bad.length || unknown.length)) {
    if (bad.length) {
      const chars = badChars.slice(0, 12).map(c => `"${c}"`).join(' ');
      throw new Error(`Not Morse: ${bad.length} character(s) at position(s) ${describePositions(bad)} are not Morse: ${chars} (use . - space /)`);
    }
    throw new Error(`Not Morse: unknown code(s) ${unknown.slice(0, 12).join(' ')}`);
  }
  const notes = [ignoredNote(bad, badChars, 'Morse')];
  if (unknown.length) notes.push(`[note: ${unknown.length} unknown Morse code(s) skipped: ${unknown.slice(0, 12).join(' ')}${unknown.length > 12 ? ' ...' : ''}]`);
  return withNotes(out, notes);
}
