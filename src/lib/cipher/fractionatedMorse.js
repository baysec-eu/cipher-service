// Fractionated Morse, Morbit and Pollux (ACA definitions). All three turn text
// into an International Morse stream over the three symbols {dot, dash, x} with
// 'x' separating letters and 'xx' separating words, then fractionate it.

const MORSE = {
  A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.',
  H: '....', I: '..', J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.',
  O: '---', P: '.--.', Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-',
  V: '...-', W: '.--', X: '-..-', Y: '-.--', Z: '--..',
  0: '-----', 1: '.----', 2: '..---', 3: '...--', 4: '....-',
  5: '.....', 6: '-....', 7: '--...', 8: '---..', 9: '----.'
};
const REV_MORSE = Object.fromEntries(Object.entries(MORSE).map(([k, v]) => [v, k]));

// Text -> morse stream with single 'x' between letters, 'xx' between words.
// Non-alphanumeric (other than spaces) is dropped.
function textToMorse(input) {
  const words = String(input || '').toUpperCase().trim().split(/\s+/).filter(Boolean);
  const encWords = words.map(w =>
    w.split('').map(ch => MORSE[ch]).filter(Boolean).join('x')
  ).filter(Boolean);
  return encWords.join('xx');
}

// Morse stream back to text. 'xx' -> word space, 'x' -> letter break.
function morseToText(stream) {
  const clean = String(stream || '').replace(/[^.\-x]/g, '');
  return clean.split('xx').map(word =>
    word.split('x').map(code => REV_MORSE[code] || '').join('')
  ).join(' ').trim();
}

// Mixed (keyword) alphabet: keyword letters first (de-duplicated), then the
// rest of A-Z in order.
function keyedAlphabet(key) {
  const k = String(key || '').toUpperCase().replace(/[^A-Z]/g, '');
  const seen = new Set();
  let out = '';
  for (const ch of k + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') {
    if (!seen.has(ch)) { seen.add(ch); out += ch; }
  }
  return out;
}

// ---- Fractionated Morse ----
// All 26 trigraphs of {.,-,x} in order ('.'<'-'<'x'), excluding 'xxx'.
function trigraphTable() {
  const syms = ['.', '-', 'x'];
  const out = [];
  for (const a of syms) for (const b of syms) for (const c of syms) {
    const t = a + b + c;
    if (t !== 'xxx') out.push(t);
  }
  return out; // length 26
}

export function fractionatedMorseEncode(input, key) {
  const alpha = keyedAlphabet(key);
  const tri = trigraphTable();
  let morse = textToMorse(input);
  if (!morse) return '';
  while (morse.length % 3 !== 0) morse += 'x'; // pad
  let out = '';
  for (let i = 0; i < morse.length; i += 3) {
    const g = morse.slice(i, i + 3);
    const idx = tri.indexOf(g);
    out += idx >= 0 ? alpha[idx] : '';
  }
  return out;
}

export function fractionatedMorseDecode(input, key) {
  const alpha = keyedAlphabet(key);
  const tri = trigraphTable();
  const text = String(input || '').toUpperCase().replace(/[^A-Z]/g, '');
  let morse = '';
  for (const ch of text) {
    const idx = alpha.indexOf(ch);
    if (idx >= 0) morse += tri[idx];
  }
  return morseToText(morse);
}

// ---- Morbit ----
// 9 digraphs of {.,-,x} in order, mapped to the key's digit permutation.
function digraphTable() {
  const syms = ['.', '-', 'x'];
  const out = [];
  for (const a of syms) for (const b of syms) out.push(a + b);
  return out; // length 9
}

function normMorbitKey(key) {
  const k = String(key || '').replace(/[^1-9]/g, '');
  if (k.length === 9 && new Set(k).size === 9) return k;
  return '123456789';
}

export function morbitEncode(input, key) {
  const map = normMorbitKey(key); // map[i] = digit for digraph i
  const di = digraphTable();
  let morse = textToMorse(input);
  if (!morse) return '';
  if (morse.length % 2 !== 0) morse += 'x';
  let out = '';
  for (let i = 0; i < morse.length; i += 2) {
    const g = morse.slice(i, i + 2);
    const idx = di.indexOf(g);
    out += idx >= 0 ? map[idx] : '';
  }
  return out;
}

export function morbitDecode(input, key) {
  const map = normMorbitKey(key);
  const di = digraphTable();
  const digits = String(input || '').replace(/[^1-9]/g, '');
  let morse = '';
  for (const d of digits) {
    const idx = map.indexOf(d);
    if (idx >= 0) morse += di[idx];
  }
  return morseToText(morse);
}

// ---- Pollux ----
// Key is a 10-character string over {.,-,x}; index = digit 0-9. Each morse
// symbol encodes to (deterministically) the first digit assigned to it.
function normPolluxKey(key) {
  let k = String(key || '').replace(/[^.\-x]/g, '');
  if (k.length === 10 && k.includes('.') && k.includes('-') && k.includes('x')) return k;
  return '.-x.-x.-x.'; // digits 0..9 -> . - x . - x . - x .
}

export function polluxEncode(input, key) {
  const k = normPolluxKey(key);
  // first digit for each symbol
  const first = {};
  for (let d = 0; d < 10; d++) if (first[k[d]] === undefined) first[k[d]] = String(d);
  let morse = textToMorse(input);
  if (!morse) return '';
  let out = '';
  for (const sym of morse) out += first[sym] !== undefined ? first[sym] : '';
  return out;
}

export function polluxDecode(input, key) {
  const k = normPolluxKey(key);
  const digits = String(input || '').replace(/[^0-9]/g, '');
  let morse = '';
  for (const d of digits) morse += k[parseInt(d, 10)];
  return morseToText(morse);
}
