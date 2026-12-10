// Built-in examples of the Substitution view (generated with fixed keys so
// they are reproducible), with what a default Auto-solve must produce:
// reading 1 exactly, the cipher type and language, and no caveat.
import { encryptCryptogram, randomAlphabet } from './cryptogram.js';

const FOX = 'THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE EARLY BIRD WILL FIND THE WORM';
const DICKENS = 'It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light, it was the season of Darkness, it was the spring of hope, it was the winter of despair.';
const TREASURE = 'The treasure is buried under the old oak tree near the river bend; dig at midnight and tell no one where you found the map. Keep the key and never give it away, because the people who packed the chest will come back for it in the spring.';
const SYMBOLS = '!@#$%^&*()+=<>?~[]{}:"0123456789';
function shiftText(t, k) { return t.toUpperCase().replace(/[A-Z]/g, c => String.fromCharCode((c.charCodeAt(0) - 65 + k) % 26 + 65)); }
function vigText(t, key) { let i = 0; return t.toUpperCase().replace(/[A-Z]/g, c => String.fromCharCode((c.charCodeAt(0) - 65 + key.charCodeAt(i++ % key.length) - 65) % 26 + 65)); }
const PL_ALPHA = 'aąbcćdeęfghijklłmnńoópqrsśtuvwxyzźż';
function polishCipher(text, seed, ascii) {
  const A = ascii ? 'abcdefghijklmnopqrstuvwxyz' : PL_ALPHA;
  let s = seed >>> 0;
  const rnd = () => { s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
  const k = [...A];
  for (let i = k.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [k[i], k[j]] = [k[j], k[i]]; }
  let t = text.toLowerCase();
  if (ascii) t = t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l');
  return [...t].map(ch => { const i = A.indexOf(ch); return i < 0 ? ch : k[i].toUpperCase(); }).join('');
}
// Synthetic homophonic example: frequent letters get several numeric symbols,
// used in turn, and every symbol occurs at least twice (so every letter is
// determined by the statistics).
const HOMO_PLAIN = 'It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity. The treasure is buried under the old oak tree near the river bend; dig at midnight and tell no one where you found the map. Keep the key and never give it away, because the people who packed the chest will come back for it in the spring.';
function homophonicTokens(text) {
  const t = text.toUpperCase().replace(/[^A-Z]/g, '');
  const count = {};
  for (const ch of t) count[ch] = (count[ch] || 0) + 1;
  const per = t.length / 32;
  let next = 10;
  const syms = {};
  for (const ch of Object.keys(count).sort()) {
    const k = Math.max(1, Math.min(Math.floor(count[ch] / 2), Math.round(count[ch] / per)));
    syms[ch] = Array.from({ length: k }, () => String(next++));
  }
  const used = {};
  return Array.from(t, ch => { const i = used[ch] = (used[ch] || 0) + 1; return syms[ch][(i - 1) % syms[ch].length]; }).join(' ');
}

export const SUBSTITUTION_EXAMPLES = (() => {
  const numAlpha = randomAlphabet(5);
  return [
    { id: 'fox', name: 'Short aristocrat (pangram-like, 67 letters)', text: encryptCryptogram(FOX, { alphabet: 'QWERTYUIOPASDFGHJKLZXCVBNM' }).ciphertext, expect: { plain: FOX, language: 'en', kind: 'substitution' } },
    { id: 'dickens', name: 'Aristocrat with punctuation (220 letters)', text: encryptCryptogram(DICKENS, { keyword: 'BAYSEC' }).ciphertext, expect: { plain: DICKENS.toUpperCase(), language: 'en', kind: 'substitution' } },
    { id: 'patristocrat', name: 'Patristocrat (no spaces, 5-letter groups)', text: encryptCryptogram(TREASURE, { seed: 11, keepSpaces: false, keepPunct: false, groups: 5 }).ciphertext, expect: { plain: TREASURE.toUpperCase(), lettersOnly: true, language: 'en', kind: 'substitution' } },
    { id: 'numbers', name: 'Numeric tokens ("12 5 19 / ...")', text: FOX.split(' ').map(w => [...w].map(ch => String(numAlpha.indexOf(ch) + 10)).join(' ')).join(' / '), expect: { plain: FOX, language: 'en', kind: 'substitution' } },
    { id: 'symbols', name: 'Symbol cipher (punctuation and digits)', text: FOX.replace(/[A-Z]/g, c => SYMBOLS[c.charCodeAt(0) - 65]), opts: { punct: 'symbols' }, expect: { plain: FOX, language: 'en', kind: 'substitution' } },
    { id: 'caesar', name: 'Caesar shift', text: shiftText(TREASURE, 7), expect: { plain: TREASURE.toUpperCase(), language: 'en', method: 'caesar' } },
    { id: 'vigenere', name: 'Vigenere', text: vigText(DICKENS, 'LEMON'), expect: { plain: DICKENS.toUpperCase(), language: 'en', method: 'vigenere', kind: 'polyalphabetic' } },
    { id: 'pl', name: 'Polish aristocrat (with diacritics)', text: polishCipher('Kiedy wróciłam z pracy, w kuchni czekała na mnie ciepła zupa pomidorowa z makaronem.', 21, false), expect: { plain: 'KIEDY WRÓCIŁAM Z PRACY, W KUCHNI CZEKAŁA NA MNIE CIEPŁA ZUPA POMIDOROWA Z MAKARONEM.', language: 'pl', kind: 'substitution' } },
    { id: 'pl-ascii', name: 'Polish without diacritics', text: polishCipher('W sobotę rano pojedziemy z dziećmi nad jezioro, jeśli tylko pogoda na to pozwoli.', 9, true), expect: { plain: 'W SOBOTE RANO POJEDZIEMY Z DZIECMI NAD JEZIORO, JESLI TYLKO POGODA NA TO POZWOLI.', restored: 'W SOBOTĘ RANO POJEDZIEMY Z DZIEĆMI NAD JEZIORO, JEŚLI TYLKO POGODA NA TO POZWOLI.', language: 'pl-ascii', kind: 'substitution' } },
    { id: 'homophonic', name: 'Homophonic (synthetic, every symbol twice or more)', text: homophonicTokens(HOMO_PLAIN), expect: { plain: HOMO_PLAIN, lettersOnly: true, language: 'en', method: 'homophonic', kind: 'homophonic' } },
  ];
})();


// Options a default Auto-solve in the view sends for an example.
export function exampleOptions(ex) {
  const punct = ex.opts && ex.opts.punct ? ex.opts.punct : 'auto';
  return { symbolMode: 'auto', caseSensitive: 'auto', ignorePunct: punct === 'auto' ? 'auto' : punct === 'pass', digits: 'auto', spaces: 'auto', language: 'auto', clues: { fixed: {}, exclude: {}, cribs: [] }, maxCandidates: 12 };
}
