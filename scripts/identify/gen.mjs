// Labelled sample generator for the classical-cipher head. Every ciphertext is
// produced by the repo's OWN cipher implementations (src/lib/cipher/*,
// src/lib/alphabets.js, src/lib/analysis/cryptogram.js, homophonic.js) from
// public-domain plaintext passages (corpus.mjs).
import { passage } from './corpus.mjs';

const L = '../../src/lib/';
const imp = (p) => import(new URL(L + p, import.meta.url));
const [
  { caesar }, { atbashCipher }, { affineCipherEncode }, { vigenereEncode }, { beaufortCipher }, { portaCipher },
  { gronsfeldEncode }, { autokeyEncode }, { runningKeyEncode }, { columnarEncode }, { railFenceEncode },
  { scytaleEncode }, { playfairEncode }, { fourSquareEncode }, { hillEncode }, { bifidEncode }, { trifidEncode },
  { adfgxEncode }, { fractionatedMorseEncode }, { encryptCryptogram }, { homophonicEncode, buildHomophoneSets },
  { internationalCiphers, POLISH_ALPHABET },
] = await Promise.all([
  'cipher/caesar.js', 'cipher/atbashCipher.js', 'cipher/affineCipherEncode.js', 'cipher/vigenereEncode.js',
  'cipher/beaufortCipher.js', 'cipher/portaCipher.js', 'cipher/gronsfeldEncode.js', 'cipher/autokeyEncode.js',
  'cipher/runningKeyEncode.js', 'cipher/columnarEncode.js', 'cipher/railFenceEncode.js', 'cipher/scytaleEncode.js',
  'cipher/playfairEncode.js', 'cipher/fourSquareEncode.js', 'cipher/hillEncode.js', 'cipher/bifidEncode.js',
  'cipher/trifidEncode.js', 'cipher/adfgxEncode.js', 'cipher/fractionatedMorse.js', 'analysis/cryptogram.js',
  'analysis/homophonic.js', 'alphabets.js',
].map(imp));

export const CLASSES = ['plain_en', 'plain_pl', 'mono', 'transposition', 'periodic', 'autokey', 'digraphic', 'fractionating', 'homophonic', 'random'];

const FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z', 'Ą': 'A', 'Ć': 'C', 'Ę': 'E', 'Ł': 'L', 'Ń': 'N', 'Ó': 'O', 'Ś': 'S', 'Ź': 'Z', 'Ż': 'Z' };
const fold = (s) => s.replace(/[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/g, c => FOLD[c]);
const AZ = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const pick = (r, a) => a[Math.floor(r() * a.length)];
const randInt = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
const randWord = (r, lo, hi) => { let s = ''; const n = randInt(r, lo, hi); for (let i = 0; i < n; i++) s += AZ[Math.floor(r() * 26)]; return s; };
const lettersOnly = (s) => s.toUpperCase().replace(/[^A-Z]/g, '');
const lettersOnlyKeepDia = (s) => s.toUpperCase().replace(/[^\p{L}]/gu, '');
function group(s, n) { const out = []; for (let i = 0; i < s.length; i += n) out.push(s.slice(i, i + n)); return out.join(' '); }
function fmtPreserving(r, ct) {
  // ct still has the plaintext's word spaces and punctuation
  const u = r();
  if (u < 0.45) return r() < 0.5 ? ct.toUpperCase() : ct;
  const lo = ct.toUpperCase().replace(/[^\p{L}]/gu, '');
  return u < 0.72 ? lo : group(lo, 5);
}
const fmtBlock = (r, ct) => (r() < 0.5 ? ct : group(ct.replace(/\s+/g, ''), 5));
const caseRand = (r, s) => (r() < 0.3 ? s.toLowerCase() : s);

function hillKey(r) {
  for (;;) {
    const k = randWord(r, 4, 4);
    const m = [...k].map(c => c.charCodeAt(0) - 65);
    const det = ((m[0] * m[3] - m[1] * m[2]) % 26 + 26) % 26;
    if (det % 2 && det % 13) return k;
  }
}

/**
 * Generate one sample of class `cls` in `lang` with about `n` plaintext letters.
 * books: { en: [...], pl: [...] } for the split.
 */
export function generate(cls, lang, n, books, r) {
  const B = books[lang];
  let plain = passage(B, n, r);
  const diaPolicy = lang === 'pl' && r() < 0.5 ? 'keep' : 'fold';
  const p = diaPolicy === 'keep' ? plain : fold(plain);
  let text, sub = cls, keyLen = 0;
  switch (cls) {
    case 'plain_en': case 'plain_pl': {
      const u = r();
      text = u < 0.6 ? p : u < 0.8 ? lettersOnlyKeepDia(p) : group(lettersOnlyKeepDia(p), 5);
      text = caseRand(r, text); sub = diaPolicy === 'keep' ? 'diacritics' : 'plain';
      break;
    }
    case 'mono': {
      const kind = pick(r, lang === 'pl' ? ['caesar', 'caesar_pl', 'atbash', 'affine', 'keyword', 'random', 'random_pl', 'random_pl'] : ['caesar', 'rot13', 'atbash', 'affine', 'keyword', 'random', 'random']);
      sub = kind;
      if (kind === 'caesar') text = caesar(fold(plain), randInt(r, 1, 25));
      else if (kind === 'rot13') text = caesar(plain, 13);
      else if (kind === 'caesar_pl') text = internationalCiphers.caesarWithAlphabet(plain, randInt(r, 1, 31), POLISH_ALPHABET);
      else if (kind === 'atbash') text = atbashCipher(fold(plain));
      else if (kind === 'affine') text = affineCipherEncode(fold(plain), pick(r, [3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]), randInt(r, 0, 25));
      else if (kind === 'keyword') text = encryptCryptogram(fold(plain), { lang: 'en', keyword: randWord(r, 4, 10) }).ciphertext;
      else if (kind === 'random_pl') text = encryptCryptogram(plain, { lang: 'pl', seed: randInt(r, 1, 1e9) }).ciphertext;
      else text = encryptCryptogram(fold(plain), { lang: 'en', seed: randInt(r, 1, 1e9) }).ciphertext;
      text = fmtPreserving(r, text);
      break;
    }
    case 'periodic': {
      const kind = pick(r, ['vigenere', 'vigenere', 'beaufort', 'porta', 'gronsfeld']);
      const key = randWord(r, 2, 15);
      sub = kind; keyLen = key.length; const src = diaPolicy === 'keep' && r() < 0.3 ? plain : fold(plain);
      if (kind === 'vigenere') text = vigenereEncode(src, key);
      else if (kind === 'beaufort') text = beaufortCipher(src, key);
      else if (kind === 'porta') text = portaCipher(src, key);
      else { let d = ''; const m = randInt(r, 3, 10); for (let i = 0; i < m; i++) d += randInt(r, 0, 9); text = gronsfeldEncode(src, d); keyLen = m; }
      text = fmtPreserving(r, text);
      break;
    }
    case 'autokey': {
      const kind = pick(r, ['autokey', 'runningkey']);
      sub = kind;
      if (kind === 'autokey') text = autokeyEncode(fold(plain), randWord(r, 1, 10));
      else {
        let key = ''; while (key.length < n * 1.3 + 10) key += lettersOnly(fold(passage(B, n + 20, r)));
        text = runningKeyEncode(fold(plain), key);
      }
      text = fmtPreserving(r, text);
      break;
    }
    case 'transposition': {
      const kind = pick(r, ['columnar', 'columnar', 'railfence', 'scytale']);
      sub = kind; const src = lettersOnly(fold(plain));
      if (kind === 'columnar') text = columnarEncode(src, randWord(r, 3, 12));
      else if (kind === 'railfence') text = railFenceEncode(src, randInt(r, 2, 8));
      else text = scytaleEncode(src, randInt(r, 2, 10));
      text = caseRand(r, fmtBlock(r, text));
      break;
    }
    case 'digraphic': {
      const kind = pick(r, ['playfair', 'playfair', 'foursquare', 'hill']);
      sub = kind; const src = lettersOnly(fold(plain));
      if (kind === 'playfair') text = playfairEncode(src, randWord(r, 4, 10));
      else if (kind === 'foursquare') text = fourSquareEncode(src, randWord(r, 4, 10), randWord(r, 4, 10));
      else text = hillEncode(src, hillKey(r));
      text = caseRand(r, fmtBlock(r, text));
      break;
    }
    case 'fractionating': {
      const kind = pick(r, ['bifid', 'bifid', 'trifid', 'adfgx', 'fracmorse']);
      sub = kind; const src = lettersOnly(fold(plain));
      if (kind === 'bifid') text = bifidEncode(src, randWord(r, 4, 10), pick(r, [0, 5, 6, 7, 8, 10]));
      else if (kind === 'trifid') text = trifidEncode(src, randWord(r, 4, 10), pick(r, [5, 6, 7, 10]));
      else if (kind === 'adfgx') text = adfgxEncode(src, randWord(r, 4, 10), randWord(r, 4, 9));
      else text = fractionatedMorseEncode(src, randWord(r, 4, 10));
      text = caseRand(r, fmtBlock(r, text));
      break;
    }
    case 'homophonic': {
      const src = lettersOnly(fold(plain));
      const total = randInt(r, 30, 80);
      const freq = { en: [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.2, 0.8, 4.0, 2.4, 6.7, 7.5, 1.9, 0.1, 6.0, 6.3, 9.1, 2.8, 1.0, 2.4, 0.2, 2.0, 0.1], pl: [9.6, 1.5, 4.3, 3.3, 8.6, 0.3, 1.4, 1.1, 8.2, 2.3, 3.5, 3.9, 2.8, 5.7, 8.5, 2.8, 0.1, 4.4, 5.1, 3.9, 2.3, 0.1, 4.5, 0.1, 3.8, 6.2] }[lang];
      const sum = freq.reduce((a, b) => a + b, 0);
      const mult = {}; for (let i = 0; i < 26; i++) mult[AZ[i]] = Math.max(1, Math.round(freq[i] / sum * total));
      const style = pick(r, ['numbers', 'glyphs']);
      sub = style;
      const pool = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/<>#%&@^()=;:!?*';
      const order = [...pool].sort(() => r() - 0.5);
      const sets = buildHomophoneSets(mult, style === 'numbers' ? (i => String(i + 10)) : (i => order[i % order.length]));
      const out = homophonicEncode(src, sets, randInt(r, 1, 1e9));
      text = style === 'numbers' ? out.join(' ') : (r() < 0.5 ? out.join('') : group(out.join(''), 17).replace(/ /g, '\n'));
      break;
    }
    case 'random': {
      const style = pick(r, ['letters', 'letters', 'spaced', 'numbers', 'glyphs']);
      sub = style;
      const m = Math.max(4, n);
      if (style === 'letters') text = caseRand(r, fmtBlock(r, randWord(r, m, m)));
      else if (style === 'spaced') { const ws = []; let c = 0; while (c < m) { const w = randWord(r, 1, 9); ws.push(w); c += w.length; } text = ws.join(' '); }
      else if (style === 'numbers') { const t = []; for (let i = 0; i < m; i++) t.push(randInt(r, 10, 99)); text = t.join(' '); }
      else { const pool = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/<>#%&@^()=;:!?*'; let s = ''; for (let i = 0; i < m; i++) s += pool[Math.floor(r() * pool.length)]; text = s; }
      break;
    }
    default: throw new Error('unknown class ' + cls);
  }
  return { text, cls, sub, lang, n, plain, dia: diaPolicy, keyLen };
}
