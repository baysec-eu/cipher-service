// Word-structure evidence for texts that keep their word divisions.
// A monoalphabetic key keeps every word's letter pattern (isomorph), so one
// consistent key maps many cipher words onto real words; a periodic key
// scrambles patterns and breaks that consistency. Word divisions surviving at
// all (especially odd-length words) also rule out digraphic / fractionating /
// transposition ciphers as usually presented.
import { WORDS_EN, WORDS_PL, PATTERNS_EN, PATTERNS_PL } from './wordLists.js';

const INDEX = {};
function index(lang) {
  if (!INDEX[lang]) INDEX[lang] = { set: new Set((lang === 'en' ? WORDS_EN : WORDS_PL).split(' ')) };
  return INDEX[lang];
}

/** Words of a text (letters only, upper case) and whether it is word-spaced. */
export function wordsOf(text) {
  const words = String(text).split(/\s+/).map(t => Array.from(t.toUpperCase()).filter(ch => /\p{L}/u.test(ch)).join('')).filter(Boolean);
  const lens = words.map(w => Array.from(w).length);
  const grouped = lens.length >= 3 && lens.slice(0, -1).every(l => l === lens[0]) && lens[0] >= 4 && lens[lens.length - 1] <= lens[0];
  return { words, spaced: words.length >= 3 && !grouped, oddWords: lens.some(l => l % 2 === 1), grouped };
}

// Pattern log-likelihood ratio: natural words (any monoalphabetic key keeps the
// pattern) vs random letter strings (what a periodic / autokey key produces).
// Positive = word structure of a language, negative = random-looking words.
const PAT = {};
function patTable(lang) {
  if (PAT[lang]) return PAT[lang];
  const byLen = new Map(), cnt = new Map();
  for (const item of (lang === 'en' ? PATTERNS_EN : PATTERNS_PL).split(' ')) {
    const [p, c] = item.split(':'); const n = Number(c);
    cnt.set(p, n); byLen.set(p.length, (byLen.get(p.length) || 0) + n);
  }
  PAT[lang] = { cnt, byLen };
  return PAT[lang];
}
const LOG_RAND = (() => { const t = []; for (let L = 0; L <= 40; L++) { t[L] = []; for (let k = 0; k <= L; k++) { let v = 0; for (let i = 0; i < k; i++) v += Math.log(26 - i); t[L][k] = k > 26 ? -Infinity : v - L * Math.log(26); } } return t; })();
function letterPattern(chars) { const s = new Map(); let o = ''; for (const ch of chars) { if (!s.has(ch)) s.set(ch, String.fromCharCode(65 + s.size)); o += s.get(ch); } return o; }
export function patternLLR(words, lang) {
  const T = patTable(lang);
  let llr = 0, n = 0, informative = 0;
  for (const w of words) {
    const chars = Array.from(w); const L = chars.length;
    if (L < 2 || L > 12) continue;
    const p = letterPattern(chars); const k = new Set(chars).size;
    const tot = T.byLen.get(L) || 1;
    const pl = Math.log(((T.cnt.get(p) || 0) + 0.5) / (tot + 1));
    llr += pl - LOG_RAND[L][k]; n++;
    if (k < L) informative++;
  }
  return { llr, n, informative };
}

/** Share of words (length >= 2) of a candidate decryption that are frequent words. */
export function dictionaryShare(words, lang) {
  const { set } = index(lang);
  const ws = words.filter(w => Array.from(w).length >= 2);
  if (!ws.length) return { share: 0, n: 0 };
  const hit = ws.filter(w => set.has(w)).length;
  return { share: hit / ws.length, n: ws.length, hit };
}

export function wordEvidence(text) {
  const W = wordsOf(text);
  if (!W.spaced) return { ...W, llr: 0, patternWords: 0, lang: null };
  const en = patternLLR(W.words, 'en'), pl = patternLLR(W.words, 'pl');
  const b = en.llr >= pl.llr ? { ...en, lang: 'en' } : { ...pl, lang: 'pl' };
  return { ...W, llr: b.llr, patternWords: b.n, informative: b.informative, lang: b.lang };
}
