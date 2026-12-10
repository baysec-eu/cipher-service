// Natural-language fit of a text (English or Polish): mean letter + digraph
// log-probability above uniform, word boundaries respected. Plain prose scores
// about 1.0-1.5, random letters about -0.5-0.3.
import { TABLES } from './langTables.js';

const FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
const LOG26 = Math.log(26);
const T = {};
for (const lang of ['en', 'pl']) {
  const t = TABLES[lang]; let s = 0;
  const uni = new Float64Array(26); for (let i = 0; i < 26; i++) { uni[i] = Math.max(t.uni[i], 0.5); s += uni[i]; }
  for (let i = 0; i < 26; i++) uni[i] = Math.log(uni[i] / s);
  T[lang] = { uni, di: Float64Array.from(t.di, v => v / 10) };
}

export function textFit(text, max = 4000) {
  const s = String(text).slice(0, max).toLowerCase();
  let letters = 0, nd = 0;
  const u = { en: 0, pl: 0 }, d = { en: 0, pl: 0 };
  let prev = -1;
  for (let ch of s) {
    if (FOLD[ch]) ch = FOLD[ch];
    const c = ch.charCodeAt(0) - 97;
    if (c >= 0 && c < 26) {
      letters++; u.en += T.en.uni[c]; u.pl += T.pl.uni[c];
      if (prev >= 0) { nd++; d.en += T.en.di[prev * 26 + c]; d.pl += T.pl.di[prev * 26 + c]; }
      prev = c;
    } else prev = -1;
  }
  if (!letters) return { score: -1, lang: null, letters: 0 };
  const sc = (l) => u[l] / letters + LOG26 + (nd ? d[l] / nd + LOG26 : 0);
  const en = sc('en'), pl = sc('pl');
  return en >= pl ? { score: en, lang: 'en', letters } : { score: pl, lang: 'pl', letters };
}
