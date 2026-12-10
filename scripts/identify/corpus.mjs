// Corpus loader for the identify-engine trainer and evaluation.
// Plaintext comes ONLY from public-domain books (Project Gutenberg for English,
// Wolne Lektury "w domenie publicznej" for Polish), split by BOOK so that the
// held-out test set never shares a source with training or calibration.
// The books are not part of the repo: pass the directory that holds en/ and pl/.
import fs from 'node:fs';
import path from 'node:path';

export const SPLITS = {
  en: {
    train: ['g1342', 'g2701', 'g1661', 'g84', 'g98', 'g345'],
    val: ['g1260'],
    test: ['g11', 'g174', 'g76'],
  },
  pl: {
    train: ['lalka-tom-pierwszy', 'quo-vadis', 'nad-niemnem-tom-pierwszy', 'chlopi-czesc-pierwsza-jesien', 'ogniem-i-mieczem-tom-pierwszy', 'ziemia-obiecana-tom-pierwszy'],
    val: ['syzyfowe-prace'],
    test: ['przedwiosnie', 'pan-tadeusz', 'janko-muzykant', 'kamizelka'],
  },
};

function clean(raw, lang) {
  let t = raw.replace(/\r/g, '');
  if (lang === 'en') {
    const s = t.indexOf('*** START OF'); const e = t.indexOf('*** END OF');
    if (s >= 0) t = t.slice(t.indexOf('\n', s) + 1, e > s ? e : undefined);
  } else {
    const cut = [t.indexOf('\n-----\n'), t.indexOf('Ta lektura, podobnie jak'), t.indexOf('Utwór opracowany został')].filter(x => x > 0);
    if (cut.length) t = t.slice(0, Math.min(...cut));
    t = t.replace(/^ISBN.*$/m, '');
  }
  t = t.replace(/[_*\[\]{}<>|#~^=+\\]/g, ' ').replace(/\s+/g, ' ').trim();
  return t;
}

export function loadBooks(dir, lang, split) {
  return SPLITS[lang][split].map(name => {
    const raw = fs.readFileSync(path.join(dir, lang, name + '.txt'), 'utf8');
    return { name, text: clean(raw, lang) };
  });
}

// Deterministic PRNG (mulberry32).
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const LETTER = /\p{L}/u;
// A passage that holds about `letters` letters, starting at a word boundary.
export function passage(books, letters, r) {
  const b = books[Math.floor(r() * books.length)].text;
  let start = Math.floor(r() * Math.max(1, b.length - letters * 2 - 10));
  const sp = b.indexOf(' ', start); if (sp >= 0 && sp < start + 40) start = sp + 1;
  let n = 0, i = start;
  const chars = Array.from(b.slice(start, start + letters * 3 + 50));
  let out = '';
  for (const ch of chars) { if (n >= letters) break; out += ch; if (LETTER.test(ch)) n++; i++; }
  return out.trim();
}
