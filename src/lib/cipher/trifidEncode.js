// Trifid cipher (Delastelle). 27-symbol alphabet arranged in a 3x3x3 cube.
// Each letter maps to three coordinates (layer, row, col in 0..2). Text is
// processed in blocks of `period` letters; coordinates are fractionated and
// regrouped. The 27th symbol is '+'. J is NOT merged (full 26 letters + '+').

const DEFAULT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ+";

function buildAlphabet(keyStr) {
  const cleanKey = (String(keyStr || '') + DEFAULT_ALPHABET).toUpperCase();
  const out = [];
  const used = new Set();
  for (const ch of cleanKey) {
    if (DEFAULT_ALPHABET.includes(ch) && !used.has(ch)) {
      out.push(ch);
      used.add(ch);
    }
  }
  return out; // 27 symbols
}

export function trifidEncode(s, keyStr = "", period = 5) {
  const alphabet = buildAlphabet(keyStr);
  const index = {};
  alphabet.forEach((ch, i) => { index[ch] = i; });

  const text = String(s).toUpperCase().split('').filter(ch => index[ch] !== undefined).join('');
  if (text.length === 0) return '';

  let p = parseInt(period, 10);
  if (!Number.isFinite(p) || p <= 0) p = text.length;

  let result = '';
  for (let start = 0; start < text.length; start += p) {
    const block = text.slice(start, start + p);
    const layers = [], rows = [], cols = [];
    for (const ch of block) {
      const i = index[ch];
      layers.push(Math.floor(i / 9));
      rows.push(Math.floor((i % 9) / 3));
      cols.push(i % 3);
    }
    const combined = [...layers, ...rows, ...cols];
    for (let i = 0; i < combined.length; i += 3) {
      const pos = combined[i] * 9 + combined[i + 1] * 3 + combined[i + 2];
      result += alphabet[pos];
    }
  }
  return result;
}
