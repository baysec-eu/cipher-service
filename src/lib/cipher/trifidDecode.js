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
  return out;
}

export function trifidDecode(s, keyStr = "", period = 5) {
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
    const combined = [];
    for (const ch of block) {
      const i = index[ch];
      combined.push(Math.floor(i / 9), Math.floor((i % 9) / 3), i % 3);
    }
    const third = combined.length / 3;
    const layers = combined.slice(0, third);
    const rows = combined.slice(third, 2 * third);
    const cols = combined.slice(2 * third);
    for (let i = 0; i < third; i++) {
      const pos = layers[i] * 9 + rows[i] * 3 + cols[i];
      result += alphabet[pos];
    }
  }
  return result;
}
