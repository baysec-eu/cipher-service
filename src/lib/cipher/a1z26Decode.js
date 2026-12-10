// A1Z26 decode. Understands the a1z26_encode output (numbers separated by
// spaces, "/" for a space, "\c" escapes for literal characters) and the common
// dash style "8-5-12-12-15 23-15-18-12-4" (dashes inside a word, spaces
// between words).
const ESC = { n: '\n', t: '\t', r: '\r' };

function numToLetter(tok) {
  if (!/^\d+$/.test(tok)) return null;
  const n = parseInt(tok, 10);
  return n >= 1 && n <= 26 ? String.fromCharCode(n + 64) : null;
}

export function a1z26Decode(s) {
  const text = String(s ?? '').trim();
  if (!text) return '';
  const tokens = text.split(/ +|\r?\n|\t/).filter(t => t !== '');
  const dashStyle = tokens.some(t => /^\d+(-\d+)+$/.test(t)) && !tokens.some(t => t === '/' || t.startsWith('\\'));
  if (dashStyle) {
    return tokens.map(word => word.split('-').map(t => numToLetter(t) ?? t).join('')).join(' ');
  }
  let out = '';
  for (const t of tokens) {
    if (t === '/') out += ' ';
    else if (t.startsWith('\\') && t.length >= 2) {
      const rest = t.slice(1);
      out += (rest.length === 1 && ESC[rest]) ? ESC[rest] : rest;
    } else {
      const l = numToLetter(t);
      out += l ?? t;
    }
  }
  return out;
}
