// Chaocipher (John F. Byrne, 1918). Algorithm per "Chaocipher Revealed"
// (Moshe Rubin). Two 26-letter alphabets: LEFT = cipher side, RIGHT = plain
// side. Permutation after every character. Verified against the public vector
// PT WELLDONEISBETTERTHANWELLSAID -> CT OAHQHCNYNXTSZJRRHJBYHQKSOUJY with
// left=HXUCZVAMDSLKPEFJRIGTWOBNYQ, right=PTLNBQDEOYSFAVZKGJRIHWXUMC.

const DEFAULT_LEFT = 'HXUCZVAMDSLKPEFJRIGTWOBNYQ';   // cipher alphabet
const DEFAULT_RIGHT = 'PTLNBQDEOYSFAVZKGJRIHWXUMC';  // plain alphabet

function normAlpha(a, fallback) {
  const up = String(a || '').toUpperCase().replace(/[^A-Z]/g, '');
  const seen = new Set();
  let out = '';
  for (const ch of up) { if (!seen.has(ch)) { seen.add(ch); out += ch; } }
  if (out.length !== 26) return fallback;
  return out;
}

// Permute the cipher (left) alphabet after a character. `arr` is a 26-char
// array already of the LEFT alphabet; `idx` is the position of the ciphertext
// letter. Standard: bring ct letter to zenith (index 0), then take the letter
// at index 1 out, shift indices 2..13 left by one, insert it at index 13.
function permuteLeft(s, idx) {
  let a = s.slice(idx) + s.slice(0, idx);           // zenith = ct letter
  return a[0] + a.slice(2, 14) + a[1] + a.slice(14);
}

// Permute the plain (right) alphabet after a character. Bring pt letter to
// zenith, rotate left one more, then take the letter at index 2 out, shift
// 3..13 left by one, insert at index 13.
function permuteRight(s, idx) {
  let a = s.slice(idx) + s.slice(0, idx);           // zenith = pt letter
  a = a.slice(1) + a.slice(0, 1);                   // shift one more
  return a.slice(0, 2) + a.slice(3, 14) + a[2] + a.slice(14);
}

export function chaocipherEncode(input, leftAlphabet, rightAlphabet) {
  let left = normAlpha(leftAlphabet, DEFAULT_LEFT);
  let right = normAlpha(rightAlphabet, DEFAULT_RIGHT);
  const text = String(input || '').toUpperCase().replace(/[^A-Z]/g, '');
  let out = '';
  for (const p of text) {
    const i = right.indexOf(p);
    if (i < 0) continue;
    const c = left[i];
    out += c;
    left = permuteLeft(left, i);
    right = permuteRight(right, i);
  }
  return out;
}

export function chaocipherDecode(input, leftAlphabet, rightAlphabet) {
  let left = normAlpha(leftAlphabet, DEFAULT_LEFT);
  let right = normAlpha(rightAlphabet, DEFAULT_RIGHT);
  const text = String(input || '').toUpperCase().replace(/[^A-Z]/g, '');
  let out = '';
  for (const c of text) {
    const i = left.indexOf(c);
    if (i < 0) continue;
    const p = right[i];
    out += p;
    left = permuteLeft(left, i);
    right = permuteRight(right, i);
  }
  return out;
}
