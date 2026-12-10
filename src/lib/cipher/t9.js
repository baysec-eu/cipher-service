// T9 / multi-tap phone keypad. Verified: 44 33 555 555 666 -> HELLO.
// Each letter = its digit repeated (position+1) times. Codes are separated by
// spaces; '0' encodes a word space.

const KEYPAD = {
  2: 'abc', 3: 'def', 4: 'ghi', 5: 'jkl',
  6: 'mno', 7: 'pqrs', 8: 'tuv', 9: 'wxyz'
};
const CHAR_TO_CODE = {};
for (const [digit, letters] of Object.entries(KEYPAD)) {
  letters.split('').forEach((ch, i) => { CHAR_TO_CODE[ch] = digit.repeat(i + 1); });
}

export function t9Encode(input) {
  const text = String(input || '').toLowerCase();
  const out = [];
  for (const ch of text) {
    if (ch === ' ') { out.push('0'); continue; }
    const code = CHAR_TO_CODE[ch];
    if (code) out.push(code);
  }
  return out.join(' ');
}

export function t9Decode(input) {
  const tokens = String(input || '').trim().split(/\s+/).filter(Boolean);
  let out = '';
  for (const tok of tokens) {
    if (tok === '0') { out += ' '; continue; }
    const digit = tok[0];
    if (!KEYPAD[digit]) continue;
    // All chars must be the same digit; position = run length.
    if (!/^(\d)\1*$/.test(tok)) continue;
    const letters = KEYPAD[digit];
    const idx = (tok.length - 1) % letters.length;
    out += letters[idx];
  }
  return out.toUpperCase();
}
