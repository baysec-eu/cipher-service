// Keyboard layout conversion and keyboard row-shift cipher.
// Layout conversion: each char is remapped by physical key position between
// two layouts. Verified: QWERTY "hello" on Dvorak keycaps = "d.nnr".

// Each layout is three rows of equal length to the QWERTY reference, so the
// mapping is a clean bijection over these physical keys.
const LAYOUTS = {
  qwerty:  ['qwertyuiop', 'asdfghjkl;', 'zxcvbnm,./'],
  dvorak:  ["',.pyfgcrl", 'aoeuidhtns', ';qjkxbmwvz'],
  colemak: ['qwfpgjluy;', 'arstdhneio', 'zxcvbkm,./'],
  qwertz:  ['qwertzuiop', 'asdfghjkl;', 'yxcvbnm,./'],
  azerty:  ['azertyuiop', 'qsdfghjklm', 'wxcvbn,;:!']
};

function flat(layout) { return LAYOUTS[layout].join(''); }

function convertChar(ch, from, to) {
  const lower = ch.toLowerCase();
  const idx = from.indexOf(lower);
  if (idx < 0) return ch;
  const mapped = to[idx];
  return ch === lower ? mapped : mapped.toUpperCase();
}

export function keyboardLayoutConvert(input, fromLayout, toLayout) {
  const from = flat((fromLayout || 'qwerty').toLowerCase());
  const to = flat((toLayout || 'dvorak').toLowerCase());
  if (!from || !to) throw new Error('Unknown keyboard layout');
  return String(input || '').split('').map(ch => convertChar(ch, from, to)).join('');
}

// Row-shift cipher: shift each letter N positions along its QWERTY row,
// wrapping within the row. Letters only; case preserved; others unchanged.
const ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

function rowShiftChar(ch, n) {
  const lower = ch.toLowerCase();
  for (const row of ROWS) {
    const i = row.indexOf(lower);
    if (i >= 0) {
      const len = row.length;
      const j = ((i + n) % len + len) % len;
      const out = row[j];
      return ch === lower ? out : out.toUpperCase();
    }
  }
  return ch;
}

export function keyboardRowShiftEncode(input, shiftAmount) {
  const n = parseInt(shiftAmount);
  const amt = Number.isNaN(n) ? 1 : n;
  return String(input || '').split('').map(ch => rowShiftChar(ch, amt)).join('');
}

export function keyboardRowShiftDecode(input, shiftAmount) {
  const n = parseInt(shiftAmount);
  const amt = Number.isNaN(n) ? 1 : n;
  return String(input || '').split('').map(ch => rowShiftChar(ch, -amt)).join('');
}
