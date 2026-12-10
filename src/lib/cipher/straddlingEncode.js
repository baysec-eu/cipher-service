// Straddling checkerboard. The first row holds 8 letters across 8 of the 10
// columns; the two empty column digits prefix the second and third rows, whose
// letters encode to two digits. The 8 high-row letters encode to a single
// digit. This yields an unambiguous variable-length numeric code.
//
// Params: keyStr (letters that seed the board order), blanks (the two column
// digits left empty in the first row, e.g. "26").

const FULL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"; // 26 letters, no merge

export function straddlingBoard(keyStr, blanksStr) {
  const cleanKey = (String(keyStr || '') + FULL).toUpperCase();
  const boardAlpha = [];
  const used = new Set();
  for (const ch of cleanKey) {
    if (FULL.includes(ch) && !used.has(ch)) {
      boardAlpha.push(ch);
      used.add(ch);
    }
  }

  let blankDigits = String(blanksStr || '').replace(/[^0-9]/g, '');
  // unique digits
  const seen = new Set();
  let uniq = '';
  for (const d of blankDigits) { if (!seen.has(d)) { seen.add(d); uniq += d; } }
  blankDigits = uniq;
  if (blankDigits.length < 2) blankDigits = '26';
  const blanks = [parseInt(blankDigits[0], 10), parseInt(blankDigits[1], 10)];

  const nonBlank = [];
  for (let c = 0; c <= 9; c++) if (!blanks.includes(c)) nonBlank.push(c);

  const encodeMap = {};
  const decodeMap = {};
  let ai = 0;
  // Row 0 (single digit)
  for (const col of nonBlank) {
    if (ai >= boardAlpha.length) break;
    const letter = boardAlpha[ai++];
    const code = String(col);
    encodeMap[letter] = code;
    decodeMap[code] = letter;
  }
  // Prefixed rows (two digits)
  for (const prefix of blanks) {
    for (let col = 0; col <= 9; col++) {
      if (ai >= boardAlpha.length) break;
      const letter = boardAlpha[ai++];
      const code = String(prefix) + String(col);
      encodeMap[letter] = code;
      decodeMap[code] = letter;
    }
  }

  return { encodeMap, decodeMap, blanks };
}

export function straddlingEncode(s, keyStr = "", blanksStr = "26") {
  const { encodeMap } = straddlingBoard(keyStr, blanksStr);
  const text = String(s).toUpperCase();
  let result = '';
  for (const ch of text) {
    if (encodeMap[ch] !== undefined) result += encodeMap[ch];
  }
  return result;
}
