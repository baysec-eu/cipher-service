// Shared reporting for decoders that skip invalid characters.
//
// Rule: lenient decoding is fine (whitespace, common separators, 0x / \x
// prefixes), but any other invalid character is reported - the decoder returns
// the decoded part plus a note saying how many characters were ignored and
// where, or throws when nothing valid remains.

// 1-based positions -> "3, 7-9, 12" (every position is covered, nothing is cut).
export function describePositions(positions) {
  const out = [];
  let i = 0;
  while (i < positions.length) {
    let j = i;
    while (j + 1 < positions.length && positions[j + 1] === positions[j] + 1) j++;
    out.push(i === j ? String(positions[i]) : `${positions[i]}-${positions[j]}`);
    i = j + 1;
  }
  return out.join(', ');
}

// Scan `text`; characters for which isValid(ch) is false and isSkippable(ch)
// is false are collected as invalid (1-based positions).
export function scanChars(text, isValid, isSkippable) {
  const kept = [];
  const bad = [];
  const badChars = new Set();
  const chars = Array.from(text);
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (isValid(c)) kept.push(c);
    else if (!isSkippable(c)) { bad.push(i + 1); badChars.add(c); }
  }
  return { kept: kept.join(''), bad, badChars: Array.from(badChars) };
}

function showChar(c) {
  const code = c.codePointAt(0);
  if (code < 0x20 || code === 0x7f) return `\\x${code.toString(16).padStart(2, '0')}`;
  return c;
}

export function ignoredNote(bad, badChars, what) {
  if (!bad.length) return '';
  const chars = badChars.map(c => `"${showChar(c)}"`).join(' ');
  return `[note: ${bad.length} character(s) that are not valid ${what} were ignored at position(s) ${describePositions(bad)}: ${chars}]`;
}

export function withNotes(decoded, notes) {
  const n = notes.filter(Boolean);
  return n.length ? `${decoded}\n${n.join('\n')}` : decoded;
}
