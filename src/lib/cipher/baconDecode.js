const BACON_MAP = {
  'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D', 'AABAA': 'E',
  'AABAB': 'F', 'AABBA': 'G', 'AABBB': 'H', 'ABAAA': 'I', 'ABAAB': 'J',
  'ABABA': 'K', 'ABABB': 'L', 'ABBAA': 'M', 'ABBAB': 'N', 'ABBBA': 'O',
  'ABBBB': 'P', 'BAAAA': 'Q', 'BAAAB': 'R', 'BAABA': 'S', 'BAABB': 'T',
  'BABAA': 'U', 'BABAB': 'V', 'BABBA': 'W', 'BABBB': 'X', 'BBAAA': 'Y',
  'BBAAB': 'Z'
};

function decodeRun(run) {
  let out = '';
  for (let i = 0; i + 5 <= run.length; i += 5) {
    const chunk = run.substring(i, i + 5);
    out += BACON_MAP[chunk] || '?';
  }
  return out;
}

/**
 * Bacon (26-letter) decode. Word-aware: runs of A/B are decoded in groups of
 * five and everything else (spaces, punctuation, digits) is kept, so the output
 * of bacon_encode round-trips. Inputs written as space-separated 5-letter
 * groups are also understood (single spaces between groups are letter
 * separators; double spaces or "/" mark word breaks).
 */
export function baconDecode(s) {
  if (typeof s !== 'string') s = String(s ?? '');
  // Case-insensitive only when the text has no letters other than A/B.
  const text = /[c-zC-Z]/.test(s) ? s : s.toUpperCase();
  const runs = text.match(/[AB]+/g) || [];
  if (runs.length === 0) return s;

  const allMultipleOf5 = runs.every(r => r.length % 5 === 0);
  if (!allMultipleOf5) {
    // Groups are not aligned to word boundaries: decode the A/B stream as a
    // whole, ignoring separators.
    const stream = runs.join('');
    const rest = stream.length % 5;
    const decoded = decodeRun(stream);
    return rest
      ? `${decoded}\n[note: ${rest} trailing A/B symbol(s) did not form a full 5-symbol group and were ignored]`
      : decoded;
  }

  const groupedLetters = runs.every(r => r.length === 5) && runs.length > 1;
  if (groupedLetters) {
    // "AABBB AABAA  ABBBA ..." style: single whitespace = letter separator,
    // longer whitespace or "/" = word separator.
    return text
      .replace(/[AB]{5}/g, m => BACON_MAP[m] || '?')
      .replace(/\s*\/\s*|\s{2,}/g, '\u0000')
      .replace(/(?<=[A-Z?])[ \t](?=[A-Z?])/g, '')
      .replace(/\u0000/g, ' ');
  }

  return text.replace(/[AB]+/g, run => decodeRun(run));
}
