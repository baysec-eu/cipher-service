// Linear-time "trim the end" helpers. They replace regexes of the shape
// /X+$/ (one or more of a class, anchored at the end), which run in time
// proportional to the SQUARE of a long run of X that does not reach the end
// of the string. Dependency free, so worker-only files can import it too.

const isWsCode = (c) => c === 32 || (c >= 9 && c <= 13) || c === 160 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
  || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
const isLineTerm = (c) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;

/** Char-code predicate: true for everything JS `\s` matches. */
export const isWhitespaceCode = isWsCode;

/** Strip trailing chars whose char code satisfies the predicate. */
export function trimEndChars(s, isTrimCharCode) {
  const str = typeof s === 'string' ? s : String(s);
  let e = str.length;
  while (e > 0 && isTrimCharCode(str.charCodeAt(e - 1))) e--;
  return e === str.length ? str : str.slice(0, e);
}

/** Strip trailing U+0000 (= .replace(/\0+$/, '')). */
export function trimEndNul(s) {
  const str = typeof s === 'string' ? s : String(s);
  let e = str.length;
  while (e > 0 && str.charCodeAt(e - 1) === 0) e--;
  return e === str.length ? str : str.slice(0, e);
}

/** Strip trailing whitespace (= .replace(/\s+$/, '') = String.prototype.trimEnd). */
export function trimEndWhitespace(s) {
  return (typeof s === 'string' ? s : String(s)).trimEnd();
}

/** Strip trailing NUL or space (= .replace(/[\0 ]+$/, '')). */
export function trimEndNulOrSpace(s) {
  return trimEndChars(s, (c) => c === 0 || c === 32);
}

/** Strip trailing NUL or whitespace (= .replace(/[\0\s]+$/, '')). */
export function trimEndNulOrWhitespace(s) {
  return trimEndChars(s, (c) => c === 0 || isWsCode(c));
}

/** Strip trailing characters that occur in the `chars` string (single UTF-16 units). */
export function trimEndSet(s, chars) {
  return trimEndChars(s, (c) => chars.indexOf(String.fromCharCode(c)) !== -1);
}

/** Strip leading and trailing characters that occur in `chars` (= .replace(/^[set]+|[set]+$/g, '')). */
export function trimSet(s, chars) {
  const str = typeof s === 'string' ? s : String(s);
  let a = 0, e = str.length;
  while (a < e && chars.indexOf(str[a]) !== -1) a++;
  while (e > a && chars.indexOf(str[e - 1]) !== -1) e--;
  return a === 0 && e === str.length ? str : str.slice(a, e);
}

/** = .replace(/=+\s*$/, ''): trailing whitespace is only removed when '=' padding precedes it. */
export function trimEndEqualsPadding(s) {
  const str = typeof s === 'string' ? s : String(s);
  let e = str.length;
  while (e > 0 && isWsCode(str.charCodeAt(e - 1))) e--;
  if (e === 0 || str.charCodeAt(e - 1) !== 61) return str;
  while (e > 0 && str.charCodeAt(e - 1) === 61) e--;
  return str.slice(0, e);
}

/**
 * Per-line trailing trim (= .replace(/[ \t]+$/gm, '') by default). Lines end at
 * \n, \r, U+2028 or U+2029, like `$` with the `m` flag; the terminators are kept.
 */
export function trimEndEachLine(s, isTrimCharCode = (c) => c === 32 || c === 9) {
  const str = typeof s === 'string' ? s : String(s);
  const n = str.length;
  let out = '', start = 0, changed = false;
  for (let i = 0; i <= n; i++) {
    if (i === n || isLineTerm(str.charCodeAt(i))) {
      let e = i;
      while (e > start && isTrimCharCode(str.charCodeAt(e - 1))) e--;
      if (e !== i) changed = true;
      out += str.slice(start, e);
      if (i < n) out += str[i];
      start = i + 1;
    }
  }
  return changed ? out : str;
}

/** Exactly .replace(/^\s+|\s+$/gm, '') but linear. */
export function trimLineEdgesWhitespace(s) {
  const str = typeof s === 'string' ? s : String(s);
  const n = str.length;
  const parts = [];
  let i = 0, last = 0;
  while (i < n) {
    if (!isWsCode(str.charCodeAt(i))) { i++; continue; }
    let j = i;
    let lastTerm = -1;
    while (j < n && isWsCode(str.charCodeAt(j))) { if (j > i && isLineTerm(str.charCodeAt(j))) lastTerm = j; j++; }
    // run [i, j) is maximal. A match starting at p inside it:
    //   alt1 (^): p is at a line start -> consumes to j
    //   alt2 ($): ends at j if j === n, else at the last line terminator after p
    let p = i, matchedTo = -1;
    for (; p < j; p++) {
      const atLineStart = p === 0 || isLineTerm(str.charCodeAt(p - 1));
      if (atLineStart) { matchedTo = j; break; }
      if (j === n) { matchedTo = j; break; }
      // largest terminator index k with p < k < j
      let k = lastTerm;
      if (k > p) { matchedTo = k; break; }
      // lastTerm <= p: no terminator after p inside this run; later starts cannot match either
      // except via the line-start rule, which depends on s[p-1]
      // advance to the next possible line start inside the run
      let q = p + 1;
      while (q < j && !isLineTerm(str.charCodeAt(q - 1))) q++;
      if (q >= j) break;
      p = q - 1;
    }
    if (matchedTo >= 0) {
      parts.push(str.slice(last, p));
      last = matchedTo;
      i = matchedTo;
    } else {
      i = j;
    }
  }
  if (last === 0) return str;
  parts.push(str.slice(last));
  return parts.join('');
}

/** Exactly .replace(/^\s*\n|\s+$/g, ''): drop leading whitespace up to its last newline, and trailing whitespace. */
export function trimLeadingBlankLinesAndEnd(s) {
  const str = typeof s === 'string' ? s : String(s);
  let j = 0;
  while (j < str.length && isWsCode(str.charCodeAt(j))) j++;
  const k = j > 0 ? str.lastIndexOf('\n', j - 1) : -1;
  return (k >= 0 ? str.slice(k + 1) : str).trimEnd();
}

/** = .replace(/(\.[A-Za-z0-9])+$/, ''): strip trailing ".x" pairs. */
export function trimEndDotAlnum(s) {
  const str = typeof s === 'string' ? s : String(s);
  let e = str.length;
  while (e >= 2 && str.charCodeAt(e - 2) === 46) {
    const c = str.charCodeAt(e - 1);
    if (!((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122))) break;
    e -= 2;
  }
  return e === str.length ? str : str.slice(0, e);
}
