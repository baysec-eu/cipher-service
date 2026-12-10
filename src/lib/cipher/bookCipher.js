// Book cipher / Ottendorf / Beale-style number->word decoding. The user pastes
// a key text; numbers index words in it and the first letter of each referenced
// word is the plaintext letter (the Beale B2 / Declaration of Independence
// scheme). Index forms: word, line,word, and page,line,word.
//
// Encode is deterministic: for each plaintext letter it emits the index of the
// first key-text word beginning with that letter, so decode(encode(x)) == x
// whenever every letter of x begins some word in the key text.

// Declaration of Independence (opening), supplied as the built-in Beale B2 key.
export const DECLARATION_OF_INDEPENDENCE =
`When in the Course of human events it becomes necessary for one people to
dissolve the political bands which have connected them with another and to
assume among the powers of the earth the separate and equal station to which
the Laws of Nature and of Nature's God entitle them a decent respect to the
opinions of mankind requires that they should declare the causes which impel
them to the separation We hold these truths to be self-evident that all men
are created equal that they are endowed by their Creator with certain
unalienable Rights that among these are Life Liberty and the pursuit of
Happiness That to secure these rights Governments are instituted among Men
deriving their just powers from the consent of the governed That whenever any
Form of Government becomes destructive of these ends it is the Right of the
People to alter or to abolish it and to institute new Government laying its
foundation on such principles and organizing its powers in such form as to
them shall seem most likely to effect their Safety and Happiness`;

function wordsOf(text) {
  return String(text || '')
    .replace(/[^A-Za-z0-9'\s]/g, ' ')
    .split(/\s+/)
    .filter(Boolean);
}
function linesOf(text) {
  return String(text || '').split(/\r?\n/);
}
function pagesOf(text) {
  // Blank-line separated blocks act as "pages".
  return String(text || '').split(/\n\s*\n/).filter(p => p.trim().length);
}

function firstLetter(word) {
  const m = String(word || '').match(/[A-Za-z]/);
  return m ? m[0].toUpperCase() : '';
}

// ---- Decode ----
export function bookCipherDecode(input, keyText, indexForm) {
  const key = keyText || DECLARATION_OF_INDEPENDENCE;
  const form = (indexForm || 'word').toLowerCase();
  const nums = String(input || '').match(/\d+/g) || [];

  if (form === 'word') {
    const words = wordsOf(key);
    return nums.map(n => firstLetter(words[parseInt(n, 10) - 1])).join('');
  }
  if (form === 'line_word') {
    const lines = linesOf(key).map(wordsOf);
    let out = '';
    for (let i = 0; i + 1 < nums.length; i += 2) {
      const ln = lines[parseInt(nums[i], 10) - 1] || [];
      out += firstLetter(ln[parseInt(nums[i + 1], 10) - 1]);
    }
    return out;
  }
  if (form === 'page_line_word') {
    const pages = pagesOf(key).map(p => linesOf(p).map(wordsOf));
    let out = '';
    for (let i = 0; i + 2 < nums.length; i += 3) {
      const pg = pages[parseInt(nums[i], 10) - 1] || [];
      const ln = pg[parseInt(nums[i + 1], 10) - 1] || [];
      out += firstLetter(ln[parseInt(nums[i + 2], 10) - 1]);
    }
    return out;
  }
  throw new Error(`Unknown index form: ${form}`);
}

// ---- Encode ----
export function bookCipherEncode(input, keyText, indexForm) {
  const key = keyText || DECLARATION_OF_INDEPENDENCE;
  const form = (indexForm || 'word').toLowerCase();
  const letters = String(input || '').toUpperCase().replace(/[^A-Z]/g, '').split('');

  if (form === 'word') {
    const words = wordsOf(key);
    const byLetter = {};
    words.forEach((w, i) => { const l = firstLetter(w); if (l && byLetter[l] === undefined) byLetter[l] = i + 1; });
    return letters.map(ch => {
      if (byLetter[ch] === undefined) throw new Error(`No key word begins with '${ch}'`);
      return byLetter[ch];
    }).join(' ');
  }
  if (form === 'line_word') {
    const lines = linesOf(key).map(wordsOf);
    const byLetter = {};
    lines.forEach((ln, li) => ln.forEach((w, wi) => {
      const l = firstLetter(w); if (l && byLetter[l] === undefined) byLetter[l] = [li + 1, wi + 1];
    }));
    return letters.map(ch => {
      if (!byLetter[ch]) throw new Error(`No key word begins with '${ch}'`);
      return byLetter[ch].join(',');
    }).join(' ');
  }
  if (form === 'page_line_word') {
    const pages = pagesOf(key).map(p => linesOf(p).map(wordsOf));
    const byLetter = {};
    pages.forEach((pg, pi) => pg.forEach((ln, li) => ln.forEach((w, wi) => {
      const l = firstLetter(w); if (l && byLetter[l] === undefined) byLetter[l] = [pi + 1, li + 1, wi + 1];
    })));
    return letters.map(ch => {
      if (!byLetter[ch]) throw new Error(`No key word begins with '${ch}'`);
      return byLetter[ch].join(',');
    }).join(' ');
  }
  throw new Error(`Unknown index form: ${form}`);
}
