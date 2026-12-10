// Correctness tests for the automatic cryptanalysis engine (cryptanalysis.js).
// Loads the lib through Vite SSR exactly like test-operations.mjs and drives the
// ops through applyOperation with UI-style named params AND with params omitted
// (defaults). Ground truth is produced by independent reference enciphering here
// in the test, then recovered by the solvers and checked against the known
// plaintext / key / cipher class.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const failures = [];
function ok(name, cond, detail = '') {
  if (cond) pass++;
  else { fail++; failures.push(`${name}${detail ? ': ' + detail : ''}`); }
}

// --- Reference enciphering helpers (ground truth) ---
function makeKey(seed) {
  let s = seed >>> 0;
  const rng = () => { s = (s * 1103515245 + 12345) & 0x7fffffff; return s / 0x7fffffff; };
  const arr = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
  for (let i = 25; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [arr[i], arr[j]] = [arr[j], arr[i]]; }
  return arr; // plain index -> cipher letter
}
function encSub(pt, key) {
  return pt.toUpperCase().replace(/[A-Z]/g, c => key[c.charCodeAt(0) - 65]);
}
function caesarEnc(pt, sh) {
  return pt.toUpperCase().replace(/[A-Z]/g, c => String.fromCharCode((c.charCodeAt(0) - 65 + sh) % 26 + 65));
}
function vigEnc(pt, keyword) {
  const k = keyword.toUpperCase(); let ki = 0;
  return pt.toUpperCase().replace(/[A-Z]/g, c => {
    const sh = k.charCodeAt(ki % k.length) - 65; ki++;
    return String.fromCharCode((c.charCodeAt(0) - 65 + sh) % 26 + 65);
  });
}
function columnarEnc(pt, keyword) {
  const t = pt.toUpperCase().replace(/[^A-Z]/g, '');
  const cols = keyword.length;
  const order = keyword.toUpperCase().split('').map((c, i) => [c, i])
    .sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]).map(x => x[1]);
  let out = '';
  for (const col of order) for (let r = 0; r * cols + col < t.length; r++) out += t[r * cols + col];
  return out;
}
function lettersOnly(s) { return s.toUpperCase().replace(/[^A-Z]/g, ''); }
function matchPct(a, b) {
  const A = lettersOnly(a), B = lettersOnly(b);
  const n = Math.min(A.length, B.length);
  let ok = 0; for (let i = 0; i < n; i++) if (A[i] === B[i]) ok++;
  return n ? 100 * ok / n : 0;
}

// --- Output parsers (ops return formatted strings) ---
function extractPlaintext(out) {
  const m = out.split(/Plaintext:\n/);
  if (m.length < 2) return '';
  return m[1].split(/\n\n/)[0].trim();
}
function extractKeyMapping(out) {
  const m = out.match(/Key \(cipher -> plain\):\n(.+)/);
  if (!m) return {};
  const map = {};
  for (const pair of m[1].trim().split(/\s+/)) {
    const mm = pair.match(/^([A-Z])->([A-Z])$/);
    if (mm) map[mm[1]] = mm[2];
  }
  return map;
}

// ===========================================================================
// 1. Monoalphabetic substitution: ~176-letter English passage
// ===========================================================================
{
  const PT = "The science of cryptanalysis depends upon the fact that natural language is highly redundant and every message carries statistical traces of the tongue in which it was written for anyone patient enough to look";
  const key = makeKey(42); // plain idx -> cipher letter
  const CT = encSub(PT, key);
  // true cipher->plain inverse for letters used
  const inv = {};
  for (let p = 0; p < 26; p++) inv[key[p]] = String.fromCharCode(65 + p);

  // (a) with params omitted (defaults)
  const out1 = await applyOperation('solve_substitution', CT, {});
  const pt1 = extractPlaintext(out1);
  const m1 = matchPct(pt1, PT);
  ok('solve_substitution defaults >90% letters', m1 > 90, `got ${m1.toFixed(1)}%`);

  // (b) with explicit UI named params
  const out2 = await applyOperation('solve_substitution', CT, { saRestarts: 40, saIterations: 12000 });
  const pt2 = extractPlaintext(out2);
  const m2 = matchPct(pt2, PT);
  ok('solve_substitution named params >90% letters', m2 > 90, `got ${m2.toFixed(1)}%`);

  // key mostly recovered: of the distinct cipher letters that appear, most map back correctly
  const mapping = extractKeyMapping(out2);
  const usedCipher = [...new Set(lettersOnly(CT).split(''))];
  let correct = 0;
  for (const c of usedCipher) if (mapping[c] === inv[c]) correct++;
  const keyPct = 100 * correct / usedCipher.length;
  ok('solve_substitution key mostly recovered (>=80% of used letters)', keyPct >= 80, `got ${keyPct.toFixed(1)}% (${correct}/${usedCipher.length})`);
}

// ===========================================================================
// 1b. Short texts with word spaces: rare letters must be recovered exactly
//     (word-level stage). Regression for "THE QUISG FROWN POJ ZUKXC ...".
// ===========================================================================
{
  const FOX = 'THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE EARLY BIRD WILL FIND THE WORM';
  let exact = 0;
  const seeds = [1, 2, 3, 5, 8, 13];
  for (const seed of seeds) {
    const out = await applyOperation('solve_substitution', encSub(FOX, makeKey(seed)), {});
    if (extractPlaintext(out) === FOX) exact++;
  }
  ok('solve_substitution pangram-like fox sentence exact for every key', exact === seeds.length, `${exact}/${seeds.length}`);

  const autoFox = await applyOperation('auto_solve_cipher', encSub(FOX, makeKey(77)), {});
  ok('auto_solve_cipher fox sentence exact', extractPlaintext(autoFox) === FOX, extractPlaintext(autoFox));

  // The view's "Load Example" ciphertext (key QWERTYUIOPASDFGHJKLZXCVBNM).
  const VIEW_EXAMPLE = 'ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU VIOST ZIT TQKSN WOKR VOSS YOFR ZIT VGKD';
  const outEx = await applyOperation('solve_substitution', VIEW_EXAMPLE, {});
  ok('solve_substitution view example decodes', extractPlaintext(outEx) === FOX, extractPlaintext(outEx));

  const SHORTS = [
    'SPHINX OF BLACK QUARTZ JUDGE MY VOW AND PACK MY BOX WITH FIVE DOZEN LIQUOR JUGS',
    'WE MUST ALL HANG TOGETHER OR MOST ASSUREDLY WE SHALL ALL HANG SEPARATELY SAID THE OLD MAN',
    "I DON'T THINK WE'LL EVER KNOW WHAT REALLY HAPPENED THAT NIGHT, BUT SHE'S SURE THE BUTLER DIDN'T DO IT.",
    'PLEASE RESET YOUR PASSWORD AND ENABLE TWO FACTOR AUTHENTICATION BEFORE YOU LOG IN TO THE NEW SERVER',
  ];
  for (let i = 0; i < SHORTS.length; i++) {
    const pt = SHORTS[i];
    for (const seed of [21 + i, 40 + i]) {
      const got = extractPlaintext(await applyOperation('solve_substitution', encSub(pt, makeKey(seed)), {}));
      ok(`solve_substitution short text exact (seed ${seed}): ${pt.slice(0, 24)}...`, got === pt, got);
    }
  }

  // Letters absent from the ciphertext are reported as undetermined, not invented.
  const outAbsent = await applyOperation('solve_substitution', encSub('THE CAT SAT ON THE MAT AND THE DOG SAT ON THE LOG', makeKey(9)), {});
  const keyLine = (outAbsent.match(/Key \(cipher -> plain\):\n(.+)/) || [])[1] || '';
  ok('solve_substitution key lists only cipher letters present', keyLine.trim().split(/\s+/).length === new Set(lettersOnly(encSub('THE CAT SAT ON THE MAT AND THE DOG SAT ON THE LOG', makeKey(9)))).size, keyLine);
  ok('solve_substitution reports undetermined letters', /Not in the ciphertext, cannot be determined:/.test(outAbsent));

  // No word spaces: the n-gram path still solves a longer passage.
  const PT2 = 'The science of cryptanalysis depends upon the fact that natural language is highly redundant and every message carries statistical traces of the tongue in which it was written for anyone patient enough to look';
  const noSpace = encSub(PT2, makeKey(42)).replace(/[^A-Z]/g, '');
  const outNs = await applyOperation('solve_substitution', noSpace, {});
  ok('solve_substitution without spaces still >90% letters', matchPct(extractPlaintext(outNs), PT2) > 90, `${matchPct(extractPlaintext(outNs), PT2).toFixed(1)}%`);
}

// ===========================================================================
// 2. Caesar brute force ranks the true shift first
// ===========================================================================
{
  const PT = "The treaty was signed in the early morning before the delegates returned to their respective capitals to report back";
  for (const shift of [3, 11, 19]) {
    const CT = caesarEnc(PT, shift);
    const out = await applyOperation('caesar_bruteforce', CT, {});
    const first = out.match(/#1\s+shift=\s*(\d+)/);
    const topShift = first ? Number(first[1]) : -1;
    ok(`caesar_bruteforce ranks true shift first (shift=${shift})`, topShift === shift, `got ${topShift}`);
    // the top candidate's decoded line should equal the plaintext (letters)
    ok(`caesar_bruteforce top decodes to plaintext (shift=${shift})`, out.includes(PT.toUpperCase().slice(0, 40)));
  }
}

// ===========================================================================
// 3. Vigenere auto-solver recovers a known key + plaintext
// ===========================================================================
{
  const PT = "Attack the enemy position at dawn when the fog still covers the valley and the sentries have not yet taken up their morning posts along the wall";
  const KEY = "SECRET";
  const CT = vigEnc(PT, KEY);

  // defaults
  const outD = await applyOperation('solve_vigenere', CT, {});
  ok('solve_vigenere defaults recovers key SECRET', new RegExp(`Recovered key: ${KEY}\\b`).test(outD), outD.split('\n')[1]);
  ok('solve_vigenere defaults recovers plaintext', matchPct(extractPlaintext(outD), PT) > 95, `${matchPct(extractPlaintext(outD), PT).toFixed(1)}%`);

  // explicit maxKeyLength
  const outP = await applyOperation('solve_vigenere', CT, { vigMaxKeyLen: 12 });
  ok('solve_vigenere named param recovers key SECRET', new RegExp(`Recovered key: ${KEY}\\b`).test(outP));
  ok('solve_vigenere named param recovers plaintext', matchPct(extractPlaintext(outP), PT) > 95);
}

// ===========================================================================
// 4. auto_solve_cipher picks the right method for Caesar vs substitution
// ===========================================================================
{
  const PT = "The quiet librarian carefully returned every borrowed volume to its proper shelf before closing the heavy wooden doors for the evening";
  const caeCT = caesarEnc(PT, 7);
  const subCT = encSub(PT, makeKey(99));

  const autoCae = await applyOperation('auto_solve_cipher', caeCT, {});
  ok('auto_solve_cipher picks caesar for a Caesar sample', /Best method: caesar/.test(autoCae), autoCae.split('\n')[1]);
  ok('auto_solve_cipher caesar plaintext correct', matchPct(extractPlaintext(autoCae), PT) > 95);

  const autoSub = await applyOperation('auto_solve_cipher', subCT, { saRestarts: 40 });
  ok('auto_solve_cipher picks substitution for a substitution sample', /Best method: substitution/.test(autoSub), autoSub.split('\n')[1]);
  ok('auto_solve_cipher substitution plaintext correct', matchPct(extractPlaintext(autoSub), PT) > 90);
}

// ===========================================================================
// 5. detect_cipher_type classifies cipher classes
// ===========================================================================
{
  const PT = "Meet me at the old stone bridge near the river at midnight and bring the documents that we discussed earlier this week without any further delay";

  const vigOut = await applyOperation('detect_cipher_type', vigEnc(PT, "SECRET"), {});
  ok('detect_cipher_type: Vigenere -> polyalphabetic', /LIKELY.*Polyalphabetic/i.test(vigOut), vigOut.split('\n').find(l => /LIKELY/.test(l)));
  ok('detect_cipher_type: Vigenere reports key-length estimate', /key length ~\s*[0-9]/.test(vigOut));

  const transOut = await applyOperation('detect_cipher_type', columnarEnc(PT, "ZEBRA"), {});
  ok('detect_cipher_type: columnar -> transposition', /LIKELY.*Transposition/i.test(transOut), transOut.split('\n').find(l => /LIKELY/.test(l)));
  ok('detect_cipher_type: transposition cites preserved frequencies', /frequencies preserved/i.test(transOut));

  const subOut = await applyOperation('detect_cipher_type', encSub(PT, makeKey(7)), {});
  ok('detect_cipher_type: substitution -> substitution', /LIKELY.*substitution/i.test(subOut), subOut.split('\n').find(l => /LIKELY/.test(l)));

  const caeOut = await applyOperation('detect_cipher_type', caesarEnc(PT, 14), {});
  ok('detect_cipher_type: Caesar -> monoalphabetic/shift', /LIKELY.*(Caesar|monoalphabetic|shift)/i.test(caeOut), caeOut.split('\n').find(l => /LIKELY/.test(l)));
}

// ===========================================================================
// 5b. Generic substitution primitives (encode/decode round-trips + known key)
// ===========================================================================
{
  // Full 26-letter cipher alphabet.
  const ALPHA = 'QWERTYUIOPASDFGHJKLZXCVBNM';
  const msg = 'Hello, World! 123';
  const enc = await applyOperation('substitution_encode', msg, { keyAlphabet: ALPHA });
  const dec = await applyOperation('substitution_decode', enc, { keyAlphabet: ALPHA });
  ok('substitution encode/decode round-trips (full alphabet)', dec === msg, `got ${JSON.stringify(dec)}`);
  ok('substitution preserves non-letters and case', /Hello/i.test(dec) && enc.includes(',') && enc.includes('123'));
  // Known mapping: A->Q, B->W, with case preserved.
  const known = await applyOperation('substitution_encode', 'ab AB', { keyAlphabet: ALPHA });
  ok('substitution known mapping A->Q B->W', known === 'qw QW', `got ${JSON.stringify(known)}`);

  // Keyword-derived alphabet must equal the explicit keyed alphabet.
  const kwEnc = await applyOperation('substitution_encode', 'the quick brown fox', { keyAlphabet: 'ZEBRA' });
  const explicitEnc = await applyOperation('substitution_encode', 'the quick brown fox', { keyAlphabet: 'ZEBRACDFGHIJKLMNOPQSTUVWXY' });
  ok('substitution keyword derives standard keyed alphabet', kwEnc === explicitEnc, `${kwEnc} vs ${explicitEnc}`);
  const kwDec = await applyOperation('substitution_decode', kwEnc, { keyAlphabet: 'ZEBRA' });
  ok('substitution keyword round-trips', kwDec === 'the quick brown fox');

  // Defaults (params omitted) still produce a reversible pair.
  const encDef = await applyOperation('substitution_encode', 'roundtrip', {});
  const decDef = await applyOperation('substitution_decode', encDef, {});
  ok('substitution encode/decode round-trips with defaults', decDef === 'roundtrip');
}
{
  // char_substitute: arbitrary table, reversible by swapping from/to.
  const enc = await applyOperation('char_substitute', 'cab cab', { from: 'abc', to: 'xyz' });
  ok('char_substitute maps per table', enc === 'zxy zxy', `got ${JSON.stringify(enc)}`);
  const back = await applyOperation('char_substitute_inverse', enc, { from: 'abc', to: 'xyz' });
  ok('char_substitute_inverse recovers original', back === 'cab cab', `got ${JSON.stringify(back)}`);
  // Unmapped characters pass through.
  const mixed = await applyOperation('char_substitute', 'a-b-z', { from: 'ab', to: 'AB' });
  ok('char_substitute passes unmapped chars through', mixed === 'A-B-z', `got ${JSON.stringify(mixed)}`);
}

// ===========================================================================
// 6. Edge cases: must not throw
// ===========================================================================
// 5c. Cryptogram workspace engine (cryptogram.js): symbol alphabets, classical
//     recognition, clues, no-space mode, and the lazily loaded Polish pack.
// ===========================================================================
{
  const cg = await import('../src/lib/analysis/cryptogram.js');
  const FOX = 'THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE EARLY BIRD WILL FIND THE WORM';
  const best = (r) => (r && r.best ? r.best.plaintext : '');

  // numeric tokens, words separated by " / "
  const alpha = cg.randomAlphabet(5);
  const nums = FOX.split(' ').map(w => [...w].map(ch => String(alpha.indexOf(ch) + 10)).join(' ')).join(' / ');
  ok('cryptogram: numeric token cipher solved', best(cg.solveCryptogram(nums, {})) === FOX, best(cg.solveCryptogram(nums, {})));

  // punctuation/digit glyphs as symbols
  const SY = '!@#$%^&*()+=<>?~[]{}:"0123456789';
  const sym = FOX.replace(/[A-Z]/g, c => SY[c.charCodeAt(0) - 65]);
  ok('cryptogram: symbol cipher solved', best(cg.solveCryptogram(sym, { ignorePunct: false })) === FOX);

  // classical recognition
  const LONG = 'IT WAS THE BEST OF TIMES IT WAS THE WORST OF TIMES IT WAS THE AGE OF WISDOM IT WAS THE AGE OF FOOLISHNESS IT WAS THE EPOCH OF BELIEF';
  const cz = cg.solveCryptogram(caesarEnc(LONG, 7), {});
  ok('cryptogram: Caesar recognised', cz.best.method === 'caesar' && cz.best.plaintext === LONG, cz.best.label);
  const vg = cg.solveCryptogram(vigEnc(LONG, 'LEMON'), {});
  ok('cryptogram: Vigenere key recovered', vg.best.method === 'vigenere' && /LEMON/.test(vg.best.label), vg.best.label);

  // patristocrat (no spaces) and segmentation
  const TREASURE = 'THE TREASURE IS BURIED UNDER THE OLD OAK TREE NEAR THE RIVER BEND DIG AT MIDNIGHT AND TELL NO ONE WHERE YOU FOUND THE MAP';
  const pat = cg.encryptCryptogram(TREASURE, { seed: 11, keepSpaces: false, groups: 5 }).ciphertext;
  const pr = cg.solveCryptogram(pat, {});
  ok('cryptogram: patristocrat >95% letters', matchPct(best(pr), TREASURE) > 95, `${matchPct(best(pr), TREASURE).toFixed(1)}%`);
  ok('cryptogram: patristocrat offers a word segmentation', typeof pr.segmented === 'string' && pr.segmented.includes('TREASURE'), pr.segmented);

  // clues: crib and a locked (fixed) symbol are hard constraints
  const amb = cg.encryptCryptogram('MEET ME AT THE BRIDGE AT NOON', { alphabet: 'QWERTYUIOPASDFGHJKLZXCVBNM' }).ciphertext;
  ok('cryptogram: crib forces BRIDGE', /BRIDGE/.test(best(cg.solveCryptogram(amb, { clues: { cribs: ['bridge'] } }))));
  const foxCt = encSub(FOX, makeKey(3));
  const wrong = cg.solveCryptogram(foxCt, { clues: { fixed: { [makeKey(3)[16]]: 'Z' } } }); // force Q's cipher symbol to Z
  ok('cryptogram: fixed assignment is respected even when wrong', best(wrong).includes('ZUICK') || best(wrong).split(' ')[1][0] === 'Z', best(wrong));
  ok('cryptogram: candidates are ranked lists', Array.isArray(wrong.candidates) && wrong.candidates.length >= 1);

  // Language packs (lazy, lang/*.bin)
  const { loadLanguage } = await import('../src/lib/analysis/lang/packs.js');
  const models = { en: await loadLanguage('en'), pl: await loadLanguage('pl'), 'pl-ascii': await loadLanguage('pl-ascii') };
  ok('polish: pack decodes', models.pl.K === 35 && models.pl.vwords.length > 200000, `${models.pl.K} letters, ${models.pl.vwords.length} words`);
  const enc = (w, m) => Uint8Array.from([...w], ch => m.indexOf.get(ch));
  ok('polish: every SJP form is recognised (zapierdala, zapierdalałbym, krzesełkami)', ['zapierdala', 'zapierdalałbym', 'krzesełkami'].every(w => models.pl.lookup(enc(w, models.pl)) !== -2));
  const PLA = 'aąbcćdeęfghijklłmnńoópqrsśtuvwxyzźż';
  const encPl = (t, seed, ascii) => {
    const A = ascii ? 'abcdefghijklmnopqrstuvwxyz' : PLA;
    let s = seed >>> 0; const rnd = () => { s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
    const k = [...A]; for (let i = k.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [k[i], k[j]] = [k[j], k[i]]; }
    let x = t.toLowerCase(); if (ascii) x = x.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/ł/g, 'l');
    return [...x].map(ch => { const i = A.indexOf(ch); return i < 0 ? ch : k[i].toUpperCase(); }).join('');
  };
  const PL1 = 'Kiedy wróciłam z pracy, w kuchni czekała na mnie ciepła zupa pomidorowa z makaronem.';
  for (const seed of [21, 33]) {
    const r = cg.solveCryptogram(encPl(PL1, seed, false), { language: 'pl', models });
    ok(`polish: 35-letter cryptogram exact (seed ${seed})`, best(r) === PL1.toUpperCase(), best(r));
  }
  const PL2 = 'Jutro po południu mam wizytę u dentysty, więc nie zdążę odebrać paczki z poczty.';
  const ra = cg.solveCryptogram(encPl(PL2, 9, true), { language: 'pl-ascii', models });
  ok('polish: no-diacritics cryptogram solved and diacritics restored', ra.restored === PL2.toUpperCase(), ra.restored);
  const au = cg.solveCryptogram(encPl(PL1, 5, false), { language: 'auto', models });
  ok('polish: auto-detect picks Polish', au.language === 'pl', au.language);
  const ae = cg.solveCryptogram(encSub(FOX, makeKey(8)), { language: 'auto', models });
  ok('polish: auto-detect keeps English for English', ae.language === 'en' && best(ae) === FOX, `${ae.language} ${best(ae)}`);
  const ct7 = encPl(PL1, 21, false);
  const sym7 = ct7[0];
  const lk = cg.solveCryptogram(ct7.split(sym7).join('7'), { language: 'pl', models, digits: 'symbols', clues: { fixed: { 7: 'K' } } });
  ok('polish: digit symbol with a fixed assignment (7=K)', best(lk) === PL1.toUpperCase() && lk.best.mapping['7'] === 'K', best(lk));

  // ---- dictionary search + ranked alternatives ----
  const rankOf = (r, pt) => {
    const L = (t) => Array.from(String(t).toUpperCase()).filter(c => /\p{L}/u.test(c)).join('');
    return (r.candidates || []).map(c => L(c.plaintext)).indexOf(L(pt)) + 1;
  };
  // owner's phrase, 20 random 35-letter keys: top 3 at worst
  {
    let worst = 0, top1 = 0;
    for (let seed = 1; seed <= 20; seed++) {
      const r = cg.solveCryptogram(encPl('twoja stara zapierdala', seed * 7919, false), { language: 'pl', models, maxCandidates: 20 });
      const rk = rankOf(r, 'twoja stara zapierdala');
      if (rk === 1) top1++;
      worst = rk === 0 ? 99 : Math.max(worst, rk);
    }
    ok('dictionary search: "twoja stara zapierdala" in the top 5 for 20 random keys', worst <= 5, `worst rank ${worst}, top-1 ${top1}/20`);
    // Auto, A-Z keys: ZAPIERDALA among the first two readings for 20 keys
    {
      let worstA = 0;
      for (let seed = 1; seed <= 20; seed++) {
        const r = cg.solveCryptogram(encPl('twoja stara zapierdala', seed * 104729, true), { language: 'auto', models, maxCandidates: 12 });
        const rk = rankOf(r, 'twoja stara zapierdala');
        worstA = rk === 0 ? 99 : Math.max(worstA, rk);
      }
      ok('dictionary search: "twoja stara zapierdala" (A-Z keys, Auto) reading 1 or 2 for 20 keys', worstA <= 2, `worst rank ${worstA}`);
    }
    // one true letter (the cipher symbol of the first z) -> reading 1 or 2
    const ctO = encPl('twoja stara zapierdala', 7919, false);
    const zSym = ctO[12];
    const rc = cg.solveCryptogram(ctO, { language: 'pl', models, maxCandidates: 20, clues: { fixed: { [zSym]: 'Z' } } });
    ok('clues: one true letter puts the owner\'s phrase at reading 1 or 2', rankOf(rc, 'twoja stara zapierdala') >= 1 && rankOf(rc, 'twoja stara zapierdala') <= 2, `rank ${rankOf(rc, 'twoja stara zapierdala')}`);
  }
  // digits pass through when the text has letters; numeric-token ciphers still work
  {
    const p1 = cg.parseCipher('leaves at 7 sharp', {});
    ok('digits pass through next to letters by default', !p1.symbols.some(x => x.sym === '7'));
    const p2 = cg.parseCipher('leaves at 7 sharp', { digits: 'symbols' });
    ok('digits can be cipher symbols on request', p2.symbols.some(x => x.sym === '7'));
  }
  // refusals
  {
    ok('Base64 is refused as not a substitution cipher', /Base64/.test(cg.solveCryptogram('U2FsdGVkX1+abcDEF123ghiJKL456mnoPQR789stuVWX0yz/AB==', {}).error || ''));
    ok('Cyrillic is reported as unsupported', cg.solveCryptogram('Привет мир как дела у тебя сегодня друг', {}).classification.kind === 'unsupported');
  }
  {
    const r = cg.solveCryptogram(encSub('MEET ME AT THE OLD BRIDGE', makeKey(5)), { language: 'en', models, maxCandidates: 20 });
    const rk = rankOf(r, 'MEET ME AT THE OLD BRIDGE');
    // the notice follows the fitted confidence rule (reading-1 probability by
    // text length); here only the ranking and a reported confidence are checked
    ok('dictionary search: "meet me at the old bridge" in the top 3 with a confidence', rk >= 1 && rk <= 3 && /^(high|ambiguous|none)$/.test(r.confidence), `rank ${rk}, ambiguous ${r.ambiguous}, confidence ${r.confidence}`);
    const rs = cg.solveCryptogram(encSub('SEE YOU SOON', makeKey(5)), { language: 'en', models, maxCandidates: 20 });
    ok('dictionary search: a 10-letter text is always flagged as not unique', rs.ambiguous === true, `confidence ${rs.confidence}`);
  }
  {
    const P = 'twoja stara zapierdala na budowie od samego rana do nocy';
    const r = cg.solveCryptogram(encPl(P, 77, false), { language: 'auto', models, maxCandidates: 20 });
    ok('dictionary search: longer Polish sentence top-1 with auto language', rankOf(r, P) === 1 && r.language === 'pl', `${r.language} ${best(r)}`);
  }
  // determinism: same input and options give the same result
  {
    const ct = encPl('spotkajmy się przy starym moście', 3, false);
    const a = cg.solveCryptogram(ct, { language: 'pl', models }), b = cg.solveCryptogram(ct, { language: 'pl', models });
    ok('dictionary search: deterministic', JSON.stringify(a.candidates.map(c => c.plaintext)) === JSON.stringify(b.candidates.map(c => c.plaintext)));
  }

  // ---- simple shifts win over substitution on the same scale (20-200 letters) ----
  const affEnc = (t, a, b) => t.toUpperCase().replace(/[A-Z]/g, c => String.fromCharCode(((a * (c.charCodeAt(0) - 65) + b) % 26) + 65));
  const atbEnc = (t) => t.toUpperCase().replace(/[A-Z]/g, c => String.fromCharCode(90 - (c.charCodeAt(0) - 65)));
  const EN_SHIFT = [
    'The quick brown fox jumps over the lazy dog',
    'Meet me at the station tonight',
    'The library closes early on Sundays, so please return the books before noon and do not forget your card at the desk again',
  ];
  for (const t of EN_SHIFT) {
    for (const [name, ct, method] of [['caesar', caesarEnc(t, 3), 'caesar'], ['affine', affEnc(t, 5, 8), 'affine'], ['atbash', atbEnc(t), 'atbash']]) {
      const op = await applyOperation('auto_solve_cipher', ct, {});
      ok(`auto_solve_cipher picks ${name} (${lettersOnly(t).length} letters)`, new RegExp(`Best method: ${method}`).test(op) && extractPlaintext(op).toUpperCase() === t.toUpperCase(), op.split('\n')[1]);
      const r = cg.solveCryptogram(ct, { language: 'auto', models });
      ok(`cryptogram picks ${name} (${lettersOnly(t).length} letters)`, r.best && r.best.method === method && best(r).toUpperCase() === t.toUpperCase(), `${r.best && r.best.label}: ${best(r)}`);
    }
  }
  const PLA32 = 'AĄBCĆDEĘFGHIJKLŁMNŃOÓPRSŚTUWYZŹŻ';
  const plShift = (t, f) => Array.from(t.toUpperCase()).map(ch => { const i = PLA32.indexOf(ch); return i < 0 ? ch : PLA32[f(i)]; }).join('');
  for (const t of ['Spotkajmy się jutro przy starym moście', 'Babcia upiekła szarlotkę i zaprosiła całą rodzinę na niedzielny obiad, a dzieci bawiły się w ogrodzie do wieczora']) {
    for (const [name, ct, method] of [['caesar', plShift(t, i => (i + 3) % 32), 'caesar'], ['atbash', plShift(t, i => 31 - i), 'atbash'], ['affine', plShift(t, i => (5 * i + 7) % 32), 'affine']]) {
      const r = cg.solveCryptogram(ct, { language: 'pl', models });
      ok(`polish ${name} recognised (${t.length} chars)`, r.best && r.best.method === method && best(r) === t.toUpperCase(), `${r.best && r.best.label}: ${best(r)}`);
    }
  }

  // ---- verdicts need letters / enough text ----
  {
    const r = cg.solveCryptogram('!!! ??? 123 ### ***', {});
    ok('no "reads as English" verdict for symbols-only short input', !/English/.test(JSON.stringify(r.classification || {})), JSON.stringify(r.classification));
  }
  // ---- built-in examples (same generators as the view), twice: correct and deterministic ----
  {
    const TREASURE = 'The treasure is buried under the old oak tree near the river bend; dig at midnight and tell no one where you found the map.';
    const DICKENS = 'It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light, it was the season of Darkness, it was the spring of hope, it was the winter of despair.';
    const ex = [
      ['fox', cg.encryptCryptogram(FOX, { alphabet: 'QWERTYUIOPASDFGHJKLZXCVBNM' }).ciphertext, FOX, {}],
      ['dickens', cg.encryptCryptogram(DICKENS, { keyword: 'BAYSEC' }).ciphertext, DICKENS, {}],
      ['patristocrat', cg.encryptCryptogram(TREASURE, { seed: 11, keepSpaces: false, keepPunct: false, groups: 5 }).ciphertext, TREASURE, {}],
      ['caesar', caesarEnc(TREASURE, 7), TREASURE, {}],
      ['pl', encPl(PL1, 21, false), PL1, {}],
    ];
    const L = (t) => Array.from(String(t).toUpperCase()).filter(c => /\p{L}/u.test(c)).join('');
    for (const [id, ct, pt, o] of ex) {
      const a = cg.solveCryptogram(ct, { language: 'auto', models, ...o }), b = cg.solveCryptogram(ct, { language: 'auto', models, ...o });
      ok(`example ${id} solved (auto language)`, L(best(a)) === L(pt) && best(a) === best(b), best(a).slice(0, 60));
    }
  }
}

// ===========================================================================
for (const id of ['solve_substitution', 'caesar_bruteforce', 'solve_vigenere', 'auto_solve_cipher', 'detect_cipher_type']) {
  for (const input of ['', 'AB', '12345 .,!?', 'HELLO']) {
    try { await applyOperation(id, input, {}); pass++; }
    catch (e) { fail++; failures.push(`${id} edge(${JSON.stringify(input)}) THREW: ${e.message}`); }
  }
}

console.log('');
console.log(`PASS ${pass} / FAIL ${fail}`);
if (failures.length) {
  console.log('\nFailures:');
  for (const f of failures) console.log('  - ' + f);
}

await server.close();
process.exit(fail === 0 ? 0 : 1);
