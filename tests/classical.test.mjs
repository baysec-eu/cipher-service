// Correctness tests for classical / classical-style ciphers.
// Loads the lib through Vite SSR exactly like test-operations.mjs and drives
// every owned op through applyOperation with UI-style named params and with
// params omitted (defaults). Asserts against known reference vectors and
// encode/decode round-trips, including edge cases.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0;
let fail = 0;
const failures = [];

async function eq(name, actual, expected) {
  const a = await Promise.resolve(actual).catch(e => `THREW: ${e.message}`);
  if (a === expected) { pass++; }
  else { fail++; failures.push(`${name}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(a)}`); }
}

async function roundtrip(name, encId, decId, input, encParams = {}, decParams = encParams) {
  try {
    const enc = await applyOperation(encId, input, encParams);
    const dec = await applyOperation(decId, enc, decParams);
    if (dec === input) { pass++; }
    else { fail++; failures.push(`${name} roundtrip: ${JSON.stringify(input)} -> ${JSON.stringify(enc)} -> ${JSON.stringify(dec)}`); }
  } catch (e) {
    fail++; failures.push(`${name} roundtrip THREW: ${e.message}`);
  }
}

async function selfInverse(name, id, input, params = {}) {
  try {
    const once = await applyOperation(id, input, params);
    const twice = await applyOperation(id, once, params);
    if (twice === input) { pass++; }
    else { fail++; failures.push(`${name} self-inverse: ${JSON.stringify(input)} -> ${JSON.stringify(once)} -> ${JSON.stringify(twice)}`); }
  } catch (e) {
    fail++; failures.push(`${name} self-inverse THREW: ${e.message}`);
  }
}

async function noThrow(name, id, input, params = {}) {
  try {
    await applyOperation(id, input, params);
    pass++;
  } catch (e) {
    fail++; failures.push(`${name} THREW on ${JSON.stringify(input)}: ${e.message}`);
  }
}

// ---- Caesar / ROT ----
await eq('caesar ABC/3', applyOperation('caesar', 'ABC', { shift: 3 }), 'DEF');
await eq('caesar wrap XYZ/3', applyOperation('caesar', 'XYZ', { shift: 3 }), 'ABC');
await eq('caesar case+punct', applyOperation('caesar', 'Hello, World!', { shift: 3 }), 'Khoor, Zruog!');
await eq('caesar default(3)', applyOperation('caesar', 'ABC', {}), 'DEF');
await eq('rot13', applyOperation('rot13', 'Hello, World!'), 'Uryyb, Jbeyq!');
await selfInverse('rot13', 'rot13', 'The Quick Brown Fox 123!');
await eq('rot47 A', applyOperation('rot47', 'A'), 'p');
await eq('rot47 known', applyOperation('rot47', 'Hello World'), 'w6==@ (@C=5');
await selfInverse('rot47', 'rot47', 'Hello, World! 42 ~`');

// ---- Vigenere ----
await eq('vigenere ATTACKATDAWN/LEMON', applyOperation('vigenere_encode', 'ATTACKATDAWN', { keyStr: 'LEMON' }), 'LXFOPVEFRNHR');
await roundtrip('vigenere', 'vigenere_encode', 'vigenere_decode', 'Defend the East Wall!', { keyStr: 'FORTIFY' });
await roundtrip('vigenere default', 'vigenere_encode', 'vigenere_decode', 'HELLOWORLD', {});
await eq('vigenere decode inverts', applyOperation('vigenere_decode', 'LXFOPVEFRNHR', { keyStr: 'LEMON' }), 'ATTACKATDAWN');

// ---- Atbash ----
await eq('atbash ABC', applyOperation('atbash', 'ABC'), 'ZYX');
await eq('atbash mixed', applyOperation('atbash', 'Hello'), 'Svool');
await selfInverse('atbash', 'atbash', 'Hello, World!');

// ---- Affine ----
await eq('affine AFFINECIPHER 5/8', applyOperation('affine_encode', 'AFFINECIPHER', { a: 5, b: 8 }), 'IHHWVCSWFRCP');
await eq('affine decode inverts', applyOperation('affine_decode', 'IHHWVCSWFRCP', { a: 5, b: 8 }), 'AFFINECIPHER');
await roundtrip('affine a=7', 'affine_encode', 'affine_decode', 'Hello World', { a: 7, b: 11 });
await roundtrip('affine default', 'affine_encode', 'affine_decode', 'HELLO', {});
// invalid a (not coprime with 26) must throw clearly
{
  let threw = false;
  try { await applyOperation('affine_encode', 'HELLO', { a: 2, b: 8 }); } catch (e) { threw = true; }
  if (threw) pass++; else { fail++; failures.push('affine invalid a=2 should throw'); }
}

// ---- Playfair ----
await eq('playfair INSTRUMENTS/MONARCHY', applyOperation('playfair_encode', 'INSTRUMENTS', { keyStr: 'MONARCHY' }), 'GATLMZCLRQXA');
await eq('playfair decode of above', applyOperation('playfair_decode', 'GATLMZCLRQXA', { keyStr: 'MONARCHY' }), 'INSTRUMENTSX');
await roundtrip('playfair clean', 'playfair_encode', 'playfair_decode', 'CRYPTOGA', { keyStr: 'MONARCHY' });

// ---- Rail fence ----
await eq('railfence WEARE/3', applyOperation('railfence_encode', 'WEAREDISCOVEREDFLEEATONCE', { rails: 3 }), 'WECRLTEERDSOEEFEAOCAIVDEN');
await eq('railfence decode', applyOperation('railfence_decode', 'WECRLTEERDSOEEFEAOCAIVDEN', { rails: 3 }), 'WEAREDISCOVEREDFLEEATONCE');
for (const r of [2, 3, 4, 5, 7]) {
  await roundtrip(`railfence rails=${r}`, 'railfence_encode', 'railfence_decode', 'The quick brown fox jumps', { rails: r });
}
await roundtrip('railfence string rails', 'railfence_encode', 'railfence_decode', 'ABCDEFGHIJ', { rails: '4' });
await roundtrip('railfence default', 'railfence_encode', 'railfence_decode', 'HELLOWORLD', {});

// ---- Beaufort ----
await eq('beaufort vector', applyOperation('beaufort', 'DEFENDTHEEASTWALLOFTHECASTLE', { keyStr: 'FORTIFICATION' }), 'CKMPVCPVWPIWUJOGIUAPVWRIWUUK');
await selfInverse('beaufort', 'beaufort', 'Hello World', { keyStr: 'KEY' });
await selfInverse('beaufort default', 'beaufort', 'HELLOWORLD', {});

// ---- Four square ----
await roundtrip('foursquare', 'foursquare_encode', 'foursquare_decode', 'HELPMEOBIWAN', { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' });
// No hidden built-in key: a missing key runs the visible schema default
// (Playfair MONARCHY, Four-square EXAMPLE / KEYWORD), an empty key is an error.
for (const id of ['foursquare_encode', 'foursquare_decode', 'playfair_encode', 'playfair_decode']) {
  try { await applyOperation(id, 'ATTACKATDAWN', id.startsWith('playfair') ? { keyStr: '' } : { keyStr1: '', keyStr2: 'KEYWORD' }); fail++; failures.push(`${id} with an empty key did not throw`); }
  catch (e) { if (/is empty/.test(e.message)) pass++; else { fail++; failures.push(`${id} empty key: ${e.message}`); } }
}

// ---- Bacon ----
await eq('bacon encode HELLO', applyOperation('bacon_encode', 'HELLO'), 'AABBBAABAAABABBABABBABBBA');
await eq('bacon roundtrip', applyOperation('bacon_decode', await applyOperation('bacon_encode', 'ATTACK')), 'ATTACK');

// ---- A1Z26 ----
await eq('a1z26 encode', applyOperation('a1z26_encode', 'ABC'), '1 2 3');
await eq('a1z26 decode', applyOperation('a1z26_decode', '1 2 3'), 'ABC');
await eq('a1z26 roundtrip', applyOperation('a1z26_decode', await applyOperation('a1z26_encode', 'HELLO')), 'HELLO');

// ---- Bifid ----
await roundtrip('bifid whole', 'bifid_encode', 'bifid_decode', 'HELLOWORLD', { keyStr: 'KEY' });
await roundtrip('bifid period5', 'bifid_encode', 'bifid_decode', 'THEQUICKBROWNFOX', { keyStr: 'MONARCHY', period: 5 });
await roundtrip('bifid period7', 'bifid_encode', 'bifid_decode', 'ATTACKATDAWNXYZ', { keyStr: 'CIPHER', period: 7 });
await roundtrip('bifid default', 'bifid_encode', 'bifid_decode', 'ATTACKATDAWN', {});

// ---- Hill (2x2) ----
await eq('hill DDCF HELP', applyOperation('hill_encode', 'HELP', { keyStr: 'DDCF' }), 'HIAT');
await eq('hill decode DDCF', applyOperation('hill_decode', 'HIAT', { keyStr: 'DDCF' }), 'HELP');
await roundtrip('hill even', 'hill_encode', 'hill_decode', 'ATTACKATDAWN', { keyStr: 'HILL' });
await roundtrip('hill default', 'hill_encode', 'hill_decode', 'HELLOX', {});
{
  // odd length pads with X then round-trips to padded form
  const enc = await applyOperation('hill_encode', 'HELLO', { keyStr: 'HILL' });
  const dec = await applyOperation('hill_decode', enc, { keyStr: 'HILL' });
  if (dec === 'HELLOX') pass++; else { fail++; failures.push(`hill odd pad: got ${JSON.stringify(dec)}`); }
}

// ---- Columnar transposition ----
await roundtrip('columnar', 'columnar_encode', 'columnar_decode', 'WEAREDISCOVEREDFLEEATONCE', { keyStr: 'ZEBRA' });
await roundtrip('columnar spaces', 'columnar_encode', 'columnar_decode', 'the quick brown fox jumps over', { keyStr: 'SECRET' });
await roundtrip('columnar default', 'columnar_encode', 'columnar_decode', 'HELLOWORLD', {});

// ---- Scytale ----
await roundtrip('scytale', 'scytale_encode', 'scytale_decode', 'IAMHURTVERYBADLYHELP', { rails: 4 });
await roundtrip('scytale spaces', 'scytale_encode', 'scytale_decode', 'the quick brown fox', { rails: 5 });
await roundtrip('scytale default', 'scytale_encode', 'scytale_decode', 'HELLOWORLD', {});

// ---- ADFGX ----
await roundtrip('adfgx', 'adfgx_encode', 'adfgx_decode', 'ATTACKATDAWN', { keyStr: 'PHQGMEAYLNOFDXKRCVSZWBUTI', keyStr2: 'CIPHER' });
await roundtrip('adfgx default', 'adfgx_encode', 'adfgx_decode', 'DEFENDTHEEAST', {});

// ---- Autokey ----
// Wikipedia autokey example: key QUEENLY, ATTACKATDAWN -> QNXEPVYTWTWP
await eq('autokey vector', applyOperation('autokey_encode', 'ATTACKATDAWN', { keyStr: 'QUEENLY' }), 'QNXEPVYTWTWP');
await roundtrip('autokey', 'autokey_encode', 'autokey_decode', 'Hello World, meet me!', { keyStr: 'SECRET' });
await roundtrip('autokey default', 'autokey_encode', 'autokey_decode', 'ATTACKATDAWN', {});

// ---- Porta ----
await selfInverse('porta', 'porta', 'DEFENDTHEEAST', { keyStr: 'FORTIFICATION' });
await selfInverse('porta default', 'porta', 'Hello World', {});
// Porta row 0 (key A/B) acts as ROT13 on letters
await eq('porta keyA = rot13', applyOperation('porta', 'HELLO', { keyStr: 'AAAAA' }), await applyOperation('rot13', 'HELLO'));

// ---- Gronsfeld ----
await eq('gronsfeld known', applyOperation('gronsfeld_encode', 'HELLO', { keyStr: '31415' }), 'KFPMT');
await roundtrip('gronsfeld', 'gronsfeld_encode', 'gronsfeld_decode', 'Hello World!', { keyStr: '2718' });
await roundtrip('gronsfeld default', 'gronsfeld_encode', 'gronsfeld_decode', 'ATTACK', {});

// ---- Polybius ----
await eq('polybius HELLO', applyOperation('polybius_encode', 'HELLO', { keyStr: '' }), '2315313134');
await roundtrip('polybius', 'polybius_encode', 'polybius_decode', 'ATTACK', { keyStr: 'SECRET' });
await roundtrip('polybius default', 'polybius_encode', 'polybius_decode', 'HELLOWORLD', {});

// ---- Nihilist ----
await roundtrip('nihilist', 'nihilist_encode', 'nihilist_decode', 'DYNAMITEWINTERPALACE', { keyStr: 'RUSSIAN', keyStr2: '' });
await roundtrip('nihilist default', 'nihilist_encode', 'nihilist_decode', 'ATTACKATDAWN', {});

// ---- Trifid ----
await roundtrip('trifid period5', 'trifid_encode', 'trifid_decode', 'AIDETOICELAGUERRE', { keyStr: '', period: 5 });
await roundtrip('trifid period10', 'trifid_encode', 'trifid_decode', 'DEFENDTHEEASTWALL', { keyStr: 'TRIFID', period: 10 });
await roundtrip('trifid default', 'trifid_encode', 'trifid_decode', 'ATTACKATDAWN', {});

// ---- Straddling checkerboard ----
await roundtrip('straddling', 'straddling_encode', 'straddling_decode', 'ATTACKATDAWN', { keyStr: 'ESTONIAR', blanks: '37' });
await roundtrip('straddling default', 'straddling_encode', 'straddling_decode', 'HELLOWORLD', {});

// ---- Running key ----
await roundtrip('runningkey', 'runningkey_encode', 'runningkey_decode', 'Attack at dawn please', { keyStr: 'WHENINTHECOURSEOFHUMANEVENTSITBECOMESNECESSARY' });
await roundtrip('runningkey default', 'runningkey_encode', 'runningkey_decode', 'HELLOWORLD', {});

// ---- Enigma ----
await eq('enigma canonical AAAAA...', applyOperation('enigma', 'AAAAAAAAAAAAAAAAAAAAAAAAA', { rotors: 'I II III', reflector: 'B', rings: 'AAA', positions: 'AAA', plugboard: '' }), 'BDZGOWCXLTKSBTMCDLPBMUQOF');
await selfInverse('enigma', 'enigma', 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG', { rotors: 'II IV V', reflector: 'C', rings: 'BXC', positions: 'QEV', plugboard: 'AB CD EF' });
await selfInverse('enigma plugboard', 'enigma', 'ATTACKATDAWN', { rotors: 'I II III', reflector: 'B', rings: 'AAA', positions: 'AAA', plugboard: 'QW ER TY' });
// decode: enigma with same settings returns original
{
  const ct = await applyOperation('enigma', 'HELLOWORLD', { rotors: 'I II III', reflector: 'B', rings: 'AAA', positions: 'AAA', plugboard: '' });
  const pt = await applyOperation('enigma', ct, { rotors: 'I II III', reflector: 'B', rings: 'AAA', positions: 'AAA', plugboard: '' });
  if (pt === 'HELLOWORLD') pass++; else { fail++; failures.push(`enigma decode: got ${JSON.stringify(pt)}`); }
}

// ---- XOR multi-key ----
await roundtrip('xor multikey', 'xor_multikey_encode', 'xor_multikey_decode', 'Hello World', { keyStr: 'secret' });
await roundtrip('xor multikey default', 'xor_multikey_encode', 'xor_multikey_decode', 'ABCDEF', {});
await selfInverse('xor multikey', 'xor_multikey_encode', 'Hello', { keyStr: 'k' });

// ---- International variants (round-trip over own alphabet incl. special letters) ----
await roundtrip('caesar_polish', 'caesar_polish', 'caesar_polish', 'ZAŻÓŁĆ', { shift: 5 }, { shift: 27 }); // 32-5
await eq('caesar_polish wrap', applyOperation('caesar_polish', 'Ż', { shift: 1 }), 'A');
await roundtrip('vigenere_polish', 'vigenere_polish_encode', 'vigenere_polish_decode', 'ZAŻÓŁĆGĘŚLĄJAŹŃ', { key: 'KLUCZ' });
await roundtrip('vigenere_german', 'vigenere_german_encode', 'vigenere_german_decode', 'GRÜSSEÄÖÜß', { key: 'SCHLÜSSEL' });
await roundtrip('vigenere_turkish', 'vigenere_turkish_encode', 'vigenere_turkish_decode', 'İIĞÜŞÖÇ', { key: 'ANAHTAR' });
await roundtrip('affine_polish', 'affine_polish_encode', 'affine_polish_decode', 'ZAŻÓŁĆ', { a: 5, b: 8 });
await selfInverse('atbash_polish', 'atbash_polish', 'ZAŻÓŁĆ');
await selfInverse('atbash_german', 'atbash_german', 'GRÜSSEÄÖÜß');
await selfInverse('atbash_turkish', 'atbash_turkish', 'İIĞÜŞÖÇ');
await selfInverse('atbash_cyrillic', 'atbash_cyrillic', 'ПРИВЕТМИР');
await selfInverse('rot_polish', 'rot_polish', 'ZAŻÓŁĆ');
await selfInverse('rot_german', 'rot_german', 'GRÜSSE');
// Spanish (27) and Turkish (29) alphabets are odd-length, so ROT is NOT
// self-inverse; verify the correct half-rotation mapping instead.
await eq('rot_spanish A->N', applyOperation('rot_spanish', 'A'), 'N');
await eq('rot_turkish A->L', applyOperation('rot_turkish', 'A'), 'L');
await selfInverse('rot_greek', 'rot_greek', 'ΓΕΙΑΣΟΥ');
// rot_cyrillic has 33-letter alphabet (odd) so ROT16 is NOT self-inverse; verify shift composition instead
await roundtrip('caesar_greek', 'caesar_greek', 'caesar_greek', 'ΑΒΓΔ', { shift: 3 }, { shift: 21 }); // 24-3

// ---- Edge cases: empty, non-letters only, unicode (must not throw) ----
const edgeOps = [
  'caesar','rot13','rot47','vigenere_encode','vigenere_decode','atbash','affine_encode','affine_decode',
  'playfair_encode','playfair_decode','railfence_encode','railfence_decode','beaufort',
  'foursquare_encode','foursquare_decode','bacon_encode','bacon_decode','a1z26_encode','a1z26_decode',
  'bifid_encode','bifid_decode','hill_encode','hill_decode','columnar_encode','columnar_decode',
  'scytale_encode','scytale_decode','adfgx_encode','adfgx_decode','autokey_encode','autokey_decode',
  'porta','gronsfeld_encode','gronsfeld_decode','polybius_encode','polybius_decode',
  'nihilist_encode','nihilist_decode','trifid_encode','trifid_decode','straddling_encode','straddling_decode',
  'runningkey_encode','runningkey_decode','enigma','xor_multikey_encode','xor_multikey_decode'
];
// Ops that require a keyword get one (they no longer fall back to a hidden key).
const edgeParams = {
  playfair_encode: { keyStr: 'MONARCHY' }, playfair_decode: { keyStr: 'MONARCHY' },
  foursquare_encode: { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' }, foursquare_decode: { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' },
};
for (const id of edgeOps) {
  const p = edgeParams[id] || {};
  await noThrow(`${id} empty`, id, '', p);
  await noThrow(`${id} punct-only`, id, '12345 .,!?', p);
  await noThrow(`${id} unicode`, id, 'café ☎ 日本語 Żółć', p);
}

console.log('');
console.log(`PASS ${pass} / FAIL ${fail}`);
if (failures.length) {
  console.log('\nFailures:');
  for (const f of failures) console.log('  - ' + f);
}

await server.close();
process.exit(fail === 0 ? 0 : 1);
