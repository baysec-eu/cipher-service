// Correctness tests for the classical / CTF ciphers + encodings area.
// Loads the lib through Vite SSR like test-operations.mjs and drives every
// owned op through applyOperation with UI-style named params and with params
// omitted (defaults). Asserts against published vectors and round-trips.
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

async function eq(name, actual, expected) {
  const a = await Promise.resolve(actual).catch(e => `THREW: ${e.message}`);
  if (a === expected) pass++;
  else { fail++; failures.push(`${name}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(a)}`); }
}
async function truthy(name, actual) {
  const a = await Promise.resolve(actual).catch(e => `THREW: ${e.message}`);
  if (a) pass++; else { fail++; failures.push(`${name}: expected truthy, got ${JSON.stringify(a)}`); }
}
async function roundtrip(name, encId, decId, input, encP = {}, decP = encP, expect = input) {
  try {
    const enc = await applyOperation(encId, input, encP);
    const dec = await applyOperation(decId, enc, decP);
    if (dec === expect) pass++;
    else { fail++; failures.push(`${name} roundtrip: ${JSON.stringify(input)} -> ${JSON.stringify(enc)} -> ${JSON.stringify(dec)} (expected ${JSON.stringify(expect)})`); }
  } catch (e) { fail++; failures.push(`${name} roundtrip THREW: ${e.message}`); }
}
async function noThrow(name, id, input, params = {}) {
  try { await applyOperation(id, input, params); pass++; }
  catch (e) { fail++; failures.push(`${name} THREW on ${JSON.stringify(input)}: ${e.message}`); }
}

// ---- Chaocipher (vector) ----
await eq('chaocipher vector', applyOperation('chaocipher_encode', 'WELLDONEISBETTERTHANWELLSAID', {}), 'OAHQHCNYNXTSZJRRHJBYHQKSOUJY');
await eq('chaocipher decode vector', applyOperation('chaocipher_decode', 'OAHQHCNYNXTSZJRRHJBYHQKSOUJY', {}), 'WELLDONEISBETTERTHANWELLSAID');
await roundtrip('chaocipher rt', 'chaocipher_encode', 'chaocipher_decode', 'THEQUICKBROWNFOXJUMPS');

// ---- Hill 3x3 / NxN (vectors) ----
await eq('hill3x3 ACT->POH', applyOperation('hill3x3_encode', 'ACT', { hillKey: 'GYBNQKURP' }), 'POH');
await eq('hill3x3 CAT->FIN', applyOperation('hill3x3_encode', 'CAT', { hillKey: 'GYBNQKURP' }), 'FIN');
await eq('hill3x3 decode POH->ACT', applyOperation('hill3x3_decode', 'POH', { hillKey: 'GYBNQKURP' }), 'ACT');
await eq('hill3x3 default key POH->ACT', applyOperation('hill3x3_decode', 'POH', {}), 'ACT'); // default key GYBNQKURP
await roundtrip('hill3x3 rt', 'hill3x3_encode', 'hill3x3_decode', 'HELLOWORLDXX', { hillKey: 'GYBNQKURP' });
// 2x2 still works for hill3x3 (NxN general)
await roundtrip('hillNxN 2x2 rt', 'hill3x3_encode', 'hill3x3_decode', 'HELP', { hillKey: 'HILL' });
// Known-plaintext solver recovers the key.
{
  const ct = await applyOperation('hill3x3_encode', 'PAYMOREXX', { hillKey: 'GYBNQKURP' });
  await truthy('hill known-plaintext recovers GYBNQKURP',
    (await applyOperation('hill_known_plaintext', 'PAYMOREXX', { hillCribCipher: ct, hillBlockSize: 3 })).includes('GYBNQKURP'));
}

// ---- Fractionated Morse / Morbit / Pollux (round-trips + defaults) ----
for (const [enc, dec, key] of [
  ['fractionated_morse_encode', 'fractionated_morse_decode', { morseKey: 'KEY' }],
  ['morbit_encode', 'morbit_decode', { morbitKey: '372168495' }],
  ['pollux_encode', 'pollux_decode', { polluxKey: '.-x.-x.-x.' }]
]) {
  await roundtrip(`${enc} rt`, enc, dec, 'HELLO WORLD', key);
  await roundtrip(`${enc} rt default`, enc, dec, 'ATTACK AT DAWN', {});
  await roundtrip(`${enc} rt sos`, enc, dec, 'SOS', key);
}

// ---- Keyboard layout convert (vector) ----
await eq('keyboard qwerty->dvorak hello', applyOperation('keyboard_shift', 'hello', { fromLayout: 'qwerty', toLayout: 'dvorak' }), 'd.nnr');
await roundtrip('keyboard rt lower', 'keyboard_shift', 'keyboard_shift', 'thequickbrownfox',
  { fromLayout: 'qwerty', toLayout: 'colemak' }, { fromLayout: 'colemak', toLayout: 'qwerty' });
await roundtrip('keyboard rt azerty', 'keyboard_shift', 'keyboard_shift', 'bonjourlemonde',
  { fromLayout: 'qwerty', toLayout: 'azerty' }, { fromLayout: 'azerty', toLayout: 'qwerty' });
await roundtrip('keyboard rowshift rt', 'keyboard_rowshift_encode', 'keyboard_rowshift_decode', 'SECRETMESSAGE', { rowShift: 2 });
await roundtrip('keyboard rowshift rt default', 'keyboard_rowshift_encode', 'keyboard_rowshift_decode', 'HELLOWORLD', {});

// ---- T9 multitap (vector) ----
await eq('t9 HELLO', applyOperation('t9_encode', 'HELLO', {}), '44 33 555 555 666');
await eq('t9 decode', applyOperation('t9_decode', '44 33 555 555 666', {}), 'HELLO');
await roundtrip('t9 rt', 't9_encode', 't9_decode', 'HELLO WORLD', {}, {}, 'HELLO WORLD');

// ---- Book cipher (round-trips incl. built-in Declaration key) ----
await roundtrip('book word rt (DoI default)', 'book_cipher_encode', 'book_cipher_decode', 'CAB', { bookIndexForm: 'word' });
await roundtrip('book line_word rt', 'book_cipher_encode', 'book_cipher_decode', 'HELLO', { bookIndexForm: 'line_word' });
await noThrow('book decode Beale-style numbers', 'book_cipher_decode', '115 73 24 807 37', { bookIndexForm: 'word' });

// ---- VIC (keygen verified lines + round-trip) ----
{
  const ks = await applyOperation('vic_keygen', '139195', { vicKeygroup: '72401', vicPhrase: 'TWASTHENIGHTBEFORECH', vicPersonal: 6 });
  for (const [label, val] of [
    ['A (keygroup):   72401', '72401'], ['B (date):       13919', null], ['C (A-B mod10):  69592', null],
    ['E1 (phrase1-10):8017942653', null], ['E2 (phrase11-20):6013589427', null], ['F1 (C+chain):   6959254417', null],
    ['G (E1+F1):      4966196060', null], ['H (G via E2):   3288628787', null], ['J (seq H):      3178429506', null],
    ['K: 5064805552', null], ['L: 5602850077', null], ['M: 1620350748', null], ['N: 7823857125', null],
    ['P: 5051328370', null], ['Q (width a=13): 0668005552551', null], ['R (width b=6): 758838', null]
  ]) {
    await truthy(`vic keygen line "${label}"`, ks.includes(label));
  }
}
await roundtrip('vic rt attack', 'vic_encode', 'vic_decode', 'ATTACKATDAWN', {});
await roundtrip('vic rt period', 'vic_encode', 'vic_decode', 'THEQUICKBROWNFOX.', {});
await roundtrip('vic rt custom key', 'vic_encode', 'vic_decode', 'MEETATMIDNIGHT',
  { vicKeygroup: '12345', vicDate: '070471', vicPhrase: 'ADVANCEDCRYPTOGRAPHY', vicPersonal: 4 });

// ---- Base-N custom / Base45 / Z85 (vectors + round-trips) ----
for (const [t, e] of [['AB', 'BB8'], ['Hello!!', '%69 VD92EX0'], ['base-45', 'UJCLQE7W581'], ['ietf!', 'QED8WEX0']]) {
  await eq(`base45 vector ${t}`, applyOperation('base45_encode', t, {}), e);
  await eq(`base45 decode ${t}`, applyOperation('base45_decode', e, {}), t);
}
await roundtrip('base45 rt unicode', 'base45_encode', 'base45_decode', 'café ☎ 日本語');
await roundtrip('z85 rt', 'z85_encode', 'z85_decode', 'HelloWorld');
await roundtrip('z85 rt unicode', 'z85_encode', 'z85_decode', 'Żółć ☎ test');
await eq('base_anything hex Hi', applyOperation('base_anything_encode', 'Hi', { baseRadix: 16 }), '4869');
for (const r of [2, 8, 16, 32, 58, 62, 64]) {
  await roundtrip(`base_anything rt r=${r}`, 'base_anything_encode', 'base_anything_decode', 'Test123!', { baseRadix: r });
}
await roundtrip('base_anything custom alphabet', 'base_anything_encode', 'base_anything_decode', 'secret',
  { baseAlphabet: 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789' });

// ---- Esolang decoders ----
const HW = '++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.';
await eq('brainfuck Hello World', applyOperation('brainfuck_decode', HW, {}), 'Hello World!\n');
await eq('brainfuck echo via stdin', applyOperation('brainfuck_decode', ',.,.,.', { bfInput: 'Hey' }), 'Hey');
{
  const b2o = { '>': 'Ook. Ook?', '<': 'Ook? Ook.', '+': 'Ook. Ook.', '-': 'Ook! Ook!', '.': 'Ook! Ook.', ',': 'Ook. Ook!', '[': 'Ook! Ook?', ']': 'Ook? Ook!' };
  const ook = HW.split('').map(c => b2o[c]).join(' ');
  await eq('ook Hello World', applyOperation('ook_decode', ook, {}), 'Hello World!\n');
}
// Brainfuck / Ook! encoders (round-trip + tiny known case)
await eq('brainfuck encode->decode A', applyOperation('brainfuck_decode', await applyOperation('brainfuck_encode', 'A', {}), {}), 'A');
await eq('brainfuck encode->decode Hi', applyOperation('brainfuck_decode', await applyOperation('brainfuck_encode', 'Hi', {}), {}), 'Hi');
for (const t of ['A', 'Hi', 'Hello World!\n', '', 'line1\nline2\nHIGHÿ\u0080end']) {
  await roundtrip('brainfuck rt', 'brainfuck_encode', 'brainfuck_decode', t);
  await roundtrip('ook rt', 'ook_encode', 'ook_decode', t);
}
// JSFuck safe value subset
await eq('jsfuck f', applyOperation('jsfuck_decode', '(![]+[])[+[]]', {}), 'f');
await eq('jsfuck false', applyOperation('jsfuck_decode', '![]+[]', {}), 'false');
await eq('jsfuck true', applyOperation('jsfuck_decode', '!![]+[]', {}), 'true');
await eq('jsfuck undefined', applyOperation('jsfuck_decode', '[][[]]+[]', {}), 'undefined');
await eq('jsfuck number 3', applyOperation('jsfuck_decode', '+!+[]+!+[]+!+[]', {}), '3');
await truthy('jsfuck call is refused with note',
  (await applyOperation('jsfuck_decode', '[][(![]+[])]((![]+[]))', {})).includes('does NOT evaluate'));
await truthy('aaencode detected', (await applyOperation('aaencode_decode', 'ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻ (ﾟДﾟ)', {})).includes('aaencode detected'));
await truthy('jjencode detected', (await applyOperation('jjencode_decode', '$=~[];$={___:++$}', {})).includes('jjencode detected'));

// ---- Edge cases: empty / unicode must not throw ----
const edge = [
  'chaocipher_encode', 'chaocipher_decode', 'hill3x3_encode', 'hill3x3_decode',
  'fractionated_morse_encode', 'fractionated_morse_decode', 'morbit_encode', 'morbit_decode',
  'pollux_encode', 'pollux_decode', 'keyboard_shift', 'keyboard_rowshift_encode',
  't9_encode', 't9_decode', 'book_cipher_decode', 'base45_encode', 'z85_encode',
  'base_anything_encode', 'brainfuck_decode', 'vic_encode'
];
for (const id of edge) {
  await noThrow(`${id} empty`, id, '');
  await noThrow(`${id} unicode`, id, 'café ☎ 日本語 Żółć');
}

console.log('');
console.log(`PASS ${pass} / FAIL ${fail}`);
if (failures.length) { console.log('\nFailures:'); for (const f of failures) console.log('  - ' + f); }

await server.close();
process.exit(fail === 0 ? 0 : 1);
