// Ops that used to fail silently (empty output, hidden defaults, ignored 0).
// Runs through applyOperation / runRecipe like the UI.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import fs from 'fs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = globalThis.window || { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false }, logLevel: 'error' });
const L = await server.ssrLoadModule('./src/lib/index.js');
const { xorBruteForce } = await server.ssrLoadModule('./src/lib/arithmetic/bitOperations.js');
const { xmlBeautify } = await server.ssrLoadModule('./src/lib/dataformat.js');

let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => {
  if (cond) pass++; else { fail++; console.log(`FAIL ${name}${detail ? ' - ' + detail : ''}`); }
};
const run = async (id, input, params = {}) => {
  try { return { out: await L.applyOperation(id, input, params) }; } catch (e) { return { err: String(e.details || e.message) }; }
};
const throws = async (name, id, input, params, re) => {
  const r = await run(id, input, params);
  ok(name, r.err !== undefined && re.test(r.err), r.err ?? `returned ${JSON.stringify(r.out).slice(0, 80)}`);
};
const equals = async (name, id, input, params, want) => {
  const r = await run(id, input, params);
  ok(name, r.out === want, r.err ?? JSON.stringify(r.out).slice(0, 120));
};

// 1. CBOR / Morse: errors instead of ''
await throws('cbor "zz" throws', 'cbor_decode', 'zz', {}, /not a hex digit/);
await throws('cbor odd hex throws', 'cbor_decode', '616', {}, /odd number/);
await throws('cbor non-text item throws', 'cbor_decode', '01', {}, /major type 0/);
await throws('cbor truncated throws', 'cbor_decode', '6361', {}, /truncated/);
await equals('cbor text decodes', 'cbor_decode', '6161', {}, 'a');
await equals('cbor 1-byte length', 'cbor_decode', L.operations.length ? await L.applyOperation('cbor_encode', 'x'.repeat(30)) : '', {}, 'x'.repeat(30));
await throws('morse "abc" throws naming chars', 'morse_decode', 'abc', {}, /not Morse: "a" "b" "c"/);
await equals('morse valid unchanged', 'morse_decode', '.... . .-.. .-.. --- / .-- --- .-. .-.. -..', {}, 'HELLO WORLD');
{
  const r = await run('morse_decode', '.... .. x');
  ok('morse partial reports ignored char', r.out && r.out.startsWith('HI\n') && /ignored at position\(s\) 9: "x"/.test(r.out), r.err || r.out);
}

// 2. Base64: ignored chars reported, valid input byte-identical
{
  const r = await run('base64_decode', 'ab$cd');
  ok('base64 reports "$"', r.out && /ignored at position\(s\) 3: "\$"/.test(r.out), r.err || r.out);
}
await equals('base64 valid', 'base64_decode', 'aGVsbG8=', {}, 'hello');
await equals('base64 newline not reported', 'base64_decode', 'aGVs\nbG8=', {}, 'hello');
{
  const r = await L.runRecipe('Li4uIC0uLS0gLS4gLSAvIC4uLi0gLi4tLiAvIC4uLSAuLS4gLiAuLS4=', [{ id: 'base64_decode' }, { id: 'morse_decode' }, { id: 'rot13' }]);
  ok('guide recipe base64 -> morse -> rot13', r.ok && L.valueToLegacyString ? true : r.ok, JSON.stringify(r.error));
  const v = typeof r.value === 'string' ? r.value : (r.value && r.value.text) || '';
  ok('guide recipe gives FLAG IS HERE', v === 'FLAG IS HERE', JSON.stringify(r.value).slice(0, 80));
  const r2 = await L.runRecipe('aGVsbG8=\nd29ybGQ=', [{ kind: 'loop', mode: 'forEach', steps: [{ id: 'base64_decode' }] }]);
  const v2 = typeof r2.value === 'string' ? r2.value : (r2.value && r2.value.text) || '';
  ok('guide recipe forEach base64_decode', v2 === 'hello\nworld', JSON.stringify(r2.value).slice(0, 80));
}

// 3. XML beautify: mismatch reported
await throws('xml mismatch', 'xml_beautify', '<a><b></a>', {}, /mismatched tag: <\/a> at offset 6 closes <b>/);
await throws('xml unclosed', 'xml_beautify', '<a><b>', {}, /unclosed tag <b>/);
await throws('xml stray close', 'xml_beautify', '</a>', {}, /unexpected closing tag/);
ok('xml pretty', xmlBeautify('<r><a>x</a><b/><c><d>1</d></c></r>') === '<r>\n  <a>x</a>\n  <b/>\n  <c>\n    <d>1</d>\n  </c>\n</r>');
ok('html void tags accepted', !!xmlBeautify('<p>a<br>b<img src=x></p>'));

// 4. XOR brute force: bounded, never empty
{
  const exe = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/ui2/data/sample.exe';
  const bytes = fs.existsSync(exe) ? new Uint8Array(fs.readFileSync(exe)) : Uint8Array.from({ length: 17408 }, (_, i) => (i * 7919) & 255);
  let t = Date.now();
  const out = xorBruteForce(bytes, 8, 'text', 0.8);
  const ms = Date.now() - t;
  ok('xor brute 17 KB under 2 s', ms < 2000, `${ms} ms`);
  ok('xor brute shows what was tried', /^Tried 256 single-byte keys \+ best key per position for lengths 2-8 on \d+ bytes/.test(out), out.slice(0, 120));
  ok('xor brute not empty', out.split('\n').length >= 2);
  t = Date.now();
  const r = await run('xor_brute_force', { kind: 'bytes', bytes, mime: 'application/octet-stream' });
  ok('xor brute via applyOperation on bytes', (r.out && r.out.startsWith('Tried')) && Date.now() - t < 2000, r.err || String(r.out).slice(0, 80));
  const msg = 'Attack at dawn! The quick brown fox jumps over the lazy dog.';
  const enc = Uint8Array.from([...msg].map((c, i) => c.charCodeAt(0) ^ [0x13, 0x37, 0x42][i % 3]));
  ok('xor brute finds 3-byte key', xorBruteForce(enc, 4).split('\n')[1] === `Key: 133742 (printable 1.00) -> ${msg}`);
  const none = xorBruteForce(Uint8Array.from({ length: 4096 }, (_, i) => (i * 131 + (i >> 3)) & 255), 4, 'text', 1);
  ok('xor brute nothing plausible message', /\nNo plausible key: best printable ratio/.test(none), none.slice(0, 160));
}

// 5. Explicit 0 reaches the op; empty keeps the default
await equals('repeat count 0', 'repeat_string', 'ab', { count: 0 }, '');
// schema rule: an explicit empty required number is an error naming the field; absent -> default
await throws('repeat count empty -> required error', 'repeat_string', 'ab', { count: '' }, /"Times" is empty/);
await equals('repeat count absent -> 2', 'repeat_string', 'ab', {}, 'abab');
await equals('line numbers start 0', 'add_line_numbers', 'a\nb', { start: 0 }, '0: a\n1: b');
await equals('line numbers default 1', 'add_line_numbers', 'a\nb', {}, '1: a\n2: b');
await equals('truncate length 0', 'truncate_string', 'abcdef', { length: 0, suffix: '' }, '');
await throws('truncate length empty -> required error', 'truncate_string', 'abcdef', { length: '' }, /"Max length" is empty/);

// 6. Empty key for Bitwise XOR / ADD
await throws('bitwise_xor empty key', 'bitwise_xor', 'abc', { key: '' }, /is empty - enter a (key|value)/);
await equals('bitwise_xor 00 still works', 'bitwise_xor', 'abc', { key: '00' }, '616263');
await throws('ADD whitespace key', 'add_bitwise', 'abc', { key: ' ', format: 'binary' }, /is empty - enter a (key|value)/);
await equals('ADD key 01', 'add_bitwise', '616263', { key: '01', format: 'hex' }, '626364');

// 7. Playfair / Four-square: no hidden key
await throws('playfair empty key', 'playfair_encode', 'hello', { keyStr: '' }, /Key"? is empty - enter a (keyword|value)/);
// absent key -> the visible schema default (MONARCHY), never a hidden one
const pfA = await run('playfair_decode', 'hello', {}); const pfB = await run('playfair_decode', 'hello', { keyStr: 'MONARCHY' });
ok('playfair missing key = visible default MONARCHY', pfA.out !== undefined && pfA.out === pfB.out, pfA.err);
const fsA = await run('foursquare_encode', 'hello', { keyStr1: 'EXAMPLE' }); const fsB = await run('foursquare_encode', 'hello', { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' });
ok('foursquare missing key 2 = visible default KEYWORD', fsA.out !== undefined && fsA.out === fsB.out, fsA.err);
await throws('foursquare empty key 1', 'foursquare_decode', 'hello', { keyStr1: '', keyStr2: 'KEYWORD' }, /Key 1"? is empty/);
await equals('playfair with key', 'playfair_encode', 'INSTRUMENTS', { keyStr: 'MONARCHY' }, 'GATLMZCLRQXA');

console.log(`opSilentFailures: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
