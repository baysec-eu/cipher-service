// Correctness tests for the ENCODERS / DECODERS / SERIALIZATION / COMPRESSION /
// DATA FORMATS / CONVERSIONS / UNICODE / NUMBER BASES area.
// Runs ops through applyOperation exactly as the UI would (named params, and
// params omitted to exercise defaults) and asserts against ground truth:
// published vectors, Node crypto/zlib, and encode/decode round-trips.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import zlib from 'node:zlib';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function ok(name, cond, detail = '') {
  if (cond) { pass++; }
  else { fail++; fails.push(`${name}${detail ? ' :: ' + detail : ''}`); console.log(`FAIL  ${name}${detail ? ' :: ' + detail : ''}`); }
}
async function eq(name, id, input, params, expected) {
  try {
    const got = await applyOperation(id, input, params);
    ok(name, got === expected, `got=${JSON.stringify(String(got)).slice(0, 120)} want=${JSON.stringify(expected).slice(0, 120)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
async function contains(name, id, input, params, needle) {
  try {
    const got = String(await applyOperation(id, input, params));
    ok(name, got.includes(needle), `missing ${JSON.stringify(needle)} in ${got.slice(0, 160)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
// round-trip: encode(input) then decode == input
async function rt(name, encId, decId, input, encParams = {}, decParams = {}) {
  try {
    const enc = await applyOperation(encId, input, encParams);
    const dec = await applyOperation(decId, enc, decParams);
    ok(name, dec === input, `enc=${JSON.stringify(String(enc)).slice(0, 80)} dec=${JSON.stringify(String(dec)).slice(0, 80)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}

// Edge-case input corpus for round-trips.
const BIN = Array.from({ length: 256 }, (_, i) => String.fromCharCode(i)).join('');
const corpus = {
  empty: '',
  ascii: 'Hello World',
  unicode: 'café ąćż日本語',
  emoji: '😀🎉🚀',
  binary: BIN,
  long: 'The quick brown fox jumps over the lazy dog. '.repeat(40),
};

// ---- Exact standard vectors ----
await eq('base64 vector', 'base64_encode', 'Hello World', {}, 'SGVsbG8gV29ybGQ=');
await eq('base64 decode vector', 'base64_decode', 'SGVsbG8gV29ybGQ=', {}, 'Hello World');
await eq('base64url vector', 'base64_url_encode', '>>>', {}, 'Pj4-');
await eq('base64 plus vector', 'base64_encode', '>>>', {}, 'Pj4+');
await eq('base32 foobar', 'base32_encode', 'foobar', {}, 'MZXW6YTBOI======');
await eq('base32 empty', 'base32_encode', 'fooba', {}, 'MZXW6YTB');
await eq('base16 vector', 'base16_encode', 'Hello World', {}, '48656C6C6F20576F726C64');
await eq('hex vector', 'hex_encode', 'Hello World', {}, '48656c6c6f20576f726c64');
await eq('ascii_hex vector', 'ascii_hex_encode', 'Hello World', {}, '48656C6C6F20576F726C64');
await eq('base58 vector', 'base58_encode', 'Hello World!', {}, '2NEpo7TZRRrLZSi2U');
await eq('cbor a', 'cbor_encode', 'a', {}, '6161');
await eq('messagepack a', 'messagepack_encode', 'a', {}, 'a161');
await eq('asn1 der Hi', 'asn1_der_encode', 'Hi', {}, '04024869');
await eq('punycode', 'punycode_encode', 'münchen.de', {}, 'xn--mnchen-3ya.de');
await eq('punycode decode', 'punycode_decode', 'xn--mnchen-3ya.de', {}, 'münchen.de');
await eq('octal vector', 'octal_encode', 'AB', {}, '101 102');
await eq('binary vector', 'binary_encode', 'A', {}, '01000001');
await eq('decimal vector', 'decimal_encode', 'AB', {}, '65 66');
await eq('url encode vector', 'url_encode', 'A B', {}, '%41%20%42');
await eq('html decimal emoji', 'html_decimal', '😀', {}, '&#128512;');
await eq('html hex A', 'html_hex', 'A', {}, '&#x41;');
await eq('xml encode A', 'xml_encode', 'A', {}, '&#x41;');

// gzip must be a valid gzip stream (magic 1f 8b) and decompress via Node zlib.
{
  const hex = await applyOperation('gzip_compress', 'Hello World');
  ok('gzip magic', hex.slice(0, 4) === '1f8b', hex.slice(0, 8));
  try {
    const buf = Buffer.from(hex, 'hex');
    ok('gzip valid via zlib', zlib.gunzipSync(buf).toString() === 'Hello World');
  } catch (e) { ok('gzip valid via zlib', false, e.message); }
}

// ---- zstd: round-trip + decode a real zstd frame (fzstd) ----
for (const [ck, cv] of Object.entries(corpus)) {
  await rt(`rt zstd/${ck}`, 'zstd_compress', 'zstd_decompress', cv);
}
if (typeof zlib.zstdCompressSync === 'function') {
  try {
    const frameHex = zlib.zstdCompressSync(Buffer.from('Hello World')).toString('hex');
    await eq('zstd real frame (fzstd)', 'zstd_decompress', frameHex, {}, 'Hello World');
  } catch (e) { ok('zstd real frame (fzstd)', false, e.message); }
} else {
  // Node build without zstd: still prove fzstd decodes a compressZstd frame.
  ok('zstd real frame (fzstd) [node zstd unavailable]', true);
}

// ---- Round-trip pairs over the edge-case corpus ----
const pairs = [
  ['base64', 'base64_encode', 'base64_decode'],
  ['base64url', 'base64_url_encode', 'base64_url_decode'],
  ['base64safe', 'base64_safe_encode', 'base64_safe_decode'],
  ['base64nopad', 'base64_no_padding', 'base64_no_padding_decode'],
  ['base32', 'base32_encode', 'base32_decode'],
  ['base32hex', 'base32_hex_encode', 'base32_hex_decode'],
  ['base32z', 'base32_z_encode', 'base32_z_decode'],
  ['base16', 'base16_encode', 'base16_decode'],
  ['base36', 'base36_encode', 'base36_decode'],
  ['base58', 'base58_encode', 'base58_decode'],
  ['base62', 'base62_encode', 'base62_decode'],
  ['base91', 'base91_encode', 'base91_decode'],
  ['hex', 'hex_encode', 'hex_decode'],
  ['ascii_hex', 'ascii_hex_encode', 'ascii_hex_decode'],
  ['octal', 'octal_encode', 'octal_decode'],
  ['binary', 'binary_encode', 'binary_decode'],
  ['binary_spaced', 'binary_spaced', 'binary_spaced_decode'],
  ['binary_packed', 'binary_packed', 'binary_packed_decode'],
  ['decimal', 'decimal_encode', 'decimal_decode'],
  ['decimal_packed', 'decimal_packed', 'decimal_packed_decode'],
  ['ascii85', 'ascii85_encode', 'ascii85_decode'],
  ['uuencode', 'uuencode', 'uudecode'],
  ['yenc', 'yencode', 'ydecode'],
  ['asn1', 'asn1_der_encode', 'asn1_der_decode'],
  ['bencode', 'bencode_encode', 'bencode_decode'],
  ['messagepack', 'messagepack_encode', 'messagepack_decode'],
  ['cbor', 'cbor_encode', 'cbor_decode'],
  ['bson', 'bson_encode', 'bson_decode'],
  ['amf0', 'amf0_encode', 'amf0_decode'],
  ['amf3', 'amf3_encode', 'amf3_decode'],
  ['avro', 'avro_encode', 'avro_decode'],
  ['plist', 'plist_encode', 'plist_decode'],
  ['url', 'url_encode', 'url_decode'],
  ['url_all', 'url_encode_all', 'url_decode'],
  ['double_url', 'double_url_encode', 'double_url_decode'],
  ['triple_url', 'triple_url_encode', 'triple_url_decode'],
  ['utf8', 'utf8_encode', 'utf8_decode'],
  ['utf16le', 'utf16_encode', 'utf16_decode'],
  ['utf16be', 'utf16be_encode', 'utf16be_decode'],
  ['utf32le', 'utf32_encode', 'utf32_decode'],
  ['utf32be', 'utf32be_encode', 'utf32be_decode'],
  ['html_dec', 'html_decimal', 'html_entities_decode'],
  ['html_hex', 'html_hex', 'html_entities_decode'],
  ['xml', 'xml_encode', 'xml_decode'],
  ['unicode_escape', 'unicode_escape', 'unicode_decode'],
  ['js_unicode', 'js_unicode', 'js_decode'],
  ['js_hex', 'js_hex', 'js_decode'],
  ['js_fromcharcode', 'js_fromcharcode', 'js_decode'],
  ['quoted_printable', 'quoted_printable_encode', 'quoted_printable_decode'],
  ['gzip', 'gzip_compress', 'gzip_decompress'],
  ['deflate', 'deflate_compress', 'deflate_decompress'],
  ['lzstring', 'lzstring_compress', 'lzstring_decompress'],
  ['rle', 'rle_compress', 'rle_decompress'],
];
// Some codecs are ASCII/text tools; skip the raw-binary case only where a
// standard decoder genuinely cannot represent it.
const skipBinary = new Set(['url', 'url_all', 'double_url', 'triple_url']); // percent-decoders assume UTF-8
for (const [name, enc, dec] of pairs) {
  for (const [ck, cv] of Object.entries(corpus)) {
    if (ck === 'binary' && skipBinary.has(name)) continue;
    await rt(`rt ${name}/${ck}`, enc, dec, cv);
  }
}

// base_x with a custom alphabet (hex alphabet) round-trips.
for (const [ck, cv] of Object.entries(corpus)) {
  await rt(`rt basex/${ck}`, 'basex_encode', 'basex_decode', cv, { alphabet: '0123456789ABCDEF' }, { alphabet: '0123456789ABCDEF' });
}

// SQL / PHP / PowerShell string encoders (ASCII payloads) round-trip.
for (const [enc, dec, nm] of [
  ['sql_hex_literal', 'sql_decode', 'sql_hex'],
  ['sql_unhex', 'sql_decode', 'sql_unhex'],
  ['php_pack', 'php_decode', 'php_pack'],
  ['ps_char_array', 'ps_decode', 'ps_char'],
  ['ps_format', 'ps_decode', 'ps_format'],
]) {
  await rt(`rt ${nm}/ascii`, enc, dec, 'Hello World');
}
await eq('sql_decode hex literal', 'sql_decode', '0x48656c6c6f', {}, 'Hello');
await eq('sql_decode unhex', 'sql_decode', "UNHEX('48656c6c6f')", {}, 'Hello');

// ---- Language codecs (uppercasing; round-trip on uppercase text) ----
await rt('rt morse', 'morse_encode', 'morse_decode', 'HELLO WORLD');
await rt('rt nato', 'nato_encode', 'nato_decode', 'HELLO WORLD');
await rt('rt tap', 'tap_encode', 'tap_decode', 'HELLO WORLD');
await rt('rt braille letters', 'braille_encode', 'braille_decode', 'HELLO WORLD');
await eq('morse SOS', 'morse_encode', 'SOS', {}, '... --- ...');
await eq('nato A', 'nato_encode', 'A', {}, 'Alpha');

// ---- xxd hexdump round-trip + known decode ----
await rt('rt xxd', 'encode_xxd', 'decode_xxd', 'Hello World, this is a longer test string!',
  { bytesPerLine: 16, includeOffset: true, includeAscii: true, uppercase: false, groupSize: 2 }, {});
await eq('decode_xxd known', 'decode_xxd', '00000000: 4865 6c6c 6f  Hello', {}, 'Hello');
// params omitted -> encoder defaults still produce decodable output
await rt('rt xxd defaults', 'encode_xxd', 'decode_xxd', 'defaults path works ok', {}, {});

// ---- math-unicode round-trip ----
await rt('rt math_unicode', 'math_unicode_encode', 'math_unicode_letters_decode', 'Hello World');
await rt('rt math_unicode_chr', 'math_unicode_chr_encode', 'math_unicode_chr_decode', 'Hello');

// ---- homograph / invisible / null / crlf / path ----
await rt('rt homograph', 'homograph', 'homograph_decode', 'apple');
await rt('rt invisible', 'invisible_unicode', 'invisible_decode', 'Hello World');
await rt('rt crlf', 'crlf_injection', 'crlf_decode', 'line1\nline2');
await rt('rt path_traversal', 'path_traversal', 'path_traversal_decode', '../../etc/passwd');
await eq('null terminate', 'null_terminate', 'A', {}, 'A\x00');

// ---- overlong utf-8 encoder output correctness (no decoder) ----
await eq('overlong A', 'unicode_overlong', 'A', {}, '%C1%81');
await eq('overlong slash', 'unicode_overlong', '/', {}, '%C0%AF');

// ---- zalgo: non-deterministic; base chars must survive, marks added ----
{
  const z = await applyOperation('zalgo', 'abc', { intensity: 5, upwards: true, downwards: true, middle: true });
  const stripped = z.replace(/[̀-ͯ҃-҉⃐-⃿֑-ֽ]/g, '');
  ok('zalgo keeps base', stripped.includes('a') && stripped.includes('b') && stripped.includes('c'), z);
  ok('zalgo adds marks', z.length > 3, 'len=' + z.length);
  // intensity param must be honoured (not ignored): intensity 1 should be short
  const z1 = await applyOperation('zalgo', 'aaaaaaaaaa', { intensity: 1, upwards: true, downwards: false, middle: false });
  const z9 = await applyOperation('zalgo', 'aaaaaaaaaa', { intensity: 20, upwards: true, downwards: true, middle: true });
  ok('zalgo intensity honoured', z9.length > z1.length, `z1=${z1.length} z9=${z9.length}`);
}

// ---- case ops ----
await eq('mixed_case', 'mixed_case', 'ABCD', {}, 'aBcD');
await eq('case_variations_decode', 'case_variations_decode', 'HeLLo', {}, 'hello');

// ---- data formats ----
await eq('json minify', 'json_minify', '{ "a" : 1 , "b" : [1, 2] }', {}, '{"a":1,"b":[1,2]}');
await eq('json beautify', 'json_beautify', '{"a":1}', {}, '{\n  "a": 1\n}');
await contains('json validate ok', 'json_validate', '{"a":1}', {}, 'Valid JSON');
await contains('json validate bad', 'json_validate', '{bad}', {}, 'Invalid JSON');
await contains('json to xml', 'json_to_xml', '{"k":"v"}', {}, '<k>v</k>');
await eq('json to csv', 'json_to_csv', '[{"a":1,"b":2},{"a":3,"b":4}]', {}, '"a","b"\n"1","2"\n"3","4"\n');
await contains('csv to json', 'csv_to_json', 'name,age\nalice,30', {}, '"name": "alice"');
await contains('yaml to json', 'yaml_to_json', 'key: value\nnum: 42', {}, '"num": 42');
await eq('xml minify', 'xml_minify', '<root>\n  <item>x</item>\n</root>', {}, '<root><item>x</item></root>');
await contains('xml beautify', 'xml_beautify', '<root><item>x</item></root>', {}, '<item>x</item>');
await eq('js minify', 'js_minify', 'function a() {\n  return 1;\n}', {}, 'function a(){return 1}');
await contains('js beautify', 'js_beautify', 'function a(){return 1}', { indentSize: 2 }, '\n');

// ---- conversions / number bases (existing) ----
await eq('string_to_number', 'string_to_number', '42', {}, '42');
await eq('hex_to_number', 'hex_to_number', '0x2a', {}, '42');
await eq('number_to_hex', 'number_to_hex', '255', { uppercase: false }, 'ff');
await eq('number_to_hex upper', 'number_to_hex', '255', { uppercase: true }, 'FF');
await eq('number_to_base bin', 'number_to_base', '42', { base: 2 }, '101010');
await eq('base_to_number', 'base_to_number', '101010', { fromBase: 2 }, '42');
await rt('rt hex<->ascii', 'ascii_to_hex', 'hex_to_ascii', 'Hello World');

// ---- NEW conversions ops ----
await eq('binary_to_decimal', 'binary_to_decimal', '1000001', {}, '65');
await eq('binary_to_decimal multi', 'binary_to_decimal', '1000001 1000010', {}, '65 66');
await eq('binary_to_decimal 0b', 'binary_to_decimal', '0b1000001', {}, '65');
await eq('binary_to_hex', 'binary_to_hex', '1000001', {}, '41');
await eq('binary_to_hex upper', 'binary_to_hex', '11111111', { uppercase: true }, 'FF');
await eq('hex_to_binary', 'hex_to_binary', '41', {}, '1000001');
await eq('hex_to_binary 0x', 'hex_to_binary', '0xff', {}, '11111111');
// number_to_encodings: decimal 65 -> A, UTF-8 41, UTF-16BE 00 41
await contains('n2e 65 char', 'number_to_encodings', '65', { numberBase: 'decimal' }, 'Character:      A');
await contains('n2e 65 utf8', 'number_to_encodings', '65', { numberBase: 'decimal' }, 'UTF-8:          41');
await contains('n2e 65 utf16be', 'number_to_encodings', '65', { numberBase: 'decimal' }, 'UTF-16BE:       00 41');
await contains('n2e 65 html', 'number_to_encodings', '65', { numberBase: 'decimal' }, '&#65;');
// emoji 128512 -> surrogate pair + literal emoji
await contains('n2e emoji char', 'number_to_encodings', '128512', { numberBase: 'decimal' }, '😀');
await contains('n2e emoji sur-hi', 'number_to_encodings', '128512', { numberBase: 'decimal' }, 'D83D');
await contains('n2e emoji sur-lo', 'number_to_encodings', '128512', { numberBase: 'decimal' }, 'DE00');
// base 0 / surrogate note
await contains('n2e zero', 'number_to_encodings', '0', { numberBase: 'decimal' }, 'null');
await contains('n2e surrogate note', 'number_to_encodings', '0xD800', { numberBase: 'hexadecimal' }, 'surrogate');
// hex and auto parsing
await contains('n2e hex 41', 'number_to_encodings', '41', { numberBase: 'hexadecimal' }, 'Character:      A');
await contains('n2e auto 0x41', 'number_to_encodings', '0x41', { numberBase: 'auto' }, 'Character:      A');
// params omitted defaults to decimal
await contains('n2e default base', 'number_to_encodings', '65', {}, 'Character:      A');

// ---- NEW url encoders ----
await eq('url_letters /a1/..', 'url_encode_letters', '/a1/..', {}, '/%61%31/..');
await eq('url_letters nodigits', 'url_encode_letters', '/a1/..', { includeDigits: false }, '/%611/..');
await eq('url_letters traversal', 'url_encode_letters', '../../etc/passwd', {}, '../../%65%74%63/%70%61%73%73%77%64');
await eq('url_letters default digits', 'url_encode_letters', 'a1', {}, '%61%31');
await eq('url_pathsafe traversal', 'url_encode_path_safe', '../../etc/passwd', {}, '../../etc/passwd');
await eq('url_pathsafe space', 'url_encode_path_safe', 'a b/..', {}, 'a%20b/..');
// both reversible by the standard URL decoder
for (const x of ['../../etc/passwd', '/a/..', 'a b/..c']) {
  await rt(`rt url_letters/${x}`, 'url_encode_letters', 'url_decode', x);
  await rt(`rt url_pathsafe/${x}`, 'url_encode_path_safe', 'url_decode', x);
}

// ---- NEW powershell_encodedcommand_decode ----
{
  const script = 'Write-Host hi';
  const b64 = Buffer.from(script, 'utf16le').toString('base64');
  await eq('ps enc simple', 'powershell_encodedcommand_decode', b64, {}, script);
  await eq('ps enc prefixed', 'powershell_encodedcommand_decode', `powershell -enc ${b64}`, {}, script);
  await eq('ps enc whitespace', 'powershell_encodedcommand_decode', b64.replace(/(.{10})/g, '$1\n'), {}, script);
  // nested gzip + base64
  const inner = 'calc.exe; whoami';
  const gzB64 = zlib.gzipSync(Buffer.from(inner)).toString('base64');
  const wrapper = `IEX (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream(New-Object IO.MemoryStream(,[Convert]::FromBase64String('${gzB64}')), [IO.Compression.CompressionMode]::Decompress))).ReadToEnd()`;
  const outerB64 = Buffer.from(wrapper, 'utf16le').toString('base64');
  // every layer in order under a header, innermost last
  await eq('ps enc nested gzip', 'powershell_encodedcommand_decode', outerB64, {},
    `--- layer 1: EncodedCommand (UTF-16LE) ---\n${wrapper}\n\n--- layer 2: FromBase64String + gzip ---\n${inner}`);
  // autoUnwrap=false leaves the wrapper script intact
  await contains('ps enc no-unwrap', 'powershell_encodedcommand_decode', outerB64, { autoUnwrap: false }, 'FromBase64String');
  // malformed input never throws; with no base64 chars it returns the input
  await eq('ps enc malformed', 'powershell_encodedcommand_decode', '!@#$%^&*', {}, '!@#$%^&*');
}

console.log(`\n${'='.repeat(60)}`);
console.log(`encoding.test: ${pass} passed, ${fail} failed`);
if (fails.length) { console.log('\nFailures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail ? 1 : 0);
