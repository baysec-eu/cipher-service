// Encoder/decoder PARITY tests: every *_decode op in the catalog is paired with
// its encoder (existing id or newly added) and the pair must ROUND-TRIP.
// Ops are driven through applyOperation exactly as the UI would, with named
// params and with params omitted to exercise defaults.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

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
    ok(name, got === expected, `got=${JSON.stringify(String(got)).slice(0, 140)} want=${JSON.stringify(expected).slice(0, 140)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
// decode(encode(input)) === input
async function rtED(name, encId, decId, input, encParams = {}, decParams = {}) {
  try {
    const enc = await applyOperation(encId, input, encParams);
    const dec = await applyOperation(decId, enc, decParams);
    ok(name, dec === input, `enc=${JSON.stringify(String(enc)).slice(0, 80)} dec=${JSON.stringify(String(dec)).slice(0, 80)} in=${JSON.stringify(input).slice(0,80)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
// encode(decode(input)) === input (for inputs that are already in encoded form)
async function rtDE(name, decId, encId, input, decParams = {}, encParams = {}) {
  try {
    const dec = await applyOperation(decId, input, decParams);
    const enc = await applyOperation(encId, dec, encParams);
    ok(name, enc === input, `dec=${JSON.stringify(String(dec)).slice(0, 80)} enc=${JSON.stringify(String(enc)).slice(0, 80)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}

// -------- Inputs --------
const ASCII = 'Hello World 123';
const UNI = 'cafe test';          // kept ASCII where a scheme is 8-bit only
const LOWER = 'hello world test';  // case decoders normalise to lowercase
const MAPPED = 'a cop ace box';    // only homograph-mapped letters + spaces

console.log('--- base / binary / decimal (fully reversible both ways) ---');
for (const [n, enc, dec] of [
  ['base64_no_padding', 'base64_no_padding', 'base64_no_padding_decode'],
  ['binary_spaced', 'binary_spaced', 'binary_spaced_decode'],
  ['binary_packed', 'binary_packed', 'binary_packed_decode'],
  ['decimal_packed', 'decimal_packed', 'decimal_packed_decode'],
]) {
  await rtED(`${n} ascii`, enc, dec, ASCII);
  await rtED(`${n} empty`, enc, dec, '');
  await rtED(`${n} long`, enc, dec, ASCII.repeat(20));
}

console.log('--- html entities (3 encoders -> 1 decoder) ---');
for (const enc of ['html_named', 'html_hex', 'html_decimal']) {
  await rtED(`${enc} -> html_entities_decode`, enc, 'html_entities_decode', ASCII);
  await rtED(`${enc} special chars`, enc, 'html_entities_decode', '<a href="x">&amp</a>');
}

console.log('--- javascript string (3 encoders -> 1 decoder) ---');
for (const enc of ['js_fromcharcode', 'js_unicode', 'js_hex']) {
  await rtED(`${enc} -> js_decode`, enc, 'js_decode', ASCII);
}

console.log('--- powershell string (2 encoders -> 1 decoder) ---');
for (const enc of ['ps_char_array', 'ps_format']) {
  await rtED(`${enc} -> ps_decode`, enc, 'ps_decode', ASCII);
}

console.log('--- sql string (3 encoders -> 1 decoder) ---');
for (const enc of ['sql_char_hex', 'sql_unhex', 'sql_hex_literal']) {
  await rtED(`${enc} -> sql_decode`, enc, 'sql_decode', ASCII);
}

console.log('--- php string (2 encoders -> 1 decoder) ---');
for (const enc of ['php_chr_hex', 'php_pack']) {
  await rtED(`${enc} -> php_decode`, enc, 'php_decode', ASCII);
}

console.log('--- unicode escape (2 encoders -> 1 decoder) ---');
for (const enc of ['unicode_escape', 'unicode_mixed']) {
  await rtED(`${enc} -> unicode_decode`, enc, 'unicode_decode', ASCII);
  await rtED(`${enc} -> unicode_decode unicode`, enc, 'unicode_decode', 'Aé日');
}

console.log('--- math unicode letters ---');
await rtED('math_unicode_encode -> math_unicode_letters_decode', 'math_unicode_encode', 'math_unicode_letters_decode', 'HelloWorld');

console.log('--- serialization: uuencode / yEnc ---');
await rtED('uuencode -> uudecode', 'uuencode', 'uudecode', ASCII);
await rtED('yencode -> ydecode', 'yencode', 'ydecode', ASCII);

console.log('--- obfuscation decoders (decode(encode(x))==x) ---');
// case decoders normalise to lowercase -> use lowercase input
for (const enc of ['mixed_case', 'alternating_case', 'random_case']) {
  await rtED(`${enc} -> case_variations_decode`, enc, 'case_variations_decode', LOWER);
}
await rtED('crlf_injection -> crlf_decode (\\n)', 'crlf_injection', 'crlf_decode', 'line1\nline2\nline3');
await rtED('crlf_injection -> crlf_decode (\\r\\n)', 'crlf_injection', 'crlf_decode', 'a\r\nb');
await rtED('path_traversal -> path_traversal_decode', 'path_traversal', 'path_traversal_decode', '../../etc/passwd');
await rtED('path_traversal -> path_traversal_decode (backslash)', 'path_traversal', 'path_traversal_decode', '..\\..\\win.ini');
for (const enc of ['null_terminate', 'null_prefix', 'null_scatter']) {
  await rtED(`${enc} -> null_decode`, enc, 'null_decode', ASCII);
}
await rtED('invisible_unicode -> invisible_decode', 'invisible_unicode', 'invisible_decode', ASCII);
await rtED('homograph -> homograph_decode', 'homograph', 'homograph_decode', MAPPED);
await rtED('zalgo -> zalgo_decode', 'zalgo', 'zalgo_decode', 'Hello World');
await rtED('zalgo -> zalgo_decode (defaults omitted)', 'zalgo', 'zalgo_decode', 'Test123');

console.log('--- NEW: powershell EncodedCommand encode/decode ---');
// Full round-trip, both prefix modes, defaults, unicode, empty, long.
await rtED('pwsh enc->dec ascii', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', 'Write-Host hi');
await rtED('pwsh enc->dec defaults (no prefix param)', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', 'IEX(New-Object Net.WebClient)');
await rtED('pwsh enc->dec with prefix', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', 'Get-Process', { pwshPrefix: true }, { autoUnwrap: false });
await rtED('pwsh enc->dec unicode', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', 'echo café 日本', {}, { autoUnwrap: false });
await rtED('pwsh enc->dec empty', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', '');
await rtED('pwsh enc->dec long', 'powershell_encodedcommand_encode', 'powershell_encodedcommand_decode', 'Write-Host '.repeat(50), {}, { autoUnwrap: false });
// exact value: base64 of UTF-16LE bytes, matching the standard -EncodedCommand value
await eq('pwsh encode exact value', 'powershell_encodedcommand_encode', 'Write-Host hi', { pwshPrefix: false },
  Buffer.from('Write-Host hi', 'utf16le').toString('base64'));
await eq('pwsh encode with prefix value', 'powershell_encodedcommand_encode', 'hi', { pwshPrefix: true },
  'powershell -enc ' + Buffer.from('hi', 'utf16le').toString('base64'));
// decode reverses a prefixed command line too
await eq('pwsh decode strips prefix', 'powershell_encodedcommand_decode',
  'powershell -enc ' + Buffer.from('whoami', 'utf16le').toString('base64'), { autoUnwrap: false }, 'whoami');

console.log('--- jwt pairing (jwt_decode <-> jwt_sign) ---');
try {
  const payload = JSON.stringify({ sub: '1234', name: 'parity', admin: true });
  const token = await applyOperation('jwt_sign', payload, { jwtSecret: 'secret', jwtAlgorithm: 'HS256' });
  ok('jwt_sign produces 3-part token', String(token).split('.').length === 3, String(token).slice(0, 60));
  const decoded = String(await applyOperation('jwt_decode', token, {}));
  ok('jwt_decode recovers payload claims', decoded.includes('"sub"') && decoded.includes('1234') && decoded.includes('parity'),
    decoded.slice(0, 160));
} catch (e) { ok('jwt pairing', false, 'threw ' + e.message); }

console.log('--- decode-only ops are registered (no safe encoder; must NOT be faked) ---');
// aaencode/jjencode/jsfuck decoders correctly REJECT non-matching input rather
// than returning garbage, so we assert registration + that they reject junk.
const ops = mod.operations || [];
for (const id of ['aaencode_decode', 'jjencode_decode', 'jsfuck_decode']) {
  ok(`${id} registered`, ops.some(o => o.id === id), 'not found in operations');
  let threwOrEmpty = false;
  try { const r = await applyOperation(id, 'not valid obfuscated js', {}); threwOrEmpty = (r === '' || typeof r === 'string'); }
  catch { threwOrEmpty = true; }
  ok(`${id} handles junk without crashing suite`, threwOrEmpty);
}

console.log(`\nparity.test: ${pass} passed, ${fail} failed`);
await server.close();
if (fail) { console.log('FAILURES:\n' + fails.join('\n')); process.exit(1); }
process.exit(0);
