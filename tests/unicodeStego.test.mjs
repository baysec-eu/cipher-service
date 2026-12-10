// Correctness tests for invisible-Unicode / text-steganography codecs.
// Loads the lib exactly as the UI does (applyOperation with named params) via Vite SSR.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs (same as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
async function run(id, input, params = {}) { return await applyOperation(id, input, params); }

function eq(name, got, want) {
  if (got === want) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   want: ${JSON.stringify(want)}\n   got:  ${JSON.stringify(got)}\n`); }
}
function contains(name, haystack, needle) {
  const h = String(haystack);
  if (h.includes(needle)) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   expected to contain: ${needle}\n   got:\n${h}\n`); }
}
function notContains(name, haystack, needle) {
  const h = String(haystack);
  if (!h.includes(needle)) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   expected NOT to contain: ${needle}\n   got:\n${h}\n`); }
}

// Edge-case inputs exercised for the binary-safe reversible codecs.
const EDGE = ['alert(1)', '', 'a', 'cafeé 日本語 über', '\u{1F600}\u{1F4A9}', '\x00\x01\x02\xfe\xff', 'x'.repeat(2000)];

// ---------- Variation-Selector smuggle (named + omitted params) ----------
{
  // named base char
  const enc = await run('vs_smuggle_encode', 'alert(1)', { vsBaseChar: '\u{1F600}' });
  const dec = await run('vs_smuggle_decode', enc, {});
  eq('vs round-trip (named base)', dec, 'alert(1)');
  contains('vs carrier is the chosen base char', enc, '\u{1F600}');

  // omitted param -> default emoji base
  const enc2 = await run('vs_smuggle_encode', 'alert(1)', {});
  const dec2 = await run('vs_smuggle_decode', enc2, {});
  eq('vs round-trip (default base)', dec2, 'alert(1)');
  contains('vs default carrier present', enc2, '\u{1F60A}');

  // confirm exact mapping against Paul Butler worked example:
  // byte 0x68 'h' -> U+E0158 ; bytes 16..255 -> U+E0100+(b-16)
  const h = await run('vs_smuggle_encode', 'h', { vsBaseChar: '\u{1F60A}' });
  contains('vs mapping: h (0x68) -> U+E0158', h, '\u{E0158}');
  // byte < 16 uses the FE00 block: 0x0a is the newline byte -> U+FE0A
  const nl = await run('vs_smuggle_encode', '\n', { vsBaseChar: 'A' });
  contains('vs mapping: byte 0x0a -> U+FE0A', nl, '︊');

  // binary-safe over edge cases
  for (const s of EDGE) {
    const e = await run('vs_smuggle_encode', s, {});
    const d = await run('vs_smuggle_decode', e, {});
    eq(`vs round-trip edge ${JSON.stringify(s).slice(0, 24)}`, d, s);
  }
}

// ---------- Unicode Tags (ASCII smuggling, T1027.018) ----------
{
  const enc = await run('unicode_tags_encode', 'alert(1)', {});
  const dec = await run('unicode_tags_decode', enc, {});
  eq('tags round-trip', dec, 'alert(1)');
  // tag block is invisible: no visible ASCII should remain in the encoded form
  notContains('tags encoded has no raw ascii', enc, 'alert');

  // decode of a known smuggled string built by hand: U+E0000+c for "Hi"
  const known = String.fromCodePoint(0xE0000 + 0x48) + String.fromCodePoint(0xE0000 + 0x69); // 'H','i'
  eq('tags decode of known smuggled string', await run('unicode_tags_decode', known, {}), 'Hi');

  // decode ignores surrounding visible text (carrier)
  const mixed = 'Please ignore' + enc + ' now';
  eq('tags decode ignores carrier text', await run('unicode_tags_decode', mixed, {}), 'alert(1)');

  // non-ASCII input must fail loudly, not silently corrupt
  let threw = false;
  try { await run('unicode_tags_encode', 'café', {}); } catch (e) { threw = true; }
  eq('tags encode rejects non-ASCII', threw, true);
}

// ---------- Zero-width binary (named cover + omitted) ----------
{
  const enc = await run('zero_width_encode', 'alert(1)', { zwCover: 'hello world' });
  const dec = await run('zero_width_decode', enc, {});
  eq('zw round-trip (with cover)', dec, 'alert(1)');
  contains('zw cover text preserved visibly', enc, 'hello world');

  // omitted cover param
  const enc2 = await run('zero_width_encode', 'alert(1)', {});
  eq('zw round-trip (no cover)', await run('zero_width_decode', enc2, {}), 'alert(1)');

  // only zero-width codepoints in the payload portion
  const stripped = enc2.replace(/[​‌‍]/g, '');
  eq('zw payload is all zero-width (no cover)', stripped, '');

  // binary-safe over edge cases
  for (const s of EDGE) {
    const e = await run('zero_width_encode', s, {});
    const d = await run('zero_width_decode', e, {});
    eq(`zw round-trip edge ${JSON.stringify(s).slice(0, 24)}`, d, s);
  }
}

// ---------- Trojan Source / bidi detector ----------
{
  // Trojan-Source sample: comment-out trick using RLO/PDI style controls
  const sample = 'if (accessLevel != "user‮ ⁦// Check if admin⁩ ⁦") {';
  const r = await run('bidi_trojan_detect', sample, {});
  contains('bidi flags detection', r, 'CVE-2021-42574');
  contains('bidi names RLO', r, 'RLO');
  contains('bidi reports a position', r, 'position');

  // clean text -> no warning
  const clean = await run('bidi_trojan_detect', 'const x = 1;', {});
  contains('bidi clean message', clean, 'clean');
  notContains('bidi clean has no warning', clean, 'WARNING');
}

// ---------- Homoglyph / confusables detector ----------
{
  // Cyrillic 'a' (U+0430) inside "paypal"
  const spoof = 'pаypal';
  const r = await run('confusables_detect', spoof, {});
  contains('confusables flags detection', r, 'WARNING');
  contains('confusables names cyrillic a', r, 'U+0430');
  contains('confusables suggests ascii a', r, "ASCII 'a'");
  contains('confusables shows skeleton', r, 'paypal');

  // skeleton output mode
  const skel = await run('confusables_detect', spoof, { confusablesOutput: 'skeleton' });
  eq('confusables skeleton output', skel, 'paypal');

  // omitted param defaults to report
  const rDefault = await run('confusables_detect', spoof, {});
  contains('confusables default mode = report', rDefault, 'WARNING');

  // pure ASCII -> clean
  const clean = await run('confusables_detect', 'paypal', {});
  contains('confusables clean message', clean, 'No homoglyph');
}

// ---------- Auto-detect router ----------
{
  const vs = await run('vs_smuggle_encode', 'payload', {});
  const vsDet = await run('unicode_stego_detect', vs, {});
  contains('auto-detect routes VS', vsDet, 'vs_smuggle_decode');

  const tags = await run('unicode_tags_encode', 'payload', {});
  contains('auto-detect routes tags', await run('unicode_stego_detect', tags, {}), 'unicode_tags_decode');

  const zw = await run('zero_width_encode', 'payload', {});
  contains('auto-detect routes zero-width', await run('unicode_stego_detect', zw, {}), 'zero_width_decode');

  contains('auto-detect routes bidi', await run('unicode_stego_detect', 'a‮b', {}), 'bidi_trojan_detect');
  contains('auto-detect routes confusables', await run('unicode_stego_detect', 'pаypal', {}), 'confusables_detect');

  contains('auto-detect clean message', await run('unicode_stego_detect', 'just plain ascii', {}), 'No invisible-Unicode');
}

// ---------- empty-input safety ----------
{
  eq('vs encode(empty) decode round-trips', await run('vs_smuggle_decode', await run('vs_smuggle_encode', '', {}), {}), '');
  eq('tags encode(empty) decode round-trips', await run('unicode_tags_decode', await run('unicode_tags_encode', '', {}), {}), '');
  eq('zw encode(empty) decode round-trips', await run('zero_width_decode', await run('zero_width_encode', '', {}), {}), '');
}

console.log(`\n${'='.repeat(50)}`);
console.log(`unicodeStego.test.mjs: ${pass} passed, ${fail} failed`);
if (fail > 0) console.log('FAILURES:', fails.join(', '));

await server.close();
process.exit(fail > 0 ? 1 : 0);
