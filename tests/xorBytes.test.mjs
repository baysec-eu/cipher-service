// XOR Brute Force ranking (case flip, file signatures), XOR Key Search
// (short repeating keys, known-plaintext crib), Bytes: Slice / Concatenate
// (bytes in, bytes out, through the recipe pipeline) and search terms.
// Run from the cipher-service root: node tests/xorBytes.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { readFileSync, existsSync } from 'fs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${detail ? '  -> ' + String(detail).slice(0, 400) : ''}`); }
}
const xorWith = (buf, key) => Uint8Array.from(buf, (b, i) => b ^ key[i % key.length]);
const firstKey = (out) => (/^Key: ([0-9a-f]+) /m.exec(String(out).split('\n')[1] || '') || [])[1];

try {
  const lib = await server.ssrLoadModule('./src/lib/index.js');
  const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
  const { xorBruteForce } = await server.ssrLoadModule('./src/lib/arithmetic/bitOperations.js');
  const { applyOperation, runRecipe, operations } = lib;

  // ---------------------------------------------------------- XOR brute force
  const DATA = '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/analyst/data';
  if (existsSync(`${DATA}/mz_xor.bin`)) {
    const out = xorBruteForce(new Uint8Array(readFileSync(`${DATA}/mz_xor.bin`)), 4);
    ok('analyst mz_xor.bin: key 37 first', firstKey(out) === '37', out.split('\n').slice(1, 3).join(' | '));
  }
  // Real DOS header + stub (e_lfanew 0x80, "PE\0\0" there).
  const stub = Buffer.from('4d5a90000300000004000000ffff0000b8000000000000004000000000000000000000000000000000000000000000000000000000000000000000008000000'
    + '00e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f64652e0d0d0a2400000000000000'
    + '504500004c010300', 'hex');
  ok('fixture: PE header at e_lfanew', stub.readUInt32LE(0x3c) === 0x80 && stub.toString('latin1', 0x80, 0x84) === 'PE\0\0');
  for (const k of [0x37, 0x5a, 0x17, 0x7a]) {
    const out = xorBruteForce(xorWith(stub, [k]), 4);
    ok(`MZ stub ^ 0x${k.toString(16)}: true key first`, firstKey(out) === k.toString(16), out.split('\n').slice(1, 3).join(' | '));
    ok(`MZ stub ^ 0x${k.toString(16)}: flagged as file signature`, /file signature\) -> MZ/.test(out.split('\n')[1]));
  }
  // The 0x20 partner (case flip) must not lead.
  {
    const out = xorBruteForce(xorWith(stub, [0x37]), 4);
    ok('MZ stub ^ 0x37: case-flipped 0x17 is not first', firstKey(out) !== '17');
  }
  // PK / PDF headers with mostly text after them.
  for (const [label, plain] of [['PK', Buffer.concat([Buffer.from('PK\x03\x04\x14\x00\x00\x00\x08\x00', 'latin1'), Buffer.from('word/document.xml the content of the archive is here')])],
    ['PDF', Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n', 'latin1')]]) {
    const out = xorBruteForce(xorWith(plain, [0x41]), 1, 'text', 0);
    ok(`${label} header ^ 0x41: key 41 first`, firstKey(out) === '41', out.split('\n')[1]);
  }
  // English sentence under every printable single-byte key.
  {
    const msg = Buffer.from('The quick brown fox jumps over the lazy dog. Please send the report to http://example.org by Friday.');
    const bad = [];
    for (let k = 0x20; k < 0x80; k++) {
      const out = xorBruteForce(xorWith(msg, [k]), 4);
      if (firstKey(out) !== k.toString(16).padStart(2, '0')) bad.push(`${k.toString(16)}->${firstKey(out)}`);
    }
    ok('English sentence ^ 0x20..0x7f: true key first for all 96 keys', bad.length === 0, bad.join(', '));
  }
  {
    const big = Uint8Array.from({ length: 17408 }, (_, i) => (i * 7919) & 255);
    const t = Date.now();
    xorBruteForce(big, 8);
    ok('xor brute 17 KB, 8-byte keys under 2 s', Date.now() - t < 2000, `${Date.now() - t} ms`);
  }

  // ----------------------------------------------------------- XOR key search
  const cfg = Buffer.from('{"c2":"http://c2.example.invalid/gate","sleep":60,"id":"QA-INERT"}');
  ok('fixture: config is 66 bytes', cfg.length === 66);
  const ct3 = Buffer.from(xorWith(cfg, Buffer.from('Qk7'))).toString('hex');
  const repeatingFirst = (out) => (/--- Repeating keys[^\n]*\n\nkeylen=\d+[^\n]*\n {2}key \(hex\) {2}: ([0-9a-f]+)/.exec(out) || [])[1];
  {
    const out = await applyOperation('xor_keysearch', ct3, { xorFormat: 'hex', xorMaxKeyLen: 8 });
    ok('keysearch 66 bytes, 3-byte key (max 8): 516b37 first', repeatingFirst(out) === '516b37', out.slice(0, 900));
    ok('keysearch 66 bytes: plaintext recovered', out.includes(cfg.toString()));
    const out40 = await applyOperation('xor_keysearch', ct3, {});
    ok('keysearch 66 bytes, defaults (max 40): 516b37 first', repeatingFirst(out40) === '516b37', out40.slice(0, 900));
  }
  if (existsSync(`${DATA}/cfg_xor3.hex`)) {
    const out = await applyOperation('xor_keysearch', readFileSync(`${DATA}/cfg_xor3.hex`, 'utf8').trim(), { xorFormat: 'hex', xorMaxKeyLen: 8 });
    ok('analyst cfg_xor3.hex: Qk7 found', /Qk7|516b37/i.test(out) && repeatingFirst(out) === '516b37', out.slice(0, 600));
  }
  {
    const crib = await applyOperation('xor_keysearch', ct3, { xorFormat: 'hex', xorCrib: 'http://' });
    const first = /keylen=(\d+) at offset (\d+)[^\n]*\n {2}key \(hex\) {2}: ([0-9a-f]+)/.exec(crib) || [];
    ok('crib "http://" every offset: key 516b37 at offset 7 first', first[3] === '516b37' && first[2] === '7', crib.slice(0, 600));
    ok('crib: plaintext shown', crib.includes(cfg.toString()));
    const hexCrib = await applyOperation('xor_keysearch', ct3, { xorFormat: 'hex', xorCrib: '7b22633222', xorCribFormat: 'hex', xorCribOffset: '0' });
    ok('crib hex {"c2" at offset 0: key 516b37', /key \(hex\) {2}: 516b37/.test(hexCrib) && /2 crib bytes confirm/.test(hexCrib), hexCrib.slice(0, 500));
    const none = await applyOperation('xor_keysearch', ct3, { xorFormat: 'hex', xorCrib: 'zzzzzzzzzz', xorCribOffset: '3' });
    ok('crib that does not fit: says no consistent key', /No key of length 1-\d+ is consistent/.test(none), none);
    let threw = '';
    try { await applyOperation('xor_keysearch', ct3, { xorFormat: 'hex', xorCrib: 'http', xorCribOffset: '70' }); } catch (e) { threw = e.message; }
    ok('crib offset past the end is an error', /past the end/.test(threw), threw);
  }
  {
    // Existing behaviour: Cryptopals ch.3 single byte, ICE repeating key.
    const ch3 = await applyOperation('xor_keysearch', '1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736', { xorFormat: 'hex' });
    ok('keysearch: Cryptopals ch.3 still recovered', ch3.includes("Cooking MC's like a pound of bacon"));
    const plain = Buffer.from('Now that the party is jumping with the bass kicked in and the Vegas girls are screaming');
    const ice = await applyOperation('xor_keysearch', Buffer.from(xorWith(plain, Buffer.from('ICE'))).toString('hex'), {});
    ok('keysearch: ICE first', repeatingFirst(ice) === '494345', ice.slice(0, 600));
  }
  {
    // Guide sample: key "k3y" over 98 bytes. A near-repetition keylen=27 used to
    // print a higher score than the correct keylen=3.
    const ct = '2d5f180c131f0441591f5b1c4b470b0a5a17025d1e4b5f180909591f5b1c4b5e1c0e47100554591b5c100547590240591f5b1c4b5d161947114b56171f411805501c4b520d4b5d16045d574b710b025d1e4b47110e131b07461c4b551607571c191d';
    const out = await applyOperation('xor_keysearch', ct, { xorFormat: 'hex' });
    ok('keysearch guide sample: k3y first', repeatingFirst(out) === '6b3379', out.slice(0, 900));
    ok('keysearch guide sample: plaintext recovered', out.includes('Flag for the training lab: the meeting point is the north entrance at noon. Bring the blue folder.'));
    const rep = out.slice(out.indexOf('--- Repeating keys'));
    const scores = [...rep.matchAll(/^keylen=\d+[^\n]*?score=(-?[\d.]+)/gm)].map((m) => Number(m[1]));
    ok('keysearch guide sample: first candidate has the highest shown score', scores.length > 1 && scores.every((s) => s <= scores[0]), scores.join(', '));
    ok('keysearch guide sample: no keylen=27 candidate (collapsed into k3y)', !/^keylen=27\b/m.test(rep) && /also found as keylen [^\n]*\b27\b/.test(rep), rep.slice(0, 600));
    const hexKeys = [...rep.matchAll(/key \(hex\) {2}: ([0-9a-f]+)/g)].map((m) => m[1]);
    ok('keysearch guide sample: each key reported once', new Set(hexKeys).size === hexKeys.length, hexKeys.join(' '));
  }

  // ------------------------------------------------------ Bytes slice / concat
  const all = Uint8Array.from({ length: 256 }, (_, i) => i);
  const bv = P.makeBytesValue(all, { mime: 'application/octet-stream', name: 'all.bin' });
  const run = async (input, steps) => {
    const r = await runRecipe(input, steps);
    if (!r.ok) return { err: r.error.message };
    return { bytes: P.isBytesValue(r.value) ? r.value.bytes : null, value: r.value };
  };
  const hex = (b) => (b ? Buffer.from(b).toString('hex') : 'not bytes');
  {
    const r = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: 0x80, sliceLength: '4' } }]);
    ok('slice bytes value 0x80 len 4 -> 80818283 (bytes)', hex(r.bytes) === '80818283', r.err || hex(r.bytes));
    const neg = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: -3 } }]);
    ok('slice negative offset -3 -> fdfeff', hex(neg.bytes) === 'fdfeff', neg.err || hex(neg.bytes));
    const mid = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: 250, sliceLength: '100' } }]);
    ok('slice length past the end is clamped', hex(mid.bytes) === 'fafbfcfdfeff', mid.err || hex(mid.bytes));
    const txt = await run('zażółć', [{ id: 'bytes_slice', params: { sliceOffset: 2, sliceLength: '2' } }]);
    ok('slice text: UTF-8 bytes (ż = c5bc)', hex(txt.bytes) === 'c5bc', txt.err || hex(txt.bytes));
    const past = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: 300 } }]);
    ok('slice offset past the end is an error', /past the end/.test(past.err || ''), past.err);
    const badLen = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: 0, sliceLength: 'abc' } }]);
    ok('slice bad length is an error naming it', /Length must be a whole number/.test(badLen.err || ''), badLen.err);
    const whole = await run(bv, [{ id: 'bytes_slice', params: {} }]);
    ok('slice defaults: whole input unchanged', hex(whole.bytes) === hex(all), whole.err);
  }
  {
    const app = await run(bv, [{ id: 'bytes_slice', params: { sliceOffset: 0, sliceLength: '2' } }, { id: 'bytes_concat', params: { concatValue: 'ff00', concatFormat: 'hex' } }]);
    ok('concat append hex after slice -> 0001ff00', hex(app.bytes) === '0001ff00', app.err || hex(app.bytes));
    const pre = await run(P.makeBytesValue(Uint8Array.from([0xde, 0xad])), [{ id: 'bytes_concat', params: { concatValue: 'TVo=', concatFormat: 'base64', concatPosition: 'prepend' } }]);
    ok('concat prepend base64 "MZ" -> 4d5adead', hex(pre.bytes) === '4d5adead', pre.err || hex(pre.bytes));
    const file = await run('ab', [{ id: 'bytes_concat', params: { concatValue: 'data:application/octet-stream;base64,AP8=', concatFormat: 'file' } }]);
    ok('concat file (data URL) -> 616200ff', hex(file.bytes) === '616200ff', file.err || hex(file.bytes));
    const t = await run(bv, [{ id: 'bytes_concat', params: { concatValue: 'ż' } }]);
    ok('concat text default: UTF-8 appended, all 256 input bytes kept', hex(t.bytes) === hex(all) + 'c5bc', t.err || hex(t.bytes).slice(-10));
    const bad = await run('a', [{ id: 'bytes_concat', params: { concatValue: 'zz', concatFormat: 'hex' } }]);
    ok('concat bad hex names the Value field', /Value \(read as hex\)/.test(bad.err || ''), bad.err);
    const rt = await run(bv, [{ id: 'bytes_concat', params: { concatValue: 'abc' } }, { id: 'bytes_slice', params: { sliceOffset: 0, sliceLength: '256' } }]);
    ok('concat then slice back: exact 256 bytes', hex(rt.bytes) === hex(all), rt.err);
  }

  // ----------------------------------------------------------------- search
  const { buildSearchIndex, searchOperations } = await server.ssrLoadModule('./src/lib/opSearch.js');
  const index = buildSearchIndex(operations);
  const top = (q, n = 3) => searchOperations(index, q).slice(0, n).map((o) => o.id);
  const ids = new Set(operations.map((o) => o.id));
  const QUERIES = [
    ['gcm', 'aes_encrypt'], ['aes-gcm', 'aes_encrypt'], ['aes-gcm', 'aes_decrypt'], ['p12', 'pkcs12_inspect'], ['pkcs12', 'pkcs12_inspect'],
    ['pkcs8', 'private_key_inspect'], ['chrome time', 'util_timestamp_convert'], ['webkit', 'util_timestamp_convert'],
    ['sha256 file', 'sha256'], ['hash file', 'sha256'], ['verify password', 'verify_password_hash'],
    ['slice', 'bytes_slice'], ['split bytes', 'bytes_slice'], ['cut', 'bytes_slice'], ['substring bytes', 'bytes_slice'],
    ['concat', 'bytes_concat'], ['klucz publiczny', 'extract_public_key'], ['znacznik czasu', 'util_timestamp_convert'],
    ['haslo', 'verify_password_hash'], ['hasło', 'verify_password_hash'], ['podpis', 'ed25519_sign'], ['utf16', 'utf16_decode'],
  ];
  for (const [q, want] of QUERIES) {
    if (!ids.has(want)) { ok(`search "${q}": op ${want} exists`, false); continue; }
    ok(`search "${q}" top 3 has ${want}`, top(q).includes(want), top(q).join(','));
  }
  ok('search "verify signature" leads with verify_signature', top('verify signature', 1)[0] === 'verify_signature', top('verify signature').join(','));
  ok('search "utf16" leads with the bytes-capable decoder', top('utf16', 1)[0] === 'utf16_decode' && P.classifyOperation(operations.find((o) => o.id === 'utf16_decode')).repr === 'impl');
} finally {
  await server.close();
}
console.log(`\nxorBytes.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
