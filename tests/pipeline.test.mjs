// Recipe data path: typed values, input adapter, result normaliser, readable
// errors and the step engine (src/lib/pipeline/pipeline.js, plain Node), then
// an integration pass through the real catalogue (index.js via Vite SSR) that
// checks every bytes implementation against its operation and runs binary
// recipes end to end. Run: node tests/pipeline.test.mjs
import { createHash, webcrypto } from 'crypto';
import { gzipSync } from 'zlib';
import * as P from '../src/lib/pipeline/pipeline.js';

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(got)?.slice(0, 300)}`);
}
const u8 = (...a) => Uint8Array.from(a);
const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------------------
// 1. Values and conversions
// ---------------------------------------------------------------------------
const BIN = u8(0x00, 0xff, 0x10, 0xc3, 0x28, 0x9f);
const bv = P.makeBytesValue(BIN, { mime: 'application/octet-stream', name: 'x.bin' });
ok('isBytesValue(bytes value)', P.isBytesValue(bv));
ok('isBytesValue(string) false', !P.isBytesValue('abc'));
eq('bytesToHex', P.bytesToHex(BIN), '00ff10c3289f');
ok('hexToBytes round trip', sameBytes(P.hexToBytes('00ff10c3289f'), BIN));
eq('bytesToBase64', P.bytesToBase64(BIN), Buffer.from(BIN).toString('base64'));
ok('base64ToBytes round trip', sameBytes(P.base64ToBytes(Buffer.from(BIN).toString('base64')), BIN));
eq('utf8DecodeStrict(invalid) is null', P.utf8DecodeStrict(BIN), null);
eq('utf8DecodeStrict(valid)', P.utf8DecodeStrict(Buffer.from('zażółć')), 'zażółć');
const du = P.bytesToDataUrl(BIN, 'application/x-test');
eq('bytesToDataUrl', du, 'data:application/x-test;base64,AP8Qwyif');
ok('dataUrlToBytesValue', sameBytes(P.dataUrlToBytesValue(du).bytes, BIN) && P.dataUrlToBytesValue(du).mime === 'application/x-test');
eq('dataUrlToBytesValue(non data URL)', P.dataUrlToBytesValue('hello'), null);
eq('valueToLegacyString(binary) is a data URL', P.valueToLegacyString(bv), 'data:application/octet-stream;base64,AP8Qwyif');
eq('valueToLegacyString(utf8 bytes) is text', P.valueToLegacyString(P.makeBytesValue(Buffer.from('hi'))), 'hi');
eq('valueToText(binary) is Latin-1', P.valueToText(bv), '\u0000ÿ\u0010Ã(\u009f');
eq('valueByteLength(text) is UTF-8 length', P.valueByteLength('zł'), 3);
ok('valueToBytes(string) UTF-8', sameBytes(P.valueToBytes('é'), u8(0xc3, 0xa9)));

// ---------------------------------------------------------------------------
// 2. Type detection, hexdump, encoded-text detection
// ---------------------------------------------------------------------------
eq('detect PE', P.detectBytesType(u8(0x4d, 0x5a, 0x90, 0)).label, 'PE executable');
eq('detect PNG', P.detectBytesType(P.hexToBytes('89504e470d0a1a0a0000')).ext, 'png');
eq('detect WAV', P.detectBytesType(Buffer.from('RIFF\0\0\0\0WAVEfmt ')).label, 'WAV audio');
eq('detect gzip', P.detectBytesType(gzipSync(Buffer.from('x'))).label, 'Gzip data');
eq('detect unknown', P.detectBytesType(u8(1, 2, 3, 4)), null);
eq('hexdump line', P.hexdump(Buffer.from('ABC\0')), '00000000  41 42 43 00                                       |ABC.|');
eq('hexdump two lines', P.hexdump(new Uint8Array(17)).split('\n').length, 2);
ok('looksBinaryText(control chars)', P.looksBinaryText('\u0000\u0001abc\u0002'));
ok('looksBinaryText(plain) false', !P.looksBinaryText('hello world\n'));
eq('textAsEncodedBytes(hex)', P.textAsEncodedBytes('00ff 10c3').format, 'hex');
eq('textAsEncodedBytes(base64 with padding)', P.textAsEncodedBytes('aGVsbG8=').format, 'Base64');
eq('textAsEncodedBytes(prose)', P.textAsEncodedBytes('hello world'), null);
eq('textAsEncodedBytes(word, length multiple of 4)', P.textAsEncodedBytes('password'), null);
eq('textAsEncodedBytes(capitals)', P.textAsEncodedBytes('ABCDEFGH'), null);
eq('textAsEncodedBytes(short hex)', P.textAsEncodedBytes('beef'), null);
eq('textAsEncodedBytes(mixed Base64)', P.textAsEncodedBytes('SGVsbG8gV29ybGQh').format, 'Base64');

// ---------------------------------------------------------------------------
// 3. Classification
// ---------------------------------------------------------------------------
const cls = (id, category) => P.classifyOperation({ id, category }).repr;
eq('sha256 (hash category) -> u8', cls('sha256', 'hash'), 'u8');
eq('sha3_256 -> impl', cls('sha3_256', 'hash'), 'impl');
eq('hex_encode -> impl', cls('hex_encode', 'base'), 'impl');
eq('crc32 -> impl', cls('crc32', 'checksum'), 'impl');
eq('gzip_compress (compression) -> u8', cls('gzip_compress', 'compression'), 'u8');
eq('gzip_decompress -> hex', cls('gzip_decompress', 'compression'), 'hex');
eq('entropy -> bytechars', cls('entropy', 'utility'), 'bytechars');
eq('pe_parse (binary_analysis) -> base64', cls('pe_parse', 'binary_analysis'), 'base64');
eq('unzip_list (archive) -> base64', cls('unzip_list', 'archive'), 'base64');
eq('aes_encrypt (plaintext rule) -> latin1 bridge', cls('aes_encrypt', 'crypto'), 'latin1');
eq('pem_to_jwk (key_format) -> base64', cls('pem_to_jwk', 'key_format'), 'base64');
eq('ed25519_sign message -> exact bytes (latin1)', cls('ed25519_sign', 'ecc_modern'), 'latin1');
eq('bcrypt_hash password -> exact bytes (latin1)', cls('bcrypt_hash', 'password_hashing'), 'latin1');
eq('mlkem_decapsulate ciphertext -> hex', cls('mlkem_decapsulate', 'postquantum'), 'hex');
eq('x509_parse (DER bytes) -> base64', cls('x509_parse', 'key_format'), 'base64');
eq('caesar (cipher) -> text', cls('caesar', 'cipher'), 'text');
eq('byte_reverse (binary_ops) -> hex', cls('byte_reverse', 'binary_ops'), 'hex');
eq('stego_detect -> image', cls('stego_detect', 'steganalysis'), 'image');
eq('audio_lsb_chi -> audio', cls('audio_lsb_chi', 'steganalysis'), 'audio');
eq('steg_file_embed -> hex', cls('steg_file_embed', 'steganography'), 'hex');
eq('parse_email_headers (security) -> base64', cls('parse_email_headers', 'security'), 'base64');
eq('unknown op -> no binary input form', cls('x', 'nope'), 'none');
eq('classification source explicit', P.classifyOperation({ id: 'entropy', category: 'utility' }).source, 'explicit');
eq('classification source default', P.classifyOperation({ id: 'x', category: 'nope' }).source, 'default');

// ---------------------------------------------------------------------------
// 4. Input adapter
// ---------------------------------------------------------------------------
const A = (op, v, env) => P.adaptInput(v, op, env);
eq('strings pass unchanged', (await A({ id: 'sha256', category: 'hash' }, 'abc')).input, 'abc');
ok('u8 gets the Uint8Array', (await A({ id: 'sha256', category: 'hash' }, bv)).input === BIN);
eq('base64 gets Base64', (await A({ id: 'parse_tcp', category: 'networking' }, bv)).input, 'AP8Qwyif');
eq('hex gets hex', (await A({ id: 'gzip_decompress', category: 'compression' }, bv)).input, '00ff10c3289f');
eq('dataurl override keeps mime', (await P.adaptInput(P.makeBytesValue(BIN, { mime: 'application/x-msdownload' }), { id: 'pe_parse', category: 'binary_analysis' }, {}, 'dataurl')).input, 'data:application/x-msdownload;base64,AP8Qwyif');
{ let m = ''; try { await A({ id: 'x_unknown', name: 'Unknown Op', category: 'nope' }, bv); } catch (e) { m = e.message; } ok('an op with no input form fails on bytes (never sees a data URL)', /has no declared binary input form/.test(m), m); }
eq('latin1 one char per byte', (await A({ id: 'entropy', category: 'utility' }, bv)).input.length, 6);
{
  const r = await A({ id: 'caesar', category: 'cipher' }, P.makeBytesValue(Buffer.from('héllo')));
  eq('text gets UTF-8 when valid', r.input, 'héllo');
  eq('no note for valid UTF-8', r.notes.length, 0);
  const r2 = await A({ id: 'caesar', category: 'cipher' }, bv);
  eq('text gets Latin-1 when invalid', r2.input, P.bytesToLatin1(BIN));
  ok('Latin-1 fallback marks the carrier for the bytes bridge', r2.carrier === true);
  const bom = P.makeBytesValue(Buffer.from('\ufeffhi'), { text: true });
  eq('text parsers get an uploaded text file without its BOM', (await A({ id: 'json_beautify', category: 'dataformat' }, bom)).input, 'hi');
  eq('text transforms keep the BOM (file round trips exactly)', (await A({ id: 'caesar', category: 'cipher' }, bom)).input, '\ufeffhi');
  ok('hash readers get the exact bytes (BOM kept)', (await A({ id: 'sha256', category: 'hash' }, bom)).input.length === 5);
}
{
  const r = await A({ id: 'hex_encode', category: 'base' }, bv);
  eq('impl attached', typeof r.impl, 'function');
  eq('impl result (hex_encode)', r.impl(r.input, {}), '00ff10c3289f');
}
{
  const conv = async (v, kind) => `${kind === 'image' ? 'SIMG1' : 'SWAV1'}:${v.bytes.length}`;
  eq('image carrier via converter', (await A({ id: 'stego_detect', category: 'steganalysis' }, bv, { mediaConverter: conv })).input, 'SIMG1:6');
  eq('audio carrier via converter', (await A({ id: 'audio_lsb_chi', category: 'steganalysis' }, bv, { mediaConverter: conv })).input, 'SWAV1:6');
  ok('no converter -> data URL', (await A({ id: 'stego_detect', category: 'steganalysis' }, bv)).input.startsWith('data:'));
  const bad = await A({ id: 'stego_detect', category: 'steganalysis' }, bv, { mediaConverter: async () => { throw new Error('boom'); } });
  ok('failing converter -> data URL + note', bad.input.startsWith('data:') && /boom/.test(bad.notes[0]));
}

// ---------------------------------------------------------------------------
// 5. Bytes implementations vs Node reference (on binary input)
// ---------------------------------------------------------------------------
const nodeHash = (alg, b) => createHash(alg).update(b).digest('hex');
const sample = Buffer.concat([Buffer.from(BIN), Buffer.from('MZ\x90\x00binary sample ÿ', 'latin1')]);
eq('impl sha224', P.BYTES_IMPL.sha224(sample, {}), nodeHash('sha224', sample));
eq('impl sha3_256', P.BYTES_IMPL.sha3_256(sample, {}), nodeHash('sha3-256', sample));
eq('impl sha3_512', P.BYTES_IMPL.sha3_512(sample, {}), nodeHash('sha3-512', sample));
eq('impl sha512_256', P.BYTES_IMPL.sha512_256(sample, {}), nodeHash('sha512-256', sample));
eq('impl ripemd160', P.BYTES_IMPL.ripemd160(sample, {}), nodeHash('ripemd160', sample));
eq('impl blake2b (64)', P.BYTES_IMPL.blake2b(sample, {}), nodeHash('blake2b512', sample));
eq('impl blake2s (32)', P.BYTES_IMPL.blake2s(sample, {}), nodeHash('blake2s256', sample));
eq('impl shake256 (64)', P.BYTES_IMPL.shake256(sample, {}), createHash('shake256', { outputLength: 64 }).update(sample).digest('hex'));
eq('impl crc32 ("123456789" check value)', P.BYTES_IMPL.crc32(Buffer.from('123456789'), {}), 'cbf43926');
eq('impl crc16 CCITT-FALSE check value', P.BYTES_IMPL.crc16(Buffer.from('123456789'), {}), '29b1');
eq('impl crc8 check value', P.BYTES_IMPL.crc8(Buffer.from('123456789'), {}), 'f4');
eq('impl adler32 (Wikipedia)', P.BYTES_IMPL.adler32(Buffer.from('Wikipedia'), {}), '11e60398');
eq('impl fletcher16 ("abcde")', P.BYTES_IMPL.fletcher16(Buffer.from('abcde'), {}), 'c8f0');
eq('impl murmur3 ("abc" seed 0)', P.BYTES_IMPL.murmur3_x86_32(Buffer.from('abc'), {}), 'b3dd93fa');
eq('impl base64_encode', P.BYTES_IMPL.base64_encode(sample, {}), sample.toString('base64'));
eq('impl base64_url_encode', P.BYTES_IMPL.base64_url_encode(sample, {}), sample.toString('base64url'));
eq('impl base32_encode ("foobar")', P.BYTES_IMPL.base32_encode(Buffer.from('foobar'), {}), 'MZXW6YTBOI======');
eq('impl binary_encode', P.BYTES_IMPL.binary_encode(u8(0, 255), {}), '00000000 11111111');

// ---------------------------------------------------------------------------
// 6. Byte recovery from lossy decoders
// ---------------------------------------------------------------------------
{
  const lossy = new TextDecoder().decode(BIN);
  const r = P.recoverBytes({ id: 'hex_decode' }, '00ff10c3289f', lossy);
  ok('hex_decode recovered exact bytes', r && sameBytes(r.value.bytes, BIN));
  const r2 = P.recoverBytes({ id: 'hex_decode' }, '00ff10c3289f zz', lossy + '\n[note: 2 character(s) that are not valid hex were ignored at position(s) 14-15: "z"]');
  ok('notes are split off', r2 && r2.notes.length === 1 && /not valid hex/.test(r2.notes[0]));
  eq('valid text is not converted', P.recoverBytes({ id: 'hex_decode' }, '6869', 'hi'), null);
  eq('mismatching text is not converted', P.recoverBytes({ id: 'hex_decode' }, '00ff', 'something else �'), null);
  eq('unknown op is not converted', P.recoverBytes({ id: 'caesar' }, 'x', 'a�'), null);
  const gz = gzipSync(Buffer.from(BIN)).toString('hex');
  const r3 = P.recoverBytes({ id: 'gzip_decompress' }, gz, lossy);
  ok('gzip_decompress recovered exact bytes', r3 && sameBytes(r3.value.bytes, BIN));
  const b64 = Buffer.from(BIN).toString('base64');
  ok('base64_decode recovered exact bytes', sameBytes(P.recoverBytes({ id: 'base64_decode' }, b64, lossy).value.bytes, BIN));
}

// ---------------------------------------------------------------------------
// 7. Result normaliser
// ---------------------------------------------------------------------------
const N = P.normalizeResult;
eq('string passes', N('abc').value, 'abc');
eq('boolean prints', N(true).value, 'true');
eq('number prints', N(42).value, '42');
eq('bigint prints', N(10n ** 20n).value, '100000000000000000000');
eq('null -> empty', N(null).value, '');
ok('Uint8Array -> bytes', P.isBytesValue(N(BIN).value));
ok('ArrayBuffer -> bytes', P.isBytesValue(N(BIN.buffer).value));
eq('Uint16Array -> list', N(new Uint16Array([1, 2])).value, '1, 2');
ok('{result: U8, hex, text} -> bytes', sameBytes(N({ result: BIN, hex: '00ff10c3289f', text: 'x', bytes: [0], length: 6 }).value.bytes, BIN));
eq('{error} -> error', N({ error: 'XOR operation failed: Unsupported input' }).error, 'XOR operation failed: Unsupported input');
eq('Error instance -> error', N(new Error('bad')).error, 'bad');
eq('array (fork) joined with separator', N(['a', 'b']).value, 'a\n-----\nb');
eq('key pair report', N({ publicKey: 'PUB', privateKeyPem: '-----BEGIN-----\nAB\n-----END-----' }).value, 'Public Key: PUB\nPrivate Key Pem:\n-----BEGIN-----\nAB\n-----END-----');
eq('AEAD report', N({ ciphertext: 'e19e', nonce: '0001', algorithm: 'ChaCha20-Poly1305' }).value, 'Ciphertext: e19e\nNonce: 0001\nAlgorithm: ChaCha20-Poly1305');
eq('nested Uint8Array in report is hex', N({ hex: 'ab', bytes: u8(0xab) }).value, 'Hex: ab\nBytes: ab');
eq('{error, other data} stays a report', N({ error: 'x', result: 'y' }).value, 'Error: x\nResult: y');

// "Error:" text from ops
eq('Error: text from a report op is a failure', P.errorTextMessage({ id: 'cookie_decode', category: 'security' }, 'Error: input must be a cookie'), 'input must be a cookie');
eq('Error (op): prefix recognised', P.errorTextMessage({ id: 'plane_filter', category: 'stego_tools' }, 'Error (plane_filter): bad carrier'), 'bad carrier');
eq('decoded text starting with Error: is data', P.errorTextMessage({ id: 'base64_decode', category: 'base' }, 'Error: hello'), null);
eq('ordinary text is not an error', P.errorTextMessage({ id: 'x', category: 'security' }, 'No errors'), null);

// ---------------------------------------------------------------------------
// 8. Readable errors
// ---------------------------------------------------------------------------
const E = P.explainError;
eq('atob -> Base64 position', E("Failed to apply Base64 Decode: Failed to execute 'atob' on 'Window': The string to be decoded is not correctly encoded.", 'aGVs!bG8='), 'the input is not valid Base64: character "!" at position 5 is outside the Base64 alphabet');
eq('JSON position -> line/column', E('Unexpected token } in JSON at position 12', '{\n  "a": 1,\n}'), 'the input is not valid JSON (line 3, column 1): Unexpected token }');
eq('JSON (line column) form', E('Expected property name or \'}\' in JSON at position 1 (line 1 column 2)', '{x}'), "the input is not valid JSON (line 1, column 2): Expected property name or '}'");
eq('JSON end', E('Unexpected end of JSON input', '{'), 'the input is not valid JSON: it ends before the JSON value is complete');
eq('null property access', E("Cannot read properties of null (reading 'map')", 'x'), 'the input does not have the structure this operation expects');
eq('failed: undefined', E('Gzip decompression failed: undefined', 'x'), 'Gzip decompression failed');
eq('empty reason after colon', E('Parse failed: ', ''), 'Parse failed');
eq('empty message', E('', ''), 'the operation failed without giving a reason');
eq('hex position', E('Invalid hex string', '00fg'), 'the input is not valid hex: character "g" at position 4 is not a hex digit');
eq('WebCrypto OperationError', E('The operation failed for an operation-specific reason', ''), 'decryption or verification failed (wrong key, IV or tag, or corrupted data)');
eq('plain message kept', E('Failed to apply X: key must be 16 bytes', ''), 'key must be 16 bytes');

// ---------------------------------------------------------------------------
// 9. Recipe analysis (before running)
// ---------------------------------------------------------------------------
{
  const steps = [{ id: 'a' }, { kind: 'loop', mode: 'repeat', times: 4, steps: [{ id: 'b' }, { id: 'c' }] }];
  const a = P.analyseRecipe(steps, 'x');
  eq('top-level count', a.topLevel, 2);
  eq('operation count includes nested', a.operations, 3);
  eq('iterations', a.iterations, 4);
  eq('op runs', a.opRuns, 9);
  const big = P.analyseRecipe([{ kind: 'loop', times: 200, steps: [{ kind: 'loop', times: 100, steps: [{ id: 'a' }] }] }], 'x');
  eq('nested iterations multiply', big.iterations, 200 + 200 * 100);
  const fe = P.analyseRecipe([{ kind: 'loop', mode: 'forEach', steps: [{ id: 'a' }] }], 'a\nb\nc');
  eq('forEach first step counts items', fe.iterations, 3);
  const fe2 = P.analyseRecipe([{ id: 'x' }, { kind: 'loop', mode: 'forEach', steps: [{ id: 'a' }] }], 'a\nb');
  ok('forEach later is unknown', fe2.iterationsKnown === false);
}

// ---------------------------------------------------------------------------
// 9b. Bytes bridge, output read-back, out-of-band errors
// ---------------------------------------------------------------------------
{
  const enc = { id: 'enc', name: 'Enc', type: 'encode', category: 'crypto', func: (s) => P.bytesToHex(new TextEncoder().encode(s)) };
  const dec = { id: 'dec', name: 'Dec', type: 'decode', category: 'crypto', func: (s) => new TextDecoder().decode(P.hexToBytes(s)) };
  const inv = (op, i, p) => op.func(i, p);
  const encLatin = { ...enc, id: 'x_encrypt' }; // plaintext rule -> latin1 bridge
  eq('x_encrypt classifies as latin1 bridge', P.classifyOperation(encLatin).repr, 'latin1');
  const r1 = await P.callOperation(encLatin, bv, {}, { invoke: inv });
  eq('TextEncoder(carrier) returns the original bytes', r1.value, '00ff10c3289f');
  const r2 = await P.callOperation(dec, '00ff10c3289f', {}, { invoke: inv });
  ok('lossy TextDecoder result is recovered as exact bytes', P.isBytesValue(r2.value) && sameBytes(r2.value.bytes, BIN));
  const r3 = await P.callOperation(dec, P.bytesToHex(Buffer.from('\ufeffA')), {}, { invoke: inv });
  ok('stripped BOM is recovered as exact bytes', P.isBytesValue(r3.value) && r3.value.bytes.length === 4);
  const r4 = await P.callOperation(dec, '6869', {}, { invoke: inv });
  eq('clean text stays text', r4.value, 'hi');
  ok('TextEncoder untouched outside a call', new TextEncoder().encode(P.bytesToLatin1(BIN)).length === 9);
  const empty = { id: 'e', name: 'E', type: 'decode', category: 'string', func: () => '' };
  ok('"produced no output" note', (await P.callOperation(empty, 'abc', {}, { invoke: inv })).notes.includes('produced no output'));
  // out-of-band errors
  const errOp = { id: 'pe_parse', name: 'PE', type: 'analysis', category: 'binary_analysis', func: () => 'Error: Not a PE' };
  let thrown = null; try { await P.callOperation(errOp, 'x', {}, { invoke: inv }); } catch (e) { thrown = e; }
  ok('registry op returning "Error:" fails the step', thrown && thrown.message === 'Not a PE');
  const passOp = { id: 'not_in_registry_op', name: 'N', type: 'decode', category: 'base', func: (s) => s };
  eq('"Error:" data through a non-registry op is data', (await P.callOperation(passOp, 'Error: my data', {}, { invoke: inv })).value, 'Error: my data');
  const zlib = { id: 'zlib_inflate', name: 'Z', type: 'compression', category: 'compression', params: ['compressOutputFormat'], func: (s, f) => (f === 'text' ? new TextDecoder().decode(new TextEncoder().encode('Error: real data')) : 'Error: Zlib Inflate: bad header') };
  thrown = null; try { await P.callOperation(zlib, 'x', {}, { invoke: (op, i, p) => op.func(i, p.compressOutputFormat) }); } catch (e) { thrown = e; }
  ok('forced data URL output: "Error:" can only be an error', thrown && /bad header/.test(thrown.message));
  eq('decoded data starting with "Error:" is data', (await P.callOperation(zlib, 'x', { compressOutputFormat: 'text' }, { invoke: (op, i, p) => op.func(i, p.compressOutputFormat) })).value, 'Error: real data');
  // read-back of forced formats
  const pack = { id: 'p_compress', name: 'P', type: 'compression', category: 'compression', params: ['compressPackedFormat'], func: (s, f) => (f === 'dataurl' ? 'data:application/octet-stream;base64,AP8Qwyif' : '00ff10c3289f') };
  const r5 = await P.callOperation(pack, 'x', { compressPackedFormat: 'hex' }, { invoke: (op, i, p) => op.func(i, p.compressPackedFormat) });
  ok('compression pack output read back from a data URL', P.isBytesValue(r5.value) && sameBytes(r5.value.bytes, BIN));
  // AEAD report into decrypt
  eq('parseCipherReport', JSON.stringify(P.parseCipherReport('Ciphertext: abcd\nNonce: 0011\nKey: ff')), '{"ciphertext":"abcd","nonce":"0011"}');
  // empty bytes is a valid value
  const r6 = await P.runSteps(P.makeBytesValue(new Uint8Array(0)), [{ id: 'len' }], { getOp: () => ({ id: 'len', name: 'L', category: 'hash', func: (b) => `bytes:${b.length}` }), invoke: inv, sliceMs: 0 });
  eq('0-byte input runs', r6.value, 'bytes:0');
}

// ---------------------------------------------------------------------------
// 10. Engine with fake operations
// ---------------------------------------------------------------------------
const OPS = {
  up: { id: 'up', name: 'Upper', category: 'string', func: (s) => s.toUpperCase() },
  rev: { id: 'rev', name: 'Reverse', category: 'string', func: (s) => [...s].reverse().join('') },
  boom: { id: 'boom', name: 'Boom', category: 'security', func: () => { throw new Error("Cannot read properties of null (reading 'map')"); } },
  errtext: { id: 'cookie_decode', name: 'Cookie Decode', category: 'security', func: () => 'Error: input must be a cookie header' },
  len: { id: 'len', name: 'Length', category: 'hash', func: (b) => (b instanceof Uint8Array ? `bytes:${b.length}` : `text:${b.length}`) },
  tobytes: { id: 'tobytes', name: 'To Bytes', category: 'crypto', func: () => BIN },
  obj: { id: 'obj', name: 'Obj', category: 'crypto', func: () => ({ error: 'AND operation failed: Unsupported input type' }) },
  slow: { id: 'slow', name: 'Slow', category: 'string', func: (s) => { const t = Date.now() + 5; while (Date.now() < t); return s; } },
};
const env = (extra = {}) => ({ getOp: (id) => OPS[id], invoke: (op, i, p) => op.func(i, p), sliceMs: 0, ...extra });
{
  const r = await P.runSteps('abc', [{ id: 'up' }, { id: 'rev' }], env());
  ok('plain chain ok', r.ok && r.value === 'CBA');
  eq('op runs counted', r.stats.opRuns, 2);
}
{
  const r = await P.runSteps('abc', [{ id: 'up' }, { id: 'boom' }, { id: 'rev' }], env());
  ok('failing middle step stops the run', !r.ok);
  eq('error path', JSON.stringify(r.error.path), '[1]');
  eq('error op name', r.error.opName, 'Boom');
  eq('readable message', r.error.message, 'the input does not have the structure this operation expects');
  eq('original kept in details', r.error.details, "Cannot read properties of null (reading 'map')");
  eq('last good result kept', r.lastGood.value, 'ABC');
  eq('value is last good', r.value, 'ABC');
  eq('stepLabel', P.stepLabel(r.error.path, r.error.opName), 'Step 2 (Boom)');
}
{
  const r = await P.runSteps('x', [{ id: 'errtext' }, { id: 'up' }], env());
  ok('"Error:" text stops the run', !r.ok && r.error.message === 'input must be a cookie header' && r.error.opName === 'Cookie Decode');
}
{
  const r = await P.runSteps('x', [{ id: 'obj' }], env());
  ok('{error} object stops the run', !r.ok && /Unsupported input type/.test(r.error.message));
}
{
  const r = await P.runSteps(bv, [{ id: 'len' }], env());
  eq('bytes reach a u8 op as bytes', r.value, 'bytes:6');
  const r2 = await P.runSteps('abc', [{ id: 'tobytes' }, { id: 'len' }], env());
  eq('bytes produced by a step flow on as bytes', r2.value, 'bytes:6');
  const r3 = await P.runSteps('abc', [{ id: 'tobytes' }], env());
  ok('final value is a bytes value', P.isBytesValue(r3.value) && sameBytes(r3.value.bytes, BIN));
}
{
  const r = await P.runSteps('x', [{ kind: 'loop', times: 20000, steps: [{ id: 'up' }] }], env({ maxIterations: 10000 }));
  ok('cap checked before running', !r.ok && r.stats.opRuns === 0 && /20,000 loop iterations; the loop iteration cap is 10,000/.test(r.error.message));
  const r2 = await P.runSteps('a\nb', [{ id: 'up' }, { kind: 'loop', mode: 'forEach', steps: [{ kind: 'loop', times: 6, steps: [{ id: 'up' }] }] }], env({ maxIterations: 10 }));
  ok('cap enforced while running when unknown up front', !r2.ok && /cap \(10\) exceeded/.test(r2.error.message));
}
{
  const r = await P.runSteps('a\nb\nc', [{ kind: 'loop', mode: 'forEach', steps: [{ id: 'up' }] }], env());
  eq('forEach', r.value, 'A\nB\nC');
  const r2 = await P.runSteps('ab', [{ kind: 'loop', times: 3, steps: [{ id: 'rev' }] }], env());
  eq('repeat', r2.value, 'ba');
  const r3 = await P.runSteps('x', [{ kind: 'loop', times: 2, iterationParams: [{ 0: { k: 1 } }], steps: [{ id: 'up' }] }], env());
  ok('iterationParams accepted', r3.ok);
}
{
  const progress = [];
  const ctrl = new AbortController();
  let threw = null;
  const steps = Array.from({ length: 50 }, () => ({ id: 'slow' }));
  const p = P.runSteps('x', steps, env({ signal: ctrl.signal, onProgress: (pr) => { progress.push(pr); if (pr.done >= 3) ctrl.abort(); } }));
  try { await p; } catch (e) { threw = e; }
  ok('cancel stops the run with CancelledError', threw instanceof P.CancelledError);
  ok('progress reported with totals', progress.length > 0 && progress[0].total === 50);
}
{
  let yielded = 0;
  const realSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms) => { yielded++; return realSetTimeout(fn, ms); };
  await P.runSteps('x', Array.from({ length: 5 }, () => ({ id: 'slow' })), env({ sliceMs: 1 }));
  globalThis.setTimeout = realSetTimeout;
  ok('engine yields to the event loop between steps', yielded >= 4);
}
{
  const r = await P.runSteps('x', [{ id: 'nope' }], env());
  ok('unknown op is a step error', !r.ok && /Unknown operation/.test(r.error.message));
}

// ---------------------------------------------------------------------------
// 11. Integration with the real catalogue (index.js through Vite SSR)
// ---------------------------------------------------------------------------
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = globalThis.window || { crypto: webcrypto };
const { createServer } = await import('vite');
// own cache dir, no dependency discovery: never touches the dev server's optimizer cache
const server = await createServer({ server: { middlewareMode: true, hmr: false }, logLevel: 'error', cacheDir: (await import('os')).tmpdir() + '/cipher-vite-tests', optimizeDeps: { noDiscovery: true } });
try {
  const L = await server.ssrLoadModule('./src/lib/index.js');
  const opById = new Map(L.operations.map((o) => [o.id, o]));
  const texts = ['', 'abc', 'The quick brown fox jumps over the lazy dog', 'zażółć gęślą jaźń ✓ \u{1F600}', 'a'.repeat(300)];
  for (const id of Object.keys(P.BYTES_IMPL)) {
    const op = opById.get(id);
    if (!op) { ok(`impl ${id}: operation exists`, false); continue; }
    let all = true, first = '';
    for (const t of texts) {
      if (t === '' && /^(base|binary|octal|decimal|hex|ascii)/.test(id)) continue;
      if (/^utf(16|32)(be)?_decode$/.test(id)) {
        // Decoders: the bytes of the matching encoder's output decode back to the text.
        if (t === '') continue;
        const enc = String(await L.applyOperation(id.replace('_decode', '_encode'), t, {}));
        let got; try { got = P.BYTES_IMPL[id](P.hexToBytes(enc), {}); } catch (e) { got = 'THROW ' + e.message; }
        if (got !== t) { all = false; first = `text=${JSON.stringify(t.slice(0, 20))} impl=${String(got).slice(0, 40)}`; break; }
        continue;
      }
      let want;
      try { want = await L.applyOperation(id, t, {}); } catch (e) { want = 'THROW'; }
      const got = P.BYTES_IMPL[id](new TextEncoder().encode(t), {});
      if (want !== got) { all = false; first = `text=${JSON.stringify(t.slice(0, 20))} op=${String(want).slice(0, 40)} impl=${String(got).slice(0, 40)}`; break; }
    }
    ok(`impl ${id} equals the operation on text`, all, first);
  }

  // Classification sanity on the real catalogue: every op gets a known repr.
  const reprs = new Set(['text', 'latin1', 'bytechars', 'u8', 'dataurl', 'hex', 'base64', 'image', 'audio', 'impl', 'pemcert']);
  const unclassified = L.operations.filter((o) => !reprs.has(P.classifyOperation(o).repr)).map((o) => o.id);
  ok('every catalogue op has a declared binary input form (src/lib/pipeline/inputForms.js)', unclassified.length === 0, unclassified.join(', '));

  const exe = P.makeBytesValue(Uint8Array.from(Buffer.concat([Buffer.from('MZ\x90\x00', 'latin1'), Buffer.from(BIN), Buffer.alloc(100, 0x41)])), { mime: 'application/x-msdownload' });
  const sha = createHash('sha256').update(exe.bytes).digest('hex');
  const md5 = createHash('md5').update(exe.bytes).digest('hex');
  eq('runRecipe sha256 of bytes', (await L.runRecipe(exe, [{ id: 'sha256' }])).value, sha);
  eq('runRecipe md5 of bytes', (await L.runRecipe(exe, [{ id: 'md5' }])).value, md5);
  ok('runRecipe hex_encode of bytes starts 4d5a', (await L.runRecipe(exe, [{ id: 'hex_encode' }])).value.startsWith('4d5a9000'));
  {
    const r = await L.runRecipe(exe, [{ id: 'gzip_compress' }, { id: 'gzip_decompress' }]);
    ok('gzip then decompress gives the same bytes', r.ok && P.isBytesValue(r.value) && sameBytes(r.value.bytes, exe.bytes));
    const r2 = await L.runRecipe(exe, [{ id: 'gzip_compress' }, { id: 'gzip_decompress' }, { id: 'sha256' }]);
    eq('hash(decompress(compress(file))) = hash(file)', r2.value, sha);
  }
  {
    const r = await L.runRecipe('00ff10c3289f', [{ id: 'hex_decode' }]);
    ok('hex_decode of non-UTF-8 is exact bytes', P.isBytesValue(r.value) && sameBytes(r.value.bytes, BIN));
    const r2 = await L.runRecipe('48656c6c6f', [{ id: 'hex_decode' }]);
    eq('hex_decode of text stays text', r2.value, 'Hello');
  }
  {
    const r = await L.runRecipe('hello', [{ id: 'base64_encode' }, { id: 'json_beautify' }, { id: 'to_upper' }]);
    ok('failing middle step (real ops)', !r.ok && JSON.stringify(r.error.path) === '[1]' && r.lastGood.value === 'aGVsbG8=');
  }
  {
    const r = await L.runRecipe('hello', [{ id: 'and_bitwise', params: { input2: 'world' } }]);
    ok('and_bitwise -> bytes value', r.ok && P.isBytesValue(r.value) && P.bytesToHex(r.value.bytes) === '6065606c64');
  }
  {
    // avro_decode reads hex: typed non-hex text is an error, Input = Text uses the text's bytes (same as the bytes).
    const t = await L.runRecipe('hello', [{ id: 'avro_decode' }], { typedInput: true });
    ok('avro_decode typed non-hex text is an error', !t.ok && /expects hex input/.test(t.error.message), JSON.stringify(t.error));
    const x = await L.runRecipe('hello', [{ id: 'avro_decode' }], { typedInput: true, inputTextExplicit: true });
    const b = await L.runRecipe(P.makeBytesValue(Buffer.from('hello')), [{ id: 'avro_decode' }]);
    ok('avro_decode Input=Text equals the same bytes', x.ok && b.ok && x.value === b.value && b.value === 'ello', `${x.value} / ${b.value}`);
    eq('avro_decode typed hex', (await L.runRecipe('0a68656c6c6f', [{ id: 'avro_decode' }], { typedInput: true })).value, 'hello');
  }
  {
    let threw = null;
    try { await L.chainOperations('x', [{ id: 'base64_decode' }, { id: 'json_beautify' }]); } catch (e) { threw = e; }
    ok('chainOperations throws a step-labelled error', threw && /^Step \d/.test(threw.message), threw && threw.message);
    eq('chainOperations returns strings', await L.chainOperations('abc', [{ id: 'to_upper' }]), 'ABC');
    ok('chainOperations returns data URL for binary', (await L.chainOperations('00ff', [{ id: 'hex_decode' }])).startsWith('data:'));
  }

  // -------------------------------------------------------------------------
  // 12. Byte exactness of every byte-capable encode/decode, encrypt/decrypt,
  //     compress/decompress pair: pair(decode(encode(B))) == B, hash-compared,
  //     on all 256 byte values and on a 16 KB PE-like binary.
  // -------------------------------------------------------------------------
  const fs = await import('fs');
  const PAIRS = JSON.parse(fs.readFileSync(new URL('./pipeline.pairs.json', import.meta.url)));
  const ALIGNED = /^(tea|xtea|xxtea|magma|kuznyechik|keywrap)$/; // unpadded block modes: 512-byte sample
  const b256 = new Uint8Array(515);
  for (let i = 0; i < 512; i++) b256[i] = (i * 37 + 11) & 255;
  b256.set([0, 0xff, 0x0a], 512);
  const pe = new Uint8Array(16384);
  let seed = 7;
  for (let i = 0; i < pe.length; i++) { seed = (seed * 1103515245 + 12345) >>> 0; pe[i] = i < 4096 ? (i % 64 === 0 ? 0 : seed >>> 24) : (seed >>> 28) * 17; }
  pe.set([0x4d, 0x5a, 0x90, 0x00], 0);
  const h = (b) => createHash('sha256').update(b).digest('hex');
  const bomText = new TextEncoder().encode('\ufeffZa\u017c\u00f3\u0142\u0107 BOM text line\n');
  const bom32 = new Uint8Array(32).map((_, i) => bomText[i] || 32);
  const NO_EMPTY = /^(keywrap)$/; // AES-KW requires >= 16 bytes by definition
  for (const [name, chain] of Object.entries(PAIRS)) {
    const steps = chain.map(([id, params]) => ({ id, params: params || {} }));
    const samples = [['all-256', ALIGNED.test(name) ? b256.slice(0, 512) : b256], ['pe-16k', pe], ['utf8-bom-file', ALIGNED.test(name) ? bom32 : bomText]];
    if (!NO_EMPTY.test(name)) samples.push(['empty-file', new Uint8Array(0)]);
    for (const [lbl, b] of samples) {
      const r = await L.runRecipe(P.makeBytesValue(b, { text: lbl === 'utf8-bom-file' }), steps);
      const got = r.ok ? h(P.valueToBytes(r.value)) : `error: ${r.error.message}`;
      ok(`round trip ${name} (${lbl})`, got === h(b), got.slice(0, 80));
    }
  }

  // Bitwise XOR with bytes data: the key keeps its own format (known answer).
  for (const fmt of ['auto', 'hex']) {
    const r = await L.runRecipe(P.makeBytesValue(u8(0x00, 0xff, 0x10)), [{ id: 'xor_bitwise', params: { input2: '0f', format: fmt } }]);
    eq(`xor_bitwise bytes 00ff10 ^ key "0f" (format ${fmt}) = 0ff01f`, r.ok && P.isBytesValue(r.value) ? P.bytesToHex(r.value.bytes) : (r.error && r.error.message), '0ff01f');
  }
  // Bitwise ops, explicit hex on typed text: invalid hex is an error naming the field (auto unchanged).
  {
    const msg = async (input, step) => { const r = await L.runRecipe(input, [step]); return r.ok ? `ok ${P.isBytesValue(r.value) ? P.bytesToHex(r.value.bytes) : r.value}` : r.error.message; };
    const bad32 = 'deadbeefgg' + 'ab'.repeat(11); // 32 chars, "g" at position 9
    for (const id of ['xor_bitwise', 'and_bitwise', 'or_bitwise', 'not_bitwise']) {
      const m = await msg(bad32, { id, params: { input2: 'ff', format: 'hex' } });
      ok(`${id} hex: non-hex input is an error`, /input is not valid hex/i.test(m) && /"g" at position 9/.test(m), m);
      const odd = await msg('abc', { id, params: { input2: 'ff', format: 'hex' } });
      ok(`${id} hex: odd input is an error`, /input is not valid hex/i.test(odd) && /odd/.test(odd), odd);
      const sp = await msg('de ad', { id, params: { input2: 'ff', format: 'hex' } });
      ok(`${id} hex: spaced hex input reads as 2 bytes`, /^ok [0-9a-f]{4}$/.test(sp), sp);
    }
    for (const id of ['xor_bitwise', 'and_bitwise', 'or_bitwise']) {
      const m = await msg('00ff', { id, params: { input2: 'f0zz', format: 'hex' } });
      ok(`${id} hex: bad second operand names it`, m.includes('Second operand (read as hex): "z" at position 3 is not a hex digit'), m);
      const a = await msg(bad32, { id, params: { input2: 'ff', format: 'auto' } });
      ok(`${id} auto: text input still read as text`, a.startsWith('ok '), a);
    }
    for (const id of ['bitwise_xor', 'bitwise_and', 'bitwise_or']) {
      const m = await msg('plain text', { id, params: { key: 'fg', keyType: 'hex' } });
      ok(`${id} hex key: non-hex key names the key`, m.includes('Key (read as hex): "g" at position 2 is not a hex digit') && !/input is not valid/i.test(m), m);
      const o = await msg('plain text', { id, params: { key: 'fff', keyType: 'hex' } });
      ok(`${id} hex key: odd key names the key`, o.includes('Key (read as hex) has 3 hex digits') && !/input is not valid/i.test(o), o);
      const t = await msg('abc', { id, params: { key: 'fg', keyType: 'text' } });
      ok(`${id} text key unchanged`, t.startsWith('ok '), t);
    }
    ok('bitwise_xor hex key 0x41 41 still works', (await msg('AA', { id: 'bitwise_xor', params: { key: '0x41 41', keyType: 'hex' } })) === 'ok 0000');
    ok('bitwise_and hex key ff', (await msg('ab', { id: 'bitwise_and', params: { key: 'ff', keyType: 'hex' } })) === 'ok 6162');
  }
  // AES Key Unwrap: bytes are used as is; typed text follows "Wrapped key format".
  {
    const KEK = '000102030405060708090a0b0c0d0e0f';
    const keyData = P.hexToBytes('00112233445566778899aabbccddeeff');
    const w = await L.runRecipe(P.makeBytesValue(keyData), [{ id: 'aes_key_wrap', params: { kek: KEK, outputFormat: 'hex' } }]);
    // Output = Hex (explicit) stays hex text; the bytes case uses the decoded bytes.
    const wrappedHex = typeof w.value === 'string' ? w.value : P.bytesToHex(P.valueToBytes(w.value));
    const u1 = await L.runRecipe(P.makeBytesValue(P.hexToBytes(wrappedHex)), [{ id: 'aes_key_unwrap', params: { kek: KEK, wrappedFormat: 'auto' } }]);
    ok('aes_key_unwrap of bytes uses the bytes', u1.ok && P.bytesToHex(P.valueToBytes(u1.value)) === '00112233445566778899aabbccddeeff', u1.ok ? '' : u1.error.message);
    const u2 = await L.runRecipe(wrappedHex, [{ id: 'aes_key_unwrap', params: { kek: KEK, wrappedFormat: 'hex' } }]);
    ok('aes_key_unwrap typed hex with format Hex', u2.ok && P.bytesToHex(P.valueToBytes(u2.value)) === '00112233445566778899aabbccddeeff', u2.ok ? '' : u2.error.message);
    // Auto, text valid as hex and Base64: never blocked - hex is tried first (a note says so),
    // Base64 if hex does not unwrap; a real wrapped key in hex unwraps with the note.
    const amb = await L.runRecipe(wrappedHex, [{ id: 'aes_key_unwrap', params: { kek: KEK, wrappedFormat: 'auto' } }]);
    ok('aes_key_unwrap: hex/Base64-ambiguous text unwraps as hex, with a note', amb.ok && P.bytesToHex(P.valueToBytes(amb.value)) === '00112233445566778899aabbccddeeff' && amb.notes.some((n) => /read as hex .*also valid as Base64/.test(n.text)), amb.ok ? JSON.stringify(amb.notes) : amb.error.message);
    ok('run result carries per-step notes (r.steps[i].notes)', Array.isArray(amb.steps) && amb.steps[0] && amb.steps[0].notes.some((t) => /read as hex/.test(t)), JSON.stringify(amb.steps));
    const bad = await L.runRecipe('00112233445566778899aabbccddeeff0011223344556677', [{ id: 'aes_key_unwrap', params: { kek: KEK, wrappedFormat: 'auto' } }]);
    ok('aes_key_unwrap: when neither reading unwraps, the error is the operation\'s own (no blocking ambiguity error)', !bad.ok && !/both hex and Base64/.test(bad.error.message), bad.ok ? 'ran' : bad.error.message);
  }

  const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
  // explainError: op messages about a named parameter pass through unchanged;
  // only generic messages about the main input are rewritten.
  {
    for (const [msg, input] of [
      ['Salt is not valid hex: "zz"', 'hello world'],
      ['Key is 20 bytes (read as Base64); Salsa20 needs 16 or 32', 'plain text'],
      ['IV must be hex (32 hex digits)', 'zz text'],
      ['Secret: invalid hex string', 'qq'],
      ['Nonce is not valid hex', 'xyz'],
      ['Failed to execute atob: The string to be decoded is not correctly encoded (key)', 'not base64!'],
    ]) eq(`explainError keeps field-named message: ${msg}`, P.explainError(msg, input), msg);
    ok('explainError rewrites a generic hex error about the input', /^the input is not valid hex: character "z" at position 1/.test(P.explainError('Invalid hex string', 'zz')), P.explainError('Invalid hex string', 'zz'));
    ok('explainError rewrites a generic Base64 error about the input', /^the input is not valid Base64: character "!"/.test(P.explainError('The string to be decoded is not correctly encoded.', 'abc!')), P.explainError('The string to be decoded is not correctly encoded.', 'abc!'));
    const r = await L.runRecipe('hello', [{ id: 'aes_encrypt', params: { key: '000102030405060708090a0b0c0d0e0f', keyFormat: 'hex', mode: 'CBC', iv: 'zz', ivFormat: 'hex' } }]);
    ok('a bad IV field is not reported as an input error', !r.ok && !/^the input is not valid/.test(r.error.message), r.ok ? 'ran' : r.error.message);
  }
  // Round 6: bytes to parameters, decompressor output, UTF-16 bytes, AES layouts.
  {
    const E = JSON.parse(fs.readFileSync('/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/analyst/expected.json', 'utf8').toString());
    const hv = (v) => (P.isBytesValue(v) ? P.bytesToHex(v.bytes) : v);
    // HKDF -> AES-GCM key port: raw bytes reach the key parameter as bytes.
    const h = await L.runRecipe('input key material', [{ id: 'hkdf_derive', params: { salt: 's', info: 'i', length: 32 } }]);
    const kb = P.makeBytesValue(P.hexToBytes(String(hv(h.value)).trim()));
    const gp = { mode: 'GCM', iv: '000102030405060708090a0b', ivFormat: 'hex', outputFormat: 'hex' };
    const a = await L.applyStep('aes_encrypt', 'secret', { ...gp, key: kb });
    const b = await L.applyStep('aes_encrypt', 'secret', { ...gp, key: P.bytesToHex(kb.bytes), keyFormat: 'hex' });
    eq('bytes wired into the AES key parameter = the same key as hex', hv(a), hv(b));
    let pe = ''; try { await L.applyStep('caesar', 'abc', { shift: P.makeBytesValue(new Uint8Array([0xff, 0xfe])) }); } catch (e) { pe = e.message; }
    ok('binary bytes into a parameter without a format setting is an error', /cannot take binary data/.test(pe), pe);
    // Decompressed text that looks like hex stays text.
    const gz = gzipSync(Buffer.from('deadbeef'));
    const g = await L.runRecipe(P.makeBytesValue(new Uint8Array(gz)), [{ id: 'gzip_decompress' }]);
    eq('gzip of ASCII "deadbeef" decompresses to the text, not bytes de ad be ef', g.value, 'deadbeef');
    // UTF-16 / UTF-32 decoders read real bytes.
    const u = await L.runRecipe(P.makeBytesValue(new Uint8Array(Buffer.from('Za\u017c\u00f3\u0142\u0107', 'utf16le'))), [{ id: 'utf16_decode' }]);
    eq('UTF-16 LE Decode on UTF-16LE bytes', u.value, 'Za\u017c\u00f3\u0142\u0107');
    // AES-GCM: nonce || ciphertext || tag with an empty IV field (analyst vector).
    for (const [lbl, ct] of [['hex', E.gcm.n_ct_tag_hex], ['base64', E.gcm.n_ct_tag_b64]]) {
      const r = await L.runRecipe(ct, [{ id: 'aes_decrypt', params: { key: E.gcm.key, keyFormat: 'hex', mode: 'GCM', associatedData: E.gcm.aad, outputFormat: lbl } }]);
      eq(`AES-GCM decrypt nonce||ct||tag (${lbl}, IV field empty)`, r.ok ? hv(r.value) : r.error.message, E.gcm.pt);
    }
    // AES "Ciphertext only" leaves the IV out; "Raw bytes" carries it in front.
    const p16 = { key: '000102030405060708090a0b0c0d0e0f', keyFormat: 'hex', mode: 'CBC', iv: '0f0e0d0c0b0a09080706050403020100', ivFormat: 'hex' };
    const co = await L.runRecipe('abc', [{ id: 'aes_encrypt', params: { ...p16, outputFormat: 'ciphertext' } }]);
    const rw = await L.runRecipe('abc', [{ id: 'aes_encrypt', params: { ...p16, outputFormat: 'raw' } }]);
    ok('AES Ciphertext only = Raw bytes minus the 16-byte IV', P.bytesToHex(P.valueToBytes(rw.value)) === p16.iv + P.bytesToHex(P.valueToBytes(co.value)));
    // AES Key Wrap: explicit Hex output stays hex text for bytes input.
    const kw = await L.runRecipe(P.makeBytesValue(P.hexToBytes(E.kw ? '00112233445566778899aabbccddeeff' : '00112233445566778899aabbccddeeff')), [{ id: 'aes_key_wrap', params: { kek: '000102030405060708090a0b0c0d0e0f', outputFormat: 'hex' } }]);
    eq('AES Key Wrap with Output = Hex on bytes gives hex text', kw.value, '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5');
    // Password hashes / signatures of binary data hash the bytes (never the data-URL text).
    const bc = await L.runRecipe(P.makeBytesValue(new Uint8Array(Buffer.from(E.pw))), [{ id: 'django_pbkdf2_sha256', params: { salt: 'QAsalt123', iterations: 260000 } }]);
    eq('django_pbkdf2_sha256 on bytes = on the typed password', bc.value, (await L.runRecipe(E.pw, [{ id: 'django_pbkdf2_sha256', params: { salt: 'QAsalt123', iterations: 260000 } }])).value);
    // Large files: 300 MB through AES-CTR / GCM and gzip (byte paths, no text conversion).
    const N = 300 * 1024 * 1024;
    const big = new Uint8Array(N);
    for (let i = 0; i < N; i += 4096) big[i] = (i >>> 12) & 255;
    const digest = (b) => createHash('sha256').update(b).digest('hex');
    const want = digest(big);
    const limits = [];
    for (const mode of ['CTR', 'GCM']) {
      const k16 = '000102030405060708090a0b0c0d0e0f';
      const pm = { key: k16 + '101112131415161718191a1b1c1d1e1f', keyFormat: 'hex', mode, iv: mode === 'GCM' ? '000102030405060708090a0b' : k16, ivFormat: 'hex' };
      const t0 = Date.now();
      const rt = await L.runRecipe(P.makeBytesValue(big), [{ id: 'aes_encrypt', params: pm }, { id: 'aes_decrypt', params: pm }], { sliceMs: Infinity });
      const ms = Date.now() - t0;
      ok(`AES-${mode} round trip of a 300 MB file (${ms} ms)`, rt.ok && P.isBytesValue(rt.value) && digest(rt.value.bytes) === want, rt.ok ? 'mismatch' : rt.error.message);
      limits.push(`AES-${mode} 300 MB round trip ${ms} ms`);
    }
    {
      const t0 = Date.now();
      const rt = await L.runRecipe(P.makeBytesValue(big), [{ id: 'gzip_compress' }, { id: 'gzip_decompress' }], { sliceMs: Infinity, memoryBudget: 2048 * 1024 * 1024 });
      const ms = Date.now() - t0;
      ok(`gzip round trip of a 300 MB file (${ms} ms)`, rt.ok && P.isBytesValue(rt.value) && digest(rt.value.bytes) === want, rt.ok ? 'mismatch' : rt.error.message);
      limits.push(`gzip 300 MB round trip ${ms} ms`);
    }
    console.log(`  large-file timings: ${limits.join('; ')}; rss ${Math.round(process.memoryUsage().rss / 1048576)} MB`);
  }
  // Run variables: $name / ${name} in parameters, storeAs, taint, loops, Graph nodes.
  {
    const EH = JSON.parse(fs.readFileSync('/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/analyst/expected.json', 'utf8').toString()).hkdf;
    const hv = (v) => (P.isBytesValue(v) ? P.bytesToHex(v.bytes) : v);
    const PT = 'GCM secret payload: user=alice; role=analyst\n';
    const hk = { id: 'hkdf_derive', params: { salt: EH.salt, saltFormat: 'hex', info: EH.info, infoFormat: 'hex', length: 32 }, storeAs: 'k' };
    const gcm = { mode: 'GCM', iv: EH.nonce, ivFormat: 'hex', outputFormat: 'hex' };
    // Linear: HKDF -> storeAs k; the plaintext comes in through ${pt}; AES-GCM key $k.
    const lin = await L.runRecipe(P.makeBytesValue(P.hexToBytes(EH.ikm)), [
      hk,
      { id: 'find_replace', params: { find: '^[\\s\\S]*$', replace: '${pt}', isRegex: true } },
      { id: 'aes_encrypt', params: { ...gcm, key: '$k' } },
    ], { variables: { pt: { value: PT } } });
    const ctOf = (v) => String(hv(v)).split(':').pop();
    eq('variables: HKDF storeAs k -> AES-GCM key $k (Linear) = python reference', lin.ok ? ctOf(lin.value) : lin.error.message, EH.gcm_ct);
    ok('variables: the stored k is returned with type, size and fingerprint', lin.variables && lin.variables.some((v) => v.name === 'k' && v.size > 0 && /^[0-9a-f]{16}$/.test(v.fingerprint) && v.value !== undefined), JSON.stringify(lin.variables));
    // Graph: node by node with runStepWithVariables.
    const n1 = await L.runStepWithVariables('hkdf_derive', P.makeBytesValue(P.hexToBytes(EH.ikm)), hk.params, { storeAs: 'k' });
    const vk = Object.fromEntries(n1.variables.map((v) => [v.name, { value: v.value }]));
    const n2 = await L.runStepWithVariables('aes_encrypt', PT, { ...gcm, key: '$k' }, { variables: vk });
    eq('variables: same chain in Graph (node by node)', ctOf(n2.value), EH.gcm_ct);
    // Bytes variables reach key / IV / AAD / salt in their bytes form.
    const kb = P.hexToBytes(EH.okm);
    const withVar = await L.runRecipe('msg', [{ id: 'aes_encrypt', params: { mode: 'GCM', key: '$k', iv: '$n', associatedData: '$a', outputFormat: 'hex' } }], { variables: { k: { value: kb }, n: { value: P.hexToBytes('0102030405060708090a0b0c') }, a: { value: new Uint8Array([0, 255, 7]) } } });
    const withHex = await L.runRecipe('msg', [{ id: 'aes_encrypt', params: { mode: 'GCM', key: EH.okm, keyFormat: 'hex', iv: '0102030405060708090a0b0c', ivFormat: 'hex', associatedData: '00ff07', aadFormat: 'hex', outputFormat: 'hex' } }]);
    eq('variables: bytes into key / IV / AAD = the same values as hex', hv(withVar.value), hv(withHex.value));
    const sv = await L.runRecipe('pw', [{ id: 'pbkdf2_derive', params: { salt: '$s', iterations: 1000, keyLength: 16 } }], { variables: { s: { value: new Uint8Array([1, 2, 250]) } } });
    const sh = await L.runRecipe('pw', [{ id: 'pbkdf2_derive', params: { salt: '0102fa', saltFormat: 'hex', iterations: 1000, keyLength: 16 } }]);
    eq('variables: bytes into a salt = the same salt as hex', hv(sv.value), hv(sh.value));
    // Text variable declared as hex sets the parameter's format.
    const tv = await L.runRecipe('msg', [{ id: 'aes_encrypt', params: { mode: 'GCM', key: '$k', iv: '0102030405060708090a0b0c', ivFormat: 'hex', outputFormat: 'hex' } }], { variables: { k: { value: EH.okm, format: 'hex' } } });
    eq('variables: text variable with format hex reads as hex', hv(tv.value), hv((await L.runRecipe('msg', [{ id: 'aes_encrypt', params: { mode: 'GCM', key: EH.okm, keyFormat: 'hex', iv: '0102030405060708090a0b0c', ivFormat: 'hex', outputFormat: 'hex' } }])).value));
    // Errors.
    const un = await L.runRecipe('x', [{ id: 'aes_encrypt', params: { key: '$missing' } }]);
    ok('variables: undefined variable is a step error', !un.ok && un.error.message === 'variable $missing is not set', un.ok ? 'ran' : un.error.message);
    const ib = await L.runRecipe('x', [{ id: 'find_replace', params: { find: 'x', replace: 'a${b}c' } }], { variables: { b: { value: new Uint8Array([1]) } } });
    ok('variables: a bytes variable cannot be interpolated into text', !ib.ok && /variable \$b holds bytes/.test(ib.error.message), ib.ok ? 'ran' : ib.error.message);
    const it = await L.runRecipe('x', [{ id: 'find_replace', params: { find: 'x', replace: '<${t}>' } }], { variables: { t: { value: 'hi' } } });
    eq('variables: ${name} inside text is interpolated', it.value, '<hi>');
    // Loops: inside, the current iteration's value; after the loop, the last write.
    const lp = await L.runRecipe('a\nb\nc', [{ kind: 'loop', mode: 'forEach', delimiter: '\n', join: ',', steps: [{ id: 'to_upper', params: {}, storeAs: 'last' }, { id: 'find_replace', params: { find: '^.*$', replace: '[${last}]', isRegex: true } }] }, { id: 'find_replace', params: { find: '$', replace: '|${last}', isRegex: true } }]);
    eq('variables: loop body stores per iteration; last write wins after the loop', lp.value, '[A],[B],[C]|C');
    // Secrets: a value derived from a secret variable is tainted and never returned.
    const sec = await L.runRecipe('msg', [{ id: 'hmac_sha256', params: { key: '$s' }, storeAs: 'm' }, { id: 'sha256', storeAs: 'h' }], { variables: { s: { value: 'top-secret', secret: true } } });
    ok('variables: values computed from a secret are flagged tainted and still returned (nothing is hidden)', sec.ok && sec.variables.every((v) => v.tainted && typeof v.value === 'string' && v.value.length > 0), JSON.stringify(sec.variables));
    // passThrough + inputFrom: HKDF from $ikm stores k, the plaintext input flows on; no helper steps.
    const direct = [
      { id: 'hkdf_derive', params: hk.params, storeAs: 'k', passThrough: true, inputFrom: 'ikm' },
      { id: 'aes_encrypt', params: { ...gcm, key: '$k' } },
    ];
    const dr = await L.runRecipe(PT, direct, { variables: { ikm: { value: P.hexToBytes(EH.ikm) } } });
    eq('variables: HKDF (inputFrom $ikm, storeAs k, passThrough) -> AES-GCM $k on the plaintext = python reference', dr.ok ? ctOf(dr.value) : dr.error.message, EH.gcm_ct);
    const R = await server.ssrLoadModule('./src/lib/recipes.js');
    const back = R.parseRecipeDocument(R.recipeToCode(direct), L.operations).steps;
    ok('variables: storeAs / passThrough / inputFrom survive export and import', back[0].storeAs === 'k' && back[0].passThrough === true && back[0].inputFrom === 'ikm', JSON.stringify(back[0]));
    const pt2 = await L.runRecipe(P.makeBytesValue(new Uint8Array([0, 1, 255])), [{ id: 'sha256', storeAs: 'h', passThrough: true }, { id: 'hex_encode' }]);
    eq('variables: passThrough keeps bytes as bytes', pt2.value, '0001ff');
    const sl = await L.runRecipe('a,b', [{ kind: 'loop', mode: 'forEach', delimiter: ',', join: ',', steps: [{ id: 'to_upper', storeAs: 'u', passThrough: true }, { id: 'find_replace', params: { find: '$', replace: '=${u}', isRegex: true } }] }]);
    eq('variables: passThrough inside a loop', sl.value, 'a=A,b=B');
    const tp = await L.runRecipe('msg', [{ id: 'hmac_sha256', params: { key: '$s' }, storeAs: 'm', passThrough: true }, { id: 'sha256', storeAs: 'h' }], { variables: { s: { value: 'secret', secret: true } } });
    ok('variables: a pass-through step does not taint the passed value', tp.ok && tp.variables.find((v) => v.name === 'm').tainted && !tp.variables.find((v) => v.name === 'h').tainted, JSON.stringify(tp.variables));
    const pf = await L.runRecipe('plain', [{ id: 'aes_decrypt', params: { key: '00', keyFormat: 'hex' }, storeAs: 'z', passThrough: true }, { id: 'to_upper' }]);
    ok('variables: a failing passThrough step stops the run (nothing is passed on)', !pf.ok && pf.error.path[0] === 0 && pf.value !== 'PLAIN', pf.ok ? 'ran' : JSON.stringify(pf.error.path));
    const ptOwn = await L.runRecipe('abc', [{ id: 'to_upper', storeAs: 'u', passThrough: true }, { id: 'find_replace', params: { find: '$', replace: '|${u}', isRegex: true } }]);
    eq('variables: passThrough without inputFrom passes the step\'s own input', ptOwn.value, 'abc|ABC');
    for (const [fmt, val] of [['hex', EH.ikm], ['base64', Buffer.from(EH.ikm, 'hex').toString('base64')]]) {
      const hv2 = await L.runRecipe(PT, direct, { variables: { ikm: { value: val, format: fmt } } });
      eq(`variables: a ${fmt} variable read through inputFrom is its bytes (HKDF -> AES-GCM = reference)`, hv2.ok ? ctOf(hv2.value) : hv2.error.message, EH.gcm_ct);
    }
    const kHex = await L.runRecipe(PT, [{ id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], { variables: { k: { value: Buffer.from(EH.okm, 'hex').toString('base64'), format: 'base64' } } });
    eq('variables: a Base64 variable as a whole-value $k parameter is its bytes', kHex.ok ? ctOf(kHex.value) : kHex.error.message, EH.gcm_ct);
    const tv2 = await L.runRecipe('x', [{ id: 'sha256', inputFrom: 't' }], { variables: { t: { value: 'abc', format: 'text' } } });
    eq('variables: a text variable read through inputFrom stays text', tv2.value, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    const miss = await L.runRecipe('x', [{ id: 'sha256', inputFrom: 'nope' }]);
    ok('variables: inputFrom an unset variable is a step error', !miss.ok && /variable \$nope is not set/.test(miss.error.message), miss.ok ? 'ran' : miss.error.message);
    const bad = await L.runRecipe('x', [{ id: 'sha256', storeAs: '1bad' }]);
    ok('variables: invalid storeAs name is an error', !bad.ok && /not a valid variable name/.test(bad.error.message), bad.ok ? 'ran' : bad.error.message);
  }
  // AES Key Wrap x every wrapped Output Format x {bytes, hex text} x {Linear, Graph}:
  // unwrap (default parameters) gives the key material back.
  {
    const KEK = '000102030405060708090a0b0c0d0e0f';
    const keyHex = '00112233445566778899aabbccddeeff0011223344556677';
    const def = S.paramDef('aes_key_wrap', 'outputFormat');
    const formats = def && Array.isArray(def.options) ? def.options.map((o) => (typeof o === 'object' ? o.value : o)) : [undefined];
    ok('aes_key_wrap offers a raw output format', formats.includes('raw'), formats.join(','));
    for (const f of formats) {
      for (const [lbl, v] of [['bytes', P.makeBytesValue(P.hexToBytes(keyHex))], ['hex text', keyHex]]) {
        const pw = { kek: KEK, outputFormat: f };
        const lin = await L.runRecipe(v, [{ id: 'aes_key_wrap', params: pw }, { id: 'aes_key_unwrap', params: { kek: KEK } }]);
        ok(`aes key wrap format=${f} ${lbl} -> unwrap (Linear)`, lin.ok && P.bytesToHex(P.valueToBytes(lin.value)) === keyHex, lin.ok ? P.bytesToHex(P.valueToBytes(lin.value)) : lin.error.message);
        let g;
        try { g = await L.applyStep('aes_key_unwrap', await L.applyStep('aes_key_wrap', v, pw), { kek: KEK }); } catch (x) { g = x; }
        ok(`aes key wrap format=${f} ${lbl} -> unwrap (Graph)`, !(g instanceof Error) && P.bytesToHex(P.valueToBytes(g)) === keyHex, g instanceof Error ? g.message : 'mismatch');
      }
    }
  }
  // Input equivalence: every byte-capable op gives the same result whether the
  // bytes come from an uploaded file or from text typed with Input = Hex or
  // Input = Base64 (the App turns those into the same bytes value).
  {
    const sample = b256.slice(0, 96);
    const hexTyped = P.bytesToHex(sample);
    const b64Typed = Buffer.from(sample).toString('base64');
    const asFile = () => P.makeBytesValue(sample.slice(), { mime: 'application/octet-stream', name: 'sample.bin' });
    const fromHex = () => P.makeBytesValue(P.hexToBytes(hexTyped));
    const fromB64 = () => P.makeBytesValue(P.base64ToBytes(b64Typed));
    const BYTE_REPR = new Set(['u8', 'latin1', 'bytechars', 'hex', 'base64', 'impl', 'dataurl', 'pemcert']);
    const SKIP_CATS = new Set(['password_cracking']);
    const key = (r) => (r.ok ? (P.isBytesValue(r.value) ? 'B' + P.bytesToHex(r.value.bytes) : 'S' + r.value) : 'E' + r.error.message);
    const timed = (pr) => Promise.race([pr, new Promise((res) => setTimeout(() => res(null), 4000))]);
    const seenOps = new Set(); const diffs = []; let compared = 0;
    for (const o of L.operations) {
      if (seenOps.has(o.id) || SKIP_CATS.has(o.category) || !BYTE_REPR.has(P.classifyOperation(o).repr)) continue;
      seenOps.add(o.id);
      const steps = [{ id: o.id, params: S.defaultParamsFor(o) }];
      const a = await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity }));
      const a2 = a && await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity }));
      if (!a || !a2 || key(a) !== key(a2)) continue; // slow or nondeterministic
      const h1 = await timed(L.runRecipe(fromHex(), steps, { sliceMs: Infinity }));
      const h2 = await timed(L.runRecipe(fromB64(), steps, { sliceMs: Infinity }));
      compared++;
      if (!h1 || !h2 || key(h1) !== key(a) || key(h2) !== key(a)) diffs.push(o.id);
    }
    ok(`File / Hex-typed / Base64-typed input give identical output (${compared} byte-capable ops)`, diffs.length === 0, diffs.join(', '));

    // Bytes reach every op in the form it reads, never as "data:..." text the
    // op would treat as its message / password / names: the pipeline result
    // for a bytes value equals calling the op directly with the same bytes in
    // its native form (hex, Base64, Latin-1 string or Uint8Array). Covers every
    // op whose classification is not an explicit data-URL reader, plus all ops
    // in the signature, MAC, KDF, key-format and post-quantum families.
    const FAMILIES = new Set(['signatures', 'ecc', 'ecc_modern', 'mac', 'kdf', 'key_format', 'postquantum', 'pq_hybrid', 'crypto', 'crypto_advanced', 'hybrid', 'aead', 'block_cipher', 'crypto_legacy']);
    const IMPLICIT_SKIP = new Set(['image', 'audio']); // carrier ops: decoded media, covered by the image / audio checks
    const nk = (v) => {
      if (v == null) return null;
      if (v && v.__err !== undefined) return 'E';
      if (P.isBytesValue(v)) return 'B' + P.bytesToHex(v.bytes);
      if (v instanceof Uint8Array) return 'B' + P.bytesToHex(v);
      const t = typeof v === 'string' ? v : JSON.stringify(v);
      if (/^\s*(\[?error)\b/i.test(t) || /^\{\s*"error"/.test(t)) return 'E';
      return 'S' + t.replace(/^Wrappers removed:.*$/m, '').replace(/\b\d+(\.\d+)? ?ms\b/g, '# ms'); // viewers name the wrapper; timings vary
    };
    const forms = (k) => {
      if (!k || k[0] !== 'S') return [k];
      const c = k.slice(1).replace(/\s+/g, ''); const out = [k];
      if (/^[\u0000-\u00ff]*$/.test(k.slice(1))) out.push('B' + P.bytesToHex(P.latin1ToBytes(k.slice(1)))); // one char per byte
      out.push('B' + P.bytesToHex(new TextEncoder().encode(k.slice(1))));
      if (/^[0-9a-f]*$/i.test(c) && c.length % 2 === 0) out.push('B' + c.toLowerCase());
      try { if (/^[A-Za-z0-9+/=]+$/.test(c)) out.push('B' + P.bytesToHex(P.base64ToBytes(c))); } catch { /* not Base64 */ }
      return out;
    };
    // Raw results are normalised the way the pipeline presents them (objects -> text).
    const rawCall = (o, input, params) => timed(Promise.resolve().then(() => L.applyOperation(o.id, input, params)).then((v) => {
      if (v && typeof v === 'object' && !(v instanceof Uint8Array)) { const n = P.normalizeResult(v); return n.error !== undefined ? { __err: n.error } : n.value; }
      return v;
    }).catch((e) => ({ __err: e.message })));
    // A recovered-bytes result matches a raw text result that lost bytes (U+FFFD).
    const lossy = (k) => (k && k[0] === 'B' ? 'S' + P.utf8Decode(P.hexToBytes(k.slice(1))) : null);
    // Nondeterminism removed: fixed salts / nonces; random-by-design ops are
    // checked by a round trip; keygens ignore their input (listed with the reason).
    const K32 = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    const FIXED = {
      bcrypt_hash: { salt: '000102030405060708090a0b0c0d0e0f', bcryptSaltFormat: 'hex', rounds: 4 },
      argon2_hash: { salt: 'fixedsalt0123456', iterations: 1, memory: 64, parallelism: 1 },
      django_pbkdf2_sha256: { salt: 'fixedsalt', iterations: 1000 },
      phpass_hash: { salt: 'abcdefgh', iterationCountLog2: 7 },
      chacha20_poly1305_encrypt: { key: K32, keyFormat: 'hex', nonce: '000102030405060708090a0b', nonceFormat: 'hex' },
      xchacha20_poly1305_encrypt: { key: K32, keyFormat: 'hex', nonce: '000102030405060708090a0b0c0d0e0f1011121314151617', nonceFormat: 'hex' },
    };
    const ROUNDTRIP = {
      password_encrypt: ['password_decrypt', { password: 'pw-123' }],
      compress_encrypt: ['decrypt_decompress', { password: 'pw-123' }],
      kerberos_encrypt: ['kerberos_decrypt', { key: 'password', keyType: 'AES256' }],
      php_bcrypt_hash: null, // random salt, no salt parameter: same algorithm as bcrypt_hash (fixed salt above)
    };
    const excluded = []; const leaks = []; let covered = 0; let roundTrips = 0;
    for (const o of L.operations) {
      const c = P.classifyOperation(o);
      // Every op that can take bytes; text-category ops read text (their native form is the text itself).
      if ((c.source === 'category' && c.repr === 'text') || IMPLICIT_SKIP.has(c.repr)) continue;
      if (/_keygen$|_generate(_keypair)?$/.test(o.id)) { excluded.push(`${o.id} (keygen: input unused, output is a fresh key)`); continue; }
      if (o.id in ROUNDTRIP) {
        const rt = ROUNDTRIP[o.id];
        if (!rt) { excluded.push(`${o.id} (random salt by design, no salt parameter; covered through bcrypt_hash)`); continue; }
        const r = await timed(L.runRecipe(asFile(), [{ id: o.id, params: rt[1] }, { id: rt[0], params: rt[1] }], { sliceMs: Infinity }));
        roundTrips++;
        ok(`round trip ${o.id} -> ${rt[0]} on bytes`, r && r.ok && P.bytesToHex(P.valueToBytes(r.value)) === hexTyped, r ? (r.ok ? 'mismatch' : r.error.message) : 'slow');
        continue;
      }
      const params = { ...S.defaultParamsFor(o), ...(FIXED[o.id] || {}) };
      const steps = [{ id: o.id, params }];
      if (c.repr === 'impl') {
        // Byte implementations: the result must be the implementation on the exact bytes.
        const r = await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity }));
        covered++;
        let want; try { want = nk(P.BYTES_IMPL[o.id](sample.slice(), params)); } catch { want = 'E'; }
        if (!r || (r.ok ? nk(r.value) : 'E') !== want) leaks.push(`${o.id} [impl]: ${r && r.ok ? 'differs from the byte implementation' : r ? r.error.message : 'slow'}`);
        continue;
      }
      if (o.id === 'asn1_der_decode') { excluded.push('asn1_der_decode (covered by its own tests: OCTET STRING -> exact bytes, other DER -> ASN.1 tree)'); continue; }
      await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity })); // warm-up (lazy packs / caches)
      const a = await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity }));
      const a2 = a && await timed(L.runRecipe(asFile(), steps, { sliceMs: Infinity }));
      if (!a || !a2) { excluded.push(`${o.id} (slow: over 4 s)`); continue; }
      const ka = a.ok ? nk(a.value) : 'E';
      if (ka !== (a2.ok ? nk(a2.value) : 'E')) { leaks.push(`${o.id}: nondeterministic with fixed parameters`); continue; }
      covered++;
      // Text / Latin-1 readers: an ASCII sample (its text form is unambiguous).
      const textual = c.repr === 'text' || c.repr === 'latin1' || c.repr === 'bytechars';
      let native = [hexTyped, b64Typed, P.bytesToLatin1(sample), sample.slice()];
      let kText = ka;
      if (textual) {
        const asc = 'Hello World 0123456789 abcdefghijklmnopqrstuvwxyz';
        const t1 = await timed(L.runRecipe(P.makeBytesValue(new TextEncoder().encode(asc), { mime: 'application/octet-stream', name: 's.bin' }), steps, { sliceMs: Infinity }));
        const t2 = t1 && await timed(L.runRecipe(P.makeBytesValue(new TextEncoder().encode(asc)), steps, { sliceMs: Infinity }));
        if (!t1 || !t2 || (t1.ok ? nk(t1.value) : 'E') !== (t2.ok ? nk(t2.value) : 'E')) { covered--; excluded.push(`${o.id} (nondeterministic on text)`); continue; }
        kText = t1.ok ? nk(t1.value) : 'E';
        native = [asc];
      }
      let match = false;
      for (const inp of native) {
        const r = nk(await rawCall(o, inp, params));
        if (r && (forms(r).includes(kText) || r === lossy(kText) || (r === 'E' && kText === 'E'))) { match = true; break; }
      }
      if (!match) leaks.push(`${o.id} [${o.category}, in=${c.repr}]: ${String(kText).slice(0, 60)}`);
    }
    ok(`bytes never reach an op as data-URL text (${covered} ops compared against their native input form)`, leaks.length === 0, leaks.join('; '));
    console.log(`  data-URL equivalence: ${covered} ops compared, ${roundTrips} round trips; excluded: ${excluded.join(', ') || 'none'}`);
  }

  // Symmetric ciphers x every ciphertext output format x {bytes, text input}
  // x {Linear (runRecipe), Graph (applyStep per node)}: decrypt(encrypt(x)) == x.
  const K16 = '000102030405060708090a0b0c0d0e0f';
  const CIPHERS = [
    ['aes_encrypt', 'aes_decrypt', { key: K16 + '101112131415161718191a1b1c1d1e1f', keyFormat: 'hex' }],
    ['aes_encrypt', 'aes_decrypt', { key: K16, keyFormat: 'hex', mode: 'CBC' }],
    ['aes_encrypt', 'aes_decrypt', { key: K16, keyFormat: 'hex', mode: 'CTR' }],
    ['aes_encrypt', 'aes_decrypt', { key: K16, keyFormat: 'hex', mode: 'ECB' }],
    ['blowfish_encrypt', 'blowfish_decrypt', { key: 'secretkey' }], ['rc4_encrypt', 'rc4_decrypt', { key: 'secretkey' }],
    ['des_encrypt', 'des_decrypt', { key: '0123456789abcdef', keyFormat: 'hex' }],
    ['tripledes_encrypt', 'tripledes_decrypt', { key: '0123456789abcdeffedcba98765432100123456789abcdef', keyFormat: 'hex' }],
    ...['camellia', 'twofish', 'serpent', 'sm4', 'cast5', 'idea', 'rc5', 'rc6', 'aria', 'seed'].map((c) => [`${c}_encrypt`, `${c}_decrypt`, { key: K16 }]),
    ['xor', 'xor', { key: 'k3y' }],
  ];
  const cipherInputs = [['bytes', P.makeBytesValue(b256.slice(0, 300))], ['bom-file', P.makeBytesValue(bomText, { text: true })], ['empty', P.makeBytesValue(new Uint8Array(0))], ['text', 'secret text Za\u017c\u00f3\u0142\u0107']];
  const covered = new Set();
  for (const [e, d, kp] of CIPHERS) {
    const def = S.paramDef(e, 'outputFormat');
    const formats = def && Array.isArray(def.options) ? def.options.map((o) => (typeof o === 'object' ? o.value : o)) : [undefined];
    for (const f of formats) {
      covered.add(`${e}:${f}`);
      const pe = f === undefined ? { ...kp } : { ...kp, outputFormat: f };
      // "Ciphertext only" leaves the IV out: both sides take it from the IV field.
      if (f === 'ciphertext' && kp.mode !== 'ECB') Object.assign(pe, { iv: (kp.mode === 'CBC' || kp.mode === 'CTR') ? K16 : '000102030405060708090a0b', ivFormat: 'hex' });
      for (const [lbl, v] of cipherInputs) {
        const want = h(P.valueToBytes(v));
        // An explicitly chosen text format (hex / Base64) stays text: XOR then
        // needs that encoding decoded before XOR-ing back.
        const dec = e === 'xor' && (f === 'hex' || f === 'base64') && f !== S.paramDefault(e, 'outputFormat') ? [{ id: f === 'hex' ? 'hex_decode' : 'base64_decode' }] : [];
        const lin = await L.runRecipe(v, [{ id: e, params: pe }, ...dec, { id: d, params: { ...pe } }, ...dec]);
        ok(`cipher ${e}${kp.mode ? '/' + kp.mode : ''} format=${f} ${lbl} (Linear)`, lin.ok && h(P.valueToBytes(lin.value)) === want, lin.ok ? 'mismatch' : lin.error.message);
        let g;
        try {
          let x = await L.applyStep(e, v, pe);
          if (dec.length) x = await L.applyStep(dec[0].id, x, {});
          x = await L.applyStep(d, x, { ...pe });
          if (dec.length) x = await L.applyStep(dec[0].id, x, {});
          g = x;
        } catch (x) { g = x; }
        ok(`cipher ${e}${kp.mode ? '/' + kp.mode : ''} format=${f} ${lbl} (Graph)`, !(g instanceof Error) && h(P.valueToBytes(g)) === want, g instanceof Error ? g.message : 'mismatch');
      }
    }
  }
  const uncoveredCiphers = [...P.CIPHERTEXT_OPS].filter((id) => {
    const def = S.paramDef(id, 'outputFormat');
    const formats = def && Array.isArray(def.options) ? def.options.map((o) => (typeof o === 'object' ? o.value : o)) : [undefined];
    return formats.some((f) => !covered.has(`${id}:${f}`));
  });
  ok('every symmetric cipher x output format is covered by the cipher matrix', uncoveredCiphers.length === 0, uncoveredCiphers.join(', '));

  // Every byte-capable encoder / decoder / cipher / compressor / archiver is
  // in a round-trip pair or excluded here with the reason.
  const PAIR_EXCLUDED = {
    pgp_encrypt: 'needs a generated PGP key pair', pgp_decrypt: 'needs a generated PGP key pair',
    rsa_encrypt: 'asymmetric: plaintext limited by the key size', rsa_decrypt: 'asymmetric: plaintext limited by the key size',
    envelope_encrypt: 'needs an RSA public key', envelope_decrypt: 'needs an RSA private key',
    enhanced_envelope_encrypt: 'needs a key pair', enhanced_envelope_decrypt: 'needs a key pair',
    steg_file_extract: 'returns the hidden message, not the carrier',
    lzma2_raw_decompress: 'no compressor in the catalogue', brotli_decompress: 'no compressor in the catalogue',
    amf0_decode: 'AMF0 encodes JSON text, not arbitrary bytes', amf3_decode: 'AMF3 encodes JSON text, not arbitrary bytes',
    avro_decode: 'Avro encodes JSON text, not arbitrary bytes', shellcode_xor_encode: 'one-way: emits an assembly stub listing',
    whitespace_stego_encode: 'hides the message in a whitespace cover text (round trip covered by the stego tests)',
    whitespace_stego_decode: 'reads a whitespace cover text (round trip covered by the stego tests)',
    rsa_oaep_encrypt: 'asymmetric: needs a generated key pair', rsa_oaep_decrypt: 'asymmetric: needs a generated key pair',
    rsa_pkcs1v15_encrypt: 'asymmetric: needs a generated key pair', rsa_pkcs1v15_decrypt: 'asymmetric: needs a generated key pair',
    messagepack_decode: 'structured-data codec: encodes JSON text, not arbitrary bytes', cbor_decode: 'structured-data codec: encodes JSON text, not arbitrary bytes',
    bson_decode: 'structured-data codec: encodes JSON text, not arbitrary bytes', stegaudio_sstv_encode: 'encodes an image into audio',
    utf16_decode: 'text codec (decodes to text); covered by the byte-implementation test', utf16be_decode: 'text codec (decodes to text); covered by the byte-implementation test',
    utf32_decode: 'text codec (decodes to text); covered by the byte-implementation test', utf32be_decode: 'text codec (decodes to text); covered by the byte-implementation test',
  };
  // Extractors / decoders that read a carrier, container or signal: no inverse in the catalogue.
  for (const o of L.operations) if (/(^stegaudio_|_extract$|_audio_decode$|^dtmf_decode$|^gif_colormap_order_decode$)/.test(o.id) && !PAIR_EXCLUDED[o.id]) PAIR_EXCLUDED[o.id] = 'reads a carrier / container / signal; no inverse in the catalogue';
  const inPairs = new Set(Object.values(PAIRS).flatMap((c) => c.map(([id]) => id)));
  const PAIR_RE = /(_encode|_encrypt|_compress|_deflate|_create|_decode|_decrypt|_decompress|_inflate|_extract|^uuencode|^uudecode|^yencode|^ydecode|_wrap|_unwrap)$/;
  const BYTE_REPRS = new Set(['u8', 'latin1', 'hex', 'base64', 'impl', 'bytechars']);
  const uncovered = [...new Set(L.operations.filter((o) => BYTE_REPRS.has(P.classifyOperation(o).repr) && PAIR_RE.test(o.id) && !inPairs.has(o.id) && !PAIR_EXCLUDED[o.id]).map((o) => o.id))];
  ok('every byte-capable codec / cipher / compressor has a round-trip pair', uncovered.length === 0, uncovered.join(', '));

  // Classification listing: every op in a byte-oriented category has a
  // reviewed classification. A new op (or a changed plan) fails until the
  // table is regenerated with UPDATE_SNAPSHOT=1 and reviewed.
  const BYTE_CATS = new Set(['hash', 'checksum', 'hash_advanced', 'mac', 'compression', 'archive', 'crypto', 'crypto_advanced', 'block_cipher', 'crypto_legacy', 'aead', 'hybrid', 'serialization', 'base', 'base_extended', 'binary', 'decimal', 'hex', 'binary_ops', 'primitives', 'binary_analysis', 'document_analysis', 'forensics', 'forensic_artifacts', 'stego_tools', 'steganalysis', 'steganography', 'kdf', 'signatures', 'ecc', 'ecc_modern', 'postquantum', 'pgp', 'password_cracking', 'shellcode', 'bitwise', 'arithmetic', 'networking', 'key_format']);
  const table = {};
  for (const o of L.operations) {
    if (!BYTE_CATS.has(o.category) || table[o.id]) continue;
    const plan = P.operationPlan(o, {});
    table[o.id] = `${o.category}: in=${plan.repr} out=${plan.out || (P.BYTE_PRODUCERS[o.id] ? 'recover' : 'text')}`;
  }
  const snapFile = new URL('./pipeline.classification.json', import.meta.url);
  if (process.env.UPDATE_SNAPSHOT) fs.writeFileSync(snapFile, JSON.stringify(table, null, 1) + '\n');
  const snap = JSON.parse(fs.readFileSync(snapFile));
  const missing = Object.keys(table).filter((id) => !(id in snap));
  const changed = Object.keys(table).filter((id) => id in snap && snap[id] !== table[id]);
  ok('every op in byte-oriented categories is in the reviewed classification table', missing.length === 0, missing.join(', '));
  ok('no classification changed without review', changed.length === 0, changed.map((id) => `${id}: ${snap[id]} -> ${table[id]}`).join('; '));
} finally {
  await server.close();
}

console.log(`\npipeline.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
