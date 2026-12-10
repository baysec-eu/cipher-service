// Keyed BLAKE2b / BLAKE2s, BLAKE3 keyed_hash / derive_key.
//
// Vectors:
//   BLAKE2b / BLAKE2s: BLAKE2 repo blake2b-kat.txt / blake2s-kat.txt keyed
//     entries (key = 00 01 02 ... 3f / ... 1f, in = "" and in = 00); confirmed
//     with python3 hashlib.blake2b / blake2s(key=...).
//   BLAKE3: test_vectors.json (key "whats the Elvish word for friend", context
//     "BLAKE3 2019-12-27 16:29:52 test vectors context", input byte i = i % 251)
//     for input lengths 0, 1 and 1025, first 32 bytes; confirmed with an
//     independent port of the BLAKE3 Python reference implementation.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const run = async (id, input, params) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const hexRange = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i)).toString('hex');
const tv = (n) => Uint8Array.from({ length: n }, (_, i) => i % 251);

const quiet = console.error;
console.error = () => {};
try {
  // BLAKE2 KAT (keyed)
  const k64 = { blakeKey: hexRange(64), blakeKeyFormat: 'hex' };
  const k32 = { blakeKey: hexRange(32), blakeKeyFormat: 'hex' };
  check('BLAKE2b KAT keyed in=""', (await run('blake2b_keyed', '', k64)) === '10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568');
  check('BLAKE2b KAT keyed in=00', (await run('blake2b_keyed', new Uint8Array([0]), k64)) === '961f6dd1e4dd30f63901690c512e78e4b45e4742ed197c3c5e45c549fd25f2e4187b0bc9fe30492b16b0d0bc4ef9b0f34c7003fac09a5ef1532e69430234cebd');
  check('BLAKE2s KAT keyed in=""', (await run('blake2s_keyed', '', k32)) === '48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49');
  check('BLAKE2s KAT keyed in=00', (await run('blake2s_keyed', new Uint8Array([0]), k32)) === '40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1');
  // python3: hashlib.blake2b(b'abc', key=b'secret', digest_size=32)
  check('BLAKE2b text key, 32-byte output', (await run('blake2b_keyed', 'abc', { blakeKey: 'secret', blake2bOutLen: 32 })) === 'e23c35713e7249f369b7c6f60291c0af9d6ac0231d80f46e13b1313fe7f4a4d5');
  check('BLAKE2b key as Base64', (await run('blake2b_keyed', 'abc', { blakeKey: Buffer.from('secret').toString('base64'), blakeKeyFormat: 'base64', blake2bOutLen: 32 })) === 'e23c35713e7249f369b7c6f60291c0af9d6ac0231d80f46e13b1313fe7f4a4d5');
  check('BLAKE2b key over 64 bytes is an error', /at most 64/.test(await run('blake2b_keyed', 'x', { blakeKey: hexRange(65), blakeKeyFormat: 'hex' })));
  check('BLAKE2s key over 32 bytes is an error', /at most 32/.test(await run('blake2s_keyed', 'x', { blakeKey: hexRange(33), blakeKeyFormat: 'hex' })));
  check('empty key is an error', /Key is required/.test(await run('blake2b_keyed', 'x', { blakeKey: '' })));
  check('BLAKE2s output length 33 is an error', /THROW|must be/.test(await run('blake2s_keyed', 'x', { ...k32, blake2sOutLen: 33 })));

  // BLAKE3 test_vectors.json
  const K = 'whats the Elvish word for friend';
  const C = 'BLAKE3 2019-12-27 16:29:52 test vectors context';
  const KEYED = { 0: '92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26', 1: '6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b', 1025: '357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69' };
  const DERIVE = { 0: '2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d', 1: 'b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c', 1025: 'effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb' };
  for (const n of [0, 1, 1025]) {
    check(`BLAKE3 keyed_hash len ${n}`, (await run('blake3_keyed', tv(n), { blakeKey: K })) === KEYED[n]);
    check(`BLAKE3 derive_key len ${n}`, (await run('blake3_derive_key', tv(n), { blake3Context: C })) === DERIVE[n]);
  }
  check('BLAKE3 keyed key as hex', (await run('blake3_keyed', tv(1), { blakeKey: Buffer.from(K).toString('hex'), blakeKeyFormat: 'hex' })) === KEYED[1]);
  const x64 = await run('blake3_keyed', 'abc', { blakeKey: K, blake3OutLen: 64 });
  check('BLAKE3 keyed 64-byte XOF output (reference impl)', x64 === '157f8b4b104070014ab0b3b7aff364f794e010e92b1c976318e892f380b534067477f299b2ddd5c51c2563b8ab76772b8f78ffad9d8c2513538fa83b2d9cdea8', x64);
  check('BLAKE3 key must be 32 bytes', /exactly 32/.test(await run('blake3_keyed', 'x', { blakeKey: 'short' })));
  check('BLAKE3 derive_key needs a context', /Context is required/.test(await run('blake3_derive_key', 'x', { blake3Context: '' })));

  // schema
  check('key is secret', S.secretMode('blake2b_keyed', 'blakeKey') === true && S.secretMode('blake3_keyed', 'blakeKey') === true);
  check('defaults: 64 / 32 / 32', S.paramDefault('blake2b_keyed', 'blake2bOutLen') === 64 && S.paramDefault('blake2s_keyed', 'blake2sOutLen') === 32 && S.paramDefault('blake3_keyed', 'blake3OutLen') === 32);
} finally {
  console.error = quiet;
  console.log(`\nblakeKeyed.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
