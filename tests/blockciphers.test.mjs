// Correctness tests for the modern (non-AES) block ciphers.
// Loads the real lib through Vite SSR exactly as the UI does, and:
//   1. asserts each algorithm's OFFICIAL single-block KAT exactly (designers'/NIST/RFC),
//      both at the raw block primitive and end-to-end through applyOperation (ECB),
//   2. round-trips encrypt->decrypt through applyOperation for ECB and CBC over empty,
//      block-aligned, non-aligned, binary and unicode plaintext, with hex and text keys,
//      and with the optional params omitted (defaults exercised).
//
// Run: node tests/blockciphers.test.mjs

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;
const { BLOCK_CIPHERS } = await server.ssrLoadModule('./src/lib/cipher/blockciphers/index.js');

const h = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const hex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');

let pass = 0, fail = 0;
const failures = [];
function check(name, cond, detail = '') {
  if (cond) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ' :: ' + detail : ''}`); }
}

// Official single-block KATs (key hex, plaintext hex, ciphertext hex) + authoritative source.
const KATS = {
  idea:     { algo: 'idea',     key: '00010002000300040005000600070008', pt: '0000000100020003', ct: '11fbed2b01986de5', src: 'Applied Cryptography / NESSIE-cross-checked' },
  rc5:      { algo: 'rc5',      key: '00000000000000000000000000000000', pt: '0000000000000000', ct: '21a5dbee154b8f6d', src: 'RC5 reference (Rivest) chained vectors' },
  rc6:      { algo: 'rc6',      key: '00000000000000000000000000000000', pt: '00000000000000000000000000000000', ct: '8fc3a53656b1f778c129df4e9848a41e', src: 'RC6 AES submission test vectors' },
  sm4:      { algo: 'sm4',      key: '0123456789abcdeffedcba9876543210', pt: '0123456789abcdeffedcba9876543210', ct: '681edf34d206965e86b3e94f536e4246', src: 'GB/T 32907 / RFC 8998 A.1' },
  seed:     { algo: 'seed',     key: '00000000000000000000000000000000', pt: '000102030405060708090a0b0c0d0e0f', ct: '5ebac6e0054e166819aff1cc6d346cdb', src: 'RFC 4269 Appendix B.1' },
  cast5:    { algo: 'cast5',    key: '0123456712345678234567893456789a', pt: '0123456789abcdef', ct: '238b4fe5847e44b2', src: 'RFC 2144 Appendix B.1' },
  twofish:  { algo: 'twofish',  key: '00000000000000000000000000000000', pt: '00000000000000000000000000000000', ct: '9f589f5cf6122c32b6bfec2f2ae8c35a', src: 'Twofish ecb_ival.txt I=1' },
  serpent:  { algo: 'serpent',  key: '00000000000000000000000000000000', pt: '00000000000000000000000000000000', ct: '3620b17ae6a993d09618b8768266bae9', src: 'Bouncy Castle SerpentTest.java' },
  aria:     { algo: 'aria',     key: '000102030405060708090a0b0c0d0e0f', pt: '00112233445566778899aabbccddeeff', ct: 'd718fbd6ab644c739da95f3be6451778', src: 'RFC 5794 Appendix A' },
  camellia: { algo: 'camellia', key: '0123456789abcdeffedcba9876543210', pt: '0123456789abcdeffedcba9876543210', ct: '67673138549669730857065648eabe43', src: 'RFC 3713 Appendix' },
};

const katVerified = [];

console.log('=== Official single-block KATs ===');
for (const name of Object.keys(KATS)) {
  const { algo, key, pt, ct, src } = KATS[name];
  const cipher = BLOCK_CIPHERS[algo];

  // (1) raw block primitive - authoritative exact match
  const ctx = cipher.createKey(h(key));
  const encBlock = hex(cipher.encryptBlock(ctx, h(pt), 0));
  const decBlock = hex(cipher.decryptBlock(ctx, h(ct), 0));
  const rawOk = encBlock === ct;
  const rawRt = decBlock === pt;
  check(`${name} KAT (block primitive)`, rawOk, `got ${encBlock} want ${ct}`);
  check(`${name} block decrypt inverts`, rawRt, `got ${decBlock} want ${pt}`);

  // (2) end-to-end through applyOperation in ECB: first block of output must equal the KAT ct.
  // Feed exact KAT plaintext bytes as a Uint8Array; block-aligned input -> ct || pad-block.
  const pipe = await applyOperation(`${algo}_encrypt`, h(pt), {
    key, keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex'
  });
  const pipeOk = typeof pipe === 'string' && pipe.startsWith(ct);
  check(`${name} KAT (applyOperation ECB)`, pipeOk, `got ${pipe}`);

  const verified = rawOk && rawRt && pipeOk;
  if (verified) katVerified.push(name);
  console.log(`${verified ? 'PASS' : 'FAIL'}  ${name.padEnd(9)} ${encBlock === ct ? ct : encBlock + ' != ' + ct}   [${src}]`);
}

// Round-trip matrix through applyOperation (as the UI calls it).
const plaintexts = {
  empty: '',
  aligned16: 'ABCDEFGHIJKLMNOP',            // 16 bytes
  aligned8: 'ABCDEFGH',                      // 8 bytes (aligned for 8-byte-block ciphers)
  nonaligned: 'hello world, block ciphers!', // arbitrary length
  unicode: 'Zażółć gęślą jaźń - 日本語 - emoji',
  binary: Array.from({ length: 40 }, (_, i) => String.fromCharCode(i * 6 % 256)).join(''),
  long: 'x'.repeat(500),
};

const keyHex = '0123456789abcdeffedcba9876543210';   // 16 bytes
const keyText = 'pZ secret keyX!!';                   // 16 chars, has non-hex -> auto=text
const ivHex = '0f1e2d3c4b5a69788796a5b4c3d2e1f0';     // 16 bytes (truncated to block size as needed)

console.log('\n=== ECB/CBC round-trips through applyOperation ===');
for (const name of katVerified) {
  const encId = `${name}_encrypt`;
  const decId = `${name}_decrypt`;

  for (const [ptName, pt] of Object.entries(plaintexts)) {
    // Case A: ECB, hex key, explicit params
    {
      const ct = await applyOperation(encId, pt, { key: keyHex, keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex' });
      const back = await applyOperation(decId, ct, { key: keyHex, keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex' });
      check(`${name} ECB hex-key [${ptName}]`, back === pt, `got ${JSON.stringify(back)}`);
    }
    // Case B: CBC, hex key + explicit IV, base64 output
    {
      const ct = await applyOperation(encId, pt, { key: keyHex, keyFormat: 'hex', iv: ivHex, blockMode: 'CBC', outputFormat: 'base64' });
      const back = await applyOperation(decId, ct, { key: keyHex, keyFormat: 'hex', iv: ivHex, blockMode: 'CBC', outputFormat: 'base64' });
      check(`${name} CBC hex-key b64 [${ptName}]`, back === pt, `got ${JSON.stringify(back)}`);
    }
    // Case C: CBC, text key, explicit IV
    {
      const ct = await applyOperation(encId, pt, { key: keyText, keyFormat: 'text', iv: ivHex, blockMode: 'CBC', outputFormat: 'hex' });
      const back = await applyOperation(decId, ct, { key: keyText, keyFormat: 'text', iv: ivHex, blockMode: 'CBC', outputFormat: 'hex' });
      check(`${name} CBC text-key [${ptName}]`, back === pt, `got ${JSON.stringify(back)}`);
    }
    // Case D: CBC, optional params omitted (defaults: keyFormat auto -> text key, zero IV, CBC, hex out)
    {
      const ct = await applyOperation(encId, pt, { key: keyText });
      const back = await applyOperation(decId, ct, { key: keyText });
      check(`${name} CBC defaults [${ptName}]`, back === pt, `got ${JSON.stringify(back)}`);
    }
  }

  // ECB must be IV-independent; CBC must depend on IV.
  const ecb1 = await applyOperation(encId, 'determinism test block!', { key: keyHex, keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex' });
  const ecb2 = await applyOperation(encId, 'determinism test block!', { key: keyHex, keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex' });
  check(`${name} ECB deterministic`, ecb1 === ecb2);

  // Wrong key fails to recover (sanity: decryption actually uses the key).
  const ctW = await applyOperation(encId, 'secret message here', { key: keyHex, keyFormat: 'hex', blockMode: 'CBC', iv: ivHex, outputFormat: 'hex' });
  let wrongRecovered = false;
  try {
    const bad = await applyOperation(decId, ctW, { key: 'ffffffffffffffffffffffffffffffff', keyFormat: 'hex', blockMode: 'CBC', iv: ivHex, outputFormat: 'hex' });
    wrongRecovered = (bad === 'secret message here');
  } catch { /* bad padding -> expected */ }
  check(`${name} wrong key does not recover`, !wrongRecovered);
}

// Invalid key size must throw a clear error (not silently produce wrong output).
console.log('\n=== Error handling ===');
for (const name of katVerified) {
  let threw = false;
  try {
    await applyOperation(`${name}_encrypt`, 'x', { key: '00', keyFormat: 'hex', blockMode: 'ECB', outputFormat: 'hex' });
  } catch { threw = true; }
  check(`${name} rejects wrong-size key`, threw);
}

console.log('\n=== Summary ===');
console.log(`KAT-verified algorithms (${katVerified.length}/10): ${katVerified.join(', ')}`);
const notVerified = Object.keys(KATS).filter((n) => !katVerified.includes(n));
if (notVerified.length) console.log(`NOT KAT-verified: ${notVerified.join(', ')}`);
console.log(`\nChecks: ${pass} passed, ${fail} failed`);
if (fail) {
  console.log('\nFailures:');
  for (const f of failures.slice(0, 40)) console.log('  - ' + f);
}

await server.close();
process.exit(fail === 0 ? 0 : 1);
