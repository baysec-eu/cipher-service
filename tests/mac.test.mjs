// Correctness tests for the MAC suite + extra hash digests (Whirlpool, Tiger).
// Loads the lib exactly as the UI does (applyOperation with named params) via Vite SSR,
// and also loads the primitive module directly to verify against binary-message vectors.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const macs = await server.ssrLoadModule('./src/lib/mac/macs.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function check(name, got, expected) {
  const g = String(got), e = String(expected);
  if (g === e) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   expected: ${e}\n   got:      ${g}`); }
}
function checkTrue(name, cond, detail = '') {
  if (cond) pass++; else { fail++; fails.push(name); console.log(`FAIL ${name} ${detail}`); }
}
const hb = (s) => new Uint8Array(s.replace(/\s/g, '').match(/.{2}/g).map(x => parseInt(x, 16)));
const run = (id, input, params = {}) => applyOperation(id, input, params);

// ======================= NIST SP 800-185 (binary-message primitive vectors) =======================
const KMAC_KEY = '404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F';
check('KMAC128 #1 (S="", L=256)', macs.kmac128(hb('00010203'), KMAC_KEY, '', 256),
  'e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e');
check('KMAC128 #2 (S="My Tagged Application")', macs.kmac128(hb('00010203'), KMAC_KEY, 'My Tagged Application', 256),
  '3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5');
check('KMAC256 #4 (S set, L=512)', macs.kmac256(hb('00010203'), KMAC_KEY, 'My Tagged Application', 512),
  '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd');
check('cSHAKE128 (S="Email Signature")', macs.cshake128(hb('00010203'), 'Email Signature', 256),
  'c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5');
check('ParallelHash128 #1 (B=8)', macs.parallelhash128(hb('000102030405060710111213141516172021222324252627'), 8, '', 256),
  'ba8dc1d1d979331d3f813603c67f72609ab5e44b94a0b8f9af46514454a2b4f5');

// TupleHash via a text input whose newline split matches the tuple; we only assert it runs + is stable.
checkTrue('TupleHash128 runs (hex output)', /^[0-9a-f]{64}$/.test(macs.tuplehash128('abc\ndef', '', 256)));

// ======================= RFC 8439 / 4493 / 4231 (ASCII-message, full applyOperation path) =======================
check('Poly1305 (RFC 8439 2.5.2)',
  await run('poly1305', 'Cryptographic Forum Research Group', { polyKey: '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b' }),
  'a8061dc1305136c6c22b8baf0c0127a9');
check('AES-CMAC empty (RFC 4493)',
  await run('aes_cmac', '', { macKey: '2b7e151628aed2a6abf7158809cf4f3c' }),
  'bb1d6929e95937287fa37d129b756746');
// CMAC with a binary message must be verified at the primitive (message is not printable ASCII).
check('AES-CMAC 16B msg (RFC 4493)', macs.aesCmac(hb('6bc1bee22e409f96e93d7e117393172a'), '2b7e151628aed2a6abf7158809cf4f3c'),
  '070a16b46b4d4144f79bdd9dd04a287c');
check('AES-CMAC 40B msg (RFC 4493)',
  macs.aesCmac(hb('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411'), '2b7e151628aed2a6abf7158809cf4f3c'),
  'dfa66747de9ae63030ca32611497c827');
check('GMAC empty AAD (NIST CAVP)', macs.gmac(new Uint8Array(0), '11754cd72aec309bf52f7687212e8957', '3c819d9a9bed087615030b65'),
  '250327c674aaf477aef2675748cf6971');

// HMAC completeness (RFC 4231 case 2 uses ASCII key "Jefe")
check('HMAC-SHA224 (RFC 4231 #2)', await run('hmac_sha224', 'what do ya want for nothing?', { key: 'Jefe' }),
  'a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44');
check('HMAC-SHA384 (RFC 4231 #2)', await run('hmac_sha384', 'what do ya want for nothing?', { key: 'Jefe' }),
  'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649');
// HMAC-SHA3-256 NIST sample: key = 0x0b * 32 (each byte 0x0b, a single UTF-8 char), msg "Hi There".
check('HMAC-SHA3-256 (NIST 0x0b*32,"Hi There")',
  await run('hmac_sha3_256', 'Hi There', { key: '\x0b'.repeat(32) }),
  '8aa94ca788d56dccf58d1e05d754e27a2ccd5c5d11740ac555f0f6d1dd1892c6');

// ======================= SipHash-2-4 (Aumasson/Bernstein reference vectors.h) =======================
const SIP_KEY = '000102030405060708090a0b0c0d0e0f';
check('SipHash-2-4 empty', macs.siphash24(new Uint8Array(0), SIP_KEY), '310e0edd47db6f72');
check('SipHash-2-4 1 byte', macs.siphash24(new Uint8Array([0]), SIP_KEY), 'fd67dc93c539f874');
check('SipHash-2-4 15 bytes', macs.siphash24(new Uint8Array(Array.from({ length: 15 }, (_, i) => i)), SIP_KEY), 'e545be4961ca29a1');

// ======================= Whirlpool (ISO/IEC 10118-3) =======================
check('Whirlpool("")', await run('whirlpool', ''),
  '19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3');
check('Whirlpool("abc")', await run('whirlpool', 'abc'),
  '4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5');
check('Whirlpool(fox)', await run('whirlpool', 'The quick brown fox jumps over the lazy dog'),
  'b97de512e91e3828b40d2b0fdce9ceb3c4a71f9bea8d88e75c4fa854df36725fd2b52eb6544edcacd6f8beddfea403cb55ae31f03ad62a5ef54e42ee82c3fb35');

// ======================= Tiger / Tiger2 (Anderson/Biham) =======================
check('Tiger("")', await run('tiger', ''), '3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3');
check('Tiger("abc")', await run('tiger', 'abc'), '2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93');
check('Tiger("Tiger")', await run('tiger', 'Tiger'), 'dd00230799f5009fec6debc838bb6a27df2b9d6f110c7937');
check('Tiger2("abc")', await run('tiger2', 'abc'), 'f68d7bc5af4b43a06e048d7829560d4a9415658bb0b1f3bf');
check('Tiger2("Tiger")', await run('tiger2', 'Tiger'), 'fe40798b8eb937fd977608930548d6a894c20b04cbef7a42');

// ======================= Defaults omitted (exercise prefilled defaults) =======================
// KMAC128 with only macKey; default L=256, S="" -> same as explicit.
check('KMAC128 defaults vs explicit',
  await run('kmac128', 'hello', { macKey: '0011223344556677' }),
  await run('kmac128', 'hello', { macKey: '0011223344556677', customization: '', outputBits: 256 }));
// cSHAKE128 default output.
checkTrue('cSHAKE128 default runs', /^[0-9a-f]{64}$/.test(await run('cshake128', 'data', {})));
// ParallelHash default blockSize.
check('ParallelHash128 default B=8 vs explicit',
  await run('parallelhash128', 'some longer data for parallel hashing', {}),
  await run('parallelhash128', 'some longer data for parallel hashing', { blockSize: 8, outputBits: 256 }));
// poly1305 empty message (ASCII) via applyOperation vs primitive.
check('Poly1305 empty msg',
  await run('poly1305', '', { polyKey: '0'.repeat(64) }),
  macs.poly1305Mac('', '0'.repeat(64)));

// ======================= Wiring: applyOperation == primitive for ASCII messages =======================
check('kmac256 op == primitive',
  await run('kmac256', 'authenticate me', { macKey: 'aabbccdd', customization: 'ctx', outputBits: 512 }),
  macs.kmac256('authenticate me', 'aabbccdd', 'ctx', 512));
check('gmac op == primitive',
  await run('gmac', 'header data', { macKey: '11754cd72aec309bf52f7687212e8957', macIv: '3c819d9a9bed087615030b65' }),
  macs.gmac('header data', '11754cd72aec309bf52f7687212e8957', '3c819d9a9bed087615030b65'));
check('siphash op == primitive',
  await run('siphash', 'flood me', { macKey: SIP_KEY }),
  macs.siphash24('flood me', SIP_KEY));

// ======================= Edge: unicode / binary-hex input handling =======================
check('Whirlpool unicode stable', await run('whirlpool', 'café'), await run('whirlpool', 'café'));
checkTrue('kmac128 unicode runs', /^[0-9a-f]{64}$/.test(await run('kmac128', 'wężyk ąćę', { macKey: 'ff' })));

// ======================= Error paths (clear errors, not silent wrong output) =======================
let threw = false;
try { await run('poly1305', 'x', { polyKey: 'ab' }); } catch (e) { threw = /32-byte/.test(e.message); }
checkTrue('Poly1305 rejects short key', threw);
threw = false;
try { await run('aes_cmac', 'x', { macKey: 'abcd' }); } catch (e) { threw = /16\/24\/32/.test(e.message); }
checkTrue('AES-CMAC rejects bad key length', threw);
threw = false;
try { await run('siphash', 'x', { macKey: 'ab' }); } catch (e) { threw = /16-byte/.test(e.message); }
checkTrue('SipHash rejects short key', threw);

console.log(`\nMAC suite: ${pass} passed, ${fail} failed`);
if (fail) console.log('Failed:', fails.join(', '));
await server.close();
process.exit(fail ? 1 : 0);
