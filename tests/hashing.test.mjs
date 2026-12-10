// Correctness tests for HASHING + KDF + PASSWORD CRACKING area.
// Loads the lib exactly as the UI does (applyOperation with named params) via Vite SSR.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import nodeCrypto from 'crypto';
import bcryptjs from 'bcryptjs';
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js';
import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';

// Polyfill browser APIs (same as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { operations, applyOperation } = mod;

const toHex = (buf) => Buffer.from(buf).toString('hex');

let pass = 0, fail = 0;
const fails = [];
function check(name, got, expected) {
  const g = String(got);
  const e = String(expected);
  if (g === e) { pass++; }
  else { fail++; fails.push({ name, expected: e, got: g }); console.log(`FAIL ${name}\n   expected: ${e}\n   got:      ${g}`); }
}
function checkTrue(name, cond, detail='') {
  if (cond) pass++; else { fail++; fails.push({ name, expected: 'true', got: 'false ' + detail }); console.log(`FAIL ${name} ${detail}`); }
}
async function run(id, input, params = {}) {
  return await applyOperation(id, input, params);
}

// ---------- Basic cryptographic hashes ----------
check('md5("")', await run('md5', ''), 'd41d8cd98f00b204e9800998ecf8427e');
check('md5("abc")', await run('md5', 'abc'), '900150983cd24fb0d6963f7d28e17f72');
check('md5 unicode (café)', await run('md5', 'café'), nodeCrypto.createHash('md5').update('café','utf8').digest('hex'));
check('md5 long', await run('md5', 'a'.repeat(1000)), nodeCrypto.createHash('md5').update('a'.repeat(1000)).digest('hex'));

check('sha1("abc")', await run('sha1', 'abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
check('sha1 unicode', await run('sha1', 'über'), nodeCrypto.createHash('sha1').update('über','utf8').digest('hex'));
check('sha256("abc")', await run('sha256', 'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('sha256 unicode', await run('sha256', '日本語'), nodeCrypto.createHash('sha256').update('日本語','utf8').digest('hex'));
check('sha384("abc")', await run('sha384', 'abc'), 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7');
check('sha512("abc")', await run('sha512', 'abc'), 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');

// ---------- SHA3 / Keccak ----------
check('sha3_224("")', await run('sha3_224', ''), '6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7');
check('sha3_256("")', await run('sha3_256', ''), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
check('sha3_256("abc")', await run('sha3_256', 'abc'), '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
check('sha3_384("")', await run('sha3_384', ''), '0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004');
check('sha3_512("")', await run('sha3_512', ''), 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26');
check('keccak_256("")', await run('keccak_256', ''), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
check('keccak_256("abc")', await run('keccak_256', 'abc'), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
check('keccak_512("")', await run('keccak_512', ''), '0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e');

// ---------- BLAKE ----------
check('blake2b default("")', await run('blake2b', ''), '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce');
check('blake2b("abc")', await run('blake2b', 'abc'), 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923');
check('blake2s default("")', await run('blake2s', ''), '69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9');
check('blake2s("abc")', await run('blake2s', 'abc'), '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982');
check('blake3 default("")', await run('blake3', ''), 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');
check('blake3("abc")', await run('blake3', 'abc'), '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');

// ---------- SHAKE ----------
check('shake128 len32("")', await run('shake128', '', { outputLength: 32 }), '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');
check('shake256 len64("")', await run('shake256', '', { outputLength: 64 }), '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be');
check('shake128 default-params', await run('shake128', ''), '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');

// ---------- RIPEMD-160 ----------
check('ripemd160("")', await run('ripemd160', ''), '9c1185a5c5e9fc54612808977ee8f548b2258d31');
check('ripemd160("abc")', await run('ripemd160', 'abc'), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');

// ---------- Checksums ----------
check('crc32("")', await run('crc32', ''), '00000000');
check('crc32 fox', await run('crc32', 'The quick brown fox jumps over the lazy dog'), '414fa339');
check('crc32("abc")', await run('crc32', 'abc'), '352441c2');
check('adler32("Wikipedia")', await run('adler32', 'Wikipedia'), '11e60398');
check('fletcher16("abcde")', await run('fletcher16', 'abcde'), 'c8f0');
check('crc16 default present', typeof (await run('crc16', 'abc')), 'string');
check('crc8 default present', typeof (await run('crc8', 'abc')), 'string');

// ---------- NTLM / LM / MD4 (MD4 may be unregistered) ----------
check('ntlm("")', await run('ntlm', ''), '31d6cfe0d16ae931b73c59d7e0c089c0');
check('ntlm("password")', await run('ntlm', 'password'), '8846f7eaee8fb117ad06bdd830b7586c');

// ---------- MySQL ----------
check('mysql PASSWORD("password")', await run('mysql', 'password'), '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19');
check('mysql_old OLD_PASSWORD("password")', await run('mysql_old', 'password'), '5d2e19393cc5ef67');

// ---------- KDF derive (expect hex output) ----------
// PBKDF2-HMAC-SHA1 RFC 6070
check('pbkdf2 sha1 c=1 (RFC6070)', await run('pbkdf2_derive', 'password', { salt: 'salt', iterations: 1, keyLength: 20, hash: 'SHA-1' }), '0c60c80f961f0e71f3a9b524af6012062fe037a6');
check('pbkdf2 sha1 c=2 (RFC6070)', await run('pbkdf2_derive', 'password', { salt: 'salt', iterations: 2, keyLength: 20, hash: 'SHA-1' }), 'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957');
// PBKDF2-SHA256 cross-check with Node
check('pbkdf2 sha256 crosscheck', await run('pbkdf2_derive', 'passwd', { salt: 'salt', iterations: 4096, keyLength: 32, hash: 'SHA-256' }), nodeCrypto.pbkdf2Sync('passwd','salt',4096,32,'sha256').toString('hex'));
// scrypt RFC 7914 vector
check('scrypt RFC7914 N16 r1 p1', await run('scrypt_derive', '', { salt: '', N: 16, r: 1, p: 1, keyLength: 64 }), '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906');
check('scrypt crosscheck noble', await run('scrypt_derive', 'password', { salt: 'NaCl', N: 1024, r: 8, p: 1, keyLength: 32 }), toHex(nobleScrypt('password','NaCl',{N:1024,r:8,p:1,dkLen:32})));
// HKDF cross-check with Node hkdfSync (SHA-256)
check('hkdf sha256 crosscheck', await run('hkdf_derive', 'secretkey', { salt: 'salt', info: 'info', length: 32, hash: 'SHA-256' }), toHex(nodeCrypto.hkdfSync('sha256', Buffer.from('secretkey'), Buffer.from('salt'), Buffer.from('info'), 32)));
// Argon2 derive cross-check with noble argon2id
check('argon2id derive crosscheck', await run('argon2_derive', 'password', { salt: 'somesalt1234', iterations: 2, memory: 256, parallelism: 1, keyLength: 32, variant: 'argon2id' }), toHex(nobleArgon2id('password','somesalt1234',{t:2,m:256,p:1,dkLen:32})));

// ---------- Password hashing ops ----------
// scrypt_hash: must be REAL scrypt (verify against noble)
{
  const out = await run('scrypt_hash', 'password', { salt: 'salt', N: 1024, r: 8, p: 1 });
  const expectedHex = toHex(nobleScrypt('password','salt',{N:1024,r:8,p:1,dkLen:32}));
  checkTrue('scrypt_hash is real scrypt', String(out).includes(expectedHex), `out=${out} expectedHex=${expectedHex}`);
}
// argon2_hash: must be REAL argon2id (decode the PHC base64 hash field and verify against noble)
{
  const out = String(await run('argon2_hash', 'password', { salt: 'somesalt1234', iterations: 2, memory: 256, parallelism: 1 }));
  const expectedHex = toHex(nobleArgon2id('password','somesalt1234',{t:2,m:256,p:1,dkLen:32}));
  const b64 = out.split('$').pop();
  const gotHex = Buffer.from(b64, 'base64').toString('hex');
  checkTrue('argon2_hash is real argon2id', gotHex === expectedHex, `out=${out} gotHex=${gotHex}`);
  checkTrue('argon2_hash PHC format', /^\$argon2id\$v=19\$m=256,t=2,p=1\$/.test(out), `out=${out}`);
}
// bcrypt_hash: must verify with bcryptjs
{
  const out = await run('bcrypt_hash', 'secretpw', { rounds: 5 });
  checkTrue('bcrypt_hash format', /^\$2[abxy]\$\d\d\$/.test(String(out)), `out=${out}`);
  checkTrue('bcrypt_hash verifies', bcryptjs.compareSync('secretpw', String(out)), `out=${out}`);
  checkTrue('bcrypt_hash wrong pw fails', !bcryptjs.compareSync('wrongpw', String(out)));
}

// ---------- HMAC (may be unregistered until added) ----------
const hmacCases = [
  ['hmac_md5', '750c783e6ab0b503eaa86e310a5db738'],
  ['hmac_sha1', 'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79'],
  ['hmac_sha256', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'],
  ['hmac_sha512', '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737'],
];
const hasOp = (id) => operations.some(o => o.id === id);
for (const [id, expected] of hmacCases) {
  if (!hasOp(id)) { console.log(`SKIP ${id} (not registered)`); continue; }
  check(`${id} RFC vector`, await run(id, 'what do ya want for nothing?', { key: 'Jefe' }), expected);
}
// md4 / lm if registered
if (hasOp('md4')) {
  check('md4("")', await run('md4', ''), '31d6cfe0d16ae931b73c59d7e0c089c0');
  check('md4("abc")', await run('md4', 'abc'), 'a448017aaf21d8525fc10ae87aa6729d');
} else console.log('SKIP md4 (not registered)');
if (hasOp('lm')) {
  check('lm("")', String(await run('lm', '')).toLowerCase(), 'aad3b435b51404eeaad3b435b51404ee');
  check('lm("password")', String(await run('lm', 'password')).toLowerCase(), 'e52cac67419a9a224a3b108f3fa6cb6d');
} else console.log('SKIP lm (not registered)');
if (hasOp('postgres_md5')) {
  check('postgres_md5', String(await run('postgres_md5', 'secret', { username: 'postgres' })).toLowerCase(),
    'md5' + nodeCrypto.createHash('md5').update('secretpostgres').digest('hex'));
} else console.log('SKIP postgres_md5 (not registered)');

// ---------- NTLMv1 / NTLMv2 (registered, challenge-response) ----------
// NT hash anchor (MS-NLMP / classic SMB example): NTLM("SecREt01") = cd06ca7c...
check('ntlm("SecREt01")', await run('ntlm', 'SecREt01'), 'cd06ca7c7e10c99b1d33b7485a2ed808');
{
  const r1 = await run('ntlmv1', 'password', { username: 'user', domain: 'DOMAIN', challenge: '1122334455667788' });
  checkTrue('ntlmv1 returns string', typeof r1 === 'string', `type=${typeof r1}`);
  const r1b = await run('ntlmv1', 'password', { username: 'user', domain: 'DOMAIN', challenge: '1122334455667788' });
  checkTrue('ntlmv1 deterministic', String(r1) === String(r1b));
  // Authoritative NetNTLMv1 NT-response vector (password SecREt01, challenge 0123456789abcdef)
  const nt1 = await server.ssrLoadModule('./src/lib/hashing/hashNtlmv1.js');
  check('NetNTLMv1 NT-response (MS-NLMP)', nt1.ntlmv1NtResponse('SecREt01', '0123456789abcdef').toLowerCase(), '25a98c1c31e81847466b29b2df4680f39958fb8c213a9cc6');
}
{
  const r2 = await run('ntlmv2', 'password', { username: 'user', domain: 'DOMAIN', serverChallenge: '1122334455667788', clientChallenge: 'aabbccddeeff0011' });
  checkTrue('ntlmv2 returns string', typeof r2 === 'string', `type=${typeof r2}`);
  checkTrue('ntlmv2 line shape', /^user::DOMAIN:1122334455667788:[0-9a-f]{32}:[0-9a-f]+$/.test(String(r2)), `r2=${r2}`);
  // Authoritative NTOWFv2 key vector (MS-NLMP 4.2.4.1.1): User/Domain/Password
  const nt2 = await server.ssrLoadModule('./src/lib/hashing/hashNtlmv2.js');
  check('NTOWFv2 key (MS-NLMP)', String(await nt2.ntlmv2Key('User', 'Password', 'Domain')).toLowerCase(), '0c868a403bfd7a93a3001ef22ef02e3f');
}

// ---------- Added digests (coordinator request) ----------
check('sha224("abc")', await run('sha224', 'abc'), '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7');
check('sha512_256("abc")', await run('sha512_256', 'abc'), '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23');
check('sha512_224("abc")', await run('sha512_224', 'abc'), '4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa');
check('sm3("abc")', await run('sm3', 'abc'), '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0');
check('sm3("")', await run('sm3', ''), '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b');
check('xxh32("") seed0', await run('xxh32', ''), '02cc5d05');
check('xxh32("abc") seed0', await run('xxh32', 'abc'), '32d153ff');
check('xxh64("") seed0', await run('xxh64', ''), 'ef46db3751d8e999');
check('xxh64("abc") seed0', await run('xxh64', 'abc'), '44bc2cf5ad770999');
check('murmur3_x86_32("abc")', await run('murmur3_x86_32', 'abc'), 'b3dd93fa');
check('murmur3_x86_32(fox)', await run('murmur3_x86_32', 'The quick brown fox jumps over the lazy dog'), '2e4ff723');

// ---------- Password-hash formats ----------
{
  const dj = String(await run('django_pbkdf2_sha256', 'mypassword', { salt: 'saltysalt', iterations: 260000 }));
  const expected = nodeCrypto.pbkdf2Sync('mypassword','saltysalt',260000,32,'sha256').toString('base64');
  checkTrue('django format', /^pbkdf2_sha256\$260000\$saltysalt\$/.test(dj), `dj=${dj}`);
  check('django hash matches pbkdf2', dj.split('$')[3], expected);
}
{
  const ph = String(await run('phpass_hash', 'secret', { salt: 'abcdefgh', iterationCountLog2: 13 }));
  checkTrue('phpass format', /^\$P\$B[./0-9A-Za-z]{30}$/.test(ph), `ph=${ph}`);
  check('phpass verify roundtrip', String(await run('phpass_verify', 'secret', { hash: ph })), 'Password matches');
  check('phpass verify wrong', String(await run('phpass_verify', 'nope', { hash: ph })), 'Password does not match');
  // Authoritative Openwall phpass self-test vector:
  check('phpass known vector verify', String(await run('phpass_verify', 'test12345', { hash: '$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0' })), 'Password matches');
}
{
  const yb = String(await run('php_bcrypt_hash', 'hunter2', { rounds: 6 }));
  checkTrue('php bcrypt $2y$ prefix', /^\$2y\$06\$/.test(yb), `yb=${yb}`);
  checkTrue('php bcrypt verifies', bcryptjs.compareSync('hunter2', yb.replace('$2y$','$2b$')), `yb=${yb}`);
}

// ---------- identify_hash ----------
checkTrue('identify $2b$ -> bcrypt', /bcrypt/i.test(String(await run('identify_hash', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'))));
{
  const r = String(await run('identify_hash', '5d41402abc4b2a76b9719d911017c592'));
  checkTrue('identify 32hex -> MD5', /MD5/.test(r));
  checkTrue('identify 32hex -> NTLM', /NTLM/.test(r));
}
checkTrue('identify pbkdf2_sha256 -> Django', /Django/i.test(String(await run('identify_hash', 'pbkdf2_sha256$600000$abc$ZZ=='))));
checkTrue('identify $6$ -> sha512crypt', /sha512crypt/i.test(String(await run('identify_hash', '$6$rounds=5000$salt$hashhashhash'))));
checkTrue('identify *HEX40 -> MySQL4.1', /MySQL 4\.1/i.test(String(await run('identify_hash', '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'))));

// ---------- crack_* (password cracking) ----------
// Build a real ZipCrypto-encrypted single-entry zip in Node and confirm the op recovers the password
// (and does NOT return a false positive for a wrong-only wordlist).
{
  // Test the ZipCrypto cracking core directly with a self-made encryption header.
  const zc = await server.ssrLoadModule('./src/lib/passwordCracking/zipCrypto.js');
  const password = 'letmein';
  const checkByte = 0x5a;
  // Build a 12-byte plaintext header whose last byte is the verification (check) byte.
  const plain = new Uint8Array(12);
  for (let i = 0; i < 11; i++) plain[i] = (i * 37 + 11) & 0xff;
  plain[11] = checkByte;
  const header = zc.zipCryptoEncrypt(password, plain);
  checkTrue('ZipCrypto verify correct password', zc.verifyZipCryptoPassword(header, checkByte, password));
  checkTrue('ZipCrypto rejects wrong password', !zc.verifyZipCryptoPassword(header, checkByte, 'wrongpw'));
  const res = zc.crackZipCrypto(header, checkByte, ['nope', 'admin', 'letmein', 'x']);
  checkTrue('ZipCrypto crack recovers password', res.found && res.password === 'letmein', JSON.stringify(res));
  // Honesty: 7z/PDF must not produce false positives.
  const ap = await server.ssrLoadModule('./src/lib/passwordCracking/archivePasswords.js');
  const cracker = new ap.ArchivePasswordCracker();
  checkTrue('7z no false positive', (await cracker.test7zPassword({}, 'anypassword')) === false);
  checkTrue('PDF no false positive', (await cracker.verifyPdfStandardPassword({ userPassword:'', ownerPassword:'' }, 'anypassword')) === false);
}

console.log(`\n${'='.repeat(60)}`);
console.log(`HASHING TESTS: ${pass} passed, ${fail} failed`);
if (fails.length) {
  console.log('\nMismatches:');
  for (const f of fails) console.log(`  - ${f.name}: expected ${f.expected} got ${f.got}`);
}
await server.close();
process.exit(fail > 0 ? 1 : 0);
