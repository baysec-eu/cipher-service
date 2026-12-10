// Published test vectors for the KDF and AEAD operations, run through the
// operation registry exactly as the UI does (applyOperation with named params).
// Binary salt / info / AAD / nonce / key values use the format selectors
// (saltFormat, infoFormat, aadFormat, nonceFormat, keyFormat, ivFormat).
//
//   HKDF      RFC 5869 A.1-A.7 (SHA-256 and SHA-1)
//   PBKDF2    RFC 6070 (HMAC-SHA1; the 16777216-iteration case is skipped)
//   scrypt    RFC 7914 section 12 (N=16, N=1024, N=16384)
//   Argon2    reference implementation vectors (no secret / associated data:
//             the op has no such parameters, so RFC 9106 section 5 is not run)
//   ChaCha20-Poly1305   RFC 8439 2.8.2 (with AAD)
//   XChaCha20-Poly1305  draft-irtf-cfrg-xchacha-03 A.3.1
//   AES-SIV   RFC 5297 A.1 (binary plaintext: checked through decrypt)
//   AES-GCM   McGrew-Viega GCM spec test case 4 (binary plaintext: decrypt)
//   OpenSSL EVP: values produced by `openssl enc -P` (OpenSSL 3.6.1)
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import nodeCrypto from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'silent' });
const { applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const { toBytes } = await server.ssrLoadModule('./src/lib/crypto/paramBytes.js');

let pass = 0, fail = 0;
const fails = [];
function check(name, got, expected) {
  const g = String(got).toLowerCase(), e = String(expected).toLowerCase();
  if (g === e) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; fails.push(name); console.log(`FAIL  ${name}\n      got:      ${String(got).slice(0, 200)}\n      expected: ${expected}`); }
}
async function run(name, fn, expected) {
  let got;
  try { got = await fn(); } catch (e) { got = `ERR: ${e.message}`; }
  check(name, got, expected);
}
async function throws(name, fn, re) {
  try { const r = await fn(); check(name, `no error: ${String(r).slice(0, 80)}`, `error ${re}`); }
  catch (e) { if (re.test(e.message)) { pass++; console.log(`PASS  ${name}`); } else check(name, e.message, String(re)); }
}

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => (a + i).toString(16).padStart(2, '0')).join('');
const rep = (h, n) => h.repeat(n);
const hexToB64 = (h) => Buffer.from(h, 'hex').toString('base64');
const hexToLatin1 = (h) => Buffer.from(h, 'hex').toString('latin1');
// ciphertext of an AEAD encrypt result (object or "Ciphertext: ..." report)
const ct = (r) => (r && typeof r === 'object' ? r.ciphertext : (/Ciphertext:\s*([0-9a-f]+)/i.exec(String(r)) || [])[1] || String(r));

// ---- HKDF RFC 5869 -------------------------------------------------------------
// IKM is the input: binary IKM goes through Hex Decode (a bytes value), the
// IKMs of the RFC are all < 0x80 so the text form is the same bytes as well.
const HKDF = [
  ['A.1', 'SHA-256', rep('0b', 22), range(0x00, 0x0c), range(0xf0, 0xf9), 42,
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'],
  ['A.2', 'SHA-256', range(0x00, 0x4f), range(0x60, 0xaf), range(0xb0, 0xff), 82,
    'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87'],
  ['A.3', 'SHA-256', rep('0b', 22), '', '', 42,
    '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8'],
  ['A.4', 'SHA-1', rep('0b', 11), range(0x00, 0x0c), range(0xf0, 0xf9), 42,
    '085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896'],
  ['A.5', 'SHA-1', range(0x00, 0x4f), range(0x60, 0xaf), range(0xb0, 0xff), 82,
    '0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4'],
  ['A.6', 'SHA-1', rep('0b', 22), '', '', 42,
    '0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918'],
  ['A.7', 'SHA-1', rep('0c', 22), '', '', 42, // salt not provided = HashLen zero bytes
    '2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48'],
];
for (const [tc, hash, ikm, salt, info, length, okm] of HKDF) {
  await run(`HKDF RFC 5869 ${tc} ${hash} (salt/info hex)`, () =>
    applyOperation('hkdf_derive', hexToLatin1(ikm), { salt, info, length, hash, saltFormat: 'hex', infoFormat: 'hex' }), okm);
  await run(`HKDF RFC 5869 ${tc} ${hash} (IKM via Hex Decode, salt/info base64)`, async () => {
    const r = await runRecipe(ikm, [{ id: 'hex_decode' }, { id: 'hkdf_derive', params: { salt: hexToB64(salt), info: hexToB64(info), length, hash, saltFormat: 'base64', infoFormat: 'base64' } }]);
    if (!r.ok) throw new Error(r.error);
    return r.value;
  }, okm);
}
await run('HKDF A.7 explicit 20 zero-byte salt', () =>
  applyOperation('hkdf_derive', hexToLatin1(rep('0c', 22)), { salt: rep('00', 20), info: '', length: 42, hash: 'SHA-1', saltFormat: 'hex' }),
  '2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48');
await run('HKDF A.1 salt/info as attached files (data: URL)', () =>
  applyOperation('hkdf_derive', hexToLatin1(rep('0b', 22)), {
    salt: `data:application/octet-stream;name=salt.bin;base64,${hexToB64(range(0, 12))}`, saltFormat: 'file',
    info: `data:application/octet-stream;base64,${hexToB64(range(0xf0, 0xf9))}`, infoFormat: 'file', length: 42 }),
  '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
// text default unchanged: typed hex without the selector is hashed as text
await run('HKDF text default (salt "salt", info "")', () => applyOperation('hkdf_derive', 'password', { salt: 'salt', info: '', length: 32 }),
  Buffer.from(nodeCrypto.hkdfSync('sha256', 'password', 'salt', '', 32)).toString('hex'));
await throws('HKDF bad hex salt names the field', () => applyOperation('hkdf_derive', 'x', { salt: 'zz', saltFormat: 'hex' }), /Salt \(read as hex\): "z" at position 1 is not a hex digit/);
await throws('HKDF bad base64 info names the field', () => applyOperation('hkdf_derive', 'x', { info: '***', infoFormat: 'base64' }), /Info is not valid base64/);
await throws('HKDF file format without a file', () => applyOperation('hkdf_derive', 'x', { salt: 'abc', saltFormat: 'file' }), /Salt is not an attached file/);

// ---- PBKDF2 RFC 6070 (HMAC-SHA1) --------------------------------------------------
const P6070 = [
  ['password', 'salt', 1, 20, '0c60c80f961f0e71f3a9b524af6012062fe037a6'],
  ['password', 'salt', 2, 20, 'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957'],
  ['password', 'salt', 4096, 20, '4b007901b765489abead49d926f721d065a429c1'],
  ['passwordPASSWORDpassword', 'saltSALTsaltSALTsaltSALTsaltSALTsalt', 4096, 25, '3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038'],
  ['pass\0word', 'sa\0lt', 4096, 16, '56fa6aa75548099dcc37d7f03425e0c3'],
];
for (const [pw, salt, c, dk, out] of P6070) {
  const label = `PBKDF2 RFC 6070 c=${c} dkLen=${dk}${pw.includes('\0') ? ' (NUL)' : ''}`;
  await run(`${label} salt text`, () => applyOperation('pbkdf2_derive', pw, { salt, iterations: c, keyLength: dk, hash: 'SHA-1' }), out);
  await run(`${label} salt hex`, () => applyOperation('pbkdf2_derive', pw, { salt: Buffer.from(salt).toString('hex'), saltFormat: 'hex', iterations: c, keyLength: dk, hash: 'SHA-1' }), out);
}

// ---- scrypt RFC 7914 ------------------------------------------------------------
const S7914 = [
  ['', '', 16, 1, 1, '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906'],
  ['password', 'NaCl', 1024, 8, 16, 'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640'],
  ['pleaseletmein', 'SodiumChloride', 16384, 8, 1, '7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887'],
];
for (const [pw, salt, N, r, p, out] of S7914) {
  await run(`scrypt RFC 7914 N=${N} r=${r} p=${p} salt text`, () => applyOperation('scrypt_derive', pw, { salt, N, r, p, keyLength: 64 }), out);
  await run(`scrypt RFC 7914 N=${N} r=${r} p=${p} salt hex`, () => applyOperation('scrypt_derive', pw, { salt: Buffer.from(salt).toString('hex'), saltFormat: 'hex', N, r, p, keyLength: 64 }), out);
}

// ---- Argon2 (reference implementation test.c, v=0x13, no secret / ad) ---------------
await run('Argon2id ref t=2 m=2^16 p=1 "password"/"somesalt"', () =>
  applyOperation('argon2_derive', 'password', { salt: 'somesalt', iterations: 2, memory: 65536, parallelism: 1, keyLength: 32, variant: 'argon2id' }),
  '09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7');
await run('Argon2i ref t=2 m=2^16 p=1 salt hex', () =>
  applyOperation('argon2_derive', 'password', { salt: '736f6d6573616c74', saltFormat: 'hex', iterations: 2, memory: 65536, parallelism: 1, keyLength: 32, variant: 'argon2i' }),
  'c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0');
await throws('Argon2 short hex salt counts bytes', () =>
  applyOperation('argon2_derive', 'pw', { salt: '0102030405', saltFormat: 'hex', iterations: 1, memory: 64, parallelism: 1 }), /at least 8 bytes; the Salt field has 5/);

// ---- ChaCha20-Poly1305 RFC 8439 2.8.2 -------------------------------------------------
const SUNSCREEN = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const CC_KEY = range(0x80, 0x9f);
const CC_NONCE = '070000004041424344454647';
const CC_AAD = '50515253c0c1c2c3c4c5c6c7';
const CC_OUT = 'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116'
  + '1ae10b594f09e26a7e902ecbd0600691';
await run('ChaCha20-Poly1305 RFC 8439 2.8.2 encrypt (AAD hex)', async () =>
  ct(await applyOperation('chacha20_poly1305_encrypt', SUNSCREEN, { key: CC_KEY, nonce: CC_NONCE, associatedData: CC_AAD, aadFormat: 'hex' })), CC_OUT);
await run('ChaCha20-Poly1305 RFC 8439 2.8.2 encrypt (key/nonce/AAD base64)', async () =>
  ct(await applyOperation('chacha20_poly1305_encrypt', SUNSCREEN, { key: hexToB64(CC_KEY), keyFormat: 'base64', nonce: hexToB64(CC_NONCE), nonceFormat: 'base64', associatedData: hexToB64(CC_AAD), aadFormat: 'base64' })), CC_OUT);
await run('ChaCha20-Poly1305 RFC 8439 2.8.2 decrypt (AAD hex)', () =>
  applyOperation('chacha20_poly1305_decrypt', CC_OUT, { key: CC_KEY, nonce: CC_NONCE, associatedData: CC_AAD, aadFormat: 'hex' }), SUNSCREEN);
await throws('ChaCha20-Poly1305 decrypt with AAD read as text fails', () =>
  applyOperation('chacha20_poly1305_decrypt', CC_OUT, { key: CC_KEY, nonce: CC_NONCE, associatedData: CC_AAD }), /invalid tag|authentication failed/);
await throws('ChaCha20-Poly1305 base64 key of wrong size', () =>
  applyOperation('chacha20_poly1305_encrypt', 'x', { key: 'AAAA', keyFormat: 'base64', nonce: CC_NONCE }), /key must be 32 bytes; got 3 bytes|Key is 3 bytes \(read as Base64\)/i);
await throws('ChaCha20-Poly1305 hex default keeps its message', () =>
  applyOperation('chacha20_poly1305_encrypt', 'x', { key: 'abcd', nonce: CC_NONCE }), /key must be 32 bytes \(64 hex chars\); got 4 hex chars|Key is 2 bytes \(read as hex\)/i);

// ---- XChaCha20-Poly1305 draft-irtf-cfrg-xchacha-03 A.3.1 -------------------------------
const XC_NONCE = range(0x40, 0x57);
const XC_OUT = 'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e'
  + 'c0875924c1c7987947deafd8780acf49';
await run('XChaCha20-Poly1305 A.3.1 encrypt (AAD hex)', async () =>
  ct(await applyOperation('xchacha20_poly1305_encrypt', SUNSCREEN, { key: CC_KEY, nonce: XC_NONCE, associatedData: CC_AAD, aadFormat: 'hex' })), XC_OUT);
await run('XChaCha20-Poly1305 A.3.1 decrypt (AAD file)', () =>
  applyOperation('xchacha20_poly1305_decrypt', XC_OUT, { key: CC_KEY, nonce: XC_NONCE, associatedData: `data:application/octet-stream;base64,${hexToB64(CC_AAD)}`, aadFormat: 'file' }), SUNSCREEN);

// ---- AES-SIV RFC 5297 A.1 ------------------------------------------------------------
// Plaintext 112233445566778899aabbccddee is binary; the op reads text input, so
// the vector is checked through decrypt (tag verifies only with the right AD).
const SIV_KEY = 'fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
const SIV_AD = range(0x10, 0x27);
const SIV_CT = '85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c';
await run('AES-SIV RFC 5297 A.1 decrypt (AD hex)', () =>
  applyOperation('aes_siv_decrypt', SIV_CT, { key: SIV_KEY, associatedData: SIV_AD, aadFormat: 'hex' }),
  new TextDecoder().decode(Buffer.from('112233445566778899aabbccddee', 'hex')));
await throws('AES-SIV A.1 with AD read as text fails', () =>
  applyOperation('aes_siv_decrypt', SIV_CT, { key: SIV_KEY, associatedData: SIV_AD }), /failed/);
await run('AES-SIV A.1 key base64', () =>
  applyOperation('aes_siv_decrypt', SIV_CT, { key: hexToB64(SIV_KEY), keyFormat: 'base64', associatedData: hexToB64(SIV_AD), aadFormat: 'base64' }),
  new TextDecoder().decode(Buffer.from('112233445566778899aabbccddee', 'hex')));

// ---- AES-GCM-SIV RFC 8452 C.1 (AAD 01, plaintext 0200000000000000) --------------------
// binary plaintext again: decrypt checks key / nonce / AAD
await run('AES-GCM-SIV RFC 8452 C.1 decrypt (AAD hex)', () =>
  applyOperation('aes_gcm_siv_decrypt', '1e6daba35669f4273b0a1a2560969cdf790d99759abd1508', { key: '01000000000000000000000000000000', nonce: '030000000000000000000000', associatedData: '01', aadFormat: 'hex' }),
  new TextDecoder().decode(Buffer.from('0200000000000000', 'hex')));

// ---- AES-GCM (McGrew-Viega test case 4) ---------------------------------------------
const GCM_K = 'feffe9928665731c6d6a8f9467308308';
const GCM_IV = 'cafebabefacedbaddecaf888';
const GCM_P = 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
const GCM_A = 'feedfacedeadbeeffeedfacedeadbeefabaddad2';
const GCM_C = '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091';
const GCM_T = '5bc94fbc3221a5db94fae95ae7121a47';
await run('AES-GCM test case 4 decrypt (AAD hex, IV hex)', () =>
  applyOperation('aes_decrypt', GCM_C + GCM_T, { key: GCM_K, keyFormat: 'hex', iv: GCM_IV, ivFormat: 'hex', mode: 'GCM', associatedData: GCM_A, aadFormat: 'hex', outputFormat: 'hex' }),
  new TextDecoder().decode(Buffer.from(GCM_P, 'hex')));
await run('AES-GCM test case 4 decrypt (iv:ct input, AAD base64)', () =>
  applyOperation('aes_decrypt', `${GCM_IV}:${GCM_C}${GCM_T}`, { key: GCM_K, keyFormat: 'hex', mode: 'GCM', associatedData: hexToB64(GCM_A), aadFormat: 'base64', outputFormat: 'hex' }),
  new TextDecoder().decode(Buffer.from(GCM_P, 'hex')));
await throws('AES-GCM test case 4 with AAD read as text fails', () =>
  applyOperation('aes_decrypt', GCM_C + GCM_T, { key: GCM_K, keyFormat: 'hex', iv: GCM_IV, mode: 'GCM', associatedData: GCM_A, outputFormat: 'hex' }), /AES decrypt failed/);
{
  // text plaintext with binary AAD, compared with node's AES-256-GCM
  const k = rep('11', 32), iv = rep('22', 12), aad = 'deadbeef00ff';
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(k, 'hex'), Buffer.from(iv, 'hex'));
  c.setAAD(Buffer.from(aad, 'hex'));
  const want = iv + ':' + Buffer.concat([c.update('hello gcm'), c.final(), c.getAuthTag()]).toString('hex');
  await run('AES-GCM encrypt binary AAD == node', () =>
    applyOperation('aes_encrypt', 'hello gcm', { key: k, keyFormat: 'hex', iv: hexToB64(iv), ivFormat: 'base64', mode: 'GCM', associatedData: aad, aadFormat: 'hex', outputFormat: 'hex' }), want);
  await run('AES-GCM encrypt IV auto default unchanged', () =>
    applyOperation('aes_encrypt', 'hello gcm', { key: k, keyFormat: 'hex', iv, mode: 'GCM', outputFormat: 'hex' }),
    (() => { const d = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(k, 'hex'), Buffer.from(iv, 'hex')); return iv + ':' + Buffer.concat([d.update('hello gcm'), d.final(), d.getAuthTag()]).toString('hex'); })());
  // PBKDF2 key derivation with a hex salt == node pbkdf2
  const dk = nodeCrypto.pbkdf2Sync('pass', Buffer.from('0001020304050607', 'hex'), 1000, 32, 'sha256');
  const d2 = nodeCrypto.createCipheriv('aes-256-gcm', dk, Buffer.from(iv, 'hex'));
  await run('AES-GCM PBKDF2 key, salt hex == node', () =>
    applyOperation('aes_encrypt', 'hello gcm', { key: 'pass', keyFormat: 'text', keyDerivation: 'pbkdf2', salt: '0001020304050607', saltFormat: 'hex', iterations: 1000, iv, mode: 'GCM', outputFormat: 'hex' }),
    iv + ':' + Buffer.concat([d2.update('hello gcm'), d2.final(), d2.getAuthTag()]).toString('hex'));
}

// ---- OpenSSL EVP (openssl enc -P, OpenSSL 3.6.1) ---------------------------------------
const evp = (pw, p) => applyOperation('derive_evp_key', pw, p);
await run('EVP MD5 default: openssl enc -aes-256-cbc -md md5 -P -pass pass:password -S 0102030405060708', () =>
  evp('password', { evpSalt: '0102030405060708' }),
  'key=E7B0971E52CA5CC8D0539FB3412F6316F7BA2E6EE293D9F3457B99436B51CE02\niv =8D450E2ED75A84A923D4EAC9FE49226B\nsalt=0102030405060708');
await run('EVP SHA-256: openssl enc -aes-128-cbc -md sha256 -P -pass pass:secret -S 1122334455667788', () =>
  evp('secret', { evpSalt: '1122334455667788', evpKdf: 'sha256', evpKeyBits: 128 }),
  'key=AE7D7FB666755DF318C9D156D92926A5\niv =8704545EDBB2DC56E85EFB7B06FED194\nsalt=1122334455667788');
await run('EVP PBKDF2: openssl enc -aes-256-cbc -pbkdf2 -P -pass pass:password -S 0102030405060708', () =>
  evp('password', { evpSalt: '0102030405060708', evpKdf: 'pbkdf2' }),
  'key=F550F3F36CA07658588CBEA7D3B646C64080F8E5384C695DB2F79E46195168B8\niv =B660854E36BE6D9E7AFD642DB034050E\nsalt=0102030405060708');
await run('EVP PBKDF2 -iter 1000: openssl enc -aes-256-cbc -pbkdf2 -iter 1000 -P -pass pass:hunter2 -S a1b2c3d4e5f60718', () =>
  evp('hunter2', { evpSalt: 'a1b2c3d4e5f60718', evpKdf: 'pbkdf2', evpPbkdf2Iter: 1000 }),
  'key=5192C1387EAB847B45C81CB94A31014FA153EA9970DB39256C3B713FB7E27249\niv =27BCB2389B60B93470153C2D1FEB4E95\nsalt=A1B2C3D4E5F60718');
// blob from `openssl enc -aes-256-cbc -pbkdf2 -pass pass:password` ("attack at dawn")
const BLOB_B64 = 'U2FsdGVkX1/0sbxIBZDZ6jtIQnq8lANu8ZwLVi+g5Gk=';
const BLOB_WANT = 'key=810411EE0C502D27ADD1B190397747216396BAAA25DC97387D54D6357F0F6CB1\niv =375A70908DEFC99E31444FE5FE916227\nsalt=F4B1BC480590D9EA';
await run('EVP PBKDF2 salt from a Salted__ blob (base64)', () => evp('password', { evpSalt: BLOB_B64, evpSaltFormat: 'base64', evpKdf: 'pbkdf2' }), BLOB_WANT);
await run('EVP PBKDF2 salt from a Salted__ blob (hex)', () => evp('password', { evpSalt: Buffer.from(BLOB_B64, 'base64').toString('hex'), evpKdf: 'pbkdf2' }), BLOB_WANT);
await run('EVP PBKDF2 salt from a Salted__ blob (attached file)', () =>
  evp('password', { evpSalt: `data:application/octet-stream;name=msg.enc;base64,${BLOB_B64}`, evpSaltFormat: 'file', evpKdf: 'pbkdf2' }), BLOB_WANT);
{
  // the derived key / iv decrypt the blob with node
  const out = String(await evp('password', { evpSalt: BLOB_B64, evpSaltFormat: 'base64', evpKdf: 'pbkdf2' }));
  const key = /key=([0-9A-F]+)/.exec(out)[1], iv = /iv =([0-9A-F]+)/.exec(out)[1];
  const d = nodeCrypto.createDecipheriv('aes-256-cbc', Buffer.from(key, 'hex'), Buffer.from(iv, 'hex'));
  check('EVP PBKDF2 blob key/iv decrypt the openssl blob', Buffer.concat([d.update(Buffer.from(BLOB_B64, 'base64').subarray(16)), d.final()]).toString(), 'attack at dawn');
}
await run('EVP text salt (8 chars)', () => evp('password', { evpSalt: 'saltsalt', evpSaltFormat: 'text' }),
  String(await evp('password', { evpSalt: Buffer.from('saltsalt').toString('hex') })));

// ---- helper ------------------------------------------------------------------------
check('toBytes hex with spaces/colons/0x', Buffer.from(toBytes('0x01 02:0a', 'hex', 'X')).toString('hex'), '01020a');
check('toBytes base64url unpadded', Buffer.from(toBytes('-_8', 'base64', 'X')).toString('hex'), 'fbff');
check('toBytes text is UTF-8', Buffer.from(toBytes('zaż', 'text', 'X')).toString('hex'), '7a61c5bc');
check('toBytes data URL percent-encoded', Buffer.from(toBytes('data:text/plain,a%00b', 'file', 'X')).toString('hex'), '610062');

await server.close();
console.log(`\nkdfVectors.test.mjs: ${pass} passed, ${fail} failed`);
if (fail) { console.log('Failed:', fails.join('; ')); process.exit(1); }
