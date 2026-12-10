// Symmetric ciphers: shared strict key / IV reader (hex separators, Auto
// plausible pick), DES / 3DES / Blowfish modes + padding, CTR for the block
// ciphers, AES-192, AES KDF length / HKDF info, AEAD decrypt layouts and
// openssl enc legacy ciphers. Vectors made with OpenSSL 3.6 (-provider legacy)
// and python cryptography (AES-GCM, ChaCha20-Poly1305, AES-SIV).

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
const P = await server.ssrLoadModule('./src/lib/crypto/paramBytes.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const quiet = console.error;
console.error = () => {};
const run = async (id, input, params) => { try { const r = await applyOperation(id, input, params); return typeof r === 'object' && !(r instanceof Uint8Array) ? JSON.stringify(r) : String(r); } catch (e) { return 'THROW ' + e.message; } };
const hexOf = (fn) => { try { return Buffer.from(fn()).toString('hex'); } catch (e) { return 'ERR ' + e.message; } };

const PT = 'Attack at dawn - 37 bytes of message\n';
try {
  // ---- shared reader ----------------------------------------------------------
  check('hex: 0x / comma separators', hexOf(() => P.fieldHexBytes('0x00, 0x11,0x22', 'Key')) === '001122');
  check('hex: \\x prefixes', hexOf(() => P.fieldHexBytes('\\x00\\x11\\x22', 'Key')) === '001122');
  check('hex: dashes, colons, newlines', hexOf(() => P.fieldHexBytes('00-11-22\n33:44 55', 'Key')) === '001122334455');
  check('hex: bad character named with position', hexOf(() => P.fieldHexBytes('00g1', 'Key')) === 'ERR Key (read as hex): "g" at position 3 is not a hex digit');
  check('hex: odd digits', /has 3 hex digits - not whole bytes/.test(hexOf(() => P.fieldHexBytes('001', 'Key'))));
  check('base64: bad character named', /"\*" at position 4/.test(hexOf(() => P.base64ToBytesStrict('AAE*', 'Key'))));
  check('base64: whitespace allowed', hexOf(() => P.base64ToBytesStrict('AAEC\nAw==', 'Key')) === '00010203');
  const aes = { label: 'Key', alg: 'AES', sizes: [16, 24, 32] };
  check('auto: 32 hex digits for AES -> 16 bytes of hex (fits, hex first)', hexOf(() => P.readField('000102030405060708090a0b0c0d0e0f', 'auto', aes)) === '000102030405060708090a0b0c0d0e0f');
  check('auto: only the Base64 length fits -> Base64', hexOf(() => P.readField('deadbeefdeadbeef', 'auto', { ...aes, sizes: [12] })) === Buffer.from('deadbeefdeadbeef', 'base64').toString('hex'));
  check('auto: one fitting reading is used (text)', hexOf(() => P.readField('YELLOW SUBMARINE', 'auto', aes)) === Buffer.from('YELLOW SUBMARINE').toString('hex'));
  check('auto: one fitting reading is used (hex 32 bytes)', hexOf(() => P.readField('00'.repeat(32), 'auto', aes)) === '00'.repeat(32));
  check('auto: none fits names the readings', /Key reads as 5 bytes of text; AES needs 16, 24 or 32/.test(hexOf(() => P.readField('short', 'auto', aes))));
  check('explicit: wrong length', /Key is 24 bytes \(read as hex\); AES needs 16 or 32/.test(hexOf(() => P.readField('00'.repeat(24), 'hex', { ...aes, sizes: [16, 32] }))));

  // ---- DES / 3DES / Blowfish vs openssl ------------------------------------------
  const IV8 = 'f0e1d2c3b4a59687';
  const V = [
    ['des', 'ECB', '0123456789abcdef', '3c6ce1d3edf97e42760f1f3248ea7da46ca300bbcba7c5edef0b48ed4e24b0822801ccceaa714fee'],
    ['des', 'CBC', '0123456789abcdef', 'f85f20d87b620e5a453ebb5e5e4edb2680fc5b6eff1916e868bddbd46aa5b34de112fd94bcbfb5ef'],
    ['tripledes', 'CBC', '0123456789abcdeffedcba98765432100011223344556677', 'ff42e75bd140a0b3fae6658ba84abeec8d20d29efcffc14dd6971df63a629efae744921f1a44607e'],
    ['tripledes', 'CBC', '0123456789abcdeffedcba9876543210', 'c5850f16693fcc5b06b4b9e2b719bf764476d1a8083eeae195c81c5ec100e700a7726ef04b5818bf'],
    ['blowfish', 'ECB', '00112233445566778899aabbccddeeff', 'f7b640492bb95bfc2135ca2adcdfec37cd269973d33a40362c9646f76a55bdfa239d01a126bf8b0c'],
    ['blowfish', 'CBC', '00112233445566778899aabbccddeeff', '71358565911705068c95d3f557ae2b7f12881b7378ff2cca7e4aa511c380940f010092157c49ef10'],
  ];
  for (const [c, mode, key, ct] of V) {
    const p = { key, keyFormat: 'hex', blockMode: mode, iv: mode === 'ECB' ? '' : IV8, outputFormat: 'hex' };
    check(`${c} ${mode} (${key.length / 2}-byte key) encrypt == openssl`, (await run(`${c}_encrypt`, PT, p)) === ct, await run(`${c}_encrypt`, PT, p));
    check(`${c} ${mode} decrypt openssl output`, (await run(`${c}_decrypt`, ct, p)) === PT);
    check(`${c} ${mode} decrypt base64`, (await run(`${c}_decrypt`, Buffer.from(ct, 'hex').toString('base64'), { ...p, outputFormat: 'base64' })) === PT);
  }
  check('des ECB is the default mode (stored recipes)', (await run('des_encrypt', PT, { key: '0123456789abcdef', keyFormat: 'hex', outputFormat: 'hex' })) === V[0][3]);
  check('des CBC padding none == openssl -nopad', (await run('des_encrypt', PT.slice(0, 32), { key: '0123456789abcdef', keyFormat: 'hex', blockMode: 'CBC', iv: IV8, outputFormat: 'hex', blockPadding: 'none' })) === V[1][3].slice(0, 64));
  check('padding none: partial block is an error', /multiple of 8 bytes/.test(await run('des_encrypt', 'abc', { key: '0123456789abcdef', keyFormat: 'hex', blockPadding: 'none' })));
  const wrong3 = await run('tripledes_decrypt', V[2][3], { key: V[2][2], keyFormat: 'hex', outputFormat: 'hex' });
  check('3DES: CBC data read as ECB is a padding error (no typed-array crash)', /bad padding/.test(wrong3) && !/typed array/i.test(wrong3), wrong3);
  const wrongBf = await run('blowfish_decrypt', V[5][3], { key: V[5][2], keyFormat: 'hex', outputFormat: 'hex' });
  check('Blowfish: CBC data read as ECB is an error, not empty output', /^THROW .*bad padding/.test(wrongBf), wrongBf);
  check('DES key must be 8 bytes', /Key is 7 bytes \(read as Text\); DES needs 8/.test(await run('des_encrypt', 'x', { key: 'abcdefg', keyFormat: 'text' })));
  check('IV must be one block (DES)', /IV is 4 bytes \(read as hex\); DES-CBC needs 8/.test(await run('des_encrypt', 'x', { key: '0123456789abcdef', keyFormat: 'hex', blockMode: 'CBC', iv: '00112233' })));
  check('Blowfish Auto key with several fitting readings -> hex', (await run('blowfish_encrypt', 'x', { key: '0011223344556677' })) === (await run('blowfish_encrypt', 'x', { key: '0011223344556677', keyFormat: 'hex' })));
  check('RC4 Auto key (text only) still works', (await run('rc4_encrypt', 'hello', { key: 'Key', outputFormat: 'hex' })) === '83fa1bedd8');
  check('RC4 auto ciphertext format: hex and Base64 -> hex', (await run('rc4_decrypt', '83fa1bedd8ab', { key: 'Key', outputFormat: 'auto' })) === (await run('rc4_decrypt', '83fa1bedd8ab', { key: 'Key', outputFormat: 'hex' })));
  check('RC4 auto ciphertext format: Base64 only', (await run('rc4_decrypt', Buffer.from('83fa1bedd8', 'hex').toString('base64'), { key: 'Key', outputFormat: 'auto' })) === 'hello');

  // ---- CTR for the block ciphers (openssl camellia-128-ctr) ------------------------
  const camCt = 'e2a21d1546bd602ac5910c9710b48d55a0a46e0be6effe6afc3fe1c57277c8e28331978e32';
  const camP = { key: '00112233445566778899aabbccddeeff', keyFormat: 'hex', blockMode: 'CTR', iv: IV8 + IV8, outputFormat: 'hex' };
  check('camellia CTR encrypt == openssl', (await run('camellia_encrypt', PT, camP)) === camCt);
  check('camellia CTR decrypt', (await run('camellia_decrypt', camCt, camP)) === PT);

  // ---- AES-192, KDF length, HKDF info, error reasons -----------------------------
  const k192 = '000102030405060708090a0b0c0d0e0f1011121314151617', iv16 = '0f0e0d0c0b0a09080706050403020100';
  const a192 = 'a71496bf0b5e8fa8a0c662166b0d1620e2f3bef81ccacd0890dec38af9de49b5c844df437c77e1b398c622aac252fb9d';
  check('AES-192-CBC encrypt == openssl', (await run('aes_encrypt', PT, { key: k192, keyFormat: 'hex', mode: 'CBC', iv: iv16, outputFormat: 'hex' })) === `${iv16}:${a192}`);
  check('AES-192-CBC decrypt openssl', (await run('aes_decrypt', a192, { key: k192, keyFormat: 'hex', mode: 'CBC', iv: iv16, outputFormat: 'hex' })) === PT);
  for (const mode of ['GCM', 'CTR', 'ECB']) {
    const e = await run('aes_encrypt', 'hello 192', { key: k192, keyFormat: 'hex', mode, outputFormat: 'hex' });
    check(`AES-192-${mode} round trip`, (await run('aes_decrypt', e, { key: k192, keyFormat: 'hex', mode, outputFormat: 'hex' })) === 'hello 192', e);
  }
  const kd = (extra) => run('aes_encrypt', 'x', { key: 'pw', keyFormat: 'text', keyDerivation: 'hkdf', mode: 'CBC', iv: iv16, outputFormat: 'hex', ...extra });
  check('HKDF info default = aes-encryption', (await kd({})) === (await kd({ hkdfInfo: 'aes-encryption' })));
  check('HKDF info changes the key', (await kd({ hkdfInfo: 'other' })) !== (await kd({})));
  check('KDF length 24 gives AES-192', (await kd({ aesKdfLength: '24' })) !== (await kd({})) && !/THROW/.test(await kd({ aesKdfLength: '24' })));
  const gE = { key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', nonce: 'cafebabefacedbaddecaf888', aad: 'header-v1', pt: 'GCM secret payload: user=alice; role=analyst\n',
    ct: 'cde0ed06d91f2c69237f7dad1a64e5506c44fa71aa6a0f0673be6818ddec5edfdf3fad23fcb527034a225b1c38', tag: 'b84b30499580024154f56064dfe0a312' };
  const gP = { key: gE.key, keyFormat: 'hex', mode: 'GCM', associatedData: gE.aad, outputFormat: 'hex' };
  const wrongAad = await run('aes_decrypt', gE.ct + gE.tag, { ...gP, iv: gE.nonce, associatedData: 'nope' });
  check('GCM failure always has a reason', /AES decrypt failed: authentication failed/.test(wrongAad), wrongAad);
  check('CBC wrong key has a reason', /AES decrypt failed: bad padding/.test(await run('aes_decrypt', a192, { key: k192.replace('00', 'ff'), keyFormat: 'hex', mode: 'CBC', iv: iv16, outputFormat: 'hex' })));
  const aesAutoKey = await run('aes_encrypt', 'x', { key: '000102030405060708090a0b0c0d0e0f', mode: 'CBC', iv: iv16, outputFormat: 'hex' });
  check('AES Auto: 32 hex digit key -> 16 bytes of hex (same as Key format hex)', !/THROW/.test(aesAutoKey) && aesAutoKey === (await run('aes_encrypt', 'x', { key: '000102030405060708090a0b0c0d0e0f', keyFormat: 'hex', mode: 'CBC', iv: iv16, outputFormat: 'hex' })), aesAutoKey);

  // ---- AEAD layouts (python cryptography vectors) ------------------------------------
  for (const [L, blob, extra] of [
    ['nonce_ct_tag', gE.nonce + gE.ct + gE.tag, {}], ['ct_tag', gE.ct + gE.tag, { iv: gE.nonce }],
    ['tag_ct', gE.tag + gE.ct, { iv: gE.nonce }], ['nonce_tag_ct', gE.nonce + gE.tag + gE.ct, {}],
  ]) {
    check(`AES-GCM layout ${L}`, (await run('aes_decrypt', blob, { ...gP, aeadLayout: L, ...extra })) === gE.pt);
    check(`AES-GCM layout ${L} + Tag field`, (await run('aes_decrypt', blob.replace(gE.tag, ''), { ...gP, aeadLayout: L, aeadTag: gE.tag, ...extra })) === gE.pt);
  }
  check('AES-GCM auto layout: nonce first without IV field', (await run('aes_decrypt', gE.nonce + gE.ct + gE.tag, gP)) === gE.pt);
  check('AES-GCM 12-byte tag', (await run('aes_decrypt', gE.ct + gE.tag.slice(0, 24), { ...gP, iv: gE.nonce, aeadTagSize: 12 })) === gE.pt);
  const cc = { key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', nonce: '070000004041424344454647', aad: 'aad-cc',
    ct: '0eaf3c0262240fb2fc9d6d47170b21c0f48d87f74d8b4fb825099409344697dab0c0e606b41432a276e1a5dc55d32a66b2f4058dd4e1bbf9c783867b77' };
  const ccC = cc.ct.slice(0, -32), ccT = cc.ct.slice(-32);
  for (const [L, blob, extra] of [['ct_tag', ccC + ccT, { nonce: cc.nonce }], ['nonce_ct_tag', cc.nonce + ccC + ccT, {}], ['tag_ct', ccT + ccC, { nonce: cc.nonce }], ['nonce_tag_ct', cc.nonce + ccT + ccC, {}]]) {
    check(`ChaCha20-Poly1305 layout ${L}`, (await run('chacha20_poly1305_decrypt', blob, { key: cc.key, associatedData: cc.aad, aeadLayout: L, ...extra })) === gE.pt);
  }
  check('ChaCha20-Poly1305 separate Tag field', (await run('chacha20_poly1305_decrypt', ccC, { key: cc.key, nonce: cc.nonce, associatedData: cc.aad, aeadTag: ccT })) === gE.pt);
  const siv = { key: 'fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', aad: '101112131415161718191a1b1c1d1e1f2021222324252627', ct: '85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c' };
  const sivPt = Buffer.from('112233445566778899aabbccddee', 'hex').toString();
  check('AES-SIV default layout tag|ciphertext (RFC 5297 A.1)', (await run('aes_siv_decrypt', siv.ct, { key: siv.key, associatedData: siv.aad, aadFormat: 'hex' })) === sivPt);
  check('AES-SIV layout ciphertext|tag', (await run('aes_siv_decrypt', siv.ct.slice(32) + siv.ct.slice(0, 32), { key: siv.key, associatedData: siv.aad, aadFormat: 'hex', aeadLayout: 'ct_tag' })) === sivPt);

  // ---- openssl enc legacy ciphers (openssl -provider legacy output) ---------------------
  check('openssl enc bf-cbc -pbkdf2 decrypt', (await run('openssl_enc_decrypt', 'U2FsdGVkX1/XwAxNTXRL+61s6efrifvDfP/X+mdsj5yU7PP1hnFfMk1OmDmYb38EUFplefUoggI=', { osslPassword: 'hunter2', osslCipher: 'bf-cbc', osslDigest: 'sha256', osslPbkdf2: true, osslIter: 1000 })) === PT);
  check('openssl enc rc4 -md md5 decrypt', (await run('openssl_enc_decrypt', 'U2FsdGVkX1/Vrn0mS5jGEuq3H/WPnyeSkYpiwHiCneCwRTm33fNnd/04bCl0K4+DSUGj94I=', { osslPassword: 'hunter2', osslCipher: 'rc4', osslDigest: 'md5' })) === PT);
  for (const c of ['des-ede3-cbc', 'des-ede3', 'bf-ecb', 'aes-192-ctr']) {
    const e = await run('openssl_enc_encrypt', PT, { osslPassword: 'pw', osslCipher: c, osslOutFormat: 'base64-line' });
    check(`openssl enc ${c} round trip`, (await run('openssl_enc_decrypt', e, { osslPassword: 'pw', osslCipher: c })) === PT, e);
  }

  // ---- definitions --------------------------------------------------------------------
  check('DES Mode default ECB', S.paramDefault('des_decrypt', 'blockMode') === 'ECB');
  check('decrypt ciphertext format starts on auto for new steps', ['rc4_decrypt', 'des_decrypt', 'tripledes_decrypt', 'blowfish_decrypt', 'aes_decrypt', 'twofish_decrypt']
    .every((id) => S.paramDef(id, 'outputFormat').newStepDefault === 'auto' && S.paramDef(id, 'outputFormat').label === 'Ciphertext format' && S.paramDef(id, 'outputFormat').options.some((o) => o.value === 'auto')));
  check('decrypt IV placeholder has no auto-generation text', ['aes_decrypt', 'des_decrypt', 'blowfish_decrypt', 'twofish_decrypt', 'chacha20_poly1305_decrypt']
    .every((id) => !/auto-generation|random/i.test(`${S.paramDef(id, id.startsWith('chacha') ? 'nonce' : 'iv').placeholder || ''} ${S.paramDef(id, id.startsWith('chacha') ? 'nonce' : 'iv').description || ''}`)));
  check('expectBytes metadata', JSON.stringify(S.paramDef('aes_encrypt', 'iv').expectBytes.values) === JSON.stringify({ GCM: [12], CBC: [16], CTR: [16], ECB: [] })
    && S.paramDef('des_encrypt', 'key').expectBytes[0] === 8 && S.paramDef('blowfish_encrypt', 'key').expectLabel === 'Blowfish');
} finally {
  console.error = quiet;
  console.log(`\nsymmetricModes.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
