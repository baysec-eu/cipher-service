// Correctness tests for modern symmetric ciphers + AEAD + ECC + Kerberos.
// Runs every owned op through applyOperation exactly as the UI would (named
// params) and asserts against ground truth: Node crypto, published RFC/NIST
// vectors, @noble reference implementations, and full encrypt->decrypt round
// trips including edge cases (empty / unicode / long / non-block-aligned).
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import nodeCrypto from 'crypto';

// Polyfill browser APIs (match test-operations.mjs, plus CompressionStream so
// the compress+encrypt path exercises real gzip rather than the no-op fallback).
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = {
  crypto: webcrypto,
  CompressionStream: globalThis.CompressionStream,
  DecompressionStream: globalThis.DecompressionStream,
};
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

// Reference libs for cross-checks
const nobleChacha = await server.ssrLoadModule('@noble/ciphers/chacha.js');
const nobleSalsa = await server.ssrLoadModule('@noble/ciphers/salsa.js');
const nobleAes = await server.ssrLoadModule('@noble/ciphers/aes.js');
const blowfishMod = await server.ssrLoadModule('./src/lib/cipher/blowfishFixed.js');
const desMod = await server.ssrLoadModule('./src/lib/cipher/desFixed.js');
const ctsMod = await server.ssrLoadModule('./src/lib/cipher/aesEnhanced.js');

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, detail = '') {
  if (cond) { passed++; }
  else { failed++; failures.push(`${name}${detail ? ': ' + detail : ''}`); console.log(`FAIL  ${name}${detail ? ' - ' + detail : ''}`); }
}
async function expectThrow(name, fn, mustInclude) {
  try { await fn(); check(name, false, 'did not throw'); }
  catch (e) {
    const msg = e.message || String(e);
    check(name, msg.includes(mustInclude), `message was "${msg}" (wanted "${mustInclude}")`);
  }
}
const hex = (u8) => Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => new Uint8Array(h.match(/.{2}/g).map(b => parseInt(b, 16)));
const te = (s) => new TextEncoder().encode(s);

const INPUTS = {
  empty: '',
  ascii: 'Hello World',
  unicode: 'Zażółć gęślą jaźń 你好 🔐',
  long: 'A'.repeat(1000) + 'B'.repeat(237),      // non-16-aligned total
  nonAligned: 'exactly-seventeen!',               // 18 bytes
};

const HEXKEY32 = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'; // 32 bytes
const HEXKEY16 = '000102030405060708090a0b0c0d0e0f';                                 // 16 bytes
const IV16 = '0f0e0d0c0b0a09080706050403020100';
const IV12 = '0f0e0d0c0b0a090807060504';

// ============================ AES (GCM/CBC/CTR/ECB) ============================
async function testAes() {
  // Round-trip across modes / key formats / output formats / inputs
  const modes = ['GCM', 'CBC', 'CTR', 'ECB'];
  for (const mode of modes) {
    for (const outputFormat of ['hex', 'base64']) {
      for (const [label, input] of Object.entries(INPUTS)) {
        const encParams = { key: HEXKEY32, keyFormat: 'hex', mode, outputFormat };
        const ct = await applyOperation('aes_encrypt', input, encParams);
        const decParams = { key: HEXKEY32, keyFormat: 'hex', mode, outputFormat };
        const pt = await applyOperation('aes_decrypt', ct, decParams);
        check(`aes ${mode} ${outputFormat} roundtrip [${label}]`, pt === input, `got "${pt.slice(0, 40)}"`);
      }
    }
  }

  // Key derivation (pbkdf2 + scrypt), text passphrase
  for (const kd of ['pbkdf2', 'scrypt']) {
    const p = { key: 'correct horse battery staple', keyFormat: 'text', mode: 'GCM', keyDerivation: kd, salt: 'mysalt', iterations: 4096, outputFormat: 'hex' };
    const ct = await applyOperation('aes_encrypt', INPUTS.unicode, p);
    const pt = await applyOperation('aes_decrypt', ct, p);
    check(`aes GCM ${kd} roundtrip`, pt === INPUTS.unicode);
  }

  // GCM with associated data
  {
    const p = { key: HEXKEY32, keyFormat: 'hex', mode: 'GCM', outputFormat: 'hex', associatedData: 'header-v1' };
    const ct = await applyOperation('aes_encrypt', INPUTS.ascii, p);
    const pt = await applyOperation('aes_decrypt', ct, p);
    check('aes GCM with AAD roundtrip', pt === INPUTS.ascii);
    // wrong AAD must fail authentication
    try {
      await applyOperation('aes_decrypt', ct, { ...p, associatedData: 'tampered' });
      check('aes GCM AAD tamper rejected', false, 'decrypt succeeded with wrong AAD');
    } catch { check('aes GCM AAD tamper rejected', true); }
  }

  // Ground truth vs Node crypto: GCM
  {
    const pt = 'Attack at dawn - verify against Node';
    const ct = await applyOperation('aes_encrypt', pt, { key: HEXKEY32, keyFormat: 'hex', mode: 'GCM', iv: IV12, outputFormat: 'hex' });
    const dataHex = ct.split(':')[1];
    const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(HEXKEY32, 'hex'), Buffer.from(IV12, 'hex'));
    const body = Buffer.concat([c.update(Buffer.from(pt, 'utf8')), c.final()]);
    const tag = c.getAuthTag();
    const expected = Buffer.concat([body, tag]).toString('hex');
    check('aes-256-gcm matches Node crypto', dataHex === expected, `${dataHex} vs ${expected}`);
  }

  // Ground truth vs Node crypto: CBC (PKCS7)
  {
    const pt = 'Block chaining ground truth test!!';
    const ct = await applyOperation('aes_encrypt', pt, { key: HEXKEY32, keyFormat: 'hex', mode: 'CBC', iv: IV16, outputFormat: 'hex' });
    const dataHex = ct.split(':')[1];
    const c = nodeCrypto.createCipheriv('aes-256-cbc', Buffer.from(HEXKEY32, 'hex'), Buffer.from(IV16, 'hex'));
    const expected = Buffer.concat([c.update(Buffer.from(pt, 'utf8')), c.final()]).toString('hex');
    check('aes-256-cbc matches Node crypto', dataHex === expected, `${dataHex} vs ${expected}`);
  }

  // Friendly validation messages (coordinator request)
  await expectThrow('aes bad GCM IV length message',
    () => applyOperation('aes_encrypt', 'x', { key: HEXKEY32, keyFormat: 'hex', mode: 'GCM', iv: IV16, outputFormat: 'hex' }),
    'AES-GCM needs 12');
  await expectThrow('aes bad CBC IV length message',
    () => applyOperation('aes_encrypt', 'x', { key: HEXKEY32, keyFormat: 'hex', mode: 'CBC', iv: IV12, outputFormat: 'hex' }),
    'AES-CBC needs 16');
  await expectThrow('aes bad key length message',
    () => applyOperation('aes_encrypt', 'x', { key: 'aabbcc', keyFormat: 'hex', mode: 'CBC', outputFormat: 'hex' }),
    'Key is 3 bytes (read as hex); AES needs 16, 24 or 32');

  // aes_generate + aes_key_from_password
  {
    const g = await applyOperation('aes_generate', '', { keySize: 256 });
    check('aes_generate 256 produces 32-byte key', typeof g.hex === 'string' && g.hex.length === 64);
    const k1 = await applyOperation('aes_key_from_password', '', { password: 'pw', keySize: 256, method: 'pbkdf2', salt: 'salt', iterations: 10000, outputFormat: 'hex' });
    const k2 = await applyOperation('aes_key_from_password', '', { password: 'pw', keySize: 256, method: 'pbkdf2', salt: 'salt', iterations: 10000, outputFormat: 'hex' });
    check('aes_key_from_password deterministic 32 bytes', k1 === k2 && k1.length === 64);
  }
}

// ============================ Raw AES-CTS ============================
async function testCts() {
  // CTS must round-trip for any length >= 16, including non-aligned and exact multiples.
  for (const len of [16, 17, 31, 32, 33, 48, 100]) {
    const data = new Uint8Array(len);
    for (let i = 0; i < len; i++) data[i] = (i * 37 + 11) & 0xff;
    const key = fromHex(HEXKEY32);
    const ct = await ctsMod.aesEncryptCTS(data, key);
    const pt = await ctsMod.aesDecryptCTS(ct, key);
    check(`AES-CTS roundtrip len=${len}`, ct.length === len && hex(pt) === hex(data), `ctLen=${ct.length}`);
  }
}

// ============================ Kerberos ============================
async function testKerberos() {
  for (const keyType of ['RC4', 'AES128', 'AES256']) {
    for (const [label, input] of Object.entries(INPUTS)) {
      const ct = await applyOperation('kerberos_encrypt', input, { key: 'S3cretPass!', keyType });
      const pt = await applyOperation('kerberos_decrypt', ct, { key: 'S3cretPass!', keyType });
      check(`kerberos ${keyType} roundtrip [${label}]`, pt === input, `got "${pt.slice(0, 40)}"`);
      check(`kerberos ${keyType} ciphertext is hex [${label}]`, /^[0-9a-f]*$/.test(ct) && ct.length > 0);
    }
    // wrong key must fail the integrity check
    const ct = await applyOperation('kerberos_encrypt', 'secret data', { key: 'S3cretPass!', keyType });
    try {
      await applyOperation('kerberos_decrypt', ct, { key: 'WrongPass!', keyType });
      check(`kerberos ${keyType} wrong key rejected`, false, 'decrypt succeeded with wrong key');
    } catch { check(`kerberos ${keyType} wrong key rejected`, true); }
  }
}

// ============================ ChaCha20 / XChaCha20 Poly1305 ============================
async function testChacha() {
  const key = HEXKEY32;
  const nonce12 = IV12;
  const nonce24 = IV12 + IV12;

  // round-trip + AAD
  for (const [label, input] of Object.entries(INPUTS)) {
    const enc = await applyOperation('chacha20_poly1305_encrypt', input, { key, nonce: nonce12, associatedData: 'aad1' });
    const pt = await applyOperation('chacha20_poly1305_decrypt', enc.ciphertext, { key, nonce: nonce12, associatedData: 'aad1' });
    check(`chacha20poly1305 roundtrip [${label}]`, pt === input);
    const encX = await applyOperation('xchacha20_poly1305_encrypt', input, { key, nonce: nonce24, associatedData: 'aad1' });
    const ptX = await applyOperation('xchacha20_poly1305_decrypt', encX.ciphertext, { key, nonce: nonce24, associatedData: 'aad1' });
    check(`xchacha20poly1305 roundtrip [${label}]`, ptX === input);
  }

  // cross-check vs @noble directly
  {
    const enc = await applyOperation('chacha20_poly1305_encrypt', INPUTS.ascii, { key, nonce: nonce12 });
    const ref = nobleChacha.chacha20poly1305(fromHex(key), fromHex(nonce12)).encrypt(te(INPUTS.ascii));
    check('chacha20poly1305 matches @noble', enc.ciphertext === hex(ref));
    const encX = await applyOperation('xchacha20_poly1305_encrypt', INPUTS.ascii, { key, nonce: nonce24 });
    const refX = nobleChacha.xchacha20poly1305(fromHex(key), fromHex(nonce24)).encrypt(te(INPUTS.ascii));
    check('xchacha20poly1305 matches @noble', encX.ciphertext === hex(refX));
  }

  // RFC 8439 ChaCha20-Poly1305 test vector (section 2.8.2)
  {
    const k = '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f';
    const n = '070000004041424344454647';
    const aad = '50515253c0c1c2c3c4c5c6c7';
    const pt = te("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const expectedCtTag =
      'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
      '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
      '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
      '3ff4def08e4b7a9de576d26586cec64b6116' +
      '1ae10b594f09e26a7e902ecbd0600691';
    // op takes aad as a utf8 string; this vector's aad is raw bytes, so cross-check at the lib boundary.
    const ref = nobleChacha.chacha20poly1305(fromHex(k), fromHex(n), fromHex(aad)).encrypt(pt);
    check('chacha20poly1305 RFC 8439 vector', hex(ref) === expectedCtTag, hex(ref).slice(0, 32));
  }
}

// ============================ AES-SIV / AES-GCM-SIV / AES-KW ============================
async function testAesExtraModes() {
  // AES-SIV round-trip + @noble cross-check
  {
    const key = HEXKEY32; // 32 bytes -> AES-128 SIV
    const enc = await applyOperation('aes_siv_encrypt', INPUTS.unicode, { key, associatedData: 'ctx' });
    const pt = await applyOperation('aes_siv_decrypt', enc.ciphertext, { key, associatedData: 'ctx' });
    check('aes-siv roundtrip', pt === INPUTS.unicode);
    const ref = nobleAes.aessiv(fromHex(key), te('ctx')).encrypt(te(INPUTS.unicode));
    check('aes-siv matches @noble', enc.ciphertext === hex(ref));
  }
  // AES-GCM-SIV round-trip + @noble cross-check + RFC 8452 vector
  {
    const key = HEXKEY32;
    const enc = await applyOperation('aes_gcm_siv_encrypt', INPUTS.ascii, { key, nonce: IV12, associatedData: 'ctx' });
    const pt = await applyOperation('aes_gcm_siv_decrypt', enc.ciphertext, { key, nonce: IV12, associatedData: 'ctx' });
    check('aes-gcm-siv roundtrip', pt === INPUTS.ascii);
    const ref = nobleAes.gcmsiv(fromHex(key), fromHex(IV12), te('ctx')).encrypt(te(INPUTS.ascii));
    check('aes-gcm-siv matches @noble', enc.ciphertext === hex(ref));
    // RFC 8452 appendix C.1 (empty plaintext, empty AAD)
    const vk = '01000000000000000000000000000000';
    const vn = '030000000000000000000000';
    const refV = nobleAes.gcmsiv(fromHex(vk), fromHex(vn)).encrypt(new Uint8Array(0));
    check('aes-gcm-siv RFC 8452 empty vector', hex(refV) === 'dc20e2d83f25705bb49e439eca56de25');
  }
  // AES Key Wrap RFC 3394 vector (128-bit KEK + 128-bit key)
  {
    const kek = '000102030405060708090a0b0c0d0e0f';
    const keyData = '00112233445566778899aabbccddeeff';
    const wrapped = await applyOperation('aes_key_wrap', keyData, { kek, outputFormat: 'hex' });
    check('aes-kw RFC 3394 vector', wrapped === '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5',
      wrapped);
    const unwrapped = await applyOperation('aes_key_unwrap', wrapped, { kek, outputFormat: 'hex' });
    check('aes-kw unwrap roundtrip', unwrapped === keyData, unwrapped);
  }
}

// ============================ Salsa20 / XSalsa20 ============================
async function testSalsa() {
  const key = HEXKEY32;
  const nonce8 = '0001020304050607';
  const nonce24 = IV12 + IV12;
  for (const [label, input] of Object.entries(INPUTS)) {
    if (input === '') continue; // decrypt regex needs a ciphertext line
    const encText = await applyOperation('salsa20_encrypt', input, { key, nonce: nonce8 });
    const pt = await applyOperation('salsa20_decrypt', encText, { key, nonce: nonce8 });
    check(`salsa20 roundtrip [${label}]`, pt === input, `got "${pt.slice(0, 30)}"`);
    const encTextX = await applyOperation('xsalsa20_encrypt', input, { key, nonce: nonce24 });
    const ptX = await applyOperation('xsalsa20_decrypt', encTextX, { key, nonce: nonce24 });
    check(`xsalsa20 roundtrip [${label}]`, ptX === input);
  }
  // cross-check vs @noble
  {
    const encText = await applyOperation('salsa20_encrypt', INPUTS.ascii, { key, nonce: nonce8 });
    const ctHex = encText.match(/Ciphertext:\s*([0-9a-f]+)/)[1];
    const ref = nobleSalsa.salsa20(fromHex(key), fromHex(nonce8), te(INPUTS.ascii));
    check('salsa20 matches @noble', ctHex === hex(ref));
    const encTextX = await applyOperation('xsalsa20_encrypt', INPUTS.ascii, { key, nonce: nonce24 });
    const ctHexX = encTextX.match(/Ciphertext:\s*([0-9a-f]+)/)[1];
    const refX = nobleSalsa.xsalsa20(fromHex(key), fromHex(nonce24), te(INPUTS.ascii));
    check('xsalsa20 matches @noble', ctHexX === hex(refX));
  }
}

// ============================ RC4 ============================
async function testRc4() {
  // Known vector RC4("Key", "Plaintext") = BBF316E8D940AF0AD3
  const v = await applyOperation('rc4_encrypt', 'Plaintext', { key: 'Key', keyFormat: 'text', outputFormat: 'hex' });
  check('rc4 known vector', v === 'bbf316e8d940af0ad3', v);
  // round-trip across key/output formats
  for (const keyFormat of ['text', 'hex', 'base64']) {
    const key = keyFormat === 'hex' ? HEXKEY16 : keyFormat === 'base64' ? btoa('secretkey!') : 'secretkey!';
    for (const outputFormat of ['hex', 'base64']) {
      for (const [label, input] of Object.entries(INPUTS)) {
        const ct = await applyOperation('rc4_encrypt', input, { key, keyFormat, outputFormat });
        const pt = await applyOperation('rc4_decrypt', ct, { key, keyFormat, outputFormat });
        check(`rc4 ${keyFormat}/${outputFormat} roundtrip [${label}]`, pt === input);
      }
    }
  }
}

// ============================ DES / 3DES / Blowfish ============================
async function testBlockCiphers() {
  // DES known-answer vector (single ECB block, no padding), via the engine.
  {
    const des = new desMod.DESCipher(fromHex('0123456789abcdef'));
    const out = des.encryptBlock(fromHex('4e6f772069732074'));
    check('DES FIPS known-answer vector', hex(out) === '3fa40e8a984d4815', hex(out));
    const back = des.decryptBlock(out);
    check('DES block decrypt inverts', hex(back) === '4e6f772069732074');
  }
  // DES / 3DES round-trip via ops
  for (const [encOp, decOp, key] of [
    ['des_encrypt', 'des_decrypt', '12345678'],
    ['tripledes_encrypt', 'tripledes_decrypt', '0123456789abcdef01234567'],
  ]) {
    for (const keyFormat of ['ascii', 'hex']) {
      const k = keyFormat === 'hex' ? Buffer.from(key, 'ascii').toString('hex') : key;
      for (const outputFormat of ['hex', 'base64']) {
        for (const [label, input] of Object.entries(INPUTS)) {
          if (input === '') continue;
          const ct = await applyOperation(encOp, input, { key: k, keyFormat, outputFormat });
          const pt = await applyOperation(decOp, ct, { key: k, keyFormat, outputFormat });
          check(`${encOp} ${keyFormat}/${outputFormat} roundtrip [${label}]`, pt === input, `got "${pt.slice(0, 30)}"`);
        }
      }
    }
  }

  // Blowfish published ECB block vector: key=00..00 pt=00..00 -> ct=4EF997456198DD78
  {
    const cipher = new blowfishMod.BlowfishCipher(new Uint8Array(8));
    const [l, r] = cipher.encryptBlock(0, 0);
    const ctHex = (l >>> 0).toString(16).padStart(8, '0') + (r >>> 0).toString(16).padStart(8, '0');
    check('Blowfish known-answer vector', ctHex === '4ef997456198dd78', ctHex);
  }
  // Blowfish round-trip via ops
  for (const keyFormat of ['ascii', 'hex']) {
    const k = keyFormat === 'hex' ? HEXKEY16 : 'secretkey';
    for (const outputFormat of ['hex', 'base64']) {
      for (const [label, input] of Object.entries(INPUTS)) {
        if (input === '') continue;
        const ct = await applyOperation('blowfish_encrypt', input, { key: k, keyFormat, outputFormat });
        const pt = await applyOperation('blowfish_decrypt', ct, { key: k, keyFormat, outputFormat });
        check(`blowfish ${keyFormat}/${outputFormat} roundtrip [${label}]`, pt === input, `got "${pt.slice(0, 30)}"`);
      }
    }
  }
}

// ============================ XOR ============================
async function testXor() {
  const out = await applyOperation('xor', INPUTS.ascii, { key: 'AB', keyFormat: 'ascii', outputFormat: 'hex' });
  const inBytes = te(INPUTS.ascii);
  const keyBytes = te('AB');
  const expected = hex(inBytes.map((b, i) => b ^ keyBytes[i % keyBytes.length]));
  check('xor keystream correctness', out === expected, `${out} vs ${expected}`);
}

// ============================ RSA + signatures + envelope + password ============================
async function testRsaAndFriends() {
  const kp = await applyOperation('rsa_generate', '', { keySize: 2048 });
  check('rsa_generate returns PEM keys', typeof kp.publicKeyPem === 'string' && kp.publicKeyPem.includes('BEGIN PUBLIC KEY'));

  // RSA encrypt/decrypt
  const ct = await applyOperation('rsa_encrypt', INPUTS.unicode, { key: kp.publicKeyPem });
  const pt = await applyOperation('rsa_decrypt', ct, { key: kp.privateKeyPem });
  check('rsa encrypt/decrypt roundtrip', pt === INPUTS.unicode);

  // sign / verify
  const sig = await applyOperation('sign_message', INPUTS.ascii, { privateKey: kp.privateKeyPem });
  const ok = await applyOperation('verify_signature', INPUTS.ascii, { signature: sig, publicKey: kp.publicKeyPem });
  check('rsa sign/verify valid', ok === true);
  const bad = await applyOperation('verify_signature', 'tampered', { signature: sig, publicKey: kp.publicKeyPem });
  check('rsa verify rejects tampered', bad === false);

  // envelope
  const env = await applyOperation('envelope_encrypt', INPUTS.unicode, { publicKey: kp.publicKeyPem });
  const envPt = await applyOperation('envelope_decrypt', env, { privateKey: kp.privateKeyPem });
  check('envelope encrypt/decrypt roundtrip', envPt === INPUTS.unicode);

  // enhanced envelope
  const eenv = await applyOperation('enhanced_envelope_encrypt', INPUTS.ascii, { publicKey: kp.publicKeyPem });
  const eenvPt = await applyOperation('enhanced_envelope_decrypt', eenv, { privateKey: kp.privateKeyPem });
  check('enhanced envelope roundtrip', eenvPt === INPUTS.ascii);

  // password-based
  const penc = await applyOperation('password_encrypt', INPUTS.unicode, { password: 'hunter2' });
  const pdec = await applyOperation('password_decrypt', penc, { password: 'hunter2' });
  check('password encrypt/decrypt roundtrip', pdec === INPUTS.unicode);

  // compress + encrypt
  const cenc = await applyOperation('compress_encrypt', INPUTS.long, { password: 'hunter2' });
  const cdec = await applyOperation('decrypt_decompress', cenc, { password: 'hunter2' });
  check('compress+encrypt roundtrip', cdec === INPUTS.long);
}

// ============================ ECDSA / ECDH ============================
async function testEcc() {
  const b64 = (buf) => Buffer.from(new Uint8Array(buf)).toString('base64');

  // ECDSA P-256
  const sk = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const priv = b64(await webcrypto.subtle.exportKey('pkcs8', sk.privateKey));
  const sig = await applyOperation('ecdsa_sign', INPUTS.ascii, { privateKey: priv, curve: 'P-256', hash: 'SHA-256', format: 'base64' });
  const sigBytes = Uint8Array.from(Buffer.from(sig, 'base64'));
  const verified = await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, sk.publicKey, sigBytes, te(INPUTS.ascii));
  check('ecdsa_sign verifies with WebCrypto', verified === true);

  // ECDH P-256: both parties derive the same secret
  const genPem = async () => {
    const kp = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const toPem = (b64s, type) => `-----BEGIN ${type}-----\n${b64s.match(/.{1,64}/g).join('\n')}\n-----END ${type}-----`;
    return {
      priv: toPem(b64(await webcrypto.subtle.exportKey('pkcs8', kp.privateKey)), 'PRIVATE KEY'),
      pub: toPem(b64(await webcrypto.subtle.exportKey('spki', kp.publicKey)), 'PUBLIC KEY'),
    };
  };
  const a = await genPem();
  const b = await genPem();
  const s1 = await applyOperation('ecdh_key_agreement', '', { privateKey: a.priv, publicKey: b.pub, curve: 'P-256', keyLength: 32, format: 'hex' });
  const s2 = await applyOperation('ecdh_key_agreement', '', { privateKey: b.priv, publicKey: a.pub, curve: 'P-256', keyLength: 32, format: 'hex' });
  check('ecdh shared secrets agree', s1 === s2 && s1.length === 64, `${s1.slice(0, 16)} vs ${s2.slice(0, 16)}`);
}

// Run
try {
  await testAes();
  await testCts();
  await testKerberos();
  await testChacha();
  await testAesExtraModes();
  await testSalsa();
  await testRc4();
  await testBlockCiphers();
  await testXor();
  await testRsaAndFriends();
  await testEcc();
} catch (e) {
  console.error('Harness error:', e);
  failed++;
  failures.push('harness: ' + (e.message || e));
}

console.log(`\n${'='.repeat(60)}`);
console.log(`Symmetric suite: ${passed} passed, ${failed} failed`);
if (failures.length) {
  console.log('\nFailures:');
  for (const f of failures) console.log('  - ' + f);
}
await server.close();
process.exit(failed > 0 ? 1 : 0);
