// Binary-capable parameters: every op parameter that holds bytes (key, IV,
// nonce, salt, AAD, label, context, seed, customization, KEK, secret ...) must
// get the Text / Hex / Base64 / File control, or say why not.
//
// A parameter passes when
//   (a) its definition has fileFormatParam naming a select that is in the op's
//       params, has hex among its options and renders as the segmented format
//       control (ParamField isFormatSelect), or
//   (b) it is a key field (type 'key') read by the key loader, or
//   (c) it is in ALLOW below with a one-line reason.
// Then: format defaults keep legacy behaviour, and vectors run with hex /
// base64 / text forms of the same bytes.
//
// Run: node tests/binaryParams.test.mjs

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations, applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
const { ARGON2_MAX_M_KIB } = await server.ssrLoadModule('./src/lib/kdf/argon2.js');
const bcryptjs = (await server.ssrLoadModule('bcryptjs')).default;

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const quiet = console.error;
console.error = () => {};
const run = async (id, input, params) => { try { const r = await applyOperation(id, input, params); return r instanceof Uint8Array ? r : String(r); } catch (e) { return 'THROW ' + e.message; } };
const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (h) => Buffer.from(h, 'hex').toString('base64');
const thex = (s) => Buffer.from(s, 'utf8').toString('hex');

// ---- (c) allow-list: text by nature ------------------------------------
const CLASSICAL = 'classical cipher keyword / letters, text by definition';
const PASS = 'password / passphrase, text by definition';
const ALLOW = {};
const allow = (keys, reason) => { for (const k of keys) ALLOW[k] = reason; };
const both = (ops, p) => ops.flatMap((o) => [`${o}_encode.${p}`, `${o}_decode.${p}`]);
allow([
  ...both(['vigenere', 'playfair', 'bifid', 'hill', 'columnar', 'adfgx', 'autokey', 'gronsfeld', 'polybius', 'nihilist', 'trifid', 'straddling', 'runningkey', 'substitution'].filter((o) => o !== 'substitution'), 'keyStr'),
  'beaufort.keyStr', 'porta.keyStr', ...both(['foursquare'], 'keyStr1'), ...both(['foursquare'], 'keyStr2'),
  ...both(['adfgx', 'nihilist'], 'keyStr2'), ...both(['hill3x3'], 'hillKey'), ...both(['fractionated_morse'], 'morseKey'),
  ...both(['morbit'], 'morbitKey'), ...both(['pollux'], 'polluxKey'), ...both(['book_cipher'], 'bookKeyText'),
  ...both(['vic'], 'vicKeygroup'), ...both(['vic'], 'vicPhrase'), 'vic_keygen.vicKeygroup', 'vic_keygen.vicPhrase',
  ...both(['vigenere_polish', 'vigenere_german', 'vigenere_turkish'], 'key'),
  ...both(['substitution'], 'keyAlphabet'),
  'keyed_vigenere_kryptos_encrypt.kvKey', 'keyed_vigenere_kryptos_encrypt.kvAlphabet', 'keyed_vigenere_kryptos_decrypt.kvKey', 'keyed_vigenere_kryptos_decrypt.kvAlphabet',
], CLASSICAL);
allow(operations.flatMap((o) => (o.params || []).includes('keyPassphrase') ? [`${o.id}.keyPassphrase`] : []), PASS);
allow(both(['base_anything'], 'baseAlphabet'), 'alphabet characters, text by definition');
allow(['generate_string.customCharset'], 'character set, text by definition');
allow(['pgp_encrypt.pgpRecipientKey', 'pgp_decrypt.pgpPrivateKey', 'pgp_sign.pgpPrivateKey', 'pgp_verify.pgpPublicKey', 'pgp_decrypt.pgpVerifyKey'], 'armored OpenPGP key text, parsed by the OpenPGP loader');
allow(['django_pbkdf2_sha256.salt', 'phpass_hash.salt'], 'salt is stored as characters inside the hash string');
allow(['lms_verify.hbsPublicKey'], 'LMS/HSS public key, hex encoding by definition (RFC 8554)');
allow(['aes_addroundkey.roundKey', 'aes_block_encrypt_from_primitives.aesKey', 'aes_block_decrypt_from_primitives.aesKey', 'feistel_round.roundKey', 'feistel_round_inverse.roundKey'], 'teaching primitive, hex by definition');
allow(['cbc_bitflip.priorBlock'], 'ciphertext block in hex by definition (attack calculator)');
allow(['shellcode_xor_encode.key'], 'own notation: 0x41 / \\x41 = bytes, else text');
allow(['crack_hash.wordlist', 'crack_7z_password.wordlist', 'crack_zip_password.wordlist', 'crack_pdf_password.wordlist', 'jwt_crack_secret.jwtWordlist'], 'wordlist lines, text by definition');
allow(['output_sink.label'], 'label is a name');
allow(['generate_string.seed', 'xxh32.seed', 'xxh64.seed', 'murmur3_x86_32.seed'], 'numeric seed');
allow(['jwt_sign.jwtHeader'], 'JSON header text');
allow(['jwt_attack_kid_sql.jwtKnownKey'], 'value an injected SQL query returns, text by definition');
allow(['json_flatten.delimiter', 'json_unflatten.delimiter'], 'separator characters');
allow(['steg_embed.stegMessage', 'steg_audio_embed.stegMessage', 'steg_file_embed.stegMessage'], 'message text (the carrier is the data)');
allow(['flask_session_verify.flaskSalt'], 'Flask salt string, text by framework');
allow(['regf_dump.regKeyPath'], 'registry key path is a name');
allow(['openssl_enc_encrypt.osslSalt', 'openssl_enc_decrypt.osslDecSalt'], 'openssl enc -S salt: 8 bytes as hex by definition');
allow(['aes_encrypt.hkdfInfo', 'aes_decrypt.hkdfInfo'], 'HKDF info label of the built-in AES key derivation, a UTF-8 string');
allow(['blake3_derive_key.blake3Context'], 'BLAKE3 derive_key context is a hardcoded UTF-8 string by specification');
allow(['jwe_inspect.viewersJoseKey', 'paseto_inspect.viewersPasetoKey', 'jwt_inspect.viewersJwtKey', 'minisign_inspect.viewersSignPublicKey', 'signify_inspect.viewersSignPublicKey'],
  'inspector key in the format of its token family (JWK / PEM / PASERK / minisign), parsed by the viewer');
allow(['fernet_inspect.viewersFernetKey'], 'Fernet key is base64url by specification');
allow(['signed_cookie_inspect.viewersCookieSecret', 'signed_cookie_inspect.viewersCookieSalt', 'aws_sigv4_inspect.viewersSigv4Secret'],
  'framework secret / salt strings, text by framework');

// ---- systematic scan -------------------------------------------------------
const RE = /key|iv\b|nonce|salt|aad|associated|label|context|seed|tweak|custom|kek|personali|info|secret/i;
const TYPES = new Set(['string', 'text', 'textarea', 'key']);
const FORMAT_VALUES = new Set(['text', 'utf8', 'hex', 'base64', 'base64url', 'file', 'auto', 'raw', 'bytes', 'binary']);
const optVals = (d) => (d.options || []).map((o) => String(typeof o === 'object' ? o.value : o));
const isFormatSelect = (d) => { const v = optVals(d); return d.type === 'select' && v.length >= 2 && v.length <= 6 && v.every((x) => FORMAT_VALUES.has(x.toLowerCase())) && v.includes('hex') && v.some((x) => /^(text|base64)$/.test(x)); };
const isFormatParamName = (p) => /Format$|^keyType$|^format$/.test(p);

let checked = 0, withControl = 0, keyFields = 0, allowListed = 0;
const missing = [];
const usedAllow = new Set();
for (const o of operations) {
  for (const p of o.params || []) {
    const d = S.paramDef(o.id, p);
    if (!d || !TYPES.has(d.type) || isFormatParamName(p)) continue;
    if (!(RE.test(p) || RE.test(d.label || ''))) continue;
    checked++;
    const k = `${o.id}.${p}`;
    const fp = d.fileFormatParam;
    if (fp && o.params.includes(fp)) {
      const fd = S.paramDef(o.id, fp);
      const ok = fd && isFormatSelect(fd);
      check(`${k}: format select ${fp} renders as Text/Hex/Base64 control`, ok, fd ? optVals(fd).join(',') : 'no definition');
      if (ok) { withControl++; continue; }
    }
    if (d.type === 'key') { keyFields++; continue; }
    if (ALLOW[k]) { allowListed++; usedAllow.add(k); continue; }
    missing.push(`${k}${fp ? ` (fileFormatParam ${fp} not in params)` : ''}`);
  }
}
check('every bytes-like parameter has a format control, is a key field or is allow-listed', missing.length === 0, missing.join(', '));
const stale = Object.keys(ALLOW).filter((k) => !usedAllow.has(k));
check('allow-list has no stale entries', stale.length === 0, stale.join(', '));
console.log(`binaryParams: checked ${checked} / with control ${withControl} / key fields ${keyFields} / allow-listed ${allowListed}`);

// ---- new format params: declared, appended, defaults = legacy ---------------
const op = (id) => operations.find((x) => x.id === id);
const encDec = (n) => n.flatMap((c) => [`${c}_encrypt`, `${c}_decrypt`]);
const BLOCK = ['twofish', 'serpent', 'camellia', 'cast5', 'idea', 'rc5', 'rc6', 'sm4', 'aria', 'seed'];
const EXPECT = [
  [encDec(BLOCK), 'iv', 'blockIvFormat', 'hex'],
  [encDec(['salsa20', 'xsalsa20']), 'key', 'keyFormat', 'hex'],
  [encDec(['salsa20', 'xsalsa20']), 'nonce', 'nonceFormat', 'hex'],
  [encDec(['gost_magma', 'kuznyechik']), 'key', 'keyFormat', 'hex'],
  [['aes_key_wrap', 'aes_key_unwrap'], 'kek', 'kekFormat', 'hex'],
  [['gmac'], 'macIv', 'macIvFormat', 'auto'],
  [['kmac128', 'kmac256', 'cshake128', 'cshake256', 'tuplehash128', 'tuplehash256', 'parallelhash128', 'parallelhash256'], 'customization', 'customFormat', 'text'],
  [encDec(['tea', 'xtea', 'xxtea']), 'teaKey', 'teaKeyFormat', 'hex'],
  [['rsa_encrypt', 'rsa_decrypt', 'rsa_oaep_encrypt', 'rsa_oaep_decrypt'], 'oaepLabel', 'labelFormat', 'text'],
  [['ed25519ctx_sign', 'ed25519ctx_verify'], 'edContext', 'contextFormat', 'text'],
  [['scrypt_hash', 'argon2_hash', 'aes_key_from_password'], 'salt', 'saltFormat', 'text'],
  [['bcrypt_hash'], 'salt', 'bcryptSaltFormat', 'text'],
  [['hmac_drbg'], 'seed', 'seedFormat', 'text'],
  [['jwt_sign', 'jwt_verify'], 'jwtSecret', 'jwtSecretFormat', 'text'],
  [['xor_multikey_encode', 'xor_multikey_decode'], 'keyStr', 'textKeyFormat', 'text'],
  [['kerberos_encrypt', 'kerberos_decrypt'], 'key', 'kerberosKeyFormat', 'text'],
  [['flask_session_verify'], 'flaskSecret', 'flaskSecretFormat', 'text'],
  [['macaroon_inspect'], 'viewersMacaroonKey', 'macaroonKeyFormat', 'text'],
  [['padding_oracle_sim'], 'oracleKey', 'oracleKeyFormat', 'auto'],
];
for (const [ids, vp, fp, dflt] of EXPECT) {
  for (const id of ids) {
    const o = op(id);
    check(`${id} exists`, !!o);
    if (!o) continue;
    check(`${id}.${vp} -> ${fp}`, S.paramDef(id, vp)?.fileFormatParam === fp && o.params.includes(fp), o.params.join(','));
    check(`${id}.${fp} is the last-added param (after ${vp})`, o.params.indexOf(fp) > o.params.indexOf(vp));
    check(`${id}.${fp} default ${dflt}`, S.paramDefault(id, fp) === dflt, S.paramDefault(id, fp));
  }
}
check('aes_decrypt.plainFormat appended, default text', op('aes_decrypt').params.indexOf('plainFormat') === op('aes_decrypt').params.indexOf('aadFormat') + 1 && S.paramDefault('aes_decrypt', 'plainFormat') === 'text');
check('argon2 memory max = op limit', S.paramDef('argon2_hash', 'memory').max === ARGON2_MAX_M_KIB && S.paramDef('argon2_derive', 'memory').max === ARGON2_MAX_M_KIB, S.paramDef('argon2_hash', 'memory').max);
check('argon2 memory above the max is a field error', (await run('argon2_hash', 'pw', { salt: 'saltsalt', memory: 2097152 })).includes('at most 1048576'));

// ---- vectors -----------------------------------------------------------------
// Block cipher IV: hex vs base64 vs text of the same bytes; absent = hex.
{
  const key = '000102030405060708090a0b0c0d0e0f';
  const ivHex = '0f0e0d0c0b0a09080706050403020100';
  for (const c of ['twofish', 'camellia', 'sm4']) {
    const base = await run(`${c}_encrypt`, 'block cipher iv', { key, keyFormat: 'hex', iv: ivHex, blockMode: 'CBC' });
    const viaHex = await run(`${c}_encrypt`, 'block cipher iv', { key, keyFormat: 'hex', iv: ivHex, blockMode: 'CBC', blockIvFormat: 'hex' });
    const viaB64 = await run(`${c}_encrypt`, 'block cipher iv', { key, keyFormat: 'hex', iv: b64(ivHex), blockMode: 'CBC', blockIvFormat: 'base64' });
    const viaFile = await run(`${c}_encrypt`, 'block cipher iv', { key, keyFormat: 'hex', iv: `data:application/octet-stream;base64,${b64(ivHex)}`, blockMode: 'CBC', blockIvFormat: 'file' });
    check(`${c} CBC IV absent format = hex`, base === viaHex && /^[0-9a-f]+$/.test(base), base);
    check(`${c} CBC IV hex = base64 = file`, viaB64 === base && viaFile === base, viaB64);
    const back = await run(`${c}_decrypt`, base, { key, keyFormat: 'hex', iv: b64(ivHex), blockMode: 'CBC', blockIvFormat: 'base64' });
    check(`${c} CBC decrypt with base64 IV`, back === 'block cipher iv', back);
  }
  const txt = await run('serpent_encrypt', 'x', { key, keyFormat: 'hex', iv: 'ABCDEFGHIJKLMNOP', blockMode: 'CBC', blockIvFormat: 'text' });
  const same = await run('serpent_encrypt', 'x', { key, keyFormat: 'hex', iv: thex('ABCDEFGHIJKLMNOP'), blockMode: 'CBC' });
  check('serpent CBC IV text = hex of its UTF-8', txt === same, txt);
  check('bad hex IV names the field', (await run('aria_encrypt', 'x', { key, keyFormat: 'hex', iv: 'zz', blockMode: 'CBC' })).includes('IV (read as hex): "z" at position 1 is not a hex digit'));
}

// Salsa20: eSTREAM 256-bit set 1 vector 0 (key 80 00.., IV 0): first 64 keystream bytes.
{
  const key = '80' + '00'.repeat(31);
  const want = 'e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844b22c97559e2723c7cbbd3fe4fc8d9a0744652a83e72a9c461876af4d7ef1a117';
  const zeros = '\u0000'.repeat(64);
  const ct = (r) => (/Ciphertext:\s*([0-9a-f]+)/.exec(r) || [])[1];
  const a = await run('salsa20_encrypt', zeros, { key, nonce: '0000000000000000' });
  check('Salsa20 eSTREAM set 1 #0 (hex key / nonce)', ct(a) === want, a);
  const b = await run('salsa20_encrypt', zeros, { key: b64(key), keyFormat: 'base64', nonce: 'AAAAAAAAAAA=', nonceFormat: 'base64' });
  check('Salsa20 same vector with base64 key / nonce', ct(b) === want, b);
  const c = await run('salsa20_decrypt', `Ciphertext: ${want}`, { key: `data:;base64,${b64(key)}`, keyFormat: 'file', nonce: '00'.repeat(8), nonceFormat: 'hex' });
  check('Salsa20 decrypt with file key', c === zeros, JSON.stringify(c).slice(0, 60));
  const k32 = 'K'.repeat(32), n24 = 'N'.repeat(24);
  const x = await run('xsalsa20_encrypt', 'xs', { key: k32, keyFormat: 'text', nonce: n24, nonceFormat: 'text' });
  const y = await run('xsalsa20_encrypt', 'xs', { key: thex(k32), nonce: thex(n24) });
  check('XSalsa20 text key / nonce = hex of their bytes', ct(x) && ct(x) === ct(y), x);
  check('Salsa20 bad base64 nonce names the field', (await run('salsa20_encrypt', 'x', { key, nonce: '***', nonceFormat: 'base64' })).includes('Nonce is not valid base64'));
}

// AES Key Wrap RFC 3394 4.1 (128-bit KEK, 128-bit key data).
{
  const kek = '000102030405060708090A0B0C0D0E0F';
  const data = '00112233445566778899AABBCCDDEEFF';
  const want = '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5';
  check('AES-KW RFC 3394 4.1 hex KEK', (await run('aes_key_wrap', data, { kek, outputFormat: 'hex' })) === want);
  check('AES-KW RFC 3394 4.1 base64 KEK', (await run('aes_key_wrap', data, { kek: b64(kek), kekFormat: 'base64', outputFormat: 'hex' })) === want);
  check('AES-KW unwrap base64 KEK', (await run('aes_key_unwrap', want, { kek: b64(kek), kekFormat: 'base64', outputFormat: 'hex' })) === data.toLowerCase());
}

// GMAC = GCM test case 1 (K=0, IV=0, no data): tag 58e2fcce...
{
  const want = '58e2fccefa7e3061367f1d57a4e7455a';
  check('GMAC GCM TC1 hex IV (auto)', (await run('gmac', '', { macKey: '00'.repeat(16), macKeyFormat: 'hex', macIv: '00'.repeat(12) })) === want);
  check('GMAC GCM TC1 base64 IV', (await run('gmac', '', { macKey: '00'.repeat(16), macKeyFormat: 'hex', macIv: 'AAAAAAAAAAAAAAAA', macIvFormat: 'base64' })) === want);
}

// KMAC / cSHAKE SP 800-185 samples with hex customization.
{
  const KEY = '404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F';
  const msg = '\u0000\u0001\u0002\u0003';
  const kmac = await run('kmac128', msg, { macKey: KEY, macKeyFormat: 'hex', customization: thex('My Tagged Application'), customFormat: 'hex', outputBits: 256 });
  check('KMAC128 sample 2 (hex customization)', kmac === '3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5', kmac);
  const kmacText = await run('kmac128', msg, { macKey: KEY, macKeyFormat: 'hex', customization: 'My Tagged Application', outputBits: 256 });
  check('KMAC128 sample 2 (text customization, legacy)', kmacText === kmac);
  const cs = await run('cshake128', msg, { customization: b64(thex('Email Signature')), customFormat: 'base64', outputBits: 256 });
  check('cSHAKE128 sample (base64 customization)', cs === 'c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5', cs);
}

// TEA / GOST keys: base64 = hex.
{
  const k = '000102030405060708090a0b0c0d0e0f';
  const a = await run('xtea_encrypt', '0123456789abcdef', { teaKey: k });
  check('XTEA key base64 = hex', a === await run('xtea_encrypt', '0123456789abcdef', { teaKey: b64(k), teaKeyFormat: 'base64' }) && /^[0-9a-f]{16}$/.test(a), a);
  const gk = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
  const g = await run('gost_magma_encrypt', 'fedcba9876543210', { key: gk });
  check('Magma key base64 = hex', g === await run('gost_magma_encrypt', 'fedcba9876543210', { key: b64(gk), keyFormat: 'base64' }), g);
  check('Magma GOST R 34.12-2015 A.2 vector', g === '4ee901e5c2d8ca3d', g);
}

// Ed25519ctx RFC 8032 7.2 (ctx "foo") with the context in hex.
{
  const sk = '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6';
  const msg = 'f726936d19c800494e3fdaff20b276a8';
  const want = '55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d';
  check('Ed25519ctx RFC 8032 ctx=foo as hex', String(await run('ed25519ctx_sign', msg, { edPrivateKey: sk, edContext: '666f6f', contextFormat: 'hex' })).trim() === want);
  check('Ed25519ctx ctx=foo as text (legacy)', String(await run('ed25519ctx_sign', msg, { edPrivateKey: sk, edContext: 'foo' })).trim() === want);
}

// RSA-OAEP label: text on encrypt, hex on decrypt.
{
  const kp = await webcrypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const pem = (der, t) => `-----BEGIN ${t}-----\n${Buffer.from(der).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${t}-----`;
  const pub = pem(await webcrypto.subtle.exportKey('spki', kp.publicKey), 'PUBLIC KEY');
  const priv = pem(await webcrypto.subtle.exportKey('pkcs8', kp.privateKey), 'PRIVATE KEY');
  const ct = await run('rsa_oaep_encrypt', 'label test', { rsaKey: pub, oaepLabel: 'abc' });
  check('OAEP decrypt with hex label', (await run('rsa_oaep_decrypt', ct, { rsaKey: priv, oaepLabel: '616263', labelFormat: 'hex' })) === 'label test');
  check('OAEP decrypt with wrong label fails', (await run('rsa_oaep_decrypt', ct, { rsaKey: priv, oaepLabel: '616264', labelFormat: 'hex' })).includes('decryption failed'));
}

// Password hashes.
{
  check('scrypt_hash hex salt = text salt', (await run('scrypt_hash', 'pw', { salt: thex('NaCl'), saltFormat: 'hex', N: 16, r: 1, p: 1 })) === (await run('scrypt_hash', 'pw', { salt: 'NaCl', N: 16, r: 1, p: 1 })));
  const a2 = await run('argon2_hash', 'pw', { salt: b64(thex('somesalt')), saltFormat: 'base64', iterations: 1, memory: 64, parallelism: 1 });
  check('argon2_hash base64 salt = text salt', a2 === (await run('argon2_hash', 'pw', { salt: 'somesalt', iterations: 1, memory: 64, parallelism: 1 })) && a2.includes('$c29tZXNhbHQ$'), a2);
  const saltHex = '00112233445566778899aabbccddeeff';
  const h1 = await run('bcrypt_hash', 'pw', { salt: saltHex, bcryptSaltFormat: 'hex', rounds: 4 });
  const h2 = await run('bcrypt_hash', 'pw', { salt: b64(saltHex), bcryptSaltFormat: 'base64', rounds: 4 });
  check('bcrypt 16 salt bytes: deterministic, hex = base64', h1 === h2 && /^\$2[aby]\$04\$/.test(h1), h1);
  check('bcrypt bytes-salt hash verifies', bcryptjs.compareSync('pw', h1));
  check('bcrypt bytes salt carries the salt', bcryptjs.getSalt(h1).slice(7) === bcryptjs.encodeBase64(Buffer.from(saltHex, 'hex'), 16));
  check('bcrypt text salt string still works', (await run('bcrypt_hash', 'pw', { salt: h1, rounds: 4 })) === h1);
  check('bcrypt 15-byte salt is an error', (await run('bcrypt_hash', 'pw', { salt: saltHex.slice(2), bcryptSaltFormat: 'hex', rounds: 4 })).includes('16 bytes'));
}

// JWT HS256 secret as raw bytes.
{
  const sec = 'secret-bytes';
  const t1 = await run('jwt_sign', '{"a":1}', { jwtSecret: sec, jwtAlgorithm: 'HS256' });
  const t2 = await run('jwt_sign', '{"a":1}', { jwtSecret: thex(sec), jwtAlgorithm: 'HS256', jwtSecretFormat: 'hex' });
  check('JWT HS256 hex secret = text secret', t1 === t2 && t1.split('.').length === 3, t2);
  check('JWT verify base64 secret', (await run('jwt_verify', t1, { jwtSecret: b64(thex(sec)), jwtSecretFormat: 'base64' })).includes('VALID SIGNATURE: YES'));
  check('JWT verify text secret (legacy)', (await run('jwt_verify', t1, { jwtSecret: sec })).includes('VALID SIGNATURE: YES'));
  check('JWT bad hex secret names the field', (await run('jwt_sign', '{}', { jwtSecret: 'zz', jwtAlgorithm: 'HS256', jwtSecretFormat: 'hex' })).includes('Secret (read as hex): "z" at position 1 is not a hex digit'));
  check('JWT secret format hidden for RS256', !S.isParamVisible('jwt_sign', 'jwtSecretFormat', { jwtAlgorithm: 'RS256' }));
}

// HMAC-DRBG seed, AES salt for key-from-password.
{
  check('hmac_drbg hex seed = text seed', (await run('hmac_drbg', '', { seed: '616263', seedFormat: 'hex', count: 3 })) === (await run('hmac_drbg', '', { seed: 'abc', count: 3 })));
  check('aes_key_from_password base64 salt = text salt', (await run('aes_key_from_password', '', { password: 'pw', salt: b64(thex('salty')), saltFormat: 'base64', iterations: 1000 }))
    === (await run('aes_key_from_password', '', { password: 'pw', salt: 'salty', iterations: 1000 })));
}

// AES Decrypt plaintext format.
{
  const key = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
  const pt = 'zażółć 1';
  for (const mode of ['GCM', 'CBC', 'ECB']) {
    const ct = await run('aes_encrypt', pt, { key, keyFormat: 'hex', mode, outputFormat: 'hex' });
    const p = { key, keyFormat: 'hex', mode, outputFormat: 'hex' };
    check(`AES-${mode} decrypt default = text`, (await run('aes_decrypt', ct, p)) === pt);
    check(`AES-${mode} decrypt plainFormat text`, (await run('aes_decrypt', ct, { ...p, plainFormat: 'text' })) === pt);
    check(`AES-${mode} decrypt plainFormat hex`, (await run('aes_decrypt', ct, { ...p, plainFormat: 'hex' })) === thex(pt));
    check(`AES-${mode} decrypt plainFormat base64`, (await run('aes_decrypt', ct, { ...p, plainFormat: 'base64' })) === Buffer.from(pt).toString('base64'));
    const bytes = await run('aes_decrypt', ct, { ...p, plainFormat: 'bytes' });
    check(`AES-${mode} decrypt plainFormat bytes`, bytes instanceof Uint8Array && hex(bytes) === thex(pt), bytes);
  }
}

// Keys that were text / auto only: XOR multi-key, Kerberos, Flask, Macaroon, padding oracle.
{
  const a = await run('xor_multikey_encode', 'hello world', { keyStr: 'key' });
  check('xor_multikey hex key = text key', a === await run('xor_multikey_encode', 'hello world', { keyStr: thex('key'), textKeyFormat: 'hex' }), a);
  check('xor_multikey base64 key = text key', a === await run('xor_multikey_encode', 'hello world', { keyStr: b64(thex('key')), textKeyFormat: 'base64' }));
  check('xor_multikey decode with file key', (await run('xor_multikey_decode', a, { keyStr: `data:;base64,${b64(thex('key'))}`, textKeyFormat: 'file' })) === 'hello world');
  check('xor_multikey bad hex key names the field', (await run('xor_multikey_encode', 'x', { keyStr: 'zz', textKeyFormat: 'hex' })).includes('Key (read as hex): "z" at position 1 is not a hex digit'));

  const nt = '8846f7eaee8fb117ad06bdd830b7586c'; // NT hash of "password"
  const ct = await run('kerberos_encrypt', 'kerb', { key: nt, keyType: 'RC4' });
  check('kerberos RC4: 32-hex text key = NT hash (legacy)', (await run('kerberos_decrypt', ct, { key: nt, keyType: 'RC4' })) === 'kerb', ct);
  check('kerberos RC4: same NT hash as base64', (await run('kerberos_decrypt', ct, { key: b64(nt), keyType: 'RC4', kerberosKeyFormat: 'base64' })) === 'kerb');
  check('kerberos RC4: same NT hash as hex', (await run('kerberos_decrypt', ct, { key: nt, keyType: 'RC4', kerberosKeyFormat: 'hex' })) === 'kerb');
  const k256 = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
  const ca = await run('kerberos_encrypt', 'aes raw', { key: k256, keyType: 'AES256', kerberosKeyFormat: 'hex' });
  check('kerberos AES256 raw key: hex encrypt, base64 decrypt', (await run('kerberos_decrypt', ca, { key: b64(k256), keyType: 'AES256', kerberosKeyFormat: 'base64' })) === 'aes raw', ca);
  check('kerberos AES256 raw key != same text as password', (await run('kerberos_decrypt', ca, { key: k256, keyType: 'AES256' })).includes('checksum'));
  check('kerberos AES256 wrong raw length', (await run('kerberos_encrypt', 'x', { key: k256.slice(0, 40), keyType: 'AES256', kerberosKeyFormat: 'hex' })).includes('Key is 20 bytes (read as hex); AES256 needs 32'));
  const cp = await run('kerberos_encrypt', 'pw', { key: 'Passw0rd', keyType: 'AES128' });
  check('kerberos AES128 password (legacy text)', (await run('kerberos_decrypt', cp, { key: 'Passw0rd', keyType: 'AES128', kerberosKeyFormat: 'text' })) === 'pw');

  const forged = String(await run('flask_session_verify', '{"u":1}', { flaskSecret: 'sekrit', flaskMode: 'forge' })).split('\n')[1];
  check('flask verify text secret (legacy)', (await run('flask_session_verify', forged, { flaskSecret: 'sekrit' })).includes('Signature: VALID'));
  check('flask verify hex secret', (await run('flask_session_verify', forged, { flaskSecret: thex('sekrit'), flaskSecretFormat: 'hex' })).includes('Signature: VALID'));
  check('flask verify wrong hex secret', (await run('flask_session_verify', forged, { flaskSecret: thex('sekriT'), flaskSecretFormat: 'hex' })).includes('Signature: INVALID'));

  const MAC = 'MDAyMWxvY2F0aW9uIGh0dHBzOi8vc3ZjLmV4YW1wbGUKMDAxOWlkZW50aWZpZXIga2V5LWlkLTQyCjAwMWRjaWQgYWNjb3VudCA9IDM3MzU5Mjg1NTkKMDAyMGNpZCB0aW1lIDwgMjAyMC0wMS0wMVQwMDowMAowMDE1Y2lkIHRwLWNhdmVhdC1pZAowMDUxdmlkILBrLLzydIpy6K-v9AaL9cclZqPziUXFfREgDzaqVGRORgJLAXMrg3PSpDasKjhPEU4opNd7xZYs-4BGqKmNeKCm_xzgT44mEQowMDFjY2wgaHR0cHM6Ly9hdXRoLmV4YW1wbGUKMDAyZnNpZ25hdHVyZSChErU7TyhLLq2CDY-KKzFxJgeZl2DySYJlrXW-Ga-Eugo';
  check('macaroon text root key (legacy)', (await run('macaroon_inspect', MAC, { viewersMacaroonKey: 'root-secret' })).includes('signature valid'));
  check('macaroon hex root key', (await run('macaroon_inspect', MAC, { viewersMacaroonKey: thex('root-secret'), macaroonKeyFormat: 'hex' })).includes('signature valid'));
  check('macaroon base64 root key', (await run('macaroon_inspect', MAC, { viewersMacaroonKey: b64(thex('root-secret')), macaroonKeyFormat: 'base64' })).includes('signature valid'));

  const po = (p) => run('padding_oracle_sim', 'oracle text', p);
  const recovered = (r) => /SUCCESS/.test(r);
  const k = '000102030405060708090a0b0c0d0e0f';
  check('padding oracle auto hex key (legacy)', recovered(await po({ oracleKey: k })));
  check('padding oracle base64 key', recovered(await po({ oracleKey: b64(k), oracleKeyFormat: 'base64' })));
  check('padding oracle text passphrase that looks like hex', recovered(await po({ oracleKey: k, oracleKeyFormat: 'text' })));
  check('padding oracle wrong key length', (await po({ oracleKey: 'abcd', oracleKeyFormat: 'hex' })).includes('Key is 2 bytes (read as hex); AES needs 16, 24 or 32'));
}

// Wrong-length keys / nonces name the field, its decoded length and the sizes (not "input is not valid hex").
{
  const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
  const k20 = Buffer.alloc(20, 1).toString('base64');
  const CASES = [
    ['salsa20_encrypt', { key: k20, keyFormat: 'base64' }, 'Key is 20 bytes (read as Base64); Salsa20 needs 16 or 32'],
    ['xsalsa20_encrypt', { key: 'short text key', keyFormat: 'text' }, 'Key is 14 bytes (read as Text); XSalsa20 needs 32'],
    ['salsa20_encrypt', { key: '00'.repeat(32), nonce: 'AAAA', nonceFormat: 'base64' }, 'Nonce is 3 bytes (read as Base64); Salsa20 needs 8'],
    ['aes_gcm_siv_encrypt', { key: k20, keyFormat: 'base64' }, 'Key is 20 bytes (read as Base64); AES-GCM-SIV needs 16 or 32'],
    ['aes_gcm_siv_decrypt', { key: k20, keyFormat: 'base64', nonce: '00'.repeat(12) }, 'Key is 20 bytes (read as Base64); AES-GCM-SIV needs 16 or 32'],
    ['chacha20_poly1305_encrypt', { key: 'abcd' }, 'Key is 2 bytes (read as hex); ChaCha20-Poly1305 needs 32'],
    ['xchacha20_poly1305_encrypt', { key: '00'.repeat(32), nonce: '00'.repeat(12) }, 'Nonce is 12 bytes (read as hex); XChaCha20-Poly1305 needs 24'],
    ['aes_siv_encrypt', { key: k20, keyFormat: 'base64' }, 'Key is 20 bytes (read as Base64); AES-SIV needs 32, 48 or 64'],
    ['chacha20_poly1305_encrypt', { key: 'zz' + '00'.repeat(31) }, 'Key (read as hex): "z" at position 1 is not a hex digit'],
  ];
  for (const [id, p, want] of CASES) {
    const r = await run(id, 'plain text, not hex', p);
    check(`${id}: ${want}`, r.includes(want), r);
    check(`${id}: pipeline keeps the key error`, P.explainError(r.replace(/^THROW /, ''), 'plain text, not hex').includes(want), P.explainError(r.replace(/^THROW /, ''), 'plain text, not hex'));
  }
  const ok16 = await run('salsa20_encrypt', 'x', { key: '00'.repeat(16), nonce: '00'.repeat(8) });
  check('salsa20 takes a 16-byte key', /Ciphertext: [0-9a-f]+/.test(ok16), ok16);
  const st = await run('salsa20_encrypt', 'spaced', { key: ' ' + 'K'.repeat(31), keyFormat: 'text', nonce: '00'.repeat(8) });
  check('salsa20 text key keeps whitespace', /Ciphertext:/.test(st) && (await run('salsa20_decrypt', st, { key: ' ' + 'K'.repeat(31), keyFormat: 'text' })) === 'spaced', st);
}

// Legacy guard: a stored step without the new format params runs as before.
{
  check('salsa20 without format params (hex key / nonce)', /Ciphertext: [0-9a-f]+/.test(await run('salsa20_encrypt', 'a', { key: 'ab'.repeat(32), nonce: '01'.repeat(8) })));
  check('kmac without customFormat = text', (await run('kmac256', 'x', { macKey: 'k', customization: 'c' })) === (await run('kmac256', 'x', { macKey: 'k', customization: 'c', customFormat: 'text' })));
}

console.error = quiet;
console.log(`binaryParams.test.mjs: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
