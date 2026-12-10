// openssl_enc_encrypt / openssl_enc_decrypt against OpenSSL 3.6.1 vectors.
//
// Vectors (plaintext 'attack at dawn', -pass pass:hunter2):
//   S   = printf 'attack at dawn' | openssl enc -<cipher> <kdf> -a -A -pass pass:hunter2 -S 0102030405060708
//         (OpenSSL 3 writes no Salted__ header when -S is given: S is the bare ciphertext)
//   R   = same without -S (random salt, "Salted__" header)
// Our encrypt with salt 0102030405060708 must give Salted__ || salt || S, our
// decrypt must open R. When an openssl binary is on PATH, our output is also
// decrypted live with `openssl enc -d`.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { execFileSync } from 'child_process';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const run = async (id, input, params) => { try { const r = await applyOperation(id, input, params); return r instanceof Uint8Array ? r : String(r); } catch (e) { return 'THROW ' + e.message; } };

const PT = 'attack at dawn';
const PW = 'hunter2';
const SALT = '0102030405060708';
// [cipher, openssl kdf flags, params, S, R]
const V = [
  ['aes-128-cbc', '', {}, 'Rr7B0eFHa9mPjcgf8/WTsw==', 'U2FsdGVkX1/SvA/bdx7w4QpD8uT4eobZBth2/tdluI8='],
  ['aes-128-cbc', '-pbkdf2', { osslPbkdf2: true }, 'oYZPqZn4+NYoXL743/eKqQ==', 'U2FsdGVkX1/rX8WRFsSNyolzKImjcnly7AMT9I0ndzI='],
  ['aes-128-cbc', '-md md5', { osslDigest: 'md5' }, 'fWwQabpkjAWc4AeIEqcDuw==', 'U2FsdGVkX1+dgYEDNaS0d6WL6c/PMK2jh4tn1kD2qMI='],
  ['aes-128-cbc', '-pbkdf2 -iter 1000', { osslPbkdf2: true, osslIter: 1000 }, 'kdYmJ9+tfQmUwtdgeVrEKA==', 'U2FsdGVkX1+A+F2ebd+K9L1TMeTvGky/cwBKU9tdtkY='],
  ['aes-128-cbc', '-pbkdf2 -md md5', { osslPbkdf2: true, osslDigest: 'md5' }, 'rXISxYu2+1BE7sm0/P3d6g==', 'U2FsdGVkX19s051/zHm2nCylUalYRvmMnH0FCvxgyN4='],
  ['aes-256-cbc', '', {}, '1RwTPy1IaF7m39OngM9enw==', 'U2FsdGVkX1/D+qYYnNNpYcWIbxvo1XZ+eJK5azkxeEU='],
  ['aes-256-cbc', '-pbkdf2', { osslPbkdf2: true }, 'sdnkoCjn4xZbM06o9KSG+w==', 'U2FsdGVkX19cxT2BRW9Q773Or58lOS/Rms+pnvtAQJo='],
  ['aes-256-cbc', '-md md5', { osslDigest: 'md5' }, 'xsdcnOZtmwFZr9X+jcPHiw==', 'U2FsdGVkX181bWHYhTyQzSaF6PKcRoggir1Y8wfaEiU='],
  ['aes-256-cbc', '-pbkdf2 -iter 1000', { osslPbkdf2: true, osslIter: 1000 }, 'todAyoDOKtnEf5Ncqj40QA==', 'U2FsdGVkX19wYXiUkAZRoXMnuGtdkpbYKd1DEn1BaBs='],
  ['aes-256-cbc', '-pbkdf2 -md md5', { osslPbkdf2: true, osslDigest: 'md5' }, 'ynoLmN8B3S/t9zIJvmoltw==', 'U2FsdGVkX18AEEUD6xAfXgOrqtynUgi0pX8gHclSa/8='],
  ['aes-256-ctr', '', {}, 'EqGx2F9qXnPspyV8rLw=', 'U2FsdGVkX1/XOebjJP7Dcx90HXIjnoXLuG4FhjLq'],
  ['aes-256-ctr', '-pbkdf2', { osslPbkdf2: true }, 'pxa1umaLlSOBQbur7w8=', 'U2FsdGVkX1/BODzgNFFvCYtQi6Q6TGnqpGIpzOs7'],
  ['aes-256-ctr', '-md md5', { osslDigest: 'md5' }, 'EouG+/9uOOeUN0y2OCo=', 'U2FsdGVkX1+3hwbkYa4rkM2I/HQDO1ZQ+vAhN1Mu'],
  ['aes-256-ctr', '-pbkdf2 -iter 1000', { osslPbkdf2: true, osslIter: 1000 }, 'AHO2KxgPAGHkE3eyJkE=', 'U2FsdGVkX19KMvpaJwYfFDvVJKwKOQdnVWfigvYv'],
  ['aes-256-ctr', '-pbkdf2 -md md5', { osslPbkdf2: true, osslDigest: 'md5' }, 'nFb+nG51QDVqBHQwJiU=', 'U2FsdGVkX184/L3RJ8b32wPPoMMGpTu8YR/3wgU7'],
];
const withHeader = (sB64) => Buffer.concat([Buffer.from('Salted__'), Buffer.from(SALT, 'hex'), Buffer.from(sB64, 'base64')]).toString('base64');

let haveOpenssl = false;
try { execFileSync('openssl', ['version'], { stdio: 'pipe' }); haveOpenssl = true; } catch { /* no binary: vectors only */ }
const opensslDecrypt = (cipher, kdf, b64) => execFileSync('openssl', ['enc', '-d', `-${cipher}`, ...kdf.split(' ').filter(Boolean), '-a', '-A', '-pass', `pass:${PW}`], { input: b64, stdio: ['pipe', 'pipe', 'pipe'] }).toString();

const quiet = console.error;
console.error = () => {};
try {
  for (const [cipher, kdf, extra, sVec, rVec] of V) {
    const tag = `${cipher} ${kdf || '(EVP sha256)'}`;
    const base = { osslPassword: PW, osslCipher: cipher, ...extra };
    const enc = await run('openssl_enc_encrypt', PT, { ...base, osslSalt: SALT, osslOutFormat: 'base64-line' });
    check(`encrypt ${tag} = Salted__ + salt + openssl -S output`, enc === withHeader(sVec), `${enc} vs ${withHeader(sVec)}`);
    check(`decrypt ${tag} openssl output (random salt)`, (await run('openssl_enc_decrypt', rVec, base)) === PT);
    check(`decrypt ${tag} headerless -S output with Salt`, (await run('openssl_enc_decrypt', sVec, { ...base, osslDecSalt: SALT, osslInFormat: 'base64' })) === PT);
    if (haveOpenssl) {
      const rnd = await run('openssl_enc_encrypt', PT, { ...base, osslOutFormat: 'base64-line' });
      let got = '';
      try { got = opensslDecrypt(cipher, kdf, rnd); } catch (e) { got = 'ERR ' + e.message; }
      check(`openssl enc -d opens our ${tag} output (random salt)`, got === PT, got);
    }
  }

  // -a output: 64-column lines, as openssl prints it
  const long = 'x'.repeat(100);
  const LONG = '2NZaDqBb3vSz/kZaERhCetv8N8jW4TGavoAZSLvS4NqwpNrhQex1fwmt0tac+qqS\npjNxRrmHaJMJAc8Fo8WZwJas3lNgpabCEhIyqNk3MsbkaK6wgYzX4MfXBgHbTbBh\n2Xy2YGtqLqSBzjlZu9MgEg==';
  const longEnc = await run('openssl_enc_encrypt', long, { osslPassword: PW, osslPbkdf2: true, osslSalt: SALT });
  check('-a output wraps at 64 columns', longEnc.split('\n').every((l) => l.length <= 64) && longEnc.split('\n').length === 3, longEnc);
  check('-a output decodes to Salted__ + salt + openssl ciphertext', Buffer.from(longEnc.replace(/\n/g, ''), 'base64').equals(Buffer.from(withHeader(LONG.replace(/\n/g, '')), 'base64')));
  check('multi-line Base64 decrypts', (await run('openssl_enc_decrypt', longEnc, { osslPassword: PW, osslPbkdf2: true })) === long);

  // formats
  const hex = await run('openssl_enc_encrypt', PT, { osslPassword: PW, osslSalt: SALT, osslOutFormat: 'hex' });
  check('hex output starts with Salted__ + salt', hex.startsWith('53616c7465645f5f0102030405060708'), hex);
  check('hex input (auto) decrypts', (await run('openssl_enc_decrypt', hex, { osslPassword: PW })) === PT);
  const raw = await run('openssl_enc_encrypt', PT, { osslPassword: PW, osslOutFormat: 'raw' });
  check('raw output is bytes with the Salted__ header', raw instanceof Uint8Array && Buffer.from(raw.slice(0, 8)).toString() === 'Salted__');
  check('raw bytes input decrypts', (await run('openssl_enc_decrypt', raw, { osslPassword: PW })) === PT);
  const r1 = await run('openssl_enc_encrypt', PT, { osslPassword: PW });
  const r2 = await run('openssl_enc_encrypt', PT, { osslPassword: PW });
  check('salt is random when empty', r1 !== r2 && r1.startsWith('U2FsdGVkX1'));
  const hx = await run('openssl_enc_decrypt', V[5][4], { osslPassword: PW, osslPlainFormat: 'hex' });
  check('plaintext as hex', hx === Buffer.from(PT).toString('hex'), hx);
  const bin = await run('openssl_enc_encrypt', '', { osslPassword: PW, osslSalt: SALT });
  check('empty plaintext gives one padding block (CBC)', Buffer.from(bin, 'base64').length === 32);

  // pipeline: bytes value through the recipe engine
  const rr = await runRecipe(PT, [
    { id: 'openssl_enc_encrypt', params: { osslPassword: PW, osslCipher: 'aes-128-cbc', osslPbkdf2: true, osslOutFormat: 'raw' } },
    { id: 'openssl_enc_decrypt', params: { osslPassword: PW, osslCipher: 'aes-128-cbc', osslPbkdf2: true } },
  ]);
  const rv = typeof rr === 'string' ? rr : rr && (rr.value ?? rr.output);
  check('recipe raw encrypt -> decrypt round trip', rv === PT, JSON.stringify(rr).slice(0, 300));

  // errors
  check('wrong password is a bad decrypt error', /bad decrypt|THROW/.test(await run('openssl_enc_decrypt', V[5][4], { osslPassword: 'nope' })));
  check('empty password is an error', /Password is required/.test(await run('openssl_enc_encrypt', PT, { osslPassword: '' })));
  check('short salt is an error', /8 bytes/.test(await run('openssl_enc_encrypt', PT, { osslPassword: PW, osslSalt: '0102' })));

  // schema
  check('password is secret (encrypt)', S.secretMode('openssl_enc_encrypt', 'osslPassword') === true);
  check('password is secret (decrypt)', S.secretMode('openssl_enc_decrypt', 'osslPassword') === true);
  check('iterations hidden without PBKDF2', !S.isParamVisible('openssl_enc_encrypt', 'osslIter', {}) && S.isParamVisible('openssl_enc_encrypt', 'osslIter', { osslPbkdf2: true }));
  check('iterations default 10000', S.paramDefault('openssl_enc_encrypt', 'osslIter') === 10000);
} finally {
  console.error = quiet;
  console.log(`\nopensslEnc.test.mjs: ${pass} passed, ${fail} failed${haveOpenssl ? '' : ' (no openssl binary: live checks skipped)'}`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
