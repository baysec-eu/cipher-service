// Typed ciphertext / signature / key in an auto format takes the most
// plausible reading instead of an error: a reading that decrypts / verifies
// (tag / padding check) wins, then one whose length fits the op, hex before
// Base64 before text; an error only when no reading is usable. Explicit
// formats are untouched.

import { createServer } from 'vite';
import { webcrypto, generateKeyPairSync } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const K = await server.ssrLoadModule('./src/lib/crypto/keyLoader.js');
const P = await server.ssrLoadModule('./src/lib/crypto/paramBytes.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const run = async (id, input, params) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const quiet = console.error;
console.error = () => {};

try {
  // ---- shared helper ---------------------------------------------------------
  let both;
  try { both = K.decodeBinaryFit('deadbeef', 'auto', () => true, 'Ciphertext'); } catch (e) { both = { as: 'THROW ' + e.message }; }
  check('decodeBinaryFit: both readings fit -> hex', both.as === 'hex' && both.bytes.length === 4, both.as);

  // ---- autoChoice (the shared Auto order, UI field and ops) --------------------
  const hx = (b) => Buffer.from(b).toString('hex');
  const c1 = P.autoChoice('000102030405060708090a0b0c0d0e0f', [16, 24, 32]);
  check('autoChoice: 32 hex digits, AES sizes -> hex 16 bytes', c1.chosen.format === 'hex' && hx(c1.chosen.bytes) === '000102030405060708090a0b0c0d0e0f');
  check('autoChoice: alternatives = other fitting readings in order', c1.alternatives.map((r) => `${r.format}:${r.bytes.length}`).join(',') === 'base64:24,text:32', JSON.stringify(c1.alternatives.map((r) => r.format)));
  const c2 = P.autoChoice('deadbeefdeadbeef', [12]);
  check('autoChoice: only the Base64 length fits -> base64', c2.chosen.format === 'base64' && c2.chosen.bytes.length === 12 && c2.alternatives.length === 0);
  const c3 = P.autoChoice('YELLOW SUBMARINE', [16]);
  check('autoChoice: only text fits -> text', c3.chosen.format === 'text' && Buffer.from(c3.chosen.bytes).toString() === 'YELLOW SUBMARINE');
  const c4 = P.autoChoice('de:ad-be,ef 0x00\\x11', null);
  check('autoChoice: separators stripped, any size -> hex', c4.chosen.format === 'hex' && hx(c4.chosen.bytes) === 'deadbeef0011', JSON.stringify(c4.chosen));
  const c5 = P.autoChoice('abc', null);
  check('autoChoice: odd hex digit count is not hex', c5.chosen.format === 'text');
  const c6 = P.autoChoice('aGVsbG8gd29ybGQ=', { min: 1, max: 11 });
  check('autoChoice: {min,max} sizes -> base64', c6.chosen.format === 'base64' && Buffer.from(c6.chosen.bytes).toString() === 'hello world');
  const c7 = P.autoChoice('short', [16, 24, 32]);
  check('autoChoice: nothing fits -> chosen null, alternatives = every reading', c7.chosen === null && c7.alternatives.map((r) => r.format).join() === 'text');
  check('autoChoice: empty -> chosen null', P.autoChoice('', [16]).chosen === null);
  let noneMsg = '';
  try { P.readField('short', 'auto', { label: 'Key', alg: 'AES', sizes: [16, 24, 32] }); } catch (e) { noneMsg = e.message; }
  check('readField auto: nothing fits names readings and sizes', noneMsg === 'Key reads as 5 bytes of text; AES needs 16, 24 or 32', noneMsg);
  let viaRead = '';
  P.readField('000102030405060708090a0b0c0d0e0f', 'auto', { sizes: [16], onReading: (f) => { viaRead = f; } });
  check('readField auto agrees with autoChoice (onReading)', viaRead === 'hex');
  let strictMsg = '';
  try { P.readField('00g1', 'hex', { label: 'Key' }); } catch (e) { strictMsg = e.message; }
  check('explicit Hex stays strict (character + position)', strictMsg === 'Key (read as hex): "g" at position 3 is not a hex digit', strictMsg);

  // ---- AES key / IV in Auto: the plausible pick, same output as the explicit format ----
  const aesP = { mode: 'CBC', iv: '0f0e0d0c0b0a09080706050403020100', outputFormat: 'hex' };
  const kAuto = await run('aes_encrypt', 'x', { key: '000102030405060708090a0b0c0d0e0f', ...aesP });
  check('aes_encrypt: 32 ASCII hex digits as Auto key = Key format hex', !/^THROW/.test(kAuto) && kAuto === (await run('aes_encrypt', 'x', { key: '000102030405060708090a0b0c0d0e0f', keyFormat: 'hex', ...aesP })), kAuto);
  const gcmP = { key: '000102030405060708090a0b0c0d0e0f', keyFormat: 'hex', mode: 'GCM', outputFormat: 'hex' };
  const ivAuto = await run('aes_encrypt', 'x', { ...gcmP, iv: 'deadbeefdeadbeef', ivFormat: 'auto' });
  check('aes_encrypt GCM: IV valid as hex and Base64, only Base64 is 12 bytes -> Base64', !/^THROW/.test(ivAuto) && ivAuto === (await run('aes_encrypt', 'x', { ...gcmP, iv: 'deadbeefdeadbeef', ivFormat: 'base64' })), ivAuto);
  check('decodeBinaryFit: explicit hex is not checked', K.decodeBinaryFit('deadbeef', 'hex', () => true, 'X').bytes.length === 4);
  check('decodeBinaryFit: explicit base64 is not checked', K.decodeBinaryFit('deadbeef', 'base64', () => true, 'X').bytes.length === 6);
  const only64 = K.decodeBinaryFit('deadbeef', 'auto', (b) => b.length === 6, 'X');
  check('decodeBinaryFit: only the base64 reading fits -> base64', only64.as === 'base64' && only64.bytes.length === 6);
  const onlyHex = K.decodeBinaryFit('deadbeef', 'auto', (b) => b.length === 4, 'X');
  check('decodeBinaryFit: only the hex reading fits -> hex', onlyHex.as === 'hex' && onlyHex.bytes.length === 4);
  check('decodeBinaryFit: nothing fits -> old hex pick', K.decodeBinaryFit('deadbeef', 'auto', () => false, 'X').as === 'hex');
  check('decodeBinaryFit: non-hex base64 is unaffected', K.decodeBinaryFit('aGVsbG8=', 'auto', () => true, 'X').as === 'base64');

  // ---- AES Decrypt -------------------------------------------------------------
  // a 32-hex-digit key is also 32 bytes of text: AES Auto asks, so the key format is Hex
  const key = '000102030405060708090a0b0c0d0e0f', keyFormat = 'hex', iv = '0f0e0d0c0b0a09080706050403020100';
  const ambig = {
    CTR: 'b70a14ee1e15d7aa94bd810ec06f4cb7',
    // ECB: a real ciphertext (PKCS#7 is checked strictly); its Base64 reading also fits by length
    ECB: '38019c51cb2eb78a1d398d5e02fd82d65e5ee356e5cbb9b5875f2c52f9c39002',
    CBC: '71769ab674e21a48e6f39087cacee88d4da9e14b29c26a5d7a7eb5673282e4d9'
  };
  for (const [mode, ct] of Object.entries(ambig)) {
    const p = { key, keyFormat, iv: mode === 'ECB' ? '' : iv, mode };
    // hex and Base64 both fit: the padding check decides (ECB, CBC), else hex (CTR)
    const h = await run('aes_decrypt', ct, { ...p, outputFormat: 'hex' });
    check(`aes_decrypt ${mode}: same value, Ciphertext format hex -> decrypts`, !/^THROW/.test(h), h);
    for (const autoFmt of ['auto', 'text']) {
      const a = await run('aes_decrypt', ct, { ...p, outputFormat: autoFmt });
      check(`aes_decrypt ${mode}: ciphertext valid as hex and Base64, format ${autoFmt} -> the hex reading`, a === h, a);
    }
    if (mode === 'CTR') {
      const b = await run('aes_decrypt', ct, { ...p, outputFormat: 'base64' });
      check('aes_decrypt CTR: same value, Ciphertext format Base64 -> decrypts', !/^THROW/.test(b) && b !== h, b);
    }
  }
  const plain = 'Attack at dawn - 2026';
  for (const mode of ['GCM', 'CBC', 'CTR', 'ECB']) {
    const ivm = mode === 'GCM' ? iv.slice(0, 24) : mode === 'ECB' ? '' : iv;
    for (const enc of ['hex', 'base64']) {
      const out = await run('aes_encrypt', plain, { key, keyFormat, iv: ivm, mode, outputFormat: enc });
      const back = await run('aes_decrypt', out, { key, keyFormat, mode, iv: mode === 'ECB' ? '' : undefined, outputFormat: 'text' });
      check(`aes_decrypt ${mode}: ${enc} encrypt output in auto -> plaintext`, back === plain, back);
      if (mode !== 'ECB') {
        const ctOnly = out.split(':')[1];
        const alone = await run('aes_decrypt', ctOnly, { key, keyFormat, iv: ivm, mode, outputFormat: 'text' });
        check(`aes_decrypt ${mode}: ${enc} ciphertext alone + IV field in auto -> plaintext`, alone === plain, alone);
        const expl = await run('aes_decrypt', ctOnly, { key, keyFormat, iv: ivm, mode, outputFormat: enc });
        check(`aes_decrypt ${mode}: ${enc} ciphertext alone, explicit ${enc} -> plaintext`, expl === plain, expl);
      }
    }
  }
  const obj = await applyOperation('aes_encrypt', plain, { key, keyFormat, iv: iv.slice(0, 24), mode: 'GCM', outputFormat: 'object' });
  const objHex = JSON.stringify({ data: Buffer.from(obj.data, 'base64').toString('hex'), iv: obj.iv });
  check('aes_decrypt GCM: JSON form, Base64 data in auto -> plaintext', (await run('aes_decrypt', JSON.stringify(obj), { key, keyFormat, mode: 'GCM', outputFormat: 'text' })) === plain);
  check('aes_decrypt GCM: JSON form, hex data in auto -> plaintext (tag picks the reading)', (await run('aes_decrypt', objHex, { key, keyFormat, mode: 'GCM', outputFormat: 'text' })) === plain);

  // ---- RSA (signature / ciphertext length = key size: never two fitting readings) ----
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  for (const [sign, verify, extra] of [['rsa_pss_sign', 'rsa_pss_verify', { saltLength: 32 }], ['rsa_pkcs1v15_sign', 'rsa_pkcs1v15_verify', {}]]) {
    for (const enc of ['hex', 'base64']) {
      const sig = await run(sign, 'hello', { rsaKey: privateKey, rsaOutFormat: enc, ...extra });
      check(`${verify}: ${enc} signature in auto -> valid`, (await run(verify, 'hello', { rsaSignature: sig, rsaKey: publicKey, rsaInFormat: 'auto', ...extra })) === 'valid');
      check(`${verify}: ${enc} signature, explicit ${enc} -> valid`, (await run(verify, 'hello', { rsaSignature: sig, rsaKey: publicKey, rsaInFormat: enc, ...extra })) === 'valid');
    }
  }
  for (const [encOp, decOp] of [['rsa_oaep_encrypt', 'rsa_oaep_decrypt'], ['rsa_pkcs1v15_encrypt', 'rsa_pkcs1v15_decrypt']]) {
    for (const enc of ['hex', 'base64']) {
      const ct = await run(encOp, 'secret', { rsaKey: publicKey, rsaOutFormat: enc });
      check(`${decOp}: ${enc} ciphertext in auto -> plaintext`, (await run(decOp, ct, { rsaKey: privateKey, rsaInFormat: 'auto' })) === 'secret');
    }
  }
  const short = await run('rsa_oaep_decrypt', 'deadbeef', { rsaKey: privateKey, rsaInFormat: 'auto' });
  check('rsa_oaep_decrypt: wrong-length auto value keeps the length error', /4 bytes \(read as hex\)/.test(short), short);

  // ---- EdDSA / ECDSA / PQ verify (signature as hex or Base64, no format field) ----
  const kg = await run('ed25519_keygen', '', {});
  const edPriv = /PrivateKey:\s*([0-9a-f]+)/.exec(kg)[1], edPub = /PublicKey:\s*([0-9a-f]+)/.exec(kg)[1];
  const edSig = (await run('ed25519_sign', 'm', { ed25519PrivateKey: edPriv })).trim();
  check('ed25519_verify: hex signature -> valid', (await run('ed25519_verify', 'm', { ecSignature: edSig, ed25519PublicKey: edPub })) === 'valid');
  check('ed25519_verify: Base64 signature -> valid', (await run('ed25519_verify', 'm', { ecSignature: Buffer.from(edSig, 'hex').toString('base64'), ed25519PublicKey: edPub })) === 'valid');
  const phSig = (await run('ed25519ph_sign', 'm', { edPrivateKey: edPriv })).trim();
  check('ed25519ph_verify: Base64 signature -> valid', (await run('ed25519ph_verify', 'm', { edSignature: Buffer.from(phSig, 'hex').toString('base64'), edPublicKey: edPub })) === 'valid');
  const ekg = await run('ec_keygen', '', { curve: 'P-256' });
  const ecPem = (n) => new RegExp(`-----BEGIN ${n}-----[\\s\\S]+?-----END ${n}-----`).exec(ekg)[0];
  for (const format of ['hex', 'base64', 'der', 'der_base64']) {
    const s = await run('ecdsa_sign', 'm', { privateKey: ecPem('PRIVATE KEY'), curve: 'P-256', hash: 'SHA-256', format });
    check(`ecdsa_verify: ${format} signature -> valid`, (await run('ecdsa_verify', 'm', { ecdsaSignature: s, publicKey: ecPem('PUBLIC KEY'), curve: 'P-256', hash: 'SHA-256' })) === 'valid', s);
    check(`ecdsa_verify: ${format} signature, other message -> invalid`, (await run('ecdsa_verify', 'n', { ecdsaSignature: s, publicKey: ecPem('PUBLIC KEY'), curve: 'P-256', hash: 'SHA-256' })) === 'invalid');
  }
  for (const [kgId, signId, verifyId, lvl] of [['mldsa_keygen', 'mldsa_sign', 'mldsa_verify', { mldsaLevel: 44 }], ['falcon_keygen', 'falcon_sign', 'falcon_verify', { falconVariant: 512 }]]) {
    const pk = await run(kgId, '', lvl);
    const pub = /PublicKey:\s*([0-9a-f]+)/.exec(pk)[1], sec = /SecretKey:\s*([0-9a-f]+)/.exec(pk)[1];
    const sig = (await run(signId, 'm', { pqSecretKey: sec, ...lvl })).trim();
    check(`${verifyId}: hex signature -> valid`, (await run(verifyId, 'm', { pqSignature: sig, pqPublicKey: pub, ...lvl })) === 'valid');
    check(`${verifyId}: Base64 signature -> valid`, (await run(verifyId, 'm', { pqSignature: Buffer.from(sig, 'hex').toString('base64'), pqPublicKey: pub, ...lvl })) === 'valid');
  }

  // ---- guide recipe ------------------------------------------------------------
  const g = await runRecipe('Li4uIC0uLS0gLS4gLSAvIC4uLi0gLi4tLiAvIC4uLSAuLS4gLiAuLS4=', [{ id: 'base64_decode', params: {} }, { id: 'morse_decode', params: {} }, { id: 'rot13', params: {} }]);
  const gOut = g && g.value;
  check('guide: base64_decode -> morse_decode -> rot13 = FLAG IS HERE', String(gOut).trim() === 'FLAG IS HERE', JSON.stringify(g).slice(0, 200));
} finally {
  console.error = quiet;
  console.log(`\nambiguousFormat.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
