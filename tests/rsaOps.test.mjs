// RSA operations: shared key loader, every key form, every scheme, and
// interoperability with OpenSSL in both directions.
//
// Direction OpenSSL -> Cipher: tests/rsaOps.vectors.json holds keys,
// ciphertexts and signatures produced with the openssl CLI (3.6.1) for
// 2048/3072/4096-bit keys (OAEP SHA-1 / SHA-256 / SHA-256+label, PKCS#1 v1.5
// encryption, PSS with salt digest / max / 20 / 0, PKCS#1 v1.5 signatures),
// plus encrypted keys (PBES2 AES-256/AES-128, legacy Proc-Type AES-128, PBES2
// 3DES), a certificate, OpenSSH keys, `openssl rsa -text` output and EC /
// Ed25519 keys for the wrong-family errors. No openssl binary is needed to run.
//
// Direction Cipher -> OpenSSL: ciphertexts and signatures made here are
// decrypted / verified by Node's crypto module, which is OpenSSL.
//
// Runs every op through applyOperation exactly as the UI does.

import { createServer } from 'vite';
import { webcrypto, privateDecrypt, verify as nodeVerify, constants, createPublicKey, createPrivateKey } from 'crypto';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const __dirname = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(__dirname, 'rsaOps.vectors.json'), 'utf8')).keys;

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const { applyOperation, chainOperations } = await server.ssrLoadModule('./src/lib/index.js');
const { codeToRecipe } = await server.ssrLoadModule('./src/lib/recipes.js');
const KL = await server.ssrLoadModule('./src/lib/crypto/keyLoader.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
async function run(id, input, params) {
  try { return String(await applyOperation(id, input, params)); }
  catch (e) { return 'THROW ' + e.message; }
}
const b64ToHex = (b) => Buffer.from(b, 'base64').toString('hex');
const OPENSSL_HASH = { 'SHA-1': 'sha1', 'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512' };

const quiet = console.error;
console.error = () => {}; // applyOperation logs every expected failure

try {
  // ===================== key forms -> the same key ======================
  {
    const K = V['2048'];
    const ref = (await KL.loadRsaKey(K.pkcs8, { need: 'private' }));
    const refFp = KL.fingerprint(ref);
    const sshPriv = K.sshkey;
    const jwkPriv = JSON.stringify(createPrivateKey(K.pkcs8).export({ format: 'jwk' }));
    const jwkPub = JSON.stringify(createPublicKey(K.spki).export({ format: 'jwk' }));
    const derHex = b64ToHex(K.pkcs8DerB64);
    const forms = {
      'PKCS#8 PEM': [K.pkcs8, true],
      'PKCS#1 PEM': [K.pkcs1, true],
      'SPKI PEM': [K.spki, false],
      'PKCS#1 public PEM': [K.pkcs1pub, false],
      'PEM with line breaks lost': [K.pkcs8.replace(/\n/g, ''), true],
      'PEM with CRLF': [K.pkcs8.replace(/\n/g, '\r\n'), true],
      'DER hex': [derHex, true],
      'DER base64': [K.pkcs8DerB64, true],
      'DER as attached file (data URL)': [`data:application/octet-stream;name=key.der;base64,${K.pkcs8DerB64}`, true],
      'JWK private': [jwkPriv, true],
      'JWK public': [jwkPub, false],
      'JWKS': [JSON.stringify({ keys: [JSON.parse(jwkPub)] }), false],
      'OpenSSH public line': [K.ssh_pub, false],
      'OpenSSH private key': [sshPriv, true],
      'X.509 certificate': [K.cert, false],
      'openssl rsa -text output': [K.text_txt, true],
      'n/e/d decimal (p,q recovered)': [`n = ${ref.n}\ne = ${ref.e}\nd = ${ref.d}`, true],
      'n/e hex public': [`n: 0x${ref.n.toString(16)}\ne: 0x10001`, false],
      'encrypted PKCS#8 AES-256 + passphrase': [K.enc_pkcs8_aes256, true, K.passphrase],
      'encrypted PKCS#8 AES-128/SHA-1 PRF + passphrase': [K.enc_pkcs8_aes128_sha1, true, K.passphrase],
      'legacy encrypted PEM AES-128 + passphrase': [K.enc_legacy_aes128, true, K.passphrase]
    };
    for (const [name, [value, isPriv, pass_]] of Object.entries(forms)) {
      let k, err = '';
      try { k = await KL.loadRsaKey(value, { need: isPriv ? 'private' : 'public', passphrase: pass_ || '' }); } catch (e) { err = e.message; }
      check(`key form: ${name} loads`, !!k, err);
      if (k) check(`key form: ${name} same modulus/fingerprint`, KL.fingerprint(k) === refFp);
      // summary used by the UI key field
      const sum = KL.summarizeKeyField(value, isPriv ? 'private' : 'public');
      check(`key form: ${name} UI summary`, sum && sum.keys >= 1 && /RSA-2048|encrypted/.test(sum.text), JSON.stringify(sum));
    }

    // Generate RSA Key Pair output works as the key of every op
    const gen = String(await applyOperation('rsa_generate', 'x', { keySize: 2048 }));
    check('rsa_generate output contains both PEM blocks', /BEGIN PUBLIC KEY/.test(gen) && /BEGIN PRIVATE KEY/.test(gen));
    const sig = await run('rsa_pss_sign', 'block', { rsaKey: gen });
    check('generated block: PSS sign picks private half', !/^THROW/.test(sig), sig);
    check('generated block: PSS verify picks public half', (await run('rsa_pss_verify', 'block', { rsaSignature: sig, rsaKey: gen })) === 'valid');
    const ct = await run('rsa_oaep_encrypt', 'block', { rsaKey: gen });
    check('generated block: OAEP round-trip', (await run('rsa_oaep_decrypt', ct, { rsaKey: gen })) === 'block');
    const kp = await applyOperation('rsa_generate', 'x', { keySize: 2048 });
    check('rsa_generate PKCS#1 public PEM is real PKCS#1 (was SPKI with a wrong label)', (await KL.loadRsaKey(kp.publicKeyPemPkcs1, { need: 'public' })).format === 'PKCS#1 public PEM');
    check('rsa_generate with no keySize falls back to 2048', /RSA-2048/.test(String(await applyOperation('rsa_generate', 'x', {}))));

    // precise errors
    const e1 = await run('rsa_oaep_decrypt', 'AAAA', { rsaKey: K.spki });
    check('error: public key for decryption names both sides', /RSA-2048 public key \(SPKI PEM\); RSA-OAEP Decrypt needs an RSA private key/.test(e1), e1);
    const e2 = await run('rsa_pss_sign', 'm', { rsaKey: K.ecpub });
    check('error: EC key names the family and curve', /EC P-256 public key.*needs an RSA private key/.test(e2), e2);
    const e3 = await run('rsa_pss_sign', 'm', { rsaKey: K.ed });
    check('error: Ed25519 key named', /Ed25519 private key/.test(e3), e3);
    const e4 = await run('rsa_pss_sign', 'm', { rsaKey: K.enc_pkcs8_aes256 });
    check('error: encrypted key without passphrase asks for it', /encrypted PKCS#8.*passphrase/.test(e4), e4);
    const e5 = await run('rsa_pss_sign', 'm', { rsaKey: K.enc_pkcs8_aes256, keyPassphrase: 'wrong' });
    check('error: wrong passphrase reported', /wrong passphrase/.test(e5), e5);
    // 3DES-PBES2 (openssl pkcs8 -topk8 -v2 des3) is supported since the key-family work
    const e6 = await run('rsa_pss_sign', 'm', { rsaKey: K.enc_pkcs8_des3, keyPassphrase: K.passphrase });
    check('3DES-encrypted PKCS#8 (openssl) signs with its passphrase; SPKI verifies', (await run('rsa_pss_verify', 'm', { rsaSignature: e6, rsaKey: K.spki })) === 'valid', e6);
    const e7 = await run('rsa_pss_sign', 'm', { rsaKey: '' });
    check('error: empty key field', /no key given/.test(e7), e7);
    const e8 = await run('rsa_oaep_decrypt', K.oaep_sha256.slice(0, 40), { rsaKey: K.pkcs8 });
    check('error: short ciphertext reports bytes and expected size', /needs exactly 256 bytes/.test(e8), e8);
    const e9 = await run('rsa_oaep_encrypt', 'x'.repeat(300), { rsaKey: K.spki });
    check('error: OAEP message too long gives the limit', /fits at most 190 bytes/.test(e9), e9);
    const e10 = await run('rsa_pss_verify', 'm', { rsaSignature: 'AAAA', rsaKey: K.ecpub });
    check('verify with wrong key family returns an Error line (no throw)', /^Error: .*EC P-256/.test(e10), e10);

    // passphrase works through the ops
    const s2 = await run('rsa_pkcs1v15_sign', 'enc', { rsaKey: K.enc_legacy_aes128, keyPassphrase: K.passphrase });
    check('legacy encrypted key signs with passphrase', (await run('rsa_pkcs1v15_verify', 'enc', { rsaSignature: s2, rsaKey: K.spki })) === 'valid');
    check('public half derived from a private key for verify', (await run('rsa_pkcs1v15_verify', 'enc', { rsaSignature: s2, rsaKey: K.pkcs1 })) === 'valid');
  }

  // ============ OpenSSL -> Cipher (embedded openssl vectors) ===========
  for (const bits of ['2048', '3072', '4096']) {
    const K = V[bits];
    for (const key of [K.pkcs8, K.pkcs1]) {
      const kn = key === K.pkcs8 ? 'PKCS#8' : 'PKCS#1';
      check(`openssl OAEP SHA-1 ${bits} decrypts (${kn})`, (await run('rsa_oaep_decrypt', K.oaep_sha1, { rsaKey: key, sigHash: 'SHA-1' })) === K.msg);
      check(`openssl OAEP SHA-256 ${bits} decrypts (${kn})`, (await run('rsa_oaep_decrypt', K.oaep_sha256, { rsaKey: key, sigHash: 'SHA-256' })) === K.msg);
      check(`openssl OAEP SHA-256 + label ${bits} decrypts (${kn})`, (await run('rsa_oaep_decrypt', K.oaep_sha256_label, { rsaKey: key, sigHash: 'SHA-256', oaepLabel: 'label' })) === K.msg);
      check(`openssl PKCS#1 v1.5 enc ${bits} decrypts (${kn})`, (await run('rsa_pkcs1v15_decrypt', K.pkcs1_enc, { rsaKey: key })) === K.msg);
    }
    check(`openssl OAEP SHA-256 ${bits} via RSA Decrypt (alias)`, (await run('rsa_decrypt', K.oaep_sha256, { rsaKey: K.pkcs8 })) === K.msg);
    // default hash: SHA-1 fallback (openssl pkeyutl default), plaintext unchanged
    check(`openssl OAEP SHA-1 ${bits} decrypts with the default hash (fallback)`, (await run('rsa_oaep_decrypt', K.oaep_sha1, { rsaKey: K.pkcs8 })) === K.msg);
    check(`openssl OAEP SHA-1 ${bits} via RSA Decrypt default (fallback)`, (await run('rsa_decrypt', K.oaep_sha1, { rsaKey: K.pkcs8 })) === K.msg);
    check(`OAEP fallback off: SHA-1 ciphertext fails with SHA-256 ${bits}`, /^Error: .*SHA-256\)/.test(await run('rsa_oaep_decrypt', K.oaep_sha1, { rsaKey: K.pkcs8, oaepFallback: false })));
    check(`OAEP explicit SHA-384 is never retried ${bits}`, /^Error: .*\(SHA-384\)/.test(await run('rsa_oaep_decrypt', K.oaep_sha1, { rsaKey: K.pkcs8, sigHash: 'SHA-384' })));
    check(`openssl OAEP ciphertext given as hex ${bits}`, (await run('rsa_oaep_decrypt', b64ToHex(K.oaep_sha256), { rsaKey: K.pkcs8, rsaInFormat: 'hex' })) === K.msg);
    for (const pub of [K.spki, K.pkcs1pub, K.pkcs8]) {
      const pn = pub === K.spki ? 'SPKI' : pub === K.pkcs1pub ? 'PKCS#1 pub' : 'private';
      check(`openssl PSS SHA-256 salt=digest ${bits} verifies (${pn})`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K.pss_sha256_digest, rsaKey: pub, sigHash: 'SHA-256', rsaMsgFormat: 'text' })) === 'valid');
      check(`openssl PSS SHA-256 salt=max ${bits} verifies with max (${pn})`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K.pss_sha256_max, rsaKey: pub, sigHash: 'SHA-256', saltLength: 'max' })) === 'valid');
      check(`openssl PSS SHA-384 salt=20 ${bits} verifies (${pn})`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K.pss_sha384_20, rsaKey: pub, sigHash: 'SHA-384', saltLength: 20 })) === 'valid');
      check(`openssl PSS SHA-512 salt=0 ${bits} verifies (${pn})`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K.pss_sha512_0, rsaKey: pub, sigHash: 'SHA-512', saltLength: '0' })) === 'valid');
      check(`openssl PKCS#1 v1.5 SHA-256 sig ${bits} verifies (${pn})`, (await run('rsa_pkcs1v15_verify', K.msg, { rsaSignature: K.pkcs1_sha256, rsaKey: pub, sigHash: 'SHA-256' })) === 'valid');
      check(`openssl PKCS#1 v1.5 SHA-1 sig ${bits} verifies (${pn})`, (await run('rsa_pkcs1v15_verify', K.msg, { rsaSignature: K.pkcs1_sha1, rsaKey: pub, sigHash: 'SHA-1' })) === 'valid');
    }
    for (const sname of ['pss_sha256_digest', 'pss_sha256_max']) {
      check(`openssl ${sname} ${bits} verifies with salt auto-detect`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K[sname], rsaKey: K.spki, sigHash: 'SHA-256', saltLength: 'auto' })) === 'valid');
    }
    check(`openssl PSS salt=max rejected with salt=digest ${bits}`, (await run('rsa_pss_verify', K.msg, { rsaSignature: K.pss_sha256_max, rsaKey: K.spki, sigHash: 'SHA-256', saltLength: 'digest' })) === 'invalid');
    check(`openssl PSS wrong message -> invalid ${bits}`, (await run('rsa_pss_verify', K.msg + '!', { rsaSignature: K.pss_sha256_digest, rsaKey: K.spki })) === 'invalid');
    check(`openssl PKCS#1 sig, wrong hash -> invalid ${bits}`, (await run('rsa_pkcs1v15_verify', K.msg, { rsaSignature: K.pkcs1_sha256, rsaKey: K.spki, sigHash: 'SHA-512' })) === 'invalid');
    check(`openssl signature as hex ${bits}`, (await run('rsa_pkcs1v15_verify', K.msg, { rsaSignature: b64ToHex(K.pkcs1_sha256), rsaKey: K.spki })) === 'valid');
    check(`openssl signature as attached .sig file ${bits}`, (await run('rsa_pkcs1v15_verify', K.msg, { rsaSignature: `data:application/octet-stream;name=msg.sig;base64,${K.pkcs1_sha256}`, rsaKey: K.spki })) === 'valid');
  }
  {
    // JWT RS256 with an OpenSSL PKCS#1 key (was rejected before)
    const K = V['2048'];
    const tok = await run('jwt_sign', '{"sub":"x"}', { jwtSecret: K.pkcs1, jwtAlgorithm: 'RS256' });
    check('JWT RS256 signs with PKCS#1 PEM', /^eyJ/.test(tok), tok);
    check('JWT RS256 verifies with OpenSSH public key', /VALID SIGNATURE: YES/.test(await run('jwt_verify', tok, { jwtSecret: K.ssh_pub })));
    const tokPs = await run('jwt_sign', '{"sub":"x"}', { jwtSecret: K.enc_pkcs8_aes256, jwtAlgorithm: 'PS256', keyPassphrase: K.passphrase });
    check('JWT PS256 signs with encrypted key + passphrase', /^eyJ/.test(tokPs), tokPs);
    const [h, p, s] = tokPs.split('.');
    check('JWT PS256 signature verifies in OpenSSL', nodeVerify('sha256', Buffer.from(`${h}.${p}`), { key: K.spki, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(s, 'base64url')));
    check('JWT alg confusion converts a non-PEM key', /converted to SPKI PEM/.test(await run('jwt_attack_alg_confusion', tok, { jwtPublicKey: K.ssh_pub })));
    check('JWT alg confusion keeps a public PEM verbatim', !/converted/.test(await run('jwt_attack_alg_confusion', tok, { jwtPublicKey: K.spki })));
    // other ops that take RSA keys
    const env = await run('envelope_encrypt', 'envelope', { publicKey: K.ssh_pub });
    check('envelope_encrypt accepts an OpenSSH public key', !/^THROW/.test(env), env);
    check('envelope round-trip with PKCS#1 private key', (await run('envelope_decrypt', env, { privateKey: K.pkcs1 })) === 'envelope');
    const ds = await run('sign_message', 'digital', { privateKey: K.pkcs1 });
    check('Digital Sign / Verify accept PKCS#1 and JWK', String(await run('verify_signature', 'digital', { signature: ds, publicKey: JSON.stringify(createPublicKey(K.spki).export({ format: 'jwk' })) })) === 'true');
    const parsed = await run('rsa_key_parse', K.cert, {});
    check('RSA Key Parser reads a certificate', /Modulus size: 2048 bits/.test(parsed) && /Fingerprint/.test(parsed), parsed);
    check('RSA Key Parser reads OpenSSH private', /Modulus size: 2048 bits/.test(await run('rsa_key_parse', K.sshkey, {})));
    check('RSA Key Parser on EC key names it', /Not an RSA key: an EC P-256/.test(await run('rsa_key_parse', K.ecpub, {})));
    const smallJwk = JSON.stringify({ kty: 'RSA', n: Buffer.from((1000036000099).toString(16).padStart(12, '0'), 'hex').toString('base64url'), e: 'AQAB' });
    const fa = await run('rsa_attacks', '', { rsaMode: 'fermat', rsaN: smallJwk });
    check('RSA Attack Suite takes n and e from a key in the modulus field', /p = 1000003/.test(fa) && /d = 983264276609/.test(fa), fa);
    check('RSA Attack Suite guide example unchanged (Fermat)', /d = 983264276609/.test(await run('rsa_attacks', '', { rsaMode: 'fermat', rsaN: '1000036000099', rsaE: '65537' })));
    check('PEM to JWK handles PKCS#1 private (was rejected)', /"d":/.test(await run('pem_to_jwk', K.pkcs1, {})));
  }

  // ============ Cipher -> OpenSSL (Node crypto = OpenSSL) ===============
  for (const bits of ['2048', '3072', '4096']) {
    const K = V[bits];
    for (const hash of ['SHA-1', 'SHA-256']) {
      const ct = await run('rsa_oaep_encrypt', 'to openssl', { rsaKey: K.spki, sigHash: hash });
      const dec = privateDecrypt({ key: K.pkcs8, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: OPENSSL_HASH[hash] }, Buffer.from(ct, 'base64')).toString();
      check(`our OAEP ${hash} ${bits} decrypts in OpenSSL`, dec === 'to openssl');
    }
    const ctl = await run('rsa_oaep_encrypt', 'labelled', { rsaKey: K.pkcs1pub, sigHash: 'SHA-256', oaepLabel: 'label', rsaOutFormat: 'hex' });
    check(`our OAEP + label (hex out) ${bits} decrypts in OpenSSL`, privateDecrypt({ key: K.pkcs8, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256', oaepLabel: Buffer.from('label') }, Buffer.from(ctl, 'hex')).toString() === 'labelled');
    const c15 = await run('rsa_pkcs1v15_encrypt', 'v15 to openssl', { rsaKey: K.ssh_pub || K.spki });
    check(`our PKCS#1 v1.5 enc ${bits} decrypts in OpenSSL`, privateDecrypt({ key: K.pkcs8, padding: constants.RSA_PKCS1_PADDING }, Buffer.from(c15, 'base64')).toString() === 'v15 to openssl');
    for (const [salt, nodeSalt, hash] of [['digest', 32, 'SHA-256'], ['max', constants.RSA_PSS_SALTLEN_MAX_SIGN, 'SHA-256'], ['20', 20, 'SHA-384'], ['0', 0, 'SHA-512']]) {
      const sig = await run('rsa_pss_sign', 'pss to openssl', { rsaKey: K.pkcs1, sigHash: hash, saltLength: salt });
      const ok = nodeVerify(OPENSSL_HASH[hash], Buffer.from('pss to openssl'), { key: K.spki, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: salt === 'max' ? constants.RSA_PSS_SALTLEN_AUTO : nodeSalt }, Buffer.from(sig, 'base64'));
      check(`our PSS ${hash} salt=${salt} ${bits} verifies in OpenSSL`, ok === true, sig);
    }
    for (const hash of ['SHA-1', 'SHA-256', 'SHA-512']) {
      const sig = await run('rsa_pkcs1v15_sign', 'v15 sig', { rsaKey: K.pkcs8, sigHash: hash, rsaOutFormat: 'base64url' });
      check(`our PKCS#1 v1.5 ${hash} ${bits} (base64url out) verifies in OpenSSL`, nodeVerify(OPENSSL_HASH[hash], Buffer.from('v15 sig'), K.spki, Buffer.from(sig, 'base64url')) === true);
    }
    // keys generated here load in OpenSSL
  }
  {
    const kp = await applyOperation('rsa_generate', 'x', { keySize: 3072 });
    let ok = true;
    try {
      createPrivateKey(kp.privateKeyPem); createPublicKey(kp.publicKeyPem);
      createPrivateKey(kp.privateKeyPemPkcs1); createPublicKey(kp.publicKeyPemPkcs1);
    } catch (e) { ok = false; }
    check('generated keys (PKCS#8, SPKI, PKCS#1 both) load in OpenSSL', ok);
    const sig = await run('rsa_pss_sign', 'gen', { rsaKey: String(kp) });
    check('signature with generated key verifies in OpenSSL', nodeVerify('sha256', Buffer.from('gen'), { key: kp.publicKeyPem, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(sig, 'base64')));
  }

  // ============ message encodings ======================================
  {
    const K = V['2048'];
    const sigAuto = await run('rsa_pkcs1v15_sign', 'cafe', { rsaKey: K.pkcs8, rsaMsgFormat: 'auto' });
    check('auto message (explicit): all-hex input is signed as bytes', nodeVerify('sha256', Buffer.from('cafe', 'hex'), K.spki, Buffer.from(sigAuto, 'base64')));
    const sigDefault = await run('rsa_pkcs1v15_sign', 'cafebabe', { rsaKey: K.pkcs8 });
    check('default message format: typed "cafebabe" is signed as UTF-8 text', nodeVerify('sha256', Buffer.from('cafebabe', 'utf8'), K.spki, Buffer.from(sigDefault, 'base64')));
    const sigPss = await run('rsa_pss_sign', 'cafebabe', { rsaKey: K.pkcs8 });
    check('PSS default: verify of the same text is valid', (await run('rsa_pss_verify', 'cafebabe', { rsaKey: K.spki, rsaSignature: sigPss })) === 'valid');
    const sigText = await run('rsa_pkcs1v15_sign', 'cafe', { rsaKey: K.pkcs8, rsaMsgFormat: 'text' });
    check('text message: "cafe" is signed as 4 ASCII bytes', nodeVerify('sha256', Buffer.from('cafe'), K.spki, Buffer.from(sigText, 'base64')));
    const ct = await run('rsa_oaep_encrypt', '00ff10', { rsaKey: K.spki, rsaMsgFormat: 'hex' });
    check('hex plaintext + hex output round-trip', (await run('rsa_oaep_decrypt', ct, { rsaKey: K.pkcs8, rsaPlainFormat: 'hex' })) === '00ff10');
  }

  // ============ recipes: legacy params, JSON round trip ================
  {
    const K = V['2048'];
    // pre-change recipe shape { key, keyFormat, outputFormat }
    const legacyCt = await run('rsa_encrypt', 'legacy', { key: K.spki, keyFormat: 'auto', outputFormat: 'base64' });
    check('legacy rsa_encrypt params still work', (await run('rsa_decrypt', legacyCt, { key: K.pkcs8, keyFormat: 'auto', outputFormat: 'base64' })) === 'legacy');
    const legacyHex = await run('rsa_encrypt', 'legacy', { key: K.spki, outputFormat: 'hex' });
    check('legacy outputFormat=hex maps to hex output', /^[0-9a-f]{512}$/.test(legacyHex));
    const json = JSON.stringify({ format: 'cipher-recipe', version: '2.0.0', steps: [
      { id: 'rsa_pss_sign', params: { rsaKey: K.pkcs8, sigHash: 'SHA-256', saltLength: 'digest' } },
    ] });
    const steps = codeToRecipe(json, null);
    check('recipe JSON keeps the multi-line key verbatim', steps[0].params.rsaKey === K.pkcs8);
    const sig = await chainOperations('recipe', steps);
    check('recipe from JSON signs', (await run('rsa_pss_verify', 'recipe', { rsaSignature: sig, rsaKey: K.spki })) === 'valid');
    const two = await chainOperations('round', [
      { id: 'rsa_oaep_encrypt', params: { rsaKey: K.pkcs8 } },
      { id: 'rsa_oaep_decrypt', params: { rsaKey: K.pkcs8 } }
    ]);
    check('2-step recipe encrypt -> decrypt with the same private key field', two === 'round');
  }
} finally {
  console.error = quiet;
  console.log(`\nrsaOps.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
