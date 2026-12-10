// Non-RSA key families through the shared loader: Ed25519/Ed448, X25519/X448,
// EC (P-256/384/521, secp256k1), ML-KEM / ML-DSA / SLH-DSA, Falcon, hybrid
// KEM, DH; encrypted OpenSSH (bcrypt_pbkdf + aes-ctr/cbc/gcm/chacha20-poly1305)
// and scrypt / 3DES PBES2 keys; ECDSA Verify; JWT ES*/EdDSA; MAC key formats.
//
// OpenSSL / ssh-keygen -> Cipher: tests/keyFamilies.vectors.json (keys,
// signatures, shared secrets, ML-KEM ciphertexts made with openssl 3.6.1 and
// ssh-keygen). Cipher -> OpenSSL: Node crypto (OpenSSL) for EdDSA / X / EC /
// DH; for ML-KEM / ML-DSA / SLH-DSA the "ours" vectors were made here and
// verified by the openssl CLI when the vector file was generated.

import { createServer } from 'vite';
import { webcrypto, verify as nodeVerify, createPublicKey, createPrivateKey, diffieHellman, generateKeyPairSync } from 'crypto';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const __dirname = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(__dirname, 'keyFamilies.vectors.json'), 'utf8'));
const O = V.openssl, S = V.ssh, msg = V.msg;

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation, chainOperations } = await server.ssrLoadModule('./src/lib/index.js');
const { codeToRecipe } = await server.ssrLoadModule('./src/lib/recipes.js');
const F = await server.ssrLoadModule('./src/lib/crypto/keyFamilies.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const run = async (id, input, params) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const hex = (b64) => Buffer.from(b64, 'base64').toString('hex');
const line = (t, l) => (new RegExp(`${l}:\\s*([0-9a-f]+)`).exec(t) || [])[1];
const quiet = console.error;
console.error = () => {};

try {
  // ======== OpenSSL -> Cipher ========
  check('openssl Ed25519 signature verifies (SPKI PEM)', (await run('ed25519_verify', msg, { ecSignature: hex(O['ed25519.sig']), ed25519PublicKey: O['ED25519.pub.pem'] })) === 'valid');
  check('openssl Ed25519 signature verifies with the PRIVATE key PEM (public derived)', (await run('ed25519_verify', msg, { ecSignature: hex(O['ed25519.sig']), ed25519PublicKey: O['ED25519.pem'] })) === 'valid');
  check('openssl Ed25519 signature as base64 / attached file', (await run('ed25519_verify', msg, { ecSignature: `data:application/octet-stream;name=m.sig;base64,${O['ed25519.sig']}`, ed25519PublicKey: O['ED25519.pub.pem'] })) === 'valid');
  check('openssl Ed448 signature verifies', (await run('ed448_verify', msg, { ecSignature: hex(O['ed448.sig']), ed25519PublicKey: O['ED448.pub.pem'] })) === 'valid');
  check('openssl ECDSA secp256k1 DER signature verifies', (await run('ecdsa_verify', msg, { ecdsaSignature: O['k1.sig'], publicKey: O['k1.pem'], hash: 'SHA-256' })) === 'valid');
  check('openssl ECDSA P-384 DER signature verifies (curve from the key)', (await run('ecdsa_verify', msg, { ecdsaSignature: O['p384.sig'], publicKey: O['p384.pem'], curve: 'P-256', hash: 'SHA-384' })) === 'valid');
  check('openssl ECDSA signature, wrong message -> invalid', (await run('ecdsa_verify', msg + '!', { ecdsaSignature: O['p384.sig'], publicKey: O['p384.pem'], hash: 'SHA-384' })) === 'invalid');
  check('openssl X25519 shared secret', (await run('x25519_derive', O['X25519.pem'], { peerPublicKey: O['X25519b.pub.pem'] })) === hex(O['x25519.ss']));
  check('openssl X448 shared secret', (await run('x448_derive', O['X448b.pem'], { peerPublicKey: O['X448.pub.pem'] })) === hex(O['x448.ss']));
  check('openssl DH (ffdhe2048, dhKeyAgreement PKCS#8/SPKI) shared secret', (await run('dh_derive', O['dh.pem'], { peerPublicKey: O['dhb.pub.pem'] })).padStart(512, '0') === hex(O['dh.ss']));
  check('openssl ML-KEM-768 ciphertext decapsulates (PKCS#8 seed+expanded)', (await run('mlkem_decapsulate', hex(O['mlkem.ct']), { pqSecretKey: O['ML-KEM-768.pem'] })) === hex(O['mlkem.ss']));
  check('ML-KEM level taken from the key (field set to 512)', (await run('mlkem_decapsulate', hex(O['mlkem.ct']), { pqSecretKey: O['ML-KEM-768.pem'], mlkemLevel: '512' })) === hex(O['mlkem.ss']));
  check('openssl ML-DSA-65 signature verifies (SPKI)', (await run('mldsa_verify', msg, { pqSignature: O['mldsa.sig'], pqPublicKey: O['ML-DSA-65.pub.pem'] })) === 'valid');
  check('openssl SLH-DSA-SHA2-128f signature verifies', (await run('slhdsa_verify', msg, { pqSignature: O['slh.sig'], pqPublicKey: O['SLH-DSA-SHA2-128f.pub.pem'] })) === 'valid');
  check('scrypt-PBES2 encrypted Ed25519 key signs (passphrase)', /^[0-9a-f]{128}$/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: O['enc_scrypt.pem'], keyPassphrase: 'pw' })));
  check('3DES-PBES2 encrypted Ed25519 key signs (passphrase)', /^[0-9a-f]{128}$/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: O['enc_des3.pem'], keyPassphrase: 'pw' })));
  check('encrypted key, wrong passphrase reported', /wrong passphrase/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: O['enc_scrypt.pem'], keyPassphrase: 'nope' })));
  check('encrypted key, no passphrase asks for it', /Key passphrase/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: O['enc_des3.pem'] })));

  // ======== ssh-keygen -> Cipher ========
  const encs = [['sshenc_aes256-ctr', 'pw-aes256-ctr'], ['sshenc_aes256-gcmopensshcom', 'pw-aes256-gcmopensshcom'], ['sshenc_aes256-cbc', 'pw-aes256-cbc'], ['sshenc_chacha20-poly1305opensshcom', 'pw-chacha20-poly1305opensshcom'], ['sshenc_aes128-ctr', 'pw-aes128-ctr']];
  const pubOfAes = await F.loadFamilyKey(S['sshenc_aes256-ctr.pub'], { family: 'ed25519', need: 'public' });
  for (const [f, pw] of encs) {
    const k = await F.loadFamilyKey(S[f], { family: 'ed25519', need: 'private', passphrase: pw });
    check(`encrypted OpenSSH ${f.replace('sshenc_', '')} decrypts (bcrypt_pbkdf)`, k.sk && k.sk.length === 32);
  }
  {
    const s = await run('ed25519_sign', msg, { ed25519PrivateKey: S['sshenc_aes256-ctr'], keyPassphrase: 'pw-aes256-ctr' });
    check('encrypted OpenSSH key signs, its .pub line verifies', (await run('ed25519_verify', msg, { ecSignature: s, ed25519PublicKey: S['sshenc_aes256-ctr.pub'] })) === 'valid' && pubOfAes.pk.length === 32);
    check('encrypted OpenSSH, wrong passphrase reported', /wrong passphrase/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: S['sshenc_aes256-cbc'], keyPassphrase: 'bad' })));
    const e384 = await run('ecdsa_sign', msg, { privateKey: S['sshenc_ec384'], keyPassphrase: 'ecpw', hash: 'SHA-384' });
    check('encrypted OpenSSH ECDSA P-384 key signs, .pub verifies', (await run('ecdsa_verify', msg, { ecdsaSignature: e384, publicKey: S['sshenc_ec384.pub'], hash: 'SHA-384' })) === 'valid');
    const rs = await run('rsa_pkcs1v15_sign', msg, { rsaKey: S['sshenc_rsa'], keyPassphrase: 'rsapw', rsaMsgFormat: 'text' });
    check('encrypted OpenSSH RSA key signs (RSA loader uses the same decryption)', (await run('rsa_pkcs1v15_verify', msg, { rsaSignature: rs, rsaKey: S['sshenc_rsa.pub'], rsaMsgFormat: 'text' })) === 'valid');
    const ed = await run('ed25519_sign', msg, { ed25519PrivateKey: S['ssh_ed'] });
    check('ssh-keygen Ed25519 private key signs, .pub verifies', (await run('ed25519_verify', msg, { ecSignature: ed, ed25519PublicKey: S['ssh_ed.pub'] })) === 'valid');
    const e521 = await run('ecdsa_sign', 'z', { privateKey: S['ssh_ec521'], hash: 'SHA-512' });
    check('ssh-keygen ECDSA P-521 key signs, .pub verifies', (await run('ecdsa_verify', 'z', { ecdsaSignature: e521, publicKey: S['ssh_ec521.pub'], hash: 'SHA-512' })) === 'valid');
  }

  // ======== Cipher -> OpenSSL (Node crypto) ========
  {
    const sig = await run('ed25519_sign', msg, { ed25519PrivateKey: O['ED25519.pem'] });
    check('our Ed25519 signature verifies in OpenSSL', nodeVerify(null, Buffer.from(msg), O['ED25519.pub.pem'], Buffer.from(sig, 'hex')));
    check('our Ed25519 signature equals the openssl one (deterministic)', sig === hex(O['ed25519.sig']) && sig === V.ours.ed25519Sig);
    const s448 = await run('ed448_sign', msg, { ed25519PrivateKey: O['ED448.pem'] });
    check('our Ed448 signature verifies in OpenSSL', nodeVerify(null, Buffer.from(msg), O['ED448.pub.pem'], Buffer.from(s448, 'hex')));
    for (const [curve, hash, nodeHash] of [['P-256', 'SHA-256', 'sha256'], ['P-384', 'SHA-384', 'sha384'], ['P-521', 'SHA-512', 'sha512'], ['secp256k1', 'SHA-256', 'sha256']]) {
      const kg = await run('ec_keygen', '', { curve });
      const pubPem = kg.slice(kg.indexOf('-----BEGIN PUBLIC KEY'));
      const privPem = kg.slice(kg.indexOf('-----BEGIN PRIVATE KEY'), kg.indexOf('-----BEGIN PUBLIC KEY'));
      let loads = true; try { createPrivateKey(privPem); createPublicKey(pubPem); } catch { loads = false; }
      check(`EC Keygen ${curve}: PKCS#8 and SPKI load in OpenSSL`, loads);
      const der = await run('ecdsa_sign', msg, { privateKey: kg, hash, format: 'der' });
      check(`our ECDSA ${curve} DER signature verifies in OpenSSL`, nodeVerify(nodeHash, Buffer.from(msg), pubPem, Buffer.from(der, 'hex')));
      const raw = await run('ecdsa_sign', msg, { privateKey: kg, hash });
      check(`our ECDSA ${curve} raw r||s signature verifies in OpenSSL (ieee-p1363)`, nodeVerify(nodeHash, Buffer.from(msg), { key: pubPem, dsaEncoding: 'ieee-p1363' }, Buffer.from(raw, 'base64')));
      check(`ECDSA ${curve}: keygen block accepted whole by sign and verify`, (await run('ecdsa_verify', msg, { ecdsaSignature: raw, publicKey: kg, hash })) === 'valid');
      // OpenSSL-made key + signature with the openssl key pair
      const nk = generateKeyPairSync('ec', { namedCurve: curve === 'secp256k1' ? 'secp256k1' : curve.replace('P-', 'P-') });
      const jwk = JSON.stringify(nk.privateKey.export({ format: 'jwk' }));
      const sigN = await run('ecdsa_sign', 'jwk', { privateKey: jwk, hash });
      check(`ECDSA ${curve}: JWK private key signs, OpenSSL verifies`, nodeVerify(nodeHash, Buffer.from('jwk'), { key: nk.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(sigN, 'base64')));
    }
    // EC point forms
    const kg = await run('ec_keygen', '', { curve: 'P-256' });
    const Q = line(kg, 'PublicKey');
    const sigPt = await run('ecdsa_sign', 'pt', { privateKey: line(kg, 'PrivateKey'), curve: 'P-256' });
    const k = await F.loadFamilyKey(Q, { family: 'ec', need: 'public', curve: 'P-256' });
    const { p256 } = await import('@noble/curves/nist.js');
    const compressed = Buffer.from(p256.Point.fromBytes(k.pk).toBytes(true)).toString('hex');
    check('raw hex scalar signs; uncompressed point verifies', (await run('ecdsa_verify', 'pt', { ecdsaSignature: sigPt, publicKey: Q, curve: 'P-256' })) === 'valid');
    check('compressed point (02/03..) verifies', (await run('ecdsa_verify', 'pt', { ecdsaSignature: sigPt, publicKey: compressed, curve: 'P-256' })) === 'valid');
    // ECDH
    const a = await run('ec_keygen', '', { curve: 'P-384' }), b = await run('ec_keygen', '', { curve: 'P-384' });
    const sa = await run('ecdh_key_agreement', '', { privateKey: a, publicKey: b, keyLength: 48 });
    check('ECDH P-384 both sides equal', sa === (await run('ecdh_key_agreement', '', { privateKey: b, publicKey: a, keyLength: 48 })) && sa.length === 96);
    const nodeSs = diffieHellman({ privateKey: createPrivateKey(a.slice(a.indexOf('-----BEGIN PRIVATE KEY'), a.indexOf('-----BEGIN PUBLIC KEY'))), publicKey: createPublicKey(b.slice(b.indexOf('-----BEGIN PUBLIC KEY'))) }).toString('hex');
    check('ECDH P-384 equals OpenSSL', sa === nodeSs);
    check('ECDH curve mismatch named', /P-384.*P-256/.test(await run('ecdh_key_agreement', '', { privateKey: a, publicKey: kg })));
    // X25519 / DH reverse
    const xs = await run('x25519_derive', O['X25519.pem'], { peerPublicKey: O['X25519b.pub.pem'] });
    check('X25519 equals OpenSSL derive', xs === diffieHellman({ privateKey: createPrivateKey(O['X25519.pem']), publicKey: createPublicKey(O['X25519b.pub.pem']) }).toString('hex'));
  }
  // PQ ours -> openssl (verified when the vectors were generated) - still valid here
  check('our ML-KEM ciphertext (openssl-decapsulated at generation) decapsulates here', (await run('mlkem_decapsulate', V.ours.mlkemCt, { pqSecretKey: O['ML-KEM-768.pem'] })) === V.ours.mlkemSs);
  check('our ML-DSA signature (openssl-verified at generation) verifies here', (await run('mldsa_verify', msg, { pqSignature: V.ours.mldsaSig, pqPublicKey: O['ML-DSA-65.pub.pem'] })) === 'valid');
  check('our SLH-DSA signature (openssl-verified at generation) verifies here', (await run('slhdsa_verify', msg, { pqSignature: V.ours.slhSig, pqPublicKey: O['SLH-DSA-SHA2-128f.pub.pem'] })) === 'valid');

  // ======== keygen output accepted whole by every op of the family ========
  {
    for (const [kgId, signId, verifyId, privP, pubP, sigP] of [
      ['ed25519_keygen', 'ed25519_sign', 'ed25519_verify', 'ed25519PrivateKey', 'ed25519PublicKey', 'ecSignature'],
      ['ed448_keygen', 'ed448_sign', 'ed448_verify', 'ed25519PrivateKey', 'ed25519PublicKey', 'ecSignature'],
      ['ed25519_keygen', 'ed25519ph_sign', 'ed25519ph_verify', 'edPrivateKey', 'edPublicKey', 'edSignature'],
      ['mldsa_keygen', 'mldsa_sign', 'mldsa_verify', 'pqSecretKey', 'pqPublicKey', 'pqSignature'],
      ['slhdsa_keygen', 'slhdsa_sign', 'slhdsa_verify', 'pqSecretKey', 'pqPublicKey', 'pqSignature'],
      ['falcon_keygen', 'falcon_sign', 'falcon_verify', 'pqSecretKey', 'pqPublicKey', 'pqSignature']
    ]) {
      const kg = await run(kgId, '', {});
      const s = await run(signId, 'block', { [privP]: kg });
      check(`${kgId} output whole -> ${signId} / ${verifyId}`, (await run(verifyId, 'block', { [sigP]: s, [pubP]: kg })) === 'valid', s);
    }
    const x1 = await run('x25519_keygen', '', {}), x2 = await run('x25519_keygen', '', {});
    check('x25519_keygen blocks whole on both sides', (await run('x25519_derive', x1, { peerPublicKey: x2 })) === (await run('x25519_derive', x2, { peerPublicKey: x1 })));
    const d1 = await run('dh_generate', '', {}), d2 = await run('dh_generate', '', {});
    check('dh_generate blocks whole (p taken from the keys)', (await run('dh_derive', d1, { peerPublicKey: d2 })) === (await run('dh_derive', d2, { peerPublicKey: d1 })));
    const m = await run('mlkem_keygen', '', { mlkemLevel: '1024' });
    const enc = await run('mlkem_encapsulate', m, {});
    check('mlkem_keygen block whole (level 1024 from the block, field default 768)', (await run('mlkem_decapsulate', line(enc, 'CipherText'), { pqSecretKey: m })) === line(enc, 'SharedSecret'));
    const h = await run('hybrid_kem_keygen', '', {});
    const he = await run('hybrid_kem_encapsulate', h, {});
    check('hybrid_kem_keygen block whole', (await run('hybrid_kem_decapsulate', line(he, 'CipherText'), { pqSecretKey: h })) === line(he, 'SharedSecret'));
  }

  // ======== errors name found vs needed ========
  check('Ed25519 op given an X25519 key', /this is an X25519 public key \(SPKI PEM\); Ed25519 Verify needs an Ed25519 public key/.test(await run('ed25519_verify', 'x', { ecSignature: '00', ed25519PublicKey: O['X25519b.pub.pem'] })));
  check('ECDSA given an Ed25519 key', /Ed25519 private key.*ECDSA Sign needs an EC private key/.test(await run('ecdsa_sign', 'x', { privateKey: O['ED25519.pem'] })));
  check('ML-DSA sign given an ML-KEM key', /ML-KEM-768 private key.*ML-DSA private key/.test(await run('mldsa_sign', 'x', { pqSecretKey: O['ML-KEM-768.pem'] })));
  check('Ed25519 sign given only a public key', /only a public key|public key.*needs/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: O['ED25519.pub.pem'] })));
  check('keygen output of another family named', /ML-KEM-768.*keygen output.*Ed25519/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: await run('mlkem_keygen', '', {}) })));
  check('raw key of the wrong length named', /must be 32 bytes; got 16/.test(await run('ed25519_sign', 'x', { ed25519PrivateKey: '00112233445566778899aabbccddeeff' })));
  check('verify with empty key stays "invalid" (old contract)', (await run('ed25519_verify', 'x', { ecSignature: '00', ed25519PublicKey: '' })) === 'invalid');

  // ======== UI summary ========
  const sumE = F.summarizeFamilyKey(O['ED25519.pem'], 'ed25519', 'public');
  check('key field summary names family, halves, and that public is derived', /Ed25519 private \+ public \(PKCS#8 PEM\)/.test(sumE.text) && /derived/.test(sumE.uses), JSON.stringify(sumE));
  const sumX = F.summarizeFamilyKey(O['ED25519.pem'], 'x25519', 'private');
  check('key field summary warns on the wrong family', !sumX.ok && /Ed25519/.test(sumX.warn));
  check('key field summary: encrypted OpenSSH needs passphrase', /needs passphrase/.test(F.summarizeFamilyKey(S['sshenc_aes256-ctr'], 'ed25519', 'private').text));

  // ======== JWT ES* / EdDSA ========
  for (const [alg, key] of [['ES256K', O['k1.pem']], ['ES384', O['p384.pem']], ['EdDSA', S['ssh_ed']]]) {
    const t = await run('jwt_sign', '{"sub":"1"}', { jwtSecret: key, jwtAlgorithm: alg });
    check(`JWT ${alg} signs with an OpenSSL/OpenSSH key and verifies`, /VALID SIGNATURE: YES/.test(await run('jwt_verify', t, { jwtSecret: key })), t);
  }
  {
    const t = await run('jwt_sign', '{"sub":"1"}', { jwtSecret: O['ED25519.pem'], jwtAlgorithm: 'EdDSA' });
    const [h, p, s] = t.split('.');
    check('JWT EdDSA header alg is "EdDSA"', JSON.parse(Buffer.from(h, 'base64url').toString()).alg === 'EdDSA');
    check('JWT EdDSA signature verifies in OpenSSL', nodeVerify(null, Buffer.from(`${h}.${p}`), O['ED25519.pub.pem'], Buffer.from(s, 'base64url')));
    const t2 = await run('jwt_sign', '{"sub":"1"}', { jwtSecret: O['p384.pem'], jwtAlgorithm: 'ES384' });
    const [h2, p2, s2] = t2.split('.');
    check('JWT ES384 signature verifies in OpenSSL (JOSE r||s)', nodeVerify('sha384', Buffer.from(`${h2}.${p2}`), { key: createPublicKey(createPrivateKey(O['p384.pem'])), dsaEncoding: 'ieee-p1363' }, Buffer.from(s2, 'base64url')));
    check('JWT ES256 with a P-384 key is refused by name', /ES256 needs a P-256 key; this key is on P-384/.test(await run('jwt_sign', '{}', { jwtSecret: O['p384.pem'], jwtAlgorithm: 'ES256' })));
  }

  // ======== MAC key formats ========
  {
    const ref = (await import('crypto')).createHmac('sha256', Buffer.from([0, 1, 2, 255])).update('m').digest('hex');
    check('HMAC default (text) unchanged', (await run('hmac_sha256', 'm', { key: 'abc' })) === (await import('crypto')).createHmac('sha256', 'abc').update('m').digest('hex'));
    check('HMAC key format hex', (await run('hmac_sha256', 'm', { key: '000102ff', macKeyFormat: 'hex' })) === ref);
    check('HMAC key format base64', (await run('hmac_sha256', 'm', { key: Buffer.from([0, 1, 2, 255]).toString('base64'), macKeyFormat: 'base64' })) === ref);
    check('HMAC key from an attached binary file (raw bytes)', (await run('hmac_sha256', 'm', { key: `data:application/octet-stream;base64,${Buffer.from([0, 1, 2, 255]).toString('base64')}`, macKeyFormat: 'file' })) === ref);
    check('HMAC-SHA384 / SHA3 accept the format too', (await run('hmac_sha384', 'm', { key: '000102ff', macKeyFormat: 'hex' })) === (await import('crypto')).createHmac('sha384', Buffer.from([0, 1, 2, 255])).update('m').digest('hex'));
    const k16 = '000102030405060708090a0b0c0d0e0f';
    check('SipHash: auto (hex) and file bytes agree', (await run('siphash', 'abc', { macKey: k16 })) === (await run('siphash', 'abc', { macKey: `data:application/octet-stream;base64,${Buffer.from(k16, 'hex').toString('base64')}`, macKeyFormat: 'file' })));
    check('AES-CMAC key format base64 equals hex', (await run('aes_cmac', 'abc', { macKey: k16 })) === (await run('aes_cmac', 'abc', { macKey: Buffer.from(k16, 'hex').toString('base64'), macKeyFormat: 'base64' })));
  }

  // ======== post-quantum guide recipes unchanged ========
  {
    const md = readFileSync('/Users/krystian/Projects/vulnripper-final/platform/baysec-website/baysec.eu/src/content/guides/post-quantum-cryptography.pl.md', 'utf8');
    const blocks = [...md.matchAll(/```json\n([\s\S]*?)```/g)].map((x) => x[1]);
    const r1 = String(await chainOperations('x', codeToRecipe(blocks[0], null)));
    check('guide: ML-KEM recipe -> 1088-byte ciphertext, 32-byte secret', line(r1, 'CipherText').length === 2176 && line(r1, 'SharedSecret').length === 64, r1.slice(0, 120));
    const r2 = String(await chainOperations('x', codeToRecipe(blocks[1], null)));
    check('guide: X25519MLKEM768 recipe -> 1120-byte ciphertext, 64-byte secret', line(r2, 'CipherText').length === 2240 && line(r2, 'SharedSecret').length === 128, r2.slice(0, 120));
    const kg = await run('mlkem_keygen', '', { mlkemLevel: '768' });
    const en = await run('mlkem_encapsulate', kg, { mlkemLevel: '768' });
    check('guide exercise 1 steps: keygen -> encapsulate (whole output) -> decapsulate with the SecretKey line', (await run('mlkem_decapsulate', en, { pqSecretKey: line(kg, 'SecretKey'), mlkemLevel: '768' })) === line(en, 'SharedSecret'));
    const hk = await run('hybrid_kem_keygen', '', { hybridSuite: 'SecP384r1MLKEM1024' });
    check('guide exercise 3: hybrid public key 1216 bytes for X25519MLKEM768', line(await run('hybrid_kem_keygen', '', {}), 'PublicKey').length === 2432);
    const he = await run('hybrid_kem_encapsulate', hk, { hybridSuite: 'SecP384r1MLKEM1024' });
    check('guide exercise 3: SecP384r1MLKEM1024 round trip', (await run('hybrid_kem_decapsulate', he, { pqSecretKey: hk, hybridSuite: 'SecP384r1MLKEM1024' })) === line(he, 'SharedSecret'));
    const cn = await run('cnsa_check', 'X25519MLKEM768, ML-KEM-1024, ML-DSA-65, AES-256, SHA-256, RSA-3072', {});
    check('guide exercise 4 CNSA output still lists ML-KEM-1024 and AES-256 as compliant', /ML-KEM-1024/.test(cn) && /AES-256/.test(cn));
  }
} finally {
  console.error = quiet;
  console.log(`\nkeyFamilies.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
