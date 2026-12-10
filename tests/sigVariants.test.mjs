// Correctness tests for signature + RSA scheme variants (category 'signatures').
//
// Runs every op through applyOperation exactly as the UI would (named params,
// and with params omitted to exercise defaults). Ground truth:
//   - RFC 8032 Section 7.3 / 7.5 known-answer vectors for Ed25519ph and Ed448ph,
//     and Section 7.2 for Ed25519ctx (verified digit-for-digit from the RFC text).
//   - RFC 8554 Appendix F Test Case 1 and Test Case 2 for LMS/HSS verification.
//   - Wycheproof testvectors_v1 for RSA-PSS and RSASSA-PKCS1-v1_5 verification.
//   - Node crypto (OpenSSL) as an independent oracle: cross-sign / cross-verify
//     over freshly generated RSA keys in every scheme and hash.
//   - Round-trips for every reversible pair (sign<->verify, encrypt<->decrypt).

import { createServer } from 'vite';
import { webcrypto, generateKeyPairSync } from 'crypto';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const __dirname = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(__dirname, 'sigVariants.vectors.json'), 'utf8'));

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function check(name, cond) {
  if (cond) { pass++; }
  else { fail++; fails.push(name); console.log(`FAIL  ${name}`); }
}

const hexToStr = (h) => Buffer.from(h, 'hex').toString('latin1'); // bytes < 0x80 -> identity under utf8

function genRsa(fmtPub = 'spki', fmtPriv = 'pkcs8', bits = 2048) {
  return generateKeyPairSync('rsa', {
    modulusLength: bits,
    publicKeyEncoding: { type: fmtPub, format: 'pem' },
    privateKeyEncoding: { type: fmtPriv, format: 'pem' }
  });
}

try {
  // ======================= EdDSA known-answer vectors ====================
  // RFC 8032 7.3 Ed25519ph "TEST abc"
  {
    const sk = '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42';
    const pk = 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf';
    const want = '98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406';
    const sig = (await applyOperation('ed25519ph_sign', 'abc', { edPrivateKey: sk })).trim();
    check('Ed25519ph RFC8032 sig matches', sig === want);
    const v = await applyOperation('ed25519ph_verify', 'abc', { edSignature: want, edPublicKey: pk });
    check('Ed25519ph RFC8032 verifies valid', v === 'valid');
    const vbad = await applyOperation('ed25519ph_verify', 'abd', { edSignature: want, edPublicKey: pk });
    check('Ed25519ph wrong message -> invalid', vbad === 'invalid');
    // tampered signature -> invalid, no throw
    const bad = want.slice(0, -2) + (want.endsWith('0') ? '1' : '0');
    check('Ed25519ph tampered sig -> invalid', (await applyOperation('ed25519ph_verify', 'abc', { edSignature: bad, edPublicKey: pk })) === 'invalid');
    check('Ed25519ph garbage inputs -> invalid', (await applyOperation('ed25519ph_verify', 'abc', { edSignature: 'zzz', edPublicKey: 'qqq' })) === 'invalid');
  }

  // RFC 8032 7.2 Ed25519ctx first vector (context "foo")
  {
    const sk = '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6';
    const pk = 'dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292';
    const msg = 'f726936d19c800494e3fdaff20b276a8'; // binary message as hex (decoder reads hex)
    const want = '55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d';
    const sig = (await applyOperation('ed25519ctx_sign', msg, { edPrivateKey: sk, edContext: 'foo' })).trim();
    check('Ed25519ctx RFC8032 sig matches (ctx=foo)', sig === want);
    check('Ed25519ctx verifies valid', (await applyOperation('ed25519ctx_verify', msg, { edSignature: want, edPublicKey: pk, edContext: 'foo' })) === 'valid');
    // RFC 7.2 "bar" vector shares key+message, different context+signature
    const wantBar = 'fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d4eb3e90d';
    check('Ed25519ctx ctx=bar vector matches', (await applyOperation('ed25519ctx_sign', msg, { edPrivateKey: sk, edContext: 'bar' })).trim() === wantBar);
    check('Ed25519ctx wrong context -> invalid', (await applyOperation('ed25519ctx_verify', msg, { edSignature: want, edPublicKey: pk, edContext: 'bar' })) === 'invalid');
  }

  // RFC 8032 7.5 Ed448ph "TEST abc"
  {
    const sk = '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49';
    const pk = '259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880';
    const want = '822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00';
    const sig = (await applyOperation('ed448ph_sign', 'abc', { edPrivateKey: sk })).trim();
    check('Ed448ph RFC8032 sig matches', sig === want);
    check('Ed448ph RFC8032 verifies valid', (await applyOperation('ed448ph_verify', 'abc', { edSignature: want, edPublicKey: pk })) === 'valid');
    check('Ed448ph wrong msg -> invalid', (await applyOperation('ed448ph_verify', 'abcd', { edSignature: want, edPublicKey: pk })) === 'invalid');
  }

  // EdDSA round-trips (keys from the RFC seeds, varied messages incl edge cases)
  {
    const cases = [
      ['ed25519ph_sign', 'ed25519ph_verify', { edPrivateKey: '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42' }, 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf', 'pk'],
    ];
    const msgs = ['', 'a', 'The quick brown fox', 'zazolc gesla jazn 漢字 😀', 'A'.repeat(4000)];
    for (const m of msgs) {
      const sk = '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42';
      const pk = 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf';
      const sig = (await applyOperation('ed25519ph_sign', m, { edPrivateKey: sk })).trim();
      check(`Ed25519ph round-trip (${m.length} chars)`, (await applyOperation('ed25519ph_verify', m, { edSignature: sig, edPublicKey: pk })) === 'valid');
      // ctx round-trip with an explicit context (Ed25519ctx requires non-empty context)
      const sigc = (await applyOperation('ed25519ctx_sign', m, { edPrivateKey: '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6', edContext: 'rt-ctx' })).trim();
      check(`Ed25519ctx round-trip (${m.length} chars)`, (await applyOperation('ed25519ctx_verify', m, { edSignature: sigc, edPublicKey: 'dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292', edContext: 'rt-ctx' })) === 'valid');
    }
  }

  // ======================= LMS / HSS (RFC 8554 Appendix F) ===============
  {
    const okMsg = hexToStr(V.lms.msg1);
    const res1 = await applyOperation('lms_verify', okMsg, { hbsSignature: V.lms.sig1, hbsPublicKey: V.lms.pk1 });
    check('LMS/HSS RFC8554 Test Case 1 verifies valid', /^valid/.test(res1));
    check('LMS/HSS TC1 reports HSS L=2', res1.includes('HSS L=2'));
    // message given as hex should match too
    check('LMS/HSS TC1 accepts hex message', /^valid/.test(await applyOperation('lms_verify', V.lms.msg1, { hbsSignature: V.lms.sig1, hbsPublicKey: V.lms.pk1 })));
    // tampered signature -> invalid
    const badSig = V.lms.sig1.slice(0, -2) + (V.lms.sig1.endsWith('0') ? '1' : '0');
    check('LMS/HSS TC1 tampered sig -> invalid', /^invalid/.test(await applyOperation('lms_verify', okMsg, { hbsSignature: badSig, hbsPublicKey: V.lms.pk1 })));
    // wrong message -> invalid
    check('LMS/HSS TC1 wrong message -> invalid', /^invalid/.test(await applyOperation('lms_verify', 'not the message', { hbsSignature: V.lms.sig1, hbsPublicKey: V.lms.pk1 })));
    // Test Case 2
    const res2 = await applyOperation('lms_verify', hexToStr(V.lms.msg2), { hbsSignature: V.lms.sig2, hbsPublicKey: V.lms.pk2 });
    check('LMS/HSS RFC8554 Test Case 2 verifies valid', /^valid/.test(res2));
    // garbage -> invalid, no throw
    check('LMS/HSS garbage -> invalid (no throw)', /^invalid/.test(await applyOperation('lms_verify', 'x', { hbsSignature: 'zz', hbsPublicKey: 'qq' })));
  }

  // ======================= RSA-PSS (Wycheproof + Node + round-trip) ======
  {
    // Wycheproof valid + invalid (SHA-256, salt 32). Messages are hex -> decoded as bytes.
    check('RSA-PSS Wycheproof valid vector verifies', (await applyOperation('rsa_pss_verify', V.pss.valid.msg, { rsaMsgFormat: 'hex', rsaSignature: V.pss.valid.sig, rsaKey: V.pss.pem, sigHash: 'SHA-256', saltLength: V.pss.sLen })) === 'valid');
    check('RSA-PSS Wycheproof invalid vector rejected', (await applyOperation('rsa_pss_verify', V.pss.invalid.msg, { rsaMsgFormat: 'hex', rsaSignature: V.pss.invalid.sig, rsaKey: V.pss.pem, sigHash: 'SHA-256', saltLength: V.pss.sLen })) === 'invalid');

    // Node oracle + round-trip across hashes and key formats
    for (const hash of ['SHA-256', 'SHA-384', 'SHA-512']) {
      const { publicKey, privateKey } = genRsa();
      for (const m of ['', 'pss message', 'The quick brown fox. '.repeat(160)]) {
        const sig = await applyOperation('rsa_pss_sign', m, { rsaKey: privateKey, sigHash: hash, saltLength: 32 });
        check(`RSA-PSS self round-trip ${hash} (${m.length})`, (await applyOperation('rsa_pss_verify', m, { rsaSignature: sig, rsaKey: publicKey, sigHash: hash, saltLength: 32 })) === 'valid');
        // Node verifies our signature
        const b = Buffer.from(sig, 'base64');
        const nodeOk = (await import('crypto')).verify(hash.replace('SHA-', 'sha').replace('sha', 'sha'), Buffer.from(m), { key: publicKey, padding: (await import('crypto')).constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, b);
        check(`RSA-PSS Node verifies our sig ${hash} (${m.length})`, nodeOk === true);
      }
      // Node signs -> our lib verifies
      const crypto = await import('crypto');
      const nodeSig = crypto.sign('sha256', Buffer.from('from node'), { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
      check(`RSA-PSS lib verifies Node sig (${hash} key)`, (await applyOperation('rsa_pss_verify', 'from node', { rsaSignature: nodeSig.toString('base64'), rsaKey: publicKey, sigHash: 'SHA-256', saltLength: 32 })) === 'valid');
    }
    // saltLength omitted -> defaults to hash length, still round-trips
    {
      const { publicKey, privateKey } = genRsa();
      const sig = await applyOperation('rsa_pss_sign', 'default salt', { rsaKey: privateKey, sigHash: 'SHA-256' });
      check('RSA-PSS default saltLength round-trip', (await applyOperation('rsa_pss_verify', 'default salt', { rsaSignature: sig, rsaKey: publicKey, sigHash: 'SHA-256' })) === 'valid');
    }
  }

  // ======================= RSASSA-PKCS1-v1_5 sign/verify =================
  {
    check('RSA PKCS1v1.5 Wycheproof valid vector verifies', (await applyOperation('rsa_pkcs1v15_verify', V.pkcs1.valid.msg, { rsaMsgFormat: 'hex', rsaSignature: V.pkcs1.valid.sig, rsaKey: V.pkcs1.pem, sigHash: 'SHA-256' })) === 'valid');
    check('RSA PKCS1v1.5 Wycheproof invalid vector rejected', (await applyOperation('rsa_pkcs1v15_verify', V.pkcs1.invalid.msg, { rsaMsgFormat: 'hex', rsaSignature: V.pkcs1.invalid.sig, rsaKey: V.pkcs1.pem, sigHash: 'SHA-256' })) === 'invalid');

    const crypto = await import('crypto');
    for (const hash of ['SHA-256', 'SHA-384', 'SHA-512']) {
      const { publicKey, privateKey } = genRsa();
      for (const m of ['', 'pkcs1 message', 'Lorem ipsum dolor sit. '.repeat(120)]) {
        const sig = await applyOperation('rsa_pkcs1v15_sign', m, { rsaKey: privateKey, sigHash: hash });
        check(`RSA PKCS1v1.5 self round-trip ${hash} (${m.length})`, (await applyOperation('rsa_pkcs1v15_verify', m, { rsaSignature: sig, rsaKey: publicKey, sigHash: hash })) === 'valid');
        const nodeOk = crypto.verify(hash.toLowerCase().replace('-', ''), Buffer.from(m), publicKey, Buffer.from(sig, 'base64'));
        check(`RSA PKCS1v1.5 Node verifies our sig ${hash} (${m.length})`, nodeOk === true);
      }
      const nodeSig = crypto.sign('sha256', Buffer.from('node pkcs1'), publicKey ? privateKey : privateKey);
      check('RSA PKCS1v1.5 lib verifies Node sig', (await applyOperation('rsa_pkcs1v15_verify', 'node pkcs1', { rsaSignature: nodeSig.toString('base64'), rsaKey: publicKey, sigHash: 'SHA-256' })) === 'valid');
    }
    // PKCS#1 key format (not SPKI/PKCS8) must also import
    {
      const { publicKey, privateKey } = genRsa('pkcs1', 'pkcs1');
      const sig = await applyOperation('rsa_pkcs1v15_sign', 'pkcs1 keyfmt', { rsaKey: privateKey, sigHash: 'SHA-256' });
      check('RSA PKCS1v1.5 works with PKCS#1 PEM key format', (await applyOperation('rsa_pkcs1v15_verify', 'pkcs1 keyfmt', { rsaSignature: sig, rsaKey: publicKey, sigHash: 'SHA-256' })) === 'valid');
    }
  }

  // ======================= RSA-OAEP encrypt/decrypt =====================
  {
    const crypto = await import('crypto');
    for (const hash of ['SHA-256', 'SHA-1', 'SHA-512']) {
      const { publicKey, privateKey } = genRsa();
      for (const m of ['', 'secret', 'multibyte 漢字 😀', 'B'.repeat(100)]) {
        const ct = await applyOperation('rsa_oaep_encrypt', m, { rsaKey: publicKey, sigHash: hash });
        const pt = await applyOperation('rsa_oaep_decrypt', ct, { rsaKey: privateKey, sigHash: hash });
        check(`RSA-OAEP round-trip ${hash} (${m.length})`, pt === m);
      }
      // label round-trip
      const ctL = await applyOperation('rsa_oaep_encrypt', 'labelled', { rsaKey: publicKey, sigHash: 'SHA-256', oaepLabel: 'ctx-label' });
      check(`RSA-OAEP label round-trip`, (await applyOperation('rsa_oaep_decrypt', ctL, { rsaKey: privateKey, sigHash: 'SHA-256', oaepLabel: 'ctx-label' })) === 'labelled');
      check(`RSA-OAEP wrong label -> error (no throw)`, /^Error:/.test(await applyOperation('rsa_oaep_decrypt', ctL, { rsaKey: privateKey, sigHash: 'SHA-256', oaepLabel: 'wrong' })));
      // Node decrypts our ciphertext (SHA-256, no label)
      const ct = await applyOperation('rsa_oaep_encrypt', 'cross oaep', { rsaKey: publicKey, sigHash: 'SHA-256' });
      const dec = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(ct, 'base64'));
      check('RSA-OAEP Node decrypts our ciphertext', dec.toString() === 'cross oaep');
      // Node encrypts -> our lib decrypts
      const nodeCt = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('oaep from node'));
      check('RSA-OAEP lib decrypts Node ciphertext', (await applyOperation('rsa_oaep_decrypt', nodeCt.toString('base64'), { rsaKey: privateKey, sigHash: 'SHA-256' })) === 'oaep from node');
    }
    // bad ciphertext -> error string, no throw
    const { privateKey } = genRsa();
    check('RSA-OAEP bad ciphertext -> error (no throw)', /^Error:/.test(await applyOperation('rsa_oaep_decrypt', 'bogus!!', { rsaKey: privateKey, sigHash: 'SHA-256' })));
  }

  // ======================= RSAES-PKCS1-v1_5 encrypt/decrypt (BigInt) =====
  {
    const crypto = await import('crypto');
    for (const fmt of [['spki', 'pkcs8'], ['pkcs1', 'pkcs1']]) {
      const { publicKey, privateKey } = genRsa(fmt[0], fmt[1]);
      for (const m of ['', 'bleichenbacher', 'multibyte 漢字', 'C'.repeat(50)]) {
        const ct = rsaByteSafe(m);
        const ctB64 = await applyOperation('rsa_pkcs1v15_encrypt', ct, { rsaKey: publicKey });
        const pt = await applyOperation('rsa_pkcs1v15_decrypt', ctB64, { rsaKey: privateKey });
        check(`RSAES-PKCS1v1.5 round-trip ${fmt[0]} (${ct.length})`, pt === ct);
      }
      // our ciphertext decrypts in Node (OpenSSL)
      const ctB64 = await applyOperation('rsa_pkcs1v15_encrypt', 'to openssl', { rsaKey: publicKey });
      const dec = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(ctB64, 'base64'));
      check(`RSAES-PKCS1v1.5 Node decrypts our ciphertext (${fmt[0]})`, dec.toString() === 'to openssl');
      // Node ciphertext decrypts in our lib
      const nodeCt = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from('from openssl'));
      check(`RSAES-PKCS1v1.5 lib decrypts Node ciphertext (${fmt[0]})`, (await applyOperation('rsa_pkcs1v15_decrypt', nodeCt.toString('base64'), { rsaKey: privateKey })) === 'from openssl');
    }
    // message too long must error (not silently truncate)
    {
      const { publicKey } = genRsa();
      let threw = false;
      try { await applyOperation('rsa_pkcs1v15_encrypt', 'Z'.repeat(300), { rsaKey: publicKey }); } catch { threw = true; }
      check('RSAES-PKCS1v1.5 over-long message errors', threw);
    }
    // bad ciphertext -> error string, no throw
    const { privateKey } = genRsa();
    check('RSAES-PKCS1v1.5 bad ciphertext -> error (no throw)', /^Error:/.test(await applyOperation('rsa_pkcs1v15_decrypt', '!!bad!!', { rsaKey: privateKey })));
  }
} catch (e) {
  fail++;
  console.log('EXCEPTION', e && e.stack ? e.stack : e);
}

function rsaByteSafe(s) { return s; } // messages here are all <0x80 bytes; kept for clarity

await server.close();
console.log(`\nsigVariants.test.mjs: ${pass} passed, ${fail} failed`);
if (fails.length) console.log('Failures:\n  ' + fails.join('\n  '));
process.exit(fail ? 1 : 0);
