// Correctness tests for the post-quantum / traditional HYBRID KEM ops
// (RFC 10024), the TLS group parser and the CNSA 2.0 checker.
//
// Runs every owned op through applyOperation exactly as the UI would (named
// params, and with params omitted to exercise defaults). Ground truth:
//   - the exact RFC 10024 wire layout (sections 4.1-4.3): component byte
//     lengths and concatenation order, asserted by slicing the produced bytes
//     at the RFC offsets and recomputing each half independently;
//   - @noble ML-KEM (FIPS 203 / ACVP-tested) for the KEM half;
//   - RFC 7748 sec 6.1 vector for the X25519 half;
//   - full keygen -> encapsulate -> decapsulate shared-secret equality;
//   - IND-CCA behaviour (a corrupted ciphertext yields a different secret).
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

// Reference primitives
const mlkemMod = await server.ssrLoadModule('@noble/post-quantum/ml-kem.js');
const edMod = await server.ssrLoadModule('@noble/curves/ed25519.js');
const nistMod = await server.ssrLoadModule('@noble/curves/nist.js');
const { ml_kem768, ml_kem1024 } = mlkemMod;
const { x25519 } = edMod;
const { p256, p384 } = nistMod;

let pass = 0, fail = 0;
const fails = [];
function check(name, cond, detail = '') {
  if (cond) { pass++; }
  else { fail++; fails.push(`${name}${detail ? ': ' + detail : ''}`); console.log(`FAIL  ${name}${detail ? ' - ' + detail : ''}`); }
}
async function expectThrow(name, fn, mustInclude) {
  try { await fn(); check(name, false, 'did not throw'); }
  catch (e) { check(name, !mustInclude || String(e.message).includes(mustInclude), `threw "${e.message}"`); }
}

const hexToBytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const bytesToHex = (b) => Buffer.from(b).toString('hex');
const line = (out, label) => {
  const m = String(out).match(new RegExp(label + ':\\s*([0-9a-f]+)'));
  return m ? m[1] : '';
};

// Per-suite RFC 10024 layout facts.
const SUITES = {
  X25519MLKEM768: {
    kem: ml_kem768, ekLen: 1184, dkLen: 2400, ctLen: 1088, kemSsLen: 32,
    ec: 'x25519', ecPubLen: 32, ecSkLen: 32, ecSsLen: 32,
    pqFirst: true, clientShare: 1216, serverShare: 1120, secret: 64, codepoint: '0x11EC'
  },
  SecP256r1MLKEM768: {
    kem: ml_kem768, ekLen: 1184, dkLen: 2400, ctLen: 1088, kemSsLen: 32,
    ec: 'p256', ecPubLen: 65, ecSkLen: 32, ecSsLen: 32,
    pqFirst: false, clientShare: 1249, serverShare: 1153, secret: 64, codepoint: '0x11EB'
  },
  SecP384r1MLKEM1024: {
    kem: ml_kem1024, ekLen: 1568, dkLen: 3168, ctLen: 1568, kemSsLen: 32,
    ec: 'p384', ecPubLen: 97, ecSkLen: 48, ecSsLen: 48,
    pqFirst: false, clientShare: 1665, serverShare: 1665, secret: 80, codepoint: '0x11ED'
  }
};

// Independent ECDH shared-secret recompute (recipient sk, ephemeral pub).
function ecdhRecompute(ec, sk, peerPub) {
  if (ec === 'x25519') return x25519.getSharedSecret(sk, peerPub);
  if (ec === 'p256') return p256.getSharedSecret(sk, peerPub, false).subarray(1, 33);
  if (ec === 'p384') return p384.getSharedSecret(sk, peerPub, false).subarray(1, 49);
  throw new Error('unknown ec');
}

try {
  // ---- RFC 7748 sec 6.1 X25519 sanity (the ECDH primitive our hybrid uses) ----
  {
    const aPriv = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bPub = hexToBytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const K = x25519.getSharedSecret(aPriv, bPub);
    check('RFC 7748 X25519 vector', bytesToHex(K) === '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
  }

  // ---- per-suite full round-trip + exact wire layout dissection ----
  for (const [name, s] of Object.entries(SUITES)) {
    const kg = await applyOperation('hybrid_kem_keygen', '', { hybridSuite: name });
    check(`${name} keygen advertises codepoint`, String(kg).includes(s.codepoint));
    const pubHex = line(kg, 'PublicKey');
    const secHex = line(kg, 'SecretKey');
    const pub = hexToBytes(pubHex);
    const sec = hexToBytes(secHex);
    check(`${name} public key is ${s.clientShare}B (client share)`, pub.length === s.clientShare, `${pub.length}`);
    check(`${name} secret key is ${s.kem.lengths.secretKey + s.ecSkLen}B`, sec.length === s.dkLen + s.ecSkLen, `${sec.length}`);

    // Split the public key and secret key per the suite ordering.
    let ekFromPub, ecPubFromPub, dkFromSec, ecSkFromSec;
    if (s.pqFirst) {
      ekFromPub = pub.subarray(0, s.ekLen); ecPubFromPub = pub.subarray(s.ekLen);
      dkFromSec = sec.subarray(0, s.dkLen); ecSkFromSec = sec.subarray(s.dkLen);
    } else {
      ecPubFromPub = pub.subarray(0, s.ecPubLen); ekFromPub = pub.subarray(s.ecPubLen);
      ecSkFromSec = sec.subarray(0, s.ecSkLen); dkFromSec = sec.subarray(s.ecSkLen);
    }
    check(`${name} embedded ML-KEM ek length`, ekFromPub.length === s.ekLen);
    check(`${name} embedded ECDH pub length`, ecPubFromPub.length === s.ecPubLen);
    if (s.ec !== 'x25519') {
      check(`${name} ECDH pub is uncompressed (0x04 prefix)`, ecPubFromPub[0] === 0x04);
    }

    const enc = await applyOperation('hybrid_kem_encapsulate', pubHex, { hybridSuite: name });
    const ctHex = line(enc, 'CipherText');
    const ssEncHex = line(enc, 'SharedSecret');
    const ct = hexToBytes(ctHex);
    const ssEnc = hexToBytes(ssEncHex);
    check(`${name} ciphertext is ${s.serverShare}B (server share)`, ct.length === s.serverShare, `${ct.length}`);
    check(`${name} shared secret is ${s.secret}B`, ssEnc.length === s.secret, `${ssEnc.length}`);

    // Dissect the server share and shared secret per the RFC ordering.
    let kemCt, ephEcPub, kemSsPortion, ecSsPortion;
    if (s.pqFirst) {
      kemCt = ct.subarray(0, s.ctLen); ephEcPub = ct.subarray(s.ctLen);
      kemSsPortion = ssEnc.subarray(0, s.kemSsLen); ecSsPortion = ssEnc.subarray(s.kemSsLen);
    } else {
      ephEcPub = ct.subarray(0, s.ecPubLen); kemCt = ct.subarray(s.ecPubLen);
      ecSsPortion = ssEnc.subarray(0, s.ecSsLen); kemSsPortion = ssEnc.subarray(s.ecSsLen);
    }
    check(`${name} embedded ML-KEM ct length`, kemCt.length === s.ctLen);
    check(`${name} embedded ephemeral ECDH pub length`, ephEcPub.length === s.ecPubLen);

    // Independent ML-KEM half: decapsulate the embedded ct with the embedded dk.
    const kemSsIndep = s.kem.decapsulate(kemCt, dkFromSec);
    check(`${name} ML-KEM half matches independent decapsulate`, bytesToHex(kemSsIndep) === bytesToHex(kemSsPortion));

    // Independent ECDH half: recompute with recipient sk and ephemeral pub.
    const ecSsIndep = ecdhRecompute(s.ec, ecSkFromSec, ephEcPub);
    check(`${name} ECDH half matches independent recompute`, bytesToHex(ecSsIndep) === bytesToHex(ecSsPortion));

    // Full op round-trip: decapsulate reproduces the encapsulated shared secret.
    const ssDec = (await applyOperation('hybrid_kem_decapsulate', ctHex, { pqSecretKey: secHex, hybridSuite: name })).trim();
    check(`${name} keygen/encaps/decaps round-trip`, ssDec === ssEncHex, `${ssDec.slice(0, 16)} vs ${ssEncHex.slice(0, 16)}`);

    // IND-CCA: corrupting a ML-KEM ciphertext byte yields a DIFFERENT secret
    // (implicit rejection), never a crash, and never the original secret.
    const ctBad = ct.slice();
    const flipIdx = s.pqFirst ? 0 : s.ecPubLen; // first byte of the ML-KEM ct
    ctBad[flipIdx] ^= 0xff;
    const ssBad = (await applyOperation('hybrid_kem_decapsulate', bytesToHex(ctBad), { pqSecretKey: secHex, hybridSuite: name })).trim();
    check(`${name} corrupted ciphertext -> different secret (IND-CCA)`, ssBad !== ssEncHex && ssBad.length === s.secret * 2);
  }

  // ---- default suite (params omitted) must be X25519MLKEM768 ----
  {
    const kg = await applyOperation('hybrid_kem_keygen', '', {});
    check('default keygen = X25519MLKEM768', String(kg).includes('X25519MLKEM768') && hexToBytes(line(kg, 'PublicKey')).length === 1216);
    const pub = line(kg, 'PublicKey'), sec = line(kg, 'SecretKey');
    const enc = await applyOperation('hybrid_kem_encapsulate', pub, {});
    const ct = line(enc, 'CipherText'), ss = line(enc, 'SharedSecret');
    const dec = (await applyOperation('hybrid_kem_decapsulate', ct, { pqSecretKey: sec })).trim();
    check('default round-trip (all params omitted)', dec === ss && hexToBytes(ss).length === 64);
  }

  // ---- cross-suite isolation: a public key from one suite rejected by another ----
  {
    const kg = await applyOperation('hybrid_kem_keygen', '', { hybridSuite: 'X25519MLKEM768' });
    const pub = line(kg, 'PublicKey');
    await expectThrow('wrong-suite public key rejected', () =>
      applyOperation('hybrid_kem_encapsulate', pub, { hybridSuite: 'SecP384r1MLKEM1024' }), 'must be');
  }

  // ---- error handling: bad lengths throw clear errors ----
  await expectThrow('encapsulate short pubkey throws', () =>
    applyOperation('hybrid_kem_encapsulate', 'deadbeef', { hybridSuite: 'X25519MLKEM768' }), 'must be');
  await expectThrow('decapsulate short ciphertext throws', () =>
    applyOperation('hybrid_kem_decapsulate', 'deadbeef', { pqSecretKey: 'ab'.repeat(2432), hybridSuite: 'X25519MLKEM768' }), 'ciphertext');

  // ---- tls_group_parse ----
  {
    // supported_groups list, length-prefixed (0006 = 6 bytes = 3 groups)
    const sgClassical = await applyOperation('tls_group_parse', '0006 001d 0017 0018', {});
    check('tls parse: classical supported_groups labels x25519', sgClassical.includes('x25519') && sgClassical.includes('secp256r1'));
    check('tls parse: classical-only verdict', sgClassical.includes('classical only (no PQ hybrid offered)'));

    // raw list with all PQ hybrid codepoints
    const sgPq = await applyOperation('tls_group_parse', '11eb11ec11ed6399', {});
    check('tls parse: labels X25519MLKEM768', sgPq.includes('X25519MLKEM768'));
    check('tls parse: labels SecP256r1MLKEM768', sgPq.includes('SecP256r1MLKEM768'));
    check('tls parse: labels SecP384r1MLKEM1024', sgPq.includes('SecP384r1MLKEM1024'));
    check('tls parse: labels legacy 0x6399 draft', sgPq.includes('0x6399') && sgPq.toLowerCase().includes('kyber768draft00'));
    check('tls parse: PQ hybrid present verdict', sgPq.includes('PQ hybrid present'));

    // key_share: one X25519MLKEM768 entry (group 11ec, len 0x04c0 = 1216, body
    // all-zero). client_shares vector length = 2+2+1216 = 1220 = 0x04c4.
    const keLen = 1216;
    const ks = '04c4' + '11ec' + '04c0' + '00'.repeat(keLen);
    const ksOut = await applyOperation('tls_group_parse', ks, {});
    check('tls parse: recognises key_share mode', ksOut.includes('key_share'));
    check('tls parse: key_share labels group + size', ksOut.includes('X25519MLKEM768') && ksOut.includes('1216 bytes'));

    // GREASE value
    const grease = await applyOperation('tls_group_parse', '0002 0a0a', {});
    check('tls parse: GREASE labelled', grease.includes('GREASE'));

    // never throws on garbage / empty / odd
    check('tls parse: empty input handled', typeof (await applyOperation('tls_group_parse', '', {})) === 'string');
    check('tls parse: odd-nibble input handled', typeof (await applyOperation('tls_group_parse', 'abc', {})) === 'string');
    check('tls parse: non-hex input handled', typeof (await applyOperation('tls_group_parse', 'hello world', {})) === 'string');
  }

  // ---- cnsa_check ----
  {
    const out = await applyOperation('cnsa_check',
      'ML-KEM-1024, ML-DSA-87, AES-256, SHA-384, SHA-512, LMS, XMSS, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, RSA-2048, P-256, P-384, SHA-256, ML-KEM-768, ECDSA, Ed25519', {});
    const compliant = (label) => new RegExp('\\[COMPLIANT\\][^\\n]*' + label).test(out);
    const notCompliant = (label) => new RegExp('\\[NOT COMPLIANT\\][^\\n]*' + label).test(out);
    check('cnsa: ML-KEM-1024 compliant', compliant('ML-KEM-1024'));
    check('cnsa: ML-DSA-87 compliant', compliant('ML-DSA-87'));
    check('cnsa: AES-256 compliant', compliant('AES-256'));
    check('cnsa: SHA-384 compliant', compliant('SHA-384'));
    check('cnsa: LMS compliant', compliant('LMS'));
    check('cnsa: XMSS compliant', compliant('XMSS'));
    check('cnsa: X25519MLKEM768 NOT compliant', notCompliant('X25519MLKEM768'));
    check('cnsa: SecP256r1MLKEM768 NOT compliant', notCompliant('SecP256r1MLKEM768'));
    check('cnsa: SecP384r1MLKEM1024 NOT compliant (not pure)', notCompliant('SecP384r1MLKEM1024'));
    check('cnsa: RSA NOT compliant', notCompliant('RSA-2048'));
    check('cnsa: P-256 NOT compliant', notCompliant('P-256'));
    check('cnsa: P-384 NOT compliant', notCompliant('P-384'));
    check('cnsa: SHA-256 NOT compliant', notCompliant('SHA-256'));
    check('cnsa: ML-KEM-768 NOT compliant', notCompliant('ML-KEM-768'));
    // RESEARCH 6.1: sources conflict on CNSA 2.0 transition dates, so none must
    // be hard-coded. (Check the suite's own text, not echoed tokens like RSA-2048.)
    check('cnsa: no transition years hard-coded', !/\b20(2[5-9]|3[0-9])\b/.test(out.replace(/\[(NOT COMPLIANT|COMPLIANT|UNRECOGNIZED)\][^\n]*->/g, '->')));
    check('cnsa: empty input handled', typeof (await applyOperation('cnsa_check', '', {})) === 'string');
  }

} catch (e) {
  fail++;
  fails.push('EXCEPTION: ' + (e.stack || e.message));
  console.log('EXCEPTION', e);
}

console.log(`\n${'='.repeat(50)}`);
console.log(`PQ-hybrid tests: ${pass} passed, ${fail} failed`);
if (fails.length) { console.log('Failures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail > 0 ? 1 : 0);
