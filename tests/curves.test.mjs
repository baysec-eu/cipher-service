// Correctness tests for modern elliptic-curve signatures + key agreement and
// classic finite-field Diffie-Hellman (category ecc_modern).
//
// Runs every op through applyOperation exactly as the UI would (named params,
// and with params omitted to exercise defaults). Ground truth:
//   - Ed25519 RFC 8032 Section 7.1 Test 1 known-answer vector.
//   - Node crypto built-in MODP groups (modp14/15/16) to prove the embedded
//     RFC 3526 primes are byte-for-byte correct (independent of @noble).
//   - Two-party shared-secret agreement for X25519/X448/DH.

import { createServer } from 'vite';
import { webcrypto, getDiffieHellman } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function check(name, cond) {
  if (cond) { pass++; }
  else { fail++; fails.push(name); console.log(`FAIL  ${name}`); }
}
function line(out, label) {
  const m = String(out).match(new RegExp(label + ':\\s*([0-9a-fA-F]+)'));
  return m ? m[1] : null;
}

const MSGS = [
  { label: 'ascii', msg: 'The quick brown fox jumps over the lazy dog' },
  { label: 'empty', msg: '' },
  { label: 'unicode', msg: 'zazolc gesla jazn - 漢字 - 😀 emoji' },
  { label: 'long', msg: 'A'.repeat(5000) }
];

try {
  // ======================= RFC 8032 known-answer =========================
  // Ed25519 RFC 8032 7.1 Test 1: 32-byte seed, empty message, 64-byte sig.
  const RFC_SK = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
  const RFC_PK = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
  const RFC_SIG = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

  // The public key the lib derives from the RFC seed must equal the RFC pubkey.
  const kgRfc = await applyOperation('ed25519_keygen', RFC_SK, {});
  check('RFC8032 seed -> RFC public key', line(kgRfc, 'PublicKey') === RFC_PK);
  check('RFC8032 keygen echoes seed as private', line(kgRfc, 'PrivateKey') === RFC_SK);

  // Signing the empty message with the RFC seed must reproduce the RFC sig.
  const sigRfc = (await applyOperation('ed25519_sign', '', { ed25519PrivateKey: RFC_SK })).trim();
  check('RFC8032 signature matches known-answer vector', sigRfc === RFC_SIG);

  // And the known vector verifies against the known public key.
  const vRfc = await applyOperation('ed25519_verify', '', { ecSignature: RFC_SIG, ed25519PublicKey: RFC_PK });
  check('RFC8032 known vector verifies valid', vRfc === 'valid');

  // ======================= EdDSA sign/verify suite =======================
  async function testEdDSA(keygenId, signId, verifyId, label) {
    const kg = await applyOperation(keygenId, '', {});
    const priv = line(kg, 'PrivateKey');
    const pub = line(kg, 'PublicKey');
    check(`${label} keygen produced keys`, !!priv && !!pub);

    for (const { label: ml, msg } of MSGS) {
      const sig = (await applyOperation(signId, msg, { ed25519PrivateKey: priv })).trim();
      check(`${label} ${ml} sign produced hex`, /^[0-9a-f]+$/.test(sig));

      const ok = await applyOperation(verifyId, msg, { ecSignature: sig, ed25519PublicKey: pub });
      check(`${label} ${ml} verify valid (round trip)`, ok === 'valid');

      // tampered message -> invalid
      const badM = await applyOperation(verifyId, msg + 'x', { ecSignature: sig, ed25519PublicKey: pub });
      check(`${label} ${ml} tampered message -> invalid`, badM === 'invalid');

      // tampered signature -> invalid
      const tsig = sig.slice(0, -2) + (sig.slice(-2) === 'ff' ? '00' : 'ff');
      const badS = await applyOperation(verifyId, msg, { ecSignature: tsig, ed25519PublicKey: pub });
      check(`${label} ${ml} tampered signature -> invalid`, badS === 'invalid');
    }

    // wrong public key (a fresh independent key) -> invalid
    const kg2 = await applyOperation(keygenId, '', {});
    const pub2 = line(kg2, 'PublicKey');
    const sig0 = (await applyOperation(signId, 'bind test', { ed25519PrivateKey: priv })).trim();
    const wrongPub = await applyOperation(verifyId, 'bind test', { ecSignature: sig0, ed25519PublicKey: pub2 });
    check(`${label} wrong public key -> invalid`, wrongPub === 'invalid');

    // garbage inputs never throw
    const g1 = await applyOperation(verifyId, 'x', { ecSignature: 'zzzz', ed25519PublicKey: pub });
    const g2 = await applyOperation(verifyId, 'x', { ecSignature: sig0, ed25519PublicKey: '' });
    check(`${label} garbage inputs -> invalid (no throw)`, g1 === 'invalid' && g2 === 'invalid');
  }

  await testEdDSA('ed25519_keygen', 'ed25519_sign', 'ed25519_verify', 'Ed25519');
  await testEdDSA('ed448_keygen', 'ed448_sign', 'ed448_verify', 'Ed448');

  // ======================= ECDH two-party agreement ======================
  async function testECDH(keygenId, deriveId, label) {
    const a = await applyOperation(keygenId, '', {});
    const b = await applyOperation(keygenId, '', {});
    const aPriv = line(a, 'PrivateKey'), aPub = line(a, 'PublicKey');
    const bPriv = line(b, 'PrivateKey'), bPub = line(b, 'PublicKey');
    check(`${label} keygen produced two keypairs`, !!aPriv && !!aPub && !!bPriv && !!bPub);

    const ssA = (await applyOperation(deriveId, aPriv, { peerPublicKey: bPub })).trim();
    const ssB = (await applyOperation(deriveId, bPriv, { peerPublicKey: aPub })).trim();
    check(`${label} shared secrets EQUAL`, !!ssA && ssA === ssB);

    // a third party must not derive the same secret
    const c = await applyOperation(keygenId, '', {});
    const ssC = (await applyOperation(deriveId, line(c, 'PrivateKey'), { peerPublicKey: aPub })).trim();
    check(`${label} third-party secret differs`, ssC !== ssA);
  }

  await testECDH('x25519_keygen', 'x25519_derive', 'X25519');
  await testECDH('x448_keygen', 'x448_derive', 'X448');

  // ======================= classic DH, all groups ========================
  // First prove the embedded RFC 3526 primes match Node's built-in MODP groups.
  const NODE_MODP = { '2048': 'modp14', '3072': 'modp15', '4096': 'modp16' };
  for (const [bits, modpName] of Object.entries(NODE_MODP)) {
    const gen = await applyOperation('dh_generate', '', { dhGroup: bits });
    const p = line(gen, 'P');
    const g = line(gen, 'G');
    const nodeP = getDiffieHellman(modpName).getPrime('hex').replace(/^0+/, '').toLowerCase();
    const libP = p.replace(/^0+/, '').toLowerCase();
    check(`DH-${bits} prime matches Node ${modpName}`, libP === nodeP);
    check(`DH-${bits} generator is 2`, BigInt('0x' + g) === 2n);

    // two-party agreement for this group
    const a = await applyOperation('dh_generate', '', { dhGroup: bits });
    const b = await applyOperation('dh_generate', '', { dhGroup: bits });
    const aPriv = line(a, 'PrivateKey'), aPub = line(a, 'PublicKey');
    const bPriv = line(b, 'PrivateKey'), bPub = line(b, 'PublicKey');
    const ssA = (await applyOperation('dh_derive', aPriv, { peerPublicKey: bPub, dhP: p, dhG: g })).trim();
    const ssB = (await applyOperation('dh_derive', bPriv, { peerPublicKey: aPub, dhP: p, dhG: g })).trim();
    check(`DH-${bits} two-party shared secrets EQUAL`, !!ssA && ssA === ssB);
  }

  // cross-check DH derive against an independent Node computation (modp14).
  {
    const gen = await applyOperation('dh_generate', '', { dhGroup: '2048' });
    const p = line(gen, 'P'), g = line(gen, 'G');
    const aPriv = line(gen, 'PrivateKey'), aPub = line(gen, 'PublicKey');
    // Node side: build a peer on the same group, derive both ways.
    const nodeDH = getDiffieHellman('modp14');
    nodeDH.generateKeys();
    const nodePubHex = nodeDH.getPublicKey('hex');
    // our secret from our priv + node pub
    const ssOurs = (await applyOperation('dh_derive', aPriv, { peerPublicKey: nodePubHex, dhP: p, dhG: g })).trim();
    // node secret from node priv + our pub
    const ssNode = nodeDH.computeSecret(Buffer.from(aPub, 'hex')).toString('hex').replace(/^0+/, '').toLowerCase();
    check('DH-2048 agrees with independent Node DH', ssOurs.replace(/^0+/, '').toLowerCase() === ssNode);
  }

  // ======================= defaults (params omitted) =====================
  const genDefault = await applyOperation('dh_generate', '', {});
  check('dh_generate default group is 2048', /group 2048-bit/.test(genDefault));
  // ed/x keygen with no params still work
  const edDef = await applyOperation('ed25519_keygen', '');
  check('ed25519_keygen works with no params', !!line(edDef, 'PublicKey'));
  const xDef = await applyOperation('x25519_keygen', '');
  check('x25519_keygen works with no params', !!line(xDef, 'PublicKey'));

} catch (e) {
  fail++;
  fails.push('EXCEPTION: ' + (e.stack || e.message));
  console.log('EXCEPTION', e);
}

console.log(`\n${'='.repeat(50)}`);
console.log(`Curves tests: ${pass} passed, ${fail} failed`);
if (fails.length) { console.log('Failures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail > 0 ? 1 : 0);
