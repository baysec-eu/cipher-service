// Correctness tests for post-quantum crypto operations.
// Runs ops through applyOperation exactly as the UI would (named params),
// with defaults exercised too. Verifies KEM shared-secret agreement and
// signature verify/tamper behaviour for ML-KEM, ML-DSA, SLH-DSA and Falcon.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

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
  const m = String(out).match(new RegExp(label + ':\\s*([0-9a-f]+)'));
  return m ? m[1] : null;
}

const MSG = 'The quick brown fox - zażółć gęślą jaźń 0123';

// ---------------- ML-KEM ----------------
async function testKem(levelParam, label) {
  const kg = await applyOperation('mlkem_keygen', '', levelParam ? { mlkemLevel: levelParam } : {});
  const pub = line(kg, 'PublicKey');
  const sec = line(kg, 'SecretKey');
  check(`${label} keygen produced keys`, !!pub && !!sec);

  const enc = await applyOperation('mlkem_encapsulate', pub, levelParam ? { mlkemLevel: levelParam } : {});
  const ct = line(enc, 'CipherText');
  const ssA = line(enc, 'SharedSecret');
  check(`${label} encapsulate produced ct+ss`, !!ct && !!ssA);

  const ssB = await applyOperation('mlkem_decapsulate', ct, { pqSecretKey: sec, ...(levelParam ? { mlkemLevel: levelParam } : {}) });
  check(`${label} shared secrets agree`, ssA === ssB.trim());

  // Tampered ciphertext must NOT reproduce the same shared secret (implicit rejection).
  const badCt = ct.slice(0, -2) + (ct.slice(-2) === 'ff' ? '00' : 'ff');
  const ssBad = (await applyOperation('mlkem_decapsulate', badCt, { pqSecretKey: sec, ...(levelParam ? { mlkemLevel: levelParam } : {}) })).trim();
  check(`${label} tampered ct -> different secret`, ssBad !== ssA);
}

// ---------------- signature schemes ----------------
async function testSig(keygenId, signId, verifyId, paramKey, paramVal, label) {
  const p = paramVal !== undefined ? { [paramKey]: paramVal } : {};
  const kg = await applyOperation(keygenId, '', p);
  const pub = line(kg, 'PublicKey');
  const sec = line(kg, 'SecretKey');
  check(`${label} keygen produced keys`, !!pub && !!sec);

  const sig = (await applyOperation(signId, MSG, { pqSecretKey: sec, ...p })).trim();
  check(`${label} sign produced hex sig`, /^[0-9a-f]+$/.test(sig));

  const ok = await applyOperation(verifyId, MSG, { pqSignature: sig, pqPublicKey: pub, ...p });
  check(`${label} verify valid`, ok === 'valid');

  const badMsg = await applyOperation(verifyId, MSG + 'x', { pqSignature: sig, pqPublicKey: pub, ...p });
  check(`${label} tampered message -> invalid`, badMsg === 'invalid');

  const tamperedSig = sig.slice(0, -2) + (sig.slice(-2) === 'ff' ? '00' : 'ff');
  const badSig = await applyOperation(verifyId, MSG, { pqSignature: tamperedSig, pqPublicKey: pub, ...p });
  check(`${label} tampered signature -> invalid`, badSig === 'invalid');

  // empty / unicode message round trip
  const emptySig = (await applyOperation(signId, '', { pqSecretKey: sec, ...p })).trim();
  const emptyOk = await applyOperation(verifyId, '', { pqSignature: emptySig, pqPublicKey: pub, ...p });
  check(`${label} empty message round trip`, emptyOk === 'valid');
}

try {
  // ML-KEM all levels + default (omitted param -> 768)
  await testKem('512', 'ML-KEM-512');
  await testKem('768', 'ML-KEM-768');
  await testKem('1024', 'ML-KEM-1024');
  await testKem(undefined, 'ML-KEM-default');

  // ML-DSA all levels + default
  await testSig('mldsa_keygen', 'mldsa_sign', 'mldsa_verify', 'mldsaLevel', '44', 'ML-DSA-44');
  await testSig('mldsa_keygen', 'mldsa_sign', 'mldsa_verify', 'mldsaLevel', '65', 'ML-DSA-65');
  await testSig('mldsa_keygen', 'mldsa_sign', 'mldsa_verify', 'mldsaLevel', '87', 'ML-DSA-87');
  await testSig('mldsa_keygen', 'mldsa_sign', 'mldsa_verify', 'mldsaLevel', undefined, 'ML-DSA-default');

  // SLH-DSA: default (sha2-128f) + one shake variant (fast ones only to keep runtime sane)
  await testSig('slhdsa_keygen', 'slhdsa_sign', 'slhdsa_verify', 'slhVariant', undefined, 'SLH-DSA-default');
  await testSig('slhdsa_keygen', 'slhdsa_sign', 'slhdsa_verify', 'slhVariant', 'shake-128f', 'SLH-DSA-shake-128f');

  // Falcon
  await testSig('falcon_keygen', 'falcon_sign', 'falcon_verify', 'falconVariant', '512', 'Falcon-512');
  await testSig('falcon_keygen', 'falcon_sign', 'falcon_verify', 'falconVariant', undefined, 'Falcon-default');

  // Cross-scheme: ML-DSA sig must not verify under wrong level
  const kg = await applyOperation('mldsa_keygen', '', { mldsaLevel: '65' });
  const pub = line(kg, 'PublicKey');
  const sec = line(kg, 'SecretKey');
  const sig = (await applyOperation('mldsa_sign', MSG, { pqSecretKey: sec, mldsaLevel: '65' })).trim();
  const wrong = await applyOperation('mldsa_verify', MSG, { pqSignature: sig, pqPublicKey: pub, mldsaLevel: '87' });
  check('ML-DSA wrong level -> invalid (no crash)', wrong === 'invalid');
} catch (e) {
  fail++;
  fails.push('EXCEPTION: ' + (e.stack || e.message));
  console.log('EXCEPTION', e);
}

console.log(`\n${'='.repeat(50)}`);
console.log(`PQ tests: ${pass} passed, ${fail} failed`);
if (fails.length) { console.log('Failures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail > 0 ? 1 : 0);
