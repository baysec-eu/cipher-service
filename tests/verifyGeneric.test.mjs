// Generic Verify Signature (verify_signature) against OpenSSL-made signatures
// on a binary file; legacy PSS/SHA-256/32 behaviour kept.
// Run from the cipher-service root:  node tests/verifyGeneric.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import * as nc from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.btoa ||= (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob ||= (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const { applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const { makeBytesValue } = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');

let pass = 0, fail = 0;
const check = (c, n, extra) => { if (c) pass++; else { fail++; console.log('FAIL  ' + n + (extra !== undefined ? '  -> ' + String(extra).slice(0, 200) : '')); } };
const run = async (id, input, params) => { try { return await applyOperation(id, input, params); } catch (e) { return 'THROW ' + e.message; } };

let haveOpenssl = true;
try { execFileSync('openssl', ['version']); } catch { haveOpenssl = false; }
const dir = mkdtempSync(join(tmpdir(), 'vsig-'));
const P = (f) => join(dir, f);
const msg = Buffer.concat([nc.randomBytes(2000), Buffer.from([0x80, 0xff, 0xe9, 0x00, 0x63])]);
writeFileSync(P('msg.bin'), msg);
const latin1 = msg.toString('latin1');
const dataUrl = 'data:application/octet-stream;base64,' + msg.toString('base64');

const sigs = {};
const keys = {};
if (haveOpenssl) {
  const o = (...a) => execFileSync('openssl', a, { stdio: ['ignore', 'pipe', 'pipe'] });
  o('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', P('rsa.pem'));
  o('pkey', '-in', P('rsa.pem'), '-pubout', '-out', P('rsa.pub'));
  o('dgst', '-sha256', '-sign', P('rsa.pem'), '-out', P('v15.sig'), P('msg.bin'));
  o('dgst', '-sha256', '-sign', P('rsa.pem'), '-sigopt', 'rsa_padding_mode:pss', '-out', P('pss.sig'), P('msg.bin'));
  o('dgst', '-sha256', '-sign', P('rsa.pem'), '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:32', '-out', P('pss32.sig'), P('msg.bin'));
  o('dgst', '-sha256', '-sign', P('rsa.pem'), '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:max', '-out', P('pssmax.sig'), P('msg.bin'));
  o('dgst', '-sha384', '-sign', P('rsa.pem'), '-out', P('v15_384.sig'), P('msg.bin'));
  o('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', P('ec.pem'));
  o('ec', '-in', P('ec.pem'), '-pubout', '-out', P('ec.pub'));
  o('dgst', '-sha256', '-sign', P('ec.pem'), '-out', P('ec.sig'), P('msg.bin'));
  o('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', P('ec384.pem'));
  o('ec', '-in', P('ec384.pem'), '-pubout', '-out', P('ec384.pub'));
  o('dgst', '-sha384', '-sign', P('ec384.pem'), '-out', P('ec384.sig'), P('msg.bin'));
  o('genpkey', '-algorithm', 'ed25519', '-out', P('ed.pem'));
  o('pkey', '-in', P('ed.pem'), '-pubout', '-out', P('ed.pub'));
  o('pkeyutl', '-sign', '-inkey', P('ed.pem'), '-rawin', '-in', P('msg.bin'), '-out', P('ed.sig'));
  o('genpkey', '-algorithm', 'ed448', '-out', P('ed448.pem'));
  o('pkey', '-in', P('ed448.pem'), '-pubout', '-out', P('ed448.pub'));
  o('pkeyutl', '-sign', '-inkey', P('ed448.pem'), '-rawin', '-in', P('msg.bin'), '-out', P('ed448.sig'));
  for (const f of ['rsa', 'ec', 'ec384', 'ed', 'ed448']) keys[f] = readFileSync(P(f + '.pub'), 'utf8');
  for (const f of ['v15', 'pss', 'pss32', 'pssmax', 'v15_384', 'ec', 'ec384', 'ed', 'ed448']) sigs[f] = readFileSync(P(f + '.sig'));
} else console.log('openssl not found: OpenSSL cases skipped');

if (haveOpenssl) {
  const V = (sig, key, extra = {}, input = dataUrl) => run('verify_signature', input, { signature: sig.toString('base64'), publicKey: key, ...extra });
  check(await V(sigs.v15, keys.rsa) === true, 'RSA PKCS#1 v1.5 SHA-256 (openssl dgst -sign), auto');
  check(await V(sigs.pss, keys.rsa) === true, 'RSA-PSS openssl default salt, auto');
  check(await V(sigs.pssmax, keys.rsa) === true, 'RSA-PSS salt max auto-detected');
  check(await V(sigs.pss32, keys.rsa) === true, 'RSA-PSS salt 32 (legacy) auto');
  check(await V(sigs.v15, keys.rsa, { sigScheme: 'pss' }) === false, 'PKCS#1 v1.5 sig rejected when PSS is chosen');
  check(await V(sigs.pss, keys.rsa, { sigScheme: 'pkcs1v15' }) === false, 'PSS sig rejected when PKCS#1 v1.5 is chosen');
  check(await V(sigs.pssmax, keys.rsa, { sigScheme: 'pss', verifySaltLength: '32' }) === false, 'PSS salt max rejected with fixed salt 32');
  check(await V(sigs.pssmax, keys.rsa, { sigScheme: 'pss', verifySaltLength: 'max' }) === true, 'PSS salt max with fixed max');
  check(await V(sigs.pss32, keys.rsa, { sigScheme: 'pss', verifySaltLength: '32' }) === true, 'PSS fixed salt 32');
  check(await V(sigs.v15_384, keys.rsa) === false && await V(sigs.v15_384, keys.rsa, { sigHash: 'SHA-384' }) === true, 'RSA SHA-384 needs hash SHA-384');
  check(await run('verify_signature', dataUrl, { signature: sigs.v15.toString('hex'), publicKey: keys.rsa }) === true, 'signature as hex');
  check(await V(sigs.ec, keys.ec) === true, 'ECDSA P-256 DER (openssl dgst)');
  // raw r||s form of the same signature
  const raw = nc.sign('sha256', msg, { key: readFileSync(P('ec.pem')), dsaEncoding: 'ieee-p1363' });
  check(await V(raw, keys.ec) === true, 'ECDSA P-256 raw r||s');
  check(await V(sigs.ec384, keys.ec384, { sigHash: 'SHA-384' }) === true, 'ECDSA P-384 SHA-384 DER');
  check(await V(sigs.ed, keys.ed) === true, 'Ed25519 (pkeyutl -rawin)');
  check(await V(sigs.ed448, keys.ed448) === true, 'Ed448 (pkeyutl -rawin)');
  // message as a latin1 string (what the pipeline hands this op for a file) and as Uint8Array
  check(await V(sigs.ed, keys.ed, {}, latin1) === true, 'binary message as latin1 string');
  check(await V(sigs.v15, keys.rsa, {}, new Uint8Array(msg)) === true, 'binary message as Uint8Array');
  check(await V(sigs.ed, keys.ed, { verifyMsgFormat: 'text' }, latin1) === false, 'Text (UTF-8) reading of binary does not verify');
  // tampered
  const bad = Buffer.from(msg); bad[5] ^= 1;
  check(await V(sigs.ed, keys.ed, {}, 'data:;base64,' + bad.toString('base64')) === false, 'tampered message rejected (Ed25519)');
  check(await V(sigs.ec, keys.ec, {}, 'data:;base64,' + bad.toString('base64')) === false, 'tampered message rejected (ECDSA)');
  // through the pipeline with a file (bytes value)
  const rr = await runRecipe(makeBytesValue(new Uint8Array(msg)), [{ id: 'verify_signature', params: { signature: sigs.ec.toString('base64'), publicKey: keys.ec } }]);
  check(rr.ok && String(rr.value) === 'true', 'pipeline: file input verifies (ECDSA)', JSON.stringify(rr.error || rr.value));
  const rr2 = await runRecipe(makeBytesValue(new Uint8Array(msg)), [{ id: 'verify_signature', params: { signature: sigs.pss.toString('base64'), publicKey: keys.rsa } }]);
  check(rr2.ok && String(rr2.value) === 'true', 'pipeline: file input verifies (RSA-PSS)', JSON.stringify(rr2.error || rr2.value));
}

// legacy: PSS SHA-256 salt 32 over UTF-8 text with only the two old params
{
  const { privateKey, publicKey } = nc.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  const text = 'zażółć gęślą jaźń';
  const s = nc.sign('sha256', Buffer.from(text, 'utf8'), { key: privateKey, padding: nc.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  check(await run('verify_signature', text, { signature: s.toString('base64'), publicKey: pub }) === true, 'legacy recipe (signature + publicKey only) PSS/SHA-256/32 still true');
  check(await run('verify_signature', text + 'x', { signature: s.toString('base64'), publicKey: pub }) === false, 'legacy recipe tampered still false');
  const sm = await run('sign_message', 'hello', { privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) });
  check(await run('verify_signature', 'hello', { signature: sm, publicKey: pub }) === true, 'sign_message output verifies');
  check(/^THROW/.test(String(await run('verify_signature', 'x', { signature: 'AAAA', publicKey: 'not a key' }))), 'bad key throws a readable error');
}

rmSync(dir, { recursive: true, force: true });
console.log(`verifyGeneric.test.mjs: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
