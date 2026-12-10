// Correctness tests for PGP ops and archive/compression container ops.
// Runs everything through applyOperation exactly as the UI would (named params),
// exercising defaults too. Asserts real round-trips and ground-truth behaviour:
//   PGP: keygen -> encrypt -> decrypt; sign -> verify (valid); tamper -> invalid.
//   Archives: zip_create -> unzip_extract; tar_create -> tar_extract; gzip_info
//   parsed against a fflate-built member with known filename and size.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;
const fflate = await server.ssrLoadModule('fflate');

let pass = 0, fail = 0;
const fails = [];
function check(name, cond) {
  if (cond) { pass++; }
  else { fail++; fails.push(name); console.log(`FAIL  ${name}`); }
}

const MSG = 'The quick brown fox - zażółć gęślą jaźń 0123\nsecond line\ttab';

// ============================ PGP ============================
function splitKeypair(kp) {
  const idx = kp.indexOf('-----BEGIN PGP PRIVATE KEY BLOCK-----');
  return { pub: kp.slice(0, idx).trim(), priv: kp.slice(idx).trim() };
}

async function testPgp(keyType, keyParam, label, pass2) {
  const params = { pgpName: 'Tester', pgpEmail: 't@baysec.eu', pgpKeyType: keyType, ...keyParam };
  if (pass2) params.pgpPassphrase = pass2;
  const kp = await applyOperation('pgp_generate_keypair', '', params);
  const { pub, priv } = splitKeypair(kp);
  check(`${label} keygen -> pub+priv blocks`,
    pub.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----') &&
    priv.startsWith('-----BEGIN PGP PRIVATE KEY BLOCK-----'));

  // encrypt -> decrypt round-trip
  const enc = await applyOperation('pgp_encrypt', MSG, { pgpRecipientKey: pub });
  check(`${label} encrypt produced PGP message`, enc.includes('-----BEGIN PGP MESSAGE-----'));
  const dec = await applyOperation('pgp_decrypt', enc,
    { pgpPrivateKey: priv, ...(pass2 ? { pgpPassphrase: pass2 } : {}) });
  check(`${label} encrypt/decrypt round-trips`, dec === MSG);

  // clearsign -> verify valid
  const sig = await applyOperation('pgp_sign', MSG,
    { pgpPrivateKey: priv, pgpSignMode: 'clearsign', ...(pass2 ? { pgpPassphrase: pass2 } : {}) });
  const ver = await applyOperation('pgp_verify', sig, { pgpPublicKey: pub });
  check(`${label} clearsign verifies VALID`, /Signature: VALID/.test(ver) && !/INVALID/.test(ver));
  check(`${label} verify names a signer key id`, /Signer Key ID: [0-9A-F]{8,}/.test(ver));

  // inline sign -> verify valid
  const inl = await applyOperation('pgp_sign', MSG,
    { pgpPrivateKey: priv, pgpSignMode: 'inline', ...(pass2 ? { pgpPassphrase: pass2 } : {}) });
  const verI = await applyOperation('pgp_verify', inl, { pgpPublicKey: pub });
  check(`${label} inline-sign verifies VALID`, /Signature: VALID/.test(verI));

  // tampered clearsigned message -> invalid
  const tampered = sig.replace('quick brown fox', 'quick brown cat');
  const verT = await applyOperation('pgp_verify', tampered, { pgpPublicKey: pub });
  check(`${label} tampered message -> INVALID`, /INVALID/.test(verT));

  // parse the public key, the message and the clearsigned blob (never throws)
  const parsePub = await applyOperation('pgp_parse_key', pub, {});
  check(`${label} parse public key`, /PGP Public Key/.test(parsePub) && /Primary Key ID:/.test(parsePub));
  const parseMsg = await applyOperation('pgp_parse_key', enc, {});
  check(`${label} parse message dumps packets`, /PGP Message/.test(parseMsg) && /Public-Key Encrypted Session Key/.test(parseMsg));
  const parseSig = await applyOperation('pgp_parse_key', sig, {});
  check(`${label} parse clearsigned`, /Cleartext signed message/.test(parseSig));

  return { pub, priv };
}

await testPgp('ecc', { pgpCurve: 'curve25519' }, 'ECC-25519 (no passphrase)');
await testPgp('ecc', { pgpCurve: 'nistP256' }, 'ECC-P256 (passphrase)', 'hunter2');
// RSA is slow; one small run to prove the path.
await testPgp('rsa', { pgpRsaBits: '2048' }, 'RSA-2048');

// parse of junk never throws and returns guidance
{
  const j = await applyOperation('pgp_parse_key', 'this is not pgp at all', {});
  check('parse junk returns a string, no throw', typeof j === 'string' && j.length > 0);
}

// cross-key: a signature does NOT verify under an unrelated public key
{
  const a = splitKeypair(await applyOperation('pgp_generate_keypair', '', { pgpKeyType: 'ecc', pgpCurve: 'curve25519' }));
  const b = splitKeypair(await applyOperation('pgp_generate_keypair', '', { pgpKeyType: 'ecc', pgpCurve: 'curve25519' }));
  const sig = await applyOperation('pgp_sign', 'hello', { pgpPrivateKey: a.priv, pgpSignMode: 'clearsign' });
  const ver = await applyOperation('pgp_verify', sig, { pgpPublicKey: b.pub });
  check('signature under wrong key -> INVALID', /INVALID/.test(ver));
}

// ===== GnuPG fixtures (tests/fixtures/pgp_gpg, made with gpg 2.4 --batch) =====
{
  const { readFileSync } = await import('node:fs');
  const F = (f) => readFileSync(new URL('./fixtures/pgp_gpg/' + f, import.meta.url));
  const b64 = (f) => F(f).toString('base64');
  const du = (f) => 'data:application/octet-stream;base64,' + b64(f);
  const bobSec = F('bob.sec.asc').toString('utf8');
  const alicePub = F('alice.pub.asc').toString('utf8');
  const eveSigner = F('eve.pub.asc').toString('utf8');
  const fpr = F('alice.fpr').toString('utf8').trim();
  const msg = F('msg.txt').toString('utf8');
  // binary (non-armored) messages: Base64 (pipeline form) and data URL
  const d1 = await applyOperation('pgp_decrypt', b64('enc.gpg'), { pgpPrivateKey: bobSec });
  check('gpg binary encrypted file decrypts to the exact bytes', d1 instanceof Uint8Array && Buffer.from(d1).equals(F('data.bin')));
  // sign+encrypt: status with the sender key
  const d2 = await applyOperation('pgp_decrypt', du('signenc.gpg'), { pgpPrivateKey: bobSec, pgpVerifyKey: alicePub });
  check('sign+encrypt: VALID with fingerprint', /^Signature: VALID/.test(d2) && d2.includes(fpr) && d2.endsWith('Decrypted message:\n' + msg));
  const d3 = await applyOperation('pgp_decrypt', du('signenc.gpg'), { pgpPrivateKey: bobSec });
  check('sign+encrypt without sender key: UNKNOWN KEY + key ID', /Signature: UNKNOWN KEY/.test(d3) && d3.includes(fpr.slice(-16)));
  const d4 = await applyOperation('pgp_decrypt', du('signenc_eve.gpg'), { pgpPrivateKey: bobSec, pgpVerifyKey: alicePub });
  check('sign+encrypt by another key: UNKNOWN KEY', /Signature: UNKNOWN KEY/.test(d4));
  const d5 = await applyOperation('pgp_decrypt', du('signenc_eve.gpg'), { pgpPrivateKey: bobSec, pgpVerifyKey: eveSigner });
  check('sign+encrypt by Eve verifies with Eve key', /^Signature: VALID/.test(d5));
  const d6 = await applyOperation('pgp_decrypt', du('signenc.gpg'), { pgpPrivateKey: bobSec, pgpSigStatus: 'off' });
  check('signature status off returns the plaintext only', d6 === msg);
  // binary secret key file (data URL) works too
  const d7 = await applyOperation('pgp_decrypt', b64('enc.gpg'), { pgpPrivateKey: du('bob.sec.gpg') });
  check('binary secret key file accepted', d7 instanceof Uint8Array && Buffer.from(d7).equals(F('data.bin')));
  // binary signed message
  const v1 = await applyOperation('pgp_verify', b64('signed.gpg'), { pgpPublicKey: du('alice.pub.gpg') });
  check('gpg binary signed message verifies (binary pubkey)', /^Signature: VALID/.test(v1) && v1.includes(msg.trim()));
  // detached signatures (binary .sig and armored .asc) over a binary file
  const v2 = await applyOperation('pgp_verify', b64('data.bin'), { pgpPublicKey: alicePub, pgpDetachedSig: du('data.sig') });
  check('detached binary .sig verifies', /Signature: VALID/.test(v2) && v2.includes(fpr), v2);
  const v3 = await applyOperation('pgp_verify', du('data.bin'), { pgpPublicKey: alicePub, pgpDetachedSig: F('data.asc').toString('utf8') });
  check('detached armored .asc verifies', /Signature: VALID/.test(v3));
  const bad = Buffer.from(F('data.bin')); bad[3] ^= 1;
  const v4 = await applyOperation('pgp_verify', bad.toString('base64'), { pgpPublicKey: alicePub, pgpDetachedSig: du('data.sig') });
  check('detached: modified file INVALID', /Signature: INVALID/.test(v4) && !/VALID\b(?! -)/.test(v4.replace(/INVALID/g, '')));
  const v5 = await applyOperation('pgp_verify', msg, { pgpPublicKey: alicePub, pgpDetachedSig: du('msg.tsig') });
  check('detached text-mode signature over typed text', /Signature: VALID/.test(v5));
  const v6 = await applyOperation('pgp_verify', b64('data.bin'), { pgpPublicKey: eveSigner, pgpDetachedSig: du('data.sig') });
  check('detached with the wrong key: UNKNOWN KEY', /UNKNOWN KEY/.test(v6));
}

// ============================ ZIP ============================
async function roundtripZip(payload, name, fmt, label) {
  const z = await applyOperation('zip_create', payload, { zipFilename: name, archiveFormat: fmt });
  const out = await applyOperation('unzip_extract', z, { zipEntryName: name, archiveExtractAs: 'text' });
  check(`zip round-trip ${label}`, out === payload);
  const list = await applyOperation('unzip_list', z, {});
  check(`zip list shows ${label} entry`, list.includes(name));
}
await roundtripZip(MSG, 'file.txt', 'hex', 'hex multibyte');
await roundtripZip(MSG, 'notes.md', 'base64', 'base64 named');
await roundtripZip('', 'empty.txt', 'hex', 'empty payload');
await roundtripZip('x'.repeat(50000), 'big.txt', 'hex', 'long payload');

// default entry (blank name) extracts the first entry
{
  const z = await applyOperation('zip_create', 'first-entry-data', {});
  const out = await applyOperation('unzip_extract', z, {});
  check('zip default-filename default-extract round-trips', out === 'first-entry-data');
}

// hex extract-as returns raw bytes
{
  const z = await applyOperation('zip_create', 'AB', { zipFilename: 'f', archiveFormat: 'hex' });
  const hex = await applyOperation('unzip_extract', z, { zipEntryName: 'f', archiveExtractAs: 'hex' });
  check('zip extract-as hex yields raw bytes', hex === '4142');
}

// a real multi-entry zip (built with fflate) lists and extracts correctly
{
  const realZip = fflate.zipSync({ 'a.txt': fflate.strToU8('alpha'), 'dir/b.txt': fflate.strToU8('beta') });
  const hex = Buffer.from(realZip).toString('hex');
  const list = await applyOperation('unzip_list', hex, {});
  check('real multi-entry zip lists both', list.includes('a.txt') && list.includes('dir/b.txt'));
  const b = await applyOperation('unzip_extract', hex, { zipEntryName: 'dir/b.txt', archiveExtractAs: 'text' });
  check('real multi-entry zip extracts named entry', b === 'beta');
}

// missing entry errors clearly
{
  const z = await applyOperation('zip_create', 'data', { zipFilename: 'a' });
  let threw = false;
  try { await applyOperation('unzip_extract', z, { zipEntryName: 'nope' }); } catch { threw = true; }
  check('zip missing entry throws', threw);
}

// ============================ TAR ============================
async function roundtripTar(payload, name, fmt, label) {
  const t = await applyOperation('tar_create', payload, { tarFilename: name, archiveFormat: fmt });
  const out = await applyOperation('tar_extract', t, { tarEntryName: name, archiveExtractAs: 'text' });
  check(`tar round-trip ${label}`, out === payload);
  const list = await applyOperation('tar_list', t, {});
  check(`tar list shows ${label} entry`, list.includes(name));
}
await roundtripTar(MSG, 'file.txt', 'hex', 'hex multibyte');
await roundtripTar(MSG, 'notes.md', 'base64', 'base64 named');
await roundtripTar('', 'empty.txt', 'hex', 'empty payload');
await roundtripTar('y'.repeat(2000), 'big.txt', 'hex', 'multi-block payload');

// our tar must be readable by a real tar parser (fflate.untarSync is absent, so
// validate via gunzip-independent structural check: byte length is block-aligned
// and the ustar magic is present at offset 257).
{
  const tHex = await applyOperation('tar_create', 'hello', { tarFilename: 'x.txt', archiveFormat: 'hex' });
  const bytes = Buffer.from(tHex, 'hex');
  check('tar output is 512-block aligned', bytes.length % 512 === 0);
  check('tar has ustar magic', bytes.slice(257, 262).toString('latin1') === 'ustar');
}

// ============================ GZIP info ============================
{
  const payload = 'gzip payload zażółć';
  const member = fflate.gzipSync(fflate.strToU8(payload), { filename: 'orig.txt' });
  const hex = Buffer.from(member).toString('hex');
  const info = await applyOperation('gzip_info', hex, {});
  check('gzip_info identifies deflate', /deflate/.test(info));
  check('gzip_info reads FNAME filename', info.includes('Original filename: orig.txt'));
  const expectedISize = Buffer.byteLength(payload, 'utf8');
  check('gzip_info reports correct uncompressed size', info.includes('Uncompressed size (mod 2^32): ' + expectedISize));
  check('gzip_info reports a CRC32', /Payload CRC32: 0x[0-9a-f]{8}/.test(info));
}

// gzip_info rejects non-gzip clearly
{
  let threw = false;
  try { await applyOperation('gzip_info', 'deadbeef', {}); } catch { threw = true; }
  check('gzip_info rejects non-gzip input', threw);
}

console.log(`\n${'='.repeat(60)}`);
console.log(`pgp_archive: ${pass} passed, ${fail} failed`);
if (fails.length) console.log('Failures:\n  - ' + fails.join('\n  - '));

await server.close();
process.exit(fail > 0 ? 1 : 0);
