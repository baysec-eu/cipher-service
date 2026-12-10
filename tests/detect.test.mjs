// Correctness tests for the universal detector (detect_input / crypto_detect).
// Loads the lib exactly as the UI does (applyOperation with named params) via Vite SSR.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import pako from 'pako';

// Polyfill browser APIs (same as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
async function run(id, input, params = {}) { return await applyOperation(id, input, params); }

function checkContains(name, haystack, needle) {
  const h = String(haystack);
  if (h.includes(needle)) pass++;
  else { fail++; fails.push({ name }); console.log(`FAIL ${name}\n   expected to contain: ${needle}\n   got:\n${h}\n`); }
}
function checkNotContains(name, haystack, needle) {
  const h = String(haystack);
  if (!h.includes(needle)) pass++;
  else { fail++; fails.push({ name }); console.log(`FAIL ${name}\n   expected NOT to contain: ${needle}\n   got:\n${h}\n`); }
}
function checkMatch(name, haystack, re) {
  if (re.test(String(haystack))) pass++;
  else { fail++; fails.push({ name }); console.log(`FAIL ${name}\n   expected to match: ${re}\n   got:\n${haystack}\n`); }
}

const toHex = (u8) => Buffer.from(u8).toString('hex');

// ---------- Base64 ----------
{
  const b64 = Buffer.from('Hello World').toString('base64'); // SGVsbG8gV29ybGQ=
  const r = await run('detect_input', b64, {});
  checkContains('base64 flagged', r, 'Base64');
  checkContains('base64 preview decoded', r, 'Hello World');
  checkContains('base64 suggests decode op', r, 'base64_decode');
}

// ---------- Base64URL ----------
{
  const r = await run('detect_input', 'SGVsbG8-V29ybGQ_', {});
  checkContains('base64url flagged', r, 'Base64URL');
}

// ---------- hex ----------
{
  const r = await run('detect_input', '48656c6c6f20576f726c64', {});
  checkContains('hex flagged', r, 'Hexadecimal');
  checkContains('hex preview', r, 'Hello World');
}

// ---------- gzip (made with pako) ----------
{
  const gz = pako.gzip('The quick brown fox jumps over the lazy dog'.repeat(4));
  const hex = toHex(gz);
  const r = await run('detect_input', hex, { inputFormat: 'hex' });
  checkContains('gzip flagged', r, 'gzip');
  checkContains('gzip suggests decompress', r, 'gzip_decompress');
}

// ---------- zlib ----------
{
  const z = pako.deflate('hello zlib world '.repeat(8));
  const r = await run('detect_input', toHex(z), { inputFormat: 'hex' });
  checkContains('zlib flagged', r, 'zlib');
}

// ---------- PNG magic via base64 ----------
{
  const png = new Uint8Array([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a, 0,0,0,13, 0x49,0x48,0x44,0x52]);
  const b64 = Buffer.from(png).toString('base64');
  const r = await run('detect_input', b64, { inputFormat: 'base64' });
  checkContains('png flagged', r, 'PNG');
}

// ---------- PEM X.509 certificate ----------
{
  const pem = `-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKh... (truncated body for detection) ...Qm9keQ==
-----END CERTIFICATE-----`;
  const r = await run('detect_input', pem, {});
  checkContains('x509 pem flagged', r, 'X.509 certificate');
  checkContains('x509 suggests asn1', r, 'asn1_der_decode');
}

// ---------- PEM private key ----------
{
  const pem = `-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----`;
  const r = await run('detect_input', pem, {});
  checkContains('rsa priv key flagged', r, 'RSA private key');
}

// ---------- OpenSSH public key ----------
{
  const key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIABCDEFghijklmnop user@host';
  const r = await run('detect_input', key, {});
  checkContains('openssh pubkey flagged', r, 'OpenSSH public key');
}

// ---------- OpenSSL Salted__ ----------
{
  const salted = Buffer.concat([Buffer.from('Salted__'), Buffer.from('01234567','ascii'), Buffer.from('ciphertextblock!')]).toString('base64');
  const r = await run('detect_input', salted, {});
  checkContains('openssl salted flagged', r, 'Salted__');
}

// ---------- JWT ----------
{
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const r = await run('detect_input', jwt, {});
  checkContains('jwt flagged', r, 'JWT');
  checkContains('jwt alg', r, 'HS256');
  checkContains('jwt suggests decode', r, 'jwt_decode');
}

// ---------- bcrypt ----------
{
  const r = await run('detect_input', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW', {});
  checkContains('bcrypt flagged', r, 'bcrypt');
}

// ---------- sha512crypt ----------
{
  const r = await run('detect_input', '$6$rounds=5000$abcdefgh$something', {});
  checkContains('sha512crypt flagged', r, 'sha512crypt');
}

// ---------- Argon2 ----------
{
  const r = await run('detect_input', '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaHZhbHVl', {});
  checkContains('argon2 flagged', r, 'Argon2');
}

// ---------- Django PBKDF2 ----------
{
  const r = await run('detect_input', 'pbkdf2_sha256$260000$saltsalt$aGFzaD0=', {});
  checkContains('django pbkdf2 flagged', r, 'Django PBKDF2');
}

// ---------- 32-hex -> MD5/NTLM candidates ----------
{
  const r = await run('detect_input', '5d41402abc4b2a76b9719d911017c592', {});
  checkContains('32hex md5 candidate', r, 'MD5');
  checkContains('32hex ntlm candidate', r, 'NTLM');
}

// ---------- 40-hex -> SHA1 ----------
{
  const r = await run('detect_input', 'a9993e364706816aba3e25717850c26c9cd0d89d', {});
  checkContains('40hex sha1 candidate', r, 'SHA-1');
}

// ---------- high entropy random base64 -> likely encrypted ----------
{
  const rand = new Uint8Array(1024);
  for (let i = 0; i < rand.length; i += 256) webcrypto.getRandomValues(rand.subarray(i, i + 256));
  const b64 = Buffer.from(rand).toString('base64');
  const r = await run('detect_input', b64, {});
  checkMatch('high entropy flagged', r, /likely encrypted|High-entropy/);
}

// ---------- IPv4 / IoC ----------
{
  const r = await run('detect_input', '1.2.3.4', {});
  checkContains('ipv4 flagged', r, 'IPv4');
  checkContains('ipv4 suggests extract', r, 'extract_ips');
}

// ---------- email / url IoC ----------
{
  const r = await run('detect_input', 'contact admin@example.com or visit https://evil.example.org/x', {});
  checkContains('email flagged', r, 'Email address');
  checkContains('url flagged', r, 'URL');
}

// ---------- JSON ----------
{
  const r = await run('detect_input', '{"a":1,"b":[2,3]}', {});
  checkContains('json flagged', r, 'JSON');
}

// ---------- Morse ----------
{
  const r = await run('detect_input', '.... . .-.. .-.. ---', {});
  checkContains('morse flagged', r, 'Morse');
  checkContains('morse preview HELLO', r, 'HELLO');
}

// ---------- Binary bit string ----------
{
  const r = await run('detect_input', '0100100001101001', {});
  checkContains('binary flagged', r, 'Binary');
}

// ---------- ELF via hex ----------
{
  const r = await run('detect_input', '7f454c46020101000000000000000000', { inputFormat: 'hex' });
  checkContains('elf flagged', r, 'ELF');
}

// ---------- Entropy always reported ----------
{
  const r = await run('detect_input', 'aaaaaaaaaaaaaaaa', {});
  checkContains('entropy present', r, 'Shannon entropy');
}

// ---------- Defaults: params omitted ----------
{
  const r = await run('detect_input', 'SGVsbG8gV29ybGQ=');
  checkContains('defaults (no params) still works', r, 'Base64');
}

// ---------- verbose ----------
{
  const r = await run('detect_input', 'SGVsbG8gV29ybGQ=', { inputFormat: 'auto', verbose: true });
  checkContains('verbose shows representations', r, 'Representations analyzed');
}

// ---------- crypto_detect filter: crypto + hash only, no encodings ----------
{
  const r = await run('crypto_detect', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW', {});
  checkContains('crypto_detect title', r, 'CRYPTO ARTIFACT DETECTION');
  checkContains('crypto_detect finds bcrypt', r, 'bcrypt');
}
{
  // base64 input through crypto_detect should NOT report the Encodings section
  const b64 = Buffer.from('Hello World').toString('base64');
  const r = await run('crypto_detect', b64, {});
  checkNotContains('crypto_detect omits encodings', r, '[Encodings]');
}

// ---------- empty input ----------
{
  const r = await run('detect_input', '', {});
  checkContains('empty input handled', r, 'No recognizable');
}

// ---------- unicode / multibyte text ----------
{
  const r = await run('detect_input', 'café 日本語 über', {});
  checkContains('unicode handled (entropy)', r, 'Shannon entropy');
}

console.log(`\n${'='.repeat(50)}`);
console.log(`detect.test.mjs: ${pass} passed, ${fail} failed`);
if (fail > 0) console.log('FAILURES:', fails.map(f => f.name).join(', '));

await server.close();
process.exit(fail > 0 ? 1 : 0);
