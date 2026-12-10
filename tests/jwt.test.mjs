// Correctness tests for the JWT + cookie pentester toolset.
// Run from the cipher-service root:  node tests/jwt.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs (copied from test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

// ---- tiny assert harness ----
let pass = 0, fail = 0;
const failures = [];
function ok(cond, name) {
  if (cond) { pass++; }
  else { fail++; failures.push(name); console.log(`FAIL  ${name}`); }
}
async function okThrows(fn, name) {
  try { await fn(); fail++; failures.push(name + ' (expected rejection)'); console.log(`FAIL  ${name} (expected rejection)`); }
  catch { pass++; }
}

// ---- helpers ----
function derToPem(der, label) {
  const bytes = new Uint8Array(der);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = Buffer.from(bin, 'binary').toString('base64');
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
}
const JWS_RE = /[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/;
function firstToken(text) { const m = text.match(JWS_RE); return m ? m[0] : ''; }
function tokenAfter(text, marker) {
  const lines = text.split('\n');
  const i = lines.findIndex(l => l.includes(marker));
  if (i < 0) return '';
  for (let j = i + 1; j < lines.length; j++) { const m = lines[j].match(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/); if (m) return lines[j].trim(); }
  return '';
}

const KNOWN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

// === 1. decode a known token ===
{
  const r = await applyOperation('jwt_decode', KNOWN, {});
  ok(r.includes('"alg": "HS256"'), 'decode: header alg HS256');
  ok(r.includes('"sub": "1234567890"'), 'decode: payload sub');
  ok(r.includes('John Doe'), 'decode: payload name');
  ok(r.includes('iat') && r.includes('2018-01-18T01:30:22'), 'decode: iat humanized to UTC');
  ok(r.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), 'decode: raw signature shown');
}

// decode is tolerant of garbage / missing padding, never throws
{
  for (const bad of ['', 'not-a-jwt', 'a.b', 'aaa.bbb.ccc', '....', 'ü.ü.ü']) {
    const r = await applyOperation('jwt_decode', bad, {});
    ok(typeof r === 'string' && r.length > 0, `decode tolerant: ${JSON.stringify(bad)}`);
  }
}

// === 2. HS256 sign -> verify round-trip + tamper ===
{
  const token = await applyOperation('jwt_sign', '{"sub":"1","admin":false}', { jwtSecret: 's3cr3t', jwtAlgorithm: 'HS256' });
  ok(token.split('.').length === 3, 'HS256: 3 segments');
  const v = await applyOperation('jwt_verify', token, { jwtSecret: 's3cr3t' });
  ok(v.includes('VALID SIGNATURE: YES'), 'HS256: verify valid');
  const vBad = await applyOperation('jwt_verify', token, { jwtSecret: 'wrong' });
  ok(vBad.includes('VALID SIGNATURE: NO'), 'HS256: wrong secret invalid');
  // tamper the payload
  const parts = token.split('.');
  const tampered = parts[0] + '.' + Buffer.from('{"sub":"1","admin":true}').toString('base64url') + '.' + parts[2];
  const vt = await applyOperation('jwt_verify', tampered, { jwtSecret: 's3cr3t' });
  ok(vt.includes('VALID SIGNATURE: NO'), 'HS256: tampered token invalid');
}

// HS384 / HS512 round trips
for (const alg of ['HS384', 'HS512']) {
  const token = await applyOperation('jwt_sign', '{"x":1}', { jwtSecret: 'k', jwtAlgorithm: alg });
  const v = await applyOperation('jwt_verify', token, { jwtSecret: 'k' });
  ok(v.includes('VALID SIGNATURE: YES'), `${alg}: round-trip valid`);
}

// unicode + empty payload
{
  const token = await applyOperation('jwt_sign', '{"name":"Zażółć gęślą jaźń","emoji":"🔐"}', { jwtSecret: 'u', jwtAlgorithm: 'HS256' });
  const v = await applyOperation('jwt_verify', token, { jwtSecret: 'u' });
  ok(v.includes('VALID SIGNATURE: YES') && v.includes('Zażółć'), 'HS256: unicode payload round-trip');
  const empty = await applyOperation('jwt_sign', '', { jwtSecret: 'u', jwtAlgorithm: 'HS256' });
  ok(empty.split('.').length === 3, 'sign: empty input -> {} payload');
}

// custom header (kid)
{
  const token = await applyOperation('jwt_sign', '{"a":1}', { jwtSecret: 'k', jwtAlgorithm: 'HS256', jwtHeader: '{"kid":"abc-123"}' });
  const d = await applyOperation('jwt_decode', token, {});
  ok(d.includes('abc-123'), 'sign: custom header kid embedded');
}

// === params omitted (defaults) ===
{
  // algorithm omitted -> defaults to HS256; only the secret is supplied
  const token = await applyOperation('jwt_sign', '{"a":1}', { jwtSecret: 'k' });
  ok(token.split('.').length === 3, 'sign: algorithm omitted -> default HS256');
  const d = await applyOperation('jwt_decode', token, {});
  ok(d.includes('"alg": "HS256"'), 'sign default alg is HS256');
  const v = await applyOperation('jwt_verify', token, { jwtSecret: 'k' });
  ok(v.includes('VALID SIGNATURE: YES'), 'verify: default-alg token verifies');
  // empty HMAC secret must fail with a clear error, not a cryptic DOMException
  await okThrows(() => applyOperation('jwt_sign', '{"a":1}', {}), 'sign: empty HMAC secret rejected clearly');
}

// === 3. alg=none sign -> decode ===
{
  const token = await applyOperation('jwt_sign', '{"sub":"x"}', { jwtSecret: '', jwtAlgorithm: 'none' });
  ok(token.endsWith('.'), 'none: empty signature segment');
  const d = await applyOperation('jwt_decode', token, {});
  ok(d.includes('"alg": "none"'), 'none: decode shows alg none');
}

// === 4a. jwt_attack_none ===
{
  const r = await applyOperation('jwt_attack_none', KNOWN, {});
  ok(/\[alg=none\]/.test(r), 'attack_none: none variant present');
  ok(/\[alg=NONE\]/.test(r) && /\[alg=nOnE\]/.test(r), 'attack_none: case variants present');
  const t = tokenAfter(r, '[alg=none]');
  ok(t.endsWith('.'), 'attack_none: forged token has empty signature');
  const d = await applyOperation('jwt_decode', t, {});
  ok(d.includes('"alg": "none"'), 'attack_none: forged token decodes with alg none');
}

// RSA keypair (PEM) for RS/PS/confusion tests
const rsa = await webcrypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const rsaPriv = derToPem(await webcrypto.subtle.exportKey('pkcs8', rsa.privateKey), 'PRIVATE KEY');
const rsaPub = derToPem(await webcrypto.subtle.exportKey('spki', rsa.publicKey), 'PUBLIC KEY');

// === RS256 sign -> verify round-trip ===
{
  const token = await applyOperation('jwt_sign', '{"sub":"rs"}', { jwtSecret: rsaPriv, jwtAlgorithm: 'RS256' });
  ok(token.split('.').length === 3, 'RS256: produced token');
  const v = await applyOperation('jwt_verify', token, { jwtSecret: rsaPub });
  ok(v.includes('VALID SIGNATURE: YES'), 'RS256: verify valid with public key');
  const vBad = await applyOperation('jwt_verify', token.slice(0, -4) + 'AAAA', { jwtSecret: rsaPub });
  ok(vBad.includes('VALID SIGNATURE: NO') || vBad.includes('ERROR'), 'RS256: corrupted signature not valid');
}

// === PS256 round-trip (RSA-PSS) ===
{
  const pss = await webcrypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const priv = derToPem(await webcrypto.subtle.exportKey('pkcs8', pss.privateKey), 'PRIVATE KEY');
  const pub = derToPem(await webcrypto.subtle.exportKey('spki', pss.publicKey), 'PUBLIC KEY');
  const token = await applyOperation('jwt_sign', '{"sub":"ps"}', { jwtSecret: priv, jwtAlgorithm: 'PS256' });
  const v = await applyOperation('jwt_verify', token, { jwtSecret: pub });
  ok(v.includes('VALID SIGNATURE: YES'), 'PS256: round-trip valid');
}

// === ES256 round-trip ===
{
  const ec = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const priv = derToPem(await webcrypto.subtle.exportKey('pkcs8', ec.privateKey), 'PRIVATE KEY');
  const pub = derToPem(await webcrypto.subtle.exportKey('spki', ec.publicKey), 'PUBLIC KEY');
  const token = await applyOperation('jwt_sign', '{"sub":"es"}', { jwtSecret: priv, jwtAlgorithm: 'ES256' });
  const v = await applyOperation('jwt_verify', token, { jwtSecret: pub });
  ok(v.includes('VALID SIGNATURE: YES'), 'ES256: round-trip valid');
}

// === ES384 round-trip ===
{
  const ec = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
  const priv = derToPem(await webcrypto.subtle.exportKey('pkcs8', ec.privateKey), 'PRIVATE KEY');
  const pub = derToPem(await webcrypto.subtle.exportKey('spki', ec.publicKey), 'PUBLIC KEY');
  const token = await applyOperation('jwt_sign', '{"sub":"es384"}', { jwtSecret: priv, jwtAlgorithm: 'ES384' });
  const v = await applyOperation('jwt_verify', token, { jwtSecret: pub });
  ok(v.includes('VALID SIGNATURE: YES'), 'ES384: round-trip valid');
}

// === 4b. alg_confusion: HS256-verifies against the public key ===
{
  const rsToken = await applyOperation('jwt_sign', '{"sub":"victim","admin":false}', { jwtSecret: rsaPriv, jwtAlgorithm: 'RS256' });
  const r = await applyOperation('jwt_attack_alg_confusion', rsToken, { jwtPublicKey: rsaPub });
  const forged = tokenAfter(r, '[PEM verbatim]');
  ok(forged.split('.').length === 3, 'alg_confusion: produced forged HS256 token');
  // The forged token must HS256-verify using the public key PEM as the secret.
  const v = await applyOperation('jwt_verify', forged, { jwtSecret: rsaPub });
  ok(v.includes('VALID SIGNATURE: YES'), 'alg_confusion: HS256 verifies against public key');
  const d = await applyOperation('jwt_decode', forged, {});
  ok(d.includes('"alg": "HS256"'), 'alg_confusion: forged header alg is HS256');
}

// === 4c. kid injection ===
{
  const r = await applyOperation('jwt_attack_kid_injection', KNOWN, { jwtSecret: 'secret' });
  ok(r.includes('dev/null') && r.includes('passwd') && r.includes('UNION SELECT'), 'kid_injection: malicious kids present');
  const t = firstToken(r);
  ok(t.split('.').length === 3, 'kid_injection: emits signed tokens');
}

// === 4d. jwk/jku injection ===
{
  const r = await applyOperation('jwt_attack_jwk_injection', KNOWN, { jkuUrl: 'https://evil.example/jwks.json' });
  ok(r.includes('embedded jwk header'), 'jwk_injection: embedded jwk variant');
  ok(r.includes('https://evil.example/jwks.json'), 'jwk_injection: jku url embedded');
  ok(r.includes('"keys"'), 'jwk_injection: JWKS to host emitted');
  const t = tokenAfter(r, 'embedded jwk header');
  const d = await applyOperation('jwt_decode', t, {});
  ok(d.includes('jwk: embedded public key present') || d.includes('"jwk"'), 'jwk_injection: forged token carries jwk header');
}

// === 4e. crack secret ===
{
  const token = await applyOperation('jwt_sign', '{"u":1}', { jwtSecret: 'hunter2', jwtAlgorithm: 'HS256' });
  const r = await applyOperation('jwt_crack_secret', token, { jwtWordlist: 'foo\nbar\nhunter2\nbaz' });
  ok(r.includes('cracked') && r.includes('Secret: hunter2'), 'crack: finds planted secret');
  const r2 = await applyOperation('jwt_crack_secret', token, { jwtWordlist: 'foo\nbar\nbaz' });
  ok(r2.includes('NOT found'), 'crack: reports not found');
  // known jwt.io token with builtin wordlist (params omitted -> builtin list contains your-256-bit-secret)
  const r3 = await applyOperation('jwt_crack_secret', KNOWN, {});
  ok(r3.includes('your-256-bit-secret'), 'crack: builtin list cracks known token');
}

// === tamper claims ===
{
  const r = await applyOperation('jwt_tamper_claims', KNOWN, { jwtClaims: '{"admin":true}' });
  ok(r.includes('"admin": true'), 'tamper: override applied');
  const t = tokenAfter(r, '[alg=none, claims tampered]');
  const d = await applyOperation('jwt_decode', t, {});
  ok(d.includes('"admin": true') && d.includes('"alg": "none"'), 'tamper: none-token carries tampered claim');
}

// === 2026 add-ons ===

// jku / x5u injection: URL embedded + self-signed sig actually verifies
{
  const r = await applyOperation('jwt_attack_jku_x5u', KNOWN, { jkuUrl: 'https://attacker.test/.well-known/jwks.json' });
  ok(r.includes('https://attacker.test/.well-known/jwks.json'), 'jku_x5u: jku URL embedded');
  ok(/x5u -> https?:\/\//.test(r), 'jku_x5u: x5u URL variant present');
  ok(r.includes('"keys"'), 'jku_x5u: JWKS emitted');
  const jkuToken = tokenAfter(r, '[jku ->');
  ok(jkuToken.split('.').length === 3 && jkuToken.split('.')[2].length > 0, 'jku_x5u: token has non-empty sig');
  const dec = await applyOperation('jwt_decode', jkuToken, {});
  ok(dec.includes('attacker.test'), 'jku_x5u: forged token carries jku URL');
  // Prove the signature is a valid self-signature against the emitted JWKS key.
  const jwksStart = r.indexOf('{', r.indexOf('--- Host this JWKS'));
  const jwksEnd = r.indexOf('--- For x5u');
  const jwksJson = JSON.parse(r.slice(jwksStart, jwksEnd).trim());
  const jwk = jwksJson.keys[0];
  const pubKey = await webcrypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']);
  const pubPem = derToPem(await webcrypto.subtle.exportKey('spki', pubKey), 'PUBLIC KEY');
  const v = await applyOperation('jwt_verify', jkuToken, { jwtSecret: pubPem });
  ok(v.includes('VALID SIGNATURE: YES'), 'jku_x5u: self-signed token verifies against emitted JWKS');
}

// psychic signature: r=s=0 of correct length for the curve
{
  const ec = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const priv = derToPem(await webcrypto.subtle.exportKey('pkcs8', ec.privateKey), 'PRIVATE KEY');
  const esToken = await applyOperation('jwt_sign', '{"sub":"psychic"}', { jwtSecret: priv, jwtAlgorithm: 'ES256' });
  const r = await applyOperation('jwt_attack_psychic_signature', esToken, {});
  ok(r.includes('CVE-2022-21449'), 'psychic: references the confirmed CVE');
  const forged = tokenAfter(r, '[ES256]');
  const sigB64 = forged.split('.')[2];
  // base64url-decode the signature and confirm 64 bytes, all zero.
  let b64 = sigB64.replace(/-/g, '+').replace(/_/g, '/'); while (b64.length % 4) b64 += '=';
  const sigBytes = Buffer.from(b64, 'base64');
  ok(sigBytes.length === 64, 'psychic: ES256 sig is 64 bytes');
  ok(sigBytes.every(b => b === 0), 'psychic: ES256 sig is all zero (r=s=0)');
}

// crit abuse
{
  const r = await applyOperation('jwt_attack_crit', KNOWN, { jwtSecret: 'k' });
  ok(r.includes('[unknown single extension]'), 'crit: unknown extension variant');
  ok(r.includes('duplicate crit key') && r.includes('"crit":["dup","dup"]'), 'crit: duplicate crit raw variant');
  const t = tokenAfter(r, '[unknown single extension]');
  const d = await applyOperation('jwt_decode', t, {});
  ok(d.includes('crit') && d.includes('x-unknown-ext'), 'crit: forged token header carries crit + extension');
}

// duplicate keys differential (raw JSON has two keys)
{
  const r = await applyOperation('jwt_attack_duplicate_keys', KNOWN, { jwtSecret: 'k' });
  const dupAlgHeader = (r.match(/raw header: (\{.*\})/) || [])[1] || '';
  ok((dupAlgHeader.match(/"alg"/g) || []).length === 2, 'dup_keys: header JSON has two "alg" keys');
  const dupPayload = (r.match(/raw payload: (\{.*\})/) || [])[1] || '';
  ok(dupPayload.includes('"admin":false') && dupPayload.includes('"admin":true'), 'dup_keys: payload JSON has two "admin" values');
  ok((dupPayload.match(/"admin"/g) || []).length === 2, 'dup_keys: payload JSON has two "admin" keys');
}

// kid SQLi returning a known key: token signs+verifies with that key
{
  const r = await applyOperation('jwt_attack_kid_sql', KNOWN, { jwtKnownKey: 'pwned123' });
  ok(r.includes('UNION SELECT') && r.includes('pwned123'), 'kid_sql: UNION SELECT with known key');
  const t = firstToken(r);
  const v = await applyOperation('jwt_verify', t, { jwtSecret: 'pwned123' });
  ok(v.includes('VALID SIGNATURE: YES'), 'kid_sql: token verifies with the attacker-known key');
}

// =====================================================================
// Cookie tests
// =====================================================================

// round-trip encode -> decode recovers name/value + attributes
{
  const enc = await applyOperation('cookie_encode', 'sid=abc123', { cookiePath: '/app', cookieDomain: 'example.com', secure: true, httpOnly: true, sameSite: 'Strict', cookieFormat: 'response' });
  ok(enc.startsWith('Set-Cookie: sid=abc123'), 'cookie_encode: Set-Cookie line');
  ok(enc.includes('Secure') && enc.includes('HttpOnly') && enc.includes('SameSite=Strict') && enc.includes('Path=/app') && enc.includes('Domain=example.com'), 'cookie_encode: attributes present');
  const dec = await applyOperation('cookie_decode', enc, {});
  ok(dec.includes('Name:  sid') && dec.includes('Value: abc123'), 'cookie round-trip: name/value recovered');
  ok(dec.includes('HttpOnly: YES') && dec.includes('Secure:   YES') && dec.includes('SameSite: Strict'), 'cookie round-trip: flags recovered');
}

// Set-Cookie flags parsing
{
  const dec = await applyOperation('cookie_decode', 'Set-Cookie: t=1; Secure; HttpOnly; SameSite=Strict', {});
  ok(dec.includes('HttpOnly: YES') && dec.includes('Secure:   YES') && dec.includes('SameSite: Strict'), 'cookie_decode: Secure/HttpOnly/SameSite flags');
}

// request Cookie header with multiple cookies
{
  const dec = await applyOperation('cookie_decode', 'Cookie: a=1; b=2; c=3', {});
  ok(dec.includes('Cookie request header') && dec.includes('a = 1') && dec.includes('c = 3'), 'cookie_decode: request header multiple cookies');
}

// URL-encoded JSON value decodes
{
  const raw = encodeURIComponent('{"uid":42,"role":"admin"}');
  const dec = await applyOperation('cookie_decode', `Set-Cookie: data=${raw}; Path=/`, {});
  ok(dec.includes('URL-decoded: {"uid":42,"role":"admin"}'), 'cookie_decode: URL-encoded JSON value decoded');
}

// JWT cookie value detected + decoded
{
  const dec = await applyOperation('cookie_decode', `Set-Cookie: auth=${KNOWN}; HttpOnly`, {});
  ok(dec.includes('JSON Web Token') && dec.includes('John Doe'), 'cookie_decode: JWT value detected and decoded');
}

// base64 JSON value decodes
{
  const b64 = Buffer.from('{"k":"v"}').toString('base64');
  const dec = await applyOperation('cookie_decode', `Set-Cookie: s=${b64}`, {});
  ok(dec.includes('Base64-decoded: {"k":"v"} (valid JSON)'), 'cookie_decode: base64 JSON value decoded + flagged JSON');
}

// cookie_encode from JSON object + request format + params omitted
{
  const enc = await applyOperation('cookie_encode', '{"a":"1","b":"2"}', { cookieFormat: 'request' });
  ok(enc === 'Cookie: a=1; b=2', 'cookie_encode: JSON object -> request header');
  const encDefault = await applyOperation('cookie_encode', 'x=y', {});
  ok(encDefault === 'Set-Cookie: x=y', 'cookie_encode: params omitted -> plain Set-Cookie');
  const encEnc = await applyOperation('cookie_encode', 'q=a b&c', {});
  ok(encEnc.includes('q=a%20b%26c'), 'cookie_encode: value url-encoded by default');
  const encRaw = await applyOperation('cookie_encode', 'q=a b&c', { urlEncodeValue: false });
  ok(encRaw.includes('q=a b&c'), 'cookie_encode: url-encode disabled keeps raw value');
}

// cookie_decode never throws on garbage
{
  for (const bad of ['', 'garbage', 'Set-Cookie:', '=;;;', 'Cookie: ==']) {
    const r = await applyOperation('cookie_decode', bad, {});
    ok(typeof r === 'string', `cookie_decode tolerant: ${JSON.stringify(bad)}`);
  }
}

// W7: JWKS key selection by kid, then by kty/crv/alg/use (tokens signed by node crypto)
{
  const nc = await import('node:crypto');
  const b64u = (b) => Buffer.from(b).toString('base64url');
  const mk = (header, key, signer) => {
    const si = `${b64u(JSON.stringify(header))}.${b64u('{"sub":"w7"}')}`;
    return `${si}.${b64u(signer(si, key))}`;
  };
  const es = nc.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const es2 = nc.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ed = nc.generateKeyPairSync('ed25519');
  const ed448k = nc.generateKeyPairSync('ed448');
  const rsa = nc.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jw = (kp, kid, extra = {}) => ({ ...kp.publicKey.export({ format: 'jwk' }), kid, ...extra });
  const esSign = (si, k) => nc.sign('sha256', Buffer.from(si), { key: k, dsaEncoding: 'ieee-p1363' });
  const edSign = (si, k) => nc.sign(null, Buffer.from(si), k);
  // ES key is LAST, EdDSA key in the middle: first-key selection would fail both
  const jwks = JSON.stringify({ keys: [jw(rsa, 'r1', { use: 'sig' }), jw(ed, 'e1'), jw(es2, 'p-other'), jw(es, 'p1')] });
  const tES = mk({ alg: 'ES256', kid: 'p1' }, es.privateKey, esSign);
  let r = await applyOperation('jwt_verify', tES, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: YES \(verified with key kid=p1/.test(r) && r.includes('selected by kid=p1'), 'W7: ES256 by kid in JWKS');
  const tED = mk({ alg: 'EdDSA', kid: 'e1' }, ed.privateKey, edSign);
  r = await applyOperation('jwt_verify', tED, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: YES \(verified with key kid=e1/.test(r), 'W7: EdDSA by kid in JWKS');
  // no kid: try compatible keys, report which verified
  const tESn = mk({ alg: 'ES256' }, es.privateKey, esSign);
  r = await applyOperation('jwt_verify', tESn, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: YES \(verified with key kid=p1/.test(r) && r.includes('no kid'), 'W7: ES256 without kid tries compatible keys');
  // unknown kid: fall back to compatible keys
  const tESu = mk({ alg: 'ES256', kid: 'gone' }, es.privateKey, esSign);
  r = await applyOperation('jwt_verify', tESu, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: YES \(verified with key kid=p1/.test(r) && r.includes('No key with kid=gone'), 'W7: unknown kid falls back');
  // kid points at the wrong P-256 key: strict, NO
  const tESw = mk({ alg: 'ES256', kid: 'p-other' }, es.privateKey, esSign);
  r = await applyOperation('jwt_verify', tESw, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: NO/.test(r), 'W7: kid match is strict (wrong key -> NO)');
  // RS256 by kid, use=sig
  const tRS = mk({ alg: 'RS256', kid: 'r1' }, rsa.privateKey, (si, k) => nc.sign('sha256', Buffer.from(si), k));
  r = await applyOperation('jwt_verify', tRS, { jwtSecret: jwks });
  ok(/VALID SIGNATURE: YES \(verified with key kid=r1/.test(r), 'W7: RS256 by kid');
  // use=enc keys are skipped
  const jwksEnc = JSON.stringify({ keys: [jw(es, 'p1', { use: 'enc' })] });
  r = await applyOperation('jwt_verify', tES, { jwtSecret: jwksEnc });
  ok(/VALID SIGNATURE: ERROR - no key in the JWKS fits|does not fit/.test(r), 'W7: use=enc key not used for verify');
  // Ed448 via EdDSA
  const jwks3 = JSON.stringify({ keys: [jw(es, 'a'), jw(ed, 'b'), jw(ed448k, 'c')] });
  const t448 = mk({ alg: 'EdDSA' }, ed448k.privateKey, edSign);
  r = await applyOperation('jwt_verify', t448, { jwtSecret: jwks3 });
  ok(/VALID SIGNATURE: YES \(verified with key kid=c/.test(r), 'W7: EdDSA Ed448 found among 3 keys');
  // HS256 with oct JWK in a set
  const sec = nc.randomBytes(32);
  const tHS = mk({ alg: 'HS256', kid: 'h2' }, sec, (si, k) => nc.createHmac('sha256', k).update(si).digest());
  r = await applyOperation('jwt_verify', tHS, { jwtSecret: JSON.stringify({ keys: [{ kty: 'oct', kid: 'h1', k: b64u(nc.randomBytes(32)) }, { kty: 'oct', kid: 'h2', k: b64u(sec) }] }) });
  ok(/VALID SIGNATURE: YES \(verified with key kid=h2/.test(r), 'W7: HS256 oct key by kid');
  // inspector uses the same selection
  r = await applyOperation('jwt_inspect', tED, { viewersJwtKey: jwks });
  ok(/verified with key kid=e1/.test(typeof r === 'string' ? r : JSON.stringify(r)), 'W7: JWT inspector picks key by kid');
}

// ---- report ----
console.log(`\n${'='.repeat(50)}`);
console.log(`JWT/cookie tests: ${pass} passed, ${fail} failed`);
if (failures.length) { console.log('Failures:'); failures.forEach(f => console.log('  - ' + f)); }
await server.close();
process.exit(fail ? 1 : 0);
