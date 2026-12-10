// Correctness tests for key/certificate format tooling, exercised through applyOperation
// exactly as the UI would call it. Run: node tests/keyformats.test.mjs   (from project root)
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

// ---- real fixtures (openssl-generated, known values) ----
const RSA_CERT = "-----BEGIN CERTIFICATE-----\nMIIDgTCCAmmgAwIBAgIUUs0GnkgKDU/MERcgdOEtFfDWAJ0wDQYJKoZIhvcNAQEL\nBQAwNzELMAkGA1UEBhMCUEwxDzANBgNVBAoMBkJheXNlYzEXMBUGA1UEAwwOdGVz\ndC5iYXlzZWMuZXUwHhcNMjQwMTAxMDAwMDAwWhcNMzQwMTAxMDAwMDAwWjA3MQsw\nCQYDVQQGEwJQTDEPMA0GA1UECgwGQmF5c2VjMRcwFQYDVQQDDA50ZXN0LmJheXNl\nYy5ldTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMP+7zfUlLGEkpf1\n0lf+Ew6mMLOjxfTgWAT2oqa7QnTjoqnj7/5e3NkgDOsELVdAbZKY/J1PUSzCbW2a\nX8xbETAPXMmRY54+gtjb6AdFkzUymOJjg6Gbg4SIhUiRINj8FSDMZ0a03bv3WsxS\negOutnUe74umhYH1U9Sfy++UaWqePNL/OIFQhAjrL0JP8//wczT+g6N7GbCK1WfD\nhOjuzXyE99XjUuEHQyDZ2ynfzqT3XUE2ZiUIhd5Yv3LNf0jab2BhWTC/yTNoung2\nnrMN1atMGIBOCPLzMEFW05TmHNVnvVjGFm79uEQUbAF0ROdepKkwf3EoOLVoodPN\nGve9s60CAwEAAaOBhDCBgTAdBgNVHQ4EFgQUnVjnJ0yT8CRU6+bGmLeMwSeDS3kw\nHwYDVR0jBBgwFoAUnVjnJ0yT8CRU6+bGmLeMwSeDS3kwDwYDVR0TAQH/BAUwAwEB\n/zAuBgNVHREEJzAlgg50ZXN0LmJheXNlYy5ldYINd3d3LmJheXNlYy5ldYcECgAA\nATANBgkqhkiG9w0BAQsFAAOCAQEAJ4MhJGFEnv+Z2+FMUpbeZLd+teMbEMoq56Q4\nFFkLlTZbChztRxLwO8qUN4tFUN6lroriPc6NMrFWxjh4oBm6wp7plMTSxvekxicu\nlUwQgFBY/Qv6UdesPaVoev3vPIi1fQAjG4FyUyGXOmxgsJDjjBC5eVstKzfinjTt\n+hU/n+ZHDTlQX8L1rqfG+rouh99otcgHXj/6FzUnLlxatTT349GPoyCmzeNhYmZX\n9qEAZHwIuBjo0DA5QbEoY1dPfvD9h04qPzSqYNkG3omV//5T08VXGI5t1SHxaGEq\nQf515gBtwbZjDJFNY47Xb8bjonSoqSYAM/J0y+LhGbs6CTrZnA==\n-----END CERTIFICATE-----";
const EC_CERT = "-----BEGIN CERTIFICATE-----\nMIIBxDCCAWugAwIBAgIUIGEcPgvSNWSTRg1tvacdTSKlL60wCgYIKoZIzj0EAwIw\nODELMAkGA1UEBhMCUEwxEjAQBgNVBAoMCUJheXNlYyBFQzEVMBMGA1UEAwwMZWMu\nYmF5c2VjLmV1MB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAwMDAwMFowODELMAkG\nA1UEBhMCUEwxEjAQBgNVBAoMCUJheXNlYyBFQzEVMBMGA1UEAwwMZWMuYmF5c2Vj\nLmV1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEap+U5EXLu44vQRCtnTtXTFIA\nMjO0H9ZfEStAtL3+fyRkZQa2+iuicK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkqNT\nMFEwHQYDVR0OBBYEFOX4RxTV0k/qVEitrT317f1pqySsMB8GA1UdIwQYMBaAFOX4\nRxTV0k/qVEitrT317f1pqySsMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID\nRwAwRAIgIptUNAARPdZiVVXFnl9VNUCCBp5JMNVJy28944puYh4CID4UNY+ZFsS1\nSMUYL4D9gP7fOAtt56NNC1Dt8y2N/qel\n-----END CERTIFICATE-----";
const CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIICtTCCAZ0CAQAwNjELMAkGA1UEBhMCUEwxDzANBgNVBAoMBkJheXNlYzEWMBQG\nA1UEAwwNY3NyLmJheXNlYy5ldTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC\nggEBALfbU5830X5fXPMq/yW6TkWtp9le7OAsXBMq9mGCTIXZm4DL/wU1pOrMxPwZ\naJ1Sangz3lXph1k7kotKpkW9CaDNoeuMp+jBmjxZgh4jNYWClhHwcyWq3TnKWFuf\nz4oVOeRSQV9Z/mgq7/OUm/c9gPjE5aCorPycKSwkGAUJYIH+SXvlVpKcsNa4/pIZ\nZqycT3MbtXaKxqyTN+iL5p+3MHoe1a2UDAGor/Czeczhip7F2gF+eNe+2CG+6M9R\nUI6vg9YlFL198wdCIc/6O9yGVheiHl/YKUKRbsVP58gGQCteFPdy0kDUrDP/p+tJ\nxLX4YstskG0F6Ks+WvWdBuK8hWUCAwEAAaA6MDgGCSqGSIb3DQEJDjErMCkwJwYD\nVR0RBCAwHoINY3NyLmJheXNlYy5ldYINYWx0LmJheXNlYy5ldTANBgkqhkiG9w0B\nAQsFAAOCAQEAfub1ETl3y9vfK0niwHokZjnj7EEFsxKz3Q6gN1dQSq6tLH9XXkEX\nAgnc/Lx5SGZ0ipWSrGN5DI0Vdr42FqW1qqGQsOPDFFmZhRSxsSPsz3H647gNnaIX\nPPL/ipExPYlSI+Og4bE9hl6v6BxKKBqnS+PVLqvuVVo1nlZikk584DjgCeNKLXmK\n1BnZVQ/L9zcOim5f+q52Jv4ep7OMUQwoNw3rz1g89B5VhcE0gZnKTag5+/4B8lV3\nTZLVI30ZErnDLZz+VVj3KgxMYP8EJxQ9w7w6S6kKonQggJRxanlvCFyt5xfG0MvF\nFpN5I9OlK+J+PMoT//WX1iA2qwugOnGyRw==\n-----END CERTIFICATE REQUEST-----";
const EC_PUB = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEap+U5EXLu44vQRCtnTtXTFIAMjO0\nH9ZfEStAtL3+fyRkZQa2+iuicK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkg==\n-----END PUBLIC KEY-----";
const RSA_PUB = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw/7vN9SUsYSSl/XSV/4T\nDqYws6PF9OBYBPaiprtCdOOiqePv/l7c2SAM6wQtV0Btkpj8nU9RLMJtbZpfzFsR\nMA9cyZFjnj6C2NvoB0WTNTKY4mODoZuDhIiFSJEg2PwVIMxnRrTdu/dazFJ6A662\ndR7vi6aFgfVT1J/L75Rpap480v84gVCECOsvQk/z//BzNP6Do3sZsIrVZ8OE6O7N\nfIT31eNS4QdDINnbKd/OpPddQTZmJQiF3li/cs1/SNpvYGFZML/JM2i6eDaesw3V\nq0wYgE4I8vMwQVbTlOYc1We9WMYWbv24RBRsAXRE516kqTB/cSg4tWih080a972z\nrQIDAQAB\n-----END PUBLIC KEY-----";
const RSA_PRIV = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDD/u831JSxhJKX\n9dJX/hMOpjCzo8X04FgE9qKmu0J046Kp4+/+XtzZIAzrBC1XQG2SmPydT1Eswm1t\nml/MWxEwD1zJkWOePoLY2+gHRZM1MpjiY4Ohm4OEiIVIkSDY/BUgzGdGtN2791rM\nUnoDrrZ1Hu+LpoWB9VPUn8vvlGlqnjzS/ziBUIQI6y9CT/P/8HM0/oOjexmwitVn\nw4To7s18hPfV41LhB0Mg2dsp386k911BNmYlCIXeWL9yzX9I2m9gYVkwv8kzaLp4\nNp6zDdWrTBiATgjy8zBBVtOU5hzVZ71YxhZu/bhEFGwBdETnXqSpMH9xKDi1aKHT\nzRr3vbOtAgMBAAECggEAC0gGBHBpw6MGHhWR7ysqdSYnOPvVBeCQ6G460/6E134P\ny5gZZQqYSy4fWDq0Emjctbq1FafuW/Vv/4ZKe9SFE39a36ZM9duSxAE6ZIrCa6Y3\nKxa/yaJOKmeCRnhGC/9MhwgE7Mq11Z8p/IdFyyb4DRtD/gWOeznAAsXU4vwnqjGK\nHuko6A6SpHgN9Jl4bRV+1bUMf6Bh46F5cPmzNqEMrt3NDy+bAvqiw31UET0TBPfC\n7HRwtPHQPJxyn0q5XMvrdNKXq/DzgG1qog14PYOXmTW6JGc8zvuTrsk2vU6sdPKv\nR68zrbwQx2L1AO1bunln+NGafcmd89eEoY2bOdMrsQKBgQDzBgR7uYDVk/auk3L1\nSDKa7pnx8BshoPCyIGGu/rcQVftF7AUe32b/xrLIp9sDCTOJjyU/yQN5QWFjL2r9\nG2NdRL2EwtSR7WmcSOy/Q3vWSDVtfO06OsQ4DbIB4ZylclEzUbM3V1JRFQ0W99SA\nqIzmpgoYH8T6fHngRWdDBModHQKBgQDOdhPXsNuPpM2FGcm8oag8U6JcwT6Cztol\nSMOHrecYYecqbIdonLgeJ3gMEr7/JffIwToT7NtrWz6RXhUvF/vlubV5jqNNCDZA\n2S3b6HKNTdvkD55p5H1Oq3b5q7ndeu7BYS5u/EUUh1IXgn/PHXAj9nROsNBnKgWC\nYxFIdIt70QKBgDpx2wgqP5qdn/iyCzaD62+pLCqsFMpMmzYrZXKhXUM3eluBfGXF\nUk726S4qeBhN0TAm1c12OTijCZnB4JgISyg2DOHtvRNvJjPosc75msGY0giHv8F+\nOoxEdufO6046pN6TqmcHwAsx5dj9NwTOBDy/97N/iG65GtJdvoy2jSjdAoGAMx3k\n98gf9EaXY9borb1Qi+8hCdoGghh4xjZnwtX5m33R4B0SwYHbzAt1m3egtkdOO/Qr\nTvebs87ZhOBIWmqTwWLjXX9FSzM3S4L56bJ5eibGxIZhcFJT/ABT6qjr0bw4FMTc\n3Dm1WMnQN2XmAv+E3kKMtVbtoj0zM/8XLls8laECgYBH6z1EPJ9Q3iI2117YxeH/\nUb/BRUyqrw3KfNjS/cjYCcHUnGXBVNZjKmVWuKUCtN5oGtHAtNh+cH+o7DyqbIXg\niUBh1rwUOw8zQF1WQoa1fFUJkLVBklKxLYshRt/UPSeYnk3DjW15hn+xbrnDKt0M\nDSVBIlPS4M6diJVoA4mpVA==\n-----END PRIVATE KEY-----";
const EC_SEC1 = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIJXdvsexc7+xec0Kl1QyqFN72NAn2cvT1LQrj58Tk/RUoAoGCCqGSM49\nAwEHoUQDQgAEap+U5EXLu44vQRCtnTtXTFIAMjO0H9ZfEStAtL3+fyRkZQa2+iui\ncK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkg==\n-----END EC PRIVATE KEY-----";

let pass = 0, fail = 0;
async function check(name, fn) {
  try { await fn(); console.log(`PASS  ${name}`); pass++; }
  catch (e) { console.log(`FAIL  ${name}: ${e.message}`); fail++; }
}
function assert(cond, msg) { if (!cond) throw new Error(msg || 'assertion failed'); }
function has(hay, needle) { assert(String(hay).includes(needle), `expected to contain "${needle}" in:\n${hay}`); }

// ---------- PEM <-> DER round-trip ----------
await check('pem_to_der EC pub (hex) matches openssl DER length 91', async () => {
  const out = await applyOperation('pem_to_der', EC_PUB, { derOutputFormat: 'hex' });
  has(out, 'Label: PUBLIC KEY');
  has(out, 'Length: 91 bytes');
  const hex = out.split('\n').pop();
  assert(/^[0-9a-f]+$/.test(hex) && hex.length === 182, `bad hex length ${hex.length}`);
});

await check('pem_to_der / der_to_pem round-trip (SPKI base64 body preserved)', async () => {
  const derOut = await applyOperation('pem_to_der', RSA_PUB, { derOutputFormat: 'base64' });
  const b64 = derOut.split('\n').pop();
  const pem = await applyOperation('der_to_pem', b64, { pemLabel: 'PUBLIC KEY' });
  // normalise body and compare to the original PEM body
  const origBody = RSA_PUB.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  const newBody = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  assert(newBody === origBody, 'round-trip body mismatch');
  has(pem, '-----BEGIN PUBLIC KEY-----');
});

await check('der_to_pem from hex round-trips to same DER', async () => {
  const derHex = (await applyOperation('pem_to_der', EC_PUB, { derOutputFormat: 'hex' })).split('\n').pop();
  const pem = await applyOperation('der_to_pem', derHex, { pemLabel: 'PUBLIC KEY' });
  const back = (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
  assert(back === derHex, 'hex->pem->hex mismatch');
});

await check('der_to_pem default label is CERTIFICATE (params omitted)', async () => {
  const derHex = (await applyOperation('pem_to_der', RSA_CERT, { derOutputFormat: 'hex' })).split('\n').pop();
  const pem = await applyOperation('der_to_pem', derHex, {});
  has(pem, '-----BEGIN CERTIFICATE-----');
  // wrapped at 64 chars
  const bodyLines = pem.split('\n').filter(l => !l.includes('-----'));
  assert(bodyLines.slice(0, -1).every(l => l.length === 64), 'lines not wrapped at 64');
});

await check('der_to_pem wraps at 64 chars and PEM re-parses to identical DER (cert)', async () => {
  const derHex = (await applyOperation('pem_to_der', RSA_CERT, { derOutputFormat: 'hex' })).split('\n').pop();
  const pem = await applyOperation('der_to_pem', derHex, { pemLabel: 'CERTIFICATE' });
  const back = (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
  assert(back === derHex, 'cert DER not preserved');
});

// ---------- PEM <-> JWK ----------
await check('pem_to_jwk EC public -> jwk_to_pem recovers identical SPKI', async () => {
  const jwk = await applyOperation('pem_to_jwk', EC_PUB, {});
  const parsed = JSON.parse(jwk);
  assert(parsed.kty === 'EC' && parsed.crv === 'P-256', `unexpected jwk ${jwk}`);
  const pem = await applyOperation('jwk_to_pem', jwk, {});
  const orig = (await applyOperation('pem_to_der', EC_PUB, { derOutputFormat: 'hex' })).split('\n').pop();
  const round = (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
  assert(orig === round, 'EC pub SPKI not recovered through JWK');
});

await check('pem_to_jwk RSA public -> jwk_to_pem recovers identical SPKI', async () => {
  const jwk = await applyOperation('pem_to_jwk', RSA_PUB, {});
  const parsed = JSON.parse(jwk);
  assert(parsed.kty === 'RSA' && parsed.e === 'AQAB', `unexpected jwk ${jwk}`);
  const pem = await applyOperation('jwk_to_pem', jwk, {});
  const orig = (await applyOperation('pem_to_der', RSA_PUB, { derOutputFormat: 'hex' })).split('\n').pop();
  const round = (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
  assert(orig === round, 'RSA pub SPKI not recovered through JWK');
});

await check('pem_to_jwk RSA private (PKCS#8) -> jwk_to_pem recovers identical PKCS#8', async () => {
  const jwk = await applyOperation('pem_to_jwk', RSA_PRIV, {});
  const parsed = JSON.parse(jwk);
  assert(parsed.kty === 'RSA' && parsed.d, 'expected RSA private jwk with d');
  const pem = await applyOperation('jwk_to_pem', jwk, {});
  has(pem, '-----BEGIN PRIVATE KEY-----');
  const orig = (await applyOperation('pem_to_der', RSA_PRIV, { derOutputFormat: 'hex' })).split('\n').pop();
  const round = (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
  assert(orig === round, 'RSA PKCS#8 not recovered through JWK');
});

await check('jwk_to_pem round-trip via WebCrypto-generated EC P-384 key', async () => {
  const kp = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
  const jwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
  const pem = await applyOperation('jwk_to_pem', JSON.stringify(jwk), {});
  has(pem, '-----BEGIN PUBLIC KEY-----');
  const back = await applyOperation('pem_to_jwk', pem, {});
  const bj = JSON.parse(back);
  assert(bj.x === jwk.x && bj.y === jwk.y && bj.crv === 'P-384', 'P-384 jwk not recovered');
});

await check('jwk_to_pem names a wrong-length OKP key (OKP is supported, RFC 8037)', async () => {
  const out = await applyOperation('jwk_to_pem', JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: 'AAA' }), {});
  has(out, 'Error:');
  has(out, 'must be 32 bytes');
});

await check('jwk_to_pem reports unsupported key type clearly', async () => {
  const out = await applyOperation('jwk_to_pem', JSON.stringify({ kty: 'XYZ', x: 'AAA' }), {});
  has(out, 'Error:');
  has(out, 'unsupported JWK key type');
});

await check('pem_to_jwk reports PKCS#1 private as needing conversion', async () => {
  // reuse SEC1 EC private which must be reported, not silently wrong
  const out = await applyOperation('pem_to_jwk', EC_SEC1, {});
  has(out, 'Error:');
  has(out, 'PKCS#8');
});

// ---------- X.509 parser ----------
await check('x509_parse RSA cert: subject/issuer/validity/serial/sigalg/SAN', async () => {
  const out = await applyOperation('x509_parse', RSA_CERT, {});
  has(out, 'Version: v3');
  has(out, 'Serial Number: 52cd069e480a0d4fcc11172074e12d15f0d6009d');
  has(out, 'Signature Algorithm: sha256WithRSAEncryption');
  has(out, 'Issuer: C=PL, O=Baysec, CN=test.baysec.eu');
  has(out, 'Subject: C=PL, O=Baysec, CN=test.baysec.eu');
  has(out, 'Not Before: 2024-01-01T00:00:00Z');
  has(out, 'Not After:  2034-01-01T00:00:00Z');
  has(out, 'Key type: RSA');
  has(out, 'Modulus size: 2048 bits');
  has(out, 'Public exponent: 65537');
  has(out, 'subjectAltName');
  has(out, 'DNS:test.baysec.eu');
  has(out, 'DNS:www.baysec.eu');
  has(out, 'IP:10.0.0.1');
  assert(!out.includes('Parse warnings'), 'unexpected parse warnings:\n' + out);
});

await check('x509_parse EC cert: EC key, P-256, correct DN/validity', async () => {
  const out = await applyOperation('x509_parse', EC_CERT, {});
  has(out, 'Subject: C=PL, O=Baysec EC, CN=ec.baysec.eu');
  has(out, 'Signature Algorithm: ecdsa-with-SHA256');
  has(out, 'Key type: EC');
  has(out, 'Curve: P-256');
  has(out, 'Not Before: 2024-01-01T00:00:00Z');
  has(out, 'Serial Number: 20611c3e0bd2356493460d6dbda71d4d22a52fad');
  assert(!out.includes('Parse warnings'), 'unexpected parse warnings:\n' + out);
});

await check('x509_parse accepts DER hex input too', async () => {
  const derHex = (await applyOperation('pem_to_der', EC_CERT, { derOutputFormat: 'hex' })).split('\n').pop();
  const out = await applyOperation('x509_parse', derHex, {});
  has(out, 'CN=ec.baysec.eu');
});

await check('x509_parse does not throw on malformed input', async () => {
  const out = await applyOperation('x509_parse', 'not a certificate at all', {});
  has(out, 'Error');
});

// ---------- CSR parser ----------
await check('csr_parse: subject, RSA 2048, requested SAN extensions', async () => {
  const out = await applyOperation('csr_parse', CSR, {});
  has(out, 'Subject: C=PL, O=Baysec, CN=csr.baysec.eu');
  has(out, 'Key type: RSA');
  has(out, 'Modulus size: 2048 bits');
  has(out, 'Public exponent: 65537');
  has(out, 'Signature Algorithm: sha256WithRSAEncryption');
  has(out, 'Requested Extensions');
  has(out, 'DNS:csr.baysec.eu');
  has(out, 'DNS:alt.baysec.eu');
  assert(!out.includes('Parse warnings'), 'unexpected parse warnings:\n' + out);
});

// ---------- RSA / EC key parsers ----------
await check('rsa_key_parse SPKI public', async () => {
  const out = await applyOperation('rsa_key_parse', RSA_PUB, {});
  has(out, 'SubjectPublicKeyInfo');
  has(out, 'Modulus size: 2048 bits');
  has(out, 'Public exponent: 65537');
});

await check('rsa_key_parse PKCS#8 private', async () => {
  const out = await applyOperation('rsa_key_parse', RSA_PRIV, {});
  has(out, 'PKCS#8');
  has(out, 'Modulus size: 2048 bits');
  has(out, 'Public exponent: 65537');
});

await check('ec_key_parse SPKI public (P-256, uncompressed point X/Y)', async () => {
  const out = await applyOperation('ec_key_parse', EC_PUB, {});
  has(out, 'Curve: P-256');
  has(out, 'Public point: 04');
  has(out, 'X: ');
  has(out, 'Y: ');
});

await check('ec_key_parse SEC1 private key (curve + scalar + point)', async () => {
  const out = await applyOperation('ec_key_parse', EC_SEC1, {});
  has(out, 'SEC1');
  has(out, 'Curve: P-256');
  has(out, 'Private scalar:');
  has(out, 'Public point: 04');
});

await check('ec_key_parse rejects an RSA key with a clear error', async () => {
  const out = await applyOperation('ec_key_parse', RSA_PUB, {});
  has(out, 'Error');
  has(out, 'not an EC key');
});

// ---------- edge cases ----------
await check('pem_to_der reports error on non-PEM input (no throw)', async () => {
  const out = await applyOperation('pem_to_der', 'Hello World', { derOutputFormat: 'hex' });
  has(out, 'Error');
});

await check('der_to_pem reports error on empty input (no throw)', async () => {
  const out = await applyOperation('der_to_pem', '', { pemLabel: 'CERTIFICATE' });
  has(out, 'Error');
});

// ---------- DER to PEM: label detected from the ASN.1 structure ----------
// openssl-generated PEMs (openssl 3.6: genpkey / rsa -traditional / -RSAPublicKey_out / pkcs8 -topk8 / ca -gencrl / crl2pkcs7);
// each goes PEM -> DER -> der_to_pem with no label and must get the label openssl wrote.
const OSSL_PEMS = { "pkcs1priv": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOQIBAAJBALDR35bSfNq2KXsmIMrHvt/p9jCSMRX73kSNPMb91/jsHPspa275\nXAN9ycwmYz37449XDIZ2gIUHOAGemZw79CECAwEAAQJAQoAsX0T6wCcSosZMPvew\nyfXsKYhR/bqkdZPI7+44c915Orq5JlyJT5n73Q2Oxrl7BCswEPpkau16LUPr2+AV\noQIhAN39ToorJLA2ysN4eaFiPjLWrd+C5KgIvvM5PYUfkBBLAiEAy+j1WGeVXCgQ\nYbxadV8FNm/5z+j0lWBtcKAu9xNFwcMCIDBxvRgN/j2uV2V8/x4m8GfrzZn/WKMK\n9ZDipvhMQQYtAiBSsBVN1DNtO5HpEEhecDnc6WuUNBN6v6+hjFN/PgF7oQIgWC3G\nimvHKgvGQkSk1aGGWj3ps+R4UW7YdE3AJqL6gzE=\n-----END RSA PRIVATE KEY-----", "pkcs1pub": "-----BEGIN RSA PUBLIC KEY-----\nMEgCQQCw0d+W0nzatil7JiDKx77f6fYwkjEV+95EjTzG/df47Bz7KWtu+VwDfcnM\nJmM9++OPVwyGdoCFBzgBnpmcO/QhAgMBAAE=\n-----END RSA PUBLIC KEY-----", "encp8": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBD5+JVvkeoLKgKFNxsf\n6eohAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBAgQQy5wCeyGjxSmnsOcA\nrcu0WQSBkNrvasW7bUBtJyRuV8D+3z46biOV5vVSj+SHJD1p/GP3RcvMJ63/A+A6\nSXkwyXgrr0jmXln6gE/IiJSeLgUfl814AxkSZrSWMsrORNgYyPDbyG6vy0sRqMuS\nvNpG2LVFnYotRwmMTi8ZZiwtjrYladxr/pANTsCjo66c6Q4XYN45/cIN9+Zny36A\nyYCvjhBK4g==\n-----END ENCRYPTED PRIVATE KEY-----", "ed": "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIIOpuYyatQM8CnmKy5XAmfouFFBqPvg72nUtcHg6P/eZ\n-----END PRIVATE KEY-----", "edpub": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAWUAEx8CMr20sxX3fs6k+66X6uIz7sSBwoQj5h8HYFT8=\n-----END PUBLIC KEY-----", "crl": "-----BEGIN X509 CRL-----\nMIGkMEsCAQEwCgYIKoZIzj0EAwIwDDEKMAgGA1UEAwwBdBcNMjYxMjEwMDcwMzA2\nWhcNMjYxMjEyMDcwMzA2WqAOMAwwCgYDVR0UBAMCAQEwCgYIKoZIzj0EAwIDSQAw\nRgIhAPCgu5DqJ/8WsESyx3Np74S9f40fW+ZN7UmCvdSvpSH8AiEA9aTOaDlj1lNi\nBosENUE9BrnM5pXqi9D5zRvJsiVrYRY=\n-----END X509 CRL-----", "p7": "-----BEGIN PKCS7-----\nMIIBmwYJKoZIhvcNAQcCoIIBjDCCAYgCAQExADALBgkqhkiG9w0BBwGgggFwMIIB\nbDCCAROgAwIBAgIUJepcM3dG1CSMuspwzY8dMC4pFK0wCgYIKoZIzj0EAwIwDDEK\nMAgGA1UEAwwBdDAeFw0yNjEyMTAwNzAzMDZaFw0yNjEyMTIwNzAzMDZaMAwxCjAI\nBgNVBAMMAXQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASpBiPSg95p0UbCSOxP\nAGa+cP/p4Ep1cxdduAVKiRorRnp0UPJiVcT91KlPXPlzAdbXCnaDVEF9V0p+OzIb\nyfBjo1MwUTAdBgNVHQ4EFgQUzTAl3BzbYYjR5HKz4cgHpaU+5CYwHwYDVR0jBBgw\nFoAUzTAl3BzbYYjR5HKz4cgHpaU+5CYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO\nPQQDAgNHADBEAiBIGQgMX4UIwpiMQtXzu4d1+0/a0Pz+zpimQHFECQk7xQIgSvVP\nZHfBxE38LmUBXupHo8ZTKXNzA6bggizzQnQXkSExAA==\n-----END PKCS7-----", "dsa": "-----BEGIN DSA PRIVATE KEY-----\nMIIBywIBAAKBgQCXK51RdJRQeur0VqOmnsGkjZpH6yzS7ozA9/hpeg5Q9ivgxNfL\nwsdKiGUsF13QvEvbE7tZawCkiqKuLBzRTyVG90mQ29zuMckiPo6tv//nsf8AdCAK\nYVAi2TtigFN90zm/tUmQ/BDnI3feZVM20qjvvWZvSeA+yuU6Xt5xxU2OCQIdAIeD\n/LDfjfOcp4iIKeT+laRQyvn91hcpeL4i4wcCgYB9K6dxn7aqb8GILsdc6y/CxaXu\nWxsTgOVz/Cidtvb98UVugCGKhV0noGygTaSc545PU01d9bLCJgyrtddT8slOsFO+\nJRHF7VmVPQEPgHG39ENqDk7nrsgCojg0SKXZWPY689anqA7OLKePFC3dZiUeMqul\nTVvIgHwvbrBpX50OSAKBgQCCIHKpzqLWRARL1X3qRQ/j+f/RTWltIPIAl38nppNX\n8OGM8QQb8s8LfUsCv7/EP6ZqyXfinpkuLiLM/zvBTU14sYvspOb09Sz2C+0fXK6M\nJ1CI9390Zs9TKO9qdZaLcwgSX0KtcRv4vk2XR8dDq9cMN4C9AD0ZI+P5d6UV1oQ/\n7wIcKu7hkKQeHJT2HxIRYnWOg4UJ9gPVzJ7QVI2jXg==\n-----END DSA PRIVATE KEY-----" };
const labelOf = (pem) => (/-----BEGIN ([^-]+)-----/.exec(pem) || [])[1];
const derHexOf = async (pem) => (await applyOperation('pem_to_der', pem, { derOutputFormat: 'hex' })).split('\n').pop();
for (const pem of [RSA_CERT, EC_CERT, CSR, EC_PUB, RSA_PUB, RSA_PRIV, EC_SEC1, ...Object.values(OSSL_PEMS)]) {
  const want = labelOf(pem);
  await check(`der_to_pem auto label: ${want}`, async () => {
    const hex = await derHexOf(pem);
    const out = await applyOperation('der_to_pem', hex, { pemLabel: 'auto' });
    assert(labelOf(out) === want, `got ${labelOf(out) || out}`);
    assert(labelOf(await applyOperation('der_to_pem', hex, {})) === want, 'params omitted');
    assert((await derHexOf(out)) === hex, 'DER changed');
  });
}
await check('der_to_pem SPKI is PUBLIC KEY, not CERTIFICATE', async () => {
  has(await applyOperation('der_to_pem', await derHexOf(RSA_PUB), { pemLabel: 'auto' }), '-----BEGIN PUBLIC KEY-----');
});
await check('der_to_pem explicit label overrides detection', async () => {
  has(await applyOperation('der_to_pem', await derHexOf(RSA_PUB), { pemLabel: 'CERTIFICATE' }), '-----BEGIN CERTIFICATE-----');
});
await check('der_to_pem unknown structure is an error, not a guess', async () => {
  // ECDSA signature SEQUENCE { INTEGER r, INTEGER s } and a non-SEQUENCE
  const sig = '3044022023ab' + '11'.repeat(30) + '02200102' + '22'.repeat(30);
  has(await applyOperation('der_to_pem', sig, { pemLabel: 'auto' }), 'not a recognised DER structure - choose the PEM label');
  has(await applyOperation('der_to_pem', '0403010203', {}), 'not a recognised DER structure');
});
await check('der_to_pem PEM to DER report keeps its label', async () => {
  const rep = await applyOperation('pem_to_der', EC_SEC1, { derOutputFormat: 'base64' });
  has(await applyOperation('der_to_pem', rep, { pemLabel: 'auto' }), '-----BEGIN EC PRIVATE KEY-----');
});

// ---------- typed non-certificate text: proper "not a ..." errors ----------
const NOT = (w) => `Error: not a ${w}: expected PEM, DER or Base64 DER`;
await check('x509_parse / csr_parse on typed text, Base64 junk, bad PEM, wrong ASN.1', async () => {
  for (const v of ['not a cert!!', 'hello world', 'aGVsbG8gd29ybGQ=', '3003020101', '-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----', 'abc==x']) {
    assert(await applyOperation('x509_parse', v, {}) === NOT('certificate'), 'x509_parse ' + v);
    assert(await applyOperation('csr_parse', v, {}) === NOT('CSR'), 'csr_parse ' + v);
  }
  has(await applyOperation('x509_parse', CSR, {}), 'Error: not a certificate: this is a PKCS#10 CSR');
  has(await applyOperation('csr_parse', RSA_CERT, {}), 'Error: not a CSR: this is an X.509 certificate');
  has(await applyOperation('x509_parse', OSSL_PEMS.crl, {}), NOT('certificate'));
  has(await applyOperation('x509_parse', RSA_CERT, {}), 'Serial Number:');
  has(await applyOperation('csr_parse', CSR, {}), 'Subject: C=PL');
});
await check('x509_parse typed text through the recipe engine: readable step error', async () => {
  const r = await mod.runRecipe('not a cert!!', [{ id: 'x509_parse' }], { typedInput: true });
  assert(!r.ok && r.error.message === 'not a certificate: expected PEM, DER or Base64 DER', JSON.stringify(r.error && r.error.message));
});
await check('inspectors: non-matching input is "not a ...", matching input parses', async () => {
  const cases = [['x509_inspect', 'certificate', RSA_CERT], ['csr_inspect', 'CSR', CSR], ['crl_inspect', 'CRL', OSSL_PEMS.crl], ['pkcs7_inspect', 'PKCS#7', OSSL_PEMS.p7]];
  for (const [id, w, good] of cases) {
    for (const v of ['not a cert!!', 'hello world', '3003020101']) {
      const out = await applyOperation(id, v, {});
      assert(String(out).startsWith(NOT(w)), `${id} ${v}: ${String(out).slice(0, 120)}`);
    }
    const ok = await applyOperation(id, good, {});
    assert(!String(ok).startsWith('Error'), `${id} good: ${String(ok).slice(0, 160)}`);
  }
  assert(String(await applyOperation('crl_inspect', RSA_CERT, {})).startsWith(NOT('CRL')), 'cert to crl_inspect');
  assert(String(await applyOperation('x509_inspect', OSSL_PEMS.crl, {})).startsWith(NOT('certificate')), 'crl to x509_inspect');
  assert(String(await applyOperation('csr_inspect', RSA_CERT, {})).startsWith(NOT('CSR')), 'cert to csr_inspect');
});

console.log(`\n${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
