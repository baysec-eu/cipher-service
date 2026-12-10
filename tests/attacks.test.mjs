// Correctness tests for the crypto attack / misuse toolkit (crypto_attacks).
// Every attack is verified by CONSTRUCTING a vulnerable case with independent
// ground truth (Node crypto, @noble) and recovering the secret through
// applyOperation exactly as the UI dispatches it.
//
//   node tests/attacks.test.mjs

import { createServer } from 'vite';
import { webcrypto, createHash } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;
const { p256 } = await server.ssrLoadModule('@noble/curves/nist.js');

let pass = 0, fail = 0;
const fails = [];
function ok(cond, name, detail) {
  if (cond) { pass++; }
  else { fail++; fails.push(name + (detail ? ` :: ${detail}` : '')); console.log('FAIL:', name, detail || ''); }
}
const line = (out, prefix) => String(out).split('\n').find((l) => l.trim().startsWith(prefix)) || '';
const grab = (out, prefix) => { const l = line(out, prefix); const i = l.indexOf(':'); return i >= 0 ? l.slice(i + 1).trim() : ''; };

const toHexBytes = (buf) => Buffer.from(buf).toString('hex');

// ===========================================================================
// 1. Hash length-extension (MD5 / SHA-1 / SHA-256 / SHA-512)
// ===========================================================================
for (const [algo, nodeAlgo] of [['md5', 'md5'], ['sha1', 'sha1'], ['sha256', 'sha256'], ['sha512', 'sha512']]) {
  const secret = Buffer.from('TOPSECRETKEY!');
  const message = Buffer.from('amount=100&to=alice');
  const append = '&to=attacker&admin=1';
  const known = createHash(nodeAlgo).update(Buffer.concat([secret, message])).digest('hex');
  const origLen = secret.length + message.length;

  const out = await applyOperation('hash_length_extension', message.toString('latin1'), {
    knownHash: known, originalLength: origLen, appendData: append, hashAlgo: algo, appendFormat: 'text',
  });
  const forged = grab(out, 'Forged hash');
  const glueHex = (line(out, 'hex    : ') || '').split(':')[1].trim(); // first "hex :" line = glue
  // independent ground truth: H(secret || message || glue || append)
  const glue = Buffer.from(glueHex, 'hex');
  const direct = createHash(nodeAlgo).update(Buffer.concat([secret, message, glue, Buffer.from(append)])).digest('hex');
  ok(forged === direct, `length-extension ${algo}: forged hash matches H(secret||msg||glue||append)`, `${forged} vs ${direct}`);
}
// defaults path (params omitted except required): algorithm defaults to sha256
{
  const secret = Buffer.from('k');
  const message = Buffer.from('data');
  const known = createHash('sha256').update(Buffer.concat([secret, message])).digest('hex');
  const out = await applyOperation('hash_length_extension', message.toString('latin1'), {
    knownHash: known, originalLength: secret.length + message.length, appendData: 'X',
  });
  ok(line(out, 'Forged hash').length > 0, 'length-extension: defaults (sha256, text append) produce a forged hash');
}

// ===========================================================================
// 2. ECB detector
// ===========================================================================
{
  const block = '00112233445566778899aabbccddeeff';
  const ecbCt = block + 'ffeeddccbbaa99887766554433221100' + block; // repeated block
  const out1 = await applyOperation('ecb_detect', ecbCt, { ecbBlockSize: 16 });
  ok(line(out1, 'VERDICT').includes('likely ECB'), 'ecb_detect: flags repeated 16-byte blocks');

  const randomCt = '0123456789abcdeffedcba9876543210aabbccddeeff00112233445566778899';
  const out2 = await applyOperation('ecb_detect', randomCt, {}); // default block size
  ok(line(out2, 'VERDICT').includes('not detectable'), 'ecb_detect: no false positive on non-repeating ciphertext (defaults)');
}

// ===========================================================================
// 3. CBC bit-flip (verified with Web Crypto AES-CBC)
// ===========================================================================
{
  const { cbc } = await server.ssrLoadModule('@noble/ciphers/aes.js');
  const key = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const iv = new Uint8Array(16);
  const pt = Buffer.from('comment1=aaaaaaa;userid=0;padxxx'); // 32 bytes, 2 blocks
  const ct = cbc(key, iv).encrypt(pt);
  const known = ';userid=0;padxxx';   // block 1 plaintext (bytes 16..31)
  const desired = ';userid=1;padxxx';
  const priorHex = toHexBytes(ct.subarray(0, 16)); // ciphertext block 0 = prior of block 1

  const out = await applyOperation('cbc_bitflip', known, { desiredText: desired, priorBlock: priorHex, bitflipFormat: 'text' });
  const modHex = grab(out, 'Modified prior/IV');
  const newCt = Uint8Array.from(ct);
  newCt.set(Buffer.from(modHex, 'hex'), 0);
  const dec = cbc(key, iv, { disablePadding: true }).decrypt(newCt);
  const block1 = Buffer.from(dec.subarray(16, 32)).toString('latin1');
  ok(block1 === desired, 'cbc_bitflip: flipped prior block yields the desired plaintext', `${block1}`);
}

// ===========================================================================
// 4. CBC padding-oracle (simulated) - recovers a known plaintext
// ===========================================================================
{
  const secret = 'Secret flag: baysec{padding_oracle_demo}!';
  const out = await applyOperation('padding_oracle_sim', secret, { oracleKey: '000102030405060708090a0b0c0d0e0f' });
  ok(line(out, 'SUCCESS').length > 0, 'padding_oracle_sim: recovers plaintext via boolean oracle (named key)');
  ok(grab(out, 'Recovered (text)') === secret, 'padding_oracle_sim: recovered text equals the original', grab(out, 'Recovered (text)'));
  const out2 = await applyOperation('padding_oracle_sim', 'default key path demo', {}); // omitted key -> demo key
  ok(line(out2, 'SUCCESS').length > 0, 'padding_oracle_sim: works with default (omitted) key');
}

// ===========================================================================
// 5. RSA attack suite
// ===========================================================================
function modpow(b, e, m) { b %= m; let r = 1n; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
function egcd(a, b) { let [or, r] = [a, b], [os, s] = [1n, 0n], [ot, t] = [0n, 1n]; while (r) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; [ot, t] = [t, ot - q * t]; } return [or, os, ot]; }
function inv(a, m) { const [g, x] = egcd(((a % m) + m) % m, m); return ((x % m) + m) % m; }

// fermat (close primes) + decrypt
{
  const p = 1000000000000000000000000000057n, q = 1000000000000000000000000000099n;
  const n = p * q, e = 65537n, d = inv(e, (p - 1n) * (q - 1n)), m = 0x4869n, c = modpow(m, e, n);
  const out = await applyOperation('rsa_attacks', '', { rsaMode: 'fermat', rsaN: n.toString(), rsaE: e.toString(), rsaC: c.toString() });
  ok(grab(out, 'Decrypted m (hex)') === '0x4869', 'rsa fermat: factors close primes and decrypts', out.split('\n').slice(0, 3).join(' | '));
  // n via Input box (omitted rsaN param)
  const out2 = await applyOperation('rsa_attacks', n.toString(), { rsaMode: 'fermat' });
  ok(line(out2, 'p = ').length > 0, 'rsa fermat: modulus from Input box works');
}
// wiener (small d)
{
  const p = 1000000007n, q = 1000000009n, phi = (p - 1n) * (q - 1n);
  // Wiener needs d < (1/3) n^0.25; for this n (~1e18) that bound is ~10500.
  let d = 5003n; while (egcd(d, phi)[0] !== 1n) d += 2n;
  const e = inv(d, phi), n = p * q;
  const out = await applyOperation('rsa_attacks', '', { rsaMode: 'wiener', rsaN: n.toString(), rsaE: e.toString() });
  const recoveredD = (line(out, 'Recovered d =').split('=')[1] || '').trim();
  ok(recoveredD === d.toString(), 'rsa wiener: recovers small private exponent d', recoveredD);
}
// common modulus
{
  const p = 18446744073709551557n, q = 18446744073709551533n, n = p * q;
  const m = 0x48656c6c6fn, e1 = 3n, e2 = 65537n;
  const c1 = modpow(m, e1, n), c2 = modpow(m, e2, n);
  const out = await applyOperation('rsa_attacks', '', { rsaMode: 'common_modulus', rsaN: n.toString(), rsaE1: e1.toString(), rsaE2: e2.toString(), rsaC1: c1.toString(), rsaC2: c2.toString() });
  ok(grab(out, 'Recovered m (ascii)') === 'Hello', 'rsa common_modulus: recovers shared plaintext', grab(out, 'Recovered m (hex)'));
}
// hastad broadcast
{
  const primes = [15485863n, 15485867n, 32452843n, 32452867n, 49979687n, 49979693n];
  const n1 = primes[0] * primes[1], n2 = primes[2] * primes[3], n3 = primes[4] * primes[5];
  const m = 0x4869n, e = 3n;
  const cs = [modpow(m, e, n1), modpow(m, e, n2), modpow(m, e, n3)];
  const out = await applyOperation('rsa_attacks', '', { rsaMode: 'hastad', rsaE: e.toString(), rsaModuli: [n1, n2, n3].join(','), rsaCts: cs.join(',') });
  ok(grab(out, 'Recovered m (hex)') === '0x4869', 'rsa hastad: CRT + integer root recovers message', grab(out, 'Recovered m (hex)'));
}
// pollard p-1
{
  const p = 7919n, q = 65521n, n = p * q, e = 17n, d = inv(e, (p - 1n) * (q - 1n)), m = 12345n, c = modpow(m, e, n);
  const out = await applyOperation('rsa_attacks', '', { rsaMode: 'pollard_p_minus_1', rsaN: n.toString(), rsaE: e.toString(), rsaC: c.toString(), rsaBound: 2000 });
  ok(grab(out, 'Decrypted m (dec)') === '12345', 'rsa pollard_p_minus_1: factors smooth modulus and decrypts', out.split('\n').slice(0, 4).join(' | '));
}

// ===========================================================================
// 6. ECDSA nonce reuse (sign two messages with the same k, recover d)
// ===========================================================================
{
  const n = p256.Point.Fn.ORDER;
  const mod = (a, m) => ((a % m) + m) % m;
  const d = mod(0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08n, n);
  const k = mod(0xc0ffee0123456789abcdeffedcba98765432100fdeadbeefcafebabe00c0ffeen, n);
  const sha = (s) => BigInt('0x' + createHash('sha256').update(s).digest('hex'));
  const h1 = mod(sha('Pay Alice 100'), n), h2 = mod(sha('Pay Bob 999999'), n);
  const R = p256.Point.BASE.multiply(k), r = mod(R.x, n);
  const s1 = mod(inv(k, n) * (h1 + r * d), n), s2 = mod(inv(k, n) * (h2 + r * d), n);
  // sanity: @noble verifies our hand-built signatures (lowS disabled, prehash off)
  const pub = p256.getPublicKey(Buffer.from(d.toString(16).padStart(64, '0'), 'hex'));
  const sigBytes = Buffer.from(r.toString(16).padStart(64, '0') + s1.toString(16).padStart(64, '0'), 'hex');
  const h1bytes = Buffer.from(h1.toString(16).padStart(64, '0'), 'hex');
  ok(p256.verify(sigBytes, h1bytes, pub, { prehash: false, lowS: false }), 'ecdsa: hand-built reused-nonce signature verifies under @noble');

  const out = await applyOperation('ecdsa_nonce_reuse', '', {
    ecdsaR: r.toString(16), ecdsaS1: s1.toString(16), ecdsaS2: s2.toString(16),
    ecdsaH1: h1.toString(16), ecdsaH2: h2.toString(16), ecdsaCurve: 'P-256',
  });
  ok(out.includes(d.toString()), 'ecdsa_nonce_reuse: recovers the private key d', 'd not found in output');
  ok(line(out, 'VERIFIED').length > 0, 'ecdsa_nonce_reuse: recovered (k,d) reproduce both signatures');
}

// ===========================================================================
// 7. XOR key search + crib drag
// ===========================================================================
{
  // Cryptopals set 1 ch.3 single-byte vector
  const ct = '1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736';
  const out = await applyOperation('xor_keysearch', ct, { xorFormat: 'hex', xorMaxKeyLen: 40 });
  ok(out.includes("Cooking MC's like a pound of bacon"), 'xor_keysearch: Cryptopals ch.3 single-byte recovers plaintext');
  ok(line(out, 'key =').includes("'X'"), 'xor_keysearch: Cryptopals ch.3 key is 0x58 (X)');

  // repeating key, defaults path (xorFormat/maxKeyLen omitted -> hex/40)
  const plain = "Now that the party is jumping with the bass kicked in and the Vegas girls are screaming";
  const key = Buffer.from('ICE');
  const pb = Buffer.from(plain);
  const cx = Buffer.alloc(pb.length);
  for (let i = 0; i < pb.length; i++) cx[i] = pb[i] ^ key[i % key.length];
  const out2 = await applyOperation('xor_keysearch', cx.toString('hex'), {});
  ok(out2.includes('ICE') && out2.includes('Now that the party'), 'xor_keysearch: recovers repeating key "ICE" and plaintext (defaults)');
}
{
  // two-time pad crib drag
  const p1 = Buffer.from('the quick brown fox jumps over '), p2 = Buffer.from('attack at dawn bring the big gun');
  const L = Math.min(p1.length, p2.length);
  const ks = Buffer.alloc(L); for (let i = 0; i < L; i++) ks[i] = (i * 91 + 13) & 0xff;
  const e1 = Buffer.alloc(L), e2 = Buffer.alloc(L);
  for (let i = 0; i < L; i++) { e1[i] = p1[i] ^ ks[i]; e2[i] = p2[i] ^ ks[i]; }
  const out = await applyOperation('xor_cribdrag', e1.toString('hex'), { cribText: 'the quick brown', secondCiphertext: e2.toString('hex'), xorFormat: 'hex' });
  ok(out.includes('attack at dawn'), 'xor_cribdrag: dragging "the quick brown" reveals the other plaintext stream');
}

// ===========================================================================
console.log('');
console.log('='.repeat(60));
console.log(`attacks.test.mjs: ${pass} passed, ${fail} failed`);
if (fail) { console.log('Failures:'); for (const f of fails) console.log('  - ' + f); }
await server.close();
process.exit(fail ? 1 : 0);
