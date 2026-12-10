// W4 / W11 / W12 + verify_password_hash correctness.
//  - generate_totp / generate_hotp operations (RFC 6238 / RFC 4226 vectors)
//  - bcrypt_hash salt handling (W11)
//  - crack_hash on structured hashes (W12)
//  - verify_password_hash across formats (passlib / bcrypt / argon2 / spec vectors)
// Vectors: RFC 6238 Appendix B, RFC 4226 Appendix D, Ulrich Drepper sha-crypt
// spec vectors, and hashes generated locally with python passlib/bcrypt/argon2.
// Run: node tests/pwVerifyTotp.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
console.error = () => {};

let pass = 0, fail = 0;
function ok(name, cond, extra = '') { if (cond) pass++; else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 200) : ''}`); } }
const eq = (name, got, want) => ok(name, got === want, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
const run = (id, input, params) => applyOperation(id, input, params);

// ---------------- W4: generate_totp (RFC 6238 Appendix B) ----------------
eq('generate_totp period default is 30s', S.paramDefault('generate_totp', 'period'), 30);

const B32 = {
  'SHA-1': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  'SHA-256': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====',
  'SHA-512': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=',
};
const TOTP = {
  'SHA-1': [[59, '94287082'], [1111111109, '07081804'], [1234567890, '89005924'], [20000000000, '65353130']],
  'SHA-256': [[59, '46119246'], [1111111109, '68084774'], [1234567890, '91819424'], [20000000000, '77737706']],
  'SHA-512': [[59, '90693936'], [1111111109, '25091201'], [1234567890, '93441116'], [20000000000, '47863826']],
};
for (const [alg, vecs] of Object.entries(TOTP)) {
  for (const [t, want] of vecs) {
    eq(`generate_totp ${alg} t=${t}`, await run('generate_totp', B32[alg], { period: 30, digits: 8, algorithm: alg, timestamp: String(t) }), want);
  }
}
// ISO 8601 timestamp = unix seconds
eq('generate_totp ISO timestamp', await run('generate_totp', B32['SHA-1'], { period: 30, digits: 8, timestamp: '1970-01-01T00:00:59Z' }), '94287082');
// secret format controls (same key, different encodings) give the same code
const RAW_HEX = '3132333435363738393031323334353637383930'; // "12345678901234567890"
eq('generate_totp hex secret', await run('generate_totp', RAW_HEX, { digits: 8, timestamp: '59', totpSecretFormat: 'hex' }), '94287082');
eq('generate_totp text secret', await run('generate_totp', '12345678901234567890', { digits: 8, timestamp: '59', totpSecretFormat: 'text' }), '94287082');
eq('generate_totp base64 secret', await run('generate_totp', Buffer.from('12345678901234567890').toString('base64'), { digits: 8, timestamp: '59', totpSecretFormat: 'base64' }), '94287082');
// verbose output shows the window + counter, keeps the code first
ok('generate_totp verbose shows window', /^94287082 \(window 1970-01-01T00:00:30Z - 00:01:00Z, counter 1\)$/.test(
  await run('generate_totp', B32['SHA-1'], { period: 30, digits: 8, timestamp: '59', totpOutputStyle: 'verbose' })));
// default output style is the bare code (recipe-safe)
eq('generate_totp default style is bare code', String(await run('generate_totp', B32['SHA-1'], { digits: 8, timestamp: '59' })), '94287082');

// ---------------- RFC 4226 Appendix D: generate_hotp ----------------
const HOTP = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
for (let c = 0; c < HOTP.length; c++) {
  eq(`generate_hotp c=${c}`, await run('generate_hotp', '12345678901234567890', { counter: c, digits: 6, algorithm: 'SHA-1', totpSecretFormat: 'text' }), HOTP[c]);
}

// ---------------- W11: bcrypt_hash salt handling ----------------
const BC = '$2b$10$yTq02VRo/Vpquxi7t72YpeRO8kjaJStG/OJKnkV5o7vdh74LpGWrG';
eq('bcrypt full salt reused', String(await run('bcrypt_hash', 'password', { salt: BC, rounds: 10 })), BC);
eq('bcrypt bare 22-char salt + cost = same hash', String(await run('bcrypt_hash', 'password', { salt: 'yTq02VRo/Vpquxi7t72Ype', rounds: 10 })), BC);
{ let msg = ''; try { await run('bcrypt_hash', 'password', { salt: 'not-a-valid-salt', rounds: 10 }); } catch (e) { msg = e.message; } ok('bcrypt invalid salt errors (no silent different hash)', /Invalid bcrypt salt/.test(msg), msg); }
{ const r = String(await run('bcrypt_hash', 'password', { salt: '', rounds: 5 })); ok('bcrypt empty salt = random valid hash', /^\$2[ab]\$05\$[./A-Za-z0-9]{53}$/.test(r), r); }

// ---------------- verify_password_hash ----------------
// Locally generated with python passlib/bcrypt/argon2 + spec vectors.
const V = [
  ['bcrypt', 'password', BC, /^match \(bcrypt, cost 10\)/],
  ['argon2id', 'password', '$argon2id$v=19$m=256,t=2,p=1$zjon1JnmVos$QH7JDbbwbvuC1SLPnyTFIg', /^match \(argon2id/],
  ['argon2i', 'password', '$argon2i$v=19$m=256,t=2,p=1$1aj3bFttZVdfQ6i70Bp29A$9JQzmHm2n8Nh7u/cEr6mh/1lNxf4n0+f5sRiObDIJ3w', /^match \(argon2i/],
  ['scrypt-passlib', 'password', '$scrypt$ln=10,r=8,p=1$wdib875XipE$74WkmIRaLEK0QvbICGm/vyOzx7MbXnbjsHAWm6unXb4', /^match \(scrypt/],
  ['django-pbkdf2', 'password', 'pbkdf2_sha256$29000$ONqohOrZcpeN$wVn9UqSFy5b9dr7eIedMOROiO5ewe/5Ao5wPuuyfDPM=', /^match \(django-pbkdf2-sha256/],
  ['werkzeug-pbkdf2', 'password', 'pbkdf2:sha256:260000$eefffc64$73f7857cbe19b3b6c16936d93d191d215bfcb67030ebd94e42f7dcacb9e89fff', /^match \(werkzeug-pbkdf2-sha256/],
  ['passlib-pbkdf2', 'password', '$pbkdf2-sha256$29000$vjfGOIfwnvPeu5dyTkkpxQ$hwWSd7W6x9IDxZbGfaABSYqg6I1G/MRYwPWe7a4vDKk', /^match \(pbkdf2-sha256/],
  ['phpass', 'password', '$P$9R85P2lEfkBUOH8tAcp8wqU7Gr560r.', /^match \(phpass\)/],
  ['md5-crypt', 'password', '$1$abcdefgh$G//4keteveJp0qb8z2DxG/', /^match \(md5-crypt\)/],
  ['sha256-crypt', 'password', '$5$abcdefgh$ZLdkj8mkc2XVSrPVjskDAgZPGjtj1VGVaa1aUkrMTU/', /^match \(sha256-crypt/],
  ['sha512-crypt', 'password', '$6$abcdefgh$yVfUwsw5T.JApa8POvClA1pQ5peiq97DUNyXCZN5IrF.BMSkiaLQ5kvpuEm/VQ1Tvh/KV2TcaWh8qinoW5dhA1', /^match \(sha512-crypt/],
  ['drepper-sha512', 'Hello world!', '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1', /^match \(sha512-crypt/],
  ['drepper-sha256', 'Hello world!', '$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5', /^match \(sha256-crypt/],
  ['raw-md5', 'password', '5f4dcc3b5aa765d61d8327deb882cf99', /^match \(MD5\)/],
  ['raw-sha1', 'password', '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8', /^match \(SHA-1\)/],
  ['raw-sha256', 'password', '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', /^match \(SHA-256\)/],
  ['raw-sha512', 'password', 'b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86', /^match \(SHA-512\)/],
  ['ntlm-prefix', 'password', 'ntlm:8846f7eaee8fb117ad06bdd830b7586c', /^match \(NTLM\)/],
];
for (const [name, pw, hash, re] of V) {
  const t = String(await run('verify_password_hash', pw, { storedHash: hash }));
  ok(`verify ${name} true`, re.test(t), t);
  const f = String(await run('verify_password_hash', 'wrong-password', { storedHash: hash }));
  ok(`verify ${name} false`, /^no match/.test(f), f);
}
ok('verify unsupported scheme named', /^unsupported hash type: yescrypt/.test(String(await run('verify_password_hash', 'x', { storedHash: '$yescrypt$j9T$abc$def' }))));
ok('verify 32-hex ambiguity stated', /MD5 and NTLM|MD5\)|NTLM\)/.test(String(await run('verify_password_hash', 'password', { storedHash: '5f4dcc3b5aa765d61d8327deb882cf99' }))));

// ---------------- W12: crack_hash on structured hashes ----------------
const crack = (hash, list) => run('crack_hash', hash, { wordlistName: 'custom', wordlist: list, hashType: 'auto' });
ok('crack bcrypt found', /Password: password/.test(String(await crack('$2b$05$2dYniYj.KH9Wv4Cw8E3sYePvd1.JyiXg4HFK79Vu8wNvDsBQEmHo.', 'nope\npassword\nx'))));
ok('crack sha512-crypt found', /Password: letmein/.test(String(await crack('$6$rounds=1000$abcdefgh$KRhBhSD84o8r6.OtHD9OE0Hb5oYHYYPWQKvhjyOzpyrQllxfHfshIKK2T.br09bz9oecmha05xivTXzpoxHLd.', 'a\nletmein\nb'))));
ok('crack md5-crypt found', /Password: dragon/.test(String(await crack('$1$abcdefgh$gyPqltr49ET96qfEMI36o/', 'x\ndragon\ny'))));
ok('crack unsupported type named', /^unsupported hash type: yescrypt/.test(String(await crack('$yescrypt$notsupported$xx', 'password'))));
ok('crack structured not-found clean', /Password not found/.test(String(await crack('$6$abcdefgh$notarealhash000000000000000000000000000000000000000000000000000000000000000000000', 'nope\nmissing'))));

console.log(`\npwVerifyTotp.test.mjs: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
