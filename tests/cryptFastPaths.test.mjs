// Unix crypt fast paths used by the hash cracker (sha512-crypt, sha256-crypt,
// md5-crypt, apr1) against reference vectors: Ulrich Drepper's sha-crypt
// specification and `openssl passwd` (OpenSSL 3.6.1) output.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { if (cond) pass++; else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); } };

try {
  const { hashSha512Crypt, hashSha256Crypt } = await server.ssrLoadModule('./src/lib/hashing/hashSha512Crypt.js');
  const { hashApr1Md5, hashMd5Crypt } = await server.ssrLoadModule('./src/lib/hashing/hashApr1Md5.js');
  const { verifyPasswordHash } = await server.ssrLoadModule('./src/lib/passwordCracking/verifyPasswordHash.js');

  // Drepper sha-crypt spec vectors (also reproduced by openssl passwd -5 / -6)
  const V6 = [
    ['Hello world!', '$6$saltstring', null, '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1'],
    ['Hello world!', '$6$rounds=10000$saltstringsaltstring', null, '$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.'],
    ['Hello world!', 'saltstringsaltstring', 10000, '$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.'],
    ['Hello world!', 'saltstring', 5000, '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1']
  ];
  for (const [pw, salt, rounds, want] of V6) {
    const got = await hashSha512Crypt(pw, salt, rounds);
    check(`sha512-crypt ${salt} rounds=${rounds}`, got === want, got);
  }
  const V5 = [
    ['Hello world!', '$5$saltstring', null, '$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5'],
    ['Hello world!', '$5$rounds=10000$saltstringsaltstring', null, '$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA']
  ];
  for (const [pw, salt, rounds, want] of V5) {
    const got = await hashSha256Crypt(pw, salt, rounds);
    check(`sha256-crypt ${salt}`, got === want, got);
  }
  // openssl passwd -1 / -apr1
  const VM = [
    ['md5', 'password', 'saltsalt', '$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/'],
    ['md5', 'a much longer password, over sixteen bytes', 'abcdefgh', '$1$abcdefgh$sObC8bz9UXsXHqgGfuNx6.'],
    ['md5', 'x', '', '$1$$LP5.V3ajGqHDdXW6XwZQy.'],
    ['apr1', 'password', 'saltsalt', '$apr1$saltsalt$yAAkm4libquA.ZWLHbSBq/'],
    ['apr1', 'hunter2', '$apr1$Z9.x$', '$apr1$Z9.x$mFHvb1sEpkaHZOLmbQdgA/']
  ];
  for (const [kind, pw, salt, want] of VM) {
    const got = kind === 'md5' ? hashMd5Crypt(pw, salt) : hashApr1Md5(pw, salt);
    check(`${kind}-crypt ${JSON.stringify(salt)}`, got === want, got);
  }
  // verifier agrees, true and false
  for (const [pw, , , want] of [...V6, ...V5]) {
    check(`verify ${want.slice(0, 18)} true`, /^match/.test(verifyPasswordHash(pw, want)));
    check(`verify ${want.slice(0, 18)} false`, /^no match/.test(verifyPasswordHash(pw + 'x', want)));
  }
  for (const [, pw, , want] of VM) check(`verify ${want.slice(0, 14)} true`, /^match/.test(verifyPasswordHash(pw, want)));
  // a fresh random salt round-trips through the verifier
  const r6 = await hashSha512Crypt('pw123');
  check('random-salt sha512-crypt verifies', /^\$6\$[./0-9A-Za-z]{16}\$/.test(r6) && /^match/.test(verifyPasswordHash('pw123', r6)), r6);
  const ra = hashApr1Md5('pw123');
  check('random-salt apr1 verifies', /^\$apr1\$[./0-9A-Za-z]{8}\$/.test(ra) && /^match/.test(verifyPasswordHash('pw123', ra)), ra);
  // the cracker's fast paths produce the same strings
  const { hashCracker } = await server.ssrLoadModule('./src/lib/hashcracking.js');
  const f6 = hashCracker.getHashFunction('sha512_crypt');
  const fa = hashCracker.getHashFunction('apr1_md5');
  check('cracker sha512_crypt fast path = spec', (await f6('Hello world!', { salt: '$6$saltstring' })) === V6[0][3], await f6('Hello world!', { salt: '$6$saltstring' }));
  check('cracker apr1_md5 fast path = openssl', (await fa('password', { salt: '$apr1$saltsalt$' })) === VM[3][3], await fa('password', { salt: '$apr1$saltsalt$' }));
} catch (e) {
  fail++; console.log(`FAIL  crashed: ${e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e}`);
} finally {
  console.log(`\ncryptFastPaths.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
