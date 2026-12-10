// Regression tests for the QA sweep defects (individual operations).
// Plain node, module-level imports of the implementing modules (index.js is
// not loaded). References: RFC 6238 vectors (also recomputed with Python
// hmac), openssl enc / node:crypto (OpenSSL) for AES and ECDSA, xxd / hexdump /
// od output captured as fixtures, Python base64 for base32 secrets, the system
// tz database (date) for IANA offsets, zip -P for a real ZipCrypto archive.
import nodeCrypto from 'node:crypto';
import nodeZlib from 'node:zlib';
import { generateTOTP } from '../src/lib/security/totp.js';
import { baconEncode } from '../src/lib/cipher/baconEncode.js';
import { baconDecode } from '../src/lib/cipher/baconDecode.js';
import { argon2DeriveHex } from '../src/lib/kdf/argon2.js';
import { argon2Hash } from '../src/lib/hashing/argon2Hash.js';
import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';
import { parseHexdump } from '../src/lib/decoder/decodeXxd.js';
import { aesTransform } from '../src/lib/crypto/unifiedCrypto.js';
import { enhancedEnvelopeEncrypt, enhancedEnvelopeDecrypt } from '../src/lib/cipher/aesEnhanced.js';
import { ecdsaSign } from '../src/lib/cryptoEnhanced.js';
import { extractIPs, extractDomains, extractPhoneNumbers, extractBase64, extractURLs } from '../src/lib/extraction.js';
import { rotate_bytes_left, rotate_bytes_right } from '../src/lib/primitives/blockPrimitives.js';
import { rotate_bits_left, rotate_bits_right, gray_encode, gray_decode } from '../src/lib/primitives/binaryPrimitives.js';
import { pemToDer, derToPem } from '../src/lib/security/keyformats.js';
import { httpBasicAuthEncode, httpBasicAuthDecode } from '../src/lib/security/webpentest.js';
import { qrGenerate, qrParse } from '../src/lib/forensics/forensicsOps.js';
import { salsa20Encrypt, salsa20Decrypt, xsalsa20Encrypt, xsalsa20Decrypt } from '../src/lib/cipher/salsa20.js';
import { a1z26Encode } from '../src/lib/cipher/a1z26Encode.js';
import { a1z26Decode } from '../src/lib/cipher/a1z26Decode.js';
import { findPatternOffset } from '../src/lib/generators/generateString.js';
import { kerberosDecrypt } from '../src/lib/cipher/kerberosDecrypt.js';
import { jsonBeautify, jsonValidate, jsonToCsv } from '../src/lib/dataformat.js';
import { jsonpathQuery, jsonKeys, jsonValues } from '../src/lib/query/queryOps.js';
import { jsonFlatten } from '../src/lib/security/xmlpentest.js';
import { phpSerialized } from '../src/lib/security/deserialization.js';
import { decodeUrl } from '../src/lib/decoder/decodeUrl.js';
import { crackPdfPassword, crackZipPassword, crack7zPassword } from '../src/lib/passwordCracking/archivePasswords.js';
import { binaryToDecimal, binaryToHex, hexToBinary } from '../src/lib/conversions.js';
import { fromUnixTimestamp, generateTimestamps } from '../src/lib/datetime.js';
import { dateTranslate } from '../src/lib/utils/miscOps.js';
import { decodeBase64 } from '../src/lib/decoder/decodeBase64.js';
import { decodeHex } from '../src/lib/decoder/decodeHex.js';
import { decodeBinary } from '../src/lib/decoder/decodeBinary.js';
import { decodeBase32 } from '../src/lib/decoder/decodeBase32.js';
import { ed25519_keygen, ed25519_sign } from '../src/lib/cipher/curves.js';
import { mldsa_sign, falcon_sign, slhdsa_sign } from '../src/lib/cipher/postquantum.js';
import { pngFixDimensions } from '../src/lib/steganography/stegFormats.js';
import { domainFuzz } from '../src/lib/security/phishing.js';
import { tarCreate, tarList, zipCreate, unzipList, unzipExtract, gzipInfo } from '../src/lib/compression/archives.js';
import { gzipCompress, gzipDecompress } from '../src/lib/compression.js';
import { defangUrl, refangUrl } from '../src/lib/security/defang.js';

// crypto.js (RSA helpers used by the envelope ops) reads window.crypto, as in the browser.
if (typeof globalThis.window === 'undefined') globalThis.window = { crypto: globalThis.crypto };

let pass = 0;
let fail = 0;
async function t(name, fn) {
  try {
    await fn();
    pass++;
  } catch (e) {
    fail++;
    console.log(`FAIL ${name}: ${e.message}`);
  }
}
function ok(cond, msg) { if (!cond) throw new Error(msg || 'assertion failed'); }
function eq(a, b, msg) { if (a !== b) throw new Error(`${msg || 'mismatch'}: got ${JSON.stringify(a)}, want ${JSON.stringify(b)}`); }
async function throwsLike(fn, re) {
  try { await fn(); } catch (e) {
    if (!re.test(e.message)) throw new Error(`error "${e.message}" does not match ${re}`);
    return;
  }
  throw new Error(`expected an error matching ${re}`);
}
const hex = (b) => Buffer.from(b).toString('hex');
const b64ToHex = (s) => Buffer.from(s, 'base64').toString('hex');

// ---------------- 3. generate_totp: RFC 6238 Appendix B ----------------
const TOTP_SECRETS = {
  'SHA-1': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  'SHA-256': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====',
  'SHA-512': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=',
};
const TOTP_VECTORS = {
  'SHA-1': [[59, '94287082'], [1111111109, '07081804'], [1234567890, '89005924'], [20000000000, '65353130']],
  'SHA-256': [[59, '46119246'], [1111111109, '68084774'], [1234567890, '91819424'], [20000000000, '77737706']],
  'SHA-512': [[59, '90693936'], [1111111109, '25091201'], [1234567890, '93441116'], [20000000000, '47863826']],
};
for (const [alg, vecs] of Object.entries(TOTP_VECTORS)) {
  for (const [time, want] of vecs) {
    await t(`totp ${alg} t=${time} (positional, as the catalogue calls it)`, async () =>
      eq(await generateTOTP(TOTP_SECRETS[alg], 30, 8, alg, time * 1000), want));
  }
}
await t('totp options-object form still works', async () =>
  eq(await generateTOTP(TOTP_SECRETS['SHA-1'], { digits: 8, timestamp: 59000 }), '94287082'));
await t('totp positional period/digits change the code', async () => {
  const a = await generateTOTP(TOTP_SECRETS['SHA-1'], 60, 6, 'SHA-1', 59000);
  const b = await generateTOTP(TOTP_SECRETS['SHA-1'], 30, 6, 'SHA-1', 59000);
  eq(a.length, 6); ok(a !== b, 'period ignored');
});
await t('totp empty params fall back to 30s/6/SHA-1', async () =>
  eq(await generateTOTP(TOTP_SECRETS['SHA-1'], '', '', '', 59000), '287082'));

// ---------------- 4. bacon ----------------
for (const s of ['HELLO WORLD', 'ATTACK AT DAWN!', 'I AM A CAT', 'X']) {
  await t(`bacon round trip "${s}"`, () => eq(baconDecode(baconEncode(s)), s));
}
await t('bacon decode 5-letter groups', () => eq(baconDecode('AABBB AABAA ABABB ABABB ABBBA  BABBA ABBBA BAAAB ABABB AAABB'), 'HELLO WORLD'));
await t('bacon decode unbroken stream', () => eq(baconDecode('AABBBAABAAABABBABABBABBBA'), 'HELLO'));

// ---------------- 5. argon2 ----------------
await t('argon2_derive t=100000 rejected quickly', async () => {
  const t0 = Date.now();
  await throwsLike(() => argon2DeriveHex('pw', 'somesalt1234', 100000, 4096, 1, 32), /time cost t=100000 is not valid; typical values are 1-10/);
  ok(Date.now() - t0 < 500, 'took too long');
});
await t('argon2_hash t=100000 rejected', () => throwsLike(() => argon2Hash('pw', 'somesalt1234', 100000), /time cost/));
await t('argon2_derive missing salt names the field', () => throwsLike(() => argon2DeriveHex('pw', '', 2, 256, 1, 32), /fill the Salt field/));
await t('argon2_derive short salt explained', () => throwsLike(() => argon2DeriveHex('pw', 'salt', 2, 256, 1, 32), /at least 8 bytes/));
await t('argon2_derive matches noble (sync reference)', async () =>
  eq(await argon2DeriveHex('password', 'somesalt1234', 2, 256, 1, 32), hex(nobleArgon2id('password', 'somesalt1234', { t: 2, m: 256, p: 1, dkLen: 32 }))));

// ---------------- 8. parse_hexdump auto-detection ----------------
const DUMPS = {"hd.bin":{"hex":"48656c6c6f2c20576f726c6421205468697320697320612074657374206f662068657864756d702e000102ff","dumps":{"xxd":"00000000: 4865 6c6c 6f2c 2057 6f72 6c64 2120 5468  Hello, World! Th\n00000010: 6973 2069 7320 6120 7465 7374 206f 6620  is is a test of \n00000020: 6865 7864 756d 702e 0001 02ff            hexdump.....\n","hexdump -C":"00000000  48 65 6c 6c 6f 2c 20 57  6f 72 6c 64 21 20 54 68  |Hello, World! Th|\n00000010  69 73 20 69 73 20 61 20  74 65 73 74 20 6f 66 20  |is is a test of |\n00000020  68 65 78 64 75 6d 70 2e  00 01 02 ff              |hexdump.....|\n0000002c\n","hexdump":"0000000 6548 6c6c 2c6f 5720 726f 646c 2021 6854\n0000010 7369 6920 2073 2061 6574 7473 6f20 2066\n0000020 6568 6478 6d75 2e70 0100 ff02          \n000002c\n","od":"0000000    062510  066154  026157  053440  071157  062154  020041  064124\n0000020    071551  064440  020163  020141  062564  072163  067440  020146\n0000040    062550  062170  066565  027160  000400  177402                \n0000054\n","od -x":"0000000      6548    6c6c    2c6f    5720    726f    646c    2021    6854\n0000020      7369    6920    2073    2061    6574    7473    6f20    2066\n0000040      6568    6478    6d75    2e70    0100    ff02                \n0000054\n","od -c":"0000000    H   e   l   l   o   ,       W   o   r   l   d   !       T   h\n0000020    i   s       i   s       a       t   e   s   t       o   f    \n0000040    h   e   x   d   u   m   p   .  \\0 001 002 377                \n0000054\n","od -t x1":"0000000    48  65  6c  6c  6f  2c  20  57  6f  72  6c  64  21  20  54  68\n0000020    69  73  20  69  73  20  61  20  74  65  73  74  20  6f  66  20\n0000040    68  65  78  64  75  6d  70  2e  00  01  02  ff                \n0000054\n","od -b":"0000000   110 145 154 154 157 054 040 127 157 162 154 144 041 040 124 150\n0000020   151 163 040 151 163 040 141 040 164 145 163 164 040 157 146 040\n0000040   150 145 170 144 165 155 160 056 000 001 002 377                \n0000054\n","xxd -p":"48656c6c6f2c20576f726c6421205468697320697320612074657374206f\n662068657864756d702e000102ff\n"}},"rep.bin":{"hex":"41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414142","dumps":{"xxd":"00000000: 4141 4141 4141 4141 4141 4141 4141 4141  AAAAAAAAAAAAAAAA\n00000010: 4141 4141 4141 4141 4141 4141 4141 4141  AAAAAAAAAAAAAAAA\n00000020: 4141 4141 4141 4141 4141 4141 4141 4141  AAAAAAAAAAAAAAAA\n00000030: 42                                       B\n","hexdump -C":"00000000  41 41 41 41 41 41 41 41  41 41 41 41 41 41 41 41  |AAAAAAAAAAAAAAAA|\n*\n00000030  42                                                |B|\n00000031\n","hexdump":"0000000 4141 4141 4141 4141 4141 4141 4141 4141\n*\n0000030 0042                                   \n0000031\n","od":"0000000    040501  040501  040501  040501  040501  040501  040501  040501\n*\n0000060    000102                                                        \n0000061\n","od -x":"0000000      4141    4141    4141    4141    4141    4141    4141    4141\n*\n0000060      0042                                                        \n0000061\n","od -c":"0000000    A   A   A   A   A   A   A   A   A   A   A   A   A   A   A   A\n*\n0000060    B                                                            \n0000061\n","od -t x1":"0000000    41  41  41  41  41  41  41  41  41  41  41  41  41  41  41  41\n*\n0000060    42                                                            \n0000061\n","od -b":"0000000   101 101 101 101 101 101 101 101 101 101 101 101 101 101 101 101\n*\n0000060   102                                                            \n0000061\n","xxd -p":"414141414141414141414141414141414141414141414141414141414141\n41414141414141414141414141414141414142\n"}}};
for (const [file, { hex: want, dumps }] of Object.entries(DUMPS)) {
  for (const [tool, dump] of Object.entries(dumps)) {
    await t(`parse_hexdump ${tool} (${file}) with default format`, () => eq(parseHexdump(dump, 'base64', false, false), want));
  }
}
await t('parse_hexdump default returns text for xxd', () => eq(parseHexdump('00000000: 4865 6c6c 6f  Hello'), 'Hello'));
await t('parse_hexdump format absent', () => eq(parseHexdump(DUMPS['hd.bin'].dumps.xxd, undefined).slice(0, 13), 'Hello, World!'));
await t('parse_hexdump xxd ASCII column', () => eq(parseHexdump(DUMPS['hd.bin'].dumps.xxd, '', false, true), 'Hello, World! This is a test of hexdump.....'));

// ---------------- 9. aes_decrypt accepts iv:ciphertext with/without IV field ----------------
const AES_KEY = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const IV16 = '000102030405060708090a0b0c0d0e0f';
const IV12 = '000102030405060708090a0b';
for (const mode of ['GCM', 'CBC', 'CTR', 'ECB']) {
  for (const fmt of ['base64', 'hex', 'raw', '']) {
    for (const withIv of [false, true]) {
      const iv = withIv ? (mode === 'GCM' ? IV12 : IV16) : '';
      await t(`aes ${mode} ${fmt || '(default)'} ${withIv ? 'IV field' : 'no IV'} round trip`, async () => {
        const enc = await aesTransform('Hello AES round trip', { key: AES_KEY, iv, mode, outputFormat: fmt, operation: 'encrypt' });
        ok(typeof enc === 'string', 'non-string ciphertext');
        const decFormats = fmt === 'raw' ? ['raw'] : [fmt, 'text', ''];
        for (const df of decFormats) {
          eq(await aesTransform(enc, { key: AES_KEY, iv, mode, outputFormat: df, operation: 'decrypt' }), 'Hello AES round trip', `decrypt fmt ${df}`);
        }
      });
    }
  }
}
// openssl enc -aes-256-{cbc,ctr,ecb} -K <key> -iv <iv> of "Hello AES round trip"
const OPENSSL = {
  CBC: '53a1f0c18af37ce183928d08293e62a701d509ac92bd8f9d844ab1d83fab9fe0',
  CTR: '120b683b67db30d3a30e275277adc2b2148179a5',
  ECB: 'd6e7dd9c37e3d6d8d8b1df73b75f735db2b567951d70418b36328ca730d02c94',
};
for (const [mode, ct] of Object.entries(OPENSSL)) {
  await t(`aes ${mode} matches openssl`, async () => {
    const enc = await aesTransform('Hello AES round trip', { key: AES_KEY, iv: IV16, mode, outputFormat: 'hex', operation: 'encrypt' });
    eq(mode === 'ECB' ? enc : enc.split(':')[1], ct);
    const input = mode === 'ECB' ? ct : `${IV16}:${ct}`;
    eq(await aesTransform(input, { key: AES_KEY, iv: mode === 'ECB' ? '' : IV16, mode, outputFormat: 'hex', operation: 'decrypt' }), 'Hello AES round trip');
  });
}
await t('aes GCM matches node:crypto (OpenSSL)', async () => {
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(AES_KEY, 'hex'), Buffer.from(IV12, 'hex'));
  const ref = Buffer.concat([c.update('Hello AES round trip'), c.final(), c.getAuthTag()]).toString('hex');
  const enc = await aesTransform('Hello AES round trip', { key: AES_KEY, iv: IV12, mode: 'GCM', outputFormat: 'hex', operation: 'encrypt' });
  eq(enc, `${IV12}:${ref}`);
});
await t('aes raw output whose IV starts/ends with whitespace bytes', async () => {
  const iv = '200a' + '00'.repeat(12) + '0a20';
  const enc = await aesTransform('raw edge', { key: AES_KEY, iv, mode: 'CBC', outputFormat: 'raw', operation: 'encrypt' });
  eq(await aesTransform(enc, { key: AES_KEY, mode: 'CBC', outputFormat: 'raw', operation: 'decrypt' }), 'raw edge');
});
await t('aes decrypt without IV says what to fill', () =>
  throwsLike(() => aesTransform('abcd', { key: AES_KEY, mode: 'GCM', operation: 'decrypt' }), /fill the IV field/));
await t('aes decrypt conflicting IV field', async () => {
  const enc = await aesTransform('x', { key: AES_KEY, iv: IV16, mode: 'CBC', outputFormat: 'hex', operation: 'encrypt' });
  await throwsLike(() => aesTransform(enc, { key: AES_KEY, iv: 'ff' + IV16.slice(2), mode: 'CBC', operation: 'decrypt' }), /differs from the IV embedded/);
});

// ---------------- 10. enhanced envelope ----------------
const { publicKey: RSA_PUB, privateKey: RSA_PRIV } = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const SPKI_B64 = RSA_PUB.export({ type: 'spki', format: 'der' }).toString('base64');
const PKCS8_PEM = RSA_PRIV.export({ type: 'pkcs8', format: 'pem' });
await t('enhanced envelope accepts base64 SPKI and round-trips', async () => {
  const env = await enhancedEnvelopeEncrypt('envelope payload', SPKI_B64, '');
  eq(await enhancedEnvelopeDecrypt(env, PKCS8_PEM, ''), 'envelope payload');
});
await t('enhanced envelope decrypt "null" is a clear error', () => throwsLike(() => enhancedEnvelopeDecrypt('null', PKCS8_PEM), /JSON envelope from Enhanced Envelope Encrypt/));
await t('enhanced envelope missing key names the field', () => throwsLike(() => enhancedEnvelopeEncrypt('x', ''), /fill the Public Key field/));

// ---------------- 11. ecdsa_sign SEC1 + string output ----------------
const ecKeys = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const SEC1_PEM = ecKeys.privateKey.export({ type: 'sec1', format: 'pem' });
await t('ecdsa_sign SEC1 PEM signs, openssl verifies DER', async () => {
  ok(SEC1_PEM.includes('BEGIN EC PRIVATE KEY'));
  const der = await ecdsaSign('hello', SEC1_PEM, 'P-256', 'SHA-256', 'der');
  ok(nodeCrypto.verify('sha256', Buffer.from('hello'), ecKeys.publicKey, Buffer.from(der, 'hex')), 'verify failed');
});
await t('ecdsa_sign every format returns a string', async () => {
  for (const f of ['plain', 'hex', 'base64', 'der', 'der_base64', 'raw']) {
    eq(typeof await ecdsaSign('m', SEC1_PEM, 'P-256', 'SHA-256', f), 'string', f);
  }
  const plain = await ecdsaSign('m', SEC1_PEM, 'P-256', 'SHA-256', 'plain');
  ok(nodeCrypto.verify('sha256', Buffer.from('m'), { key: ecKeys.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(plain, 'hex')), 'p1363 verify');
});
await t('ecdsa_sign error has a reason', () => throwsLike(() => ecdsaSign('m', '', 'P-256'), /ECDSA signing failed: no private key/));

// ---------------- 12. extraction ----------------
const SAMPLE = 'Visit https://example.com/path?q=1&r=2 or http://test.org, mail bob@example.com, ip 192.168.1.10 and 10.0.0.5, md5 d41d8cd98f00b204e9800998ecf8427e, domain sub.example.co.uk, phone +1 (555) 123-4567, mac 00:1A:2B:3C:4D:5E, uuid 123e4567-e89b-12d3-a456-426614174000, b64 SGVsbG8gd29ybGQhIQ==';
const SAMPLE2 = 'v6 2001:db8::1 and fe80::1%eth0 and ::ffff:192.0.2.1 at 12:30:45 on 2024-01-15; call 020 7946 0958 or +48 601 234 567 or +442079460958; version 1.2.3.4.5';
await t('extract_ips', () => { eq(extractIPs(SAMPLE), '192.168.1.10\n10.0.0.5'); eq(extractIPs(SAMPLE2), '2001:db8::1\nfe80::1%eth0\n::ffff:192.0.2.1'); });
await t('extract_domains keeps multi-label suffixes', () => eq(extractDomains(SAMPLE), 'example.com\ntest.org\nsub.example.co.uk'));
await t('extract_domains guide sample: defanged hosts, no file names', () => eq(extractDomains('Beacon seen from 203.0.113.45 to http://cdn.example.test/update.bin and hxxp://bad.example[.]org/x\nContact: soc@example.test, hash 2f148e411a7e02b31fa73c04588c64dc'), 'cdn.example.test\nbad.example.org\nexample.test'));
await t('extract_domains TLD rules and defang forms', () => {
  eq(extractDomains('visit www.example.zip'), 'www.example.zip');
  eq(extractDomains('see readme.txt'), '');
  eq(extractDomains('drop file.zip then setup.exe'), '');
  eq(extractDomains('get http://dl.zip/a'), 'dl.zip');
  eq(extractDomains('evil[.]example[.]com'), 'evil.example.com');
  eq(extractDomains('a(.)example{.}net and b[dot]example[DOT]org'), 'a.example.net\nb.example.org');
  eq(extractDomains('a.b.example.co.uk'), 'a.b.example.co.uk');
  eq(extractDomains('end example.com.'), 'example.com');
  eq(extractDomains('list example.com, next'), 'example.com');
  eq(extractDomains('Polish site baysec.pl'), 'baysec.pl');
});
await t('extract_phones no false hits', () => { eq(extractPhoneNumbers(SAMPLE), '+1 (555) 123-4567'); eq(extractPhoneNumbers(SAMPLE2), '020 7946 0958\n+48 601 234 567\n+442079460958'); });
await t('extract_base64 finds the real base64, not the MD5', () => eq(extractBase64(SAMPLE), 'SGVsbG8gd29ybGQhIQ=='));

// ---------------- 15. rotate defaults ----------------
await t('rotate defaults to 1', () => {
  eq(rotate_bytes_left('0011223344'), '1122334400'); eq(rotate_bytes_right('0011223344'), '4400112233');
  eq(rotate_bits_left('80'), '01'); eq(rotate_bits_right('01'), '80');
});

// ---------------- 16. composing pairs ----------------
const PUB_PEM = RSA_PUB.export({ type: 'spki', format: 'pem' });
await t('der_to_pem(pem_to_der(x)) restores the PEM', () => {
  const back = derToPem(pemToDer(PUB_PEM, 'hex'), '');
  eq(back.replace(/\s/g, ''), PUB_PEM.replace(/\s/g, ''));
  eq(derToPem(pemToDer(PUB_PEM, 'base64'), 'CERTIFICATE').split('\n')[0], '-----BEGIN PUBLIC KEY-----');
});
await t('http basic auth user:pass round trip', () => {
  const enc = httpBasicAuthEncode('user:pass', '');
  ok(enc.startsWith('Authorization: Basic dXNlcjpwYXNz'), enc);
  eq(httpBasicAuthDecode(enc), 'Username: user\nPassword: pass');
  eq(httpBasicAuthDecode('Basic dXNlcjpwYXNz'), 'Username: user\nPassword: pass');
  eq(httpBasicAuthDecode(httpBasicAuthEncode('admin', 'p@ss:word')), 'Username: admin\nPassword: p@ss:word');
});
await t('qr_parse reads qr_generate SVG and data URL', async () => {
  for (const out of ['svg', 'dataurl']) eq(qrParse(await qrGenerate('https://baysec.eu/insights', 'M', out)), 'https://baysec.eu/insights', out);
});
await t('salsa20/xsalsa20 decrypt consumes the encrypt report (random key)', () => {
  eq(salsa20Decrypt(salsa20Encrypt('stream text', '', ''), '', ''), 'stream text');
  eq(xsalsa20Decrypt(xsalsa20Encrypt('stream text', '', ''), '', ''), 'stream text');
});
await t('salsa20 short key is an error, not a silent random key', () => throwsLike(() => salsa20Encrypt('x', 'abcd', ''), /Key is 2 bytes \(read as hex\); Salsa20 needs 16 or 32/));
await t('a1z26 keeps digits and spaces', () => {
  for (const s of ['AGENT 007, GO!', 'HELLO WORLD', 'A\\B / C\nD']) eq(a1z26Decode(a1z26Encode(s)), s);
  eq(a1z26Encode('ABC'), '1 2 3'); eq(a1z26Decode('8-5-12-12-15 23-15-18-12-4'), 'HELLO WORLD');
});

// ---------------- 20. clear messages ----------------
await t('find_pattern_offset default params use the input', () => eq(findPatternOffset('Aa2A', undefined)[0].offset, 6));
await t('find_pattern_offset nothing given', () => throwsLike(() => findPatternOffset('', undefined), /Enter the value to look up/));
await t('kerberos_decrypt empty input', () => throwsLike(() => kerberosDecrypt('', 'pw'), /No ciphertext/));

// ---------------- 22-24, 27 ----------------
await t('json errors carry line/column and context', () => {
  const bad = '{\n  "a": 1,\n  "b": 2 "c": 3\n}';
  throwsLike(() => jsonBeautify(bad), /line 3, column 10: expected "," or "}".*near:/);
  ok(/line 3, column 10/.test(jsonValidate(bad)));
  ok(/line 1, column 1: unexpected "T"/.test(jsonKeys('The quick')));
  ok(/line 1, column 8: trailing comma/.test(jsonValues('[1, 2, ]')));
  ok(/line 1, column 2: property names must use double quotes/.test(jsonpathQuery("{'a':1}", '$')));
  ok(/Invalid JSON input: empty input/.test(jsonFlatten('')));
  throwsLike(() => phpSerialized('The quick'), /line 1, column 1/);
  throwsLike(() => jsonToCsv('{"a":1}'), /^JSON must be an array/);
});
await t('url_decode decodes the valid part and locates the bad escape', () => {
  const r = decodeUrl('caf%C3%A9 %E0%A4%A');
  ok(r.startsWith('café %E0%A4%A\n[note: 3 malformed'), r);
  ok(r.includes('"%A" at position 17'), r);
  eq(decodeUrl('a%20b'), 'a b');
});
await t('crack_pdf_password message has no undefined', async () => {
  const r = await crackPdfPassword('not a pdf', 'a\nb', 10);
  ok(!/undefined/.test(r), r);
});
await t('binary/hex converters reject non-numeric input', () => {
  throwsLike(() => binaryToDecimal('10 abc'), /invalid token\(s\): #2 "abc"/);
  throwsLike(() => binaryToHex('2'), /Not binary/);
  throwsLike(() => hexToBinary('zz'), /Not hex/);
  eq(binaryToDecimal('1010 0b11'), '10 3'); eq(hexToBinary('0xff'), '11111111');
});
await t('from_unix_timestamp detects ms/us/ns', () => {
  for (const [v, unit] of [['1700000000000', 'milliseconds'], ['1700000000000000', 'microseconds'], ['1700000000000000000', 'nanoseconds']]) {
    const r = fromUnixTimestamp(v, 'seconds');
    eq(r.date, '2023-11-14T22:13:20.000Z', v); eq(r.unit, `${unit} (detected by magnitude)`);
  }
  eq(fromUnixTimestamp('1700000000', 'seconds').unit, 'seconds');
});
await t('date_translate IANA zones (reference: tz database via date(1))', () => {
  eq(dateTranslate('2024-01-15T10:30:00Z', 'ISO', 'Asia/Tokyo'), '2024-01-15T19:30:00.000+09:00');
  eq(dateTranslate('2024-07-15T10:30:00Z', 'HH:mm ZZ', 'America/New_York'), '06:30 -04:00');
  ok(/Unknown time zone/.test(dateTranslate('2024-01-15T10:30:00Z', 'ISO', 'Nope/Zone')));
});
await t('generate_timestamps reads the input as date / count / range', () => {
  const a = generateTimestamps('2024-01-15T10:30:00Z');
  eq(a.count, 10); eq(a.range.end, '2024-01-15T10:30:00.000Z');
  eq(generateTimestamps('3').timestamps.length, 3);
  throwsLike(() => generateTimestamps('garbage'), /enter a count/);
});

// ---------------- 26. decoders report garbage ----------------
await t('base64_decode', () => {
  throwsLike(() => decodeBase64('>>>???'), /Not base64/);
  eq(decodeBase64('SGVs bG8='), 'Hello');
  ok(/1 character\(s\) that are not valid base64 were ignored at position\(s\) 8/.test(decodeBase64('SGVsbG8*d29y')));
});
await t('hex_decode', () => {
  eq(decodeHex('0x48 0x65:6c'), 'Hel');
  ok(/last nibble "6" was dropped/.test(decodeHex('48656')));
  ok(/ignored at position\(s\) 6-7/.test(decodeHex('48656zz6c6f')));
  throwsLike(() => decodeHex('zz'), /Not hex/);
});
await t('binary_decode', () => {
  throwsLike(() => decodeBinary('0100100'), /Not a whole byte: 7 bit/);
  eq(decodeBinary('01001000 01101001'), 'Hi'); eq(decodeBinary('1001000 1101001'), 'Hi');
});
await t('base32_decode', () => {
  throwsLike(() => decodeBase32('!!!!'), /Not base32/);
  eq(decodeBase32('jbswy3dp===='), 'Hello');
  ok(/position\(s\) 5/.test(decodeBase32('JBSW!Y3DP')));
});
await t('gray_encode rejects non-hex', () => {
  throwsLike(() => gray_encode('zz0f'), /invalid character\(s\) at position\(s\) 1-2/);
  eq(gray_decode(gray_encode('0x a5 c3')), 'a5c3');
});

// ---------------- 28. sign ops name the missing field ----------------
// the sign ops are async now (they can decrypt encrypted keys), so await them
await t('sign ops say which field is missing', async () => {
  await throwsLike(() => ed25519_sign('msg', ''), /fill the Private Key field/);
  for (const f of [mldsa_sign, falcon_sign, slhdsa_sign]) await throwsLike(() => f('msg', ''), /fill the Secret Key field/);
  const sk = ed25519_keygen('').match(/PrivateKey:\s*([0-9a-f]+)/)[1];
  eq((await ed25519_sign('msg', sk)).length, 128);
});

// ---------------- 31. never truncate ----------------
await t('domain_fuzz lists every permutation', () => {
  const out = domainFuzz('examplecompany.com', 'all');
  ok(!/\.\.\. and \d+ more/.test(out), 'truncated');
});
await t('png_fix_dimensions prints the whole fixed PNG', () => {
  // 1x1 PNG, then IHDR height corrupted to 2 (CRC kept from the real 1x1 header)
  const png = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000' + '1f15c489' + '0000000d49444154789c636001000000050001' + '0d0a2db4' + '0000000049454e44ae426082', 'hex');
  png.writeUInt32BE(2, 20);
  const out = pngFixDimensions(png.toString('hex'), 'auto', 64);
  const line = out.split('\n').find(l => l.startsWith('Fixed PNG (hex):'));
  ok(line, out);
  const fixed = line.slice('Fixed PNG (hex): '.length);
  eq(fixed.length, png.length * 2); ok(!fixed.endsWith('...'));
});

// ---------------- archives ----------------
const ENC_ZIP_HEX = '504b03040a0009000000619e895d7911448620000000140000000a001c007365637265742e747874555409000316a3196b16a3196b75780b000104f5010000040000000076e57fbe2962a315d44e595ab45207e5fa2adb05011bb4debb8999c71732e996504b0708791144862000000014000000504b01021e030a0009000000619e895d7911448620000000140000000a0018000000000001000000a481000000007365637265742e747874555405000316a3196b75780b000104f50100000400000000504b0506000000000100010050000000740000000000'; // zip -P baysec123 enc.zip secret.txt
await t('crack_zip_password works on hex input (real ZipCrypto archive)', async () => {
  const found = await crackZipPassword(ENC_ZIP_HEX, 'wrong\nbaysec123', 10);
  ok(/^Password found: baysec123 \(2 attempts, \d+ms\)$/.test(found), found);
  ok(/^Password not found\. Tried 1 password\(s\)/.test(await crackZipPassword(ENC_ZIP_HEX, 'nope', 10)));
  ok(!/DataView/.test(await crackZipPassword('data:application/zip;base64,' + Buffer.from(ENC_ZIP_HEX, 'hex').toString('base64'), 'baysec123', 10)));
});
await t('crack_7z_password no DataView error', async () => {
  const r = await crack7zPassword('377abcaf271c0004' + '00'.repeat(40), 'a', 10);
  ok(!/DataView/.test(r), r);
});
await t('archive ops accept data: URLs', () => {
  const tarB64 = tarCreate('hi', 'b.txt', 'base64');
  ok(tarList('data:application/x-tar;base64,' + tarB64).startsWith('TAR archive: 1 entry'));
  const zipB64 = zipCreate('zip content', 'z.txt', 'base64');
  ok(unzipList('data:application/zip;base64,' + zipB64).startsWith('ZIP archive: 1 entry'));
  eq(unzipExtract('data:application/zip;base64,' + zipB64, '', 'text'), 'zip content');
  const gz = nodeCrypto && Buffer.from(require_gzip('payload')).toString('base64');
  ok(gzipInfo('data:application/gzip;base64,' + gz).startsWith('Format: gzip'));
});
await t('tar_list rejects a ZIP', () => throwsLike(() => tarList(zipCreate('x', 'a.txt', 'hex')), /Not a TAR archive/));

// ---------------- extra: gzip errors, extract_urls, defang ----------------
await t('gzip_decompress gives the real reason', async () => {
  await throwsLike(() => gzipDecompress('00112233445566778899aabbccddeeff0011'), /not gzip data: expected magic bytes 1f 8b, got 00 11/);
  const good = await gzipCompress('hello gzip');
  eq(await gzipDecompress(good), 'hello gzip');
  try { await gzipDecompress(good.slice(0, 40) + 'ffffffffffffffff' + good.slice(56)); } catch (e) { ok(!/undefined/.test(e.message), e.message); }
});
await t('extract_urls strips trailing punctuation', () => {
  eq(extractURLs('See http://a.example/x. and more'), 'http://a.example/x');
  eq(extractURLs('(see https://en.wikipedia.org/wiki/Foo_(bar)) and https://b.example/p?q=1, ok'), 'https://en.wikipedia.org/wiki/Foo_(bar)\nhttps://b.example/p?q=1');
  eq(extractURLs('"http://c.example/a" <https://d.example:8443/z>!'), 'http://c.example/a\nhttps://d.example:8443/z');
});
await t('defang_url defangs every URL in the text', () => {
  const text = 'http://a.example.com/x\nhttps://b.example.org/y\nhttp://c.evil.net';
  eq(defangUrl(text), 'hxxp[://]a[.]example[.]com/x\nhxxps[://]b[.]example[.]org/y\nhxxp[://]c[.]evil[.]net');
  eq(refangUrl(defangUrl(text)), text);
  eq(defangUrl('evil.com'), 'evil[.]com');
});

function require_gzip(s) {
  return nodeZlib.gzipSync(Buffer.from(s));
}

console.log(`qaFixes: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
