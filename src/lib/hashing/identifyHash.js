// Hash identification: given a hash string, return a readable ranked list of candidate
// algorithms. Unambiguous crypt-style prefixes are reported as high confidence; raw
// hex/base64 digests are reported as length/charset-based candidates (not certainties).

// Prefix table: [regex, confidence, label]. First matches win and are reported as identified.
const PREFIX_RULES = [
  [/^\$1\$/, 'high', 'md5crypt (Unix MD5, $1$)'],
  [/^\$apr1\$/, 'high', 'Apache apr1-MD5 ($apr1$)'],
  [/^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/, 'high', 'bcrypt'],
  [/^\$2[abxy]\$/, 'high', 'bcrypt (malformed length)'],
  [/^\$5\$/, 'high', 'sha256crypt (Unix, $5$)'],
  [/^\$6\$/, 'high', 'sha512crypt (Unix, $6$)'],
  [/^\$argon2id\$/, 'high', 'Argon2id'],
  [/^\$argon2i\$/, 'high', 'Argon2i'],
  [/^\$argon2d\$/, 'high', 'Argon2d'],
  [/^\$7\$/, 'high', 'scrypt (MCF, $7$)'],
  [/^\$(y|gy|7z)\$/, 'high', 'yescrypt / gost-yescrypt'],
  [/^pbkdf2_sha256\$/, 'high', 'Django PBKDF2-SHA256'],
  [/^pbkdf2_sha1\$/, 'high', 'Django PBKDF2-SHA1'],
  [/^pbkdf2_sha512\$/, 'high', 'Django PBKDF2-SHA512'],
  [/^sha1\$/, 'high', 'Django SHA-1 (salted)'],
  [/^md5\$/, 'high', 'Django MD5 (salted)'],
  [/^\$pbkdf2-sha256\$/, 'high', 'passlib PBKDF2-SHA256'],
  [/^\$pbkdf2-sha512\$/, 'high', 'passlib PBKDF2-SHA512'],
  [/^\$P\$/, 'high', 'phpass portable (WordPress / phpBB3)'],
  [/^\$H\$/, 'high', 'phpass portable (Drupal 6 / phpBB)'],
  [/^\$S\$/, 'high', 'Drupal 7 (SHA-512 phpass)'],
  [/^\{SSHA\}/, 'high', 'LDAP salted SHA-1 ({SSHA})'],
  [/^\{SHA\}/, 'high', 'LDAP SHA-1 ({SHA})'],
  [/^\{SSHA256\}/, 'high', 'LDAP salted SHA-256 ({SSHA256})'],
  [/^\{SSHA512\}/, 'high', 'LDAP salted SHA-512 ({SSHA512})'],
  [/^\{SMD5\}/, 'high', 'LDAP salted MD5 ({SMD5})'],
  [/^\{MD5\}/, 'high', 'LDAP MD5 ({MD5})'],
  [/^\{CRYPT\}/, 'high', 'LDAP crypt ({CRYPT})'],
  [/^\$krb5tgs\$/, 'high', 'Kerberos 5 TGS-REP (Kerberoast)'],
  [/^\$krb5asrep\$/, 'high', 'Kerberos 5 AS-REP (AS-REP roast)'],
  [/^\$krb5pa\$/, 'high', 'Kerberos 5 AS-REQ pre-auth'],
  [/^\$NT\$/, 'high', 'NTLM ($NT$)'],
  [/^\$DCC2\$/, 'high', 'Domain Cached Credentials 2 (mscash2)'],
  [/^\$sha1\$/, 'high', 'Cisco IOS PBKDF2-SHA256 / sha1crypt'],
  [/^\$ml\$/, 'high', 'macOS PBKDF2-SHA512 (ml)'],
  [/^\$sm3\$/, 'high', 'SM3 crypt'],
  [/^\$md5,/, 'high', 'Sun MD5 crypt'],
  [/^\$md5\$/, 'high', 'Sun MD5 crypt'],
  [/^0x0100[0-9a-fA-F]{48}$/, 'high', 'MSSQL 2005 (0x0100 + salt + SHA-1)'],
  [/^0x0100[0-9a-fA-F]{88}$/, 'high', 'MSSQL 2000 (0x0100 + salt + SHA-1 + upper-SHA-1)'],
  [/^0x0200[0-9a-fA-F]{136}$/, 'high', 'MSSQL 2012/2014 (0x0200 + salt + SHA-512)'],
  [/^md5[0-9a-fA-F]{32}$/, 'high', 'PostgreSQL md5 (md5 + md5(pass+user))'],
  [/^\*[0-9A-Fa-f]{40}$/, 'high', 'MySQL 4.1+ PASSWORD() (*HEX(40))'],
  [/^[0-9A-Za-z./]{13}$/, 'medium', 'descrypt (traditional DES crypt, 13 chars)'],
];

// Length/charset candidates for raw hex digests.
const HEX_LENGTH_CANDIDATES = {
  8:   ['CRC-32', 'Adler-32', 'xxHash XXH32', 'MurmurHash3 x86_32'],
  16:  ['MySQL323 (OLD_PASSWORD)', 'CRC-64', 'xxHash XXH64', 'DES (half)'],
  32:  ['MD5', 'MD4', 'NTLM', 'RIPEMD-128', 'MD2', 'double-MD5', 'LM (half)'],
  40:  ['SHA-1', 'RIPEMD-160', 'MySQL4.1+ (no * prefix)', 'Tiger-160'],
  48:  ['Tiger-192', 'SHA-192', 'HAVAL-192'],
  56:  ['SHA-224', 'SHA3-224', 'SHA-512/224', 'Keccak-224', 'HAVAL-224'],
  64:  ['SHA-256', 'SHA3-256', 'SHA-512/256', 'BLAKE2s-256', 'Keccak-256', 'SM3', 'RIPEMD-256', 'GOST R 34.11-94', 'Streebog-256'],
  96:  ['SHA-384', 'SHA3-384', 'Keccak-384'],
  128: ['SHA-512', 'SHA3-512', 'BLAKE2b-512', 'Keccak-512', 'Whirlpool', 'Streebog-512'],
};

// Base64 digest length candidates (encoded byte length -> algorithms).
const B64_LENGTH_CANDIDATES = {
  24: ['MD5 (base64)', 'NTLM (base64)'],
  28: ['SHA-1 (base64)'],
  44: ['SHA-256 (base64)', 'SHA3-256 (base64)'],
  64: ['SHA-384 (base64)'],
  88: ['SHA-512 (base64)'],
};

export function identifyHash(input) {
  const given = input == null ? '' : String(input);
  // Raw digest bytes (Input read as Hex / Base64, or a binary file): a hash is identified by
  // its text form, so describe the bytes as hex instead of calling them an unknown format.
  if (given.length >= 8 && given.length <= 256 && /[^\x09\x0a\x0d\x20-\x7e]/.test(given) && [...given].every((c) => c.charCodeAt(0) < 256)) {
    const hex = [...given].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
    return `Input is ${given.length} raw bytes, not text. Read as the hex digest ${hex}:\n\n${identifyHash(hex)}`;
  }
  const raw = given.trim();
  if (!raw) return 'No input provided.';

  const identified = [];
  const candidates = [];

  // 1) Unambiguous / structured prefixes
  for (const [re, confidence, label] of PREFIX_RULES) {
    if (re.test(raw)) {
      (confidence === 'high' ? identified : candidates).push(label);
      // Prefix matches are mutually informative; keep scanning for a couple but stop after first strong hit type.
      if (confidence === 'high') break;
    }
  }

  const isHex = /^[a-fA-F0-9]+$/.test(raw);
  const isB64 = /^[A-Za-z0-9+/]+={0,2}$/.test(raw);

  // 2) Raw hex digests by length
  if (identified.length === 0 && isHex) {
    const byLen = HEX_LENGTH_CANDIDATES[raw.length];
    if (byLen) candidates.push(...byLen);
  }

  // 3) Base64 digests by length (only if not clearly hex)
  if (identified.length === 0 && candidates.length === 0 && isB64 && !isHex) {
    const byLen = B64_LENGTH_CANDIDATES[raw.length];
    if (byLen) candidates.push(...byLen.map(x => x + ' [candidate]'));
  }

  // Build a readable, ranked report.
  const lines = [];
  lines.push(`Input length: ${raw.length}` + (isHex ? ' (hex)' : isB64 ? ' (base64)' : ''));
  if (identified.length) {
    lines.push('');
    lines.push('Identified (high confidence):');
    identified.forEach((x, i) => lines.push(`  ${i + 1}. ${x}`));
  }
  if (candidates.length) {
    lines.push('');
    lines.push(identified.length ? 'Other candidates:' : 'Candidates (length/charset-based, not certain):');
    candidates.forEach((x, i) => lines.push(`  ${i + 1}. ${x}`));
  }
  if (!identified.length && !candidates.length) {
    lines.push('');
    lines.push('No known hash format matched (unknown or non-standard).');
  }
  return lines.join('\n');
}
