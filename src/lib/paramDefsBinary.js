// Binary-capable parameters (salt, info, AAD, nonce ...): definitions of the
// per-parameter format selectors (Text / Hex / Base64 / File) and per-op
// overrides. Merged at the end of parameterDefinitions.js after paramDefsExtra.
//   BINARY_DEFS:      { paramId: definition }   new parameter definitions
//   BINARY_PATCHES:   { paramId: fields }       merged over existing definitions
//   BINARY_OVERRIDES: { opId: { paramId: fields } }
//
// Values are turned into bytes by src/lib/crypto/paramBytes.js (toBytes).
// Defaults keep the meaning of recipes saved before these selectors existed:
// a stored step without the format param runs exactly as it did.

const FORMAT_OPTIONS = [
  { value: 'text', label: 'Text (UTF-8)' },
  { value: 'hex', label: 'Hex' },
  { value: 'base64', label: 'Base64' },
  { value: 'file', label: 'File' },
];
const AUTO_OPTION = { value: 'auto', label: 'Auto-detect' };

const fmt = (label, description, dflt, extra = {}) => ({
  type: 'select',
  label,
  description,
  options: dflt === 'auto' ? [AUTO_OPTION, ...FORMAT_OPTIONS] : FORMAT_OPTIONS,
  default: dflt,
  ...extra,
});

export const BINARY_DEFS = {
  saltFormat: fmt('Salt format', 'How the Salt field is read', 'text'),
  infoFormat: fmt('Info format', 'How the Info field is read', 'text'),
  aadFormat: fmt('AAD format', 'How the Associated Data field is read', 'text'),
  nonceFormat: fmt('Nonce format', 'How the Nonce field is read', 'hex'),
  ivFormat: fmt('IV format', 'How the IV field is read (auto: hex, base64, else text)', 'auto'),
  evpSaltFormat: fmt('Salt format', 'How the Salt field is read; a Salted__ blob gives its salt', 'hex'),
  blockIvFormat: fmt('IV format', 'How the IV field is read (CBC)', 'hex', { showIf: { blockMode: 'CBC' } }),
  kekFormat: fmt('KEK format', 'How the KEK field is read', 'hex'),
  macIvFormat: fmt('IV format', 'How the IV field is read (auto: hex, else text)', 'auto'),
  customFormat: fmt('Customization format', 'How the Customization field is read', 'text'),
  teaKeyFormat: fmt('Key format', 'How the Key field is read (16 bytes)', 'hex'),
  labelFormat: fmt('Label format', 'How the OAEP label is read', 'text'),
  contextFormat: fmt('Context format', 'How the Context field is read (0-255 bytes)', 'text'),
  seedFormat: fmt('Seed format', 'How the Seed field is read', 'text'),
  jwtSecretFormat: fmt('Secret format', 'How an HS* secret is read; RS/PS/ES/EdDSA keys are read as keys', 'text'),
  textKeyFormat: fmt('Key format', 'How the Key field is read', 'text'),
  kerberosKeyFormat: fmt('Key format', 'Text: password (RC4 also takes a 32-hex NT hash); Hex / Base64 / File: raw key (RC4 16 bytes, AES128 16, AES256 32)', 'text'),
  flaskSecretFormat: fmt('Secret format', 'How the Secret field is read', 'text'),
  macaroonKeyFormat: fmt('Root key format', 'How the Root key field is read', 'text'),
  oracleKeyFormat: fmt('Key format', 'Auto: 16/24/32-byte hex key, else passphrase; Text: passphrase; Hex / Base64 / File: 16, 24 or 32 key bytes', 'auto'),
  bcryptSaltFormat: {
    ...fmt('Salt format', 'Text: a bcrypt salt string ($2b$10$...); Hex / Base64 / File: 16 raw salt bytes', 'text'),
    options: [{ value: 'text', label: 'Text (bcrypt salt)' }, ...FORMAT_OPTIONS.slice(1)],
  },
  // OTP shared-secret encoding (TOTP/HOTP). RFC 6238 uses Base32; allow the raw key too.
  totpSecretFormat: {
    type: 'select',
    label: 'Secret format',
    description: 'How the shared secret (the input) is read. Base32 is the RFC 6238 / authenticator-app form.',
    options: [
      { value: 'base32', label: 'Base32 (RFC 6238)' },
      { value: 'hex', label: 'Hex' },
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'base64', label: 'Base64' },
    ],
    default: 'base32',
  },
  totpOutputStyle: {
    type: 'select',
    label: 'Output',
    description: 'Code only, or the code with the time window and counter used.',
    options: [
      { value: 'code', label: 'Code only' },
      { value: 'verbose', label: 'Code + window' },
    ],
    default: 'code',
  },
  timestamp: {
    type: 'string',
    label: 'Timestamp',
    description: 'When to compute the code: empty = now, unix seconds (e.g. 1234567890), or ISO 8601 (e.g. 2026-12-10T10:00:00Z).',
    default: '',
    placeholder: 'now',
  },
  // Stored hash to check a password against (verify_password_hash). Not a secret.
  storedHash: {
    type: 'string',
    label: 'Stored hash',
    description: 'The password hash to check against, e.g. $2b$10$..., $argon2id$..., $6$..., pbkdf2_sha256$..., or a raw MD5/SHA/NTLM hex digest.',
    default: '',
    file: 'text',
    placeholder: '$2b$10$...',
  },
  plainFormat: {
    type: 'select',
    label: 'Plaintext format',
    description: 'How the decrypted bytes are shown: text (UTF-8), hex, Base64 or raw bytes',
    options: [
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' },
      { value: 'bytes', label: 'Bytes' },
    ],
    default: 'text',
  },
  evpKdf: {
    type: 'select',
    label: 'KDF',
    description: 'openssl enc key derivation',
    options: [
      { value: 'md5', label: 'EVP MD5 (-md md5)' },
      { value: 'sha256', label: 'EVP SHA-256 (-md sha256)' },
      { value: 'pbkdf2', label: 'PBKDF2-SHA256 (-pbkdf2)' },
    ],
    default: 'md5',
  },
  evpPbkdf2Iter: {
    type: 'number',
    label: 'PBKDF2 iterations',
    description: 'openssl -iter (default 10000)',
    min: 1,
    max: 10000000,
    default: 10000,
    showIf: { evpKdf: 'pbkdf2' },
  },
  // Keyed BLAKE2 / BLAKE3 (hashing/blakeKeyed.js)
  blakeKey: { type: 'string', label: 'Key', description: 'MAC key (BLAKE2b up to 64 bytes, BLAKE2s up to 32, BLAKE3 exactly 32)', default: '', secret: true, file: 'dataurl', fileFormatParam: 'blakeKeyFormat' },
  blakeKeyFormat: fmt('Key format', 'How the Key field is read', 'text'),
  blake2bOutLen: { type: 'number', label: 'Output length (bytes)', description: 'Digest size, 1-64 bytes', default: 64, min: 1, max: 64 },
  blake2sOutLen: { type: 'number', label: 'Output length (bytes)', description: 'Digest size, 1-32 bytes', default: 32, min: 1, max: 32 },
  blake3OutLen: { type: 'number', label: 'Output length (bytes)', description: 'Output size, 1-1024 bytes (XOF)', default: 32, min: 1, max: 1024 },
  blake3Context: { type: 'string', label: 'Context', description: 'Application context string (UTF-8), fixed per use', default: '', placeholder: 'example.com 2026-01-01 session keys' },
  // openssl enc (crypto/opensslEnc.js)
  osslPassword: { type: 'string', label: 'Password', description: 'openssl -pass pass:...', default: '', secret: true },
  osslCipher: {
    type: 'select',
    label: 'Cipher',
    description: 'openssl enc cipher',
    options: ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr', 'aes-128-ecb', 'aes-192-ecb', 'aes-256-ecb'].map((v) => ({ value: v, label: v })),
    default: 'aes-256-cbc',
  },
  osslDigest: {
    type: 'select',
    label: 'Digest',
    description: 'openssl -md: hash for EVP_BytesToKey or PBKDF2',
    options: [{ value: 'sha256', label: 'SHA-256' }, { value: 'md5', label: 'MD5 (OpenSSL < 1.1)' }],
    default: 'sha256',
  },
  osslPbkdf2: { type: 'boolean', label: 'PBKDF2', description: 'openssl -pbkdf2; off = EVP_BytesToKey', default: false },
  osslIter: { type: 'number', label: 'Iterations', description: 'openssl -iter (default 10000)', default: 10000, min: 1, max: 10000000, showIf: { osslPbkdf2: [true] } },
  osslSalt: { type: 'string', label: 'Salt (hex)', description: '8 bytes as 16 hex digits; empty = random', default: '', placeholder: '0102030405060708' },
  osslOutFormat: {
    type: 'select',
    label: 'Output format',
    description: 'Base64 = openssl -a (64-column lines), one line = -a -A',
    options: [{ value: 'base64', label: 'Base64 (-a)' }, { value: 'base64-line', label: 'Base64 one line (-a -A)' }, { value: 'hex', label: 'Hex' }, { value: 'raw', label: 'Bytes' }],
    default: 'base64',
  },
  osslInFormat: {
    type: 'select',
    label: 'Input format',
    description: 'Ciphertext encoding; auto = Base64, hex or raw Salted__ bytes',
    options: [{ value: 'auto', label: 'Auto-detect' }, { value: 'base64', label: 'Base64 (-a)' }, { value: 'hex', label: 'Hex' }, { value: 'raw', label: 'Bytes' }],
    default: 'auto',
  },
  osslPlainFormat: {
    type: 'select',
    label: 'Plaintext format',
    description: 'auto = text when valid UTF-8, else bytes',
    options: [{ value: 'auto', label: 'Auto' }, { value: 'text', label: 'Text (UTF-8)' }, { value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' }, { value: 'raw', label: 'Bytes' }],
    default: 'auto',
  },
  osslDecSalt: { type: 'string', label: 'Salt (hex)', description: 'Only for data without a Salted__ header (openssl -S); empty = -nosalt', default: '', placeholder: '0102030405060708' },
  // Verify Signature (cipher/genericVerify.js): key type comes from the key
  sigScheme: {
    type: 'select',
    label: 'Scheme',
    description: 'auto: from the key (RSA tries PSS, then PKCS#1 v1.5)',
    options: [
      { value: 'auto', label: 'Auto (from the key)' },
      { value: 'pss', label: 'RSA-PSS' },
      { value: 'pkcs1v15', label: 'RSA PKCS#1 v1.5' },
      { value: 'ecdsa', label: 'ECDSA (DER or r||s)' },
      { value: 'eddsa', label: 'Ed25519 / Ed448' },
    ],
    default: 'auto',
  },
  verifySaltLength: {
    type: 'select',
    label: 'PSS salt length',
    description: 'auto = read from the signature',
    options: [
      { value: 'auto', label: 'Auto (detect)' },
      { value: 'digest', label: 'Digest length' },
      { value: 'max', label: 'Max' },
      { value: '0', label: '0' },
      { value: '20', label: '20' },
      { value: '32', label: '32' },
      { value: '48', label: '48' },
      { value: '64', label: '64' },
    ],
    default: 'auto',
    showIf: { sigScheme: ['auto', 'pss'] },
  },
  verifyMsgFormat: {
    type: 'select',
    label: 'Message as',
    description: 'auto: file bytes, or text (UTF-8; Latin-1 bytes also tried)',
    options: [
      { value: 'auto', label: 'Auto' },
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'bytes', label: 'Bytes (file)' },
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' },
    ],
    default: 'auto',
  },
  // PKCS#12 extract ops (viewers/pki.js)
  p12Password: { type: 'string', label: 'Password', description: 'PKCS#12 import password; empty for an unprotected file', default: '', secret: true },
  p12BagAttrs: { type: 'boolean', label: 'Bag attributes', description: 'Prefix friendlyName / localKeyID lines like openssl', default: false },
  // PGP (security/pgp.js)
  pgpVerifyKey: { type: 'textarea', file: 'dataurl', label: 'Sender public key', description: 'Optional; checks the signature of a signed + encrypted message', default: '', placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----' },
  pgpSigStatus: {
    type: 'select',
    label: 'Signature status',
    description: 'Signed messages: status above the plaintext, or plaintext only',
    options: [{ value: 'show', label: 'Show' }, { value: 'off', label: 'Plaintext only' }],
    default: 'show',
  },
  pgpDetachedSig: { type: 'textarea', file: 'dataurl', label: 'Detached signature', description: 'Optional .sig / .asc; the input is then the signed data', default: '', placeholder: '-----BEGIN PGP SIGNATURE-----' },
  // SSH <-> PEM (security/sshConvert.js)
  sshComment: { type: 'string', label: 'Comment', description: 'Comment for the OpenSSH key', default: '', placeholder: 'user@host' },
  sshPemPart: {
    type: 'select',
    label: 'Output',
    description: 'auto: private key for a private input, else public',
    options: [{ value: 'auto', label: 'Auto' }, { value: 'public', label: 'Public key only' }],
    default: 'auto',
  },
  // RSA-OAEP decrypt (cipher/sigVariants.js)
  oaepFallback: { type: 'boolean', label: 'Try SHA-1 if SHA-256 fails', description: 'OpenSSL OAEP default is SHA-1; off = SHA-256 only', default: true, showIf: { sigHash: ['SHA-256'] } },
  // XOR Key Search: known-plaintext (crib) mode
  xorCrib: { type: 'string', label: 'Crib', description: 'Known plaintext; empty = statistical search', default: '', placeholder: '{"  or  http://' },
  xorCribFormat: {
    type: 'select',
    label: 'Crib format',
    description: 'How the Crib field is read',
    options: [{ value: 'text', label: 'Text (UTF-8)' }, { value: 'hex', label: 'Hex' }],
    default: 'text',
  },
  xorCribOffset: { type: 'string', label: 'Crib offset', description: 'Byte offset of the crib; empty = every offset', default: '', placeholder: 'empty = every offset' },
  // Bytes: Slice / Concatenate
  sliceOffset: { type: 'number', label: 'Offset', description: 'Start byte; negative = from the end', default: 0, min: -1073741824, max: 1073741824 },
  sliceLength: { type: 'string', label: 'Length', description: 'Number of bytes; empty = to the end', default: '', placeholder: 'empty = to the end' },
  concatValue: { type: 'string', file: 'dataurl', fileFormatParam: 'concatFormat', label: 'Value', description: 'Bytes to add (see Value format)', default: '' },
  concatFormat: fmt('Value format', 'How the Value field is read', 'text'),
  concatPosition: {
    type: 'select',
    label: 'Position',
    description: 'Add the value after or before the input',
    options: [{ value: 'append', label: 'Append (after)' }, { value: 'prepend', label: 'Prepend (before)' }],
    default: 'append',
  },
};

// Argon2 memory: the op caps m at 1 GiB (1048576 KiB) so a tab stays alive;
// the field said 4194304 and let through values the op then rejected.
// DER to PEM: auto-detect the label from the ASN.1 structure; a chosen label
// stays an explicit override (stored recipes keep theirs).
const PEM_LABELS = [
  ['CERTIFICATE', 'CERTIFICATE'], ['PUBLIC KEY', 'PUBLIC KEY (SPKI)'], ['PRIVATE KEY', 'PRIVATE KEY (PKCS#8)'],
  ['ENCRYPTED PRIVATE KEY', 'ENCRYPTED PRIVATE KEY (PKCS#8)'], ['RSA PRIVATE KEY', 'RSA PRIVATE KEY (PKCS#1)'],
  ['RSA PUBLIC KEY', 'RSA PUBLIC KEY (PKCS#1)'], ['EC PRIVATE KEY', 'EC PRIVATE KEY (SEC1)'], ['DSA PRIVATE KEY', 'DSA PRIVATE KEY'],
  ['CERTIFICATE REQUEST', 'CERTIFICATE REQUEST (CSR)'], ['X509 CRL', 'X509 CRL'], ['PKCS7', 'PKCS7 / CMS'],
];
export const BINARY_PATCHES = {
  memory: { max: 1048576, description: 'Memory cost in KiB (8 x parallelism to 1048576 = 1 GiB)' },
  pemLabel: {
    description: 'Label for the -----BEGIN / END----- wrapper; auto = from the DER structure',
    options: [{ value: 'auto', label: 'Auto-detect', recommended: true }, ...PEM_LABELS.map(([value, label]) => ({ value, label }))],
    default: 'auto',
  },
};

// Value field: attach a file as a data: URL and switch its format select.
const att = (formatParam) => ({ file: 'dataurl', fileFormatParam: formatParam });

// Key format for the AEAD ops whose key was hex only: hex stays the default.
const aeadKeyFormat = fmt('Key format', 'How the Key field is read', 'hex');
const nonceValue = { ...att('nonceFormat'), description: 'Nonce (random if empty); 12 bytes, XChaCha20 24 bytes' };
const saltValue = { ...att('saltFormat'), description: 'Salt (see Salt format)' };

const aead = (withNonce) => ({
  key: att('keyFormat'),
  keyFormat: aeadKeyFormat,
  ...(withNonce ? { nonce: nonceValue } : {}),
  associatedData: att('aadFormat'),
});

// AES output: "Raw bytes" carries the IV in front of the ciphertext (stated in
// the label); "Ciphertext only" leaves it out (decrypting then needs the IV field).
const aesOutputOptions = [
  { value: 'base64', label: 'Base64 (iv:ciphertext)' },
  { value: 'hex', label: 'Hex (iv:ciphertext)' },
  { value: 'raw', label: 'Raw bytes (IV + ciphertext)' },
  { value: 'ciphertext', label: 'Ciphertext only (raw bytes, IV not included)' },
];
const aesGcm = {
  iv: att('ivFormat'),
  salt: att('saltFormat'),
  saltFormat: { showIf: { keyDerivation: ['pbkdf2', 'hkdf', 'scrypt'] } },
  associatedData: att('aadFormat'),
  aadFormat: { showIf: { mode: 'GCM' } },
};

// Block ciphers (CBC IV, hex as before).
const blockIv = {
  iv: { ...att('blockIvFormat'), label: 'IV', description: 'CBC IV (see IV format); empty = all-zero, short = zero-padded', validation: { required: false } },
};
// Key-only hex ciphers whose key now takes a format (default hex).
const hexKey = { key: att('keyFormat'), keyFormat: aeadKeyFormat };
const salsa = {
  ...hexKey,
  key: { ...att('keyFormat'), description: 'Salsa20 16 or 32 bytes, XSalsa20 32 bytes (random if empty)' },
  nonce: { ...att('nonceFormat'), description: 'Nonce (random if empty); Salsa20 8 bytes, XSalsa20 24 bytes', validation: { required: false } },
};
const custom = { customization: { ...att('customFormat'), description: 'Optional customization string S (NIST SP 800-185); empty = none' } };
const tea = { teaKey: { ...att('teaKeyFormat'), label: 'Key (128-bit)', description: '16-byte key (see Key format)' } };
const oaep = { oaepLabel: { ...att('labelFormat'), description: 'Optional OAEP label; empty = no label' } };
const edCtx = { edContext: { ...att('contextFormat'), description: 'Ed25519ctx context (RFC 8032), 0-255 bytes' } };
const ed448Ctx = { edContext: { ...att('contextFormat'), description: 'Optional context (RFC 8032), 0-255 bytes; empty = none' } };
const kek = { kek: { ...att('kekFormat'), description: 'AES key-wrapping key, 16/24/32 bytes', validation: { required: true } } };
const textSalt = { salt: { ...att('saltFormat'), showIf: undefined, description: 'Salt (see Salt format)' } };
const jwtSecret = { jwtSecret: { fileFormatParam: 'jwtSecretFormat' } };
const blockCiphers = ['twofish', 'serpent', 'camellia', 'cast5', 'idea', 'rc5', 'rc6', 'sm4', 'aria', 'seed'];
const perOp = (ids, ov) => Object.fromEntries(ids.map((id) => [id, ov]));

export const BINARY_OVERRIDES = {
  ...perOp(blockCiphers.flatMap((c) => [`${c}_encrypt`, `${c}_decrypt`]), blockIv),
  ...perOp(['salsa20_encrypt', 'salsa20_decrypt', 'xsalsa20_encrypt', 'xsalsa20_decrypt'], salsa),
  ...perOp(['gost_magma_encrypt', 'gost_magma_decrypt', 'kuznyechik_encrypt', 'kuznyechik_decrypt'], hexKey),
  ...perOp(['kmac128', 'kmac256', 'cshake128', 'cshake256', 'tuplehash128', 'tuplehash256', 'parallelhash128', 'parallelhash256'], custom),
  ...perOp(['tea_encrypt', 'tea_decrypt', 'xtea_encrypt', 'xtea_decrypt', 'xxtea_encrypt', 'xxtea_decrypt'], tea),
  ...perOp(['rsa_encrypt', 'rsa_decrypt', 'rsa_oaep_encrypt', 'rsa_oaep_decrypt'], oaep),
  ...perOp(['ed25519ctx_sign', 'ed25519ctx_verify'], edCtx),
  ...perOp(['ed448_sign', 'ed448_verify', 'ed448ph_sign', 'ed448ph_verify'], ed448Ctx),
  ...perOp(['aes_key_wrap', 'aes_key_unwrap'], kek),
  ...perOp(['scrypt_hash', 'argon2_hash', 'aes_key_from_password'], textSalt),
  bcrypt_hash: { salt: { ...att('bcryptSaltFormat'), showIf: undefined, description: 'bcrypt salt string, or 16 salt bytes (see Salt format); empty = random' } },
  // TOTP period is the RFC 6238 time step (30 s), not a cipher block size: override the shared "period" default here.
  generate_totp: { period: { default: 30, label: 'Period (s)', description: 'TOTP time step in seconds (RFC 6238 default 30)', min: 1 } },
  gmac: { macIv: { ...att('macIvFormat'), label: 'IV / Nonce', description: 'GMAC IV (12 bytes recommended); empty = 12 zero bytes' } },
  hmac_drbg: { seed: { ...att('seedFormat'), description: 'Seed (see Seed format); empty = time-based' } },
  jwt_sign: { ...jwtSecret, jwtSecretFormat: { showIf: { jwtAlgorithm: ['HS256', 'HS384', 'HS512'] } } },
  jwt_verify: jwtSecret,
  verify_signature: { signature: { description: 'Signature as hex or Base64 (DER or raw r||s for ECDSA), or attach the .sig file' } },
  // own format selects: XOR / AND / OR read the key per "Key format", ADD / SUB per "Input format"
  ...perOp(['bitwise_xor', 'bitwise_and', 'bitwise_or'], { key: { fileFormatParam: 'keyType' } }),
  ...perOp(['add_bitwise', 'sub_bitwise'], { key: { fileFormatParam: 'format' } }),
  ...perOp(['xor_multikey_encode', 'xor_multikey_decode'], { keyStr: att('textKeyFormat') }),
  ...perOp(['kerberos_encrypt', 'kerberos_decrypt'], { key: { ...att('kerberosKeyFormat'), description: 'Password (see Key format), or the raw key' } }),
  flask_session_verify: { flaskSecret: att('flaskSecretFormat') },
  macaroon_inspect: { viewersMacaroonKey: { ...att('macaroonKeyFormat'), description: 'Root key (see Root key format); recomputes the HMAC chain' } },
  padding_oracle_sim: { oracleKey: { ...att('oracleKeyFormat'), description: 'Local AES key or passphrase for the simulated oracle (see Key format). Blank = demo key.' } },
  hkdf_derive: { salt: saltValue, info: att('infoFormat') },
  pbkdf2_derive: { salt: saltValue },
  scrypt_derive: { salt: saltValue },
  argon2_derive: { salt: saltValue },
  chacha20_poly1305_encrypt: aead(true),
  chacha20_poly1305_decrypt: aead(true),
  xchacha20_poly1305_encrypt: aead(true),
  xchacha20_poly1305_decrypt: aead(true),
  aes_gcm_siv_encrypt: aead(true),
  aes_gcm_siv_decrypt: aead(true),
  aes_siv_encrypt: aead(false),
  aes_siv_decrypt: aead(false),
  aes_encrypt: { ...aesGcm, outputFormat: { options: aesOutputOptions } },
  aes_decrypt: { ...aesGcm, outputFormat: { options: aesOutputOptions } },
  derive_evp_key: {
    evpSalt: { ...att('evpSaltFormat'), label: 'Salt', description: '8-byte salt or an openssl blob (Salted__...); empty = -nosalt', placeholder: '0102030405060708' },
    evpIterations: { showIf: { evpKdf: ['md5', 'sha256'] }, description: 'EVP hash count (openssl default 1)' },
  },
};

// ---------------------------------------------------------------------------
// Symmetric ciphers: modes / padding / AEAD layout params and length metadata
// for the UI (`expectBytes`: allowed byte lengths, or { param, values, default }
// when they depend on another param; [] = any / not used. `expectLabel`: the
// algorithm named next to the length). Key / IV readers: crypto/paramBytes.js
// readField (Auto = the one reading whose length fits; several = error).
const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
const AUTO_CT = { value: 'auto', label: 'Auto-detect (the reading that fits; hex before Base64)' };
const ctFormatOptions = [AUTO_CT, { value: 'base64', label: 'Base64' }, { value: 'hex', label: 'Hexadecimal' }, { value: 'raw', label: 'Raw bytes' }];
const KEY_AUTO_DESC = 'How the Key field is read; Auto takes the one reading (hex, Base64 or text) whose length fits, and asks when several fit';
Object.assign(BINARY_DEFS, {
  blockPadding: {
    type: 'select',
    label: 'Padding',
    description: 'PKCS#7 (added on encrypt, checked and removed on decrypt) or none (whole blocks only)',
    options: [{ value: 'pkcs7', label: 'PKCS#7' }, { value: 'none', label: 'None' }],
    default: 'pkcs7',
    showIf: { blockMode: ['ECB', 'CBC'] },
  },
  aesKdfLength: {
    type: 'select',
    label: 'Derived key length',
    description: 'Key bytes the KDF produces; auto = 32 for GCM, 16 for CBC / CTR / ECB',
    options: [{ value: 'auto', label: 'Auto (GCM 32, else 16)' }, { value: '16', label: '16 bytes (AES-128)' }, { value: '24', label: '24 bytes (AES-192)' }, { value: '32', label: '32 bytes (AES-256)' }],
    default: 'auto',
    showIf: { keyDerivation: ['pbkdf2', 'hkdf', 'scrypt'] },
  },
  hkdfInfo: { type: 'string', label: 'HKDF info', description: 'HKDF info string (UTF-8)', default: 'aes-encryption', showIf: { keyDerivation: 'hkdf' } },
  aeadLayout: {
    type: 'select',
    label: 'Layout',
    description: 'Where the nonce and the tag sit in the input',
    options: [
      { value: 'nonce_ct_tag', label: 'nonce | ciphertext | tag' },
      { value: 'ct_tag', label: 'ciphertext | tag (nonce field)' },
      { value: 'tag_ct', label: 'tag | ciphertext (nonce field)' },
      { value: 'nonce_tag_ct', label: 'nonce | tag | ciphertext' },
    ],
    default: 'ct_tag',
  },
  aeadNonceSize: { type: 'number', label: 'Nonce size (bytes)', description: 'Nonce bytes at the start of the input', default: 12, min: 12, max: 12, showIf: { aeadLayout: ['nonce_ct_tag', 'nonce_tag_ct'] } },
  aeadTagSize: { type: 'number', label: 'Tag size (bytes)', description: 'Authentication tag bytes', default: 16, min: 16, max: 16 },
  aeadTag: { type: 'string', label: 'Tag', description: 'Tag when it is not in the input (see Tag format); empty = read from the input', default: '', file: 'dataurl', fileFormatParam: 'aeadTagFormat', placeholder: '' },
  aeadTagFormat: fmt('Tag format', 'How the Tag field is read', 'hex'),
});
// existing select: CTR joins ECB / CBC for every block cipher
const BLOCK_MODES = [
  { value: 'CBC', label: 'CBC (Cipher Block Chaining)', recommended: true },
  { value: 'ECB', label: 'ECB (Electronic Codebook)', warning: true },
  { value: 'CTR', label: 'CTR (Counter, no padding)' },
];
const BLOCK_SIZE = { twofish: 16, serpent: 16, camellia: 16, cast5: 8, idea: 8, rc5: 8, rc6: 16, sm4: 16, aria: 16, seed: 16 };
const BLOCK_LABEL = { twofish: 'Twofish', serpent: 'Serpent', camellia: 'Camellia', cast5: 'CAST5', idea: 'IDEA', rc5: 'RC5', rc6: 'RC6', sm4: 'SM4', aria: 'ARIA', seed: 'SEED' };
const ivMeta = (n) => ({ param: 'blockMode', values: { CBC: [n], CTR: [n], ECB: [] }, default: [n] });
const decryptIv = { placeholder: '' };
const SYM = {};
const addSym = (op, ov) => { SYM[op] = { ...(SYM[op] || {}), ...Object.fromEntries(Object.entries(ov).map(([p, f]) => [p, { ...((SYM[op] || {})[p] || {}), ...f }])) }; };
for (const c of blockCiphers) {
  for (const dir of ['encrypt', 'decrypt']) {
    addSym(`${c}_${dir}`, {
      key: { expectBytes: [16], expectLabel: BLOCK_LABEL[c] },
      keyFormat: { description: KEY_AUTO_DESC },
      blockMode: { options: BLOCK_MODES },
      iv: { description: `${BLOCK_SIZE[c]}-byte CBC / CTR IV (see IV format); empty = all-zero, short = zero-padded`, showIf: { blockMode: ['CBC', 'CTR'] }, expectBytes: ivMeta(BLOCK_SIZE[c]), expectLabel: BLOCK_LABEL[c], ...(dir === 'decrypt' ? decryptIv : {}) },
      blockIvFormat: { showIf: { blockMode: ['CBC', 'CTR'] } },
    });
  }
  addSym(`${c}_decrypt`, { outputFormat: { options: ctFormatOptions, newStepDefault: 'auto' } });
}
// DES / 3DES / Blowfish: Mode default ECB (what these ops always did)
for (const [name, label, keyBytes] of [['des', 'DES', [8]], ['tripledes', '3DES', [16, 24]], ['blowfish', 'Blowfish', range(1, 56)]]) {
  for (const dir of ['encrypt', 'decrypt']) {
    addSym(`${name}_${dir}`, {
      key: { expectBytes: keyBytes, expectLabel: label },
      keyFormat: { description: KEY_AUTO_DESC },
      blockMode: { options: [{ value: 'ECB', label: 'ECB (Electronic Codebook)' }, { value: 'CBC', label: 'CBC (Cipher Block Chaining)' }, { value: 'CTR', label: 'CTR (Counter, no padding)' }], default: 'ECB', description: 'Block cipher mode (ECB = before these options existed)' },
      iv: { ...att('blockIvFormat'), label: 'IV', description: '8-byte CBC / CTR IV (see IV format); empty = all-zero', placeholder: '', validation: { required: false }, showIf: { blockMode: ['CBC', 'CTR'] }, expectBytes: ivMeta(8), expectLabel: label },
      blockIvFormat: { showIf: { blockMode: ['CBC', 'CTR'] } },
    });
  }
  addSym(`${name}_decrypt`, { outputFormat: { options: ctFormatOptions, newStepDefault: 'auto' } });
}
addSym('rc4_encrypt', { key: { expectBytes: range(1, 256), expectLabel: 'RC4' }, keyFormat: { description: KEY_AUTO_DESC } });
addSym('rc4_decrypt', { key: { expectBytes: range(1, 256), expectLabel: 'RC4' }, keyFormat: { description: KEY_AUTO_DESC }, outputFormat: { options: ctFormatOptions, newStepDefault: 'auto' } });
// AES
const aesKeyMeta = { param: 'keyDerivation', values: { none: [16, 24, 32], pbkdf2: [], hkdf: [], scrypt: [] }, default: [16, 24, 32] };
const aesIvMeta = { param: 'mode', values: { GCM: [12], CBC: [16], CTR: [16], ECB: [] }, default: [12] };
for (const dir of ['encrypt', 'decrypt']) {
  addSym(`aes_${dir}`, {
    key: { expectBytes: aesKeyMeta, expectLabel: 'AES' },
    keyFormat: { description: KEY_AUTO_DESC },
    iv: { expectBytes: aesIvMeta, expectLabel: 'AES', showIf: { mode: ['GCM', 'CBC', 'CTR'] } },
    ivFormat: { description: 'How the IV field is read; Auto takes the one reading (hex, Base64 or text) of the IV length', showIf: { mode: ['GCM', 'CBC', 'CTR'] } },
  });
}
addSym('aes_encrypt', { iv: { description: 'IV / nonce (see IV format): GCM 12 bytes, CBC / CTR 16; empty = random (included in the output)' } });
// AES Encrypt hands bytes (IV + ciphertext) to the next step unless a text
// format is chosen. The default is therefore named "Raw bytes" and listed
// first, so picking Base64 or Hex is an explicit choice that yields that text.
addSym('aes_encrypt', { outputFormat: {
  default: 'raw',
  description: 'Raw bytes go to the next step as bytes (IV first). Base64 and Hex give the text iv:ciphertext.',
  options: [aesOutputOptions[2], aesOutputOptions[0], aesOutputOptions[1], aesOutputOptions[3]],
} });
addSym('aes_decrypt', {
  iv: { description: 'IV / nonce (see IV format); empty = taken from the input (iv:ciphertext, or the IV first)', placeholder: '' },
  outputFormat: {
    options: [AUTO_CT, { value: 'text', label: 'Hex or Base64 (try both)' }, ...aesOutputOptions],
    default: 'text',
    newStepDefault: 'auto',
  },
  aeadLayout: {
    options: [{ value: 'auto', label: 'Auto (iv:ciphertext, IV field, or IV first)' }, ...BINARY_DEFS.aeadLayout.options],
    default: 'auto',
    description: 'GCM: where the IV (nonce) and the tag sit in the input',
    showIf: { mode: 'GCM' },
  },
  aeadNonceSize: { label: 'IV size (bytes)', description: 'GCM IV (nonce) bytes', default: 12, min: 8, max: 128, showIf: { mode: 'GCM' } },
  aeadTagSize: { description: 'GCM tag bytes (4, 8 or 12 to 16)', default: 16, min: 4, max: 16, showIf: { mode: 'GCM' } },
  aeadTag: { showIf: { mode: 'GCM' }, expectBytes: { param: 'aeadTagSize', values: Object.fromEntries([4, 8, 12, 13, 14, 15, 16].map((n) => [String(n), [n]])), default: [16] }, expectLabel: 'AES-GCM' },
  aeadTagFormat: { showIf: { mode: 'GCM' } },
});
// AEADs (ChaCha20 / XChaCha20 / AES-SIV / AES-GCM-SIV)
for (const [id, alg, nonce] of [['chacha20_poly1305', 'ChaCha20-Poly1305', 12], ['xchacha20_poly1305', 'XChaCha20-Poly1305', 24]]) {
  addSym(`${id}_encrypt`, { key: { expectBytes: [32], expectLabel: alg }, nonce: { expectBytes: [nonce], expectLabel: alg } });
  addSym(`${id}_decrypt`, {
    key: { expectBytes: [32], expectLabel: alg },
    nonce: { expectBytes: [nonce], expectLabel: alg, description: `${nonce}-byte nonce (see Nonce format); empty = from the input (Layout)`, placeholder: '' },
    aeadNonceSize: { default: nonce, min: nonce, max: nonce },
    aeadTag: { expectBytes: [16], expectLabel: alg },
  });
}
addSym('aes_gcm_siv_encrypt', { key: { expectBytes: [16, 32], expectLabel: 'AES-GCM-SIV' }, nonce: { expectBytes: [12], expectLabel: 'AES-GCM-SIV' } });
addSym('aes_gcm_siv_decrypt', { key: { expectBytes: [16, 32], expectLabel: 'AES-GCM-SIV' }, nonce: { expectBytes: [12], expectLabel: 'AES-GCM-SIV', description: '12-byte nonce (see Nonce format)', placeholder: '' } });
addSym('aes_siv_encrypt', { key: { expectBytes: [32, 48, 64], expectLabel: 'AES-SIV' } });
addSym('aes_siv_decrypt', {
  key: { expectBytes: [32, 48, 64], expectLabel: 'AES-SIV' },
  aeadLayout: { default: 'tag_ct', description: 'Where the SIV tag (and a nonce) sit in the input; RFC 5297 output is tag | ciphertext' },
  aeadNonceSize: { default: 16, min: 1, max: 64 },
  aeadTag: { expectBytes: [16], expectLabel: 'AES-SIV', description: 'SIV tag when it is not in the input (see Tag format); empty = read from the input' },
  nonce: { ...att('nonceFormat'), description: 'Optional nonce, the last associated-data item (RFC 5297); empty = none, or from the input (Layout)', placeholder: '', validation: { required: false } },
});
// Salsa / TEA / GOST / Kerberos / key wrap / openssl enc salts
for (const dir of ['encrypt', 'decrypt']) {
  addSym(`salsa20_${dir}`, { key: { expectBytes: [16, 32], expectLabel: 'Salsa20' }, nonce: { expectBytes: [8], expectLabel: 'Salsa20' } });
  addSym(`xsalsa20_${dir}`, { key: { expectBytes: [32], expectLabel: 'XSalsa20' }, nonce: { expectBytes: [24], expectLabel: 'XSalsa20' } });
  for (const t of ['tea', 'xtea', 'xxtea']) addSym(`${t}_${dir}`, { teaKey: { expectBytes: [16], expectLabel: t.toUpperCase() } });
  addSym(`gost_magma_${dir}`, { key: { expectBytes: [32], expectLabel: 'Magma' } });
  addSym(`kuznyechik_${dir}`, { key: { expectBytes: [32], expectLabel: 'Kuznyechik' } });
}
for (const dir of ['salsa20_decrypt', 'xsalsa20_decrypt']) addSym(dir, { nonce: { description: 'Nonce (see Nonce format); empty = from the Encrypt output in the input', placeholder: '' } });
addSym('aes_key_wrap', { kek: { expectBytes: [16, 24, 32], expectLabel: 'AES-KW' } });
addSym('aes_key_unwrap', { kek: { expectBytes: [16, 24, 32], expectLabel: 'AES-KW' } });
addSym('openssl_enc_encrypt', { osslSalt: { expectBytes: [8], expectLabel: 'openssl enc' } });
addSym('openssl_enc_decrypt', { osslDecSalt: { expectBytes: [8], expectLabel: 'openssl enc' }, osslInFormat: { label: 'Ciphertext format' } });
for (const [op, ov] of Object.entries(SYM)) {
  const cur = BINARY_OVERRIDES[op] || {};
  const merged = { ...cur };
  for (const [p, f] of Object.entries(ov)) merged[p] = { ...(cur[p] || {}), ...f };
  BINARY_OVERRIDES[op] = merged;
}
// openssl enc: legacy-provider ciphers (3DES, Blowfish, RC4)
BINARY_DEFS.osslCipher = {
  ...BINARY_DEFS.osslCipher,
  options: [...BINARY_DEFS.osslCipher.options, ...['des-ede3-cbc', 'des-ede3', 'bf-cbc', 'bf-ecb', 'rc4'].map((v) => ({ value: v, label: `${v} (legacy)` }))],
};
