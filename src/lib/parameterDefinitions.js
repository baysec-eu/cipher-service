// Parameter definitions for crypto operations
// This provides detailed metadata for UI generation and validation

import { WORDLIST_SELECT_OPTIONS } from './passwordCracking/wordlists.js';
import { EXTENSION_OPS, EXTENSION_PARAMS } from './extensionParamsCatalog.js'; // generated data (no implementations)
import { EXTRA_DEFS, OP_OVERRIDES, DEF_PATCHES } from './paramDefsExtra.js';
import { BINARY_DEFS, BINARY_PATCHES, BINARY_OVERRIDES } from './paramDefsBinary.js';

export const parameterDefinitions = {
  // ===== CRC catalogue + GOST + date/util params (crc/misc agent) =====
  crcPreset: {
    type: 'select',
    label: 'CRC model',
    description: 'A catalogue preset, or Custom to set the parameters below',
    options: [
      { value: 'CRC-8', label: 'CRC-8' },
      { value: 'CRC-8/CDMA2000', label: 'CRC-8/CDMA2000' },
      { value: 'CRC-16/CCITT-FALSE', label: 'CRC-16/CCITT-FALSE' },
      { value: 'CRC-16/ARC', label: 'CRC-16/ARC' },
      { value: 'CRC-16/MODBUS', label: 'CRC-16/MODBUS' },
      { value: 'CRC-16/XMODEM', label: 'CRC-16/XMODEM' },
      { value: 'CRC-16/KERMIT', label: 'CRC-16/KERMIT' },
      { value: 'CRC-16/USB', label: 'CRC-16/USB' },
      { value: 'CRC-32', label: 'CRC-32' },
      { value: 'CRC-32/BZIP2', label: 'CRC-32/BZIP2' },
      { value: 'CRC-32C', label: 'CRC-32C' },
      { value: 'CRC-32/MPEG-2', label: 'CRC-32/MPEG-2' },
      { value: 'CRC-64/XZ', label: 'CRC-64/XZ' },
      { value: 'CRC-64/ECMA-182', label: 'CRC-64/ECMA-182' },
      { value: 'Custom', label: 'Custom (use fields below)' }
    ],
    default: 'CRC-32'
  },
  crcWidth: {
    type: 'number', label: 'Width (bits)', description: 'Custom only: 8 to 64',
    min: 8, max: 64, default: 32, showIf: { crcPreset: 'Custom' }
  },
  crcPoly: {
    type: 'text', label: 'Polynomial (hex)', description: 'Custom only, e.g. 0x1021',
    placeholder: '0x04C11DB7', default: '0x04C11DB7', showIf: { crcPreset: 'Custom' }
  },
  crcInit: {
    type: 'text', label: 'Init (hex)', description: 'Custom only',
    placeholder: '0xFFFFFFFF', default: '0xFFFFFFFF', showIf: { crcPreset: 'Custom' }
  },
  crcRefIn: {
    type: 'boolean', label: 'Reflect input', description: 'Custom only',
    default: true, showIf: { crcPreset: 'Custom' }
  },
  crcRefOut: {
    type: 'boolean', label: 'Reflect output', description: 'Custom only',
    default: true, showIf: { crcPreset: 'Custom' }
  },
  crcXorOut: {
    type: 'text', label: 'XOR out (hex)', description: 'Custom only',
    placeholder: '0xFFFFFFFF', default: '0xFFFFFFFF', showIf: { crcPreset: 'Custom' }
  },
  dateTargetFormat: {
    type: 'text', label: 'Target format',
    description: 'ISO | unix | unix_ms | filetime | rfc2822 | http, or a pattern (YYYY-MM-DD HH:mm:ss ZZ)',
    placeholder: 'ISO', default: 'ISO'
  },
  dateTimezone: {
    type: 'text', label: 'Timezone',
    description: 'UTC (default), local, or an offset like +02:00',
    placeholder: 'UTC', default: 'UTC'
  },
  dateDelta: {
    type: 'text', label: 'Duration',
    description: 'Signed terms, e.g. "+1d -2h 30m" or "1 year 2 months"',
    placeholder: '+1d', default: '+1d'
  },
  dateOther: {
    type: 'text', label: 'Second date',
    description: 'The other date to compare against (input is the first)',
    placeholder: '2024-01-01T00:00:00Z', default: ''
  },
  permMode: {
    type: 'select', label: 'Input kind',
    description: 'Force the interpretation, or auto-detect',
    options: [
      { value: 'auto', label: 'Auto-detect' },
      { value: 'octal', label: 'Octal (0755)' },
      { value: 'symbolic', label: 'Symbolic (rwxr-xr-x)' }
    ],
    default: 'auto'
  },
  setOperation: {
    type: 'select', label: 'Operation',
    options: [
      { value: 'union', label: 'Union' },
      { value: 'intersection', label: 'Intersection' },
      { value: 'difference', label: 'Difference (A - B)' },
      { value: 'symmetric_difference', label: 'Symmetric difference' }
    ],
    default: 'union'
  },
  setB: {
    type: 'text', label: 'Set B',
    description: 'Second set, one item per line (input is set A)',
    placeholder: 'b\nc\nd', default: ''
  },
  statMode: {
    type: 'select', label: 'Mode',
    options: [
      { value: 'auto', label: 'Auto' },
      { value: 'numeric', label: 'Numeric' },
      { value: 'lines', label: 'Lines / frequency' }
    ],
    default: 'auto'
  },
  // ===== Query / extract params (JSONPath, JSONata/jq, XPath, CSS) =====
  jsonPath: {
    type: 'string',
    label: 'JSONPath Expression',
    description: 'Goessner JSONPath, e.g. $.store.book[*].author or $..price',
    placeholder: '$.store.book[*].author',
    default: '$',
    validation: { required: false }
  },
  jqExpr: {
    type: 'string',
    label: 'JSONata / jq Expression',
    description: 'JSONata query over the input JSON, e.g. $sum(store.book.price)',
    placeholder: 'store.book.title',
    default: '',
    validation: { required: false }
  },
  xpath: {
    type: 'string',
    label: 'XPath Expression',
    description: 'XPath subset: / // element names, * text() @attr and [n] [@a=v] [last()] predicates',
    placeholder: '//book[@category="fiction"]/title',
    default: '',
    validation: { required: false }
  },
  cssSelector: {
    type: 'string',
    label: 'CSS Selector',
    description: 'CSS subset: tag .class #id [attr] [attr=v] descendant and > child combinators',
    placeholder: 'div.post a.link',
    default: '',
    validation: { required: false }
  },
  cssExtract: {
    type: 'select',
    label: 'Extract',
    description: 'What to return for each matched element',
    default: 'text',
    options: [
      { value: 'text', label: 'Text content' },
      { value: 'innerHtml', label: 'Inner HTML' },
      { value: 'outerHtml', label: 'Outer HTML' }
    ]
  },
  // ===== Archive / container format params (ZIP, TAR, GZIP) =====
  archiveFormat: {
    type: 'select',
    label: 'Output Encoding',
    description: 'How the produced binary archive is rendered as text',
    options: [
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' }
    ],
    default: 'hex'
  },
  archiveExtractAs: {
    type: 'select',
    label: 'Extract As',
    description: 'Decode the entry as UTF-8 text, or dump its raw bytes as hex',
    options: [
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'hex', label: 'Hex (raw bytes)' }
    ],
    default: 'text'
  },
  zipFilename: {
    type: 'string',
    label: 'Entry Filename',
    description: 'Name stored for the single file placed in the ZIP',
    placeholder: 'file.txt',
    default: 'file.txt'
  },
  zipEntryName: {
    type: 'string',
    label: 'Entry Name',
    description: 'Which entry to extract; leave blank for the first entry',
    placeholder: '(first entry)',
    default: ''
  },
  tarFilename: {
    type: 'string',
    label: 'Entry Filename',
    description: 'Name stored for the single file placed in the TAR',
    placeholder: 'file.txt',
    default: 'file.txt'
  },
  tarEntryName: {
    type: 'string',
    label: 'Entry Name',
    description: 'Which entry to extract; leave blank for the first file entry',
    placeholder: '(first entry)',
    default: ''
  },

  // ===== PGP / OpenPGP params =====
  pgpName: {
    type: 'string',
    label: 'User Name',
    description: 'Name for the generated key User ID',
    placeholder: 'Baysec User',
    default: 'Baysec User'
  },
  pgpEmail: {
    type: 'string',
    label: 'User Email',
    description: 'Email for the generated key User ID',
    placeholder: 'user@baysec.eu',
    default: 'user@baysec.eu'
  },
  pgpPassphrase: {
    type: 'string',
    label: 'Passphrase',
    description: 'Protects the private key; leave blank for an unprotected key',
    placeholder: '(optional)',
    default: ''
  },
  pgpKeyType: {
    type: 'select',
    label: 'Key Type',
    description: 'Elliptic-curve keys are fast; RSA is broadly compatible',
    options: [
      { value: 'ecc', label: 'ECC (fast)', recommended: true },
      { value: 'rsa', label: 'RSA' }
    ],
    default: 'ecc'
  },
  pgpCurve: {
    type: 'select',
    label: 'ECC Curve',
    description: 'Curve used when Key Type is ECC',
    options: [
      { value: 'curve25519', label: 'Curve25519 / Ed25519', recommended: true },
      { value: 'nistP256', label: 'NIST P-256' },
      { value: 'nistP384', label: 'NIST P-384' },
      { value: 'nistP521', label: 'NIST P-521' },
      { value: 'brainpoolP256r1', label: 'Brainpool P-256r1' },
      { value: 'brainpoolP384r1', label: 'Brainpool P-384r1' },
      { value: 'brainpoolP512r1', label: 'Brainpool P-512r1' }
    ],
    default: 'curve25519',
    showIf: { pgpKeyType: 'ecc' }
  },
  pgpRsaBits: {
    type: 'select',
    label: 'RSA Key Size',
    description: 'Modulus size used when Key Type is RSA',
    options: [
      { value: '2048', label: '2048 bits' },
      { value: '3072', label: '3072 bits', recommended: true },
      { value: '4096', label: '4096 bits' }
    ],
    default: '3072',
    showIf: { pgpKeyType: 'rsa' }
  },
  pgpRecipientKey: {
    type: 'textarea',
    file: 'text',
    label: 'Recipient Public Key',
    description: 'ASCII-armored PGP public key of the recipient',
    placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----'
  },
  pgpPublicKey: {
    type: 'textarea',
    file: 'text',
    label: 'Public Key',
    description: 'ASCII-armored PGP public key used to verify the signature',
    placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----'
  },
  pgpPrivateKey: {
    type: 'textarea',
    file: 'text',
    label: 'Private Key',
    description: 'ASCII-armored PGP private key',
    placeholder: '-----BEGIN PGP PRIVATE KEY BLOCK-----'
  },
  pgpSignMode: {
    type: 'select',
    label: 'Signature Mode',
    description: 'Clearsign keeps the message human-readable; inline embeds it',
    options: [
      { value: 'clearsign', label: 'Clearsigned (readable)', recommended: true },
      { value: 'inline', label: 'Inline signed message' }
    ],
    default: 'clearsign'
  },

  // ===== Invisible-Unicode / text-steganography params =====
  vsBaseChar: {
    type: 'string',
    label: 'Base Character',
    description: 'Visible carrier glyph the hidden variation selectors attach to (an emoji works well)',
    placeholder: '\u{1F60A}',
    default: '\u{1F60A}',
    validation: { required: false }
  },
  zwCover: {
    type: 'string',
    label: 'Cover Text (optional)',
    description: 'Visible text prepended before the zero-width payload; decode ignores it',
    placeholder: 'Looks like ordinary text',
    default: '',
    validation: { required: false }
  },
  confusablesOutput: {
    type: 'select',
    label: 'Output',
    description: 'Detection report, or the de-spoofed ASCII skeleton',
    options: [
      { value: 'report', label: 'Detection report' },
      { value: 'skeleton', label: 'ASCII skeleton' }
    ],
    default: 'report'
  },

  // ===== Crypto / binary PRIMITIVE construction kit params =====
  operandB: {
    type: 'string',
    file: 'hex',
    label: 'Operand B (hex)',
    description: 'Second operand as hex bytes (key, block or byte). Repeats over the input where shorter.',
    placeholder: '13',
    validation: { required: false }
  },
  polynomial: {
    type: 'string',
    label: 'Field Polynomial',
    description: 'Irreducible polynomial for GF(2^8). Default 0x11b is the AES field.',
    placeholder: '0x11b',
    default: '0x11b',
    validation: { required: false }
  },
  gfExponent: {
    type: 'number',
    label: 'Exponent',
    description: 'Exponent for GF(2^8) exponentiation (per byte).',
    default: 2,
    min: 0,
    validation: { required: false }
  },
  roundKey: {
    type: 'string',
    file: 'hex',
    label: 'Round Key (hex)',
    description: 'Round key as hex bytes, XORed into the state (16 bytes for AES).',
    placeholder: '000102030405060708090a0b0c0d0e0f',
    validation: { required: false }
  },
  roundIndex: {
    type: 'number',
    label: 'Round Index',
    description: 'Which 16-byte round key to slice from an expanded key (0 = initial).',
    default: 0,
    min: 0,
    validation: { required: false }
  },
  aesKey: {
    type: 'string',
    file: 'hex',
    label: 'AES Key (hex)',
    description: 'AES key as hex: 16 bytes (AES-128), 24 (AES-192) or 32 (AES-256).',
    placeholder: '000102030405060708090a0b0c0d0e0f',
    validation: { required: false }
  },
  sboxTable: {
    type: 'string',
    file: 'hex',
    label: 'S-box Table (hex)',
    description: 'Custom 256-byte substitution table as 512 hex chars (entry i = output for input byte i).',
    placeholder: '63 7c 77 7b ... (256 bytes)',
    validation: { required: false }
  },
  permTable: {
    type: 'string',
    file: 'text',
    label: 'Permutation Table',
    description: 'Space/comma-separated 0-based indices. Output position i takes source index table[i].',
    placeholder: '3 2 1 0',
    validation: { required: false }
  },
  feistelFunc: {
    type: 'select',
    label: 'Feistel Inner Function',
    description: 'Round function F applied to the right half with the round key.',
    options: [
      { value: 'xor', label: 'XOR with key' },
      { value: 'addmod', label: 'Add mod 256' },
      { value: 'sbox', label: 'AES S-box of (half XOR key)' }
    ],
    default: 'xor'
  },
  splitBlockSize: {
    type: 'number',
    label: 'Block Size (bytes)',
    description: 'Bytes per block when splitting into space-separated hex blocks.',
    default: 16,
    min: 1,
    validation: { required: false }
  },
  padBlockSize: {
    type: 'number',
    label: 'Block Size (bytes)',
    description: 'Block size the padding aligns the input to.',
    default: 16,
    min: 1,
    max: 255,
    validation: { required: false }
  },
  rotateAmount: {
    type: 'number',
    label: 'Rotate Amount (bits)',
    description: 'Number of bit positions to rotate each group.',
    default: 1,
    min: 0,
    validation: { required: false }
  },
  bitWidth: {
    type: 'number',
    label: 'Bit Width',
    description: 'Size in bits of each group that is rotated independently (8 = per byte).',
    default: 8,
    min: 1,
    validation: { required: false }
  },
  bitsPerSymbol: {
    type: 'number',
    label: 'Bits Per Symbol',
    description: 'Width of each packed/unpacked symbol. Round-trips exactly when it divides the total bit count.',
    default: 8,
    min: 1,
    max: 32,
    validation: { required: false }
  },
  interleaveColumns: {
    type: 'number',
    label: 'Columns',
    description: 'Matrix column count for block interleaving. Byte count must be divisible by it.',
    default: 2,
    min: 1,
    validation: { required: false }
  },
  affineMatrix: {
    type: 'string',
    label: 'Affine Matrix (byte)',
    description: 'Byte whose set bits r select the rotl(b,r) terms XORed in the S-box affine step. AES uses 0x1f.',
    placeholder: '0x1f',
    default: '0x1f',
    validation: { required: false }
  },
  affineConst: {
    type: 'string',
    label: 'Affine Constant (byte)',
    description: 'XOR constant added in the S-box affine step. AES uses 0x63.',
    placeholder: '0x63',
    default: '0x63',
    validation: { required: false }
  },
  stateRows: {
    type: 'number',
    label: 'State Rows',
    description: 'Rows of the cipher state (AES = 4). State is column-major: index = rows*col + row.',
    default: 4,
    min: 1,
    validation: { required: false }
  },
  stateCols: {
    type: 'number',
    label: 'State Columns',
    description: 'Columns of the cipher state (AES = 4). Total state size = rows * cols bytes.',
    default: 4,
    min: 1,
    validation: { required: false }
  },
  offsets: {
    type: 'string',
    label: 'Row Offsets',
    description: 'Comma list of per-row shift amounts for Shift Rows. AES = "0,1,2,3".',
    placeholder: '0,1,2,3',
    default: '0,1,2,3',
    validation: { required: false }
  },
  direction: {
    type: 'select',
    label: 'Direction',
    description: 'Shift direction. The inverse op applies the opposite direction with the same offsets.',
    options: [
      { value: 'left', label: 'Left' },
      { value: 'right', label: 'Right' }
    ],
    default: 'left'
  },
  matrix: {
    type: 'string',
    label: 'MDS Matrix (first row)',
    description: 'First row of a circulant GF(2^8) matrix for Mix Columns, hex bytes. AES = "02,03,01,01".',
    placeholder: '02,03,01,01',
    default: '02,03,01,01',
    validation: { required: false }
  },
  bitMatrix: {
    type: 'string',
    label: 'Bit Matrix (GF(2))',
    description: 'Square binary matrix for the linear layer. Rows separated by ";" or newline; each row a string of 0/1. Size = input bit count.',
    placeholder: '01000000;00100000;...',
    validation: { required: false }
  },
  wordSize: {
    type: 'select',
    label: 'Word Size (bits)',
    description: 'Word width for modular add/subtract (ARX).',
    options: [
      { value: '8', label: '8-bit' },
      { value: '16', label: '16-bit' },
      { value: '32', label: '32-bit' },
      { value: '64', label: '64-bit' }
    ],
    default: '32'
  },
  endian: {
    type: 'select',
    label: 'Endianness',
    description: 'Byte order for reading/writing each word in modular add/subtract.',
    options: [
      { value: 'little', label: 'Little-endian' },
      { value: 'big', label: 'Big-endian' }
    ],
    default: 'little'
  },
  rconIndex: {
    type: 'number',
    label: 'Rcon Index',
    description: 'Round-constant index (1-based). rc[1]=1, rc[i]=xtime(rc[i-1]) in GF(2^8).',
    default: 1,
    min: 1,
    validation: { required: false }
  },
  lfsrTaps: {
    type: 'string',
    label: 'LFSR Taps',
    description: 'Comma list of feedback tap bit positions (0 = LSB) for the Fibonacci LFSR.',
    placeholder: '7,5,4,3',
    validation: { required: false }
  },
  lfsrWidth: {
    type: 'number',
    label: 'LFSR Width (bits)',
    description: 'Register width in bits for the LFSR step.',
    default: 8,
    min: 1,
    validation: { required: false }
  },

  // Deserialization / injection payload parameters
  cmd: {
    type: 'string',
    label: 'Command',
    description: 'Command to embed in the payload (e.g. pickle os.system argument)',
    placeholder: 'id',
    validation: { required: false }
  },
  host: {
    type: 'string',
    label: 'Callback Host',
    description: 'Attacker-controlled host for callback/SSRF payloads',
    placeholder: 'attacker.com',
    validation: { required: false }
  },
  path: {
    type: 'string',
    label: 'Path / File',
    description: 'Path segment or local file path used by the payload',
    placeholder: '/etc/passwd',
    validation: { required: false }
  },
  field: {
    type: 'string',
    label: 'Field Name',
    description: 'Target field name for the injection payload',
    placeholder: 'username',
    validation: { required: false }
  },
  scheme: {
    type: 'select',
    label: 'JNDI Scheme',
    description: 'JNDI URL scheme for the payload',
    options: [
      { value: 'ldap', label: 'LDAP' },
      { value: 'ldaps', label: 'LDAPS' },
      { value: 'rmi', label: 'RMI' },
      { value: 'dns', label: 'DNS' },
      { value: 'iiop', label: 'IIOP' }
    ],
    default: 'ldap'
  },

  // Common crypto parameters
  key: {
    type: 'string',
    file: 'hex',
    fileFormatParam: 'keyFormat',
    label: 'Encryption Key',
    description: 'The encryption/decryption key',
    placeholder: 'Enter key or passphrase',
    validation: {
      required: true,
      minLength: 1
    }
  },
  
  iv: {
    type: 'string',
    file: 'hex',
    label: 'Initialization Vector (IV)',
    description: 'IV for block cipher modes (auto-generated if empty)',
    placeholder: 'Leave empty for auto-generation',
    validation: {
      required: false,
      pattern: /^[0-9a-fA-F]*$/,
      message: 'IV must be hexadecimal'
    }
  },
  
  mode: {
    type: 'select',
    label: 'Encryption Mode',
    description: 'Block cipher mode of operation',
    options: [
      { value: 'GCM', label: 'GCM (Authenticated)', recommended: true },
      { value: 'CBC', label: 'CBC (Cipher Block Chaining)' },
      { value: 'CTR', label: 'CTR (Counter)' },
      { value: 'ECB', label: 'ECB (Not recommended)', warning: true }
    ],
    default: 'GCM'
  },

  blockMode: {
    type: 'select',
    label: 'Mode',
    description: 'Block cipher mode of operation (PKCS#7 padding)',
    options: [
      { value: 'CBC', label: 'CBC (Cipher Block Chaining)', recommended: true },
      { value: 'ECB', label: 'ECB (Electronic Codebook)', warning: true }
    ],
    default: 'CBC'
  },

  keyFormat: {
    type: 'select',
    label: 'Key Format',
    description: 'Format of the encryption key',
    options: [
      { value: 'auto', label: 'Auto-detect' },
      { value: 'text', label: 'Text/Passphrase' },
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'base64', label: 'Base64' }
    ],
    default: 'auto'
  },
  
  keyDerivation: {
    type: 'select',
    label: 'Key Derivation',
    description: 'Derive key from password using KDF',
    options: [
      { value: 'none', label: 'None (use key directly)' },
      { value: 'pbkdf2', label: 'PBKDF2 (recommended)' },
      { value: 'hkdf', label: 'HKDF' },
      { value: 'scrypt', label: 'scrypt (memory-hard)' }
    ],
    default: 'none',
    showIf: { keyFormat: 'text' }
  },
  
  salt: {
    type: 'string',
    label: 'Salt',
    description: 'Salt for key derivation (auto-generated if empty)',
    placeholder: 'Leave empty for random salt',
    showIf: { keyDerivation: ['pbkdf2', 'hkdf', 'scrypt'] }
  },
  
  iterations: {
    type: 'number',
    label: 'Iterations',
    description: 'Number of iterations for key derivation',
    default: 100000,
    min: 1000,
    max: 10000000,
    showIf: { keyDerivation: 'pbkdf2' }
  },
  
  outputFormat: {
    type: 'select',
    label: 'Output Format',
    description: 'Format of the encrypted output',
    options: [
      { value: 'base64', label: 'Base64 (default)' },
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'raw', label: 'Raw bytes' }
    ],
    default: 'base64'
  },
  
  associatedData: {
    type: 'string',
    label: 'Associated Data',
    description: 'Additional authenticated data (GCM mode only)',
    placeholder: 'Optional authenticated data',
    showIf: { mode: 'GCM' }
  },

  nonce: {
    type: 'string',
    file: 'hex',
    label: 'Nonce',
    description: 'Nonce in hex (auto-generated if empty). ChaCha20-Poly1305/AES-GCM-SIV: 12 bytes (24 hex); XChaCha20: 24 bytes (48 hex)',
    placeholder: 'Leave empty for random',
    validation: { pattern: /^[0-9a-fA-F]*$/, message: 'Nonce must be hexadecimal' }
  },

  kek: {
    type: 'string',
    file: 'hex',
    label: 'Key-Encryption Key (KEK)',
    description: 'AES key-wrapping key in hex (16/24/32 bytes)',
    placeholder: 'Hex KEK',
    validation: { required: true, pattern: /^[0-9a-fA-F]*$/, message: 'KEK must be hexadecimal' }
  },

  // Hash parameters
  rounds: {
    type: 'number',
    label: 'Cost Factor',
    description: 'Number of rounds (2^n iterations)',
    default: 10,
    min: 4,
    max: 31
  },
  
  // Scrypt parameters
  N: {
    type: 'number',
    label: 'CPU/Memory Cost (N)',
    description: 'Must be power of 2',
    default: 16384,
    validation: {
      powerOfTwo: true
    }
  },
  
  r: {
    type: 'number',
    label: 'Block Size (r)',
    description: 'Block size parameter',
    default: 8,
    min: 1,
    max: 32
  },
  
  p: {
    type: 'number',
    label: 'Parallelization (p)',
    description: 'Parallelization parameter',
    default: 1,
    min: 1,
    max: 16
  },
  
  // Argon2 parameters
  memory: {
    type: 'number',
    label: 'Memory Cost (KB)',
    description: 'Memory usage in kilobytes',
    default: 4096,
    min: 8,
    max: 4194304
  },
  
  parallelism: {
    type: 'number',
    label: 'Parallelism',
    description: 'Number of parallel threads',
    default: 1,
    min: 1,
    max: 255
  },
  
  // RSA parameters
  keySize: {
    type: 'select',
    label: 'Key Size',
    description: 'RSA key size in bits',
    options: [
      { value: 1024, label: '1024 bits (legacy)' },
      { value: 2048, label: '2048 bits (recommended)' },
      { value: 3072, label: '3072 bits' },
      { value: 4096, label: '4096 bits (high security)' }
    ],
    default: 2048
  },
  
  // Kerberos parameters
  keyType: {
    type: 'select',
    label: 'Encryption Type',
    description: 'Kerberos encryption type',
    options: [
      { value: 'RC4', label: 'RC4-HMAC (etype 23)' },
      { value: 'AES128', label: 'AES128-CTS-HMAC-SHA1-96 (etype 17)' },
      { value: 'AES256', label: 'AES256-CTS-HMAC-SHA1-96 (etype 18)' }
    ],
    default: 'RC4'
  },
  
  
  // String generation parameters
  length: {
    type: 'number',
    label: 'Length',
    description: 'Length of string to generate',
    default: 100,
    min: 1,
    max: 100000
  },
  
  charset: {
    type: 'select',
    label: 'Character Set',
    description: 'Type of characters to generate',
    options: [
      { value: 'alphanumeric', label: 'Alphanumeric (a-z, A-Z, 0-9)' },
      { value: 'metasploit', label: 'Metasploit Pattern (Aa0Aa1...)' },
      { value: 'pattern', label: 'Metasploit Pattern (alias)' },
      { value: 'lowercase', label: 'Lowercase (a-z)' },
      { value: 'uppercase', label: 'Uppercase (A-Z)' },
      { value: 'letters', label: 'Letters (a-z, A-Z)' },
      { value: 'digits', label: 'Digits (0-9)' },
      { value: 'hex', label: 'Hex (0-9, a-f)' },
      { value: 'hex_upper', label: 'Hex Uppercase (0-9, A-F)' },
      { value: 'binary', label: 'Binary (0-1)' },
      { value: 'octal', label: 'Octal (0-7)' },
      { value: 'base64', label: 'Base64 Characters' },
      { value: 'base64url', label: 'Base64 URL Safe' },
      { value: 'ascii_printable', label: 'ASCII Printable' },
      { value: 'symbols', label: 'Symbols Only' },
      { value: 'safe_filename', label: 'Filename Safe' },
      { value: 'uuid', label: 'UUID Characters' },
      { value: 'custom', label: 'Custom Characters' }
    ],
    default: 'alphanumeric'
  },
  
  customCharset: {
    type: 'string',
    file: 'text',
    label: 'Custom Characters',
    description: 'Custom character set to use',
    placeholder: 'Enter custom characters',
    showIf: { charset: 'custom' }
  },
  
  seed: {
    type: 'string',
    label: 'Seed',
    description: 'Seed for reproducible generation (empty for random)',
    placeholder: 'Leave empty for random'
  },
  
  format: {
    type: 'select',
    label: 'Output Format',
    description: 'Format of the generated string',
    options: [
      { value: 'plain', label: 'Plain Text' },
      { value: 'quoted', label: 'Quoted String' },
      { value: 'hex', label: 'Hex Encoded' },
      { value: 'base64', label: 'Base64 Encoded' },
      { value: 'uri', label: 'URI Encoded' },
      { value: 'json', label: 'JSON String' },
      { value: 'c_string', label: 'C String' },
      { value: 'python_string', label: 'Python String' },
      { value: 'array', label: 'Character Array' },
      { value: 'bytes', label: 'Byte Array' }
    ],
    default: 'plain'
  },
  
  searchString: {
    type: 'string',
    label: 'Search Pattern',
    description: 'Pattern to find in Metasploit pattern (min 3 chars)',
    placeholder: 'e.g., Aa9 or 41613941'
  },

  // Encoding / conversion operation parameters
  includeDigits: {
    type: 'boolean',
    label: 'Include Digits',
    description: 'Also percent-encode digits 0-9 (alphanumeric); off = letters only',
    default: true
  },
  autoUnwrap: {
    type: 'boolean',
    label: 'Auto Unwrap',
    description: 'Best-effort unwrap of a nested Base64 + gzip/deflate payload',
    default: true
  },
  pwshPrefix: {
    type: 'boolean',
    label: 'Add powershell -enc prefix',
    description: 'Prefix the output with "powershell -enc " for a paste-ready command line',
    default: false
  },
  numberBase: {
    type: 'select',
    label: 'Input Base',
    description: 'How to interpret the input numbers',
    options: [
      { value: 'decimal', label: 'Decimal' },
      { value: 'hexadecimal', label: 'Hexadecimal' },
      { value: 'binary', label: 'Binary' },
      { value: 'octal', label: 'Octal' },
      { value: 'auto', label: 'Auto-detect (0x / 0b / 0o)' }
    ],
    default: 'decimal'
  },

  // Classical cipher parameters
  keyStr: {
    type: 'string',
    label: 'Key',
    description: 'Cipher key / keyword',
    placeholder: 'Enter key'
  },
  keyStr2: {
    type: 'string',
    label: 'Second Key',
    description: 'Second key (e.g. transposition keyword or Polybius key)',
    placeholder: 'Enter second key'
  },
  shift: {
    type: 'number',
    label: 'Shift',
    description: 'Number of positions to shift',
    default: 3,
    min: 0
  },
  rails: {
    type: 'number',
    label: 'Rails / Columns',
    description: 'Number of rails (or columns)',
    default: 3,
    min: 2
  },
  a: {
    type: 'number',
    label: 'Multiplier (a)',
    description: 'Affine multiplier, must be coprime with 26',
    default: 5
  },
  b: {
    type: 'number',
    label: 'Offset (b)',
    description: 'Affine additive offset',
    default: 8
  },
  period: {
    type: 'number',
    label: 'Period',
    description: 'Block size (0 or empty = whole message)',
    default: 5,
    min: 0
  },
  rotors: {
    type: 'string',
    label: 'Rotors (left to right)',
    description: 'Enigma rotors I-V, e.g. "I II III"',
    placeholder: 'I II III',
    default: 'I II III'
  },
  reflector: {
    type: 'string',
    label: 'Reflector',
    description: 'Enigma reflector B or C',
    placeholder: 'B',
    default: 'B'
  },
  rings: {
    type: 'string',
    label: 'Ring Settings',
    description: 'Enigma ring settings (Ringstellung), e.g. "AAA"',
    placeholder: 'AAA',
    default: 'AAA'
  },
  positions: {
    type: 'string',
    label: 'Rotor Positions',
    description: 'Initial rotor positions (Grundstellung), e.g. "AAA"',
    placeholder: 'AAA',
    default: 'AAA'
  },
  plugboard: {
    type: 'string',
    label: 'Plugboard',
    description: 'Enigma plugboard pairs, e.g. "AB CD EF"',
    placeholder: 'AB CD EF'
  },
  blanks: {
    type: 'string',
    label: 'Blank Columns',
    description: 'Two column digits for the prefixed rows, e.g. "26"',
    placeholder: '26',
    default: '26'
  },

  // Post-quantum cryptography parameters
  mlkemLevel: {
    type: 'select',
    label: 'ML-KEM Parameter Set',
    description: 'FIPS 203 security category',
    options: [
      { value: '512', label: 'ML-KEM-512 (category 1)' },
      { value: '768', label: 'ML-KEM-768 (category 3)', recommended: true },
      { value: '1024', label: 'ML-KEM-1024 (category 5)' }
    ],
    default: '768'
  },
  mldsaLevel: {
    type: 'select',
    label: 'ML-DSA Parameter Set',
    description: 'FIPS 204 security category',
    options: [
      { value: '44', label: 'ML-DSA-44 (category 2)' },
      { value: '65', label: 'ML-DSA-65 (category 3)', recommended: true },
      { value: '87', label: 'ML-DSA-87 (category 5)' }
    ],
    default: '65'
  },
  slhVariant: {
    type: 'select',
    label: 'SLH-DSA Variant',
    description: 'FIPS 205 (SPHINCS+) hash family and parameter set (f = fast, s = small)',
    options: [
      { value: 'sha2-128f', label: 'SHA2-128f', recommended: true },
      { value: 'sha2-128s', label: 'SHA2-128s' },
      { value: 'sha2-192f', label: 'SHA2-192f' },
      { value: 'sha2-192s', label: 'SHA2-192s' },
      { value: 'sha2-256f', label: 'SHA2-256f' },
      { value: 'sha2-256s', label: 'SHA2-256s' },
      { value: 'shake-128f', label: 'SHAKE-128f' },
      { value: 'shake-128s', label: 'SHAKE-128s' },
      { value: 'shake-192f', label: 'SHAKE-192f' },
      { value: 'shake-192s', label: 'SHAKE-192s' },
      { value: 'shake-256f', label: 'SHAKE-256f' },
      { value: 'shake-256s', label: 'SHAKE-256s' }
    ],
    default: 'sha2-128f'
  },
  falconVariant: {
    type: 'select',
    label: 'Falcon Parameter Set',
    options: [
      { value: '512', label: 'Falcon-512', recommended: true },
      { value: '1024', label: 'Falcon-1024' }
    ],
    default: '512'
  },
  hybridSuite: {
    type: 'select',
    label: 'Hybrid KEM Suite',
    description: 'RFC 10024 post-quantum / traditional hybrid key-exchange group',
    options: [
      { value: 'X25519MLKEM768', label: 'X25519MLKEM768 (0x11EC)', recommended: true },
      { value: 'SecP256r1MLKEM768', label: 'SecP256r1MLKEM768 (0x11EB)' },
      { value: 'SecP384r1MLKEM1024', label: 'SecP384r1MLKEM1024 (0x11ED)' }
    ],
    default: 'X25519MLKEM768'
  },
  pqPublicKey: {
    type: 'textarea',
    file: 'hex',
    label: 'Public Key (hex)',
    description: 'Post-quantum public key in hexadecimal',
    placeholder: 'Paste the PublicKey hex from keygen'
  },
  pqSecretKey: {
    type: 'textarea',
    file: 'hex',
    label: 'Secret Key (hex)',
    description: 'Post-quantum secret key in hexadecimal',
    placeholder: 'Paste the SecretKey hex from keygen'
  },
  pqSignature: {
    type: 'textarea',
    file: 'hex',
    label: 'Signature (hex)',
    description: 'Post-quantum signature in hexadecimal',
    placeholder: 'Paste the signature hex from the sign operation'
  },

  // Modern elliptic-curve + classic DH (ecc_modern) parameters
  ed25519PrivateKey: {
    type: 'textarea',
    file: 'hex',
    label: 'Private Key (hex)',
    description: 'EdDSA private key (seed) in hexadecimal, from the keygen operation',
    placeholder: 'Paste the PrivateKey hex from keygen'
  },
  ed25519PublicKey: {
    type: 'textarea',
    file: 'hex',
    label: 'Public Key (hex)',
    description: 'EdDSA public key in hexadecimal, from the keygen operation',
    placeholder: 'Paste the PublicKey hex from keygen'
  },
  ecSignature: {
    type: 'textarea',
    file: 'hex',
    label: 'Signature (hex)',
    description: 'EdDSA signature in hexadecimal, from the sign operation',
    placeholder: 'Paste the signature hex from the sign operation'
  },
  peerPublicKey: {
    type: 'textarea',
    file: 'hex',
    label: 'Peer Public Key (hex)',
    description: 'The other party public key in hexadecimal for key agreement',
    placeholder: 'Paste the peer PublicKey hex'
  },
  dhGroup: {
    type: 'select',
    label: 'MODP Group',
    description: 'RFC 3526 finite-field Diffie-Hellman group (generator 2)',
    options: [
      { value: '2048', label: '2048-bit (group 14)', recommended: true },
      { value: '3072', label: '3072-bit (group 15)' },
      { value: '4096', label: '4096-bit (group 16)' }
    ],
    default: '2048'
  },
  dhP: {
    type: 'textarea',
    file: 'hex',
    label: 'Prime p (hex)',
    description: 'Diffie-Hellman modulus p in hexadecimal, from the generate operation',
    placeholder: 'Paste the P hex from generate'
  },
  dhG: {
    type: 'string',
    label: 'Generator g (hex)',
    description: 'Diffie-Hellman generator g in hexadecimal, from the generate operation',
    placeholder: '02'
  },

  // JWT (security) parameters
  jwtSecret: {
    type: 'key',
    keyKind: 'any',
    keySecretOk: true,
    file: 'text',
    label: 'Secret / Key',
    description: 'HMAC secret (HS*) or key (RS*/PS*/ES*): private key to sign, public key to verify. RSA keys in any form, including the Generate RSA Key Pair output.',
    placeholder: 'your-256-bit-secret  or  -----BEGIN PRIVATE KEY-----'
  },
  jwtAlgorithm: {
    type: 'select',
    label: 'Algorithm',
    description: 'JWT signing algorithm',
    options: [
      { value: 'HS256', label: 'HS256 (HMAC SHA-256)', recommended: true },
      { value: 'HS384', label: 'HS384 (HMAC SHA-384)' },
      { value: 'HS512', label: 'HS512 (HMAC SHA-512)' },
      { value: 'RS256', label: 'RS256 (RSA PKCS1 SHA-256)' },
      { value: 'RS384', label: 'RS384 (RSA PKCS1 SHA-384)' },
      { value: 'RS512', label: 'RS512 (RSA PKCS1 SHA-512)' },
      { value: 'PS256', label: 'PS256 (RSA-PSS SHA-256)' },
      { value: 'PS384', label: 'PS384 (RSA-PSS SHA-384)' },
      { value: 'PS512', label: 'PS512 (RSA-PSS SHA-512)' },
      { value: 'ES256', label: 'ES256 (ECDSA P-256)' },
      { value: 'ES384', label: 'ES384 (ECDSA P-384)' },
      { value: 'ES512', label: 'ES512 (ECDSA P-521)' },
      { value: 'ES256K', label: 'ES256K (ECDSA secp256k1)' },
      { value: 'EdDSA', label: 'EdDSA (Ed25519)' },
      { value: 'none', label: 'none (unsigned)', warning: true }
    ],
    default: 'HS256'
  },
  jwtHeader: {
    type: 'textarea',
    file: 'text',
    label: 'Custom Header (JSON, optional)',
    description: 'Extra header members merged in (kid, jku, jwk, typ, cty ...). alg from Algorithm wins.',
    placeholder: '{"kid":"1","typ":"JWT"}'
  },
  jwtPublicKey: {
    type: 'key',
    keyKind: 'rsa',
    file: 'auto',
    label: 'RSA public key',
    description: 'Target RSA public key used as the HMAC secret. A public-key PEM is used byte for byte; other forms are converted to SPKI PEM.',
    placeholder: '-----BEGIN PUBLIC KEY-----'
  },
  jkuUrl: {
    type: 'string',
    label: 'jku URL (optional)',
    description: 'Attacker-controlled JWKS URL to embed as the jku header',
    placeholder: 'https://attacker.example/.well-known/jwks.json'
  },
  jwtWordlist: {
    type: 'textarea',
    file: 'text',
    label: 'Wordlist (one secret per line)',
    description: 'Candidate HMAC secrets. Empty uses the built-in common-jwt-secrets list.',
    placeholder: 'secret\npassword\nyour-256-bit-secret'
  },
  jwtWordlistName: {
    type: 'select',
    label: 'Built-in wordlist',
    description: 'Pick a bundled list, or Custom to use the pasted secrets above',
    default: 'custom',
    options: WORDLIST_SELECT_OPTIONS
  },

  // ===== Password / hash cracking (shared wordlist contract) =====
  wordlistName: {
    type: 'select',
    label: 'Built-in wordlist',
    description: 'Pick a bundled list, or Custom to use the pasted wordlist',
    default: 'custom',
    options: WORDLIST_SELECT_OPTIONS
  },
  wordlist: {
    type: 'textarea',
    file: 'text',
    label: 'Custom wordlist (one per line)',
    description: 'Used when Built-in wordlist = Custom (or appended to a built-in list)',
    placeholder: 'password\n123456\nadmin',
    default: '',
    showIf: { wordlistName: 'custom' }
  },
  maxAttempts: {
    type: 'number',
    label: 'Max attempts',
    description: 'Upper bound on candidates tried',
    default: 1000,
    min: 1
  },
  hashType: {
    type: 'select',
    label: 'Hash type',
    description: 'Algorithm of the target hash. auto detects by length/charset.',
    default: 'auto',
    options: [
      { value: 'auto', label: 'auto (detect by length)' },
      { value: 'md5', label: 'MD5' },
      { value: 'md4', label: 'MD4' },
      { value: 'sha1', label: 'SHA-1' },
      { value: 'sha256', label: 'SHA-256' },
      { value: 'sha384', label: 'SHA-384' },
      { value: 'sha512', label: 'SHA-512' },
      { value: 'ntlm', label: 'NTLM' },
      { value: 'lm', label: 'LM' },
      { value: 'mysql', label: 'MySQL 4.1+' },
      { value: 'mysql_old', label: 'MySQL323 (old)' }
    ]
  },
  rules: {
    type: 'textarea',
    file: 'text',
    label: 'Mangling rules (optional)',
    description: 'hashcat-style rules, one per line (e.g. c, $1, so0). Empty = plain words.',
    placeholder: 'c\n$1\nso0',
    default: ''
  },
  jwtClaims: {
    type: 'textarea',
    file: 'text',
    label: 'Claim Overrides (JSON, optional)',
    description: 'Claims merged into the payload (e.g. {"admin":true}). Empty escalates role to admin.',
    placeholder: '{"admin":true,"exp":9999999999}'
  },
  jwtKnownKey: {
    type: 'string',
    file: 'text',
    label: 'Attacker-known key',
    description: 'Value the injected kid query returns; tokens are signed with this key',
    placeholder: 'attacker',
    default: 'attacker'
  },

  // Flask / itsdangerous session cookie (security)
  flaskMode: {
    type: 'select',
    label: 'Mode',
    description: 'Verify a cookie (input = cookie) or forge/sign one (input = JSON payload)',
    options: [
      { value: 'verify', label: 'Verify signature' },
      { value: 'forge', label: 'Forge / Sign', warning: true }
    ],
    default: 'verify'
  },
  flaskSecret: {
    type: 'string',
    file: 'text',
    label: 'Secret Key',
    description: "Flask app.secret_key used to sign the session cookie",
    placeholder: 'your-flask-secret'
  },
  flaskSalt: {
    type: 'string',
    label: 'Salt',
    description: "itsdangerous salt (Flask default is cookie-session)",
    placeholder: 'cookie-session',
    default: 'cookie-session'
  },

  // TEA / XTEA / XXTEA legacy block ciphers (crypto_legacy)
  teaKey: {
    type: 'string',
    file: 'hex',
    label: 'Key (128-bit hex)',
    description: '16-byte key as 32 hex digits',
    placeholder: '000102030405060708090a0b0c0d0e0f'
  },
  teaRounds: {
    type: 'number',
    label: 'Rounds',
    description: 'TEA/XTEA cycles (default 32). XXTEA ignores this and uses 6 + 52/n unless > 0.',
    min: 1,
    max: 1024,
    default: 32
  },
  teaEndian: {
    type: 'select',
    label: 'Endianness',
    description: 'Byte order for packing bytes into 32-bit words (big matches Go/Crypto++ vectors)',
    options: [
      { value: 'big', label: 'Big-endian' },
      { value: 'little', label: 'Little-endian' }
    ],
    default: 'big'
  },
  teaFormat: {
    type: 'select',
    label: 'Plaintext Format',
    description: 'Format of the plaintext side (ciphertext is always hex). Plaintext is zero-padded to the block.',
    options: [
      { value: 'hex', label: 'Hex' },
      { value: 'utf8', label: 'UTF-8 text' },
      { value: 'base64', label: 'Base64' }
    ],
    default: 'hex'
  },

  // OpenSSL EVP_BytesToKey (crypto)
  evpSalt: {
    type: 'string',
    file: 'hex',
    label: 'Salt (8-byte hex, optional)',
    description: 'OpenSSL salt as 16 hex digits, or empty for -nosalt',
    placeholder: '0102030405060708'
  },
  evpKeyBits: {
    type: 'number',
    label: 'Key Size (bits)',
    description: 'Derived key length in bits (e.g. 256 for aes-256)',
    min: 0,
    max: 2048,
    default: 256
  },
  evpIvBits: {
    type: 'number',
    label: 'IV Size (bits)',
    description: 'Derived IV length in bits (128 for a CBC/CTR block cipher)',
    min: 0,
    max: 1024,
    default: 128
  },
  evpIterations: {
    type: 'number',
    label: 'Iterations',
    description: 'MD5 iteration count (openssl enc default is 1)',
    min: 1,
    max: 1000000,
    default: 1
  },

  // Cookie (security) parameters
  cookiePath: {
    type: 'string',
    label: 'Path',
    description: 'Cookie Path attribute',
    placeholder: '/'
  },
  cookieDomain: {
    type: 'string',
    label: 'Domain',
    description: 'Cookie Domain attribute',
    placeholder: 'example.com'
  },
  secure: {
    type: 'boolean',
    label: 'Secure',
    description: 'Set the Secure flag',
    default: false
  },
  httpOnly: {
    type: 'boolean',
    label: 'HttpOnly',
    description: 'Set the HttpOnly flag',
    default: false
  },
  sameSite: {
    type: 'select',
    label: 'SameSite',
    description: 'SameSite attribute',
    options: [
      { value: '', label: '(unset)' },
      { value: 'Lax', label: 'Lax' },
      { value: 'Strict', label: 'Strict' },
      { value: 'None', label: 'None (requires Secure)' }
    ],
    default: ''
  },
  maxAge: {
    type: 'string',
    label: 'Max-Age (seconds)',
    description: 'Max-Age attribute in seconds',
    placeholder: '3600'
  },
  expires: {
    type: 'string',
    label: 'Expires',
    description: 'Expires attribute (HTTP date)',
    placeholder: 'Wed, 09 Dec 2026 10:00:00 GMT'
  },
  urlEncodeValue: {
    type: 'boolean',
    label: 'URL-encode value',
    description: 'Percent-encode the cookie value',
    default: true
  },
  cookieFormat: {
    type: 'select',
    label: 'Header Format',
    description: 'Build a request Cookie header or a response Set-Cookie header',
    options: [
      { value: 'response', label: 'Set-Cookie (response)', recommended: true },
      { value: 'request', label: 'Cookie (request)' }
    ],
    default: 'response'
  },

  // Key and certificate format tooling
  derOutputFormat: {
    type: 'select',
    label: 'DER Output Format',
    description: 'How to render the decoded DER bytes',
    options: [
      { value: 'hex', label: 'Hexadecimal', recommended: true },
      { value: 'base64', label: 'Base64' }
    ],
    default: 'hex'
  },
  pemLabel: {
    type: 'select',
    label: 'PEM Label',
    description: 'Label for the -----BEGIN / END----- wrapper',
    options: [
      { value: 'CERTIFICATE', label: 'CERTIFICATE', recommended: true },
      { value: 'PUBLIC KEY', label: 'PUBLIC KEY (SPKI)' },
      { value: 'PRIVATE KEY', label: 'PRIVATE KEY (PKCS#8)' },
      { value: 'RSA PRIVATE KEY', label: 'RSA PRIVATE KEY (PKCS#1)' },
      { value: 'EC PRIVATE KEY', label: 'EC PRIVATE KEY (SEC1)' },
      { value: 'CERTIFICATE REQUEST', label: 'CERTIFICATE REQUEST (CSR)' }
    ],
    default: 'CERTIFICATE'
  },

  // Universal detector (detect_input / crypto_detect)
  inputFormat: {
    type: 'select',
    label: 'Input Format',
    description: 'How to interpret the input before analysis',
    options: [
      { value: 'auto', label: 'Auto-detect' },
      { value: 'text', label: 'Text (raw bytes)' },
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'base64', label: 'Base64' }
    ],
    default: 'auto'
  },
  verbose: {
    type: 'boolean',
    label: 'Verbose',
    description: 'Include extra detail (representations analyzed, etc.)',
    default: false
  },

  // Hashing / KDF additional parameters
  outputLength: {
    type: 'number',
    label: 'Output Length (bytes)',
    description: 'Digest output length in bytes',
    default: 32,
    min: 1,
    max: 512
  },
  keyLength: {
    type: 'number',
    label: 'Key Length (bytes)',
    description: 'Derived key length in bytes',
    default: 32,
    min: 1,
    max: 1024
  },
  info: {
    type: 'string',
    label: 'Info',
    description: 'Optional context/application info (HKDF)',
    default: ''
  },
  hash: {
    type: 'select',
    label: 'Hash Function',
    description: 'Underlying hash function',
    options: [
      { value: 'SHA-256', label: 'SHA-256' },
      { value: 'SHA-1', label: 'SHA-1' },
      { value: 'SHA-384', label: 'SHA-384' },
      { value: 'SHA-512', label: 'SHA-512' }
    ],
    default: 'SHA-256'
  },
  variant: {
    type: 'select',
    label: 'Argon2 Variant',
    description: 'Argon2 variant',
    options: [
      { value: 'argon2id', label: 'Argon2id (recommended)' },
      { value: 'argon2i', label: 'Argon2i' },
      { value: 'argon2d', label: 'Argon2d' }
    ],
    default: 'argon2id'
  },
  iterationCountLog2: {
    type: 'number',
    label: 'Iteration Count (log2)',
    description: 'phpass cost: 2^value MD5 iterations',
    default: 13,
    min: 7,
    max: 30
  },
  username: {
    type: 'string',
    label: 'Username',
    description: 'Account username',
    default: ''
  },
  domain: {
    type: 'string',
    label: 'Domain',
    description: 'Windows domain / target name',
    default: ''
  },
  challenge: {
    type: 'string',
    label: 'Server Challenge (hex)',
    description: '8-byte server challenge in hex',
    default: '1122334455667788'
  },
  serverChallenge: {
    type: 'string',
    label: 'Server Challenge (hex)',
    description: '8-byte server challenge in hex',
    default: '1122334455667788'
  },
  clientChallenge: {
    type: 'string',
    label: 'Client Challenge (hex)',
    description: 'Client challenge in hex',
    default: 'aabbccddeeff0011'
  },

  // --- Automatic cryptanalysis (cryptanalysis.js) ---
  saRestarts: {
    type: 'number',
    label: 'Restarts',
    description: 'Number of random restarts for the simulated-annealing solver. Higher = more reliable on short or hard ciphertexts, slower. Leave blank for an automatic value based on text length.',
    placeholder: 'auto',
    default: 0,
    validation: { required: false, min: 0, max: 400 }
  },
  saIterations: {
    type: 'number',
    label: 'Iterations',
    description: 'Total swap budget hint for the annealing search. Leave blank for an automatic value.',
    placeholder: 'auto',
    default: 0,
    validation: { required: false, min: 0, max: 200000 }
  },
  vigMaxKeyLen: {
    type: 'number',
    label: 'Max Key Length',
    description: 'Largest Vigenere key length to consider when estimating the period via Index of Coincidence and Kasiski analysis.',
    default: 16,
    validation: { required: false, min: 2, max: 40 }
  },
  // --- Advanced cryptanalysis (homophonic / transposition / Kryptos) ---
  hcRestarts: {
    type: 'number',
    label: 'Restarts',
    description: 'Random restarts for the homophonic simulated-annealing solver. Higher = more reliable on hard ciphers, slower. Leave blank for an automatic value based on length.',
    placeholder: 'auto',
    default: 0,
    validation: { required: false, min: 0, max: 120 }
  },
  hcIterations: {
    type: 'number',
    label: 'Iterations (sweeps)',
    description: 'Coordinate-ascent sweeps per restart for the homophonic solver. Leave blank for an automatic value. A wall-clock limit always bounds the run.',
    placeholder: 'auto',
    default: 0,
    validation: { required: false, min: 0, max: 20000 }
  },
  ntMaxPeriod: {
    type: 'number',
    label: 'Max Period',
    description: 'Largest transposition period / grid width to test when ranking repeated-bigram and column-IC statistics.',
    default: 30,
    validation: { required: false, min: 2, max: 60 }
  },
  rows: {
    type: 'number',
    label: 'Rows',
    description: 'Grid row count. Leave 0/blank to derive from columns and length (e.g. Z340 uses 20 rows).',
    default: 0,
    validation: { required: false, min: 0, max: 1000 }
  },
  cols: {
    type: 'number',
    label: 'Columns',
    description: 'Grid column count. Leave 0/blank to derive from rows and length (e.g. Z340 uses 17 columns).',
    default: 0,
    validation: { required: false, min: 0, max: 1000 }
  },
  readOrder: {
    type: 'select',
    label: 'Read Order',
    description: 'Order to read the grid when untransposing (and to write it when transposing).',
    default: 'columns',
    options: [
      { value: 'rows', label: 'Rows (row-major)' },
      { value: 'columns', label: 'Columns (column-major)' },
      { value: 'diagonals', label: 'Diagonals (anti-diagonal)' },
      { value: 'boustrophedon', label: 'Boustrophedon (snake rows)' },
      { value: 'boustrophedon_columns', label: 'Boustrophedon (snake columns)' },
      { value: 'decimation', label: '(n,m)-decimation (Z340 diagonal)' }
    ]
  },
  gridRowStep: {
    type: 'number',
    label: 'Decimation Row Step (n)',
    description: 'Row step for the (n,m)-decimation read order (Z340 uses 1). Only used when Read Order = decimation.',
    default: 1,
    showIf: { readOrder: 'decimation' },
    validation: { required: false, min: 1, max: 50 }
  },
  gridColStep: {
    type: 'number',
    label: 'Decimation Col Step (m)',
    description: 'Column step for the (n,m)-decimation read order (Z340 uses 2). Only used when Read Order = decimation.',
    default: 2,
    showIf: { readOrder: 'decimation' },
    validation: { required: false, min: 1, max: 50 }
  },
  kvKey: {
    type: 'string',
    label: 'Vigenere Key',
    description: 'The Vigenere keyword (e.g. Kryptos K1 = PALIMPSEST, K2 = ABSCISSA).',
    default: 'PALIMPSEST',
    placeholder: 'PALIMPSEST'
  },
  kvAlphabet: {
    type: 'string',
    label: 'Alphabet Keyword',
    description: 'Keyword for the keyed tableau alphabet. Kryptos uses KRYPTOS (giving KRYPTOSABCDEFGHIJLMNQUVWXZ).',
    default: 'KRYPTOS',
    placeholder: 'KRYPTOS'
  },
  keyAlphabet: {
    type: 'string',
    file: 'text',
    label: 'Key Alphabet / Keyword',
    description: 'A full 26-letter cipher alphabet (a permutation of A-Z) OR a keyword from which a keyed alphabet is derived (keyword letters first, then the remaining letters in order).',
    placeholder: 'QWERTYUIOPASDFGHJKLZXCVBNM',
    default: 'QWERTYUIOPASDFGHJKLZXCVBNM',
    validation: { required: true }
  },
  from: {
    type: 'string',
    file: 'text',
    label: 'From Characters',
    description: 'Source characters to map from (parallel to "To").',
    placeholder: 'abc',
    validation: { required: false }
  },
  to: {
    type: 'string',
    file: 'text',
    label: 'To Characters',
    description: 'Destination characters to map to (must match the length of "From").',
    placeholder: 'xyz',
    validation: { required: false }
  },

  // ---- Coreutils text suite -------------------------------------------------
  sortMode: {
    type: 'select',
    label: 'Sort Mode',
    description: 'Comparison method for sort.',
    options: [
      { value: 'lexical', label: 'Lexical (default)' },
      { value: 'numeric', label: 'Numeric (-n)' },
      { value: 'version', label: 'Version / natural (-V)' },
      { value: 'month', label: 'Month (-M)' },
      { value: 'random', label: 'Random (-R, seedable)' }
    ],
    default: 'lexical'
  },
  reverse: {
    type: 'select',
    label: 'Reverse (-r)',
    description: 'Reverse the sort order.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  sortUniqueFlag: {
    type: 'select',
    label: 'Unique (-u)',
    description: 'Drop lines with duplicate sort keys.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  sortIgnoreCase: {
    type: 'select',
    label: 'Ignore Case (-f)',
    description: 'Case-insensitive comparison.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  sortField: {
    type: 'number',
    label: 'Key Field (-k)',
    description: 'Sort by the key starting at this 1-based field (0 = whole line).',
    min: 0,
    default: 0
  },
  sortFieldSep: {
    type: 'string',
    label: 'Field Separator',
    description: 'Field separator for -k (empty = whitespace runs).',
    placeholder: '(whitespace)',
    default: ''
  },
  sortStable: {
    type: 'select',
    label: 'Stable (-s)',
    description: 'Keep original order of equal-key lines (no whole-line tie-break).',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  sortSeed: {
    type: 'number',
    label: 'Random Seed',
    description: 'Seed for random sort mode (reproducible).',
    default: 0
  },
  delimiter: {
    type: 'string',
    label: 'Delimiter',
    description: 'Line delimiter (\\n, \\t etc. accepted).',
    placeholder: '\\n',
    default: '\\n'
  },
  uniqCount: {
    type: 'select',
    label: 'Count (-c)',
    description: 'Prefix each line by its occurrence count.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  uniqRepeated: {
    type: 'select',
    label: 'Only Duplicates (-d)',
    description: 'Print only lines that repeat.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  uniqUniqueOnly: {
    type: 'select',
    label: 'Only Unique (-u)',
    description: 'Print only lines that never repeat.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  uniqIgnoreCase: {
    type: 'select',
    label: 'Ignore Case (-i)',
    description: 'Case-insensitive comparison.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  uniqSkipFields: {
    type: 'number',
    label: 'Skip Fields (-f)',
    description: 'Ignore the first N whitespace-delimited fields when comparing.',
    min: 0,
    default: 0
  },
  uniqSkipChars: {
    type: 'number',
    label: 'Skip Chars (-s)',
    description: 'Ignore the first N characters when comparing.',
    min: 0,
    default: 0
  },
  presort: {
    type: 'select',
    label: 'Pre-sort',
    description: 'Sort the input before uniq (uniq only merges adjacent lines).',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  input2: {
    type: 'string',
    file: 'hex',
    label: 'Second Input',
    description: 'The second (sorted) file/text to compare against.',
    placeholder: 'line1\nline2',
    default: ''
  },
  commSuppress1: {
    type: 'select',
    label: 'Suppress Col 1 (-1)',
    description: 'Hide lines unique to the first input.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  commSuppress2: {
    type: 'select',
    label: 'Suppress Col 2 (-2)',
    description: 'Hide lines unique to the second input.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  commSuppress3: {
    type: 'select',
    label: 'Suppress Col 3 (-3)',
    description: 'Hide lines common to both inputs.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  commIgnoreCase: {
    type: 'select',
    label: 'Ignore Case',
    description: 'Case-insensitive comparison.',
    options: [{ value: 'false', label: 'No' }, { value: 'true', label: 'Yes' }],
    default: 'false'
  },
  colDelimiter: {
    type: 'string',
    label: 'Input Delimiter',
    description: 'Column delimiter in the input (empty = whitespace).',
    placeholder: '(whitespace)',
    default: ''
  },
  colOutputSep: {
    type: 'string',
    label: 'Output Separator',
    description: 'Separator placed between aligned columns.',
    placeholder: '  ',
    default: '  '
  },
  shufSeed: {
    type: 'number',
    label: 'Seed',
    description: 'Seed for the shuffle (reproducible).',
    default: 0
  },
  shufCount: {
    type: 'number',
    label: 'Count (-n)',
    description: 'Output at most this many lines (0 = all).',
    min: 0,
    default: 0
  },
  seqFirst: {
    type: 'number',
    label: 'First',
    description: 'First number in the sequence.',
    default: 1
  },
  seqLast: {
    type: 'number',
    label: 'Last',
    description: 'Last number in the sequence.',
    default: 10
  },
  seqStep: {
    type: 'number',
    label: 'Step',
    description: 'Increment between numbers.',
    default: 1
  },
  seqSep: {
    type: 'string',
    label: 'Separator',
    description: 'Separator between numbers (default newline).',
    placeholder: '\\n',
    default: '\\n'
  },
  fmtWidth: {
    type: 'number',
    label: 'Width',
    description: 'Target line width for reflow.',
    min: 1,
    default: 75
  },
  prColumns: {
    type: 'number',
    label: 'Columns',
    description: 'Number of columns to arrange lines into.',
    min: 1,
    default: 2
  },
  prWidth: {
    type: 'number',
    label: 'Page Width',
    description: 'Total page width in characters.',
    min: 1,
    default: 72
  },
  prSep: {
    type: 'string',
    label: 'Column Separator',
    description: 'Separator between columns (empty = pad to width).',
    placeholder: '(pad)',
    default: ''
  },
  splitLines: {
    type: 'number',
    label: 'Lines per Chunk',
    description: 'Number of lines in each output chunk.',
    min: 1,
    default: 1000
  },
  splitLabel: {
    type: 'select',
    label: 'Label Sections',
    description: 'Prefix each chunk with a "==> part NN <==" header.',
    options: [{ value: 'true', label: 'Yes' }, { value: 'false', label: 'No' }],
    default: 'true'
  },
  csplitPattern: {
    type: 'string',
    label: 'Split Pattern',
    description: 'Regex; a matching line starts a new section.',
    placeholder: '^Chapter',
    default: ''
  },
  csplitLabel: {
    type: 'select',
    label: 'Label Sections',
    description: 'Prefix each section with a "==> part NN <==" header.',
    options: [{ value: 'true', label: 'Yes' }, { value: 'false', label: 'No' }],
    default: 'true'
  },
  odFormat: {
    type: 'select',
    label: 'Dump Format',
    description: 'Byte dump radix.',
    options: [
      { value: 'octal', label: 'Octal' },
      { value: 'hex', label: 'Hex' },
      { value: 'decimal', label: 'Decimal' },
      { value: 'char', label: 'Named char' }
    ],
    default: 'octal'
  },
  pathSuffix: {
    type: 'string',
    label: 'Suffix to Strip',
    description: 'Optional suffix removed from the base name (e.g. .txt).',
    placeholder: '.txt',
    default: ''
  },
  numfmtMode: {
    type: 'select',
    label: 'Unit System',
    description: 'IEC (1024, KiB) or SI (1000, KB).',
    options: [
      { value: 'iec', label: 'IEC (1024)' },
      { value: 'si', label: 'SI (1000)' }
    ],
    default: 'iec'
  },

  // Crypto attack / misuse toolkit parameters
  knownHash: {
    type: 'string',
    file: 'hex',
    label: 'Known Hash',
    description: 'The known digest H = Hash(secret || message), as hex.',
    placeholder: 'e.g. 6c3b... (hex)',
    validation: { required: true }
  },
  originalLength: {
    type: 'number',
    label: 'Original Length (bytes)',
    description: 'Total length in bytes of secret || message that produced the known hash.',
    default: 0,
    validation: { required: true, min: 0 }
  },
  appendData: {
    type: 'string',
    label: 'Append Data',
    description: 'Data to append after the glue padding.',
    placeholder: '&admin=true',
    default: ''
  },
  hashAlgo: {
    type: 'select',
    label: 'Hash Algorithm',
    description: 'Merkle-Damgard hash to extend.',
    options: [
      { value: 'md5', label: 'MD5' },
      { value: 'sha1', label: 'SHA-1' },
      { value: 'sha256', label: 'SHA-256' },
      { value: 'sha512', label: 'SHA-512' }
    ],
    default: 'sha256'
  },
  appendFormat: {
    type: 'select',
    label: 'Append Data Format',
    description: 'How to interpret the append data.',
    options: [
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'hex', label: 'Hexadecimal' }
    ],
    default: 'text'
  },
  ecbBlockSize: {
    type: 'number',
    label: 'Block Size (bytes)',
    description: 'Cipher block size to scan for repeats (AES = 16).',
    default: 16,
    validation: { required: false, min: 1 }
  },
  desiredText: {
    type: 'string',
    label: 'Desired Plaintext',
    description: 'What you want the target block to decrypt to (same length as the known plaintext).',
    placeholder: ';admin=true;',
    validation: { required: true }
  },
  priorBlock: {
    type: 'string',
    label: 'Prior Ciphertext Block / IV (hex)',
    description: 'The ciphertext block before the target (or the IV for block 0), as hex.',
    placeholder: '00112233... (hex)',
    validation: { required: true, pattern: /^[0-9a-fA-F\s]*$/, message: 'must be hex' }
  },
  bitflipFormat: {
    type: 'select',
    label: 'Plaintext Format',
    description: 'How to interpret the known and desired plaintext.',
    options: [
      { value: 'text', label: 'Text (UTF-8)' },
      { value: 'hex', label: 'Hexadecimal' }
    ],
    default: 'text'
  },
  oracleKey: {
    type: 'string',
    file: 'hex',
    label: 'Oracle Key (optional)',
    description: 'Local AES key (hex, 16/24/32 bytes) or passphrase for the simulated oracle. Blank = demo key.',
    placeholder: '000102030405060708090a0b0c0d0e0f',
    default: ''
  },
  rsaMode: {
    type: 'select',
    label: 'Attack Mode',
    description: 'Which RSA weakness to exploit.',
    options: [
      { value: 'fermat', label: 'Fermat (close primes)' },
      { value: 'wiener', label: 'Wiener (small d)' },
      { value: 'common_modulus', label: 'Common modulus (same n, two e)' },
      { value: 'hastad', label: 'Hastad broadcast (small e)' },
      { value: 'pollard_p_minus_1', label: 'Pollard p-1' }
    ],
    default: 'fermat'
  },
  rsaN: {
    type: 'string',
    file: 'auto',
    label: 'Modulus n',
    description: 'RSA modulus (decimal or 0x-hex), or a public key in any form (PEM, OpenSSH, JWK, certificate): n and e are taken from it. Can also be given in the Input box.',
    placeholder: 'decimal or 0x...',
    default: ''
  },
  rsaE: {
    type: 'string',
    label: 'Public Exponent e',
    description: 'Public exponent (optional for factoring modes; required for Wiener / Hastad).',
    placeholder: '65537',
    default: ''
  },
  rsaC: {
    type: 'string',
    label: 'Ciphertext c (optional)',
    description: 'Ciphertext to decrypt once the key is recovered (decimal or 0x-hex).',
    placeholder: 'decimal or 0x...',
    default: ''
  },
  rsaE1: {
    type: 'string', label: 'Exponent e1', description: 'First public exponent (common-modulus mode).', placeholder: '3', default: ''
  },
  rsaE2: {
    type: 'string', label: 'Exponent e2', description: 'Second public exponent (common-modulus mode).', placeholder: '65537', default: ''
  },
  rsaC1: {
    type: 'string', label: 'Ciphertext c1', description: 'First ciphertext (common-modulus mode).', placeholder: 'decimal or 0x...', default: ''
  },
  rsaC2: {
    type: 'string', label: 'Ciphertext c2', description: 'Second ciphertext (common-modulus mode).', placeholder: 'decimal or 0x...', default: ''
  },
  rsaModuli: {
    type: 'string', label: 'Moduli list', description: 'Hastad: comma/space/newline separated moduli n1,n2,...', placeholder: 'n1, n2, n3', default: ''
  },
  rsaCts: {
    type: 'string', label: 'Ciphertext list', description: 'Hastad: ciphertexts c1,c2,... matching the moduli order.', placeholder: 'c1, c2, c3', default: ''
  },
  rsaBound: {
    type: 'number', label: 'Smoothness Bound B', description: 'Pollard p-1 bound (higher = slower, finds smoother factors).', default: 100000, validation: { required: false, min: 2 }
  },
  ecdsaR: {
    type: 'string', label: 'Shared r', description: 'The r value shared by both signatures (decimal or 0x-hex).', placeholder: 'decimal or 0x...', validation: { required: true }
  },
  ecdsaS1: {
    type: 'string', label: 's1', description: 'First signature s value.', placeholder: 'decimal or 0x...', validation: { required: true }
  },
  ecdsaS2: {
    type: 'string', label: 's2', description: 'Second signature s value.', placeholder: 'decimal or 0x...', validation: { required: true }
  },
  ecdsaH1: {
    type: 'string', label: 'h1 (message hash 1)', description: 'Hash of the first message, as an integer (decimal or 0x-hex).', placeholder: 'decimal or 0x...', validation: { required: true }
  },
  ecdsaH2: {
    type: 'string', label: 'h2 (message hash 2)', description: 'Hash of the second message, as an integer (decimal or 0x-hex).', placeholder: 'decimal or 0x...', validation: { required: true }
  },
  ecdsaCurve: {
    type: 'select',
    label: 'Curve',
    description: 'Elliptic curve (sets the group order n).',
    options: [
      { value: 'P-256', label: 'P-256 (secp256r1)' },
      { value: 'P-384', label: 'P-384 (secp384r1)' },
      { value: 'P-521', label: 'P-521 (secp521r1)' },
      { value: 'secp256k1', label: 'secp256k1' }
    ],
    default: 'P-256'
  },
  cribText: {
    type: 'string',
    file: 'text',
    label: 'Crib (known plaintext guess)',
    description: 'A guessed word/phrase to drag across c1 XOR c2.',
    placeholder: 'the ',
    validation: { required: true }
  },
  secondCiphertext: {
    type: 'string',
    file: 'hex',
    label: 'Second Ciphertext',
    description: 'The second ciphertext under the SAME keystream (two-time pad).',
    placeholder: 'hex by default',
    validation: { required: true }
  },
  xorFormat: {
    type: 'select',
    label: 'Ciphertext Format',
    description: 'How to interpret the ciphertext input(s).',
    options: [
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'base64', label: 'Base64' },
      { value: 'text', label: 'Text (raw bytes)' }
    ],
    default: 'hex'
  },
  xorMaxKeyLen: {
    type: 'number',
    label: 'Max Key Length',
    description: 'Largest repeating-key length to test (Hamming-distance search).',
    default: 40,
    validation: { required: false, min: 2, max: 256 }
  },

  // ===== Signature + RSA scheme variant params (signatures) =====
  rsaKey: {
    type: 'key',
    keyKind: 'rsa',
    file: 'auto',
    label: 'RSA key',
    description: 'Any RSA key: PEM (PKCS#1, PKCS#8, SPKI, encrypted, certificate), DER as hex/base64, JWK, OpenSSH, n/e/d lines, or the whole Generate RSA Key Pair output (the half the operation needs is used).',
    placeholder: '-----BEGIN PRIVATE KEY-----  /  -----BEGIN PUBLIC KEY-----  /  ssh-rsa AAAA...  /  {"kty":"RSA",...}',
    default: '',
    validation: { required: true }
  },
  keyPassphrase: {
    type: 'string',
    label: 'Key passphrase',
    description: 'Passphrase of an encrypted private key (ENCRYPTED PRIVATE KEY or Proc-Type: 4,ENCRYPTED).',
    placeholder: 'only for encrypted keys',
    default: '',
    // Shown only when the key field holds an encrypted key (or a passphrase is already set).
    visibleIf: (p) => !!(p && (p.keyPassphrase || /ENCRYPTED|openssh-key-v1/i.test(String(p.rsaKey || p.jwtSecret || ''))))
  },
  rsaSignature: {
    type: 'string',
    file: 'dataurl',
    label: 'Signature',
    description: 'Signature to verify: base64 / base64url / hex text, or attach the binary signature file.',
    placeholder: 'base64 or hex signature, or attach a .sig file',
    default: '',
    validation: { required: true }
  },
  sigHash: {
    type: 'select',
    label: 'Hash',
    description: 'Digest used by the scheme (also MGF1 for PSS and OAEP).',
    options: [
      { value: 'SHA-256', label: 'SHA-256' },
      { value: 'SHA-384', label: 'SHA-384' },
      { value: 'SHA-512', label: 'SHA-512' },
      { value: 'SHA-1', label: 'SHA-1 (legacy, OpenSSL OAEP default)' }
    ],
    default: 'SHA-256'
  },
  saltLength: {
    type: 'select',
    label: 'PSS salt length',
    description: 'digest = hash length (default), max = largest that fits, auto = detect when verifying, or a number of bytes.',
    options: [
      { value: 'digest', label: 'digest (hash length)' },
      { value: 'max', label: 'max' },
      { value: 'auto', label: 'auto (verify: detect)' },
      { value: '0', label: '0' },
      { value: '20', label: '20' },
      { value: '32', label: '32' },
      { value: '48', label: '48' },
      { value: '64', label: '64' }
    ],
    default: 'digest'
  },
  oaepLabel: {
    type: 'string',
    label: 'OAEP label',
    description: 'Optional OAEP label as UTF-8 text. Leave empty for no label.',
    placeholder: 'empty = no label',
    default: '',
    validation: { required: false }
  },
  rsaMsgFormat: {
    type: 'select',
    label: 'Input as',
    description: 'How the input message / plaintext is read. auto = hex when the whole input is hex, otherwise UTF-8 text.',
    options: [
      { value: 'auto', label: 'auto (hex if all hex, else text)' },
      { value: 'text', label: 'UTF-8 text' },
      { value: 'hex', label: 'hex' },
      { value: 'base64', label: 'base64' }
    ],
    default: 'auto'
  },
  rsaOutFormat: {
    type: 'select',
    label: 'Output as',
    description: 'Encoding of the signature / ciphertext output.',
    options: [
      { value: 'base64', label: 'base64' },
      { value: 'hex', label: 'hex' },
      { value: 'base64url', label: 'base64url' }
    ],
    default: 'base64'
  },
  rsaInFormat: {
    type: 'select',
    label: 'Ciphertext / signature as',
    description: 'How the ciphertext or signature is read. auto = hex when it is all hex, otherwise base64.',
    options: [
      { value: 'auto', label: 'auto (hex or base64)' },
      { value: 'base64', label: 'base64' },
      { value: 'hex', label: 'hex' }
    ],
    default: 'auto'
  },
  rsaPlainFormat: {
    type: 'select',
    label: 'Plaintext as',
    description: 'Encoding of the decrypted output.',
    options: [
      { value: 'text', label: 'UTF-8 text' },
      { value: 'hex', label: 'hex' },
      { value: 'base64', label: 'base64' }
    ],
    default: 'text'
  },
  privateKey: {
    type: 'key',
    keyKind: 'any',
    file: 'auto',
    label: 'Private key',
    description: 'Private key (PEM, DER as hex/base64, JWK ...).',
    placeholder: '-----BEGIN PRIVATE KEY-----'
  },
  publicKey: {
    type: 'key',
    keyKind: 'any',
    file: 'auto',
    label: 'Public key',
    description: 'Public key (PEM, DER as hex/base64, JWK, OpenSSH ...).',
    placeholder: '-----BEGIN PUBLIC KEY-----'
  },
  compare: {
    type: 'textarea',
    file: 'dataurl',
    label: 'Compare with',
    description: 'Second text, or attach a file (binary files are compared byte by byte).',
    placeholder: 'second text or attach a file'
  },
  edPrivateKey: {
    type: 'string',
    file: 'hex',
    label: 'Private Key (hex seed)',
    description: 'EdDSA private key / seed as hex (32 bytes for Ed25519, 57 for Ed448).',
    placeholder: '833fe6...',
    default: '',
    validation: { required: true }
  },
  edPublicKey: {
    type: 'string',
    file: 'hex',
    label: 'Public Key (hex)',
    description: 'EdDSA public key as hex.',
    placeholder: 'ec172b...',
    default: '',
    validation: { required: true }
  },
  edSignature: {
    type: 'string',
    file: 'hex',
    label: 'Signature (hex)',
    description: 'EdDSA signature to verify, as hex.',
    placeholder: '98a702...',
    default: '',
    validation: { required: true }
  },
  edContext: {
    type: 'string',
    label: 'Context',
    description: 'Ed25519ctx context string (UTF-8). RFC 8032 allows 0 to 255 bytes.',
    placeholder: 'foo',
    default: '',
    validation: { required: false }
  },
  hbsSignature: {
    type: 'string',
    file: 'hex',
    label: 'Signature (hex)',
    description: 'LMS/HSS signature as hex (RFC 8554).',
    placeholder: '00000001...',
    default: '',
    validation: { required: true }
  },
  hbsPublicKey: {
    type: 'string',
    file: 'hex',
    label: 'Public Key (hex)',
    description: 'LMS/HSS public key as hex (RFC 8554).',
    placeholder: '00000002...',
    default: '',
    validation: { required: true }
  },

  // MAC suite parameters
  macKey: {
    type: 'string',
    file: 'hex',
    label: 'Key (hex or text)',
    description: 'MAC key. Hex is auto-detected (e.g. a 32-hex 16-byte AES-CMAC key); otherwise treated as UTF-8 text.',
    placeholder: '2b7e151628aed2a6abf7158809cf4f3c',
    default: '',
    validation: { required: true }
  },
  polyKey: {
    type: 'string',
    file: 'hex',
    label: 'Poly1305 Key (32 bytes hex)',
    description: 'One-time Poly1305 key, exactly 32 bytes = 64 hex characters.',
    placeholder: '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b',
    default: '',
    validation: { required: true }
  },
  macIv: {
    type: 'string',
    file: 'hex',
    label: 'IV / Nonce (hex)',
    description: 'GMAC initialization vector in hex (12 bytes recommended). Defaults to 12 zero bytes if empty.',
    placeholder: '3c819d9a9bed087615030b65',
    default: '',
    validation: { required: false }
  },
  customization: {
    type: 'string',
    label: 'Customization String S',
    description: 'Optional domain-separation string (NIST SP 800-185). Leave empty for none.',
    placeholder: 'My Tagged Application',
    default: '',
    validation: { required: false }
  },
  outputBits: {
    type: 'number',
    label: 'Output Length (bits)',
    description: 'Requested output length in bits (rounded up to whole bytes).',
    placeholder: '256',
    default: 256,
    min: 8,
    validation: { required: false }
  },
  blockSize: {
    type: 'number',
    label: 'Block Size B (bytes)',
    description: 'ParallelHash block size B in bytes (SP 800-185).',
    placeholder: '8',
    default: 8,
    min: 1,
    validation: { required: false }
  },

  // Classical / CTF ciphers (ctf area) - new, additive
  chaoLeft: {
    type: 'string', label: 'Left (cipher) alphabet',
    description: '26-letter cipher-side alphabet (blank = Chaocipher standard)',
    placeholder: 'HXUCZVAMDSLKPEFJRIGTWOBNYQ', default: ''
  },
  chaoRight: {
    type: 'string', label: 'Right (plain) alphabet',
    description: '26-letter plain-side alphabet (blank = Chaocipher standard)',
    placeholder: 'PTLNBQDEOYSFAVZKGJRIHWXUMC', default: ''
  },
  hillKey: {
    type: 'string', label: 'Key (N*N letters)',
    description: 'Hill key as a perfect-square run of letters, e.g. GYBNQKURP for 3x3',
    placeholder: 'GYBNQKURP', default: 'GYBNQKURP'
  },
  hillCribCipher: {
    type: 'string', label: 'Crib ciphertext',
    description: 'Ciphertext matching the known plaintext (the Input is the known plaintext)',
    placeholder: 'POHFIN...'
  },
  hillBlockSize: {
    type: 'number', label: 'Block size (N)',
    description: 'Hill matrix size N for the known-plaintext solve', default: 3, min: 2
  },
  morseKey: {
    type: 'string', label: 'Keyword',
    description: 'Keyword that mixes the 26-letter alphabet over the Morse trigraph table',
    placeholder: 'KEY', default: ''
  },
  morbitKey: {
    type: 'string', label: 'Key (9-digit permutation)',
    description: 'A permutation of digits 1-9 mapping the 9 Morse digraphs (blank = 123456789)',
    placeholder: '123456789', default: ''
  },
  polluxKey: {
    type: 'string', label: 'Key (10 symbols over . - x)',
    description: 'Ten characters over . - x; index = digit 0-9 (must include each of . - x)',
    placeholder: '.-x.-x.-x.', default: ''
  },
  fromLayout: {
    type: 'select', label: 'From layout', default: 'qwerty',
    options: [
      { value: 'qwerty', label: 'QWERTY' }, { value: 'dvorak', label: 'Dvorak' },
      { value: 'colemak', label: 'Colemak' }, { value: 'qwertz', label: 'QWERTZ' },
      { value: 'azerty', label: 'AZERTY' }
    ]
  },
  toLayout: {
    type: 'select', label: 'To layout', default: 'dvorak',
    options: [
      { value: 'qwerty', label: 'QWERTY' }, { value: 'dvorak', label: 'Dvorak' },
      { value: 'colemak', label: 'Colemak' }, { value: 'qwertz', label: 'QWERTZ' },
      { value: 'azerty', label: 'AZERTY' }
    ]
  },
  rowShift: {
    type: 'number', label: 'Row shift', description: 'Positions to shift along each QWERTY row', default: 1
  },
  bookKeyText: {
    type: 'string', label: 'Key text',
    description: 'Reference text to index into (blank = Declaration of Independence / Beale B2)',
    placeholder: 'Paste the key text...', default: ''
  },
  bookIndexForm: {
    type: 'select', label: 'Index form', default: 'word',
    options: [
      { value: 'word', label: 'Word number' },
      { value: 'line_word', label: 'Line, Word' },
      { value: 'page_line_word', label: 'Page, Line, Word' }
    ]
  },
  vicKeygroup: {
    type: 'string', label: 'Keygroup (5 digits)', description: 'Random 5-digit indicator group',
    placeholder: '72401', default: '72401'
  },
  vicDate: {
    type: 'string', label: 'Date digits', description: 'Date as digits, 6+ (e.g. 139195 for 13 Sept 1959)',
    placeholder: '139195', default: '139195'
  },
  vicPhrase: {
    type: 'string', label: 'Key phrase', description: 'Secret phrase (first 20 letters used)',
    placeholder: 'TWASTHENIGHTBEFORECH', default: 'TWASTHENIGHTBEFORECH'
  },
  vicPersonal: {
    type: 'number', label: 'Personal number', description: 'Agent personal number', default: 6, min: 0
  },
  vicMnemonic: {
    type: 'string', label: 'Checkerboard mnemonic',
    description: '8 high-frequency letters across words; word breaks set the 2 blank columns',
    placeholder: 'AT ONE SIR', default: 'AT ONE SIR'
  },
  baseRadix: {
    type: 'number', label: 'Radix (2-64)', description: 'Numeric base for Base-N custom', default: 64, min: 2, max: 64
  },
  baseAlphabet: {
    type: 'string', label: 'Custom alphabet (optional)',
    description: 'Override the auto alphabet; length defines the radix if given',
    placeholder: '(auto)', default: ''
  },
  bfInput: {
    type: 'string', label: 'Program input (stdin)',
    description: 'Bytes fed to the , command', placeholder: '', default: ''
  },

  // Media steganography params
  stegMessage: {
    type: 'string', label: 'Secret message',
    description: 'Text to hide inside the carrier', placeholder: 'secret...', default: ''
  },
  stegTechnique: {
    type: 'select', label: 'Technique', default: 'lsb',
    description: 'Embedding method. spread_spectrum is non-blind (extraction needs the original carrier).',
    options: [
      { value: 'lsb', label: 'LSB (simple, highest capacity)' },
      { value: 'lsb_enhanced', label: 'Enhanced LSB (MLEA + magic matrix)' },
      { value: 'pvd', label: 'PVD (pixel value differencing)' },
      { value: 'adaptive', label: 'Adaptive (edge/texture, redundant)' },
      { value: 'dct', label: 'DCT (transform domain)' },
      { value: 'dwt', label: 'DWT (Haar wavelet, QIM)' },
      { value: 'spread_spectrum', label: 'Spread spectrum (non-blind)' }
    ]
  },
  stegPassword: {
    type: 'string', label: 'Password (optional)',
    description: 'Used by Enhanced LSB and Spread spectrum; must match on extract', placeholder: '', default: ''
  },
  stegOriginal: {
    type: 'string', label: 'Original carrier (spread spectrum only)',
    description: 'The unmodified "SIMG1:" carrier; required only to extract spread_spectrum',
    placeholder: 'SIMG1:...', default: '',
    showIf: { stegTechnique: 'spread_spectrum' }
  },

  // ===== Stego format-anomaly / enhancement / audio tooling (stegFormats.js) =====
  bytesFormat: {
    type: 'select', label: 'Input bytes format', default: 'auto',
    description: 'How to read the carrier bytes. Auto detects an SWAV1 carrier, hex, or base64.',
    options: [
      { value: 'auto', label: 'Auto-detect' },
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' }
    ]
  },
  pngMaxDim: {
    type: 'number', label: 'Max dimension to try', default: 2048, min: 1,
    description: 'Upper bound for the brute-forced width/height; bounds the CRC search.'
  },
  enhance: {
    type: 'select', label: 'Filter', default: 'highpass',
    description: 'Enhancement filter applied to the SIMG1 carrier to reveal hidden content.',
    options: [
      { value: 'highpass', label: 'High-pass / noise residual' },
      { value: 'histeq', label: 'Histogram equalization' },
      { value: 'contrast', label: 'Contrast stretch' },
      { value: 'gamma', label: 'Gamma' }
    ]
  },
  enhanceAmount: {
    type: 'number', label: 'Amount', default: 2,
    description: 'High-pass amplification, or the gamma exponent (>1 brightens).'
  },
  elaQuality: {
    type: 'number', label: 'Quality', default: 75, min: 1, max: 100,
    description: 'Re-quantization quality for the ELA approximation (lower = stronger error level).'
  },
  elaScale: {
    type: 'number', label: 'Scale', default: 15,
    description: 'Per-pixel difference amplification factor for the ELA map.'
  },
  wsCover: {
    type: 'string', label: 'Cover text (optional)', default: '',
    description: 'Visible text to carry the hidden bits in its trailing whitespace; lines are added if needed.',
    placeholder: 'The quick brown fox...'
  },

  // ===== StegSolve / zsteg filter suite (stegFilters.js, stego_tools) =====
  stegImgFmt: {
    type: 'select', label: 'Output image as', default: 'png',
    description: 'PNG data URL (viewable directly) or a SIMG1 carrier (chainable into another filter)',
    options: [
      { value: 'png', label: 'PNG data URL (viewable)' },
      { value: 'simg', label: 'SIMG1 carrier (chainable)' }
    ]
  },
  planeChannel: {
    type: 'select', label: 'Channel', default: 'r',
    description: 'Colour channel to read the bit-plane from',
    options: [
      { value: 'r', label: 'Red' },
      { value: 'g', label: 'Green' },
      { value: 'b', label: 'Blue' },
      { value: 'a', label: 'Alpha' },
      { value: 'all', label: 'All (R|G|B)' }
    ]
  },
  planeIndex: {
    type: 'select', label: 'Bit plane', default: '0',
    description: '0 = LSB ... 7 = MSB',
    options: [
      { value: '0', label: '0 (LSB)' }, { value: '1', label: '1' },
      { value: '2', label: '2' }, { value: '3', label: '3' },
      { value: '4', label: '4' }, { value: '5', label: '5' },
      { value: '6', label: '6' }, { value: '7', label: '7 (MSB)' }
    ]
  },
  colorFilter: {
    type: 'select', label: 'Filter', default: 'invert',
    description: 'StegSolve-style colour transform',
    options: [
      { value: 'invert', label: 'Invert (self-inverse)' },
      { value: 'grayscale', label: 'Grayscale (luminance)' },
      { value: 'gray-bits', label: 'Gray bits (luminance LSB)' },
      { value: 'isolate-red', label: 'Isolate red' },
      { value: 'isolate-green', label: 'Isolate green' },
      { value: 'isolate-blue', label: 'Isolate blue' },
      { value: 'isolate-alpha', label: 'Isolate alpha' },
      { value: 'random-colormap', label: 'Random colormap (seeded)' },
      { value: 'threshold', label: 'Threshold' }
    ]
  },
  colorSeed: {
    type: 'number', label: 'Colormap seed', default: 1, min: 0,
    description: 'Deterministic seed for the random-colormap filter'
  },
  colorThreshold: {
    type: 'number', label: 'Threshold (0-255)', default: 128, min: 0, max: 255,
    description: 'Luminance cutoff for the threshold filter',
    showIf: { colorFilter: 'threshold' }
  },
  xorMaskByte: {
    type: 'string', label: 'XOR mask byte', default: 'ff',
    description: 'Constant byte XORed into each R,G,B byte. Hex ("ff", "0x3c") or decimal (0-255).',
    placeholder: 'ff'
  },
  andMaskByte: {
    type: 'string', label: 'AND mask byte', default: '01',
    description: 'Constant byte ANDed with each R,G,B byte (isolate planes). Hex ("01") or decimal.',
    placeholder: '01'
  },
  imageB: {
    type: 'string', label: 'Second image (B)', default: '',
    description: 'A "SIMG1:" carrier to combine with the input image (A)',
    placeholder: 'SIMG1:...'
  },
  combineOp: {
    type: 'select', label: 'Combine operation', default: 'xor',
    description: 'Pixelwise A op B across R,G,B',
    options: [
      { value: 'xor', label: 'XOR (A ^ B)' },
      { value: 'add', label: 'ADD (A + B, clamped)' },
      { value: 'sub', label: 'SUB (A - B, clamped)' },
      { value: 'and', label: 'AND (A & B)' },
      { value: 'or', label: 'OR (A | B)' }
    ]
  },
  lsbBitOrder: {
    type: 'string', label: 'Bit planes', default: 'b1',
    description: 'Planes to read, e.g. "b1" (LSB), "b1,b2" or "0,1". b1 = plane 0.',
    placeholder: 'b1'
  },
  lsbChannelOrder: {
    type: 'select', label: 'Channel order', default: 'r',
    description: 'Channel(s) and order to pull bits from',
    options: [
      { value: 'r', label: 'r' }, { value: 'g', label: 'g' }, { value: 'b', label: 'b' },
      { value: 'a', label: 'a' },
      { value: 'rgb', label: 'rgb' }, { value: 'bgr', label: 'bgr' },
      { value: 'rgba', label: 'rgba' }, { value: 'gb', label: 'gb' }
    ]
  },
  lsbBit: {
    type: 'select', label: 'Bit direction', default: 'msb',
    description: 'Which bit of the output byte the first extracted bit fills',
    options: [
      { value: 'msb', label: 'MSB first' },
      { value: 'lsb', label: 'LSB first' }
    ]
  },
  lsbScan: {
    type: 'select', label: 'Scan order', default: 'xy',
    description: 'Pixel traversal: xy = row-major, yx = column-major',
    options: [
      { value: 'xy', label: 'xy (row-major)' },
      { value: 'yx', label: 'yx (column-major)' }
    ]
  },
  zstegMinRun: {
    type: 'number', label: 'Min printable run', default: 6, min: 2, max: 64,
    description: 'Only candidate strings at least this many printable chars are reported'
  },

  // ===== Steganalysis (steganography/steganalysis.js) =====
  fftSize: {
    type: 'number', label: 'FFT size', default: 1024, min: 2, max: 8192,
    description: 'STFT window / FFT length (rounded up to a power of two). Larger = finer frequency, coarser time.'
  },
  overlap: {
    type: 'number', label: 'Window overlap', default: 0.5, min: 0, max: 0.95, step: 0.05,
    description: 'Fraction of overlap between successive STFT windows (0-0.95)'
  },
  saColormap: {
    type: 'select', label: 'Colormap', default: 'grayscale',
    description: 'Palette for the rendered spectrogram / frequency image',
    options: [
      { value: 'grayscale', label: 'Grayscale' },
      { value: 'viridis', label: 'Viridis' }
    ]
  },
  logScale: {
    type: 'boolean', label: 'Logarithmic magnitude', default: true,
    description: 'Compress magnitudes with log scaling so faint detail (hidden images) becomes visible'
  },
  saOutput: {
    type: 'select', label: 'Output format', default: 'carrier',
    description: 'How to emit the result. Images: a SIMG1 carrier (viewer-renderable) or a PNG data-URL. Histogram also supports CSV.',
    options: [
      { value: 'carrier', label: 'SIMG1 image carrier' },
      { value: 'png', label: 'PNG data-URL' },
      { value: 'both', label: 'Carrier + PNG data-URL' },
      { value: 'csv', label: 'CSV (histogram only)' }
    ]
  },

  // ===== Networking parsers (netparse.js) =====
  ipRangeOutput: {
    type: 'select',
    label: 'Output',
    description: 'Summary (network, broadcast, counts) or a bounded list of every address',
    options: [
      { value: 'summary', label: 'Summary' },
      { value: 'expand', label: 'Expand addresses' }
    ],
    default: 'summary'
  },
  ipExpandLimit: {
    type: 'number',
    label: 'Expand limit',
    description: 'Maximum number of addresses to list when expanding a range',
    default: 256,
    min: 1,
    showIf: { ipRangeOutput: 'expand' },
    validation: { required: false }
  },
  ipOutputFormat: {
    type: 'select',
    label: 'Output format',
    description: 'Representation to convert the address into',
    options: [
      { value: 'dotted', label: 'Dotted decimal' },
      { value: 'integer', label: 'Integer' },
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'octal', label: 'Octal' },
      { value: 'binary', label: 'Binary' },
      { value: 'ipv6', label: 'IPv6 address' }
    ],
    default: 'integer'
  },
  ipInputFormat: {
    type: 'select',
    label: 'Input format',
    description: 'How to read the input value (auto-detect works for most cases)',
    options: [
      { value: 'auto', label: 'Auto-detect' },
      { value: 'dotted', label: 'Dotted decimal' },
      { value: 'integer', label: 'Integer' },
      { value: 'hex', label: 'Hexadecimal' },
      { value: 'octal', label: 'Octal' },
      { value: 'binary', label: 'Binary' },
      { value: 'ipv6', label: 'IPv6 address' }
    ],
    default: 'auto'
  },
  groupPrefix: {
    type: 'number',
    label: 'Subnet prefix',
    description: 'Prefix length to group by (e.g. 24 for IPv4 /24, 48 for IPv6 /48)',
    default: 24,
    min: 0,
    max: 128,
    validation: { required: false }
  },

  // Forensics / media (forensicsOps.js)
  exifOutputFormat: {
    type: 'select', label: 'Output format', default: 'hex',
    description: 'Encoding of the cleaned image bytes',
    options: [
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' }
    ]
  },
  qrErrorCorrection: {
    type: 'select', label: 'Error correction', default: 'M',
    description: 'QR error-correction level (higher = more redundancy, larger code)',
    options: [
      { value: 'L', label: 'L (~7%)' },
      { value: 'M', label: 'M (~15%)' },
      { value: 'Q', label: 'Q (~25%)' },
      { value: 'H', label: 'H (~30%)' }
    ]
  },
  qrOutput: {
    type: 'select', label: 'Output', default: 'svg',
    description: 'svg = SVG markup, dataurl = SVG data-URL, carrier = raw-RGBA "SIMG1:" (parseable by Parse QR Code)',
    options: [
      { value: 'svg', label: 'SVG' },
      { value: 'dataurl', label: 'Data-URL (SVG)' },
      { value: 'carrier', label: 'SIMG1 RGBA carrier' }
    ]
  },
  qrWidth: {
    type: 'number', label: 'Image width', default: 0, min: 0,
    description: 'Width in pixels - only needed for raw RGBA input (leave 0 for a SIMG1 carrier)'
  },
  qrHeight: {
    type: 'number', label: 'Image height', default: 0, min: 0,
    description: 'Height in pixels - only needed for raw RGBA input (leave 0 for a SIMG1 carrier)'
  },
  ssdeepOther: {
    type: 'string', label: 'Second ssdeep hash',
    description: 'The other "blocksize:h1:h2" hash to compare against the input hash',
    placeholder: '3:AABBCC:DDEE', default: ''
  },
  carveAction: {
    type: 'select', label: 'Action', default: 'report',
    description: 'report = list embedded signatures + appended data; extract = pull one region out',
    options: [
      { value: 'report', label: 'Report (scan)' },
      { value: 'extract', label: 'Extract region' }
    ]
  },
  carveIndex: {
    type: 'number', label: 'Region index', default: 0, min: 0,
    description: 'Which found signature to extract (see the report indices)',
    showIf: { carveAction: 'extract' }
  },
  carveFormat: {
    type: 'select', label: 'Extract format', default: 'hex',
    description: 'Encoding of the extracted region',
    options: [
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' }
    ],
    showIf: { carveAction: 'extract' }
  },
  bitChannel: {
    type: 'select', label: 'Channel', default: 'r',
    description: 'Colour channel to read bits from',
    options: [
      { value: 'r', label: 'Red' },
      { value: 'g', label: 'Green' },
      { value: 'b', label: 'Blue' },
      { value: 'a', label: 'Alpha' },
      { value: 'all', label: 'All (R,G,B)' }
    ]
  },
  bitPlane: {
    type: 'select', label: 'Bit plane', default: '0',
    description: '0 = LSB ... 7 = MSB',
    options: [
      { value: '0', label: '0 (LSB)' }, { value: '1', label: '1' },
      { value: '2', label: '2' }, { value: '3', label: '3' },
      { value: '4', label: '4' }, { value: '5', label: '5' },
      { value: '6', label: '6' }, { value: '7', label: '7 (MSB)' }
    ]
  },
  bitOrder: {
    type: 'select', label: 'Scan order', default: 'row',
    description: 'Pixel traversal order when assembling bits',
    options: [
      { value: 'row', label: 'Row-major' },
      { value: 'col', label: 'Column-major' }
    ]
  },
  stringsMinLen: {
    type: 'number', label: 'Min length', default: 4, min: 1,
    description: 'Minimum run length of printable characters to report'
  },
  stringsEncoding: {
    type: 'select', label: 'Encoding', default: 'ascii',
    description: 'Which printable runs to extract',
    options: [
      { value: 'ascii', label: 'ASCII' },
      { value: 'unicode', label: 'UTF-16LE' },
      { value: 'all', label: 'Both' }
    ]
  },
  entropyBlockSize: {
    type: 'number', label: 'Block size', default: 256, min: 16,
    description: 'Bytes per block for the per-block Shannon entropy map'
  },
  // ===== Executable / malware binary analysis (yara_generate) =====
  ruleName: {
    type: 'text', label: 'Rule name', default: 'generated_rule',
    description: 'YARA rule identifier (letters, digits and underscore only; sanitized automatically)',
    placeholder: 'suspicious_sample'
  },
  maxStrings: {
    type: 'number', label: 'Max strings', default: 20, min: 1, max: 200,
    description: 'Maximum number of extracted strings to include in the strings: section'
  },
  minStringLen: {
    type: 'number', label: 'Min string length', default: 6, min: 4,
    description: 'Minimum run length of printable characters to harvest as a YARA string'
  },
  includeImports: {
    type: 'boolean', label: 'Include pe.imphash() condition', default: true,
    description: 'When the sample is a PE, add import "pe" and a pe.imphash() condition'
  },
  wideStrings: {
    type: 'boolean', label: 'Include wide (UTF-16) strings', default: false,
    description: 'Also harvest UTF-16LE strings and emit them with the "wide" modifier'
  }
};

// Operation-specific parameter configurations
export const operationParameters = {
  // CRC catalogue + GOST + date/util ops (crc/misc agent)
  crc: {
    parameters: ['crcPreset', 'crcWidth', 'crcPoly', 'crcInit', 'crcRefIn', 'crcRefOut', 'crcXorOut'],
    defaults: { crcPreset: 'CRC-32', crcWidth: 32, crcPoly: '0x04C11DB7', crcInit: '0xFFFFFFFF', crcRefIn: true, crcRefOut: true, crcXorOut: '0xFFFFFFFF' }
  },
  gost_magma_encrypt: { parameters: ['key'], defaults: {} },
  gost_magma_decrypt: { parameters: ['key'], defaults: {} },
  kuznyechik_encrypt: { parameters: ['key'], defaults: {} },
  kuznyechik_decrypt: { parameters: ['key'], defaults: {} },
  date_translate: { parameters: ['dateTargetFormat', 'dateTimezone'], defaults: { dateTargetFormat: 'ISO', dateTimezone: 'UTC' } },
  date_delta: { parameters: ['dateDelta'], defaults: { dateDelta: '+1d' } },
  date_diff: { parameters: ['dateOther'], defaults: { dateOther: '' } },
  parse_unix_permissions: { parameters: ['permMode'], defaults: { permMode: 'auto' } },
  set_ops: { parameters: ['setOperation', 'setB'], defaults: { setOperation: 'union', setB: '' } },
  statistics: { parameters: ['statMode'], defaults: { statMode: 'auto' } },
  // Malware formats + legacy ciphers
  flask_session_verify: { parameters: ['flaskSecret', 'flaskMode', 'flaskSalt'], defaults: { flaskMode: 'verify', flaskSalt: 'cookie-session' } },
  tea_encrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  tea_decrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  xtea_encrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  xtea_decrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  xxtea_encrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 0, teaEndian: 'big', teaFormat: 'hex' } },
  xxtea_decrypt: { parameters: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat'], defaults: { teaRounds: 0, teaEndian: 'big', teaFormat: 'hex' } },
  derive_evp_key: { parameters: ['evpSalt', 'evpKeyBits', 'evpIvBits', 'evpIterations'], defaults: { evpKeyBits: 256, evpIvBits: 128, evpIterations: 1 } },

  // Query / extract
  jsonpath_query: { parameters: ['jsonPath'], defaults: { jsonPath: '$' } },
  jq_query: { parameters: ['jqExpr'], defaults: { jqExpr: '' } },
  xpath_query: { parameters: ['xpath'], defaults: { xpath: '' } },
  css_select: { parameters: ['cssSelector', 'cssExtract'], defaults: { cssSelector: '', cssExtract: 'text' } },
  json_keys: { parameters: [], defaults: {} },
  json_values: { parameters: [], defaults: {} },

  // Archive / container formats
  zip_create: { parameters: ['zipFilename', 'archiveFormat'], defaults: { zipFilename: 'file.txt', archiveFormat: 'hex' } },
  unzip_extract: { parameters: ['zipEntryName', 'archiveExtractAs'], defaults: { zipEntryName: '', archiveExtractAs: 'text' } },
  tar_create: { parameters: ['tarFilename', 'archiveFormat'], defaults: { tarFilename: 'file.txt', archiveFormat: 'hex' } },
  tar_extract: { parameters: ['tarEntryName', 'archiveExtractAs'], defaults: { tarEntryName: '', archiveExtractAs: 'text' } },

  // PGP / OpenPGP
  pgp_generate_keypair: { parameters: ['pgpName', 'pgpEmail', 'pgpPassphrase', 'pgpKeyType', 'pgpCurve', 'pgpRsaBits'], defaults: { pgpName: 'Baysec User', pgpEmail: 'user@baysec.eu', pgpPassphrase: '', pgpKeyType: 'ecc', pgpCurve: 'curve25519', pgpRsaBits: '3072' } },
  pgp_encrypt: { parameters: ['pgpRecipientKey'], defaults: { pgpRecipientKey: '' } },
  pgp_decrypt: { parameters: ['pgpPrivateKey', 'pgpPassphrase'], defaults: { pgpPrivateKey: '', pgpPassphrase: '' } },
  pgp_sign: { parameters: ['pgpPrivateKey', 'pgpPassphrase', 'pgpSignMode'], defaults: { pgpPrivateKey: '', pgpPassphrase: '', pgpSignMode: 'clearsign' } },
  pgp_verify: { parameters: ['pgpPublicKey'], defaults: { pgpPublicKey: '' } },

  vs_smuggle_encode: {
    parameters: ['vsBaseChar'],
    defaults: { vsBaseChar: '\u{1F60A}' }
  },
  zero_width_encode: {
    parameters: ['zwCover'],
    defaults: { zwCover: '' }
  },
  confusables_detect: {
    parameters: ['confusablesOutput'],
    defaults: { confusablesOutput: 'report' }
  },

  aes_encrypt: {
    parameters: ['key', 'iv', 'mode', 'keyFormat', 'keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat'],
    defaults: {
      mode: 'GCM',
      keyFormat: 'auto',
      outputFormat: 'base64'
    }
  },
  
  aes_decrypt: {
    parameters: ['key', 'iv', 'mode', 'keyFormat', 'keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat'],
    defaults: {
      mode: 'GCM',
      keyFormat: 'auto',
      outputFormat: 'text'
    }
  },
  
  rsa_generate: {
    parameters: ['keySize'],
    defaults: {
      keySize: 2048
    }
  },
  
  bcrypt_hash: {
    parameters: ['rounds'],
    defaults: {
      rounds: 10
    }
  },
  
  scrypt_hash: {
    parameters: ['salt', 'N', 'r', 'p'],
    defaults: {
      N: 16384,
      r: 8,
      p: 1
    }
  },
  
  argon2_hash: {
    parameters: ['salt', 'iterations', 'memory', 'parallelism'],
    defaults: {
      iterations: 3,
      memory: 4096,
      parallelism: 1
    }
  },
  
  kerberos_encrypt: {
    parameters: ['key', 'keyType', 'keyUsage'],
    defaults: {
      keyType: 'RC4',
      keyUsage: 0
    }
  },
  
  generate_string: {
    parameters: ['length', 'charset', 'customCharset', 'seed', 'format'],
    defaults: {
      length: 100,
      charset: 'alphanumeric',
      format: 'plain'
    }
  },
  
  find_pattern_offset: {
    parameters: ['searchString'],
    defaults: {}
  },

  url_encode_letters: {
    parameters: ['includeDigits'],
    defaults: { includeDigits: true }
  },
  number_to_encodings: {
    parameters: ['numberBase'],
    defaults: { numberBase: 'decimal' }
  },
  binary_to_hex: {
    parameters: ['uppercase'],
    defaults: { uppercase: false }
  },
  powershell_encodedcommand_decode: {
    parameters: ['autoUnwrap'],
    defaults: { autoUnwrap: true }
  },
  powershell_encodedcommand_encode: {
    parameters: ['pwshPrefix'],
    defaults: { pwshPrefix: false }
  },

  // Post-quantum cryptography operations
  mlkem_keygen: { parameters: ['mlkemLevel'], defaults: { mlkemLevel: '768' } },
  mlkem_encapsulate: { parameters: ['mlkemLevel'], defaults: { mlkemLevel: '768' } },
  mlkem_decapsulate: { parameters: ['pqSecretKey', 'mlkemLevel'], defaults: { mlkemLevel: '768' } },
  mldsa_keygen: { parameters: ['mldsaLevel'], defaults: { mldsaLevel: '65' } },
  mldsa_sign: { parameters: ['pqSecretKey', 'mldsaLevel'], defaults: { mldsaLevel: '65' } },
  mldsa_verify: { parameters: ['pqSignature', 'pqPublicKey', 'mldsaLevel'], defaults: { mldsaLevel: '65' } },
  slhdsa_keygen: { parameters: ['slhVariant'], defaults: { slhVariant: 'sha2-128f' } },
  slhdsa_sign: { parameters: ['pqSecretKey', 'slhVariant'], defaults: { slhVariant: 'sha2-128f' } },
  slhdsa_verify: { parameters: ['pqSignature', 'pqPublicKey', 'slhVariant'], defaults: { slhVariant: 'sha2-128f' } },
  falcon_keygen: { parameters: ['falconVariant'], defaults: { falconVariant: '512' } },
  falcon_sign: { parameters: ['pqSecretKey', 'falconVariant'], defaults: { falconVariant: '512' } },
  falcon_verify: { parameters: ['pqSignature', 'pqPublicKey', 'falconVariant'], defaults: { falconVariant: '512' } },

  // Post-quantum / traditional hybrid KEM + CNSA 2.0 + TLS format decode (pq_hybrid)
  hybrid_kem_keygen: { parameters: ['hybridSuite'], defaults: { hybridSuite: 'X25519MLKEM768' } },
  hybrid_kem_encapsulate: { parameters: ['hybridSuite'], defaults: { hybridSuite: 'X25519MLKEM768' } },
  hybrid_kem_decapsulate: { parameters: ['pqSecretKey', 'hybridSuite'], defaults: { hybridSuite: 'X25519MLKEM768' } },
  tls_group_parse: { parameters: [], defaults: {} },
  cnsa_check: { parameters: [], defaults: {} },

  // Modern elliptic-curve + classic DH (ecc_modern)
  ed25519_keygen: { parameters: [], defaults: {} },
  ed25519_sign: { parameters: ['ed25519PrivateKey'], defaults: {} },
  ed25519_verify: { parameters: ['ecSignature', 'ed25519PublicKey'], defaults: {} },
  ed448_keygen: { parameters: [], defaults: {} },
  ed448_sign: { parameters: ['ed25519PrivateKey'], defaults: {} },
  ed448_verify: { parameters: ['ecSignature', 'ed25519PublicKey'], defaults: {} },
  x25519_keygen: { parameters: [], defaults: {} },
  x25519_derive: { parameters: ['peerPublicKey'], defaults: {} },
  x448_keygen: { parameters: [], defaults: {} },
  x448_derive: { parameters: ['peerPublicKey'], defaults: {} },
  dh_generate: { parameters: ['dhGroup'], defaults: { dhGroup: '2048' } },
  dh_derive: { parameters: ['peerPublicKey', 'dhP', 'dhG'], defaults: {} },

  // Classical ciphers (added)
  bifid_encode: { parameters: ['keyStr', 'period'], defaults: { keyStr: 'MONARCHY', period: 0 } },
  bifid_decode: { parameters: ['keyStr', 'period'], defaults: { keyStr: 'MONARCHY', period: 0 } },
  hill_encode: { parameters: ['keyStr'], defaults: { keyStr: 'HILL' } },
  hill_decode: { parameters: ['keyStr'], defaults: { keyStr: 'HILL' } },
  columnar_encode: { parameters: ['keyStr'], defaults: { keyStr: 'ZEBRA' } },
  columnar_decode: { parameters: ['keyStr'], defaults: { keyStr: 'ZEBRA' } },
  scytale_encode: { parameters: ['rails'], defaults: { rails: 4 } },
  scytale_decode: { parameters: ['rails'], defaults: { rails: 4 } },
  adfgx_encode: { parameters: ['keyStr', 'keyStr2'], defaults: { keyStr: 'PHQGMEAYLNOFDXKRCVSZWBUTI', keyStr2: 'CIPHER' } },
  adfgx_decode: { parameters: ['keyStr', 'keyStr2'], defaults: { keyStr: 'PHQGMEAYLNOFDXKRCVSZWBUTI', keyStr2: 'CIPHER' } },
  autokey_encode: { parameters: ['keyStr'], defaults: { keyStr: 'KEY' } },
  autokey_decode: { parameters: ['keyStr'], defaults: { keyStr: 'KEY' } },
  porta: { parameters: ['keyStr'], defaults: { keyStr: 'KEY' } },
  gronsfeld_encode: { parameters: ['keyStr'], defaults: { keyStr: '12345' } },
  gronsfeld_decode: { parameters: ['keyStr'], defaults: { keyStr: '12345' } },
  polybius_encode: { parameters: ['keyStr'], defaults: { keyStr: '' } },
  polybius_decode: { parameters: ['keyStr'], defaults: { keyStr: '' } },
  nihilist_encode: { parameters: ['keyStr', 'keyStr2'], defaults: { keyStr: 'RUSSIAN', keyStr2: '' } },
  nihilist_decode: { parameters: ['keyStr', 'keyStr2'], defaults: { keyStr: 'RUSSIAN', keyStr2: '' } },
  trifid_encode: { parameters: ['keyStr', 'period'], defaults: { keyStr: '', period: 5 } },
  trifid_decode: { parameters: ['keyStr', 'period'], defaults: { keyStr: '', period: 5 } },
  straddling_encode: { parameters: ['keyStr', 'blanks'], defaults: { keyStr: '', blanks: '26' } },
  straddling_decode: { parameters: ['keyStr', 'blanks'], defaults: { keyStr: '', blanks: '26' } },
  runningkey_encode: { parameters: ['keyStr'], defaults: { keyStr: 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG' } },
  runningkey_decode: { parameters: ['keyStr'], defaults: { keyStr: 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG' } },
  enigma: { parameters: ['rotors', 'reflector', 'rings', 'positions', 'plugboard'], defaults: { rotors: 'I II III', reflector: 'B', rings: 'AAA', positions: 'AAA', plugboard: '' } },
  xor_multikey_encode: { parameters: ['keyStr'], defaults: { keyStr: 'key' } },
  xor_multikey_decode: { parameters: ['keyStr'], defaults: { keyStr: 'key' } },

  // Hashing + KDF operations
  blake2b: { parameters: ['outputLength'], defaults: { outputLength: 64 } },
  blake2s: { parameters: ['outputLength'], defaults: { outputLength: 32 } },
  blake3: { parameters: ['outputLength'], defaults: { outputLength: 32 } },
  shake128: { parameters: ['outputLength'], defaults: { outputLength: 32 } },
  shake256: { parameters: ['outputLength'], defaults: { outputLength: 64 } },
  xxh32: { parameters: ['seed'], defaults: { seed: 0 } },
  xxh64: { parameters: ['seed'], defaults: { seed: 0 } },
  murmur3_x86_32: { parameters: ['seed'], defaults: { seed: 0 } },
  hmac_md5: { parameters: ['key'], defaults: { key: '' } },
  hmac_sha1: { parameters: ['key'], defaults: { key: '' } },
  hmac_sha256: { parameters: ['key'], defaults: { key: '' } },
  hmac_sha512: { parameters: ['key'], defaults: { key: '' } },
  ntlmv1: { parameters: ['username', 'domain', 'challenge'], defaults: { username: '', domain: '', challenge: '1122334455667788' } },
  ntlmv2: { parameters: ['username', 'domain', 'serverChallenge', 'clientChallenge'], defaults: { username: '', domain: '', serverChallenge: '1122334455667788', clientChallenge: 'aabbccddeeff0011' } },
  hkdf_derive: { parameters: ['salt', 'info', 'length', 'hash'], defaults: { salt: 'salt', info: '', length: 32, hash: 'SHA-256' } },
  pbkdf2_derive: { parameters: ['salt', 'iterations', 'keyLength', 'hash'], defaults: { salt: 'salt', iterations: 100000, keyLength: 32, hash: 'SHA-256' } },
  scrypt_derive: { parameters: ['salt', 'N', 'r', 'p', 'keyLength'], defaults: { salt: 'salt', N: 16384, r: 8, p: 1, keyLength: 32 } },
  argon2_derive: { parameters: ['salt', 'iterations', 'memory', 'parallelism', 'keyLength', 'variant'], defaults: { salt: 'somesalt', iterations: 3, memory: 4096, parallelism: 1, keyLength: 32, variant: 'argon2id' } },
  django_pbkdf2_sha256: { parameters: ['salt', 'iterations'], defaults: { salt: '', iterations: 600000 } },
  phpass_hash: { parameters: ['salt', 'iterationCountLog2'], defaults: { salt: '', iterationCountLog2: 13 } },
  phpass_verify: { parameters: ['hash'], defaults: { hash: '' } },
  php_bcrypt_hash: { parameters: ['rounds'], defaults: { rounds: 10 } },
  identify_hash: { parameters: [], defaults: {} },
  // Automatic cryptanalysis
  detect_cipher_type: { parameters: [], defaults: {} },
  solve_substitution: { parameters: ['saRestarts', 'saIterations'], defaults: { saRestarts: 0, saIterations: 0 } },
  caesar_bruteforce: { parameters: [], defaults: {} },
  solve_vigenere: { parameters: ['vigMaxKeyLen'], defaults: { vigMaxKeyLen: 16 } },
  auto_solve_cipher: { parameters: ['saRestarts'], defaults: { saRestarts: 0 } },
  solve_homophonic: { parameters: ['hcRestarts', 'hcIterations'], defaults: { hcRestarts: 0, hcIterations: 0 } },
  detect_transposition_period: { parameters: ['ntMaxPeriod'], defaults: { ntMaxPeriod: 30 } },
  untranspose_grid: { parameters: ['rows', 'cols', 'readOrder', 'gridRowStep', 'gridColStep'], defaults: { rows: 20, cols: 17, readOrder: 'columns', gridRowStep: 1, gridColStep: 2 } },
  transpose_grid: { parameters: ['rows', 'cols', 'readOrder', 'gridRowStep', 'gridColStep'], defaults: { rows: 20, cols: 17, readOrder: 'columns', gridRowStep: 1, gridColStep: 2 } },
  keyed_vigenere_kryptos_encrypt: { parameters: ['kvKey', 'kvAlphabet'], defaults: { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' } },
  keyed_vigenere_kryptos_decrypt: { parameters: ['kvKey', 'kvAlphabet'], defaults: { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' } },
  substitution_encode: { parameters: ['keyAlphabet'], defaults: { keyAlphabet: 'QWERTYUIOPASDFGHJKLZXCVBNM' } },
  substitution_decode: { parameters: ['keyAlphabet'], defaults: { keyAlphabet: 'QWERTYUIOPASDFGHJKLZXCVBNM' } },
  char_substitute: { parameters: ['from', 'to'], defaults: { from: '', to: '' } },
  char_substitute_inverse: { parameters: ['from', 'to'], defaults: { from: '', to: '' } },

  // Coreutils text suite
  sort_lines: { parameters: ['sortMode', 'reverse', 'sortUniqueFlag', 'sortIgnoreCase', 'sortField', 'sortFieldSep', 'sortStable', 'sortSeed', 'delimiter'], defaults: { sortMode: 'lexical', reverse: 'false', sortUniqueFlag: 'false', sortIgnoreCase: 'false', sortField: 0, sortFieldSep: '', sortStable: 'false', sortSeed: 0, delimiter: '\\n' } },
  unique_lines: { parameters: ['uniqCount', 'uniqRepeated', 'uniqUniqueOnly', 'uniqIgnoreCase', 'uniqSkipFields', 'uniqSkipChars', 'presort', 'delimiter'], defaults: { uniqCount: 'false', uniqRepeated: 'false', uniqUniqueOnly: 'false', uniqIgnoreCase: 'false', uniqSkipFields: 0, uniqSkipChars: 0, presort: 'false', delimiter: '\\n' } },
  comm_op: { parameters: ['input2', 'commSuppress1', 'commSuppress2', 'commSuppress3', 'commIgnoreCase'], defaults: { input2: '', commSuppress1: 'false', commSuppress2: 'false', commSuppress3: 'false', commIgnoreCase: 'false' } },
  column_op: { parameters: ['colDelimiter', 'colOutputSep'], defaults: { colDelimiter: '', colOutputSep: '  ' } },
  shuf_op: { parameters: ['shufSeed', 'shufCount'], defaults: { shufSeed: 0, shufCount: 0 } },
  seq_op: { parameters: ['seqFirst', 'seqLast', 'seqStep', 'seqSep'], defaults: { seqFirst: 1, seqLast: 10, seqStep: 1, seqSep: '\\n' } },
  fmt_op: { parameters: ['fmtWidth'], defaults: { fmtWidth: 75 } },
  pr_op: { parameters: ['prColumns', 'prWidth', 'prSep'], defaults: { prColumns: 2, prWidth: 72, prSep: '' } },
  tsort_op: { parameters: [], defaults: {} },
  split_op: { parameters: ['splitLines', 'splitLabel'], defaults: { splitLines: 1000, splitLabel: 'true' } },
  csplit_op: { parameters: ['csplitPattern', 'csplitLabel'], defaults: { csplitPattern: '', csplitLabel: 'true' } },
  od_op: { parameters: ['odFormat'], defaults: { odFormat: 'octal' } },
  basename_op: { parameters: ['pathSuffix'], defaults: { pathSuffix: '' } },
  dirname_op: { parameters: [], defaults: {} },
  sort_uniq_op: { parameters: ['sortMode', 'reverse', 'delimiter'], defaults: { sortMode: 'lexical', reverse: 'false', delimiter: '\\n' } },
  numfmt_to_human: { parameters: ['numfmtMode'], defaults: { numfmtMode: 'iec' } },
  numfmt_from_human: { parameters: ['numfmtMode'], defaults: { numfmtMode: 'iec' } },
  factor_op: { parameters: [], defaults: {} },

  // Modern block ciphers (non-AES): ECB/CBC with PKCS#7 padding
  twofish_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  twofish_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  serpent_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  serpent_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  camellia_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  camellia_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  cast5_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  cast5_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  idea_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  idea_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  rc5_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  rc5_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  rc6_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  rc6_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  sm4_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  sm4_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  aria_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  aria_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  seed_encrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },
  seed_decrypt: { parameters: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'], defaults: { keyFormat: 'auto', blockMode: 'CBC', outputFormat: 'hex' } },

  // Crypto attack / misuse toolkit
  hash_length_extension: { parameters: ['knownHash', 'originalLength', 'appendData', 'hashAlgo', 'appendFormat'], defaults: { knownHash: '', originalLength: 0, appendData: '', hashAlgo: 'sha256', appendFormat: 'text' } },
  ecb_detect: { parameters: ['ecbBlockSize'], defaults: { ecbBlockSize: 16 } },
  cbc_bitflip: { parameters: ['desiredText', 'priorBlock', 'bitflipFormat'], defaults: { desiredText: '', priorBlock: '', bitflipFormat: 'text' } },
  padding_oracle_sim: { parameters: ['oracleKey'], defaults: { oracleKey: '' } },
  rsa_attacks: { parameters: ['rsaMode', 'rsaN', 'rsaE', 'rsaC', 'rsaE1', 'rsaE2', 'rsaC1', 'rsaC2', 'rsaModuli', 'rsaCts', 'rsaBound'], defaults: { rsaMode: 'fermat', rsaN: '', rsaE: '', rsaC: '', rsaE1: '', rsaE2: '', rsaC1: '', rsaC2: '', rsaModuli: '', rsaCts: '', rsaBound: 100000 } },
  ecdsa_nonce_reuse: { parameters: ['ecdsaR', 'ecdsaS1', 'ecdsaS2', 'ecdsaH1', 'ecdsaH2', 'ecdsaCurve'], defaults: { ecdsaR: '', ecdsaS1: '', ecdsaS2: '', ecdsaH1: '', ecdsaH2: '', ecdsaCurve: 'P-256' } },
  xor_cribdrag: { parameters: ['cribText', 'secondCiphertext', 'xorFormat'], defaults: { cribText: '', secondCiphertext: '', xorFormat: 'hex' } },
  xor_keysearch: { parameters: ['xorFormat', 'xorMaxKeyLen'], defaults: { xorFormat: 'hex', xorMaxKeyLen: 40 } },

  // Signature + RSA scheme variants (signatures)
  rsa_pss_sign: { parameters: ['rsaKey', 'sigHash', 'saltLength', 'rsaMsgFormat', 'rsaOutFormat', 'keyPassphrase'], defaults: { rsaKey: '', sigHash: 'SHA-256', saltLength: 'digest', rsaMsgFormat: 'auto', rsaOutFormat: 'base64', keyPassphrase: '' } },
  rsa_pss_verify: { parameters: ['rsaSignature', 'rsaKey', 'sigHash', 'saltLength', 'rsaMsgFormat', 'rsaInFormat'], defaults: { rsaSignature: '', rsaKey: '', sigHash: 'SHA-256', saltLength: 'digest', rsaMsgFormat: 'auto', rsaInFormat: 'auto' } },
  rsa_oaep_encrypt: { parameters: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'], defaults: { rsaKey: '', sigHash: 'SHA-256', oaepLabel: '', rsaMsgFormat: 'text', rsaOutFormat: 'base64' } },
  rsa_encrypt: { parameters: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'], defaults: { rsaKey: '', sigHash: 'SHA-256', oaepLabel: '', rsaMsgFormat: 'text', rsaOutFormat: 'base64' } },
  rsa_oaep_decrypt: { parameters: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase'], defaults: { rsaKey: '', sigHash: 'SHA-256', oaepLabel: '', rsaInFormat: 'auto', rsaPlainFormat: 'text', keyPassphrase: '' } },
  rsa_decrypt: { parameters: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase'], defaults: { rsaKey: '', sigHash: 'SHA-256', oaepLabel: '', rsaInFormat: 'auto', rsaPlainFormat: 'text', keyPassphrase: '' } },
  rsa_pkcs1v15_sign: { parameters: ['rsaKey', 'sigHash', 'rsaMsgFormat', 'rsaOutFormat', 'keyPassphrase'], defaults: { rsaKey: '', sigHash: 'SHA-256', rsaMsgFormat: 'auto', rsaOutFormat: 'base64', keyPassphrase: '' } },
  rsa_pkcs1v15_verify: { parameters: ['rsaSignature', 'rsaKey', 'sigHash', 'rsaMsgFormat', 'rsaInFormat'], defaults: { rsaSignature: '', rsaKey: '', sigHash: 'SHA-256', rsaMsgFormat: 'auto', rsaInFormat: 'auto' } },
  rsa_pkcs1v15_encrypt: { parameters: ['rsaKey', 'rsaMsgFormat', 'rsaOutFormat'], defaults: { rsaKey: '', rsaMsgFormat: 'text', rsaOutFormat: 'base64' } },
  rsa_pkcs1v15_decrypt: { parameters: ['rsaKey', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase'], defaults: { rsaKey: '', rsaInFormat: 'auto', rsaPlainFormat: 'text', keyPassphrase: '' } },
  ed25519ph_sign: { parameters: ['edPrivateKey'], defaults: { edPrivateKey: '' } },
  ed25519ph_verify: { parameters: ['edSignature', 'edPublicKey'], defaults: { edSignature: '', edPublicKey: '' } },
  ed25519ctx_sign: { parameters: ['edPrivateKey', 'edContext'], defaults: { edPrivateKey: '', edContext: '' } },
  ed25519ctx_verify: { parameters: ['edSignature', 'edPublicKey', 'edContext'], defaults: { edSignature: '', edPublicKey: '', edContext: '' } },
  ed448ph_sign: { parameters: ['edPrivateKey'], defaults: { edPrivateKey: '' } },
  ed448ph_verify: { parameters: ['edSignature', 'edPublicKey'], defaults: { edSignature: '', edPublicKey: '' } },
  lms_verify: { parameters: ['hbsSignature', 'hbsPublicKey'], defaults: { hbsSignature: '', hbsPublicKey: '' } },

  // MAC suite + HMAC completeness
  hmac_sha224: { parameters: ['key'], defaults: { key: '' } },
  hmac_sha384: { parameters: ['key'], defaults: { key: '' } },
  hmac_sha3_256: { parameters: ['key'], defaults: { key: '' } },
  kmac128: { parameters: ['macKey', 'customization', 'outputBits'], defaults: { macKey: '', customization: '', outputBits: 256 } },
  kmac256: { parameters: ['macKey', 'customization', 'outputBits'], defaults: { macKey: '', customization: '', outputBits: 512 } },
  cshake128: { parameters: ['customization', 'outputBits'], defaults: { customization: '', outputBits: 256 } },
  cshake256: { parameters: ['customization', 'outputBits'], defaults: { customization: '', outputBits: 512 } },
  tuplehash128: { parameters: ['customization', 'outputBits'], defaults: { customization: '', outputBits: 256 } },
  tuplehash256: { parameters: ['customization', 'outputBits'], defaults: { customization: '', outputBits: 512 } },
  parallelhash128: { parameters: ['blockSize', 'customization', 'outputBits'], defaults: { blockSize: 8, customization: '', outputBits: 256 } },
  parallelhash256: { parameters: ['blockSize', 'customization', 'outputBits'], defaults: { blockSize: 8, customization: '', outputBits: 512 } },
  poly1305: { parameters: ['polyKey'], defaults: { polyKey: '' } },
  aes_cmac: { parameters: ['macKey'], defaults: { macKey: '' } },
  gmac: { parameters: ['macKey', 'macIv'], defaults: { macKey: '', macIv: '' } },
  siphash: { parameters: ['macKey'], defaults: { macKey: '' } },

  // Classical / CTF ciphers (ctf area) - new, additive
  chaocipher_encode: { parameters: ['chaoLeft', 'chaoRight'], defaults: { chaoLeft: '', chaoRight: '' } },
  chaocipher_decode: { parameters: ['chaoLeft', 'chaoRight'], defaults: { chaoLeft: '', chaoRight: '' } },
  hill3x3_encode: { parameters: ['hillKey'], defaults: { hillKey: 'GYBNQKURP' } },
  hill3x3_decode: { parameters: ['hillKey'], defaults: { hillKey: 'GYBNQKURP' } },
  hill_known_plaintext: { parameters: ['hillCribCipher', 'hillBlockSize'], defaults: { hillCribCipher: '', hillBlockSize: 3 } },
  fractionated_morse_encode: { parameters: ['morseKey'], defaults: { morseKey: '' } },
  fractionated_morse_decode: { parameters: ['morseKey'], defaults: { morseKey: '' } },
  morbit_encode: { parameters: ['morbitKey'], defaults: { morbitKey: '' } },
  morbit_decode: { parameters: ['morbitKey'], defaults: { morbitKey: '' } },
  pollux_encode: { parameters: ['polluxKey'], defaults: { polluxKey: '' } },
  pollux_decode: { parameters: ['polluxKey'], defaults: { polluxKey: '' } },
  keyboard_shift: { parameters: ['fromLayout', 'toLayout'], defaults: { fromLayout: 'qwerty', toLayout: 'dvorak' } },
  keyboard_rowshift_encode: { parameters: ['rowShift'], defaults: { rowShift: 1 } },
  keyboard_rowshift_decode: { parameters: ['rowShift'], defaults: { rowShift: 1 } },
  book_cipher_encode: { parameters: ['bookKeyText', 'bookIndexForm'], defaults: { bookKeyText: '', bookIndexForm: 'word' } },
  book_cipher_decode: { parameters: ['bookKeyText', 'bookIndexForm'], defaults: { bookKeyText: '', bookIndexForm: 'word' } },
  vic_encode: { parameters: ['vicKeygroup', 'vicDate', 'vicPhrase', 'vicPersonal', 'vicMnemonic'], defaults: { vicKeygroup: '72401', vicDate: '139195', vicPhrase: 'TWASTHENIGHTBEFORECH', vicPersonal: 6, vicMnemonic: 'AT ONE SIR' } },
  vic_decode: { parameters: ['vicKeygroup', 'vicDate', 'vicPhrase', 'vicPersonal', 'vicMnemonic'], defaults: { vicKeygroup: '72401', vicDate: '139195', vicPhrase: 'TWASTHENIGHTBEFORECH', vicPersonal: 6, vicMnemonic: 'AT ONE SIR' } },
  vic_keygen: { parameters: ['vicKeygroup', 'vicPhrase', 'vicPersonal'], defaults: { vicKeygroup: '72401', vicPhrase: 'TWASTHENIGHTBEFORECH', vicPersonal: 6 } },
  base_anything_encode: { parameters: ['baseRadix', 'baseAlphabet'], defaults: { baseRadix: 64, baseAlphabet: '' } },
  base_anything_decode: { parameters: ['baseRadix', 'baseAlphabet'], defaults: { baseRadix: 64, baseAlphabet: '' } },
  brainfuck_decode: { parameters: ['bfInput'], defaults: { bfInput: '' } },
  ook_decode: { parameters: ['bfInput'], defaults: { bfInput: '' } },

  // Media steganography
  steg_embed: { parameters: ['stegMessage', 'stegTechnique', 'stegPassword'], defaults: { stegMessage: '', stegTechnique: 'lsb', stegPassword: '' } },
  steg_extract: { parameters: ['stegTechnique', 'stegPassword', 'stegOriginal'], defaults: { stegTechnique: 'lsb', stegPassword: '', stegOriginal: '' } },
  steg_analyze_capacity: { parameters: ['stegTechnique'], defaults: { stegTechnique: 'lsb' } },
  steg_audio_embed: { parameters: ['stegMessage'], defaults: { stegMessage: '' } },
  steg_audio_extract: { parameters: [], defaults: {} },
  steg_file_embed: { parameters: ['stegMessage'], defaults: { stegMessage: '' } },
  steg_file_extract: { parameters: [], defaults: {} },
  chunk_inspect: { parameters: ['bytesFormat'], defaults: { bytesFormat: 'auto' } },
  png_fix_dimensions: { parameters: ['bytesFormat', 'pngMaxDim'], defaults: { bytesFormat: 'auto', pngMaxDim: 2048 } },
  riff_wav_inspect: { parameters: ['bytesFormat'], defaults: { bytesFormat: 'auto' } },
  image_enhance: { parameters: ['enhance', 'enhanceAmount'], defaults: { enhance: 'highpass', enhanceAmount: 2 } },
  ela: { parameters: ['elaQuality', 'elaScale'], defaults: { elaQuality: 75, elaScale: 15 } },
  whitespace_stego_encode: { parameters: ['wsCover'], defaults: { wsCover: '' } },
  whitespace_stego_decode: { parameters: [], defaults: {} },
  dtmf_decode: { parameters: ['bytesFormat'], defaults: { bytesFormat: 'auto' } },
  morse_audio_decode: { parameters: ['bytesFormat'], defaults: { bytesFormat: 'auto' } },
  plane_filter: { parameters: ['planeChannel', 'planeIndex', 'stegImgFmt'], defaults: { planeChannel: 'r', planeIndex: '0', stegImgFmt: 'png' } },
  plane_browser: { parameters: ['planeChannel', 'stegImgFmt'], defaults: { planeChannel: 'r', stegImgFmt: 'png' } },
  color_filters: { parameters: ['colorFilter', 'colorSeed', 'colorThreshold', 'stegImgFmt'], defaults: { colorFilter: 'invert', colorSeed: 1, colorThreshold: 128, stegImgFmt: 'png' } },
  xor_mask: { parameters: ['xorMaskByte', 'stegImgFmt'], defaults: { xorMaskByte: 'ff', stegImgFmt: 'png' } },
  and_mask: { parameters: ['andMaskByte', 'stegImgFmt'], defaults: { andMaskByte: '01', stegImgFmt: 'png' } },
  image_combine: { parameters: ['imageB', 'combineOp', 'stegImgFmt'], defaults: { imageB: '', combineOp: 'xor', stegImgFmt: 'png' } },
  lsb_extract_ordered: { parameters: ['lsbBitOrder', 'lsbChannelOrder', 'lsbBit', 'lsbScan'], defaults: { lsbBitOrder: 'b1', lsbChannelOrder: 'r', lsbBit: 'msb', lsbScan: 'xy' } },
  zsteg_brute: { parameters: ['zstegMinRun'], defaults: { zstegMinRun: 6 } },
  audio_spectrogram: { parameters: ['fftSize', 'overlap', 'saColormap', 'logScale', 'saOutput'], defaults: { fftSize: 1024, overlap: 0.5, saColormap: 'grayscale', logScale: true, saOutput: 'carrier' } },
  image_dft: { parameters: ['saColormap', 'logScale', 'saOutput'], defaults: { saColormap: 'grayscale', logScale: true, saOutput: 'carrier' } },
  color_histogram: { parameters: ['saOutput'], defaults: { saOutput: 'csv' } },

  // Password / hash cracking (shared wordlist contract)
  crack_hash: { parameters: ['wordlistName', 'wordlist', 'hashType', 'rules'], defaults: { wordlistName: 'common-passwords', wordlist: '', hashType: 'auto', rules: '' } },
  crack_zip_password: { parameters: ['wordlist', 'maxAttempts', 'wordlistName'], defaults: { wordlist: '', maxAttempts: 1000, wordlistName: 'common-archive-passwords' } },
  crack_7z_password: { parameters: ['wordlist', 'maxAttempts', 'wordlistName'], defaults: { wordlist: '', maxAttempts: 1000, wordlistName: 'common-archive-passwords' } },
  crack_pdf_password: { parameters: ['wordlist', 'maxAttempts', 'wordlistName'], defaults: { wordlist: '', maxAttempts: 1000, wordlistName: 'common-archive-passwords' } },
  jwt_crack_secret: { parameters: ['jwtWordlist', 'jwtWordlistName'], defaults: { jwtWordlist: '', jwtWordlistName: 'common-jwt-secrets' } },

  // Networking parsers + TLS/SSH fingerprints (netparse.js)
  ip_cidr_parse: { parameters: ['ipRangeOutput', 'ipExpandLimit'], defaults: { ipRangeOutput: 'summary', ipExpandLimit: 256 } },
  change_ip_format: { parameters: ['ipOutputFormat', 'ipInputFormat'], defaults: { ipOutputFormat: 'integer', ipInputFormat: 'auto' } },
  group_ips: { parameters: ['groupPrefix'], defaults: { groupPrefix: 24 } },

  // Forensics / media (forensicsOps.js)
  exif_extract: { parameters: [], defaults: {} },
  exif_remove: { parameters: ['exifOutputFormat'], defaults: { exifOutputFormat: 'hex' } },
  qr_generate: { parameters: ['qrErrorCorrection', 'qrOutput'], defaults: { qrErrorCorrection: 'M', qrOutput: 'svg' } },
  qr_parse: { parameters: ['qrWidth', 'qrHeight'], defaults: { qrWidth: 0, qrHeight: 0 } },
  ssdeep: { parameters: [], defaults: {} },
  ssdeep_compare: { parameters: ['ssdeepOther'], defaults: { ssdeepOther: '' } },
  carve_files: { parameters: ['carveAction', 'carveIndex', 'carveFormat'], defaults: { carveAction: 'report', carveIndex: 0, carveFormat: 'hex' } },
  bit_plane_view: { parameters: ['bitChannel', 'bitPlane', 'bitOrder'], defaults: { bitChannel: 'r', bitPlane: '0', bitOrder: 'row' } },
  strings_extract: { parameters: ['stringsMinLen', 'stringsEncoding'], defaults: { stringsMinLen: 4, stringsEncoding: 'ascii' } },
  forensics_entropy_map: { parameters: ['entropyBlockSize'], defaults: { entropyBlockSize: 256 } },

  // Executable / malware binary analysis
  yara_generate: {
    parameters: ['ruleName', 'maxStrings', 'minStringLen', 'includeImports', 'wideStrings'],
    defaults: { ruleName: 'generated_rule', maxStrings: 20, minStringLen: 6, includeImports: true, wideStrings: false }
  }
};

// Operations registered through extensionOps.js bring their own parameter
// definitions; merge them so the UI renders their fields like any other.
for (const [paramId, def] of Object.entries(EXTENSION_PARAMS)) {
  if (!parameterDefinitions[paramId]) parameterDefinitions[paramId] = def;
}
for (const op of EXTENSION_OPS) {
  if (!op.params || !op.params.length || operationParameters[op.id]) continue;
  const defaults = {};
  for (const paramId of op.params) defaults[paramId] = parameterDefinitions[paramId]?.default ?? '';
  operationParameters[op.id] = { parameters: [...op.params], defaults };
}

// Definitions that were missing, and per-operation overrides for parameter ids
// shared by unrelated operations (see paramDefsExtra.js and paramSchema.js).
for (const [paramId, def] of Object.entries(EXTRA_DEFS)) {
  if (!parameterDefinitions[paramId]) parameterDefinitions[paramId] = def;
}
for (const [paramId, patch] of Object.entries(DEF_PATCHES)) {
  if (parameterDefinitions[paramId]) parameterDefinitions[paramId] = { ...parameterDefinitions[paramId], ...patch };
}
for (const [opId, ov] of Object.entries(OP_OVERRIDES)) {
  operationParameters[opId] = { ...(operationParameters[opId] || {}), overrides: { ...((operationParameters[opId] || {}).overrides || {}), ...ov } };
}
// Binary-capable parameters (paramDefsBinary.js): format selectors and patches.
for (const [paramId, def] of Object.entries(BINARY_DEFS)) {
  if (!parameterDefinitions[paramId]) parameterDefinitions[paramId] = def;
}
for (const [paramId, patch] of Object.entries(BINARY_PATCHES)) {
  if (parameterDefinitions[paramId]) parameterDefinitions[paramId] = { ...parameterDefinitions[paramId], ...patch };
}
for (const [opId, ov] of Object.entries(BINARY_OVERRIDES)) {
  const cur = (operationParameters[opId] || {}).overrides || {};
  const merged = { ...cur };
  for (const [p, f] of Object.entries(ov)) merged[p] = { ...(cur[p] || {}), ...f };
  operationParameters[opId] = { ...(operationParameters[opId] || {}), overrides: merged };
}

// Helper function to get parameter definitions for an operation
export function getOperationParameters(operationId) {
  const config = operationParameters[operationId];
  if (!config) return [];
  
  return config.parameters.map(paramId => ({
    id: paramId,
    ...parameterDefinitions[paramId],
    value: config.defaults[paramId]
  }));
}

// Validation helper
export function validateParameter(paramId, value) {
  const def = parameterDefinitions[paramId];
  if (!def) return { valid: true };
  
  const validation = def.validation || {};
  
  if (validation.required && !value) {
    return { valid: false, message: `${def.label} is required` };
  }
  
  if (validation.minLength && value.length < validation.minLength) {
    return { valid: false, message: `${def.label} must be at least ${validation.minLength} characters` };
  }
  
  if (validation.pattern && !validation.pattern.test(value)) {
    return { valid: false, message: validation.message || `Invalid format for ${def.label}` };
  }
  
  if (validation.powerOfTwo && value && (value & (value - 1)) !== 0) {
    return { valid: false, message: `${def.label} must be a power of 2` };
  }
  
  if (def.type === 'number') {
    if (def.min !== undefined && value < def.min) {
      return { valid: false, message: `${def.label} must be at least ${def.min}` };
    }
    if (def.max !== undefined && value > def.max) {
      return { valid: false, message: `${def.label} must be at most ${def.max}` };
    }
  }
  
  return { valid: true };
}