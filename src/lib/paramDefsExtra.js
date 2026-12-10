// Parameter definitions that were missing (operations declared these
// parameters with no definition, so the UI showed a raw id in a text box) and
// per-operation overrides for parameter ids shared by unrelated operations.
//
// Merged into parameterDefinitions / operationParameters at the end of
// parameterDefinitions.js. Defaults equal the value the operation already used
// when the parameter was empty, so recipes keep producing the same output.
//
// boolForm: 'string' marks booleans whose operation compares against the
// strings 'true' / 'false'; the checkbox value is converted for them.

const S = (label, description, def = '', extra = {}) => ({ type: 'string', label, description, default: def, ...extra });
const N = (label, description, def, extra = {}) => ({ type: 'number', label, description, default: def, ...extra });
const B = (label, description, def, boolForm) => ({ type: 'boolean', label, description, default: def, ...(boolForm ? { boolForm } : {}) });
const SEL = (label, description, options, def, extra = {}) => ({
  type: 'select', label, description, default: def,
  options: options.map((o) => (typeof o === 'object' ? o : { value: o, label: String(o) })), ...extra
});

// Changes to existing definitions (merged over them): asymmetric key fields
// become key fields (summary, Generate, file, all key forms), signatures
// accept attached files.
const FAMKEY = (label, description) => ({ type: 'key', keyKind: 'family', file: 'auto', label, description });
export const DEF_PATCHES = {
  ed25519PrivateKey: FAMKEY('Private key', 'EdDSA private key: keygen output, PEM (PKCS#8), OpenSSH, JWK or hex'),
  ed25519PublicKey: FAMKEY('Public key', 'EdDSA public key: keygen output, PEM (SPKI), OpenSSH line, JWK or hex (derived from a private key if needed)'),
  edPrivateKey: FAMKEY('Private key', 'EdDSA private key: keygen output, PEM, OpenSSH, JWK or hex'),
  edPublicKey: FAMKEY('Public key', 'EdDSA public key: keygen output, PEM, OpenSSH line, JWK or hex'),
  peerPublicKey: FAMKEY('Peer public key', "The other party's public key: keygen output, PEM (SPKI), JWK or hex"),
  pqSecretKey: FAMKEY('Secret key', 'Secret key: keygen output, PEM (PKCS#8, OpenSSL 3.5+), hex or base64'),
  pqPublicKey: FAMKEY('Public key', 'Public key: keygen output, PEM (SPKI), hex or base64'),
  ecSignature: { file: 'dataurl', description: 'EdDSA signature: hex (sign output), base64 or attached .sig file' },
  edSignature: { file: 'dataurl', description: 'EdDSA signature: hex, base64 or attached .sig file' },
  pqSignature: { file: 'dataurl', description: 'Signature: hex (sign output), base64 or attached file' },
  macKey: { file: 'dataurl', fileFormatParam: 'macKeyFormat' },
  polyKey: { file: 'dataurl', fileFormatParam: 'macKeyFormat' }
};

export const EXTRA_DEFS = {
  // AES Key Unwrap: how typed wrapped-key text is read (bytes input is used as is).
  // Absent in older recipes = the previous hex-or-Base64 guess.
  wrappedFormat: SEL('Wrapped key format', 'Typed wrapped key: Auto (hex or Base64; text valid as both is an error), Hex or Base64. Ignored when the input is bytes', [{ value: 'auto', label: 'Auto' }, { value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' }], 'auto'),
  // text tools
  find: S('Find', 'Text (or regular expression) to find'),
  replace: S('Replace with', 'Replacement text ($1, $2 ... for regex groups)'),
  isRegex: B('Regular expression', 'Treat Find as a regular expression', false, 'string'),
  replaceAll: B('Replace all', 'Replace every match, not only the first', true, 'string'),
  caseInsensitive: B('Ignore case', 'Case-insensitive matching', false, 'string'),
  pattern: S('Pattern', 'Regular expression'),
  regex: S('Regex', 'Regular expression lines must match', '.'),
  invert: B('Invert', 'Keep the lines that do NOT match', false, 'string'),
  ignoreCase: B('Ignore case', 'Case-insensitive matching', false, 'string'),
  lineNumbers: B('Line numbers', 'Prefix each line with its number', false, 'string'),
  group: N('Group', 'Capture group to return (0 = whole match)', 0, { min: 0 }),
  expression: S('Expression', 'sed: s/pattern/replacement/flags'),
  fieldSeparator: S('Field separator', 'Input field separator (\\t for tab)', ' '),
  outputSeparator: S('Output separator', 'Output field separator (\\t for tab)', ' '),
  fields: S('Fields', 'Field list, e.g. 1,3 or 2-4', '1'),
  outputDelimiter: S('Output delimiter', 'Delimiter between output fields (\\t for tab)', '\\t'),
  index: S('Index', 'Return only this part (0-based); empty = all parts, one per line', ''),
  delete: B('Delete', 'Delete the characters in From instead of translating', false, 'string'),
  squeeze: B('Squeeze', 'Squeeze repeated characters', false, 'string'),
  leading: B('Leading', 'Strip leading whitespace', true, 'string'),
  trailing: B('Trailing', 'Strip trailing whitespace', true, 'string'),
  spaces: B('Spaces', 'Remove spaces', true, 'string'),
  tabs: B('Tabs', 'Remove tabs', true, 'string'),
  newlines: B('Newlines', 'Remove line breaks', true, 'string'),
  fromEnd: B('From end', 'Count from the end', false, 'string'),
  start: N('Start', 'Start index / first number', 0),
  end: S('End', 'End index (exclusive); empty = to the end', ''),
  startCol: N('Start column', 'First column to remove (1-based)', 1, { min: 1 }),
  endCol: S('End column', 'Last column to remove; empty = to the end of the line', ''),
  startNum: N('Start number', 'First line number', 1),
  search: S('Search', 'Text to search for'),
  separator: S('Separator', 'Separator between items', ''),
  prefix: S('Prefix', 'Text added at the start of every line'),
  suffix: S('Suffix', 'Text added at the end of every line'),
  width: N('Width', 'Line width in characters', 80, { min: 1 }),
  tabWidth: N('Tab width', 'Spaces per tab', 4, { min: 1 }),
  n: N('Lines', 'Number of lines', 10, { min: 0 }),
  count: N('Count', 'How many', 10, { min: 0 }),
  char: S('Character', 'Character to use', '0'),
  position: SEL('Position', 'Where to pad', ['left', 'right'], 'left'),
  splitDelimiter: S('Split delimiter', 'Split the input on this (\\n for newline)', '\\n'),
  mergeDelimiter: S('Merge delimiter', 'Join the results with this (\\n for newline)', '\\n'),
  indentSize: N('Indent size', 'Spaces per indentation level', 2, { min: 0, max: 16 }),
  // numbers / bases
  base: N('Base', 'Target base (2-36)', 2, { min: 2, max: 36 }),
  fromBase: N('From base', 'Source base (2-36)', 16, { min: 2, max: 36 }),
  uppercase: B('Uppercase', 'Upper-case hex digits', false),
  min: N('Min', 'Smallest value', 0),
  max: N('Max', 'Largest value', 100),
  c: N('Increment (c)', 'LCG increment c; empty = 12345', '', { placeholder: '12345' }),
  m: N('Modulus (m)', 'LCG modulus m; empty = 2^31', '', { placeholder: '2147483648' }),
  // hexdump
  bytesPerLine: N('Bytes per line', 'Bytes on each dump line', 16, { min: 1, max: 256 }),
  includeOffset: B('Offset column', 'Show the offset column', true),
  includeAscii: B('ASCII column', 'Show the ASCII column', true),
  groupSize: N('Group size', 'Bytes per hex group', 2, { min: 1, max: 32 }),
  strict: B('Strict', 'Fail on malformed lines instead of skipping them', false),
  ignoreOffset: B('No offset column', 'The dump has no offset column', false),
  extractHex: B('Extract bytes', 'Output the hex bytes', true),
  extractAscii: B('Extract ASCII', 'Output the ASCII column', false),
  // OTP
  digits: SEL('Digits', 'Code length', [6, 7, 8], 6),
  algorithm: SEL('Algorithm', 'HMAC hash', ['SHA-1', 'SHA-256', 'SHA-512'], 'SHA-1'),
  counter: N('Counter', 'HOTP counter value', 0, { min: 0 }),
  // crypto
  password: { type: 'string', label: 'Password', description: 'Password / passphrase', default: '', file: 'text' },
  method: SEL('Method', 'Key derivation function', ['pbkdf2', 'scrypt', 'argon2'], 'pbkdf2'),
  curve: SEL('Curve', 'Elliptic curve (a key that names its curve uses its own)', ['P-256', 'P-384', 'P-521', 'secp256k1'], 'P-256'),
  macKeyFormat: SEL('Key format', 'How the key is read; file = raw bytes of an attached file', ['text', 'hex', 'base64', 'file'], 'text'),
  ecdsaSignature: { type: 'string', file: 'dataurl', label: 'Signature', description: 'Signature to verify: raw r||s or DER, as hex or base64, or attach the .sig file', default: '', placeholder: 'hex or base64 (raw r||s or DER)' },
  signature: { type: 'string', label: 'Signature', description: 'Signature to verify (base64)', default: '', file: 'base64' },
  options: { type: 'textarea', label: 'Options (JSON)', description: 'JSON options: aesMode, aesKeySize, rsaHash, compression, associatedData', default: '', placeholder: '{"aesMode":"GCM","rsaHash":"SHA-256"}' },
  maxKeyLength: N('Max key length', 'Longest key to try', 4, { min: 1, max: 8 }),
  minPrintable: N('Min printable ratio', 'Fraction of printable bytes a candidate needs (0-1)', 0.8, { min: 0, max: 1 }),
  // shellcode / payloads
  arch: SEL('Architecture', 'Target architecture', ['x86', 'x64', 'arm', 'arm_thumb'], 'x86'),
  avoidChars: { type: 'string', label: 'Avoid bytes', description: 'Bytes the encoded output must not contain, e.g. \\x00\\x0a', default: '', file: 'hex' },
  badChars: { type: 'string', label: 'Bad characters', description: 'Bytes to look for, e.g. \\x00\\x0a\\x0d', default: '\\x00\\x0a\\x0d', file: 'hex' },
  minLength: N('Min length', 'Shortest string to report', 4, { min: 1 }),
  depth: N('Depth', 'Entity nesting levels', 9, { min: 1, max: 20 }),
  engine: SEL('Template engine', 'Engine to target', ['all', 'jinja2', 'twig', 'freemarker', 'velocity', 'erb', 'smarty', 'mako', 'thymeleaf', 'pebble'], 'all', { freeOptions: true }),
  port: N('Port', 'Listener port', 4444, { min: 1, max: 65535 }),
  callback: S('Callback', 'JSONP callback name', 'callback'),
  action: S('SOAPAction', 'SOAPAction header value (optional)'),
  namespace: S('Namespace', 'Body namespace; empty = http://tempuri.org/'),
  methods: S('Methods', 'Comma-separated fuzz methods or all', 'all'),
  // unicode / homoglyphs
  homoglyphIndex: N('Homoglyph index', 'Which look-alike to use', 0, { min: 0 }),
  substitutionRate: N('Substitution %', 'Share of characters replaced (0-100)', 30, { min: 0, max: 100 }),
  intensity: N('Intensity', 'Combining marks per character', 3, { min: 1, max: 50 }),
  upwards: B('Above', 'Marks above the letter', true),
  downwards: B('Below', 'Marks below the letter', true),
  middle: B('Through', 'Marks through the letter', true),
  // dates
  unit: SEL('Unit', 'Timestamp unit', ['seconds', 'milliseconds', 'microseconds', 'nanoseconds'], 'seconds', { freeOptions: true }),
  endDate: S('End date', 'End date (ISO 8601); empty = now'),
  // classical
  keyStr1: S('Key 1', 'First keyword', 'EXAMPLE', { file: 'text' }),
  alphabet: { type: 'string', label: 'Alphabet', description: 'Characters of the base, in order (at least 2)', default: '', file: 'text', placeholder: '0123456789ABCDEF' },
  // graph-only helpers
  label: S('Label', 'Name of this output', 'Output'),
  name: S('Variable', 'Variable name', 'myVar'),
  value: S('Value', 'Value to store (used when nothing is connected)'),
  compare: { type: 'textarea', file: 'dataurl', label: 'Compare with', description: 'Second text, or attach a file (binary files are compared byte by byte).', placeholder: 'second text or attach a file', default: '' }
};

// Per-operation overrides: { opId: { paramName: { ...fields that differ } } }
const VARIANT_ALL = (label, values) => ({ type: 'select', label, description: 'Payload variant (all = every variant)', default: 'all', options: ['all', ...values].map((v) => ({ value: v, label: v })) });

export const OP_OVERRIDES = {
  // `variant` is the Argon2 variant by definition; payload generators use it for their own lists
  xss_encode: { variant: VARIANT_ALL('Variant', ['body_onload', 'data_uri', 'details_ontoggle', 'double_encode', 'eval_atob', 'html_entities', 'html_hex', 'iframe_srcdoc', 'img_onerror', 'input_onfocus', 'javascript_protocol', 'js_hex', 'js_octal', 'js_unicode', 'no_parentheses', 'no_spaces', 'string_fromcharcode', 'svg_onload', 'template_literal']) },
  sqli_encode: { variant: VARIANT_ALL('Variant', ['case_alternation', 'char_encode', 'comment_bypass', 'concat_char', 'double_url_encode', 'hex_encode', 'mssql_concat', 'mysql_concat', 'no_quotes_hex', 'no_spaces_newline', 'no_spaces_parens', 'no_spaces_tab', 'oracle_concat', 'postgres_dollar', 'url_encode']) },
  cmdi_encode: { variant: VARIANT_ALL('Variant', ['and_chain', 'backslash_bypass', 'backtick', 'base64_decode', 'brace_expansion', 'dollar_paren', 'double_quote_escape', 'env_variable', 'hex_decode', 'ifs_9', 'ifs_separator', 'newline', 'or_chain', 'pipe', 'semicolon', 'single_quote_escape', 'tab_separator', 'wildcard_bypass']) },
  xxe_payloads: { variant: VARIANT_ALL('Variant', ['cdata_exfil', 'file_read', 'oob_exfil', 'parameter_entity', 'php_expect', 'php_filter', 'ssrf', 'svg_xxe', 'utf7', 'xinclude']) },
  xpath_inject: { variant: VARIANT_ALL('Variant', ['always_true', 'basic_auth_bypass', 'comment_bypass', 'count_children', 'custom_encoded', 'double_encode', 'extract_all', 'namespace_uri', 'normalize_space', 'string_break', 'string_length_probe', 'substring_probe', 'union_extract']) },
  svg_xss: { variant: VARIANT_ALL('Variant', ['a_javascript', 'animate', 'embed', 'foreign', 'handler', 'image_onerror', 'onload', 'script', 'set', 'style', 'use_href']) },
  xml_entity_encode: { variant: VARIANT_ALL('Variant', ['cdata', 'decimal', 'double_encode', 'hex', 'hex_padded', 'mixed']) },
  ldap_injection_encode: { variant: VARIANT_ALL('Variant', ['bypass', 'escape']) },
  nosql_injection: { variant: VARIANT_ALL('Variant', ['auth', 'json', 'querystring', 'where']) },
  shellcode_nop_sled: {
    variant: { type: 'select', label: 'Variant', description: 'standard = single NOP byte, multi = mixed NOP-equivalents', default: 'standard', options: [{ value: 'standard', label: 'standard' }, { value: 'multi', label: 'multi' }] },
    length: { default: 32, label: 'Sled length', description: 'Number of bytes' }
  },
  // `format` is the generate_string output format by definition
  nl_op: { format: { type: 'string', label: 'Number format', description: 'printf-style format for the line number (%6d = width 6), followed by a tab', default: '%6d\t', options: undefined } },
  parse_hexdump: { format: SEL('Dump format', 'Format of the dump; auto = detect', ['auto', 'xxd', 'hexdump', 'hexdump_c', 'od'], 'auto') },
  xor_bitwise: { format: SEL('Input format', 'How both operands are read', ['auto', 'hex', 'binary', 'text'], 'auto'), input2: { label: 'Second operand', file: 'hex' } },
  and_bitwise: { format: SEL('Input format', 'How both operands are read', ['auto', 'hex', 'binary', 'text'], 'auto'), input2: { label: 'Second operand', file: 'hex' } },
  or_bitwise: { format: SEL('Input format', 'How both operands are read', ['auto', 'hex', 'binary', 'text'], 'auto'), input2: { label: 'Second operand', file: 'hex' } },
  not_bitwise: { format: SEL('Input format', 'How the input is read', ['auto', 'hex', 'binary', 'text'], 'auto') },
  add_bitwise: { format: SEL('Input format', 'How both operands are read', ['auto', 'hex', 'binary', 'text'], 'auto') },
  sub_bitwise: { format: SEL('Input format', 'How both operands are read', ['auto', 'hex', 'binary', 'text'], 'auto') },
  mersenne_twister: { format: SEL('Output format', 'Number format', ['decimal', 'hex'], 'decimal', { freeOptions: true }), seed: { default: 0, type: 'number', label: 'Seed' } },
  hmac_drbg: { format: SEL('Output format', 'Output encoding', ['hex', 'base64'], 'hex', { freeOptions: true }) },
  ecdh_key_agreement: { format: SEL('Output format', 'Shared secret encoding', ['hex', 'base64'], 'hex'), keyLength: { default: 32 } },
  // `keyType` is the Kerberos etype by definition
  bitwise_xor: { outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex'), keyType: SEL('Key format', 'How the key is read', ['hex', 'text'], 'hex'), key: { default: '00', label: 'Key', placeholder: 'hex, e.g. ff' } },
  bitwise_and: { outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex'), keyType: SEL('Key format', 'How the key is read', ['hex', 'text'], 'hex'), key: { default: 'ff', label: 'Key', placeholder: 'hex, e.g. ff' } },
  bitwise_or: { outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex'), keyType: SEL('Key format', 'How the key is read', ['hex', 'text'], 'hex'), key: { default: '00', label: 'Key', placeholder: 'hex, e.g. 00' } },
  bitwise_not: { outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex') },
  // `mode` is the AES mode by definition
  wc_op: { mode: SEL('Count', 'What to count', ['all', 'lines', 'words', 'chars', 'bytes'], 'all') },
  // arithmetic byte shifts (ids bit_shift_left ... ; shift_left ... stay on the bitwise set)
  bit_shift_left: { shifts: N('Bits', 'Bits to shift each byte', 1, { min: 0, max: 7 }), outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex') },
  bit_shift_right: { shifts: N('Bits', 'Bits to shift each byte', 1, { min: 0, max: 7 }), outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex') },
  bit_rotate_left: { shifts: N('Bits', 'Bits to rotate each byte', 1, { min: 0, max: 7 }), outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex') },
  bit_rotate_right: { shifts: N('Bits', 'Bits to rotate each byte', 1, { min: 0, max: 7 }), outputFormat: SEL('Output format', 'Result encoding', ['hex', 'base64', 'text', 'binary'], 'hex') },
  // `positions` is the Enigma rotor setting by definition
  shift_left: { positions: N('Positions', 'Bits to shift', 1, { min: 0, max: 7 }) },
  shift_right: { positions: N('Positions', 'Bits to shift', 1, { min: 0, max: 7 }) },
  rotate_left: { positions: N('Positions', 'Bits to rotate', 1, { min: 0, max: 7 }) },
  rotate_right: { positions: N('Positions', 'Bits to rotate', 1, { min: 0, max: 7 }) },
  // `delimiter` defaults to newline (line tools); these use their own
  json_flatten: { delimiter: { default: '.', label: 'Key separator', description: 'Separator between nested keys', placeholder: '.' } },
  json_unflatten: { delimiter: { default: '.', label: 'Key separator', description: 'Separator between nested keys', placeholder: '.' } },
  split_string: { delimiter: { default: ',', label: 'Delimiter', description: 'Split on this text', placeholder: ',' } },
  cut_op: { delimiter: { default: '\\t', label: 'Delimiter', description: 'Field delimiter (\\t for tab)', placeholder: '\\t' } },
  // `count` is numeric by definition; grep uses it as a switch
  grep: { count: B('Count only', 'Output the number of matching lines', false, 'string') },
  take_chars: { count: { default: 10, label: 'Characters' } },
  drop_chars: { count: { default: 0, label: 'Characters' } },
  random_int: { count: { default: 1 } },
  repeat_string: { count: { default: 2, label: 'Times' }, separator: { default: '' } },
  // `start` / `separator` per op
  add_line_numbers: { start: { default: 1 }, separator: { default: ': ' } },
  join_lines: { separator: { default: ' ' } },
  substring_op: { start: { default: 0 } },
  // `char` per op
  replace_with_homoglyph: { char: { default: 'A', label: 'Character to replace' } },
  pad_string: { length: { default: 32, label: 'Target length' } },
  truncate_string: { length: { default: 100, label: 'Max length' }, suffix: { default: '...' } },
  // homoglyph rates
  confusable_text: { substitutionRate: { default: 80 } },
  // `a` is the affine multiplier by definition (default 5); the LCG uses its own
  lcg: { a: N('Multiplier (a)', 'LCG multiplier a; empty = 1103515245', '', { placeholder: '1103515245' }), seed: { default: 1, type: 'number', label: 'Seed' }, count: { default: 10 } },
  xorshift128: { seed: { default: 0, type: 'number', label: 'Seed' }, count: { default: 10 } },
  // `uppercase` per op
  encode_xxd: { uppercase: { default: false } },
  // `password` for basic auth is the password half of user:password
  http_basic_auth_encode: { password: { label: 'Password', description: 'Password (the Input is the user name)' } },
  // kept equal to what these operations did with an empty field
  columnar_encode: { keyStr: { default: 'KEY' } },
  columnar_decode: { keyStr: { default: 'KEY' } },
  adfgx_encode: { keyStr: { default: '' , placeholder: 'empty = A-Z square' }, keyStr2: { default: 'CIPHER' } },
  adfgx_decode: { keyStr: { default: '', placeholder: 'empty = A-Z square' }, keyStr2: { default: 'CIPHER' } },
  adfgvx_encode: { keyStr2: { default: 'CIPHER' } },
  nihilist_encode: { keyStr: { default: 'KEY' }, keyStr2: { default: '' } },
  nihilist_decode: { keyStr: { default: 'KEY' }, keyStr2: { default: '' } },
  hill_known_plaintext: { hillBlockSize: { default: 2 } },
  ntlmv2: { serverChallenge: { default: '', placeholder: 'empty = output the NTLMv2 key only' }, clientChallenge: { default: '' } },
  swap_endianness: { wordSize: { default: 4 } },
  transpose_grid: { rows: { default: '', placeholder: 'auto' }, cols: { default: '', placeholder: 'auto' }, gridRowStep: { default: '' }, gridColStep: { default: '' } },
  untranspose_grid: { rows: { default: '', placeholder: 'auto' }, cols: { default: '', placeholder: 'auto' }, gridRowStep: { default: '' }, gridColStep: { default: '' } },
  shellcode_format: { format: SEL('Output format', 'Shellcode notation', ['c_array', 'c_string', 'python', 'python_array', 'powershell', 'csharp', 'ruby', 'nasm', 'raw_hex', 'hex_escaped', 'hex_spaced', 'decimal'], 'c_array') },
  shellcode_pattern: { length: { default: 32, label: 'Pattern length' } },
  hkdf_derive: { salt: { default: '', placeholder: 'empty = no salt' }, info: { default: '' }, length: { default: 32, label: 'Output length (bytes)' } },
  pbkdf2_derive: { salt: { default: '', placeholder: 'empty = no salt' }, keyLength: { default: 32 } },
  generate_string: { length: { default: 32 } },
  aes_generate: { keySize: SEL('Key size', 'AES key size in bits', [128, 192, 256], 256) },
  aes_key_from_password: { keySize: SEL('Key size', 'AES key size in bits', [128, 192, 256], 256), method: { default: 'pbkdf2' } },
  awk_op: { expression: { default: '{print $0}', description: 'awk print expression, e.g. {print $1, $3}' } },
  // RSA Attack Suite: only the fields the chosen mode reads
  rsa_attacks: {
    rsaN: { showIf: { rsaMode: ['fermat', 'wiener', 'common_modulus', 'pollard_p_minus_1'] } },
    rsaE: { showIf: { rsaMode: ['fermat', 'wiener', 'hastad', 'pollard_p_minus_1'] } },
    rsaC: { showIf: { rsaMode: ['fermat', 'wiener', 'pollard_p_minus_1'] } },
    rsaE1: { showIf: { rsaMode: 'common_modulus' } },
    rsaE2: { showIf: { rsaMode: 'common_modulus' } },
    rsaC1: { showIf: { rsaMode: 'common_modulus' } },
    rsaC2: { showIf: { rsaMode: 'common_modulus' } },
    rsaModuli: { showIf: { rsaMode: 'hastad' } },
    rsaCts: { showIf: { rsaMode: 'hastad' } },
    rsaBound: { showIf: { rsaMode: 'pollard_p_minus_1' } }
  },
  // MAC key format: HMAC keys default to text, the other MACs to auto (hex if hex, else text)
  hmac_md5: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha1: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha256: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha512: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha224: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha384: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  hmac_sha3_256: { key: { file: 'dataurl', fileFormatParam: 'macKeyFormat', label: 'Key', placeholder: 'secret (text by default)' } },
  kmac128: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  kmac256: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  aes_cmac: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  gmac: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  siphash: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  poly1305: { macKeyFormat: SEL('Key format', 'auto = hex if the key is hex, else text; file = raw bytes', ['auto', 'text', 'hex', 'base64', 'file'], 'auto') },
  ecdsa_sign: { format: SEL('Signature format', 'raw r||s (WebCrypto / JOSE) or DER (OpenSSL)', [{ value: 'base64', label: 'raw r||s, base64' }, { value: 'hex', label: 'raw r||s, hex' }, { value: 'der', label: 'DER, hex' }, { value: 'der_base64', label: 'DER, base64' }], 'base64'), hash: { default: 'SHA-256' } },
  ecdsa_verify: { hash: { default: 'SHA-256' } },
  // block ciphers: the key starts empty; say what is expected
  twofish_encrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  twofish_decrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  serpent_encrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  serpent_decrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  camellia_encrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  camellia_decrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  cast5_encrypt: { key: { placeholder: '40-128-bit key: 10-32 hex chars' } },
  cast5_decrypt: { key: { placeholder: '40-128-bit key: 10-32 hex chars' } },
  idea_encrypt: { key: { placeholder: '128-bit key: 32 hex chars' } },
  idea_decrypt: { key: { placeholder: '128-bit key: 32 hex chars' } },
  rc5_encrypt: { key: { placeholder: 'key, e.g. 16 bytes: 32 hex chars' } },
  rc5_decrypt: { key: { placeholder: 'key, e.g. 16 bytes: 32 hex chars' } },
  rc6_encrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  rc6_decrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  sm4_encrypt: { key: { placeholder: '128-bit key: 32 hex chars' } },
  sm4_decrypt: { key: { placeholder: '128-bit key: 32 hex chars' } },
  aria_encrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  aria_decrypt: { key: { placeholder: '128/192/256-bit key: 32/48/64 hex chars' } },
  seed_encrypt: { key: { placeholder: '128-bit key: 32 hex chars' } },
  seed_decrypt: { key: { placeholder: '128-bit key: 32 hex chars' } }
};

// ---------------------------------------------------------------------------
// Secrets, wording, defaults and showIf fixes (merged into the tables above).
// ---------------------------------------------------------------------------

function addOv(opId, param, fields) {
  const op = OP_OVERRIDES[opId] || (OP_OVERRIDES[opId] = {});
  op[param] = { ...(op[param] || {}), ...fields };
}
function patch(param, fields) { DEF_PATCHES[param] = { ...(DEF_PATCHES[param] || {}), ...fields }; }

// Secret parameters (see paramSchema.js `secret`). true = always secret.
const SECRET_ALWAYS = [
  // symmetric / MAC keys
  'key', 'kek', 'macKey', 'polyKey', 'aesKey', 'teaKey', 'oracleKey',
  // passwords / passphrases
  'password', 'keyPassphrase', 'pgpPassphrase', 'stegPassword', 'stegjpegPassword', 'stegpxPassword', 'viewersPkiPassword',
  // private keys
  'privateKey', 'ed25519PrivateKey', 'edPrivateKey', 'pqSecretKey', 'pgpPrivateKey',
  // app secrets, tokens, hidden messages
  'flaskSecret', 'viewersCookieSecret', 'viewersFernetKey', 'viewersJoseKey', 'viewersJwtKey', 'viewersMacaroonKey',
  'viewersPasetoKey', 'viewersSigv4Secret', 'viewersJwksToken', 'jwtKnownKey', 'stegMessage'
];
for (const p of SECRET_ALWAYS) patch(p, { secret: true });
// key fields that may hold either half: secret unless only a public key is given
for (const p of ['rsaKey', 'jwtSecret']) patch(p, { secret: 'unlessPublic' });
// public-key fields: secret only when a private key was pasted (keygen output, PEM private ...)
for (const p of ['publicKey', 'peerPublicKey', 'ed25519PublicKey', 'edPublicKey', 'pqPublicKey', 'jwtPublicKey', 'pgpPublicKey', 'pgpRecipientKey', 'viewersSignPublicKey']) patch(p, { secret: 'ifPrivate' });
// `key` of the classical Vigenere variants is a teaching key, not a secret (per-step toggle available)
for (const op of ['vigenere_polish_encode', 'vigenere_polish_decode', 'vigenere_german_encode', 'vigenere_german_decode', 'vigenere_turkish_encode', 'vigenere_turkish_decode',
  ]) addOv(op, 'key', { secret: false });
// basic auth: the password half of user:password is a secret
addOv('http_basic_auth_encode', 'password', { secret: true });

// Wording: shared ids used by encrypt AND decrypt ops
patch('key', { label: 'Key', description: 'Cipher key (read per Key format)', placeholder: 'key' });
patch('mode', { label: 'Mode' });
patch('outputFormat', {
  description: 'Encoding of the ciphertext',
  options: [{ value: 'base64', label: 'Base64' }, { value: 'hex', label: 'Hexadecimal' }, { value: 'raw', label: 'Raw bytes' }]
});
for (const op of ['rc4_decrypt', 'blowfish_decrypt', 'des_decrypt', 'tripledes_decrypt', 'twofish_decrypt', 'serpent_decrypt', 'camellia_decrypt',
  'cast5_decrypt', 'idea_decrypt', 'rc5_decrypt', 'rc6_decrypt', 'sm4_decrypt', 'aria_decrypt', 'seed_decrypt']) {
  addOv(op, 'outputFormat', { label: 'Ciphertext format', description: 'How the ciphertext in the input is encoded' });
}
// AES Decrypt reads "iv:ciphertext" as hex or base64 (value 'text' = try both)
addOv('aes_decrypt', 'outputFormat', {
  type: 'select', label: 'Ciphertext format', description: 'How the ciphertext in the input is encoded', default: 'text',
  options: [{ value: 'text', label: 'auto (hex or base64)' }, { value: 'base64', label: 'Base64' }, { value: 'hex', label: 'Hexadecimal' }, { value: 'raw', label: 'Raw bytes' }]
});
patch('sortMode', { options: [
  { value: 'lexical', label: 'Lexical' }, { value: 'numeric', label: 'Numeric (-n)' }, { value: 'version', label: 'Version / natural (-V)' },
  { value: 'month', label: 'Month (-M)' }, { value: 'random', label: 'Random (-R, seedable)' }] });
patch('sigHash', { options: [
  { value: 'SHA-256', label: 'SHA-256' }, { value: 'SHA-384', label: 'SHA-384' }, { value: 'SHA-512', label: 'SHA-512' },
  { value: 'SHA-1', label: 'SHA-1 (legacy, used by OpenSSL OAEP)' }] });
// the field shows its default; a fixed numeric placeholder only contradicted it (cSHAKE256 512 vs "256")
patch('outputBits', { placeholder: undefined });
// ADD / SUB: the key is a byte operand
for (const op of ['add_bitwise', 'sub_bitwise']) addOv(op, 'key', { label: 'Operand', description: 'Value added to (subtracted from) every byte, read per Input format', placeholder: 'e.g. 01', required: true, file: 'hex' });
for (const op of ['bitwise_xor', 'bitwise_and', 'bitwise_or']) addOv(op, 'key', { required: true });
// Playfair / Four-square have no hidden key: an empty key is an error
for (const op of ['playfair_encode', 'playfair_decode']) addOv(op, 'keyStr', { required: true, default: 'MONARCHY', placeholder: 'keyword' });
for (const op of ['foursquare_encode', 'foursquare_decode']) {
  addOv(op, 'keyStr1', { required: true, placeholder: 'keyword' });
  addOv(op, 'keyStr2', { required: true, default: 'KEYWORD', label: 'Key 2', description: 'Second keyword' });
}

// Defaults that were outside their own options / range
addOv('swap_endianness', 'wordSize', { type: 'select', label: 'Word size (bytes)', description: 'Bytes per word to reverse', default: 4,
  options: [2, 4, 8, 16].map((v) => ({ value: v, label: String(v) })) });
for (const op of ['argon2_hash', 'argon2_derive']) addOv(op, 'iterations', { min: 1, max: 1000, description: 'Argon2 passes (t)' });
for (const op of ['xxtea_encrypt', 'xxtea_decrypt']) addOv(op, 'teaRounds', { min: 0, description: 'Cycles; 0 = XXTEA standard 6 + 52/n' });

// showIf that referenced a parameter the op does not have (the field was hidden for good)
for (const op of ['aes_key_from_password', 'bcrypt_hash', 'scrypt_hash', 'argon2_hash', 'django_pbkdf2_sha256', 'phpass_hash', 'hkdf_derive', 'pbkdf2_derive', 'scrypt_derive', 'argon2_derive']) {
  addOv(op, 'salt', { showIf: undefined, description: 'Salt (text)' });
}
for (const op of ['aes_key_from_password', 'argon2_hash', 'django_pbkdf2_sha256', 'pbkdf2_derive', 'argon2_derive']) addOv(op, 'iterations', { showIf: undefined });
for (const op of ['chacha20_poly1305_encrypt', 'chacha20_poly1305_decrypt', 'xchacha20_poly1305_encrypt', 'xchacha20_poly1305_decrypt',
  'aes_siv_encrypt', 'aes_siv_decrypt', 'aes_gcm_siv_encrypt', 'aes_gcm_siv_decrypt']) addOv(op, 'associatedData', { showIf: undefined, description: 'Additional authenticated data (optional)' });

// Fractional number parameters (every other number field takes whole numbers only)
for (const p of ['elaScale', 'enhanceAmount', 'minPrintable', 'overlap', 'stegpxThreshold', 'seqFirst', 'seqLast', 'seqStep',
  'stegaudioRangeDb', 'stegaudioSilenceMs', 'stegaudioFMin', 'stegaudioFMax', 'substitutionRate', 'compressMaxOutputMB', 'compressMaxTextMB']) patch(p, { float: true });

// Descriptions that were missing
patch('fromLayout', { description: 'Keyboard layout the text was typed on' });
patch('toLayout', { description: 'Layout the same keys map to' });
patch('bookIndexForm', { description: 'How each word is addressed: word, line:word or page:line:word' });
patch('falconVariant', { description: 'Falcon-512 or Falcon-1024' });
patch('setOperation', { description: 'Set operation on the two line lists' });
patch('statMode', { description: 'numeric = statistics of the numbers, lines = of the lines; auto picks' });

// ---------------------------------------------------------------------------
// Bounds for every number parameter: a value outside [min, max] is an error
// that blocks the step (paramSchema.paramProblem), never a silent substitute.
// Upper bounds follow what the op can do in a browser tab; cost parameters
// (KDF iterations, scrypt N) get a high bound.
// ---------------------------------------------------------------------------
const BIG = 1e8;
const U32 = 4294967295;
const BOUNDS = {
  N: [2, 1048576], a: [1, 25], b: [0, 25], bitWidth: [1, 64], blockSize: [1, 1048576], carveIndex: [0, 1e6], colorSeed: [0, U32],
  cols: [0, 10000], rows: [0, 10000], compressLzssInitPos: [0, 1048576], compressMaxOutputMB: [0.000001, 4096], compressMaxTextMB: [1, 1024],
  compressOffset: [0, U32], compressOutputSize: [0, 536870912], compressScanMinSize: [1, 1e6], compressStreamIndex: [0, 100000],
  count: [0, 1e6], counter: [0, Number.MAX_SAFE_INTEGER], ecbBlockSize: [1, 256], elaScale: [0, 1000], enhanceAmount: [0, 100],
  entropyBlockSize: [16, 1e6], evtxMaxRecords: [0, 1e6], evtxOffset: [0, BIG], fmtWidth: [1, 10000], gfExponent: [0, 255],
  gridColStep: [0, 1000], gridRowStep: [0, 1000], group: [0, 99], hcIterations: [0, 100000], hcRestarts: [0, 1000], hillBlockSize: [2, 10],
  homoglyphIndex: [0, 100], interleaveColumns: [1, 10000], ipExpandLimit: [1, 1e6], lfsrWidth: [1, 64], max: [-1e15, 1e15], min: [-1e15, 1e15],
  maxAttempts: [1, 1e7], mftMaxRows: [0, 1e6], mftOffset: [0, BIG], mftRecordIndex: [0, BIG], minLength: [1, 10000], minStringLen: [4, 10000],
  n: [0, 1e7], ntMaxPeriod: [2, 1000], originalLength: [0, BIG], outputBits: [8, 65536], pcapMaxDecoded: [0, 1e6], pcapMouseWidth: [10, 1000],
  pcapObject: [-1, 1e6], period: [0, 10000], pngMaxDim: [1, 65535], prColumns: [1, 100], prWidth: [1, 10000], qrHeight: [0, 16384], qrWidth: [0, 16384],
  rails: [2, 10000], rconIndex: [1, 255], regMaxDepth: [0, 1000], rotateAmount: [0, 64], roundIndex: [0, 14], rowShift: [-100, 100],
  rsaBound: [2, BIG], saIterations: [0, BIG], saRestarts: [0, 1000], seed: [0, U32], seqFirst: [-1e12, 1e12], seqLast: [-1e12, 1e12], seqStep: [-1e12, 1e12],
  shift: [0, 1e6], shufCount: [0, 1e7], shufSeed: [0, U32], sortField: [0, 1000], sortSeed: [0, U32], splitBlockSize: [1, 1e6], splitLines: [1, 1e7],
  sqliteMaxRows: [0, 1e6], sqliteRowOffset: [0, BIG], start: [0, BIG], startCol: [1, 1e6], startNum: [-BIG, BIG], stateCols: [1, 16], stateRows: [1, 16],
  stegaudioFMax: [0, 1e6], stegaudioFMin: [0, 1e6], stegaudioFftSize: [16, 65536], stegaudioLsbBits: [1, 16], stegaudioLsbMaxBytes: [0, BIG],
  stegaudioLsbOffset: [0, BIG], stegaudioLsbStep: [1, 1e6], stegaudioMaxColumns: [1, 65536], stegaudioRangeDb: [1, 300], stegaudioRate: [1000, 384000],
  stegaudioSilenceMs: [0, 60000], stegaudioSstvOffset: [-100000, 100000], stegjpegCoefBlocks: [0, 1e6], stegjpegCoefComponent: [1, 4],
  stegjpegF5Limit: [1, 100000], stegjpegHistRange: [1, 2048], stegjpegMaxBytes: [1, BIG], stegpxBlock: [1, 1024], stegpxCodelSize: [0, 256],
  stegpxLimit: [0, BIG], stegpxMapBits: [1, 8], stegpxMaxAlphabet: [2, 6], stegpxMaxDim: [1, 65535], stegpxMaxN: [1, 100], stegpxMaxSteps: [1, 1e7],
  stegpxMinScore: [0, 100], stegpxOffset: [0, BIG], stegpxRemapArg: [0, 1e6], stegpxShift: [0, 64], stegpxStep: [1, 1e6], stegpxSweepLimit: [1, 1e6],
  stegpxThreshold: [0, 1], stringsMinLen: [1, 10000], tabWidth: [1, 64], uniqSkipChars: [0, 10000], uniqSkipFields: [0, 10000], utilEncSample: [0, BIG],
  utilEncTop: [0, 1000], utilNtLength: [0, 1e6], utilNtRootDegree: [1, 1000], utilStatColumn: [0, 10000], utmpMaxRecords: [0, 1e6], utmpOffset: [0, BIG],
  vicPersonal: [1, 20], viewersAsn1MaxNodes: [1, 1e7], viewersFernetTtl: [0, 315360000], viewersJoseMaxIterations: [0, BIG], viewersProtoPackedMax: [0, 1e7],
  vigMaxKeyLen: [1, 100], xorMaxKeyLen: [1, 256], width: [1, 10000],
  // existing definitions whose range was too wide or too narrow
  iterations: [1, 10000000]
};
for (const [p, [mn, mx]] of Object.entries(BOUNDS)) patch(p, { min: mn, max: mx });
// per-op ranges for shared ids
addOv('lcg', 'a', { default: 1103515245, min: 0, max: Number.MAX_SAFE_INTEGER, description: 'LCG multiplier a', placeholder: undefined });
addOv('lcg', 'c', { default: 12345, min: 0, max: Number.MAX_SAFE_INTEGER, description: 'LCG increment c', placeholder: undefined });
addOv('lcg', 'm', { default: 2147483648, min: 1, max: Number.MAX_SAFE_INTEGER, description: 'LCG modulus m', placeholder: undefined });
addOv('lcg', 'seed', { min: 0, max: Number.MAX_SAFE_INTEGER });
for (const op of ['mersenne_twister', 'xorshift128']) addOv(op, 'seed', { min: 0, max: U32 });
for (const op of ['repeat_string']) addOv(op, 'count', { min: 0, max: 1e6 });
for (const op of ['random_int', 'mersenne_twister', 'lcg', 'xorshift128']) addOv(op, 'count', { min: 1, max: 10000 });

// RSA sign / verify: typed input is signed as UTF-8 text by default (an
// attached file / bytes value is always the exact bytes); "auto" (hex when the
// whole input is hex) stays selectable for recipes that store it.
patch('rsaMsgFormat', { default: 'text', description: 'How the input message is read; an attached file is always its exact bytes' });
for (const op of ['rsa_pss_sign', 'rsa_pss_verify', 'rsa_pkcs1v15_sign', 'rsa_pkcs1v15_verify']) addOv(op, 'rsaMsgFormat', { default: 'text' });
// 0 is a meaningful length here (empty result)
addOv('truncate_string', 'length', { min: 0, max: 1e8 });
// 0 tab width removes tabs; 1 rail is the identity
patch('tabWidth', { min: 0, max: 64 });
patch('rails', { min: 1, max: 10000 });

// TEA family padding (applied by the pipeline). Absent = the legacy zero
// padding, so stored recipes keep their output; new steps start with PKCS#7.
EXTRA_DEFS.teaPadding = SEL('Padding', 'PKCS#7 (removed on decrypt) or zero bytes (legacy)', [{ value: 'pkcs7', label: 'PKCS#7' }, { value: 'zero', label: 'zero (legacy)' }], 'zero', { newStepDefault: 'pkcs7' });

// Secret policy (round 4): secret = a key / passphrase / password / secret /
// token / seed / private value of an op that provides confidentiality or
// authentication - XOR-family and byte-arithmetic keys included (they protect
// malware configs and hidden data). Not secret: IV / nonce / salt / AAD /
// public values. Classical-cipher teaching keys default to not secret; any
// field can be marked "treat as secret" per step (step.secretParams).
for (const op of ['bitwise_xor', 'bitwise_and', 'bitwise_or', 'add_bitwise', 'sub_bitwise', 'shellcode_xor_encode']) addOv(op, 'key', { secret: true });
for (const op of ['xor_multikey_encode', 'xor_multikey_decode']) addOv(op, 'keyStr', { secret: true });
addOv('hmac_drbg', 'seed', { secret: true });

// Round 6: candidate password lists often hold real passwords - secret
// (masked, show/hide, stripped on save / share / export like other secrets).
for (const p of ['wordlist', 'jwtWordlist', 'stegpxWordlist', 'stegjpegWordlist']) patch(p, { secret: true });

// The key passphrase sits right under the key field and is always shown for
// key fields that can hold an encrypted key (it is ignored for plain keys).
patch('keyPassphrase', { visibleIf: undefined });

// Step editor: essential fields first, the rest under "More options".
const ADVANCED = {
  aes_encrypt: ['keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat', 'aesKdfLength', 'hkdfInfo'],
  aes_decrypt: ['keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat', 'plainFormat', 'aesKdfLength', 'hkdfInfo', 'aeadNonceSize', 'aeadTagSize', 'aeadTag'],
  chacha20_poly1305_decrypt: ['associatedData', 'aeadNonceSize', 'aeadTagSize', 'aeadTag'],
  xchacha20_poly1305_decrypt: ['associatedData', 'aeadNonceSize', 'aeadTagSize', 'aeadTag'],
  aes_siv_decrypt: ['associatedData', 'aeadNonceSize', 'aeadTagSize', 'aeadTag'],
  rsa_oaep_encrypt: ['oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'],
  rsa_encrypt: ['oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'],
  rsa_oaep_decrypt: ['oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'oaepFallback'],
  rsa_decrypt: ['oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'oaepFallback'],
  rsa_pss_sign: ['saltLength', 'rsaMsgFormat', 'rsaOutFormat'],
  rsa_pss_verify: ['saltLength', 'rsaMsgFormat', 'rsaInFormat'],
  rsa_pkcs1v15_sign: ['rsaMsgFormat', 'rsaOutFormat'],
  rsa_pkcs1v15_verify: ['rsaMsgFormat', 'rsaInFormat'],
  rsa_pkcs1v15_encrypt: ['rsaMsgFormat', 'rsaOutFormat'],
  rsa_pkcs1v15_decrypt: ['rsaInFormat', 'rsaPlainFormat']
};
for (const [op, list] of Object.entries(ADVANCED)) for (const p of list) addOv(op, p, { advanced: true });
