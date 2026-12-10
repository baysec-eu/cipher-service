// Display layer for operation categories. Internal category ids on operations
// (`base_extended`, `pq_hybrid`, `stego_tools` ...) are NOT renamed - recipes
// and other code rely on them. Here each id gets a human label and is mapped
// to one of a small set of top-level groups shown in the sidebar.
//
// When an operation with a new category id is registered, add it below:
// tests/uifix.test.mjs fails for any category id that has no group.
// Pure; loadable in plain Node.

export const CATEGORY_GROUPS = [
  { id: 'encoding', label: 'Encoding', categories: ['base', 'base_extended', 'binary', 'decimal', 'hex', 'url', 'html', 'ctf_encoding', 'language', 'case'] },
  { id: 'data', label: 'Data formats', categories: ['serialization', 'dataformat', 'query', 'conversions'] },
  { id: 'unicode', label: 'Unicode', categories: ['unicode', 'homoglyphs'] },
  { id: 'text', label: 'Text and strings', categories: ['string', 'text', 'text_analysis', 'flow_control', 'generator', 'analysis'] },
  { id: 'classical', label: 'Classical ciphers', categories: ['cipher', 'international'] },
  { id: 'symmetric', label: 'Symmetric encryption', categories: ['crypto', 'crypto_advanced', 'aead', 'block_cipher', 'crypto_legacy', 'hybrid'] },
  { id: 'publickey', label: 'Public key and signatures', categories: ['ecc', 'ecc_modern', 'signatures', 'key_format', 'pgp'] },
  { id: 'postquantum', label: 'Post-quantum', categories: ['postquantum', 'pq_hybrid'] },
  { id: 'primitives', label: 'Primitives, KDF and RNG', categories: ['primitives', 'kdf', 'rng'] },
  { id: 'hashing', label: 'Hashes, MACs and checksums', categories: ['hash', 'hash_advanced', 'mac', 'checksum'] },
  { id: 'cryptanalysis', label: 'Cryptanalysis and cracking', categories: ['cryptanalysis', 'crypto_attacks', 'crypto_analysis', 'password_cracking'] },
  { id: 'bitwise', label: 'Bitwise and arithmetic', categories: ['bitwise', 'binary_ops', 'arithmetic', 'bitwise_arithmetic'] },
  { id: 'compression', label: 'Compression and archives', categories: ['compression', 'archive'] },
  { id: 'web', label: 'Web security and tokens', categories: ['security'] },
  { id: 'payloads', label: 'Payload encoding', categories: ['advanced', 'javascript', 'sql', 'php', 'powershell', 'shellcode'] },
  { id: 'network', label: 'Networking and IoCs', categories: ['networking', 'extraction'] },
  { id: 'stego', label: 'Steganography', categories: ['stego', 'steganography', 'stego_audio', 'stego_tools', 'steganalysis'] },
  { id: 'forensics', label: 'Forensics and file analysis', categories: ['forensics', 'binary_analysis', 'document_analysis', 'forensic_artifacts'] },
  { id: 'utility', label: 'Utilities', categories: ['utility', 'datetime', 'variables', 'outputs'] },
];

// Human label per internal category id (shown as sub-group heading).
export const CATEGORY_LABELS = {
  base: 'Base64, hex and URL',
  base_extended: 'Other bases',
  binary: 'Binary',
  decimal: 'Decimal',
  hex: 'Hex dumps',
  url: 'URL variants',
  html: 'HTML entities',
  ctf_encoding: 'CTF encodings',
  language: 'Morse, Braille and alphabets',
  case: 'Letter case',
  serialization: 'Serialization',
  dataformat: 'JSON, XML, CSV, YAML',
  query: 'Queries (JSONPath, jq, XPath)',
  conversions: 'Number conversions',
  unicode: 'Unicode',
  homoglyphs: 'Homoglyphs',
  string: 'String tools',
  text: 'Text tools',
  text_analysis: 'Text statistics',
  flow_control: 'Flow control',
  generator: 'Generators',
  analysis: 'Pattern offsets',
  cipher: 'Classical ciphers',
  international: 'Language-specific variants',
  crypto: 'AES, RSA and passwords',
  crypto_advanced: 'RC4, Blowfish and password hashes',
  aead: 'AEAD',
  block_cipher: 'Block ciphers',
  crypto_legacy: 'Legacy ciphers',
  hybrid: 'Hybrid envelopes',
  ecc: 'ECDSA and ECDH',
  ecc_modern: 'Ed25519, X25519 and friends',
  signatures: 'RSA signatures and padding',
  key_format: 'Keys and certificates',
  pgp: 'PGP',
  postquantum: 'Post-quantum algorithms',
  pq_hybrid: 'Hybrid KEM and TLS groups',
  primitives: 'Block cipher primitives',
  kdf: 'Key derivation',
  rng: 'Random generators',
  hash: 'Hashes',
  hash_advanced: 'SHAKE',
  mac: 'MACs',
  checksum: 'Checksums and CRCs',
  cryptanalysis: 'Classical cryptanalysis',
  crypto_attacks: 'Crypto attacks',
  crypto_analysis: 'Key and entropy analysis',
  password_cracking: 'Password cracking',
  bitwise: 'Bitwise operations',
  binary_ops: 'Bit and byte tricks',
  arithmetic: 'Arithmetic',
  bitwise_arithmetic: 'Add and subtract',
  compression: 'Compression',
  archive: 'Archives',
  security: 'Web security and tokens',
  advanced: 'Injection helpers',
  javascript: 'JavaScript',
  sql: 'SQL',
  php: 'PHP',
  powershell: 'PowerShell',
  shellcode: 'Shellcode',
  networking: 'Networking',
  extraction: 'IoC extraction',
  stego: 'Text steganography',
  steganography: 'Embed and extract',
  stego_audio: 'Audio steganography',
  stego_tools: 'Stego tools',
  steganalysis: 'Steganalysis',
  forensics: 'Forensics',
  binary_analysis: 'Executables',
  document_analysis: 'Documents and email',
  forensic_artifacts: 'Windows and SQLite artifacts',
  utility: 'Utilities',
  datetime: 'Date and time',
  variables: 'Variables',
  outputs: 'Outputs',
};

const GROUP_BY_CATEGORY = new Map();
for (const g of CATEGORY_GROUPS) for (const c of g.categories) GROUP_BY_CATEGORY.set(c, g);

const OTHER_GROUP = { id: 'other', label: 'Other', categories: [] };

export function groupForCategory(category) {
  return GROUP_BY_CATEGORY.get(category) || null;
}

export function categoryLabel(category) {
  if (CATEGORY_LABELS[category]) return CATEGORY_LABELS[category];
  const s = String(category || 'other').replace(/[_-]+/g, ' ').trim();
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}

// Category ids used by `operations` that have no group (should be empty).
export function unmappedCategories(operations) {
  const out = new Set();
  for (const op of (operations || [])) if (!GROUP_BY_CATEGORY.has(op.category)) out.add(op.category);
  return [...out];
}

// Build the sidebar tree: [{ id, label, count, subgroups: [{ category, label, ops }] }]
// in CATEGORY_GROUPS order. Unmapped categories land in a trailing "Other"
// group so nothing ever disappears from the list.
export function groupOperations(operations) {
  const groups = new Map();
  for (const op of (operations || [])) {
    const g = GROUP_BY_CATEGORY.get(op.category) || OTHER_GROUP;
    if (!groups.has(g.id)) groups.set(g.id, { id: g.id, label: g.label, count: 0, subs: new Map() });
    const entry = groups.get(g.id);
    if (!entry.subs.has(op.category)) entry.subs.set(op.category, []);
    entry.subs.get(op.category).push(op);
    entry.count += 1;
  }
  const order = [...CATEGORY_GROUPS.map((g) => g.id), OTHER_GROUP.id];
  return order.filter((id) => groups.has(id)).map((id) => {
    const g = groups.get(id);
    const def = CATEGORY_GROUPS.find((x) => x.id === id);
    const catOrder = def ? def.categories : [];
    const subgroups = [...g.subs.entries()]
      .sort((a, b) => {
        const ia = catOrder.indexOf(a[0]); const ib = catOrder.indexOf(b[0]);
        return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib);
      })
      .map(([category, ops]) => ({ category, label: categoryLabel(category), ops }));
    return { id: g.id, label: g.label, count: g.count, subgroups };
  });
}
