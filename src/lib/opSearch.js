// Operation search for the sidebar: name + id + category + aliases, with
// normalisation (case, diacritics, hyphens/underscores/spaces), a small alias
// table (abbreviations and common English / Polish names), typo tolerance and
// ranking. Pure; loadable in plain Node.

import { groupForCategory } from './opCategories.js';

// Strip case and diacritics; hyphens, underscores, dots, slashes -> spaces.
export function normaliseText(s) {
  return String(s == null ? '' : s)
    .toLowerCase()
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .replace(/ł/g, 'l')
    .replace(/[_\-./\\:,;()[\]{}+|]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export const compact = (s) => normaliseText(s).replace(/ /g, '');

export function tokenize(s) {
  const n = normaliseText(s);
  if (!n) return [];
  // Also split letter/digit boundaries ("base64" -> base64 + base + 64) so
  // "base 64" and "sha 256" still match.
  const out = new Set();
  for (const t of n.split(' ')) {
    out.add(t);
    const parts = t.match(/[a-z]+|[0-9]+/g);
    if (parts && parts.length > 1) parts.forEach((p) => out.add(p));
  }
  return [...out];
}

// Query token -> alternative query strings. Keys and values are normalised.
// Keep it small and obvious; only names of operations that exist.
export const SEARCH_ALIASES = {
  b64: ['base64'],
  b32: ['base32'],
  b58: ['base58'],
  b62: ['base62'],
  b85: ['ascii85', 'base85'],
  b91: ['base91'],
  sha2: ['sha256'],
  sha3: ['sha3'],
  rot: ['rot13', 'rot47'],
  xor: ['xor'],
  caesar: ['caesar'],
  cezar: ['caesar'],
  cezara: ['caesar'],
  vigenera: ['vigenere'],
  wigenera: ['vigenere'],
  morsa: ['morse'],
  morsea: ['morse'],
  skrot: ['hash'],
  skroty: ['hash'],
  hasz: ['hash'],
  haslo: ['password', 'verify_password_hash', 'password_encrypt', 'password_decrypt'],
  hasla: ['password'],
  hasel: ['password'],
  klucz: ['key', 'keygen'],
  klucze: ['key', 'keygen'],
  szyfr: ['cipher', 'encrypt'],
  szyfruj: ['encrypt'],
  zaszyfruj: ['encrypt'],
  szyfrowanie: ['encrypt'],
  odszyfruj: ['decrypt'],
  deszyfruj: ['decrypt'],
  deszyfrowanie: ['decrypt'],
  koduj: ['encode'],
  kodowanie: ['encode'],
  zakoduj: ['encode'],
  dekoduj: ['decode'],
  odkoduj: ['decode'],
  dekodowanie: ['decode'],
  podpis: ['sign', 'signature'],
  podpisu: ['sign', 'signature'],
  publiczny: ['public'],
  publicznego: ['public'],
  prywatny: ['private'],
  znacznik: ['timestamp'],
  znaczniki: ['timestamp'],
  podpisz: ['sign'],
  weryfikuj: ['verify'],
  kompresja: ['compress'],
  kompresuj: ['compress'],
  dekompresja: ['decompress'],
  rozpakuj: ['decompress', 'extract'],
  steganografia: ['steg', 'stego'],
  ukryj: ['embed', 'hide'],
  wyodrebnij: ['extract'],
  odwroc: ['reverse'],
  data: ['date'],
  czas: ['time', 'timestamp'],
  czasu: ['time', 'timestamp'],
  znaczek: ['timestamp'],
  urlencode: ['url encode'],
  urldecode: ['url decode'],
  percent: ['url'],
  unhex: ['hex decode', 'from hex'],
  hexdump: ['xxd', 'hexdump'],
  zlib: ['deflate', 'zlib'],
  entity: ['html'],
  entities: ['html'],
  kyber: ['ml kem', 'mlkem'],
  dilithium: ['ml dsa', 'mldsa'],
  sphincs: ['slh dsa', 'slhdsa'],
  chacha: ['chacha20'],
  epoch: ['unix timestamp'],
  unixtime: ['unix timestamp'],
  ioc: ['extract', 'defang'],
  iocs: ['extract', 'defang'],
  railfence: ['rail fence', 'railfence'],
  zigzag: ['rail fence', 'railfence'],
  lowercase: ['lower case', 'lowercase'],
  uppercase: ['upper case', 'uppercase'],
  pretty: ['beautify'],
  prettify: ['beautify'],
  beautifier: ['beautify'],
  dedupe: ['unique', 'uniq'],
  dedup: ['unique', 'uniq'],
  deduplicate: ['unique', 'uniq'],
  distinct: ['unique', 'uniq'],
  gunzip: ['gzip decompress'],
  ungzip: ['gzip decompress'],
  barcode: ['qr'],
  kodqr: ['qr'],
  sortuj: ['sort'],
  unikalne: ['unique'],
  odwrotnie: ['reverse'],
  // Product names people search by: aliases only, never displayed.
  cyberchef: ['magic', 'detect'],
  cyber: ['magic', 'detect'],
  chef: ['magic', 'detect'],
  // Whole-phrase aliases (keyed by the compact query).
  indexofcoincidence: ['frequency_analysis', 'detect_cipher_type'],
  coincidence: ['frequency analysis', 'detect cipher type'],
  certificate: ['x509'],
  certyfikat: ['x509'],
  cert: ['x509'],
  p12: ['pkcs12'],
  pfx: ['pkcs12'],
  pkcs8: ['private_key_inspect', 'pkcs8'],
  gcm: ['aes_encrypt', 'aes_decrypt', 'gcm'],
  aesgcm: ['aes_encrypt', 'aes_decrypt'],
  utf16: ['utf16_decode'],
  chrometime: ['util_timestamp_convert', 'util_timestamp_identify'],
  sha256file: ['sha256'],
  hashfile: ['sha256', 'md5', 'sha1'],
  verifypassword: ['verify_password_hash'],
  verifysignature: ['verify_signature'],
  splitbytes: ['bytes_slice'],
  substringbytes: ['bytes_slice'],
  cutbytes: ['bytes_slice'],
  kluczpubliczny: ['extract_public_key', 'ssh_key_inspect'],
  znacznikczasu: ['util_timestamp_convert', 'util_timestamp_identify', 'from_unix_timestamp'],
};

// Extra search words per operation id (never displayed): terms people type
// that are not in the name, in English and Polish (ASCII, see normaliseText).
export const OP_KEYWORDS = {
  aes_encrypt: ['gcm', 'aes gcm', 'cbc', 'ctr'],
  aes_decrypt: ['gcm', 'aes gcm', 'cbc', 'ctr'],
  pkcs12_inspect: ['p12', 'pfx', 'pkcs12'],
  pkcs12_extract_key: ['p12', 'pfx', 'pkcs12'],
  pkcs12_extract_certs: ['p12', 'pfx', 'pkcs12'],
  private_key_inspect: ['pkcs8', 'pkcs1', 'sec1', 'private key'],
  util_timestamp_convert: ['chrome', 'webkit', 'filetime', 'cocoa', 'epoch', 'znacznik czasu'],
  util_timestamp_identify: ['chrome', 'webkit', 'filetime', 'cocoa', 'epoch', 'znacznik czasu'],
  sha256: ['file', 'checksum'],
  verify_password_hash: ['password', 'haslo', 'check', 'bcrypt', 'argon2'],
  verify_signature: ['file', 'podpis'],
  extract_public_key: ['klucz publiczny'],
  bytes_slice: ['slice', 'cut', 'substring', 'substr', 'split', 'take', 'drop', 'head', 'tail', 'range'],
  bytes_concat: ['concat', 'concatenate', 'append', 'prepend', 'join', 'merge'],
};

// Edit distance with an early exit once the distance exceeds `max`.
export function editDistance(a, b, max = 2) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  let prevPrev = null;
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      // Transposition (Damerau): "sah256" -> "sha256" is one edit.
      if (prevPrev && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prevPrev[j - 2] + 1);
      cur.push(v);
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prevPrev = prev;
    prev = cur;
  }
  return prev[b.length];
}

const allowedTypos = (len) => (len >= 7 ? 2 : len >= 4 ? 1 : 0);

// Precompute searchable fields once per operation list.
export function buildSearchIndex(operations) {
  return (operations || []).map((op, order) => {
    const nameN = normaliseText(op.name);
    const idN = normaliseText(op.id);
    const group = groupForCategory(op.category);
    const nameTokens = tokenize(op.name);
    const idTokens = tokenize(op.id);
    // Category id + top-level group label only: sub-group labels such as
    // "Base64, hex and URL" would make every op in them match "base64".
    const catTokens = [...new Set([...tokenize(op.category), ...(group ? tokenize(group.label) : [])])];
    const aliasTokens = [...(op.aliases || []), ...(OP_KEYWORDS[op.id] || [])].flatMap((a) => tokenize(a));
    return {
      op, order, nameN, idN,
      nameC: nameN.replace(/ /g, ''), idC: idN.replace(/ /g, ''),
      primary: [...new Set([...nameTokens, ...idTokens, ...aliasTokens])],
      secondary: catTokens,
    };
  });
}

// Canonical member of each family gets a small boost so it leads its family
// (AES Encrypt before AES-CMAC, SHA-256 before other hashes ...). The boost
// is far smaller than the gap between match tiers.
export const POPULAR_OPS = new Set([
  'aes_encrypt', 'aes_decrypt', 'sha256', 'md5', 'sha1', 'sha512',
  'base64_encode', 'base64_decode', 'hex_encode', 'hex_decode', 'url_encode', 'url_decode',
  'gzip_compress', 'gzip_decompress', 'zlib_inflate', 'json_beautify', 'xml_beautify',
  'rot13', 'caesar', 'xor', 'vigenere_encode', 'vigenere_decode', 'atbash',
  'rsa_encrypt', 'rsa_decrypt', 'rsa_generate', 'ed25519_sign', 'chacha20_poly1305_encrypt',
  'jwt_decode', 'html_entities_decode', 'crc32', 'hmac_sha256', 'pbkdf2_derive',
  'unique_lines', 'sort_lines', 'to_lower', 'to_upper', 'reverse_string',
  'qr_parse', 'qr_generate', 'defang_url', 'strings_extract', 'entropy', 'detect_input',
  'morse_encode', 'morse_decode', 'unzip_list', 'frequency_analysis',
]);
const POPULAR_BOOST = 12;

// "from X" -> "X decode", "to X" -> "X encode" (CyberChef-style names).
export function directionalVariants(qN) {
  const out = [];
  let m = /^from (.+)$/.exec(qN);
  if (m) out.push(`${m[1]} decode`);
  m = /^to (.+)$/.exec(qN);
  if (m) out.push(`${m[1]} encode`);
  return out;
}

// Best match level of one query token against a token list:
// Best match level of one query token against a token list:
// 4 exact, 3 prefix, 2 substring (3+ chars), 1 typo, 0 none.
function tokenLevel(q, tokens) {
  let best = 0;
  const typos = allowedTypos(q.length);
  for (const t of tokens) {
    if (t === q) return 4;
    if (t.startsWith(q)) best = Math.max(best, 3);
    else if (q.length >= 3 && t.includes(q)) best = Math.max(best, 2);
    else if (typos && best < 1 && Math.abs(t.length - q.length) <= typos && editDistance(q, t, typos) <= typos) best = 1;
  }
  return best;
}

// Score for one alternative phrase (all its tokens must match somewhere).
// Alias expansions must match a whole word ("klucz" -> key, not keyboard).
// Sets `flags.typo` when a token only matched through typo tolerance.
function phraseScore(qTokens, entry, { exactOnly = false, flags = null } = {}) {
  let total = 0;
  for (const q of qTokens) {
    let p = tokenLevel(q, entry.primary);
    let s = p >= 3 ? 0 : tokenLevel(q, entry.secondary);
    if (exactOnly) { p = p === 4 ? 4 : 0; s = s === 4 ? 4 : 0; }
    if (!p && !s) return 0;
    if (flags && (p === 1 || (!p && s === 1))) flags.typo = true;
    total += p ? p * 10 : s * 4;
  }
  return total / qTokens.length;
}

// Score one normalised query against one entry: { score, typo }.
function scoreQuery(qN, entry) {
  const qC = qN.replace(/ /g, '');
  const words = qN.split(' ');
  const aliasWhole = SEARCH_ALIASES[qC] ? SEARCH_ALIASES[qC].map(compact) : [];
  if (entry.nameC === qC || entry.idC === qC || aliasWhole.includes(entry.idC) || aliasWhole.includes(entry.nameC)) return { score: 1000, typo: false };
  // Aliases count as exact only: "skrot" -> hash must not prefix-match "Hash Length-Extension".
  if (entry.nameC.startsWith(qC) || entry.idC.startsWith(qC)) return { score: 800, typo: false };
  // Every query word (or one of its aliases) must match.
  let sum = 0;
  let typo = false;
  for (const w of words) {
    let best = 0; let bestTypo = false;
    const alts = [{ q: w, exact: false }, ...(SEARCH_ALIASES[w] || []).map((a) => ({ q: normaliseText(a), exact: true }))];
    for (const alt of alts) {
      const flags = { typo: false };
      const sc = phraseScore(alt.q.split(' ').filter(Boolean), entry, { exactOnly: alt.exact, flags });
      if (sc > best || (sc === best && sc > 0 && bestTypo && !flags.typo)) { best = sc; bestTypo = flags.typo; }
    }
    if (!best) return { score: 0, typo: false };
    sum += best;
    if (bestTypo) typo = true;
  }
  return { score: (sum / words.length) * 10, typo }; // 40..400
}

// Search. Returns ranked operations (deduplicated by id). Tiers:
//   exact name/id  >  name/id prefix  >  every word matches  >  typo match.
// "from X" / "to X" also try "X decode" / "X encode". Typo-only matches are
// dropped when anything matched properly. The canonical op of a family gets
// a small boost within its tier.
export function searchOperations(index, query, { limit = 0 } = {}) {
  let qN = normaliseText(query);
  if (!qN) return [];
  // "cyberchef magic" -> "magic": product-name words only narrow nothing.
  const PRODUCT_WORDS = new Set(['cyberchef', 'cyber', 'chef']);
  const meaningful = qN.split(' ').filter((w) => !PRODUCT_WORDS.has(w));
  if (meaningful.length && meaningful.length < qN.split(' ').length) qN = meaningful.join(' ');
  const variants = [{ q: qN, bonus: 0 }, ...directionalVariants(qN).map((q) => ({ q, bonus: 5 }))];
  const scored = [];
  const seen = new Set();
  for (const entry of index) {
    if (seen.has(entry.op.id)) continue;
    let best = { score: 0, typo: false };
    for (const v of variants) {
      const r = scoreQuery(v.q, entry);
      if (r.score && r.score + v.bonus > best.score) best = { score: r.score + v.bonus, typo: r.typo };
    }
    if (!best.score) continue;
    seen.add(entry.op.id);
    const boost = POPULAR_OPS.has(entry.op.id) ? POPULAR_BOOST + (entry.op.id === 'sha256' ? 3 : 0) : 0;
    // Tie-breakers: shorter names first, then catalogue order.
    scored.push({ entry, typo: best.typo, score: best.score + boost - Math.min(entry.nameN.length, 60) / 100 });
  }
  const strong = scored.some((x) => !x.typo);
  const kept = strong ? scored.filter((x) => !x.typo) : scored;
  kept.sort((a, b) => b.score - a.score || a.entry.order - b.entry.order);
  const ops = kept.map((x) => x.entry.op);
  return limit ? ops.slice(0, limit) : ops;
}
