// Encoding / container layer head: proposes decode steps, ACTUALLY applies
// them, and keeps a chain only when the final result is more structured than
// the input (natural text, JSON / XML, a known file signature). Bounded depth,
// node count and time. Decoding reuses the repo's byte helpers
// (binary/binUtils.js) and the capped inflate of the structured viewer
// (viewers/common.js); every step names the catalogue operation that performs it.
import { base64ToBytes, hexToBytes } from '../../binary/binUtils.js';
import { inflateLimited, utf8Strict } from '../../viewers/common.js';
import { textFit } from './textFit.js';

export const MAX_DEPTH = 5;

/** Catalogue steps that reproduce a chain (a UTF-16LE text result adds a code-page decode step). */
export const UTF16_STEP = { id: 'util_decode_codepage', params: { utilEncoding: 'utf-16le', utilEncInput: 'latin1' } };
export function chainOps(chain) {
  return chain.flatMap(s => (s.wide ? [s.op, UTF16_STEP] : [s.op]));
}
const MAX_NODES = 160;
const DEFAULT_BUDGET_MS = 150;
const MAX_BYTES = 8 * 1024 * 1024;

const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
const TE = new TextEncoder();

// UTF-16LE text as Windows tools write it (PowerShell -EncodedCommand, .reg exports, "Unicode"
// files): even length, the high byte of most units is zero and the low bytes are printable.
function utf16leText(bytes) {
  let start = 0;
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) start = 2;
  const n = bytes.length - start;
  if (n < 8 || n % 2) return null;
  const units = Math.min(n / 2, 32768);
  let ascii = 0;
  for (let i = 0; i < units; i++) {
    const lo = bytes[start + 2 * i], hi = bytes[start + 2 * i + 1];
    if (hi === 0) { if ((lo < 0x20 && lo !== 9 && lo !== 10 && lo !== 13) || lo === 0x7f) return null; ascii++; }
    else if (hi >= 0xd8 && hi <= 0xdf) return null;
  }
  if (ascii / units < 0.85) return null;
  try { return new TextDecoder('utf-16le', { fatal: true }).decode(bytes.subarray(start)); } catch { return null; }
}
function cleanText(bytes) {
  if (!bytes.length) return '';
  const wide = utf16leText(bytes);
  if (wide != null) return wide;
  for (let i = 0, n = Math.min(bytes.length, 65536); i < n; i++) {
    const b = bytes[i];
    if ((b < 0x20 && b !== 9 && b !== 10 && b !== 13) || b === 0x7f) return null;
  }
  return utf8Strict(bytes);
}
export function makeValue(input) {
  if (input instanceof Uint8Array) return { bytes: input, text: cleanText(input) };
  const s = String(input == null ? '' : input);
  return { bytes: TE.encode(s), text: s };
}

export function entropy(bytes) {
  const n = Math.min(bytes.length, 1 << 20); if (!n) return 0;
  const c = new Float64Array(256); for (let i = 0; i < n; i++) c[bytes[i]]++;
  let h = 0; for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
  return h;
}

// Small signature table, used only to score "more structured".
const MAGIC = [
  [[0x89, 0x50, 0x4e, 0x47], 'PNG image'], [[0xff, 0xd8, 0xff], 'JPEG image'], [[0x47, 0x49, 0x46, 0x38], 'GIF image'],
  [[0x25, 0x50, 0x44, 0x46], 'PDF document'], [[0x50, 0x4b, 0x03, 0x04], 'ZIP archive'], [[0x1f, 0x8b], 'gzip stream'],
  [[0x28, 0xb5, 0x2f, 0xfd], 'Zstandard frame'], [[0x42, 0x5a, 0x68], 'bzip2 stream'], [[0x37, 0x7a, 0xbc, 0xaf], '7z archive'],
  [[0xfd, 0x37, 0x7a, 0x58, 0x5a], 'xz stream'], [[0x7f, 0x45, 0x4c, 0x46], 'ELF executable'], [[0x4d, 0x5a], 'Windows executable (MZ)'],
  [[0x00, 0x61, 0x73, 0x6d], 'WebAssembly module'], [[0x53, 0x51, 0x4c, 0x69, 0x74, 0x65], 'SQLite database'],
  [[0x4f, 0x67, 0x67, 0x53], 'Ogg media'], [[0x52, 0x49, 0x46, 0x46], 'RIFF media'], [[0x49, 0x44, 0x33], 'MP3 audio (ID3)'],
  [[0xca, 0xfe, 0xba, 0xbe], 'Java class / Mach-O fat'], [[0x53, 0x61, 0x6c, 0x74, 0x65, 0x64, 0x5f, 0x5f], 'OpenSSL salted data'],
  [[0x30, 0x82], 'DER structure'],
];
const WRAPPED = new Set(['gzip stream', 'Zstandard frame', 'bzip2 stream', 'xz stream']);
export function magicOf(b) {
  for (const [sig, name] of MAGIC) { if (b.length >= sig.length + 4 && sig.every((v, i) => b[i] === v)) return name; }
  return null;
}

/** Structure score in [0, 1] plus a short kind. */
export function structureScore(v) {
  const { bytes, text } = v;
  if (text != null && text.length) {
    const t = text.trim();
    if (/^[[{]/.test(t)) { try { JSON.parse(t); return { score: 0.95, kind: 'JSON' }; } catch { /* not JSON */ } }
    if (/^<(\?xml|!DOCTYPE|[a-zA-Z][\w:-]*)[\s\S]*>$/.test(t) && /<\/[a-zA-Z][\w:-]*>|\/>/.test(t)) return { score: 0.9, kind: 'XML / HTML' };
    if (/^-----BEGIN [A-Z0-9 ]+-----/.test(t)) return { score: 0.92, kind: 'PEM block' };
    const ws = (t.match(/\s/g) || []).length / t.length;
    const fit = textFit(t);
    if (fit.letters >= 8 && ws > 0.06 && ws < 0.4) {
      const nat = Math.max(0, Math.min(1, (fit.score - 0.2) / 0.8));
      if (nat > 0.15) return { score: 0.5 + 0.42 * nat, kind: 'text (' + fit.lang + ')' };
    }
    // PowerShell: cmdlets (Verb-Noun), the usual download / execute idioms, $variables
    if (/\b(IEX|Invoke-[A-Za-z]+|New-Object|Start-Process|Add-Type|Get-[A-Z][A-Za-z]+|Set-[A-Z][A-Za-z]+|Out-[A-Z][A-Za-z]+|DownloadString|DownloadFile|FromBase64String)\b/.test(t) || (/\$[A-Za-z_]\w*\s*=/.test(t) && /\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b/.test(t))) return { score: 0.9, kind: 'PowerShell script' };
    if (ws > 0.02 && /[;{}()=]/.test(t) && /\b(function|var|let|const|return|import|def|class|if|for|while|echo|print)\b/.test(t)) return { score: 0.85, kind: 'code' };
    // credentials (what HTTP Basic / proxy auth values decode to)
    if (/^[\w.@\\-]{1,64}:[^\s:]{1,128}$/.test(t) && /[A-Za-z]/.test(t)) return { score: 0.8, kind: 'user:password pair' };
    // code built around execution calls (PHP / Python / Java one-liners have no spaces and no keywords)
    if (/\b(?:system|exec|shell_exec|passthru|eval|assert|popen|proc_open|os\.system|subprocess\.\w+|Runtime\.getRuntime)\s*\(/.test(t) && /[;)]\s*$|\);/.test(t)) return { score: 0.85, kind: 'code' };
    // shell / Windows command lines (what -enc, base64 -d and FromBase64String usually unwrap to)
    if (/^#!\s*\/\S*(?:sh|bash|python[23]?|perl)\b/.test(t)) return { score: 0.9, kind: 'shell script' };
    if (/^\s*(?:sudo\s+)?(?:curl|wget|bash|sh|nc|ncat|python[23]?|perl|php|chmod|cmd(?:\.exe)?|certutil|bitsadmin|mshta|rundll32|regsvr32|powershell|pwsh|schtasks|wmic|echo|cd|export|nohup|rm|mkdir|cat)\s+\S/i.test(t) && /\s-{1,2}\w|\s\/[a-z]\b|[|;&>]|https?:\/\//i.test(t)) return { score: 0.7, kind: 'command line' };
    if (ws > 0.06 && fit.letters >= 4) return { score: 0.45, kind: 'text' };
    if (t.length <= 6 && /^[\x20-\x7e]+$/.test(t)) return { score: 0.45, kind: 'short text' };
    return { score: 0.3, kind: 'encoded-looking text' };
  }
  const m = magicOf(bytes);
  // compressed streams are structured but still wrapped: a successful
  // decompression below them should win
  if (m) return { score: WRAPPED.has(m) ? 0.62 : 0.9, kind: m };
  return { score: 0.25 * (1 - entropy(bytes) / 8), kind: 'binary' };
}

// ---------------------------------------------------------------------------
// Decoders. test(value) is cheap; decode(value) returns a value or null.
// ---------------------------------------------------------------------------
const compactText = (v) => (v.text == null ? null : v.text.replace(/\s+/g, ''));
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(s) {
  const t = s.replace(/=+$/, ''); let bits = 0, val = 0; const out = [];
  for (const ch of t) { const i = B32.indexOf(ch); if (i < 0) return null; val = (val << 5) | i; bits += 5; if (bits >= 8) { bits -= 8; out.push((val >>> bits) & 0xff); } }
  return Uint8Array.from(out);
}
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Decode(s) {
  let n = 0n; for (const ch of s) { const i = B58.indexOf(ch); if (i < 0) return null; n = n * 58n + BigInt(i); }
  const out = []; while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  for (const ch of s) { if (ch === '1') out.unshift(0); else break; }
  return Uint8Array.from(out);
}
function ascii85Decode(s) {
  const t = s.replace(/^<~/, '').replace(/~>$/, '').replace(/\s+/g, ''); const out = []; let g = [];
  for (const ch of t) {
    if (ch === 'z' && !g.length) { out.push(0, 0, 0, 0); continue; }
    const c = ch.charCodeAt(0) - 33; if (c < 0 || c > 84) return null; g.push(c);
    if (g.length === 5) { let n = 0; for (const x of g) n = n * 85 + x; if (n > 0xffffffff) return null; out.push(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255); g = []; }
  }
  if (g.length) { const k = g.length; while (g.length < 5) g.push(84); let n = 0; for (const x of g) n = n * 85 + x; const b = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]; out.push(...b.slice(0, k - 1)); }
  return Uint8Array.from(out);
}
const MORSE = { '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9', '.-.-.-': '.', '--..--': ',', '..--..': '?', '-.-.--': '!' };
// wide: the text came from UTF-16LE bytes (a recipe needs a UTF-16 LE Decode step after this one)
const fromBytes = (b) => { const text = cleanText(b); return text != null && utf16leText(b) != null ? { bytes: b, text, wide: true } : { bytes: b, text }; };
const fromText = (s) => ({ bytes: TE.encode(s), text: s });

// powershell / pwsh ... -e | -ec | -enc | -encodedcommand <Base64 of UTF-16LE text>
const PS_ENC = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+["']?([A-Za-z0-9+/]{8,}={0,2})/i;

export const DECODERS = [
  { op: 'powershell_encodedcommand_decode', label: 'PowerShell EncodedCommand', test: (v) => !!v.text && PS_ENC.test(v.text),
    decode: (v) => { try { const b = base64ToBytes(PS_ENC.exec(v.text)[1]); const t = utf16leText(b); return t == null ? null : { bytes: TE.encode(t), text: t }; } catch { return null; } } },
  { op: 'base64_decode', label: 'Base64', test: (v) => { const c = compactText(v); return c && c.length >= 8 && c.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(c) && !/^[0-9a-fA-F]+$/.test(c); },
    decode: (v) => { try { return fromBytes(base64ToBytes(compactText(v))); } catch { return null; } } },
  { op: 'base64_url_decode', label: 'Base64URL', test: (v) => { const c = compactText(v); return c && c.length >= 8 && c.length % 4 !== 1 && /^[A-Za-z0-9_-]+={0,2}$/.test(c) && (/[-_]/.test(c) || c.length % 4 !== 0) && !/^[0-9a-fA-F]+$/.test(c); },
    decode: (v) => { try { let c = compactText(v).replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/'); while (c.length % 4) c += '='; return fromBytes(base64ToBytes(c)); } catch { return null; } } },
  { op: 'hex_decode', label: 'Hex', test: (v) => { if (v.text == null) return false; const c = v.text.trim().replace(/^0x/i, '').replace(/(\\x|0x)/gi, '').replace(/[\s:,]/g, ''); return c.length >= 4 && c.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(c); },
    decode: (v) => fromBytes(hexToBytes(v.text.trim().replace(/(\\x|0x)/gi, '').replace(/[\s:,]/g, ''))) },
  { op: 'base32_decode', label: 'Base32', test: (v) => { const c = compactText(v); return c && c.length >= 8 && /^[A-Z2-7]+=*$/.test(c) && (c.length % 8 === 0 || !/=/.test(c)) && (c.length >= 16 || /[2-7]/.test(c)); },
    decode: (v) => { const b = base32Decode(compactText(v)); return b ? fromBytes(b) : null; } },
  { op: 'base58_decode', label: 'Base58', test: (v) => { const c = v.text && v.text.trim(); return c && c.length >= 6 && c.length <= 2000 && /^[1-9A-HJ-NP-Za-km-z]+$/.test(c) && /[a-z]/.test(c) && /[A-Z]/.test(c) && /[1-9]/.test(c); },
    decode: (v) => { const b = base58Decode(v.text.trim()); return b ? fromBytes(b) : null; } },
  { op: 'ascii85_decode', label: 'Ascii85', test: (v) => !!v.text && /^<~[\s\S]+~>$/.test(v.text.trim()),
    decode: (v) => { const b = ascii85Decode(v.text.trim()); return b ? fromBytes(b) : null; } },
  { op: 'binary_decode', label: 'Binary (base 2)', test: (v) => { const c = compactText(v); return c && c.length >= 16 && c.length % 8 === 0 && /^[01]+$/.test(c); },
    decode: (v) => { const c = compactText(v); const out = new Uint8Array(c.length / 8); for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 8, 8), 2); return fromBytes(out); } },
  { op: 'octal_decode', label: 'Octal', test: (v) => !!v.text && /^[0-7]{2,3}(?:[\s,]+[0-7]{2,3}){3,}$/.test(v.text.trim()),
    decode: (v) => { const n = v.text.trim().split(/[\s,]+/).map(x => parseInt(x, 8)); return n.every(x => x < 256) ? fromBytes(Uint8Array.from(n)) : null; } },
  { op: 'decimal_decode', label: 'Decimal bytes', test: (v) => !!v.text && /^\d{1,3}(?:[\s,]+\d{1,3}){3,}$/.test(v.text.trim()),
    decode: (v) => { const n = v.text.trim().split(/[\s,]+/).map(Number); return n.every(x => x < 256) && n.some(x => x > 26) ? fromBytes(Uint8Array.from(n)) : null; } },
  { op: 'a1z26_decode', label: 'A1Z26', test: (v) => !!v.text && /^\d{1,2}(?:[\s,.-]+\d{1,2}){3,}$/.test(v.text.trim()),
    decode: (v) => { const words = v.text.trim().split(/\s{2,}|\s*\/\s*/); let ok = true; const s = words.map(w => w.split(/[\s,.-]+/).map(x => { const n = Number(x); if (n < 1 || n > 26) ok = false; return String.fromCharCode(64 + n); }).join('')).join(' '); return ok ? fromText(s) : null; } },
  { op: 'url_decode', label: 'URL encoding', escape: true, test: (v) => !!v.text && /%[0-9A-Fa-f]{2}/.test(v.text),
    decode: (v) => { try { return fromText(decodeURIComponent(v.text.replace(/\+/g, ' '))); } catch { return null; } } },
  { op: 'html_entities_decode', label: 'HTML entities', escape: true, test: (v) => !!v.text && /&(#\d{1,7}|#x[0-9a-f]{1,6}|[a-z]{2,8});/i.test(v.text),
    decode: (v) => fromText(v.text.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d))).replace(/&(lt|gt|amp|quot|apos|nbsp);/g, (_, n) => ({ lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' })[n])) },
  { op: 'unescape_string', label: 'Backslash escapes', escape: true, test: (v) => !!v.text && /\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})/.test(v.text),
    decode: (v) => { const s = v.text.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))); return fromText(s); } },
  { op: 'quoted_printable_decode', label: 'Quoted-printable', test: (v) => !!v.text && (v.text.match(/=[0-9A-F]{2}/g) || []).length >= 2 && !/%[0-9A-F]{2}/.test(v.text),
    decode: (v) => { const t = v.text.replace(/=\r?\n/g, ''); const out = []; for (let i = 0; i < t.length; i++) { if (t[i] === '=' && /^[0-9A-F]{2}$/.test(t.substr(i + 1, 2))) { out.push(parseInt(t.substr(i + 1, 2), 16)); i += 2; } else { const b = TE.encode(t[i]); out.push(...b); } } return fromBytes(Uint8Array.from(out)); } },
  { op: 'morse_decode', label: 'Morse code', test: (v) => !!v.text && /^[.\-\s/|]+$/.test(v.text.trim()) && /\./.test(v.text) && /-/.test(v.text) && v.text.trim().length >= 5,
    decode: (v) => { let bad = 0; const s = v.text.trim().split(/\s*[/|]\s*|\s{2,}/).map(w => w.split(/\s+/).map(c => { const r = MORSE[c]; if (!r) bad++; return r || '?'; }).join('')).join(' '); return bad === 0 ? fromText(s) : null; } },
  // byte containers
  { op: 'gzip_decompress', label: 'gzip', bytes: true, test: (v) => v.bytes.length >= 18 && v.bytes[0] === 0x1f && v.bytes[1] === 0x8b,
    decode: (v) => { const r = inflateLimited(v.bytes, 'gzip'); return r.error || !r.bytes.length ? null : fromBytes(r.bytes); } },
  { op: 'deflate_decompress', label: 'zlib', bytes: true, test: (v) => v.bytes.length >= 6 && (v.bytes[0] & 0x0f) === 8 && (((v.bytes[0] << 8) | v.bytes[1]) % 31) === 0 && v.text == null,
    decode: (v) => { const r = inflateLimited(v.bytes, 'zlib'); return r.error || !r.bytes.length ? null : fromBytes(r.bytes); } },
  { op: 'zstd_decompress', label: 'Zstandard', bytes: true, test: (v) => v.bytes.length >= 8 && v.bytes[0] === 0x28 && v.bytes[1] === 0xb5 && v.bytes[2] === 0x2f && v.bytes[3] === 0xfd,
    decode: async (v) => { try { const { decompress } = await import('fzstd'); return fromBytes(decompress(v.bytes)); } catch { return null; } } },
];

/**
 * Recursively identify encoding layers.
 * Returns { chain: [{ op, label, kind, preview }], final: { kind, score, preview }, accepted, start }.
 */
export async function identifyLayers(input, opts = {}) {
  const budgetMs = opts.budgetMs || DEFAULT_BUDGET_MS;
  const maxDepth = Math.min(opts.maxDepth || MAX_DEPTH, MAX_DEPTH);
  const t0 = now();
  const root = makeValue(input);
  const start = structureScore(root);
  let nodes = 0, best = null, timedOut = false;
  const seen = new Set();
  const key = (v) => v.bytes.length + ':' + Array.from(v.bytes.subarray(0, 32)).join(',') + ':' + Array.from(v.bytes.subarray(Math.max(0, v.bytes.length - 16))).join(',');
  async function walk(v, path, depth) {
    if (depth >= maxDepth) return;
    for (const d of DECODERS) {
      if (now() - t0 > budgetMs || nodes >= MAX_NODES) { timedOut = true; return; }
      if (d.bytes && v.bytes.length > MAX_BYTES) continue;
      let ok = false; try { ok = d.test(v); } catch { ok = false; }
      if (!ok) continue;
      nodes++;
      let child = null; try { child = await d.decode(v); } catch { child = null; }
      if (!child || !child.bytes.length) continue;
      const k = key(child); if (seen.has(k)) continue; seen.add(k);
      let sc = structureScore(child);
      // escape sequences that make up most of the input and unescape to clean printable text:
      // a gain even when the result is a single word ("\u0070\u006f..." -> "powershell")
      if (d.escape && sc.score < 0.6 && child.text != null && /^[\x20-\x7e\t\r\n]+$/.test(child.text) && v.text && child.text.length <= v.text.length * 0.6) sc = { score: 0.6, kind: 'text' };
      const step = { op: d.op, label: d.label, kind: sc.kind, weak: !!d.weak, preview: previewOf(child), ...(child.wide && d.op !== 'powershell_encodedcommand_decode' ? { wide: true } : {}) };
      const p2 = [...path, step];
      // weak decoders (raw DEFLATE) only count when they end in clearly structured data
      const minGain = p2.some(s => s.weak) ? 0.4 : 0.12;
      const value = sc.score - 0.015 * p2.length;
      if (sc.score >= start.score + minGain && (!best || value > best.value)) best = { value, score: sc.score, kind: sc.kind, path: p2, child };
      await walk(child, p2, depth + 1);
    }
  }
  await walk(root, [], 0);
  const ms = now() - t0;
  if (!best) return { accepted: false, chain: [], start, nodes, ms, timedOut };
  return { accepted: true, chain: best.path, final: { kind: best.kind, score: +best.score.toFixed(3), preview: previewOf(best.child), value: best.child }, start, nodes, ms, timedOut };
}

function previewOf(v, max = 80) {
  if (v.text != null) return v.text.slice(0, max).replace(/\s+/g, ' ');
  return Array.from(v.bytes.subarray(0, 24), b => b.toString(16).padStart(2, '0')).join(' ') + (v.bytes.length > 24 ? ' ...' : '');
}
