// Recipe data path: typed pipeline values, the per-operation input adapter, the
// result normaliser, readable errors and the cancellable step engine.
//
// Pure ES module with no DOM and no import of index.js, so it loads in plain
// Node (tests/pipeline.test.mjs). index.js wires it to the operation catalogue.
//
// Pipeline values
// ---------------
// A value flowing between steps is either a JS string (text) or a bytes value
//   { kind: 'bytes', bytes: Uint8Array, mime?: string, name?: string }
// Uploaded binary files enter as bytes; operations that produce binary (Hex
// Decode of non-UTF-8 data, Gzip Decompress of a binary file, bitwise ops that
// return a byte array) leave as bytes. Each operation is classified by what it
// consumes and receives the bytes in the representation it already understands
// (see classifyOperation). Strings are never converted, so text recipes behave
// exactly as before.

import { sha224, sha256 as sha256Hash, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import {
  sha3_224, sha3_256, sha3_384, sha3_512,
  keccak_224, keccak_256, keccak_384, keccak_512,
  shake128, shake256,
} from '@noble/hashes/sha3.js';
import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { gunzipSync, unzlibSync, gzipSync } from 'fflate';
import { decompress as zstdDecompressBytes } from 'fzstd';
import { ERROR_TEXT_OPS } from './errorTextOps.js';
import { guardStream, guardZip } from './decompressGuard.js';
import { INPUT_FORMS } from './inputForms.js';
import { withStepNotes } from './stepNotes.js';
import { paramDef } from '../paramSchema.js';
import { CHUNKED_HASH, LARGE_INPUT } from './chunkedHash.js';
import { trimEndEqualsPadding, trimEndSet } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
const HEX_CODES = new Uint8Array(512);
for (let i = 0; i < 256; i++) { HEX_CODES[i * 2] = HEX[i].charCodeAt(0); HEX_CODES[i * 2 + 1] = HEX[i].charCodeAt(1); }

// ASCII code units -> string, in slices (no per-character concatenation: a
// rope of millions of tiny strings costs far more memory than the result).
function asciiToString(codes) {
  if (codes.length <= 0x8000) return String.fromCharCode.apply(null, codes);
  const parts = [];
  for (let i = 0; i < codes.length; i += 0x8000) parts.push(String.fromCharCode.apply(null, codes.subarray(i, i + 0x8000)));
  return parts.join('');
}

const CHUNK = 1 << 20;

export function bytesToHex(bytes) {
  if (bytes.length <= 64) { let s = ''; for (let i = 0; i < bytes.length; i++) s += HEX[bytes[i]]; return s; }
  const parts = [];
  for (let off = 0; off < bytes.length; off += CHUNK) {
    const end = Math.min(bytes.length, off + CHUNK);
    const codes = new Uint8Array((end - off) * 2);
    for (let i = off, o = 0; i < end; i++, o += 2) { const k = bytes[i] * 2; codes[o] = HEX_CODES[k]; codes[o + 1] = HEX_CODES[k + 1]; }
    parts.push(asciiToString(codes));
  }
  return parts.length === 1 ? parts[0] : parts.join('');
}

const HEX_VAL = new Int8Array(128).fill(-1);
for (let i = 0; i < 16; i++) { HEX_VAL['0123456789abcdef'.charCodeAt(i)] = i; HEX_VAL['0123456789ABCDEF'.charCodeAt(i)] = i; }

export function hexToBytes(hex) {
  const str = String(hex);
  const out = new Uint8Array(str.length >> 1);
  let o = 0, hi = -1;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    const v = c < 128 ? HEX_VAL[c] : -1;
    if (v < 0) continue;
    if (hi < 0) hi = v; else { out[o++] = (hi << 4) | v; hi = -1; }
  }
  return o === out.length ? out : out.slice(0, o);
}

export function bytesToLatin1(bytes) {
  if (bytes.length <= 0x8000) return String.fromCharCode.apply(null, bytes);
  const parts = [];
  for (let i = 0; i < bytes.length; i += 0x8000) parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
  return parts.join('');
}

export function latin1ToBytes(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_CODES = Uint8Array.from(B64, (c) => c.charCodeAt(0));

function base64Slice(bytes) {
  const n3 = Math.floor(bytes.length / 3) * 3;
  const codes = new Uint8Array(Math.ceil(bytes.length / 3) * 4);
  let o = 0, i = 0;
  for (; i < n3; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    codes[o++] = B64_CODES[n >> 18]; codes[o++] = B64_CODES[(n >> 12) & 63]; codes[o++] = B64_CODES[(n >> 6) & 63]; codes[o++] = B64_CODES[n & 63];
  }
  if (i < bytes.length) {
    const n = (bytes[i] << 16) | ((i + 1 < bytes.length ? bytes[i + 1] : 0) << 8);
    codes[o++] = B64_CODES[n >> 18]; codes[o++] = B64_CODES[(n >> 12) & 63];
    codes[o++] = i + 1 < bytes.length ? B64_CODES[(n >> 6) & 63] : 61; codes[o++] = 61;
  }
  return asciiToString(codes);
}

export function bytesToBase64(bytes) {
  const step = 3 * CHUNK; // multiple of 3: slices concatenate to the whole
  if (bytes.length <= step) return base64Slice(bytes);
  const parts = [];
  for (let off = 0; off < bytes.length; off += step) parts.push(base64Slice(bytes.subarray(off, off + step)));
  return parts.join('');
}

/** Map every byte to a string and join with `sep`, slice by slice (no giant arrays). */
export function joinBytes(bytes, fn, sep) {
  const parts = [];
  const step = 1 << 16;
  for (let off = 0; off < bytes.length; off += step) {
    const sub = bytes.subarray(off, off + step);
    const a = new Array(sub.length);
    for (let i = 0; i < sub.length; i++) a[i] = fn(sub[i]);
    parts.push(a.join(sep));
  }
  return parts.join(sep);
}

export function base64ToBytes(b64) {
  const clean = trimEndSet(String(b64).replace(/[\s]/g, '').replace(/-/g, '+').replace(/_/g, '/'), '=');
  if (/[^A-Za-z0-9+/]/.test(clean)) throw new Error('not valid Base64');
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let buf = 0, bits = 0, o = 0;
  for (let i = 0; i < clean.length; i++) {
    buf = (buf << 6) | B64.indexOf(clean[i]);
    bits += 6;
    if (bits >= 8) { bits -= 8; out[o++] = (buf >> bits) & 0xff; }
  }
  return out.subarray(0, o);
}

// ignoreBOM keeps a leading U+FEFF so text derived from bytes re-encodes exactly.
const strictDecoder = (() => { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }); } catch { return null; } })();
const lossyDecoder = new TextDecoder('utf-8');

/** UTF-8 decode, or null when the bytes are not valid UTF-8. */
export function utf8DecodeStrict(bytes) {
  try { return strictDecoder.decode(bytes); } catch { return null; }
}

export function utf8Decode(bytes) { return lossyDecoder.decode(bytes); }
export function utf8Encode(s) { return new TextEncoder().encode(s); }

// ---------------------------------------------------------------------------
// Pipeline values
// ---------------------------------------------------------------------------
export function isBytesValue(v) {
  return !!v && typeof v === 'object' && v.kind === 'bytes' && v.bytes instanceof Uint8Array;
}

export function makeBytesValue(bytes, meta = {}) {
  const b = bytes instanceof Uint8Array ? bytes
    : bytes instanceof ArrayBuffer ? new Uint8Array(bytes)
    : ArrayBuffer.isView(bytes) ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : new Uint8Array(0);
  const v = { kind: 'bytes', bytes: b };
  if (meta.mime) v.mime = meta.mime;
  if (meta.name) v.name = meta.name;
  if (meta.text) v.text = true;
  return v;
}

export function bytesValueFromBase64(b64, mime, name) {
  return makeBytesValue(base64ToBytes(b64), { mime, name });
}

const DATA_URL_RE = /^data:([^,;]*)((?:;[^,;=]+=[^,;]*)*);base64,([A-Za-z0-9+/=\s]*)$/;

/** 'data:<mime>;base64,...' string -> bytes value, or null when it is not one. */
export function dataUrlToBytesValue(s) {
  if (typeof s !== 'string' || !s.startsWith('data:')) return null;
  const m = DATA_URL_RE.exec(s);
  if (!m) return null;
  try { return makeBytesValue(base64ToBytes(m[3]), { mime: m[1] || 'application/octet-stream' }); } catch { return null; }
}

export function bytesToDataUrl(bytes, mime) {
  return `data:${mime || 'application/octet-stream'};base64,${bytesToBase64(bytes)}`;
}

/** Byte length of a value (UTF-8 length for text). */
export function valueByteLength(v) {
  if (isBytesValue(v)) return v.bytes.length;
  return utf8Encode(String(v ?? '')).length;
}

/** The bytes a value stands for (text is UTF-8 encoded). */
export function valueToBytes(v) {
  if (isBytesValue(v)) return v.bytes;
  return utf8Encode(String(v ?? ''));
}

/** Text form of a value: text as is; bytes as UTF-8 when valid, else Latin-1. */
export function valueToText(v) {
  if (!isBytesValue(v)) return v == null ? '' : String(v);
  const s = utf8DecodeStrict(v.bytes);
  return s !== null ? s : bytesToLatin1(v.bytes);
}

/**
 * String for consumers that only take strings (graph mode, CLI, API): text as
 * is; bytes as UTF-8 when valid, otherwise a lossless base64 data URL.
 */
export function valueToLegacyString(v) {
  if (!isBytesValue(v)) return v == null ? '' : String(v);
  const s = utf8DecodeStrict(v.bytes);
  return s !== null ? s : bytesToDataUrl(v.bytes, v.mime);
}

/** Readable string for any value (used by test runners and the CLI). */
export function valueToDisplayString(v) {
  if (!isBytesValue(v)) return v == null ? '' : String(v);
  const s = utf8DecodeStrict(v.bytes);
  return s !== null ? s : hexdump(v.bytes);
}

// ---------------------------------------------------------------------------
// File type detection and hexdump (Output panel)
// ---------------------------------------------------------------------------
const MAGIC = [
  ['89504e470d0a1a0a', 'PNG image', 'image/png', 'png'],
  ['ffd8ff', 'JPEG image', 'image/jpeg', 'jpg'],
  ['474946383', 'GIF image', 'image/gif', 'gif'],
  ['424d', 'BMP image', 'image/bmp', 'bmp'],
  ['25504446', 'PDF document', 'application/pdf', 'pdf'],
  ['504b0304', 'ZIP archive', 'application/zip', 'zip'],
  ['504b0506', 'ZIP archive (empty)', 'application/zip', 'zip'],
  ['1f8b', 'Gzip data', 'application/gzip', 'gz'],
  ['28b52ffd', 'Zstandard data', 'application/zstd', 'zst'],
  ['425a68', 'Bzip2 data', 'application/x-bzip2', 'bz2'],
  ['fd377a585a00', 'XZ data', 'application/x-xz', 'xz'],
  ['377abcaf271c', '7z archive', 'application/x-7z-compressed', '7z'],
  ['526172211a07', 'RAR archive', 'application/vnd.rar', 'rar'],
  ['4d5a', 'PE executable', 'application/vnd.microsoft.portable-executable', 'exe'],
  ['7f454c46', 'ELF executable', 'application/x-elf', 'elf'],
  ['cffaedfe', 'Mach-O executable', 'application/x-mach-binary', 'macho'],
  ['cefaedfe', 'Mach-O executable', 'application/x-mach-binary', 'macho'],
  ['feedfacf', 'Mach-O executable', 'application/x-mach-binary', 'macho'],
  ['feedface', 'Mach-O executable', 'application/x-mach-binary', 'macho'],
  ['cafebabe', 'Mach-O universal / Java class', 'application/octet-stream', 'bin'],
  ['d0cf11e0a1b11ae1', 'OLE2 compound file', 'application/x-ole-storage', 'ole'],
  ['4f676753', 'Ogg media', 'audio/ogg', 'ogg'],
  ['664c6143', 'FLAC audio', 'audio/flac', 'flac'],
  ['494433', 'MP3 audio', 'audio/mpeg', 'mp3'],
  ['53514c69746520666f726d6174203300', 'SQLite database', 'application/vnd.sqlite3', 'sqlite'],
  ['0061736d', 'WebAssembly module', 'application/wasm', 'wasm'],
];

/** Detect a file type from magic bytes: { label, mime, ext } or null. */
export function detectBytesType(bytes) {
  if (!bytes || bytes.length < 2) return null;
  const head = bytesToHex(bytes.subarray(0, 16));
  if (head.startsWith('52494646') && head.slice(16, 24) === '57415645') return { label: 'WAV audio', mime: 'audio/wav', ext: 'wav' };
  if (head.startsWith('52494646') && head.slice(16, 24) === '57454250') return { label: 'WebP image', mime: 'image/webp', ext: 'webp' };
  if (head.startsWith('464f524d') && /41494646|41494643/.test(head.slice(16, 24))) return { label: 'AIFF audio', mime: 'audio/aiff', ext: 'aiff' };
  if (head.startsWith('fffe')) return { label: 'UTF-16 LE text', mime: 'text/plain', ext: 'txt' };
  if (head.startsWith('feff')) return { label: 'UTF-16 BE text', mime: 'text/plain', ext: 'txt' };
  if (head.startsWith('efbbbf')) return { label: 'UTF-8 text (BOM)', mime: 'text/plain', ext: 'txt' };
  if ((bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0) && !head.startsWith('ffd8')) return { label: 'MPEG audio', mime: 'audio/mpeg', ext: 'mp3' };
  for (const [sig, label, mime, ext] of MAGIC) if (head.startsWith(sig)) return { label, mime, ext };
  return null;
}

export function isImageBytes(bytes) {
  const t = detectBytesType(bytes);
  return !!t && t.mime.startsWith('image/');
}

export function isAudioBytes(bytes) {
  const t = detectBytesType(bytes);
  return !!t && t.mime.startsWith('audio/');
}

/** Classic 16-bytes-per-line hexdump (offset, hex, ASCII). */
export function hexdump(bytes, maxBytes = Infinity) {
  const n = Math.min(bytes.length, maxBytes);
  const lines = [];
  for (let off = 0; off < n; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, n));
    let hex = '';
    let asc = '';
    for (let i = 0; i < 16; i++) {
      if (i < row.length) {
        hex += HEX[row[i]] + ' ';
        asc += row[i] >= 0x20 && row[i] < 0x7f ? String.fromCharCode(row[i]) : '.';
      } else hex += '   ';
      if (i === 7) hex += ' ';
    }
    lines.push(`${off.toString(16).padStart(8, '0')}  ${hex} |${asc}|`);
  }
  return lines.join('\n');
}

/** Short preview of a value for node cards: byte count, type, hexdump head. */
export function valuePreview(v, maxBytes = 64) {
  if (!isBytesValue(v)) return v == null ? '' : String(v);
  const t = detectBytesType(v.bytes);
  const n = v.bytes.length;
  return `${n.toLocaleString('en-US')} byte${n === 1 ? '' : 's'}${t ? ` - ${t.label}` : ''}\n${hexdump(v.bytes, maxBytes)}`;
}

/** True when a string looks like binary data rather than readable text. */
export function looksBinaryText(s) {
  if (!s) return false;
  const sample = s.length > 4096 ? s.slice(0, 4096) : s;
  let bad = 0;
  for (let i = 0; i < sample.length; i++) {
    const c = sample.charCodeAt(i);
    if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) bad++;
  }
  return bad > 0 && bad / sample.length > 0.02;
}

/**
 * When a text output is an encoding of bytes (hex, base64 or a data URL), the
 * decoded bytes - for the explicit "Save as bytes" choice. Null otherwise.
 */
export function textAsEncodedBytes(s) {
  if (typeof s !== 'string') return null;
  const t = s.trim();
  if (!t) return null;
  const du = dataUrlToBytesValue(t);
  if (du) return { format: 'data URL', bytes: du.bytes };
  const compact = t.replace(/\s+/g, '');
  // Hex: even length, at least 4 bytes.
  if (compact.length >= 8 && compact.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compact)) {
    return { format: 'hex', bytes: hexToBytes(compact) };
  }
  // Base64 only with evidence beyond letters: padding, or digits / "+" "/"
  // mixed with letters (ordinary words like "password" do not qualify).
  if (compact.length >= 8 && compact.length % 4 === 0 && !/ /.test(t)
      && /^[A-Za-z0-9+/]+={0,2}$/.test(compact) && /[A-Za-z]/.test(compact)
      && (/=$/.test(compact) || (/[0-9+/]/.test(compact) && /[a-z]/.test(compact) && /[A-Z]/.test(compact)))) {
    try { return { format: 'Base64', bytes: base64ToBytes(compact) }; } catch { return null; }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Operation classification (what each operation consumes)
// ---------------------------------------------------------------------------
// Representations handed to an operation when the pipeline value is bytes:
//   text    - string: UTF-8 when the bytes are valid UTF-8, otherwise Latin-1
//             (one char per byte; a step note says so)
//   latin1  - exact bytes bridge: the UTF-8 text when the bytes are valid
//             UTF-8, else a Latin-1 carrier whose TextEncoder encoding is the
//             original bytes (ops that read a string and encode it)
//   bytechars - always one char per byte (ops that count chars as bytes)
//   u8      - Uint8Array (ops that accept raw bytes natively)
//   dataurl - 'data:<mime>;base64,...' (ops that auto-detect hex/base64/data
//             URL; this is exactly how uploads arrived before, so unchanged)
//   hex     - lowercase hex string (ops whose input is hex-encoded bytes)
//   base64  - Base64 string (parsers that read hex or Base64 but no data URL)
//   image   - "SIMG1:" raw-RGBA carrier decoded from an image file
//   audio   - "SWAV1:" carrier from a WAV (or browser-decodable) audio file
//   impl    - the op only reads text, so a bytes implementation of the same
//             algorithm runs instead (BYTES_IMPL, verified against the op)

// Categories whose operations read text.
export const TEXT_CATEGORIES = new Set([
  'cipher', 'international', 'string', 'text', 'case', 'unicode', 'html', 'javascript',
  'powershell', 'url', 'language', 'sql', 'php', 'homoglyphs', 'advanced', 'stego',
  'text_analysis', 'cryptanalysis', 'dataformat', 'query', 'datetime', 'security',
  'conversions', 'extraction', 'flow_control', 'variables', 'outputs', 'generator',
  'decimal', 'binary', 'ctf_encoding', 'rng', 'analysis', 'base', 'base_extended', 'hex',
  'utility', 'crypto_analysis', 'arithmetic', 'bitwise', 'bitwise_arithmetic',
]);

// Text parsers: an uploaded file's BOM is dropped before they read it. Every
// other op keeps it (encoders / transforms reproduce it exactly).
export const PARSER_CATEGORIES = new Set(['dataformat', 'query', 'datetime', 'security', 'extraction', 'conversions', 'text_analysis', 'cryptanalysis', 'analysis', 'utility', 'networking']);

// Categories whose operations read raw bytes natively (Uint8Array).
export const BYTES_CATEGORIES = new Set(['hash', 'checksum', 'hash_advanced', 'mac', 'compression']);

// Categories where encryptors / encoders / archivers take plaintext bytes.
export const PLAINTEXT_CATEGORIES = new Set(['crypto', 'crypto_advanced', 'block_cipher', 'crypto_legacy', 'aead', 'hybrid', 'archive', 'pgp']);
export const PLAINTEXT_ID_RE = /(_encrypt|_encode|_create|_wrap)$|^(uuencode|yencode)$/;

// Categories whose operations take hex-encoded bytes.
export const HEX_CATEGORIES = new Set(['binary_ops', 'primitives']);

// Image ops that need an "SIMG1:" raw-RGBA carrier.
export const IMAGE_CARRIER_OPS = new Set([
  'steg_embed', 'steg_extract', 'steg_analyze_capacity', 'image_enhance', 'ela',
  'plane_filter', 'plane_browser', 'color_filters', 'xor_mask', 'and_mask', 'image_combine',
  'lsb_extract_ordered', 'zsteg_brute', 'image_dft', 'chi_square_attack', 'rs_analysis',
  'sample_pair', 'stego_detect', 'color_histogram', 'bit_plane_view', 'qr_parse',
]);

// Audio ops that need an "SWAV1:" carrier.
export const AUDIO_CARRIER_OPS = new Set(['steg_audio_embed', 'steg_audio_extract', 'audio_spectrogram', 'audio_lsb_chi']);

// Explicit classification for operations the category rule gets wrong.
export const EXPLICIT_REPR = {
  // Text-only parsers in byte categories
  tuplehash128: 'text', tuplehash256: 'text',
  identify_hash: 'text', generate_all_hashes: 'text', lm: 'text', ntlm: 'text', ntlmv1: 'text',
  ntlmv2: 'text', mysql: 'text', mysql_old: 'text', luhn_check: 'text',
  lzstring_compress: 'text', lzstring_decompress: 'text', rle_compress: 'text', rle_decompress: 'text',
  // Decompressors that parse hex / Base64 text only
  gzip_decompress: 'hex', deflate_decompress: 'hex', zstd_decompress: 'hex',
  // Appended-data stego takes the carrier as hex
  steg_file_embed: 'hex', steg_file_extract: 'hex',
  // Count characters as bytes
  entropy: 'bytechars', frequency_analysis: 'bytechars',
  // Byte encoders in the serialization category (the JSON-structured
  // encoders there read text)
  ascii85_encode: 'latin1', uuencode: 'latin1', yencode: 'latin1',
  // Certificate / key parsers: DER bytes as Base64 (PEM uploads go as text)
  x509_parse: 'base64', csr_parse: 'base64', der_to_pem: 'base64', ocsp_request_inspect: 'u8',
  ecdsa_signature_convert: 'hex', x509_chain_inspect: 'pemcert',
  // Read hex-encoded bytes
  swap_endianness: 'hex', gost_magma_encrypt: 'hex', gost_magma_decrypt: 'hex',
  kuznyechik_encrypt: 'hex', kuznyechik_decrypt: 'hex', aes_key_wrap: 'hex', aes_key_unwrap: 'hex',
  asn1_der_decode: 'hex', asn1_der_encode: 'latin1',
  // Magic-byte sniffing accepts data URLs
  detect_file_type: 'dataurl',
  // Ciphers / KDFs / AEAD whose input accepts raw bytes (verified: bytes in
  // give the same result as the equivalent UTF-8 text)
  scrypt_hash: 'u8', des_encrypt: 'u8', tripledes_encrypt: 'u8', hkdf_derive: 'u8',
  pbkdf2_derive: 'u8', scrypt_derive: 'u8', hash_length_extension: 'u8',
  // TEA family: the default "hex" format reads and writes hex-encoded bytes
  tea_encrypt: 'hex', tea_decrypt: 'hex', xtea_encrypt: 'hex', xtea_decrypt: 'hex',
  xxtea_encrypt: 'hex', xxtea_decrypt: 'hex',
  // yEnc output is a byte string; the decoder reads it one char per byte
  ydecode: 'latin1',
  // Packet / handshake parsers that read hex or Base64 (no data URLs)
  kerberos_decrypt: 'base64', parse_ethernet: 'base64', parse_ipv4_packet: 'base64', parse_tcp: 'base64',
  parse_udp: 'base64', ja3: 'base64', ja3s: 'base64', ja4: 'base64', ja4s: 'base64', hassh: 'base64',
  hassh_server: 'base64',
  // Binary viewers living in text categories; they already parse data URLs
  view_multipart: 'dataurl', view_avro: 'dataurl', viewstate_view: 'dataurl',
  kerberos_ccache_view: 'dataurl', ntlm_message_view: 'dataurl', keytab_view: 'dataurl',
  spnego_token_view: 'dataurl', saml_inspect: 'dataurl', aws_sigv4_inspect: 'dataurl',
  parse_http_headers: 'dataurl', parse_email_headers: 'dataurl', jwt_inspect: 'dataurl',
  signed_cookie_inspect: 'dataurl', paseto_inspect: 'dataurl', fernet_inspect: 'dataurl',
  otpauth_inspect: 'dataurl', java_serialized_marker: 'dataurl', diff_strings: 'dataurl', hamming_distance: 'dataurl',
  // Found by the data-URL equivalence test (bytes in must never reach an op
  // as "data:..." text it then treats as its message / password / names):
  // structured-data encoders and text decoders read text
  bencode_encode: 'text', messagepack_encode: 'text', cbor_encode: 'text', plist_encode: 'text', bson_encode: 'text',
  amf0_encode: 'text', amf3_encode: 'text', avro_encode: 'text', ascii85_decode: 'text', uudecode: 'text',
  cnsa_check: 'text', parse_uri: 'text', group_ips: 'text', qr_generate: 'text', winapi_lookup: 'text', api_hash_compute: 'text',
  // password / plaintext / message bytes: the exact bytes (Latin-1 bridge)
  aes_key_from_password: 'latin1', argon2_derive: 'latin1', derive_evp_key: 'latin1', padding_oracle_sim: 'latin1', whitespace_stego_encode: 'latin1',
  // hex readers
  tls_group_parse: 'hex', shellcode_format: 'hex', shellcode_bad_chars: 'hex', shellcode_xor_encode: 'hex', shellcode_analyze: 'hex',
  shellcode_alphanum: 'hex', shellcode_strings: 'hex', amf0_decode: 'hex', amf3_decode: 'hex', avro_decode: 'hex',
  bencode_decode: 'text', plist_decode: 'text',
};

/**
 * How an operation wants bytes: { repr, consumes: 'text'|'bytes', source }.
 * Order: bytes implementation, carrier lists, explicit table, category, default.
 */
export function classifyOperation(op) {
  if (!op) return { repr: 'none', consumes: 'bytes', source: 'default' };
  const id = op.id;
  if (BYTES_IMPL[id]) return { repr: 'impl', consumes: 'bytes', source: 'impl' };
  if (IMAGE_CARRIER_OPS.has(id)) return { repr: 'image', consumes: 'bytes', source: 'explicit' };
  if (AUDIO_CARRIER_OPS.has(id)) return { repr: 'audio', consumes: 'bytes', source: 'explicit' };
  if (INPUT_FORMS[id] && (!EXPLICIT_REPR[id] || EXPLICIT_REPR[id] === 'dataurl')) {
    const repr = INPUT_FORMS[id];
    return { repr, consumes: repr === 'text' ? 'text' : 'bytes', source: 'explicit' };
  }
  if (EXPLICIT_REPR[id]) {
    const repr = EXPLICIT_REPR[id];
    return { repr, consumes: repr === 'text' ? 'text' : 'bytes', source: 'explicit' };
  }
  const cat = op.category;
  // Plaintext / data in for encryptors, byte encoders and archivers whose
  // modules read a string: exact Latin-1 bridge (see installBytesBridge).
  if (PLAINTEXT_CATEGORIES.has(cat) && PLAINTEXT_ID_RE.test(id)) return { repr: 'latin1', consumes: 'bytes', source: 'category' };
  if (BYTES_CATEGORIES.has(cat)) return { repr: 'u8', consumes: 'bytes', source: 'category' };
  if (HEX_CATEGORIES.has(cat)) return { repr: 'hex', consumes: 'bytes', source: 'category' };
  if (TEXT_CATEGORIES.has(cat)) return { repr: 'text', consumes: 'text', source: 'category' };
  // No declared binary input form: a bytes value is an error (never the text
  // of a data URL, which an op would silently compute on).
  return { repr: 'none', consumes: 'bytes', source: 'default' };
}

// ---------------------------------------------------------------------------
// Bytes implementations for text-only ops with byte semantics
// ---------------------------------------------------------------------------
const CRC32_T = new Uint32Array(256);
const CRC16_T = new Uint16Array(256);
const CRC8_T = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC32_T[i] = c >>> 0;
  let d = i << 8;
  for (let j = 0; j < 8; j++) d = d & 0x8000 ? (d << 1) ^ 0x1021 : d << 1;
  CRC16_T[i] = d & 0xffff;
  let e = i;
  for (let j = 0; j < 8; j++) e = e & 0x80 ? (e << 1) ^ 0x07 : e << 1;
  CRC8_T[i] = e & 0xff;
}

function murmur3(bytes, seed) {
  let h = seed >>> 0;
  const n = bytes.length;
  const nb = n & ~3;
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  for (let i = 0; i < nb; i += 4) {
    let k = bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24);
    k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2);
    h ^= k; h = (h << 13) | (h >>> 19); h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  let k = 0;
  switch (n & 3) {
    case 3: k ^= bytes[nb + 2] << 16; // falls through
    case 2: k ^= bytes[nb + 1] << 8; // falls through
    case 1: k ^= bytes[nb]; k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2); h ^= k;
  }
  h ^= n;
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h >>> 0;
}

const intOr = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) && n > 0 ? n : d; };
const clamp = (n, lo, hi) => Math.min(Math.max(n, lo), hi);

function base32(bytes, alphabet, pad) {
  let out = '', buf = 0, bits = 0;
  for (const b of bytes) {
    buf = (buf << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += alphabet[(buf >>> bits) & 31]; }
  }
  if (bits > 0) out += alphabet[(buf << (5 - bits)) & 31];
  if (pad) while (out.length % 8) out += '=';
  return out;
}

/**
 * Bytes implementations, keyed by op id: (bytes, params) => same result the op
 * gives for text whose UTF-8 encoding is `bytes`. tests/pipeline.test.mjs and
 * the browser checks verify each against the operation itself.
 */
const BIN8 = Array.from({ length: 256 }, (_, i) => i.toString(2).padStart(8, '0'));

export const BYTES_IMPL = {
  // Hashes whose modules UTF-8 encode their input first
  sha224: (b) => bytesToHex(sha224(b)),
  sha512_224: (b) => bytesToHex(sha512_224(b)),
  sha512_256: (b) => bytesToHex(sha512_256(b)),
  sha3_224: (b) => bytesToHex(sha3_224(b)),
  sha3_256: (b) => bytesToHex(sha3_256(b)),
  sha3_384: (b) => bytesToHex(sha3_384(b)),
  sha3_512: (b) => bytesToHex(sha3_512(b)),
  keccak_224: (b) => bytesToHex(keccak_224(b)),
  keccak_256: (b) => bytesToHex(keccak_256(b)),
  keccak_384: (b) => bytesToHex(keccak_384(b)),
  keccak_512: (b) => bytesToHex(keccak_512(b)),
  ripemd160: (b) => bytesToHex(ripemd160(b)),
  blake2b: (b, p) => bytesToHex(blake2b(b, { dkLen: clamp(intOr(p.outputLength, 64), 1, 64) })),
  blake2s: (b, p) => bytesToHex(blake2s(b, { dkLen: clamp(intOr(p.outputLength, 32), 1, 32) })),
  blake3: (b, p) => bytesToHex(blake3(b, { dkLen: intOr(p.outputLength, 32) })),
  shake128: (b, p) => bytesToHex(shake128(b, { dkLen: intOr(p.outputLength, 32) })),
  shake256: (b, p) => bytesToHex(shake256(b, { dkLen: intOr(p.outputLength, 64) })),
  // Checksums
  crc32: (b) => { let c = 0xffffffff; for (const x of b) c = CRC32_T[(c ^ x) & 0xff] ^ (c >>> 8); return ((c ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0'); },
  crc16: (b) => { let c = 0xffff; for (const x of b) c = CRC16_T[((c >>> 8) ^ x) & 0xff] ^ ((c << 8) & 0xffff); return (c & 0xffff).toString(16).padStart(4, '0'); },
  crc8: (b) => { let c = 0; for (const x of b) c = CRC8_T[(c ^ x) & 0xff]; return c.toString(16).padStart(2, '0'); },
  adler32: (b) => { let a = 1, s = 0; for (const x of b) { a = (a + x) % 65521; s = (s + a) % 65521; } return (((s << 16) | a) >>> 0).toString(16).padStart(8, '0'); },
  fletcher16: (b) => { let s1 = 0, s2 = 0; for (const x of b) { s1 = (s1 + x) % 255; s2 = (s2 + s1) % 255; } return ((s2 << 8) | s1).toString(16).padStart(4, '0'); },
  murmur3_x86_32: (b, p) => murmur3(b, parseInt(p.seed, 10) || 0).toString(16).padStart(8, '0'),
  // Byte encoders
  hex_encode: (b) => bytesToHex(b),
  base16_encode: (b) => bytesToHex(b).toUpperCase(),
  ascii_hex_encode: (b) => bytesToHex(b).toUpperCase(),
  base64_encode: (b) => bytesToBase64(b),
  base64_no_padding: (b) => bytesToBase64(b).replace(/=+$/, ''),
  base64_url_encode: (b) => bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  base64_safe_encode: (b) => bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_'),
  base32_encode: (b) => base32(b, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', true),
  binary_encode: (b) => joinBytes(b, (x) => BIN8[x], ' '),
  binary_spaced: (b) => joinBytes(b, (x) => BIN8[x], ' '),
  binary_packed: (b) => joinBytes(b, (x) => BIN8[x], ''),
  octal_encode: (b) => joinBytes(b, (x) => x.toString(8), ' '),
  decimal_encode: (b) => joinBytes(b, (x) => String(x), ' '),
  // UTF-16 / UTF-32 decoders: the ops parse space-separated hex text; bytes decode directly
  utf16_decode: (b) => utf16Decode(b, true),
  utf16be_decode: (b) => utf16Decode(b, false),
  utf32_decode: (b) => utf32Decode(b, true),
  utf32be_decode: (b) => utf32Decode(b, false),
};

function utf16Decode(b, le) {
  if (b.length % 2) throw new StepError(`UTF-16 data has an odd number of bytes (${b.length})`, '');
  let s = '';
  const parts = [];
  for (let i = 0; i < b.length; i += 2) {
    s += String.fromCharCode(le ? b[i] | (b[i + 1] << 8) : (b[i] << 8) | b[i + 1]);
    if (s.length >= 8192) { parts.push(s); s = ''; }
  }
  parts.push(s);
  return parts.join('');
}

function utf32Decode(b, le) {
  if (b.length % 4) throw new StepError(`UTF-32 data is not a multiple of 4 bytes (${b.length})`, '');
  const parts = [];
  for (let i = 0; i < b.length; i += 4) {
    const cp = le ? (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0 : ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) throw new StepError(`not valid UTF-32: code point 0x${cp.toString(16)} at byte ${i}`, '');
    parts.push(String.fromCodePoint(cp));
  }
  return parts.join('');
}

// ---------------------------------------------------------------------------
// Input adapter
// ---------------------------------------------------------------------------
/**
 * Convert a pipeline value into the input `op` should receive.
 * Returns { input, notes, impl? } where `impl` (when set) replaces the op call.
 * Strings pass unchanged. `env.mediaConverter(bytesValue, 'image'|'audio')` may
 * return a carrier string (browser only); without it the data URL is used.
 */
export async function adaptInput(value, op, env = {}, reprOverride = null) {
  if (!isBytesValue(value)) return { input: value, notes: [] };
  const repr = reprOverride || classifyOperation(op).repr;
  const bytes = value.bytes;
  const notes = [];
  switch (repr) {
    case 'u8': return { input: bytes, notes };
    case 'hex': return { input: bytesToHex(bytes), notes };
    case 'bytechars': return { input: bytesToLatin1(bytes), notes, carrier: true };
    case 'latin1': {
      // Valid UTF-8 goes over as its text (the op re-encodes it to the same
      // bytes); anything else as the exact Latin-1 carrier.
      const s = utf8DecodeStrict(bytes);
      if (s !== null) return { input: s, notes };
      return { input: bytesToLatin1(bytes), notes, carrier: true };
    }
    case 'impl': return { input: bytes, notes, impl: BYTES_IMPL[op.id] };
    case 'none': throw new StepError(`${op.name || op.id} has no declared binary input form - it cannot take bytes (a file or an earlier step's binary result)`, '');
    case 'image':
    case 'audio': {
      if (env.mediaConverter) {
        try {
          const carrier = await env.mediaConverter(value, repr, env);
          if (carrier) return { input: carrier, notes };
        } catch (e) {
          // Over the pixel budget / undecodable here: a step error, not a fallback.
          if (e && e.fatal) throw e;
          notes.push(`could not decode the ${repr} file (${e && e.message ? e.message : e})`);
        }
      }
      return { input: bytesToDataUrl(bytes, value.mime), notes };
    }
    case 'text': {
      const s = utf8DecodeStrict(bytes);
      // A text file's BOM is a byte-order mark, not content: text readers get
      // the text without it (hashing / saving still use the exact bytes).
      if (s !== null) return { input: value.text && s.startsWith('\ufeff') && PARSER_CATEGORIES.has(op.category) && !DATA_TYPES.has(op.type) ? s.slice(1) : s, notes };
      return { input: bytesToLatin1(bytes), notes, carrier: true };
    }
    case 'pemcert': {
      const s = value.text ? utf8DecodeStrict(bytes) : null;
      if (s !== null) return { input: s, notes };
      return { input: `-----BEGIN CERTIFICATE-----\n${bytesToBase64(bytes).replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END CERTIFICATE-----\n`, notes };
    }
    case 'dataurl':
    case 'base64':
    default: {
      // An uploaded text file reaches text-reading parsers as its text, the
      // way it always did; binary data goes as a data URL (or Base64).
      if (value.text) {
        const s = utf8DecodeStrict(bytes);
        if (s !== null) return { input: s.startsWith('\ufeff') ? s.slice(1) : s, notes };
      }
      if (repr === 'base64') return { input: bytesToBase64(bytes), notes };
      return { input: bytesToDataUrl(bytes, value.mime), notes };
    }
  }
}

// ---------------------------------------------------------------------------
// Byte producers: decoders whose text result replaces invalid UTF-8 with U+FFFD
// ---------------------------------------------------------------------------
function looseBytes(input) {
  if (input instanceof Uint8Array) return input;
  const s = String(input ?? '').trim();
  const du = dataUrlToBytesValue(s);
  if (du) return du.bytes;
  const compact = s.replace(/[\s:]/g, '');
  if (compact.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(compact)) return hexToBytes(compact);
  return base64ToBytes(compact);
}

function hexFamily(input) {
  const text = String(input ?? '').replace(/0x(?=[0-9a-fA-F])/gi, '').replace(/\\x(?=[0-9a-fA-F])/gi, '');
  let hex = text.replace(/[^0-9a-fA-F]/g, '');
  if (hex.length % 2) hex = hex.slice(0, -1);
  return hexToBytes(hex);
}

function base64Family(input) {
  let b64 = trimEndEqualsPadding(String(input ?? '')).replace(/[^A-Za-z0-9+/\-_]/g, '');
  if (b64.length % 4 === 1) b64 = b64.slice(0, -1);
  return base64ToBytes(b64);
}

function base32Family(input) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const s = String(input ?? '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  const out = [];
  let buf = 0, bits = 0;
  for (const ch of s) { buf = (buf << 5) | A.indexOf(ch); bits += 5; if (bits >= 8) { bits -= 8; out.push((buf >>> bits) & 0xff); } }
  return Uint8Array.from(out);
}

function bitsFamily(input) {
  const s = String(input ?? '').replace(/[^01]/g, '');
  const out = new Uint8Array(s.length >> 3);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 8, 8), 2);
  return out;
}

function numberFamily(radix) {
  return (input) => Uint8Array.from(String(input ?? '').split(/[^0-9a-fA-F]+/).filter(Boolean).map((t) => parseInt(t, radix) & 0xff));
}

export const BYTE_PRODUCERS = {
  hex_decode: hexFamily,
  base16_decode: hexFamily,
  ascii_hex_decode: hexFamily,
  base64_decode: base64Family,
  base64_url_decode: base64Family,
  base64_safe_decode: base64Family,
  base64_no_padding_decode: base64Family,
  base32_decode: base32Family,
  binary_decode: bitsFamily,
  binary_spaced_decode: bitsFamily,
  binary_packed_decode: bitsFamily,
  octal_decode: numberFamily(8),
  decimal_decode: numberFamily(10),
  url_decode: (input) => {
    const t = String(input ?? '');
    const out = [];
    const enc = new TextEncoder();
    for (let i = 0; i < t.length;) {
      if (t[i] === '%' && /^[0-9a-fA-F]{2}$/.test(t.slice(i + 1, i + 3))) { out.push(parseInt(t.slice(i + 1, i + 3), 16)); i += 3; continue; }
      const cp = t.codePointAt(i);
      const ch = String.fromCodePoint(cp);
      for (const b of enc.encode(ch)) out.push(b);
      i += ch.length;
    }
    return Uint8Array.from(out);
  },
  gzip_decompress: (input) => gunzipSync(looseBytes(input)),
  deflate_decompress: (input) => unzlibSync(looseBytes(input)),
  asn1_der_decode: (input) => {
    const b = hexToBytes(String(input ?? ''));
    if (b.length < 2 || b[0] !== 0x04) return b;
    let off = 1;
    let len = b[off++];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len * 256) + b[off++]; }
    return b.slice(off, off + len);
  },
  zstd_decompress: (input) => zstdDecompressBytes(hexToBytes(String(input ?? '').match(/[0-9a-fA-F]{2}/g)?.join('') || '')),
};

/**
 * When `op` decoded to text that lost bytes (U+FFFD for invalid UTF-8),
 * recompute the exact bytes and return a bytes value; otherwise null. The
 * recomputed bytes must decode to exactly the op's text (plus its notes).
 */
export function recoverBytes(op, input, result) {
  if (typeof result !== 'string') return null;
  const produce = BYTE_PRODUCERS[op && op.id];
  if (!produce) return null;
  // URL Decode keeps escapes that are not valid UTF-8 as "%XX" plus a note.
  if (op.id === 'url_decode') {
    if (!/\n\[note: \d+ malformed escape\(s\) kept as-is: .*not valid UTF-8/.test(result) || /%(?![0-9a-fA-F]{2})/.test(String(input))) return null;
    try { return { value: makeBytesValue(produce(input)), notes: [] }; } catch { return null; }
  }
  if (!/[\ufffd\u0080-\u00ff]/.test(result)) return null;
  let bytes;
  try { bytes = produce(input); } catch { return null; }
  if (!(bytes instanceof Uint8Array)) return null;
  const clean = utf8DecodeStrict(bytes);
  if (clean !== null && !clean.startsWith('\ufeff')) return null; // exact as text already
  // The op returned the bytes as Latin-1 (one char per byte).
  if (bytes.length && result === bytesToLatin1(bytes)) return { value: makeBytesValue(bytes), notes: [] };
  if (result.indexOf('\ufffd') < 0 && clean === null) return null;
  const text = utf8Decode(bytes);
  let notes = [];
  if (result !== text) {
    if (!result.startsWith(text + '\n[note:')) return null;
    notes = result.slice(text.length + 1).split('\n').map((n) => n.replace(/^\[note:\s*/, '').replace(/\]$/, ''));
  }
  return { value: makeBytesValue(bytes), notes };
}

// ---------------------------------------------------------------------------
// Exact bytes bridge for string-only operation modules
// ---------------------------------------------------------------------------
// Many op modules take a JS string and immediately call
//   new TextEncoder().encode(input)   (plaintext, data to encode)
// and return results through
//   new TextDecoder().decode(bytes)   (decrypted / decompressed / extracted data)
// While an operation runs, the pipeline hands non-UTF-8 bytes over as a
// Latin-1 carrier string (one char per byte) and TextEncoder.encode(carrier)
// returns the original bytes, so a carrier is never UTF-8-encoded. TextDecoder
// results that lost information (U+FFFD for invalid UTF-8, a stripped BOM) are
// remembered, so when the op returns exactly that string the pipeline recovers
// the exact bytes. Outside a pipeline call both are untouched pass-throughs.
const bridge = { depth: 0, carriers: new Map(), captures: new Map(), decodedErrorText: new Set() };
let bridgeInstalled = false;

function viewBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  return null;
}

export function installBytesBridge() {
  if (bridgeInstalled || typeof TextEncoder === 'undefined' || typeof TextDecoder === 'undefined') return;
  bridgeInstalled = true;
  const enc = TextEncoder.prototype.encode;
  TextEncoder.prototype.encode = function encode(s) {
    if (bridge.depth > 0 && bridge.carriers.size && typeof s === 'string') {
      const b = bridge.carriers.get(s);
      if (b) return b.slice();
    }
    return enc.call(this, s);
  };
  const dec = TextDecoder.prototype.decode;
  TextDecoder.prototype.decode = function decode(input, options) {
    const r = dec.call(this, input, options);
    if (bridge.depth > 0 && typeof r === 'string' && r.startsWith('Error')) bridge.decodedErrorText.add(r);
    if (bridge.depth > 0 && input && !(options && options.stream) && this.encoding === 'utf-8') {
      const u = viewBytes(input);
      if (u && u.length && (r.indexOf('�') >= 0 || (!this.ignoreBOM && u[0] === 0xef && u[1] === 0xbb && u[2] === 0xbf))) {
        if (bridge.captures.size > 32) bridge.captures.clear();
        bridge.captures.set(r, u.slice());
      }
    }
    return r;
  };
}

/** Bytes -> text when they are clean UTF-8 text, else a bytes value. */
export function bytesToValue(bytes, meta = {}) {
  const s = utf8DecodeStrict(bytes);
  if (s !== null && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f﻿�]/.test(s)) return s;
  return makeBytesValue(bytes, meta);
}

// How an op's string result is read back as bytes (see OUTPUT_SPEC):
//   hex | base64 | dataurl - the op returns that encoding of binary data
//   latin1                 - the op returns one char per byte
// Plus, for every op: captured TextDecoder results and the decoders in
// BYTE_PRODUCERS. Ops not listed return text.
export const OUTPUT_SPEC = {
  gzip_compress: 'hex', deflate_compress: 'hex', zstd_compress: 'hex',
  zip_create: 'hex', tar_create: 'hex',
};

// Ops that return recovered bytes encoded per their outputFormat parameter.
export const OUTPUT_FROM_FORMAT = new Set(['aes_key_unwrap']);

// Decoders that return their decoded bytes one char per byte (Latin-1).
export const LATIN1_OUTPUT_OPS = new Set([]);

// Compression pack (src/lib/compress): ask for a data URL whenever the user
// kept the default output encoding, then read it back as bytes.
function compressPackParams(op, params) {
  const names = op.params || [];
  if (!names.includes('compressOutputFormat') && !names.includes('compressPackedFormat')) return null;
  const p = { ...params };
  // Compressed output is always bytes: the packed format is only a transport,
  // read back whatever was chosen (hex / data URL are requested as data URL).
  if (names.includes('compressPackedFormat')) {
    const f = p.compressPackedFormat;
    if ([undefined, '', 'hex', 'dataurl'].includes(f)) { p.compressPackedFormat = 'dataurl'; return { params: p, out: 'dataurl' }; }
    if (f === 'latin1') return { params: p, out: 'latin1' };
    return null; // an explicitly chosen text encoding (Base64) stays text
  }
  const f = p.compressOutputFormat;
  if ([undefined, '', 'auto', 'dataurl'].includes(f)) { p.compressOutputFormat = 'dataurl'; return { params: p, out: 'dataurl' }; }
  if (f === 'latin1') return { params: p, out: 'latin1' };
  return null;
}

// Archive creators default to hex; read it back as bytes unless Base64 was chosen.
function archiveParams(op, params) {
  if (op.id !== 'zip_create' && op.id !== 'tar_create') return null;
  const f = params.archiveFormat;
  return [undefined, '', 'hex'].includes(f) ? { ...params, archiveFormat: 'hex' } : null;
}

// Symmetric cipher plaintext outputs / ciphertext in "raw" format is one char per byte.
const RAW_FORMATS = new Set(['raw', 'bytes', 'latin1', 'binary', 'ciphertext']);
const RAW_AS_HEX_OPS = new Set(['aes_key_wrap', 'aes_key_unwrap']);

// Op types whose string result is data (so a Latin-1 carrier in means a
// Latin-1 byte string out); reports and analysis output stay text.
const DATA_TYPES = new Set(['cipher', 'encode', 'decode', 'transform', 'flow', 'string', 'case', 'bitwise', 'arithmetic', 'crypto', 'compression']);

// AEAD decryptors accept the "Ciphertext: / Nonce:" report their encryptors print.
export const AEAD_REPORT_DECRYPT = new Set(['chacha20_poly1305_decrypt', 'xchacha20_poly1305_decrypt', 'aes_siv_decrypt', 'aes_gcm_siv_decrypt']);
export function parseCipherReport(s) {
  const c = /^Ciphertext:\s*([0-9a-fA-F]+)\s*$/m.exec(s);
  if (!c) return null;
  const n = /^Nonce:\s*([0-9a-fA-F]+)\s*$/m.exec(s);
  return { ciphertext: c[1], nonce: n ? n[1] : '' };
}

// Byte transforms that map empty input to empty output.
function EMPTY_PASSTHROUGH(op) {
  return op.category === 'bitwise' || op.category === 'binary_ops' || op.category === 'arithmetic' || op.id === 'swap_endianness'
    || /^x{0,2}tea_(en|de)crypt$/.test(op.id);
}

async function mediaOutputToBytes(out) {
  const t = out.length < 256 ? out.trim() : out;
  if (/^data:(image|audio)\/[^,;]*;base64,/.test(t)) return dataUrlToBytesValue(t);
  if (t.startsWith('SIMG1:')) {
    const [{ decodeImageCarrier }, { encodePng }] = await Promise.all([import('../steganography/mediaOps.js'), import('../stegpixel/imageDecode.js')]);
    const img = decodeImageCarrier(t);
    return makeBytesValue(encodePng(img.width, img.height, new Uint8Array(img.data.buffer, img.data.byteOffset, img.data.length)), { mime: 'image/png', name: 'image.png' });
  }
  if (t.startsWith('SWAV1:')) {
    const { decodeAudioCarrier } = await import('../steganography/mediaOps.js');
    const a = decodeAudioCarrier(t);
    const b = a instanceof Uint8Array ? a : a instanceof ArrayBuffer ? new Uint8Array(a) : null;
    return b ? makeBytesValue(b, { mime: 'audio/wav', name: 'audio.wav' }) : null;
  }
  return null;
}

/** Note on a run whose typed text was read as hex (Input mode left untouched). */
export const READ_AS_HEX_NOTE = 'typed input read as hex';

// Ops whose input is hex-encoded bytes.
function isHexNative(op, params) {
  if (op.id === 'bits_to_bytes') return false;
  if (op.category === 'primitives' || op.category === 'binary_ops') return true;
  if (['swap_endianness', 'zstd_decompress', 'gost_magma_encrypt', 'gost_magma_decrypt', 'kuznyechik_encrypt', 'kuznyechik_decrypt', 'aes_key_wrap', 'avro_decode'].includes(op.id)) return true;
  return /^x{0,2}tea_(en|de)crypt$/.test(op.id) && String((params || {}).teaFormat || 'hex').toLowerCase() === 'hex';
}

// Two-input / single-input bitwise ops whose module reads a Uint8Array data input.
export const BITWISE_BYTES_OPS = new Set(['xor_bitwise', 'and_bitwise', 'or_bitwise', 'not_bitwise', 'add_bitwise', 'sub_bitwise']);

// Ops that read raw data: typed text reaches them as its UTF-8 bytes.
export const TEXT_IS_DATA_OPS = new Set(['strings_extract', 'forensics_entropy_map', 'carve_files', 'ssdeep', 'shellcode_strings']);

function looksLikeHexText(s) {
  const c = String(s).replace(/0x/gi, '').replace(/[\s:,\\x-]/g, '');
  return c.length > 0 && c.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(c);
}

// Decryptors given a bytes value: how the ciphertext bytes are handed over.
export const DECRYPT_BYTES = {
  aes_decrypt: { repr: 'u8', params: { outputFormat: 'raw' } },
  rc4_decrypt: { repr: 'u8', params: {} },
  aes_key_unwrap: { repr: 'hex', params: { outputFormat: 'hex' } },
  chacha20_poly1305_decrypt: { repr: 'hex', params: {} }, xchacha20_poly1305_decrypt: { repr: 'hex', params: {} },
  aes_siv_decrypt: { repr: 'hex', params: {} }, aes_gcm_siv_decrypt: { repr: 'hex', params: {} },
  camellia_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } }, twofish_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  serpent_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } }, sm4_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  cast5_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } }, idea_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  rc5_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } }, rc6_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  aria_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } }, seed_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  blowfish_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  des_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
  tripledes_decrypt: { repr: 'hex', params: { outputFormat: 'hex' } },
};

const CHECK_FAILED_RE = /VALID SIGNATURE:\s*(?:NO|ERROR)\b|^\s*Valid(?: signature)?:\s*(?:false|no)\b|^\s*Verified:\s*(?:false|no)\b/im;

function jsonErrorText(s) {
  const t = s.trim();
  if (!t.startsWith('{') || !t.endsWith('}') || t.length > 4000) return null;
  try {
    const o = JSON.parse(t);
    if (o && typeof o === 'object' && typeof o.error === 'string' && Object.keys(o).every((k) => k === 'error' || k === 'success' || k === 'ok')) return o.error;
  } catch { /* not JSON */ }
  return null;
}

// Symmetric encryptors whose ciphertext (in any output format) is read back
// as bytes; their decryptors take bytes through DECRYPT_BYTES.
export const CIPHERTEXT_OPS = new Set(['aes_encrypt', 'rc4_encrypt', 'blowfish_encrypt', 'des_encrypt', 'tripledes_encrypt',
  'camellia_encrypt', 'twofish_encrypt', 'serpent_encrypt', 'sm4_encrypt', 'cast5_encrypt', 'idea_encrypt',
  'rc5_encrypt', 'rc6_encrypt', 'aria_encrypt', 'seed_encrypt', 'xor']);

function readBackCipher(s) {
  const t = s.trim();
  const parts = t.split(':');
  if (parts.length === 2) { // AES "iv:data" (hex or Base64) -> iv || data
    const a = readBack('hex', parts[0]) || readBack('base64', parts[0]);
    const b = a && (readBack('hex', parts[1]) || readBack('base64', parts[1]));
    if (a && b) { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }
  }
  return readBack('hex', t) || (/^[A-Za-z0-9+/_-]*={0,2}$/.test(t) && t.length % 4 !== 1 ? readBack('base64', t) : null) || readBack('latin1', s);
}

/** Ops whose output is binary by nature (compressed / encrypted / archived). */
export function isBinaryProducer(op) {
  if (!op) return false;
  if (OUTPUT_SPEC[op.id] || CIPHERTEXT_OPS.has(op.id)) return true;
  if (/(_compress|_deflate)$/.test(op.id) && op.category === 'compression') return true;
  if (/(_encrypt|_wrap|_create)$/.test(op.id) && (PLAINTEXT_CATEGORIES.has(op.category) || op.category === 'cipher')) return true;
  return op.id === 'yencode';
}

/** The full in/out plan for an op: { repr, out, params? }. */
export function operationPlan(op, params = {}) {
  const { repr } = classifyOperation(op);
  let out = OUTPUT_SPEC[op.id] || null;
  let p = params;
  const cp = compressPackParams(op, params);
  if (cp) { p = cp.params; out = cp.out; }
  const ap = archiveParams(op, params);
  if (ap) { p = ap; out = 'hex'; }
  // Ops that offer "Raw bytes" but return hex for it: ask for hex, read it back as bytes.
  if (RAW_AS_HEX_OPS.has(op.id) && RAW_FORMATS.has(String(params.outputFormat || '').toLowerCase())) { p = { ...p, outputFormat: 'hex' }; out = 'hex'; }
  if (!out && RAW_FORMATS.has(String(params.outputFormat || '').toLowerCase())) out = 'latin1';
  // Ops whose output is recovered key / plaintext bytes in the chosen encoding.
  if (!out && OUTPUT_FROM_FORMAT.has(op.id)) { const f = String(params.outputFormat || 'base64').toLowerCase(); if (f === 'hex' || f === 'base64') out = f; }
  if (!out && LATIN1_OUTPUT_OPS.has(op.id)) out = 'latin1';
  return { repr, out, params: p };
}

function readBack(out, s) {
  if (out === 'hex') { const c = s.replace(/\s+/g, ''); return c.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(c) ? hexToBytes(c) : null; }
  if (out === 'base64') { try { return /^[A-Za-z0-9+/=\s_-]*$/.test(s) ? base64ToBytes(s) : null; } catch { return null; } }
  if (out === 'dataurl') { const v = dataUrlToBytesValue(s.trim()); return v ? v.bytes : null; }
  if (out === 'latin1') return /^[\u0000-ÿ]*$/.test(s) ? latin1ToBytes(s) : null;
  return null;
}

/**
 * Run one operation on a pipeline value through the bridge.
 * env.invoke(op, input, params) performs the raw call. Resolves to
 * { value, notes } or throws a StepError ({ message, details }).
 */
// Measured limits of ops without a byte path for large inputs (none at present:
// AES has the byte path below; it applies to AES with key derivation / auto formats).
const SIZE_LIMITS = { aes_encrypt: 100 * 1024 * 1024, aes_decrypt: 100 * 1024 * 1024 };

// AES-CTR / CBC / GCM on a large bytes value: WebCrypto (or the AES-192 path)
// on the bytes directly - no Latin-1 / Base64 strings of the data, so inputs
// of hundreds of MB work. Used when every field has an explicit format; other
// settings (key derivation, Auto formats) take the operation's own path.
// Gzip of a large input: the browser's native CompressionStream (fast,
// streamed), else fflate.
async function gzipLarge(bytes) {
  if (typeof CompressionStream === 'function' && typeof Blob === 'function' && typeof Response === 'function') {
    try {
      const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    } catch { /* fall back */ }
  }
  return gzipSync(bytes, { level: 6 });
}

async function aesLargeBytes(op, data, p, env) {
  const mode = String(p.mode || 'GCM').toUpperCase();
  if (!['CTR', 'CBC', 'GCM'].includes(mode)) return null;
  if (p.keyDerivation && !/^(none|)$/i.test(String(p.keyDerivation))) return null;
  const fmtOf = (v) => { const f = String(v || '').toLowerCase(); return f === 'utf8' ? 'text' : f; };
  const explicit = (f) => f === 'hex' || f === 'base64' || f === 'text';
  const kf = fmtOf(p.keyFormat);
  if (!explicit(kf) || !p.key) return null;
  const { aesCore, parseKey } = await import('../crypto/unifiedCrypto.js');
  const read = (v, f, label, sizes) => { try { return parseKey(v, { format: f, label, sizes }); } catch (e) { throw new StepError(e.message, ''); } };
  const key = read(p.key, kf, 'Key', [16, 24, 32]);
  if (![16, 24, 32].includes(key.length)) throw new StepError(`AES key must be 16, 24 or 32 bytes (got ${key.length})`, '');
  const ivLen = mode === 'GCM' ? 12 : 16;
  let iv = null;
  if (p.iv) {
    const f = fmtOf(p.ivFormat);
    if (!explicit(f)) return null;
    iv = read(p.iv, f, 'IV');
  }
  let aad;
  if (mode === 'GCM' && p.associatedData) {
    const f = fmtOf(p.aadFormat || 'text');
    if (!explicit(f)) return null;
    aad = read(p.associatedData, f, 'AAD');
  }
  if (op.id === 'aes_encrypt') {
    if (!iv) iv = globalThis.crypto.getRandomValues(new Uint8Array(ivLen));
    const ct = await aesCore('encrypt', mode, key, iv, data, { aad });
    const of = String(p.outputFormat || '').toLowerCase();
    const isDefault = env.paramIsDefault ? env.paramIsDefault(op.id, 'outputFormat', p.outputFormat) : !p.outputFormat;
    if (!isDefault && of === 'hex') return { value: `${bytesToHex(iv)}:${bytesToHex(ct)}`, notes: [], sourceText: null };
    if (!isDefault && of === 'base64') return { value: `${bytesToBase64(iv)}:${bytesToBase64(ct)}`, notes: [], sourceText: null };
    if (of === 'ciphertext') return { value: makeBytesValue(ct), notes: [], sourceText: null };
    const out = new Uint8Array(iv.length + ct.length); out.set(iv); out.set(ct, iv.length);
    return { value: makeBytesValue(out), notes: [], sourceText: null };
  }
  if (p.plainFormat && !/^(text|auto|)$/i.test(String(p.plainFormat))) return null;
  const useIv = iv || data.subarray(0, ivLen);
  // Raw output of AES Encrypt starts with the IV: drop it when it matches the IV field.
  const prefixed = iv && data.length > iv.length && iv.every((b, i) => data[i] === b);
  const ct = iv ? (prefixed ? data.subarray(iv.length) : data) : data.subarray(ivLen);
  let pt;
  try { pt = await aesCore('decrypt', mode, key, useIv, ct, { aad }); } catch (e) { throw new StepError(`AES decrypt failed: ${e.message}`, ''); }
  return { value: bytesToValue(pt), notes: [], sourceText: null };
}

// Decompressors and archive extractors share one rule: a visible "Max output
// (MB)" parameter (compressMaxOutputMB, default Auto = the run's memory
// budget). Expanding more than 1000:1 past 64 MB asks "Continue / first N MB
// / Cancel" (decompression bomb?); going over Max output stops with an error
// naming the parameter. Nothing is ever cut silently.
export const DECOMPRESS_RATIO = 1000;
const RATIO_FLOOR = 64 * 1024 * 1024;

/** Largest "Max output (MB)" this run can hold: the memory budget. */
export function decompressMaxAllowed(env = {}) {
  return env.memoryBudget || defaultMemoryBudget();
}

/** Output cap (bytes) from the op's "Max output (MB)" parameter (Auto = the budget). */
export function decompressCap(env = {}, params = {}) {
  const v = params.compressMaxOutputMB;
  const max = decompressMaxAllowed(env);
  if (v === undefined || v === null || String(v).trim() === '' || String(v).toLowerCase() === 'auto') return max;
  const mb = Number(v);
  if (!Number.isFinite(mb) || mb <= 0) throw new StepError(`"Max output (MB)" must be a positive number or empty for Auto (got "${v}")`, '');
  if (mb * MB > max && !env.allowLarge) throw new StepError(`"Max output (MB)" is ${mb} MB, more than the memory budget of this device (about ${Math.floor(max / MB)} MB) - Continue to try anyway`, '', { fix: CONTINUE_FIX, fixes: [CONTINUE_FIX] });
  return Math.floor(mb * MB);
}

const mbStr = (n) => `${Math.round(n / MB)} MB`;

/** Over Max output: names the parameter, offers the first N MB and/or a higher limit. */
export function decompressLimitError(cap, env, { entry = '', truncatable = true } = {}) {
  const max = decompressMaxAllowed(env);
  const fixes = [];
  if (truncatable) fixes.push({ param: 'decompressLimit', value: 'first', label: `Use the first ${mbStr(cap)}` });
  if (cap < max) fixes.push({ param: 'compressMaxOutputMB', value: '', label: `Raise Max output to Auto (${mbStr(max)})` });
  const what = entry ? `entry "${entry}": ` : '';
  const options = [cap < max ? `raise Max output (now ${mbStr(cap)}, Auto = ${mbStr(max)})` : '', truncatable ? `use the first ${mbStr(cap)}` : ''].filter(Boolean).join(' or ');
  return new StepError(`${what}decompressed size exceeds Max output (${mbStr(cap)})${options ? ` - ${options}` : ''}`, '', { fix: fixes[0] || null, fixes });
}

/** Expansion past DECOMPRESS_RATIO: a warning with Continue / first N MB. */
function decompressRatioError(inLen, soft, entry) {
  const fixes = [CONTINUE_FIX, { param: 'decompressLimit', value: 'first', label: `Use the first ${mbStr(soft)}` }];
  return new StepError(`${entry ? `entry "${entry}": ` : ''}expands more than ${DECOMPRESS_RATIO}:1 (over ${mbStr(soft)} from ${inLen.toLocaleString('en-US')} bytes) - decompression bomb? Continue, use the first ${mbStr(soft)}, or Cancel`, '', { fix: fixes[0], fixes });
}

const GUARD_KIND = { gzip_decompress: 'gzip', deflate_decompress: 'deflate', zstd_decompress: 'zstd', zlib_inflate: 'deflate', raw_inflate: 'raw' };

function guardDecompress(op, value, params, env) {
  let bytes;
  try { bytes = isBytesValue(value) ? value.bytes : looseBytes(value); } catch { return null; }
  if (!bytes || !bytes.length) return null;
  const cap = decompressCap(env, params);
  const first = params.decompressLimit === 'first';
  // Bomb check: a softer limit at a high expansion ratio unless confirmed.
  const ratioCap = Math.max(RATIO_FLOOR, bytes.length * DECOMPRESS_RATIO);
  const soft = !env.allowLarge && ratioCap < cap ? ratioCap : cap;
  const limit = first ? Math.min(soft, cap) : soft;
  // Plain decompressors keep the streamed output and return it (one decode
  // pass, no text round trip); ops with format / report options run themselves.
  const plain = op.id === 'gzip_decompress' || op.id === 'deflate_decompress' || op.id === 'zstd_decompress';
  const keep = first || plain || bytes.length > LARGE_INPUT;
  const r = op.id === 'unzip_extract'
    ? guardZip(bytes, limit, params.zipEntryName, keep)
    : guardStream(GUARD_KIND[op.id] || 'deflate', bytes, limit, keep);
  if (!r) return null;
  const entry = op.id === 'unzip_extract' ? r.name : '';
  if (r.over && !first) throw soft < cap ? decompressRatioError(bytes.length, soft, entry) : decompressLimitError(cap, env, { entry });
  if (!r.over && !keep) return null; // fits: the operation runs as usual
  if (!r.over && !plain && op.id !== 'unzip_extract' && !first) return null;
  const out = r.bytes || new Uint8Array(0);
  const asHex = op.id === 'unzip_extract' && String(params.archiveExtractAs || '').toLowerCase() === 'hex';
  if (op.id === 'unzip_extract' && !r.over && !first) return null;
  // ZIP: the chosen entry may fit while another one is the bomb - it is complete then.
  const cut = r.over && (op.id !== 'unzip_extract' || r.entryOver);
  return { value: asHex ? bytesToHex(out) : bytesToValue(out), notes: cut ? [`decompressed output cut at ${mbStr(limit)} as chosen (the stream is larger)`] : [], sourceText: null };
}

// A bytes value wired into a parameter (Graph parameter ports) is delivered in
// the form the parameter's own format control declares - never as data-URL
// text the op would read as a password or key string.
export function adaptParamBytes(op, params) {
  let out = params;
  for (const [k, v] of Object.entries(params || {})) {
    if (!isBytesValue(v)) continue;
    if (out === params) out = { ...params };
    const def = paramDef(op.id, k);
    const fp = def && def.fileFormatParam;
    const fdef = fp ? paramDef(op.id, fp) : null;
    const opts = fdef && Array.isArray(fdef.options) ? fdef.options.map((o) => (typeof o === 'object' ? o.value : o)) : [];
    const mode = def && def.file ? String(def.file).toLowerCase() : '';
    if (opts.includes('hex')) { out[k] = bytesToHex(v.bytes); out[fp] = 'hex'; }
    else if (opts.includes('base64')) { out[k] = bytesToBase64(v.bytes); out[fp] = 'base64'; }
    else if (opts.includes('file')) { out[k] = bytesToDataUrl(v.bytes, v.mime); out[fp] = 'file'; }
    // no format control: the parameter's declared file form (what an attachment always became)
    else if (mode === 'hex') out[k] = bytesToHex(v.bytes);
    else if (mode === 'dataurl') out[k] = `data:${v.mime || 'application/octet-stream'}${v.name ? `;name=${encodeURIComponent(v.name)}` : ''};base64,${bytesToBase64(v.bytes)}`;
    else if (mode === 'base64' || mode === 'auto') out[k] = bytesToBase64(v.bytes);
    else {
      const t = utf8DecodeStrict(v.bytes);
      if (t === null) throw new StepError(`parameter "${(def && def.label) || k}" cannot take binary data (it has no format setting) - convert it to text or hex first`, '');
      out[k] = t;
    }
  }
  return out;
}

export async function callOperation(op, value, params, env = {}) {
  // Ambiguous typed input (valid as hex and Base64): the first reading runs,
  // the other is tried if it fails; either way a note says which was used.
  const amb = {};
  const runNotes = [];
  try {
    const r = await withStepNotes(runNotes, () => callOperationOnce(op, value, params, { ...env, _amb: amb }));
    if (amb.note) r.notes.unshift(amb.note);
    r.notes.push(...runNotes);
    return r;
  } catch (e) {
    if (!amb.alt || e instanceof CancelledError) throw e;
    const altNotes = [];
    let r;
    try { r = await withStepNotes(altNotes, () => callOperationOnce(op, amb.alt, params, env)); } catch { throw e; }
    r.notes.unshift(amb.altNote);
    r.notes.push(...altNotes);
    return r;
  }
}

async function callOperationOnce(op, value, params, env = {}) {
  installBytesBridge();
  params = adaptParamBytes(op, params || {});
  const plan = operationPlan(op, params || {});
  const notes = [];
  if (AEAD_REPORT_DECRYPT.has(op.id) && typeof value === 'string') {
    const r = parseCipherReport(value);
    if (r) {
      value = r.ciphertext;
      if (r.nonce && (plan.params.nonce === undefined || plan.params.nonce === '')) plan.params = { ...plan.params, nonce: r.nonce };
    }
  }
  // Large byte inputs: direct byte paths (no text conversion of the data).
  if (isBytesValue(value) && value.bytes.length > LARGE_INPUT) {
    if (op.id === 'aes_encrypt' || op.id === 'aes_decrypt') {
      const r = await aesLargeBytes(op, value.bytes, params || {}, env);
      if (r) return r;
    }
    if (op.id === 'gzip_compress') return { value: makeBytesValue(await gzipLarge(value.bytes)), notes, sourceText: null };
  }
  // Ops without a byte path: refuse up front, with the limit, instead of
  // failing after a long run.
  const lim = SIZE_LIMITS[op.id];
  if (lim && (isBytesValue(value) ? value.bytes.length : typeof value === 'string' ? value.length : 0) > lim) {
    const n = isBytesValue(value) ? value.bytes.length : value.length;
    throw new StepError(`${op.name} handles inputs up to ${Math.round(lim / MB)} MB in the browser; this input is ${(n / MB).toFixed(1)} MB`, '');
  }
  // Decompression bombs: count the output before the op inflates it all.
  if (DECOMPRESS_GUARDED.has(op.id)) {
    const r = guardDecompress(op, value, params || {}, env);
    if (r) return r;
  }
  // Every other decompressor with a "Max output (MB)" parameter: same default and bound.
  if ((op.params || []).includes('compressMaxOutputMB')) {
    const cap = decompressCap(env, params || {});
    params = { ...(params || {}), compressMaxOutputMB: cap / MB };
    plan.params = { ...plan.params, compressMaxOutputMB: cap / MB };
    env = { ...env, decompressCapBytes: cap };
  }
  // Empty in, empty out for byte transforms (no padding block, no "000000").
  if (EMPTY_PASSTHROUGH(op) && String((params || {}).teaPadding || '').toLowerCase() !== 'pkcs7' && (isBytesValue(value) ? value.bytes.length === 0 : value === '')) {
    return { value: isBytesValue(value) ? makeBytesValue(new Uint8Array(0)) : '', notes, sourceText: null };
  }
  // A data URL of an image / audio (text from an earlier step or pasted) into a
  // media op: the file it encodes.
  if (typeof value === 'string' && (IMAGE_CARRIER_OPS.has(op.id) || AUDIO_CARRIER_OPS.has(op.id)) && /^\s*data:(image|audio)\//.test(value.slice(0, 64))) {
    const du = dataUrlToBytesValue(value.trim());
    if (du) value = du;
  }
  // Typed text is text: ops that read raw data get its UTF-8 bytes (a pasted
  // data URL is the file it encodes) instead of guessing hex / Base64.
  if (typeof value === 'string' && value !== '') {
    if (TEXT_IS_DATA_OPS.has(op.id)) value = dataUrlToBytesValue(value.trim()) || makeBytesValue(utf8Encode(value));
    else if (isHexNative(op, plan.params) && env.typedInput && env.inputTextExplicit) {
      // Input explicitly set to Text: the text's bytes, even when it looks like hex.
      value = makeBytesValue(utf8Encode(value));
    } else if (isHexNative(op, plan.params) && looksLikeHexText(value)) {
      // Untouched Input mode: typed hex is read as hex (guide recipes), said on every run.
      if (env.typedInput) notes.push(READ_AS_HEX_NOTE);
    } else if (isHexNative(op, plan.params)) {
      // Hex-native ops read typed hex as hex (guide recipes); other typed text
      // is an error unless Input was explicitly set to Text (then its bytes).
      if (env.typedInput && !env.inputTextExplicit) {
        const preview = value.length > 24 ? `${value.slice(0, 24)}...` : value;
        throw new StepError(`expects hex input; "${preview}" is not hex - switch Input to Text to use the text's bytes`, '');
      }
      value = makeBytesValue(utf8Encode(value));
    }
  }
  // Bitwise ops given bytes: the data input goes over as raw bytes; their
  // "format" parameter keeps applying to the key / second input only.
  let bitwiseBytes = false;
  if (isBytesValue(value) && BITWISE_BYTES_OPS.has(op.id)) { value = value.bytes; bitwiseBytes = true; }
  // TEA family: the input / output encoding follows teaFormat (hex / base64 / text).
  if (/^x{0,2}tea_(en|de)crypt$/.test(op.id)) {
    const tf = String((params || {}).teaFormat || 'hex').toLowerCase();
    plan.repr = tf === 'base64' ? 'base64' : tf === 'text' ? 'latin1' : 'hex';
  }
  // TEA family padding: "pkcs7" pads to 8-byte blocks before encrypting and
  // removes it after decrypting; "zero" (the module's own, kept for existing
  // recipes) is the default when the parameter is absent.
  const teaPkcs7 = /^x{0,2}tea_(en|de)crypt$/.test(op.id) && String((params || {}).teaPadding || '').toLowerCase() === 'pkcs7';
  if (teaPkcs7 && /encrypt$/.test(op.id)) {
    const b = valueToBytes(value);
    const n = 8 - (b.length % 8);
    const padded = new Uint8Array(b.length + n); padded.set(b); padded.fill(n, b.length);
    value = makeBytesValue(padded);
  }
  // AES Key Unwrap, typed text: read per its "wrapped key format"; Auto
  // refuses text that is valid as both hex and Base64 instead of guessing.
  if (op.id === 'aes_key_unwrap' && typeof value === 'string' && plan.params.wrappedFormat) {
    const f = String(plan.params.wrappedFormat).toLowerCase();
    const t = value.trim().replace(/\s+/g, '');
    const isHex = t.length > 0 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t);
    const isB64 = t.length > 0 && t.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(t);
    if (f === 'hex') { if (!isHex) throw new StepError('the wrapped key is not valid hex (Wrapped key format is Hex)', ''); value = makeBytesValue(hexToBytes(t)); }
    else if (f === 'base64') { try { value = makeBytesValue(base64ToBytes(t)); } catch { throw new StepError('the wrapped key is not valid Base64 (Wrapped key format is Base64)', ''); } }
    else if (isHex && isB64) {
      // Assume visibly, never block: hex first; Base64 is tried if hex does not unwrap.
      const hb = hexToBytes(t); const bb = base64ToBytes(t);
      value = makeBytesValue(hb);
      if (env._amb) { env._amb.alt = makeBytesValue(bb); env._amb.note = `wrapped key read as hex (${hb.length} bytes); also valid as Base64 (${bb.length} bytes)`; env._amb.altNote = `wrapped key read as Base64 (${bb.length} bytes) - the hex reading did not unwrap`; }
    } else if (isHex) value = makeBytesValue(hexToBytes(t));
    else if (isB64) value = makeBytesValue(base64ToBytes(t));
  }
  // Symmetric decryptors, typed ciphertext with the ciphertext format left at
  // its default: text valid as both hex and Base64 is an error naming the
  // choices; text valid in one reading is read that way. An explicitly chosen
  // format is followed by the op itself.
  if (typeof value === 'string' && DECRYPT_BYTES[op.id] && op.id !== 'aes_decrypt' && op.id !== 'aes_key_unwrap' && (op.params || []).includes('outputFormat')) {
    const fv = plan.params.outputFormat;
    const isDefault = env.paramIsDefault ? env.paramIsDefault(op.id, 'outputFormat', fv) : (fv === undefined || fv === '');
    const t = value.trim().replace(/\s+/g, '');
    if (isDefault && t) {
      const isHex = t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t);
      const isB64 = t.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(t);
      // Typed by the user: never guess. From an earlier step (an encryptor's
      // explicitly chosen text output): hex when it is hex, else Base64.
      if (isHex && isB64 && env.typedInput && env._amb) {
        // Assume visibly, never block: hex first; Base64 is tried if hex does not decrypt.
        const bb = base64ToBytes(t);
        env._amb.alt = makeBytesValue(bb);
        env._amb.note = `input read as hex (${t.length / 2} bytes); also valid as Base64 (${bb.length} bytes)`;
        env._amb.altNote = `input read as Base64 (${bb.length} bytes) - the hex reading did not decrypt`;
      }
      if (isHex) value = makeBytesValue(hexToBytes(t));
      else if (isB64) value = makeBytesValue(base64ToBytes(t));
    }
  }
  // A decryptor given bytes uses them as the ciphertext, whatever its
  // ciphertext-format parameter says (that parameter is for text input).
  if (isBytesValue(value) && DECRYPT_BYTES[op.id]) {
    const d = DECRYPT_BYTES[op.id];
    plan.params = { ...plan.params, ...d.params };
    plan.repr = d.repr;
    if (OUTPUT_FROM_FORMAT.has(op.id) && d.params.outputFormat) plan.out = d.params.outputFormat;
    value = d.repr === 'hex' ? bytesToHex(value.bytes) : value.bytes;
  }
  // Large byte inputs to hashes: incremental, yielding, cancellable.
  if (isBytesValue(value) && value.bytes.length > LARGE_INPUT && CHUNKED_HASH[op.id]) {
    const tick = async (done, total) => {
      if (env.signal && env.signal.aborted) throw new CancelledError();
      if (env.onProgress) env.onProgress({ done: 0, total: null, opName: op.name, bytesDone: Math.min(done, total), bytesTotal: total });
      await yieldNow();
    };
    return { value: await CHUNKED_HASH[op.id](value.bytes, plan.params, { tick }), notes };
  }
  // A large text result of an earlier step into a byte encoder: encode its
  // UTF-8 bytes in slices (same output, no giant intermediates).
  if (typeof value === 'string' && value.length > LARGE_INPUT && !env.typedInput && BYTES_IMPL[op.id] && ENCODE_RATIO[op.id]) {
    value = makeBytesValue(new TextEncoder().encode(value));
  }
  // Large byte inputs to Base64 / hex encode: in chunks with yields.
  if (isBytesValue(value) && value.bytes.length > LARGE_INPUT && (op.id === 'base64_encode' || op.id === 'hex_encode')) {
    const b = value.bytes; const CH = 3 * 256 * 1024; const parts = [];
    for (let i = 0; i < b.length; i += CH) {
      const c = b.subarray(i, i + CH);
      parts.push(op.id === 'hex_encode' ? bytesToHex(c) : bytesToBase64(c));
      if (env.signal && env.signal.aborted) throw new CancelledError();
      if (env.onProgress) env.onProgress({ done: 0, total: null, opName: op.name, bytesDone: Math.min(i + CH, b.length), bytesTotal: b.length });
      await yieldNow();
    }
    return { value: parts.join(''), notes, sourceText: null };
  }
  const adapted = (value instanceof Uint8Array || (typeof value === 'string' && DECRYPT_BYTES[op.id] && plan.repr === 'hex'))
    ? { input: value, notes: [] } : await adaptInput(value, op, env, plan.repr);
  adapted.notes.forEach((n) => notes.push(n));
  const carrier = adapted.carrier ? adapted.input : null;
  const inputText = typeof adapted.input === 'string' ? adapted.input : '';
  let raw;
  bridge.depth++;
  if (carrier !== null) bridge.carriers.set(carrier, value.bytes);
  const captures = bridge.captures;
  const decodedErrorText = bridge.decodedErrorText;
  try {
    raw = adapted.impl ? adapted.impl(adapted.input, plan.params) : await env.invoke(op, adapted.input, plan.params);
  } catch (e) {
    if (e instanceof CancelledError) throw e;
    const original = e && e.details ? e.details : (e && e.message !== undefined ? String(e.message) : String(e));
    // AES Decrypt reads typed ciphertext as hex or Base64 itself; when that
    // fails and the text is valid as both, name the choice (as other decryptors do).
    // (AES Decrypt tries the hex and Base64 readings itself; its error is reported as is.)
    // safeMessage: a value-free form of the error (sizes / formats only), shown
    // even when the input is secret-derived (Graph). Carried through as-is.
    throw new StepError(e instanceof StepError ? e.message : explainError(original, inputText), original, { safeMessage: e && typeof e.safeMessage === 'string' ? e.safeMessage : undefined });
  } finally {
    bridge.depth--;
    if (carrier !== null) bridge.carriers.delete(carrier);
    if (bridge.depth === 0) { bridge.captures = new Map(); bridge.decodedErrorText = new Set(); }
  }
  const norm = normalizeResult(raw);
  if (norm.error !== undefined) throw new StepError(explainError(norm.error, inputText), norm.error);
  let out = norm.value;
  // Image / audio tools return the picture or sound itself: a data URL or a
  // raw "SIMG1:" / "SWAV1:" carrier becomes a bytes value (image/png, audio/wav)
  // that the next image op reads and the Output panel previews.
  if (typeof out === 'string' && (IMAGE_CARRIER_OPS.has(op.id) || AUDIO_CARRIER_OPS.has(op.id) || /^data:(image|audio)\//.test(out))) {
    const media = await mediaOutputToBytes(out);
    if (media) out = media;
  }
  if (op.id === 'asn1_der_decode' && typeof out === 'string' && out === adapted.input && out !== '') {
    // Not an OCTET STRING (a certificate, key, signature ...): show the DER tree.
    const tv = env.getOp ? env.getOp('asn1_tree_view') : null;
    let tree = null;
    if (tv && env.invoke && /^[0-9a-fA-F]+$/.test(out)) {
      try { const r = normalizeResult(await env.invoke(tv, bytesToDataUrl(hexToBytes(out), 'application/octet-stream'), {})); if (r.error === undefined && typeof r.value === 'string') tree = r.value; } catch { tree = null; }
    }
    if (tree !== null) { out = tree; notes.push('not a DER OCTET STRING (tag 04): showing the ASN.1 tree'); }
    else notes.push('not a DER OCTET STRING (tag 04): passed through unchanged - X.509 Certificate Parser reads certificates');
  }
  let sourceText = null;
  if (typeof out === 'string') {
    // Out of band: text that came out of decoded data (TextDecoder inside the
    // op) is data, whatever it starts with. With a forced binary output format
    // (data URL / hex) a successful result can never start with "Error".
    const fromData = DATA_PRODUCER_TYPES.has(op.type) && !plan.out && decodedErrorText.has(out);
    const em = errorTextMessage(op, out, { fromData });
    if (em !== null && env.decompressCapBytes && /output limit of .* reached/.test(em)) throw decompressLimitError(env.decompressCapBytes, env, { truncatable: false });
    if (em !== null) throw new StepError(explainError(em, inputText), out);
    // A forced binary output format (data URL / hex ...) that came back as
    // "Error ..." text is the op's error report, never data.
    if (plan.out && ERROR_TEXT_RE.test(out) && !readBack(plan.out, out)) throw new StepError(explainError(out.replace(ERROR_TEXT_RE, ''), inputText), out);
    // {"error": "..."} JSON returned as the result is a failure as well.
    const je = jsonErrorText(out);
    if (je !== null) throw new StepError(explainError(je, inputText), out);
    if (CHECK_FAILED_RE.test(out)) notes.push('check failed: the result says the verification did not pass');
    let bytes = captures.get(out) || null;
    // Ciphertext is bytes unless a text output format was explicitly chosen
    // (then the step's output is that text, which the decryptor accepts).
    if (!bytes && CIPHERTEXT_OPS.has(op.id)) {
      const f = String(plan.params.outputFormat ?? '').toLowerCase();
      const isDefault = env.paramIsDefault ? env.paramIsDefault(op.id, 'outputFormat', plan.params.outputFormat) : true;
      // A raw format is the bytes themselves: never re-read them as hex / Base64 text.
      if (RAW_FORMATS.has(f)) bytes = readBack('latin1', out);
      else if (isDefault) bytes = readBackCipher(out);
    }
    if (!bytes && plan.out) bytes = readBack(plan.out, out);
    if (!bytes && bitwiseBytes) bytes = readBack('hex', out);
    // Hex in (from bytes) -> hex out: the result is bytes as well.
    // (only ops whose own output is hex: decompressors return decoded data, never re-read)
    // An explicitly chosen text output format (Hex / Base64) stays text.
    const explicitTextOut = /^(hex|base64)$/i.test(String((params || {}).outputFormat || '')) && env.paramIsDefault && !env.paramIsDefault(op.id, 'outputFormat', params.outputFormat);
    if (!bytes && isBytesValue(value) && plan.repr === 'hex' && isHexNative(op, plan.params) && !explicitTextOut) bytes = readBack('hex', out);
    if (!bytes && isBytesValue(value) && plan.repr === 'base64' && /^x{0,2}tea_(en|de)crypt$/.test(op.id)) bytes = readBack('base64', out);
    if (!bytes && carrier !== null && DATA_TYPES.has(op.type) && /^[\u0000-ÿ]*$/.test(out) && /[\u0080-ÿ]/.test(out)) bytes = latin1ToBytes(out);
    if (!bytes) {
      const rec = recoverBytes(op, adapted.input, out);
      if (rec) { bytes = rec.value.bytes; rec.notes.forEach((n) => notes.push(n)); }
    }
    if (bytes) {
      // Keep the op's own text form when it was a natural encoding (hex), for
      // string-only consumers (chainOperations / CLI / API).
      sourceText = plan.out === 'hex' && plan.params === params ? out : null;
      // Compressors / encryptors / archivers produce bytes, always; only
      // decoded / decompressed / decrypted data may read as text again.
      out = isBinaryProducer(op) ? makeBytesValue(bytes) : bytesToValue(bytes);
    }
  }
  if (teaPkcs7 && /decrypt$/.test(op.id)) {
    const b = valueToBytes(out);
    const n = b.length ? b[b.length - 1] : 0;
    if (!b.length || n < 1 || n > 8 || n > b.length || !b.subarray(b.length - n).every((x) => x === n)) throw new StepError('PKCS#7 padding is not valid (wrong key, or the data was not encrypted with PKCS#7 padding)', '');
    out = bytesToValue(b.subarray(0, b.length - n));
  }
  const inLen = isBytesValue(value) ? value.bytes.length : value instanceof Uint8Array ? value.length : String(value ?? '').length;
  const outEmpty = isBytesValue(out) ? out.bytes.length === 0 : out === '';
  if (inLen > 0 && outEmpty) notes.push('produced no output');
  return { value: out, notes, sourceText };
}

// ---------------------------------------------------------------------------
// Result normaliser
// ---------------------------------------------------------------------------
const humanKey = (k) => String(k)
  .replace(/_/g, ' ')
  .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
  .replace(/^./, (c) => c.toUpperCase());

function scalarText(v) {
  if (v instanceof Uint8Array) return bytesToHex(v);
  if (ArrayBuffer.isView(v)) return Array.from(v).join(', ');
  if (typeof v === 'bigint') return v.toString();
  if (v === null || v === undefined) return '';
  if (typeof v === 'object') {
    try { return JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x instanceof Uint8Array ? bytesToHex(x) : x), 2); } catch { return String(v); }
  }
  return String(v);
}

/** Labelled multi-line report for a plain object. */
export function objectReport(obj) {
  const lines = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || typeof v === 'function') continue;
    const label = humanKey(k);
    const text = scalarText(v);
    if (text.includes('\n')) lines.push(`${label}:`, text);
    else lines.push(`${label}: ${text}`);
  }
  return lines.join('\n');
}

export const FORK_SEPARATOR = '\n-----\n';

function isByteResultObject(o) {
  // { result: Uint8Array, hex, text, bytes, length/positions }: one byte array
  // and its representations (bitwise / shift / rotate ops).
  if (!(o.result instanceof Uint8Array)) return false;
  const allowed = new Set(['result', 'hex', 'text', 'bytes', 'length', 'positions', 'operation', 'format']);
  return Object.keys(o).every((k) => allowed.has(k));
}

/**
 * Turn whatever an op returned into { value } (string or bytes value) or
 * { error } (string message). Never throws.
 */
export function normalizeResult(raw) {
  if (typeof raw === 'string') return { value: raw };
  if (raw === null || raw === undefined) return { value: '' };
  if (typeof raw === 'boolean' || typeof raw === 'number' || typeof raw === 'bigint') return { value: String(raw) };
  if (raw instanceof Uint8Array) return { value: makeBytesValue(raw) };
  if (raw instanceof ArrayBuffer) return { value: makeBytesValue(new Uint8Array(raw)) };
  if (ArrayBuffer.isView(raw)) {
    if (raw instanceof Uint8ClampedArray || raw instanceof Int8Array) return { value: makeBytesValue(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)) };
    return { value: Array.from(raw).join(', ') };
  }
  if (isBytesValue(raw)) return { value: raw };
  if (raw instanceof Error) return { error: raw.message || String(raw) };
  if (Array.isArray(raw)) {
    const parts = raw.map((x) => {
      const n = normalizeResult(x);
      if (n.error) return `Error: ${n.error}`;
      return isBytesValue(n.value) ? valueToDisplayString(n.value) : n.value;
    });
    return { value: parts.join(FORK_SEPARATOR) };
  }
  if (typeof raw === 'object') {
    const keys = Object.keys(raw);
    if (typeof raw.error === 'string' || (raw.error && typeof raw.error.message === 'string')) {
      const others = keys.filter((k) => k !== 'error' && raw[k] !== undefined && raw[k] !== null && raw[k] !== '');
      if (others.length === 0 || raw.success === false || raw.ok === false) {
        return { error: typeof raw.error === 'string' ? raw.error : raw.error.message };
      }
    }
    if (isByteResultObject(raw)) return { value: makeBytesValue(raw.result) };
    return { value: objectReport(raw) };
  }
  return { value: String(raw) };
}

// "Error: ..." results. Failure is signalled out of band: a thrown error or an
// {error} object always fails the step. A string result counts as a failure
// only for operations known to report errors as text (ERROR_TEXT_OPS, generated
// by scripts/gen-error-text-ops.py), and never when the op is a data producer
// (decode / decrypt / decompress / encode / hash / cipher) whose output came
// out of decoded data or a forced binary format (see callOperation).
const ERROR_TEXT_RE = /^Error(?: \([\w .-]+\))?:\s*/;
export const DATA_PRODUCER_TYPES = new Set(['decode', 'encode', 'hash', 'compression', 'crypto', 'cipher']);

/** Message when an op returned an error report as its text, else null. */
export function errorTextMessage(op, s, ctx = {}) {
  if (typeof s !== 'string' || !ERROR_TEXT_RE.test(s)) return null;
  if (!op || !ERROR_TEXT_OPS.has(op.id)) return null;
  if (ctx.fromData) return null;
  return s.replace(ERROR_TEXT_RE, '').trim() || 'the operation reported an error without a reason';
}

// ---------------------------------------------------------------------------
// Readable errors
// ---------------------------------------------------------------------------
function firstInvalidBase64(s) {
  const text = String(s ?? '');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (!/[A-Za-z0-9+/=\s\-_]/.test(c)) return { pos: i + 1, ch: c };
  }
  return null;
}

function lineCol(text, pos) {
  let line = 1, col = 1;
  for (let i = 0; i < pos && i < text.length; i++) {
    if (text[i] === '\n') { line++; col = 1; } else col++;
  }
  return { line, col };
}

const showCh = (c) => {
  const code = c.codePointAt(0);
  return code < 0x20 || code === 0x7f ? `\\x${code.toString(16).padStart(2, '0')}` : c;
};

/**
 * Map an engine / library error to a readable reason. `input` is the text the
 * op received (when it was a string) so positions can be reported.
 */
const FIELD_NAMED_RE = /\b(salt|iv|nonce|key|kek|secret|tag|aad|associated data|password|passphrase|seed|signature|counter|pepper|mac|hmac|second operand|key material|wrapped key|public|private|certificate|modulus|exponent)\b/i;

export function explainError(rawMessage, input) {
  let msg = String(rawMessage ?? '').trim();
  // Strip the catalogue wrapper and repeated operation prefixes.
  msg = msg.replace(/^Failed to apply [^:]+:\s*/, '');
  const text = typeof input === 'string' ? input : '';
  // A message about a named parameter (Salt, IV, Key ...) is the op's own
  // precise report: never relabel it as a problem with the input.
  const fieldNamed = FIELD_NAMED_RE.test(msg);
  if (!fieldNamed && (/not correctly encoded|invalid character.*atob|atob/i.test(msg) || /The string to be decoded/i.test(msg))) {
    const bad = firstInvalidBase64(text);
    if (bad) return `the input is not valid Base64: character "${showCh(bad.ch)}" at position ${bad.pos} is outside the Base64 alphabet`;
    const len = text.replace(/[\s=]/g, '').length;
    if (len % 4 === 1) return `the input is not valid Base64: ${len} characters cannot form whole bytes (one too many or one missing)`;
    // The input itself reads as Base64: the failure was elsewhere, keep the op's words.
    return text.trim() ? msg : 'the input is not valid Base64';
  }
  let m = /in JSON at position (\d+)/i.exec(msg) || /JSON[^]*?position (\d+)/i.exec(msg);
  if (!m && /invalid JSON|not valid JSON/i.test(msg)) return msg; // already a readable report from the op
  if (m || /JSON/i.test(msg) && /Unexpected|Expected|Bad control|Unterminated/i.test(msg)) {
    const lc = /\(line (\d+) column (\d+)\)/.exec(msg);
    if (lc) return `the input is not valid JSON (line ${lc[1]}, column ${lc[2]}): ${msg.replace(/\s*\(line \d+ column \d+\)/, '').replace(/ in JSON at position \d+/, '')}`;
    if (m && text) {
      const { line, col } = lineCol(text, parseInt(m[1], 10));
      return `the input is not valid JSON (line ${line}, column ${col}): ${msg.replace(/ in JSON at position \d+.*$/, '')}`;
    }
    if (/Unexpected end of JSON/i.test(msg)) return 'the input is not valid JSON: it ends before the JSON value is complete';
    return `the input is not valid JSON: ${msg}`;
  }
  if (/Cannot read propert(y|ies) of (null|undefined)|is not a function|is not iterable|undefined is not an object|null is not an object|Cannot convert undefined or null/i.test(msg)) {
    return 'the input does not have the structure this operation expects';
  }
  if (!fieldNamed && /hex/i.test(msg) && !/base ?64/i.test(msg) && /(invalid|not valid|odd|must be)/i.test(msg) && text) {
    const i = Array.from(text).findIndex((c) => !/[0-9a-fA-F\s:,x\\-]/.test(c));
    if (i >= 0) return `the input is not valid hex: character "${showCh(Array.from(text)[i])}" at position ${i + 1} is not a hex digit`;
    if (text.replace(/[^0-9a-fA-F]/g, '').length % 2) return 'the input is not valid hex: odd number of hex digits';
  }
  if (/Maximum call stack|Invalid array length|Array buffer allocation failed|out of memory/i.test(msg)) {
    return 'the input is too large for this operation';
  }
  if (/operation-specific reason|OperationError/i.test(msg)) {
    return 'decryption or verification failed (wrong key, IV or tag, or corrupted data)';
  }
  if (!msg || /^(undefined|null|\[object Object\])$/.test(msg)) return 'the operation failed without giving a reason';
  msg = msg.replace(/:\s*(undefined|null)$/i, '').replace(/:\s*$/, '');
  if (!msg) return 'the operation failed without giving a reason';
  return msg;
}

/** Error carrying a readable message plus the original engine text. */
export class StepError extends Error {
  constructor(message, details, info = {}) {
    super(message);
    this.name = 'StepError';
    this.details = details;
    Object.assign(this, info);
  }
}

// ---------------------------------------------------------------------------
// Recipe statistics and the loop cap check (before running)
// ---------------------------------------------------------------------------
export const isLoopStep = (s) => !!s && s.kind === 'loop';

/**
 * Count a recipe without running it. forEach items are counted from `input`
 * when the loop is the first step (its input is known); otherwise unknown.
 * Returns { topLevel, operations, iterations, iterationsKnown, opRuns, opRunsKnown }.
 */
export function analyseRecipe(steps, input) {
  const list = Array.isArray(steps) ? steps : [];
  let operations = 0;
  const countOps = (arr) => { for (const s of arr) { if (isLoopStep(s)) countOps(s.steps || []); else operations++; } };
  countOps(list);
  let known = true;
  const walk = (arr, firstInput) => {
    // returns { iter, runs } for one pass over arr
    let iter = 0, runs = 0;
    arr.forEach((s, idx) => {
      if (!isLoopStep(s)) { runs += 1; return; }
      const inner = walk(s.steps || [], undefined);
      let times;
      if ((s.mode || 'repeat') === 'forEach') {
        if (idx === 0 && typeof firstInput === 'string') {
          const d = s.delimiter === undefined ? '\n' : String(s.delimiter);
          times = d === '' ? Array.from(firstInput).length : firstInput.split(d).length;
        } else if (idx === 0 && isBytesValue(firstInput)) {
          const t = valueToText(firstInput);
          const d = s.delimiter === undefined ? '\n' : String(s.delimiter);
          times = d === '' ? Array.from(t).length : t.split(d).length;
        } else { known = false; times = 1; }
      } else {
        times = parseInt(s.times, 10);
        if (!Number.isFinite(times) || times < 0) times = 0;
      }
      iter += times + times * inner.iter;
      runs += times * inner.runs;
    });
    return { iter, runs };
  };
  const r = walk(list, input);
  return { topLevel: list.length, operations, iterations: r.iter, iterationsKnown: known, opRuns: r.runs, opRunsKnown: known };
}

/** Rough duration for a work factor, e.g. 167772 -> "about 47 hours". */
export function humanDuration(sec) {
  if (sec < 90) return `about ${Math.max(1, Math.round(sec))} s`;
  if (sec < 5400) return `about ${Math.round(sec / 60)} minutes`;
  if (sec < 172800) return `about ${Math.round(sec / 3600)} hours`;
  return `about ${Math.round(sec / 86400)} days`;
}

/**
 * Warnings for expensive work factors, before running (the run itself is in
 * the worker and can be cancelled). Estimates are for this browser engine.
 */
export function estimateRecipeCost(steps) {
  const notes = [];
  const walk = (arr) => {
    for (const s of arr || []) {
      if (isLoopStep(s)) { walk(s.steps); continue; }
      const p = (s && s.params) || {};
      if (s.id === 'bcrypt_hash' || s.id === 'php_bcrypt_hash') {
        const r = parseInt(p.rounds, 10);
        if (r >= 14) notes.push(`bcrypt rounds ${r} is ${humanDuration(0.08 * 2 ** (r - 10))}`);
      } else if ((s.id === 'scrypt_hash' || s.id === 'scrypt_derive')) {
        const N = parseInt(p.N, 10) || 16384, r = parseInt(p.r, 10) || 8, par = parseInt(p.p, 10) || 1;
        const sec = 0.1 * (N / 16384) * (r / 8) * par;
        if (sec > 10) notes.push(`scrypt N=${N} r=${r} p=${par} is ${humanDuration(sec)} and needs ${Math.round((128 * N * r) / 1048576)} MB`);
      } else if (s.id === 'pbkdf2_derive') {
        const it = parseInt(p.iterations, 10) || 0;
        if (it > 5e6) notes.push(`PBKDF2 ${it.toLocaleString('en-US')} iterations is ${humanDuration(it / 1e6)}`);
      }
    }
  };
  walk(steps);
  return notes;
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------
export const DEFAULT_MAX_ITERATIONS = 10000;

// ---------------------------------------------------------------------------
// Memory budget. Live values are measured (strings 2 bytes per character,
// bytes values at their byte length); step outputs are estimated before a
// step runs, so a recipe that would exhaust memory stops with a clear error
// instead of crashing the page.
// ---------------------------------------------------------------------------
export const MB = 1024 * 1024;

// Memory budget of a run: about half of the device memory (navigator.deviceMemory,
// which browsers report up to 8 GB), capped by what the browser grants (the JS
// heap limit where known, and the worker's allocation probe passed in as
// env.memoryBudget). It is an estimate for warnings, not a hard refusal: a
// step over it asks "Continue / Cancel"; only a real allocation failure stops.
let grantedCap = 0;
/** The worker's probe result (largest buffer the browser actually allocated). */
export function setGrantedMemory(bytes) { grantedCap = bytes > 0 ? bytes : 0; }

export function defaultMemoryBudget() {
  const dm = typeof navigator !== 'undefined' && navigator && Number(navigator.deviceMemory);
  let budget = dm ? Math.floor((dm * 1024 * MB) / 2) : 2048 * MB;
  const heap = typeof performance !== 'undefined' && performance && performance.memory && performance.memory.jsHeapSizeLimit;
  if (heap) budget = Math.min(budget, Math.floor(heap * 0.9));
  if (grantedCap) budget = Math.min(budget, grantedCap);
  return Math.max(budget, 128 * MB);
}

/** JavaScript engines cap string length (V8: 2^29 - 24 characters). */
export const MAX_STRING_CHARS = 536870888;

/** Memory a pipeline value occupies (approximate, bytes). */
export function valueMemory(v) {
  if (isBytesValue(v)) return v.bytes.length;
  if (typeof v === 'string') return v.length * 2;
  return 0;
}

/** The "Continue" choice of a soft limit: the App re-runs with allowLarge. */
export const CONTINUE_FIX = { action: 'continue', label: 'Continue' };

const mbText = (n) => (n >= 10 * MB ? String(Math.round(n / MB)) : (n / MB).toFixed(1));

// Characters of output per input byte (string results).
const ENCODE_RATIO = {
  hex_encode: 2, base16_encode: 2, ascii_hex_encode: 2,
  base64_encode: 4 / 3, base64_url_encode: 4 / 3, base64_safe_encode: 4 / 3, base64_no_padding: 4 / 3,
  base32_encode: 1.6, base58_encode: 1.37, ascii85_encode: 1.25,
  binary_encode: 9, binary_spaced: 9, binary_packed: 8, octal_encode: 4, decimal_encode: 4,
  url_encode: 3, url_encode_all: 3, unicode_escape: 6, hexdump: 4.3,
};

/** Estimated memory (bytes) of a step's output, or null when unknown. */
export function estimateOutputMemory(opId, value, params = {}) {
  const n = isBytesValue(value) ? value.bytes.length : typeof value === 'string' ? value.length : 0;
  if (ENCODE_RATIO[opId]) return Math.ceil(n * ENCODE_RATIO[opId]) * 2;
  const int = (v, d) => { const x = parseInt(v, 10); return Number.isFinite(x) ? x : d; };
  if (opId === 'repeat_string') {
    const c = Math.max(0, int(params.count, 2));
    return (c * n + Math.max(0, c - 1) * String(params.separator || '').length) * 2;
  }
  if (opId === 'pad_string') return Math.max(n, int(params.length, 16)) * 2;
  if (opId === 'zalgo') {
    const k = Math.max(1, int(params.intensity, 3));
    const dirs = ['upwards', 'downwards', 'middle'].filter((d) => params[d] !== false && params[d] !== 'false').length || 1;
    return n * (1 + dirs * k) * 2;
  }
  return null;
}

// Decompressors guarded against decompression bombs.
export const DECOMPRESS_GUARDED = new Set(['gzip_decompress', 'deflate_decompress', 'zstd_decompress', 'unzip_extract', 'zlib_inflate', 'raw_inflate']);

const yieldNow = () => new Promise((r) => setTimeout(r, 0));

export class CancelledError extends Error {
  constructor() { super('Run cancelled'); this.name = 'CancelledError'; }
}

function applyIterationParams(children, iterationParams, i) {
  if (!Array.isArray(iterationParams) || !iterationParams[i]) return children;
  const overrides = iterationParams[i];
  return children.map((child, idx) => {
    const ov = overrides[idx] !== undefined ? overrides[idx] : overrides[String(idx)];
    if (!ov || typeof ov !== 'object') return child;
    return { ...child, params: { ...(child.params || {}), ...ov } };
  });
}

function joinValues(values, join) {
  if (!values.some(isBytesValue)) return values.join(join);
  const parts = [];
  const sep = utf8Encode(join);
  values.forEach((v, i) => { if (i) parts.push(sep); parts.push(valueToBytes(v)); });
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return utf8DecodeStrict(out) ?? makeBytesValue(out);
}

/**
 * Run recipe `steps` on `input` (string or bytes value).
 *
 * env: {
 *   getOp(id) -> op | undefined
 *   invoke(op, input, params) -> raw result (may throw)
 *   mediaConverter?(bytesValue, 'image'|'audio') -> carrier string
 *   signal?: AbortSignal, onProgress?(p), sliceMs?: number, maxIterations?: number
 * }
 * Resolves to {
 *   ok, value, error?: { path, index, opId, opName, message, details },
 *   lastGood: { value, path, opName } | null, notes: [{ path, opName, text }],
 *   stats: { opRuns, iterations }
 * }. Never rejects except for cancellation (CancelledError).
 */
export async function runSteps(input, steps, env) {
  const list = Array.isArray(steps) ? steps : [];
  const maxIter = env.maxIterations || DEFAULT_MAX_ITERATIONS;
  const sliceMs = env.sliceMs ?? 25;
  const notes = [];
  const stats = { opRuns: 0, iterations: 0 };
  let lastGood = null;
  let sliceStart = Date.now();
  const plan = analyseRecipe(list, input);
  const budget = env.memoryBudget || defaultMemoryBudget();
  const inputMemory = valueMemory(input);

  const fail = (info) => { const e = new StepError(info.message, info.details, info); throw e; };

  // Variables: given ones plus those stored by steps (storeAs); taint follows values.
  const vars = new Map();
  for (const [name, v] of Object.entries(env.variables || {})) {
    if (!VAR_NAME_RE.test(name) || !v) continue;
    vars.set(name, { value: toVarValue(v.value), format: v.format || '', secret: !!v.secret, tainted: !!v.secret, computed: false });
  }
  const taintedValues = new Set();
  const stepsOut = []; // per op run: { path, opId, opName, notes } (r.steps)
  const isTainted = (v) => v !== undefined && v !== '' && taintedValues.has(v);

  const checkpoint = async (path, opName) => {
    if (env.signal && env.signal.aborted) throw new CancelledError();
    if (Date.now() - sliceStart >= sliceMs) {
      if (env.onProgress) env.onProgress({ done: stats.opRuns, total: plan.opRunsKnown ? plan.opRuns : null, iterations: stats.iterations, path, opName });
      await yieldNow();
      sliceStart = Date.now();
      if (env.signal && env.signal.aborted) throw new CancelledError();
    }
  };

  const runOp = async (value, step, path) => {
    const op = env.getOp(step.id);
    const opName = (op && op.name) || step.name || step.id;
    if (!op) fail({ path, opId: step.id, opName, message: `Unknown operation "${step.id}"`, details: '' });
    if (env.onStepStart) env.onStepStart({ path, opId: op.id, opName, params: step.params || {} });
    // Memory: refuse only what would certainly fail (a string over the engine's
    // length limit); over the budget estimate, ask "Continue / Cancel".
    const live = inputMemory + (value !== input ? valueMemory(value) : 0);
    const est = estimateOutputMemory(op.id, value, step.params || {});
    if (est !== null && est / 2 > MAX_STRING_CHARS) {
      fail({ path, opId: op.id, opName, message: `Output too large: this step would produce about ${Math.round(est / 2).toLocaleString('en-US')} characters; JavaScript strings are limited to ${MAX_STRING_CHARS.toLocaleString('en-US')} characters`, details: '' });
    }
    if (est !== null && live + est > budget && !env.allowLarge) {
      fail({ path, opId: op.id, opName, message: `this step needs about ${mbText(est)} MB (the memory budget of this device is about ${mbText(budget)} MB, ${mbText(live)} MB in use) - Continue to run it anyway`, details: '', fix: CONTINUE_FIX, fixes: [CONTINUE_FIX] });
    }
    let res;
    let readsSecret = false;
    try {
      const rv = resolveStepVariables(op, step.params || {}, vars);
      readsSecret = rv.tainted;
      // typedInput: this step reads the text the user typed (not a step result).
      const typed = stats.opRuns === 0 && typeof input === 'string' && value === input && (env.typedInput === undefined || env.typedInput === true);
      res = await callOperation(op, value, rv.params, { ...env, typedInput: typed, memoryBudget: budget, memoryInUse: live });
    } catch (e) {
      if (e instanceof CancelledError) throw e;
      const oom = e instanceof RangeError || /allocation failed|out of memory|invalid string length|invalid array length/i.test(String(e && e.message));
      fail({ path, opId: op.id, opName, message: oom ? `ran out of memory (${e.message}) - try a smaller input` : e.message, details: e.details !== undefined ? e.details : '', fix: e.fix || null, fixes: e.fixes || null, safeMessage: e && typeof e.safeMessage === 'string' ? e.safeMessage : undefined });
    }
    // Measured: the step's output plus the input the page keeps.
    const produced = valueMemory(res.value);
    if (inputMemory + produced > budget) notes.push({ path, opName, text: `large result: ${mbText(produced)} MB (memory budget about ${mbText(budget)} MB) - later steps may run out of memory` });
    res.notes.forEach((text) => notes.push({ path, opName, text }));
    if (stepsOut.length < 5000) stepsOut.push({ path, opId: op.id, opName, notes: res.notes.slice() });
    const outTainted = readsSecret || isTainted(value);
    if (outTainted) taintedValues.add(res.value);
    if (step.storeAs !== undefined && step.storeAs !== '') {
      const name = String(step.storeAs).replace(/^\$/, '');
      if (!VAR_NAME_RE.test(name)) fail({ path, opId: op.id, opName, message: `"${step.storeAs}" is not a valid variable name (letters, digits, _; not starting with a digit)`, details: '' });
      vars.set(name, { value: res.value, format: isBytesValue(res.value) ? 'bytes' : 'text', secret: false, tainted: outTainted, computed: true });
    }
    stats.opRuns++;
    lastGood = { value: res.value, path, opName, sourceText: res.sourceText };
    await checkpoint(path, opName);
    return res.value;
  };

  const tick = (path, loop) => {
    stats.iterations++;
    if (stats.iterations > maxIter) {
      fail({ path, opId: 'loop', opName: loop.mode === 'forEach' ? 'ForEach' : 'Loop', message: `loop iteration cap (${maxIter.toLocaleString('en-US')}) exceeded - stopped to avoid a runaway recipe`, details: '' });
    }
  };

  const runLoop = async (value, loop, path) => {
    const children = Array.isArray(loop.steps) ? loop.steps : [];
    if ((loop.mode || 'repeat') === 'forEach') {
      const delimiter = loop.delimiter === undefined ? '\n' : String(loop.delimiter);
      const join = loop.join === undefined ? delimiter : String(loop.join);
      const text = valueToText(value);
      const items = delimiter === '' ? Array.from(text) : text.split(delimiter);
      if (isTainted(value)) items.forEach((it) => taintedValues.add(it));
      const out = [];
      for (let i = 0; i < items.length; i++) {
        tick(path, loop);
        out.push(await runList(items[i], applyIterationParams(children, loop.iterationParams, i), path));
      }
      return joinValues(out, join);
    }
    const times = parseInt(loop.times, 10);
    if (!Number.isFinite(times) || times < 0) fail({ path, opId: 'loop', opName: 'Loop', message: 'Loop "times" must be a non-negative integer', details: '' });
    let v = value;
    for (let i = 0; i < times; i++) {
      tick(path, loop);
      v = await runList(v, applyIterationParams(children, loop.iterationParams, i), path);
    }
    return v;
  };

  const runList = async (value, arr, parentPath) => {
    let v = value;
    for (let i = 0; i < arr.length; i++) {
      const path = [...parentPath, i];
      if (isLoopStep(arr[i])) {
        const before = taintedValues.size;
        const inT = isTainted(v);
        v = await runLoop(v, arr[i], path);
        if (inT || taintedValues.size > before) taintedValues.add(v); // a loop over tainted data is tainted
      } else {
        const st = arr[i];
        // inputFrom: this step reads a variable instead of the previous output.
        let stepIn = v;
        if (st && st.inputFrom) {
          const name = String(st.inputFrom).replace(/^\$/, '');
          const vv = vars.get(name);
          if (!vv) fail({ path, opId: st.id, opName: st.id, message: `variable $${name} is not set (step input)`, details: '' });
          try { stepIn = varBytesOrText(vv); } catch (e) { fail({ path, opId: st.id, opName: st.id, message: `$${name}: ${e.message}`, details: '' }); }
          if (vv.secret || vv.tainted) taintedValues.add(stepIn);
        }
        const out = await runOp(stepIn, st, path);
        // passThrough (with storeAs): the output went into the variable; the
        // value flowing into this step continues unchanged (also with inputFrom:
        // "derive from $ikm, then go on with the original input"), untainted by it.
        v = st && st.passThrough && st.storeAs ? v : out;
      }
    }
    return v;
  };

  if (plan.iterationsKnown && plan.iterations > maxIter) {
    return {
      ok: false,
      value: input,
      error: { path: [], index: -1, opId: 'loop', opName: 'Loop', message: `this recipe needs ${plan.iterations.toLocaleString('en-US')} loop iterations; the loop iteration cap is ${maxIter.toLocaleString('en-US')}`, details: '' },
      lastGood: null, notes, stats, plan,
    };
  }

  try {
    // Large inputs: let the browser paint the busy state before the first step.
    if (env.yieldFirst) await new Promise((r) => setTimeout(r, 20));
    const value = await runList(input, list, []);
    if (env.onProgress) env.onProgress({ done: stats.opRuns, total: stats.opRuns, iterations: stats.iterations, path: null, opName: null, finished: true });
    return { ok: true, value, lastGood, notes, stats, plan, variables: computedVariables(), steps: stepsOut };
  } catch (e) {
    if (e instanceof CancelledError) throw e;
    const info = e instanceof StepError ? e : { path: [], opId: '', opName: '', message: explainError(e && e.message), details: e && e.message };
    return {
      ok: false,
      value: lastGood ? lastGood.value : input,
      error: { path: info.path || [], index: info.path && info.path.length ? info.path[0] : -1, opId: info.opId, opName: info.opName, message: info.message, details: info.details || '', fix: info.fix || null, fixes: info.fixes || (info.fix ? [info.fix] : null), ...(typeof info.safeMessage === 'string' ? { safeMessage: info.safeMessage } : {}) },
      lastGood, notes, stats, plan, variables: computedVariables(), steps: stepsOut,
    };
  }

  // Runtime variables for the panel (value always included).
  function computedVariables() {
    const out = [];
    for (const [name, v] of vars) {
      if (!v.computed) continue;
      const bytes = isBytesValue(v.value);
      // Always with the value (nothing computed is hidden); `tainted` says it derives from a secret.
      out.push({ name, type: bytes ? 'bytes' : 'text', size: bytes ? v.value.bytes.length : String(v.value).length, fingerprint: fingerprint(v.value), tainted: v.tainted, value: v.value });
    }
    return out;
  }
}


// ---------------------------------------------------------------------------
// Variables. A run receives `variables: { name: { value: text | bytes, format,
// secret } }` (plain structured-cloneable data). A parameter whose value is
// exactly "$name" takes the variable (bytes go to the parameter in the form its
// format control declares); "${name}" inside text is interpolated (text
// variables only). A step with `storeAs: 'name'` stores its output as a
// runtime ("computed") variable for later steps. Values derived from a secret
// variable are flagged `tainted` (the value is still returned).
// ---------------------------------------------------------------------------
const VAR_EXACT_RE = /^\$([A-Za-z_][A-Za-z0-9_]*)$/;
const VAR_INTERP_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
export const VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** A variable's value as used: Hex / Base64 variables are their bytes; text stays text. */
function varBytesOrText(v) {
  const f = String(v.format || '').toLowerCase();
  if (typeof v.value !== 'string' || (f !== 'hex' && f !== 'base64')) return v.value;
  const t = v.value.replace(/\s+/g, '');
  try {
    if (f === 'hex') {
      if (t.length % 2 || /[^0-9a-fA-F]/.test(t)) throw new Error('not valid hex');
      return makeBytesValue(hexToBytes(t));
    }
    return makeBytesValue(base64ToBytes(t));
  } catch (e) {
    throw new StepError(`variable value is not valid ${f === 'hex' ? 'hex' : 'Base64'} (its format is ${f === 'hex' ? 'Hex' : 'Base64'})`, '');
  }
}

function toVarValue(v) {
  if (v instanceof Uint8Array) return makeBytesValue(v);
  if (isBytesValue(v)) return v;
  if (v && typeof v === 'object' && v.__bytes) return makeBytesValue(new Uint8Array(v.buffer), { mime: v.mime, name: v.name });
  return v === undefined || v === null ? '' : String(v);
}

/** Resolve $name / ${name} in a step's parameters. Returns { params, tainted }. */
export function resolveStepVariables(op, params, vars) {
  let out = params || {};
  let tainted = false;
  const get = (name) => {
    const v = vars.get(name);
    if (!v) throw new StepError(`variable $${name} is not set`, '');
    if (v.secret || v.tainted) tainted = true;
    return v;
  };
  for (const [k, raw] of Object.entries(params || {})) {
    if (typeof raw !== 'string' || raw.indexOf('$') < 0) continue;
    const m = VAR_EXACT_RE.exec(raw);
    let val;
    let fmtSet = null;
    if (m) {
      const v = get(m[1]);
      // A Hex / Base64 variable is its bytes (delivered per the parameter's format control).
      val = varBytesOrText(v);
    } else if (VAR_INTERP_RE.test(raw)) {
      VAR_INTERP_RE.lastIndex = 0;
      val = raw.replace(VAR_INTERP_RE, (_, name) => {
        const v = get(name);
        if (isBytesValue(v.value)) throw new StepError(`variable $${name} holds bytes - it cannot be inserted into text (use "$${name}" as the whole value)`, '');
        return v.value;
      });
    } else continue;
    if (out === params) out = { ...params };
    out[k] = val;
    if (fmtSet) out[fmtSet[0]] = fmtSet[1];
  }
  return { params: out, tainted };
}

function fingerprint(v) {
  const b = isBytesValue(v) ? v.bytes : utf8Encode(String(v));
  return bytesToHex(sha256Hash(b)).slice(0, 16);
}

/** "Step 3 (Cookie Decode)" style label for an error path. */
export function stepLabel(path, opName) {
  if (!path || !path.length) return opName || 'Recipe';
  const pos = path.map((i) => i + 1).join('.');
  return `Step ${pos}${opName ? ` (${opName})` : ''}`;
}
