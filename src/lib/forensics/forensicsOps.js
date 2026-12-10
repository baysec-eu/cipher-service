/**
 * Forensics / media operations (CyberChef gaps).
 *
 * Single-text-input contract: every op receives a string `input` and returns a
 * STRING (the linear recipe path renders the result straight into a textarea).
 * Carrier bytes arrive as hex, base64, or a data-URL; images may also arrive as
 * the raw-RGBA "SIMG1:" carrier produced by the steganography MediaSteganography
 * component / mediaOps.js (imported read-only here).
 *
 * These ops NEVER throw on malformed input - they return a readable error or an
 * empty-result message so they are safe to chain.
 *
 * Browser-safe: exifr, qrcode and jsqr all run in the browser. No Node-only
 * APIs, no system binaries. The only unavoidable limitation is that decoding a
 * compressed image (PNG/JPEG/WebP) to raw pixels needs a canvas, so qr_parse and
 * bit_plane_view consume the raw-RGBA "SIMG1:" carrier (or raw RGBA + width/
 * height) rather than a compressed image blob - documented on each op.
 */

import QRCode from 'qrcode';
import jsQR from 'jsqr';
import exifr from 'exifr';
import pako from 'pako';
import { encodeImageCarrier, decodeImageCarrier } from '../steganography/mediaOps.js';

// ---------------------------------------------------------------------------
// byte <-> string helpers (browser + Node both provide btoa/atob; the SSR test
// polyfills them in binary mode)
// ---------------------------------------------------------------------------
function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function hexToBytes(hex) {
  const clean = hex.replace(/[\s:]/g, '').replace(/^0x/i, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

function utf8ToBytes(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
  // latin1 fallback
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

/**
 * Best-effort decode of a text `input` into raw file bytes. Accepts a data-URL,
 * clean hex, clean base64, or falls back to the UTF-8 bytes of the text itself.
 */
function toBytes(input) {
  const s = (input == null ? '' : String(input)).trim();
  if (s === '') return new Uint8Array(0);
  // data-URL
  const dm = s.match(/^data:[^,]*?(;base64)?,(.*)$/s);
  if (dm) {
    const body = dm[2];
    if (dm[1]) { try { return base64ToBytes(body); } catch { /* fall through */ } }
    try { return utf8ToBytes(decodeURIComponent(body)); } catch { return utf8ToBytes(body); }
  }
  // hex (even length, only hex chars once separators removed)
  const hexCandidate = s.replace(/[\s:]/g, '').replace(/^0x/i, '');
  if (hexCandidate.length >= 2 && hexCandidate.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hexCandidate)) {
    return hexToBytes(hexCandidate);
  }
  // base64
  const b64Candidate = s.replace(/\s+/g, '');
  if (b64Candidate.length >= 4 && b64Candidate.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(b64Candidate)) {
    try { return base64ToBytes(b64Candidate); } catch { /* fall through */ }
  }
  // plain text
  return utf8ToBytes(s);
}

function emitBytes(bytes, fmt) {
  return (fmt === 'base64') ? bytesToBase64(bytes) : bytesToHex(bytes);
}

// ===========================================================================
// EXIF - extract / remove (exifr)
// ===========================================================================
function flattenExif(obj, prefix, out) {
  for (const k of Object.keys(obj)) {
    const v = obj[k];
    const key = prefix ? `${prefix}.${k}` : k;
    if (v == null) continue;
    if (v instanceof Date) { out.push([key, v.toISOString()]); }
    else if (Array.isArray(v)) { out.push([key, '[' + v.map(x => (x instanceof Date ? x.toISOString() : String(x))).join(', ') + ']']); }
    else if (typeof v === 'object') { flattenExif(v, key, out); }
    else { out.push([key, String(v)]); }
  }
}

export async function exifExtract(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  let meta;
  try {
    meta = await exifr.parse(bytes, {
      tiff: true, ifd0: true, exif: true, gps: true, interop: true,
      iptc: true, xmp: true, icc: true, jfif: true, ihdr: true, mergeOutput: true
    });
  } catch (e) {
    return 'No readable EXIF/metadata found (' + e.message + ').';
  }
  if (!meta || typeof meta !== 'object' || Object.keys(meta).length === 0) {
    return 'No EXIF/metadata found in this image.';
  }
  const rows = [];
  flattenExif(meta, '', rows);
  if (rows.length === 0) return 'No EXIF/metadata found in this image.';
  // Surface GPS prominently if present
  let gpsLine = '';
  if (meta.latitude != null && meta.longitude != null) {
    gpsLine = `GPS (decimal): ${meta.latitude}, ${meta.longitude}\n`;
  }
  const width = rows.reduce((m, r) => Math.max(m, r[0].length), 0);
  const body = rows.map(([k, v]) => `${k.padEnd(width)}  ${v}`).join('\n');
  return `EXIF / metadata (${rows.length} fields)\n${gpsLine}${'-'.repeat(40)}\n${body}`;
}

// --- metadata strippers (JPEG + PNG, byte-level, no canvas) ---
function stripJpegMetadata(bytes) {
  if (bytes.length < 4 || bytes[0] !== 0xFF || bytes[1] !== 0xD8) return null;
  const out = [0xFF, 0xD8];
  let i = 2;
  while (i < bytes.length) {
    if (bytes[i] !== 0xFF) { for (; i < bytes.length; i++) out.push(bytes[i]); break; }
    let j = i + 1;
    while (j < bytes.length && bytes[j] === 0xFF) j++; // skip fill FFs
    const marker = bytes[j];
    if (marker === undefined) { out.push(0xFF); break; }
    if (marker === 0xD9) { out.push(0xFF, 0xD9); i = j + 1; break; } // EOI
    if (marker === 0xDA) { for (; i < bytes.length; i++) out.push(bytes[i]); break; } // SOS -> copy rest
    // length-bearing marker segment (length is big-endian, includes the 2 length bytes)
    if (j + 2 >= bytes.length) { for (; i < bytes.length; i++) out.push(bytes[i]); break; }
    const len = (bytes[j + 1] << 8) | bytes[j + 2];
    const segStart = j - 1; // keep the single 0xFF
    const segEnd = j + 1 + len;
    // Drop APP1..APP15 (EXIF/XMP/IPTC) and COM comments; keep APP0 (JFIF) + everything structural.
    const drop = (marker >= 0xE1 && marker <= 0xEF) || marker === 0xFE;
    if (!drop) { for (let k = segStart; k < segEnd && k < bytes.length; k++) out.push(bytes[k]); }
    i = segEnd;
  }
  return Uint8Array.from(out);
}

const PNG_SIG = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
function stripPngMetadata(bytes) {
  for (let k = 0; k < 8; k++) if (bytes[k] !== PNG_SIG[k]) return null;
  const drop = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME']);
  const out = [...PNG_SIG];
  let i = 8;
  while (i + 8 <= bytes.length) {
    const len = (bytes[i] << 24 | bytes[i + 1] << 16 | bytes[i + 2] << 8 | bytes[i + 3]) >>> 0;
    const type = String.fromCharCode(bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]);
    const chunkEnd = i + 12 + len;
    if (chunkEnd > bytes.length) { for (let k = i; k < bytes.length; k++) out.push(bytes[k]); i = bytes.length; break; }
    if (!drop.has(type)) { for (let k = i; k < chunkEnd; k++) out.push(bytes[k]); }
    i = chunkEnd;
    if (type === 'IEND') break;
  }
  for (; i < bytes.length; i++) out.push(bytes[i]); // trailing/appended bytes preserved
  return Uint8Array.from(out);
}

export async function exifRemove(input, outFormat) {
  const fmt = (outFormat === 'base64') ? 'base64' : 'hex';
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  let cleaned = stripJpegMetadata(bytes);
  let kind = 'JPEG';
  if (!cleaned) { cleaned = stripPngMetadata(bytes); kind = 'PNG'; }
  if (!cleaned) {
    return 'Note: metadata removal supports JPEG and PNG byte-level stripping. This carrier is neither (TIFF/HEIC/WebP need a decoder). Input returned unchanged:\n' + emitBytes(bytes, fmt);
  }
  const removed = bytes.length - cleaned.length;
  return `Cleaned ${kind}: removed ${removed} metadata byte(s), ${cleaned.length} bytes remain.\n${emitBytes(cleaned, fmt)}`;
}

// ===========================================================================
// QR codes - generate (qrcode) / parse (jsqr)
// ===========================================================================
export async function qrGenerate(input, errorCorrection, output) {
  const text = (input == null ? '' : String(input));
  if (text === '') return 'Error: QR generation needs non-empty text input.';
  const ecl = ['L', 'M', 'Q', 'H'].includes(String(errorCorrection || '').toUpperCase())
    ? String(errorCorrection).toUpperCase() : 'M';
  const out = output || 'svg';
  try {
    if (out === 'carrier') {
      // Render the module matrix into a raw-RGBA "SIMG1:" carrier (no canvas) so
      // qr_parse can decode it back - a clean generate->parse round-trip.
      const qr = QRCode.create(text, { errorCorrectionLevel: ecl });
      const size = qr.modules.size;
      const scale = 4, margin = 4;
      const dim = (size + margin * 2) * scale;
      const rgba = new Uint8ClampedArray(dim * dim * 4).fill(255);
      for (let i = 3; i < rgba.length; i += 4) rgba[i] = 255; // alpha
      for (let y = 0; y < size; y++) {
        for (let x = 0; x < size; x++) {
          if (!qr.modules.get(x, y)) continue;
          for (let dy = 0; dy < scale; dy++) {
            for (let dx = 0; dx < scale; dx++) {
              const px = (margin + x) * scale + dx;
              const py = (margin + y) * scale + dy;
              const idx = (py * dim + px) * 4;
              rgba[idx] = 0; rgba[idx + 1] = 0; rgba[idx + 2] = 0; rgba[idx + 3] = 255;
            }
          }
        }
      }
      return encodeImageCarrier(dim, dim, rgba);
    }
    const svg = await QRCode.toString(text, { type: 'svg', errorCorrectionLevel: ecl, margin: 4 });
    if (out === 'dataurl') {
      return 'data:image/svg+xml;base64,' + bytesToBase64(utf8ToBytes(svg));
    }
    return svg; // 'svg'
  } catch (e) {
    return 'Error generating QR code: ' + e.message;
  }
}

// Rasterise a QR SVG (the qrcode library output: one stroked path of
// horizontal runs "M x y.5 h n m dx dy ...", or <rect> modules) into RGBA.
function svgToQrRgba(svgText) {
  const vb = svgText.match(/viewBox\s*=\s*["']\s*([-\d.]+)[\s,]+([-\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i);
  let size = vb ? Math.round(parseFloat(vb[3])) : 0;
  if (!size) {
    const wm = svgText.match(/<svg[^>]*\bwidth\s*=\s*["']([\d.]+)/i);
    size = wm ? Math.round(parseFloat(wm[1])) : 0;
  }
  if (!size || size > 2000) throw new Error('SVG has no usable viewBox/width');
  const grid = new Uint8Array(size * size);
  const set = (x, y) => { if (x >= 0 && y >= 0 && x < size && y < size) grid[y * size + x] = 1; };
  let found = false;
  const paths = svgText.match(/<path\b[^>]*>/gi) || [];
  for (const tag of paths) {
    const isStroke = /\bstroke\s*=\s*["'](?!none)/i.test(tag);
    const fill = (tag.match(/\bfill\s*=\s*["']([^"']+)/i) || [])[1] || '';
    if (!isStroke && /^(#fff(fff)?|white|none)$/i.test(fill)) continue; // background
    const d = (tag.match(/\bd\s*=\s*["']([^"']+)/i) || [])[1];
    if (!d) continue;
    let x = 0, y = 0;
    const re = /([MmHhVvLlZz])\s*([-\d.\s,]*)/g;
    let m;
    while ((m = re.exec(d))) {
      const c = m[1];
      const nums = m[2].trim() ? m[2].trim().split(/[\s,]+/).map(Number) : [];
      if (c === 'M') { x = nums[0]; y = nums[1]; }
      else if (c === 'm') { x += nums[0]; y += nums[1]; }
      else if (c === 'h' || c === 'H') {
        const nx = c === 'h' ? x + nums[0] : nums[0];
        if (isStroke) {
          const row = Math.floor(y);
          for (let cx = Math.round(Math.min(x, nx)); cx < Math.round(Math.max(x, nx)); cx++) set(cx, row);
          found = true;
        }
        x = nx;
      } else if (c === 'v' || c === 'V') { y = c === 'v' ? y + nums[0] : nums[0]; }
    }
  }
  for (const tag of svgText.match(/<rect\b[^>]*>/gi) || []) {
    const attr = (n) => parseFloat((tag.match(new RegExp('\\b' + n + '\\s*=\\s*["\']([-\\d.]+)', 'i')) || [])[1] || '0');
    const fill = (tag.match(/\bfill\s*=\s*["']([^"']+)/i) || [])[1] || '#000';
    if (/^(#fff(fff)?|white|none)$/i.test(fill)) continue;
    const rx = attr('x'), ry = attr('y'), rw = attr('width'), rh = attr('height');
    if (rw >= size && rh >= size) continue;
    for (let yy = Math.round(ry); yy < Math.round(ry + rh); yy++) for (let xx = Math.round(rx); xx < Math.round(rx + rw); xx++) set(xx, yy);
    found = true;
  }
  if (!found) throw new Error('no QR modules found in the SVG');
  const scale = 4;
  const dim = size * scale;
  const rgba = new Uint8ClampedArray(dim * dim * 4).fill(255);
  for (let yy = 0; yy < size; yy++) for (let xx = 0; xx < size; xx++) {
    if (!grid[yy * size + xx]) continue;
    for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
      const idx = ((yy * scale + dy) * dim + xx * scale + dx) * 4;
      rgba[idx] = 0; rgba[idx + 1] = 0; rgba[idx + 2] = 0;
    }
  }
  return { rgba, w: dim, h: dim };
}

/**
 * Parse a QR code. Accepts the SVG (or SVG data URL) that qr_generate emits, a
 * raw-RGBA "SIMG1:" carrier (preferred, browser-safe), or raw RGBA bytes (hex/base64) WITH width+height. Compressed image blobs
 * (PNG/JPEG) need a canvas to rasterise - use the SIMG1 carrier instead.
 */
export function qrParse(input, width, height) {
  const s = (input == null ? '' : String(input)).trim();
  if (s === '') return 'Error: no image supplied.';
  let rgba, w, h;
  try {
    let svgText = null;
    if (/^<\?xml|^<svg/i.test(s)) svgText = s;
    else if (/^data:image\/svg\+xml/i.test(s)) {
      const comma = s.indexOf(',');
      const meta = s.slice(0, comma);
      const body = s.slice(comma + 1);
      svgText = /;base64/i.test(meta) ? new TextDecoder().decode(Uint8Array.from(atob(body), c => c.charCodeAt(0))) : decodeURIComponent(body);
    }
    if (svgText) {
      ({ rgba, w, h } = svgToQrRgba(svgText));
    } else if (s.startsWith('SIMG1:')) {
      const img = decodeImageCarrier(s);
      rgba = img.data; w = img.width; h = img.height;
    } else {
      w = parseInt(width, 10); h = parseInt(height, 10);
      if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) {
        return 'Error: to parse raw image bytes, supply width and height (or pass a "SIMG1:" RGBA carrier). Compressed PNG/JPEG blobs need a canvas - use the steganography uploader to make a SIMG1 carrier.';
      }
      const bytes = toBytes(s);
      if (bytes.length < w * h * 4) {
        return `Error: ${bytes.length} bytes is too short for a ${w}x${h} RGBA image (need ${w * h * 4}).`;
      }
      rgba = new Uint8ClampedArray(bytes.buffer, bytes.byteOffset, w * h * 4);
    }
  } catch (e) {
    return 'Error decoding image carrier: ' + e.message;
  }
  try {
    const result = jsQR(rgba, w, h);
    if (!result) return 'No QR code detected in the image.';
    return result.data;
  } catch (e) {
    return 'Error parsing QR code: ' + e.message;
  }
}

// ===========================================================================
// ssdeep / CTPH fuzzy hashing (from scratch, per the spamsum spec)
// ===========================================================================
const SPAMSUM_LENGTH = 64;
const MIN_BLOCKSIZE = 3;
const ROLLING_WINDOW = 7;
const HASH_PRIME = 0x01000193;
const HASH_INIT = 0x28021967;
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function sumHash(b, h) { return (Math.imul(h, HASH_PRIME) ^ b) >>> 0; }

function newRoll() { return { win: new Array(ROLLING_WINDOW).fill(0), h1: 0, h2: 0, h3: 0, n: 0 }; }
function rollHash(s, b) {
  s.h2 = (s.h2 - s.h1) >>> 0;
  s.h2 = (s.h2 + Math.imul(ROLLING_WINDOW, b)) >>> 0;
  s.h1 = (s.h1 + b) >>> 0;
  s.h1 = (s.h1 - s.win[s.n % ROLLING_WINDOW]) >>> 0;
  s.win[s.n % ROLLING_WINDOW] = b;
  s.n++;
  s.h3 = (s.h3 << 5) >>> 0;
  s.h3 = (s.h3 ^ b) >>> 0;
  return (s.h1 + s.h2 + s.h3) >>> 0;
}

export function ssdeepHashBytes(bytes) {
  const len = bytes.length;
  let blockSize = MIN_BLOCKSIZE;
  while (blockSize * SPAMSUM_LENGTH < len) blockSize *= 2;
  let sig1 = '', sig2 = '';
  for (;;) {
    sig1 = ''; sig2 = '';
    let h1 = HASH_INIT, h2 = HASH_INIT;
    const rs = newRoll();
    let rh = 0;
    for (let i = 0; i < len; i++) {
      const b = bytes[i];
      h1 = sumHash(b, h1);
      h2 = sumHash(b, h2);
      rh = rollHash(rs, b);
      if (rh % blockSize === blockSize - 1) {
        if (sig1.length < SPAMSUM_LENGTH - 1) { sig1 += B64[h1 & 63]; h1 = HASH_INIT; }
        if (rh % (blockSize * 2) === blockSize * 2 - 1) {
          if (sig2.length < SPAMSUM_LENGTH / 2 - 1) { sig2 += B64[h2 & 63]; h2 = HASH_INIT; }
        }
      }
    }
    if (rh !== 0) { sig1 += B64[h1 & 63]; sig2 += B64[h2 & 63]; }
    if (blockSize > MIN_BLOCKSIZE && sig1.length < SPAMSUM_LENGTH / 2) {
      blockSize = Math.floor(blockSize / 2);
      continue;
    }
    break;
  }
  return `${blockSize}:${sig1}:${sig2}`;
}

export function ssdeep(input) {
  try {
    return ssdeepHashBytes(toBytes(input));
  } catch (e) {
    return 'Error computing ssdeep: ' + e.message;
  }
}

function eliminateSequences(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    if (i >= 3 && s[i] === s[i - 1] && s[i] === s[i - 2] && s[i] === s[i - 3]) continue;
    out += s[i];
  }
  return out;
}

function editDistn(s1, s2) {
  const n = s1.length, m = s2.length;
  const t = new Array(m + 1);
  for (let j = 0; j <= m; j++) t[j] = j;
  for (let i = 1; i <= n; i++) {
    let prev = t[0];
    t[0] = i;
    for (let j = 1; j <= m; j++) {
      const tmp = t[j];
      t[j] = Math.min(t[j] + 1, t[j - 1] + 1, prev + (s1[i - 1] === s2[j - 1] ? 0 : 2));
      prev = tmp;
    }
  }
  return t[m];
}

function hasCommonSubstring(s1, s2) {
  const n = ROLLING_WINDOW;
  if (s1.length < n || s2.length < n) return false;
  for (let i = 0; i + n <= s1.length; i++) {
    if (s2.indexOf(s1.substr(i, n)) >= 0) return true;
  }
  return false;
}

function scoreStrings(s1, s2, blockSize) {
  const l1 = s1.length, l2 = s2.length;
  if (l1 === 0 || l2 === 0) return 0;
  if (l1 > SPAMSUM_LENGTH || l2 > SPAMSUM_LENGTH) return 0;
  if (!hasCommonSubstring(s1, s2)) return 0;
  let score = editDistn(s1, s2);
  score = Math.floor((score * SPAMSUM_LENGTH) / (l1 + l2));
  score = Math.floor((100 * score) / SPAMSUM_LENGTH);
  score = 100 - score;
  const cap = Math.floor((blockSize / MIN_BLOCKSIZE) * Math.min(l1, l2));
  if (score > cap) score = cap;
  return score;
}

export function ssdeepCompareHashes(h1, h2) {
  const p1 = String(h1).trim().split(':');
  const p2 = String(h2).trim().split(':');
  if (p1.length !== 3 || p2.length !== 3) return 0;
  const bs1 = parseInt(p1[0], 10), bs2 = parseInt(p2[0], 10);
  if (!Number.isFinite(bs1) || !Number.isFinite(bs2)) return 0;
  if (bs1 !== bs2 && bs1 !== bs2 * 2 && bs2 !== bs1 * 2) return 0;
  const a1 = eliminateSequences(p1[1]), b1 = eliminateSequences(p1[2]);
  const a2 = eliminateSequences(p2[1]), b2 = eliminateSequences(p2[2]);
  let score;
  if (bs1 === bs2) {
    score = Math.max(scoreStrings(a1, a2, bs1), scoreStrings(b1, b2, bs1 * 2));
  } else if (bs1 === bs2 * 2) {
    score = scoreStrings(a1, b2, bs1);
  } else {
    score = scoreStrings(b1, a2, bs2);
  }
  return score;
}

export function ssdeepCompare(input, other) {
  if (!other || String(other).trim() === '') {
    return 'Error: provide the second ssdeep hash in the "ssdeepOther" parameter.';
  }
  const score = ssdeepCompareHashes(input, other);
  return `Similarity: ${score} / 100`;
}

// ===========================================================================
// Embedded file carver (strict)
// ---------------------------------------------------------------------------
// Every signature is confirmed by parsing enough of the format's header to be
// sure, and the real length is computed from the structure wherever the format
// allows it. Recognised containers whose payload is compressed (ZIP, gzip,
// zlib, 7z, RAR, PNG, JPEG, ...) are skipped over as a whole, so random byte
// patterns inside a compressed stream are never reported.
// ===========================================================================

const rd16 = (b, o) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : -1);
const rd32 = (b, o) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : -1);
const rd16be = (b, o) => (o + 2 <= b.length ? (b[o] << 8) | b[o + 1] : -1);
const rd32be = (b, o) => (o + 4 <= b.length ? ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0 : -1);
const rdAscii = (b, o, n) => { let s = ''; for (let i = o; i < Math.min(b.length, o + n); i++) s += String.fromCharCode(b[i]); return s; };

const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32Of = (b, from, to) => { let c = 0xffffffff; for (let i = from; i < to; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

// Inflate with an output cap; returns { consumed, outLen } or null when invalid.
function tryInflate(b, from, raw, cap) {
  const inf = new pako.Inflate({ raw, chunkSize: 65536 });
  let outLen = 0;
  let over = false;
  inf.onData = (c) => { outLen += c.length; if (outLen > cap) { over = true; throw new Error('cap'); } };
  inf.onEnd = () => {};
  const STEP = 1 << 20;
  try {
    for (let p = from; p < b.length; p += STEP) {
      const end = Math.min(b.length, p + STEP);
      inf.push(b.subarray(p, end), end >= b.length);
      if (inf.err) return null;
      if (inf.ended) return { consumed: end - inf.strm.avail_in - from, outLen };
    }
  } catch {
    if (over) return { consumed: null, outLen, capped: true };
    return null;
  }
  return null;
}

function peLength(b, o) {
  const lf = rd32(b, o + 0x3c);
  if (lf < 0x40 || lf > 0x10000 || o + lf + 24 > b.length) return null;
  const p = o + lf;
  if (!(b[p] === 0x50 && b[p + 1] === 0x45 && b[p + 2] === 0 && b[p + 3] === 0)) return null;
  const machine = rd16(b, p + 4);
  const KNOWN = [0x14c, 0x8664, 0x1c0, 0x1c2, 0x1c4, 0xaa64, 0x200, 0x166, 0x169, 0x1a2, 0x1a6, 0x1f0, 0x5032, 0x5064, 0xebc, 0x0, 0xa641, 0xa64e, 0xec20, 0xfd1d, 0x4644 ^ 0x8664, 0x7b79 ^ 0x8664, 0x7b79 ^ 0xaa64, 0xadc4 ^ 0x8664, 0x1993 ^ 0x8664];
  if (!KNOWN.includes(machine)) return null;
  const nsec = rd16(b, p + 6);
  const optSize = rd16(b, p + 20);
  if (nsec < 1 || nsec > 96) return null;
  const magic = rd16(b, p + 24);
  if (![0x10b, 0x20b, 0x107].includes(magic)) return null;
  if (optSize < (magic === 0x20b ? 0x70 : 0x60) || optSize > 0x1000) return null;
  const secTab = p + 24 + optSize;
  if (secTab + nsec * 40 > b.length) return null;
  const fileAlign = rd32(b, p + 24 + 36);
  const sizeOfHeaders = rd32(b, p + 24 + 60);
  if (fileAlign && (fileAlign & (fileAlign - 1))) return null;
  let end = Math.max(sizeOfHeaders > 0 && sizeOfHeaders < 0x100000 ? sizeOfHeaders : 0, secTab + nsec * 40 - o);
  for (let i = 0; i < nsec; i++) {
    const s = secTab + i * 40;
    for (let k = 0; k < 8; k++) { const c = b[s + k]; if (c !== 0 && (c < 0x20 || c > 0x7e)) return null; }
    const rawSize = rd32(b, s + 16), rawPtr = rd32(b, s + 20);
    if (rawSize && rawPtr) {
      if (rawPtr > 0x40000000 || rawSize > 0x40000000) return null;
      end = Math.max(end, rawPtr + rawSize);
    }
  }
  const ddBase = p + 24 + (magic === 0x20b ? 112 : 96);
  const nDirs = rd32(b, ddBase - 4);
  if (nDirs >= 5) {
    const certOff = rd32(b, ddBase + 4 * 8), certSize = rd32(b, ddBase + 4 * 8 + 4);
    if (certOff > 0 && certSize > 0 && certOff + certSize <= 0x40000000) end = Math.max(end, certOff + certSize);
  }
  const chars = rd16(b, p + 22);
  const arch = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c4: 'ARMv7', 0x1c0: 'ARM' }[machine] || `machine 0x${machine.toString(16)}`;
  return { length: end, info: `${magic === 0x20b ? 'PE32+' : 'PE32'} ${chars & 0x2000 ? 'DLL' : 'executable'} (${arch}), ${nsec} sections`, how: `e_lfanew 0x${lf.toString(16)}, PE signature, optional header magic 0x${magic.toString(16)}, section table consistent` };
}

function elfLength(b, o) {
  const cls = b[o + 4], data = b[o + 5];
  if ((cls !== 1 && cls !== 2) || (data !== 1 && data !== 2) || b[o + 6] !== 1) return null;
  const le = data === 1;
  const r16 = (x) => (le ? rd16(b, o + x) : rd16be(b, o + x));
  const r32 = (x) => (le ? rd32(b, o + x) : rd32be(b, o + x));
  const r64 = (x) => (le ? rd32(b, o + x) + rd32(b, o + x + 4) * 0x100000000 : rd32be(b, o + x) * 0x100000000 + rd32be(b, o + x + 4));
  const type = r16(16);
  if (type < 1 || type > 4) return null;
  const is64 = cls === 2;
  const phoff = is64 ? r64(32) : r32(28), shoff = is64 ? r64(40) : r32(32);
  const ehsize = r16(is64 ? 52 : 40), phentsize = r16(is64 ? 54 : 42), phnum = r16(is64 ? 56 : 44), shentsize = r16(is64 ? 58 : 46), shnum = r16(is64 ? 60 : 48);
  if (ehsize !== (is64 ? 64 : 52)) return null;
  if (phnum && phentsize !== (is64 ? 56 : 32)) return null;
  if (shnum && shentsize !== (is64 ? 64 : 40)) return null;
  if (!phnum && !shnum) return null;
  let end = ehsize;
  if (phnum) {
    end = Math.max(end, phoff + phnum * phentsize);
    for (let i = 0; i < phnum; i++) {
      const q = phoff + i * phentsize;
      if (o + q + phentsize > b.length) break;
      const off = is64 ? r64(q + 8) : r32(q + 4), fsz = is64 ? r64(q + 32) : r32(q + 16);
      if (off + fsz < 0x100000000) end = Math.max(end, off + fsz);
    }
  }
  if (shnum) {
    end = Math.max(end, shoff + shnum * shentsize);
    for (let i = 0; i < shnum; i++) {
      const q = shoff + i * shentsize;
      if (o + q + shentsize > b.length) break;
      if (r32(q + 4) === 8) continue; // NOBITS
      const off = is64 ? r64(q + 24) : r32(q + 16), sz = is64 ? r64(q + 32) : r32(q + 20);
      if (off + sz < 0x100000000) end = Math.max(end, off + sz);
    }
  }
  if (end > 0x100000000) return null;
  const mach = r16(18);
  return { length: end, info: `ELF ${is64 ? '64' : '32'}-bit ${['', 'relocatable', 'executable', 'shared object', 'core'][type]}, machine ${mach}`, how: 'ELF ident, header size and table entry sizes consistent' };
}

function machoThinLength(b, o) {
  const m = rd32(b, o);
  let le, is64;
  if (m === 0xfeedface) { le = true; is64 = false; } else if (m === 0xfeedfacf) { le = true; is64 = true; } else if (m === 0xcefaedfe) { le = false; is64 = false; } else if (m === 0xcffaedfe) { le = false; is64 = true; } else return null;
  // m was read little-endian: 0xfeedface little-endian means bytes CE FA ED FE (native LE file)
  const r32 = (x) => (le ? rd32(b, o + x) : rd32be(b, o + x));
  const ncmds = r32(16), sizeofcmds = r32(20);
  const filetype = r32(12);
  if (ncmds < 1 || ncmds > 4096 || sizeofcmds > 0x1000000 || filetype < 1 || filetype > 12) return null;
  let p = is64 ? 32 : 28;
  let end = p + sizeofcmds;
  for (let i = 0; i < ncmds; i++) {
    if (o + p + 8 > b.length) return null;
    const cmd = r32(p), size = r32(p + 4);
    if (size < 8 || size % 4) return null;
    if (cmd === 0x19) { const fo = r32(p + 40) + r32(p + 44) * 0x100000000, fs = r32(p + 48) + r32(p + 52) * 0x100000000; end = Math.max(end, fo + fs); }
    if (cmd === 0x1) { end = Math.max(end, r32(p + 32) + r32(p + 36)); }
    if (cmd === 0x1d || cmd === 0x26 || cmd === 0x29) end = Math.max(end, r32(p + 8) + r32(p + 12));
    if (cmd === 0x2) end = Math.max(end, r32(p + 16) + r32(p + 20));
    p += size;
    if (p > 32 + sizeofcmds + 8) return null;
  }
  return { length: end, info: `Mach-O ${is64 ? '64' : '32'}-bit, ${ncmds} load commands`, how: 'Mach-O magic, load commands walk cleanly' };
}

function machoFatLength(b, o) {
  const n = rd32be(b, o + 4);
  if (n < 1 || n > 20) return null;
  let end = 8 + n * 20;
  for (let i = 0; i < n; i++) {
    const q = o + 8 + i * 20;
    const off = rd32be(b, q + 8), size = rd32be(b, q + 12);
    if (off < 0 || off + 4 > b.length - o) return null;
    if (!machoThinLength(b, o + off)) return null;
    end = Math.max(end, off + size);
  }
  return { length: end, info: `Mach-O universal binary, ${n} architectures`, how: 'fat header, every slice is a valid Mach-O' };
}

function pngLength(b, o) {
  if (rd32be(b, o + 8) !== 13 || rdAscii(b, o + 12, 4) !== 'IHDR') return null;
  if (crc32Of(b, o + 12, o + 29) !== rd32be(b, o + 29)) return null;
  let p = o + 8;
  let chunks = 0;
  while (p + 12 <= b.length) {
    const len = rd32be(b, p);
    const t = rdAscii(b, p + 4, 4);
    if (!/^[A-Za-z]{4}$/.test(t) || len > 0x7fffffff) return null;
    p += 12 + len;
    chunks++;
    if (t === 'IEND') return { length: p - o, info: `PNG ${rd32be(b, o + 16)} x ${rd32be(b, o + 20)}, ${chunks} chunks`, how: 'IHDR CRC valid, chunk chain ends with IEND' };
  }
  return null;
}

function jpegLength(b, o) {
  let p = o + 2;
  let sawSos = false, segs = 0;
  while (p + 4 <= b.length) {
    if (b[p] !== 0xff) return null;
    let m = b[p + 1];
    while (m === 0xff && p + 2 < b.length) { p++; m = b[p + 1]; }
    if (m === 0xd9) return sawSos ? { length: p + 2 - o, info: `JPEG, ${segs} segments`, how: 'segment chain from SOI through SOS to EOI' } : null;
    if ((m >= 0xd0 && m <= 0xd7) || m === 0x01) { p += 2; continue; }
    const VALID = (m >= 0xc0 && m <= 0xcf) || (m >= 0xda && m <= 0xfe);
    if (!VALID) return null;
    const len = rd16be(b, p + 2);
    if (len < 2) return null;
    p += 2 + len;
    segs++;
    if (m === 0xda) {
      sawSos = true;
      while (p + 1 < b.length) {
        if (b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7) && b[p + 1] !== 0xff) break;
        p++;
      }
    }
  }
  return null;
}

function gifLength(b, o) {
  const v = rdAscii(b, o, 6);
  if (v !== 'GIF87a' && v !== 'GIF89a') return null;
  const flags = b[o + 10];
  let p = o + 13 + (flags & 0x80 ? 3 * (2 << (flags & 7)) : 0);
  let frames = 0;
  const skipSub = () => { while (p < b.length) { const n = b[p]; p += 1 + n; if (n === 0) return true; } return false; };
  while (p < b.length) {
    const c = b[p];
    if (c === 0x3b) return frames ? { length: p + 1 - o, info: `GIF ${rd16(b, o + 6)} x ${rd16(b, o + 8)}, ${frames} frame(s)`, how: 'block structure walks to the trailer' } : null;
    if (c === 0x21) { p += 2; if (!skipSub()) return null; } else if (c === 0x2c) {
      const lf = b[p + 9];
      p += 10 + (lf & 0x80 ? 3 * (2 << (lf & 7)) : 0);
      p++; // LZW minimum code size
      if (!skipSub()) return null;
      frames++;
    } else return null;
  }
  return null;
}

function bmpLength(b, o) {
  const size = rd32(b, o + 2);
  if (rd32(b, o + 6) !== 0) return null;
  const pix = rd32(b, o + 10), dib = rd32(b, o + 14);
  if (![12, 40, 52, 56, 64, 108, 124].includes(dib)) return null;
  if (size < 14 + dib || pix < 14 + dib || pix >= size) return null;
  const w = dib === 12 ? rd16(b, o + 18) : rd32(b, o + 18) | 0;
  const h = dib === 12 ? rd16(b, o + 20) : rd32(b, o + 22) | 0;
  const planes = rd16(b, o + (dib === 12 ? 22 : 26)), bpp = rd16(b, o + (dib === 12 ? 24 : 28));
  if (planes !== 1 || ![1, 2, 4, 8, 16, 24, 32].includes(bpp) || w <= 0 || w > 65535 || h === 0 || Math.abs(h) > 65535) return null;
  if (dib >= 40) {
    const comp = rd32(b, o + 30);
    if (comp > 13) return null;
    if (comp === 0) {
      const row = Math.floor((w * bpp + 31) / 32) * 4;
      if (pix + row * Math.abs(h) > size + 4) return null;
    }
  }
  return { length: size, info: `BMP ${w} x ${Math.abs(h)}, ${bpp} bpp`, how: 'file size, DIB header size, planes and bit depth consistent' };
}

function zlibLength(b, o) {
  const cmf = b[o], flg = b[o + 1];
  if ((cmf & 0x0f) !== 8 || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31 !== 0 || (flg & 0x20)) return null;
  const r = tryInflate(b, o, false, 256 * 1024 * 1024);
  if (!r || r.capped || r.consumed < 8 || r.outLen < 32) return null;
  return { length: r.consumed, info: `zlib stream, ${r.outLen} bytes decompressed`, how: 'valid CMF/FLG pair, inflates to the end with a matching Adler-32' };
}

function gzipLength(b, o) {
  const flg = b[o + 3];
  if (flg & 0xe0) return null;
  const os = b[o + 9];
  if (os > 13 && os !== 255) return null;
  let p = o + 10;
  let name = '';
  if (flg & 4) p += 2 + rd16(b, p);
  if (flg & 8) { const s = p; while (p < b.length && b[p]) p++; name = rdAscii(b, s, Math.min(p - s, 255)); p++; }
  if (flg & 16) { while (p < b.length && b[p]) p++; p++; }
  if (flg & 2) p += 2;
  if (p >= b.length) return null;
  const r = tryInflate(b, p, true, 256 * 1024 * 1024);
  if (!r || r.capped) return null;
  const end = p + r.consumed + 8;
  if (end > b.length) return null;
  if (rd32(b, end - 4) !== (r.outLen >>> 0)) return null;
  return { length: end - o, info: `gzip${name ? ` (original name ${name})` : ''}, ${r.outLen} bytes decompressed`, how: 'gzip header valid, deflate stream complete, size trailer matches' };
}

function zipLength(b, o, ctx) {
  const ver = rd16(b, o + 4), flags = rd16(b, o + 6), method = rd16(b, o + 8);
  const nameLen = rd16(b, o + 26), extraLen = rd16(b, o + 28);
  if ((ver & 0xff) > 63 || (flags & 0xff80 & ~0x0800 & ~0x2000) || ![0, 1, 6, 8, 9, 12, 14, 19, 93, 95, 98, 99].includes(method)) return null;
  if (nameLen < 1 || nameLen > 1024 || extraLen > 4096 || o + 30 + nameLen > b.length) return null;
  for (let i = 0; i < nameLen; i++) { const c = b[o + 30 + i]; if (c < 0x20 || c === 0x7f) return null; }
  if (!ctx.eocds) {
    ctx.eocds = [];
    for (let i = 0; i + 22 <= b.length; i++) if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) ctx.eocds.push(i);
  }
  for (const e of ctx.eocds) {
    if (e < o) continue;
    const count = rd16(b, e + 10), cdSize = rd32(b, e + 12), cdOff = rd32(b, e + 16), cl = rd16(b, e + 20);
    const cdStart = e - cdSize;
    if (cdStart < o || rd32(b, cdStart) !== 0x02014b50) continue;
    if (cdStart - cdOff !== o && cdOff !== 0xffffffff) continue;
    return { length: e + 22 + cl - o, info: `ZIP archive, ${count} entr${count === 1 ? 'y' : 'ies'} (first: ${rdAscii(b, o + 30, nameLen)})`, how: 'local header fields sane, end record and central directory point back to this offset', container: 'zip' };
  }
  return null;
}

function sevenZipLength(b, o) {
  if (b[o + 6] !== 0) return null;
  if (crc32Of(b, o + 12, o + 32) !== rd32(b, o + 8)) return null;
  const nOff = rd32(b, o + 12) + rd32(b, o + 16) * 0x100000000, nSize = rd32(b, o + 20) + rd32(b, o + 24) * 0x100000000;
  return { length: 32 + nOff + nSize, info: `7-Zip archive, version 0.${b[o + 7]}`, how: 'start header CRC valid' };
}

function readVint(b, p) { let v = 0, m = 1, i = 0; while (p + i < b.length && i < 10) { const c = b[p + i]; v += (c & 0x7f) * m; m *= 128; i++; if (!(c & 0x80)) return [v, i]; } return [-1, i]; }

function rarLength(b, o) {
  if (b[o + 6] === 1 && b[o + 7] === 0) {
    let p = o + 8;
    let blocks = 0;
    while (p + 7 <= b.length) {
      const crc = rd32(b, p);
      const [hs, n1] = readVint(b, p + 4);
      if (hs < 0 || hs > 0x200000 || p + 4 + n1 + hs > b.length) return null;
      if (crc32Of(b, p + 4, p + 4 + n1 + hs) !== crc) return null;
      let q = p + 4 + n1;
      const [type, n2] = readVint(b, q); q += n2;
      const [flags, n3] = readVint(b, q); q += n3;
      let dataSize = 0;
      if (flags & 1) { const [x, n] = readVint(b, q); q += n; }
      if (flags & 2) { const [d] = readVint(b, q); dataSize = d; }
      p = p + 4 + n1 + hs + dataSize;
      blocks++;
      if (type === 5) return { length: p - o, info: `RAR 5 archive, ${blocks} blocks`, how: 'header CRCs valid, block chain reaches the end-of-archive header' };
    }
    return null;
  }
  if (b[o + 6] === 0) {
    let p = o + 7;
    let first = true;
    while (p + 7 <= b.length) {
      const crc = rd16(b, p), type = b[p + 2], flags = rd16(b, p + 3), size = rd16(b, p + 5);
      if (size < 7 || type < 0x72 || type > 0x7b) return null;
      if (first) { if (type !== 0x73 || (crc32Of(b, p + 2, p + size) & 0xffff) !== crc) return null; first = false; }
      let add = 0;
      if ((flags & 0x8000) || type === 0x74) add = rd32(b, p + 7);
      p += size + add;
      if (type === 0x7b) return { length: p - o, info: 'RAR 4 archive', how: 'main header CRC valid, block chain reaches the end marker' };
    }
    if (!first && p >= b.length) return { length: b.length - o, info: 'RAR 4 archive (no end marker)', how: 'main header CRC valid, block chain runs to the end of the data' };
    return null;
  }
  return null;
}

function bzip2Length(b, o) {
  if (b[o + 3] < 0x31 || b[o + 3] > 0x39) return null;
  if (rdAscii(b, o + 4, 6) !== '1AY&SY' && !(b[o + 4] === 0x17 && b[o + 5] === 0x72)) return null;
  // find the 48-bit end-of-stream magic 0x177245385090 at any bit position
  let hi = 0, lo = 0; // 24 + 24 bits
  const limitBits = (b.length - o) * 8;
  for (let bit = 32; bit < limitBits; bit++) {
    const byte = b[o + (bit >> 3)];
    const v = (byte >> (7 - (bit & 7))) & 1;
    hi = ((hi << 1) | (lo >>> 23)) & 0xffffff;
    lo = ((lo << 1) | v) & 0xffffff;
    if (hi === 0x177245 && lo === 0x385090) {
      const endBit = bit + 1 + 32;
      return { length: Math.ceil(endBit / 8), info: `bzip2 stream, block size ${b[o + 3] - 0x30}00k`, how: 'block magic after the header, end-of-stream marker found' };
    }
  }
  return null;
}

function zstdLength(b, o) {
  const fhd = b[o + 4];
  if (fhd & 0x08) return null; // reserved bit
  const single = (fhd >> 5) & 1;
  let p = o + 5 + (single ? 0 : 1) + [0, 1, 2, 4][fhd & 3] + [single ? 1 : 0, 2, 4, 8][fhd >> 6];
  let blocks = 0;
  while (p + 3 <= b.length) {
    const h = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16);
    const last = h & 1, type = (h >> 1) & 3, size = h >> 3;
    if (type === 3 || size > 131072) return null;
    p += 3 + (type === 1 ? 1 : size);
    blocks++;
    if (last) {
      if (fhd & 4) p += 4;
      if (p > b.length) return null;
      return { length: p - o, info: `Zstandard frame, ${blocks} blocks`, how: 'frame header valid, block chain ends with the last-block flag' };
    }
  }
  return null;
}

function riffLength(b, o) {
  const form = rdAscii(b, o + 8, 4);
  const KNOWN = { WEBP: 'WebP image', WAVE: 'WAV audio', 'AVI ': 'AVI video', ACON: 'animated cursor', RMID: 'MIDI', CDXA: 'CD-XA' };
  if (!KNOWN[form]) return null;
  const size = rd32(b, o + 4);
  if (size < 4) return null;
  const sub = rdAscii(b, o + 12, 4);
  if (!/^[A-Za-z0-9 _]{4}$/.test(sub)) return null;
  return { length: size + 8 + (size & 1), info: KNOWN[form], how: `RIFF size field, form type ${form.trim()}, first chunk ${sub.trim()}` };
}

function oggLength(b, o) {
  if (b[o + 4] !== 0 || !(b[o + 5] & 2)) return null;
  let p = o;
  let pages = 0;
  while (p + 27 <= b.length && rdAscii(b, p, 4) === 'OggS' && b[p + 4] === 0) {
    const n = b[p + 26];
    let len = 27 + n;
    for (let i = 0; i < n; i++) len += b[p + 27 + i];
    p += len;
    pages++;
  }
  if (pages < 1 || p > b.length) return null;
  return { length: p - o, info: `Ogg stream, ${pages} pages`, how: 'page chain from a beginning-of-stream page' };
}

function sqliteLength(b, o) {
  let ps = rd16be(b, o + 16);
  if (ps === 1) ps = 65536;
  if (ps < 512 || ps > 65536 || (ps & (ps - 1))) return null;
  if (b[o + 21] !== 64 || b[o + 22] !== 32 || b[o + 23] !== 32) return null;
  const pages = rd32be(b, o + 28);
  return { length: pages ? pages * ps : b.length - o, info: `SQLite 3 database, ${pages || '?'} pages of ${ps}`, how: 'page size and fixed payload fractions valid' };
}

function cabLength(b, o) {
  if (rd32(b, o + 4) !== 0 || b[o + 24] !== 3 || b[o + 25] !== 1) return null;
  const size = rd32(b, o + 8), files = rd32(b, o + 16);
  if (size < 36 || files >= size) return null;
  return { length: size, info: `Cabinet archive, ${rd16(b, o + 28)} file(s)`, how: 'header size, file table offset and version 1.3 consistent' };
}

function oleLength(b, o) {
  if (rd16(b, o + 0x1c) !== 0xfffe) return null;
  const major = rd16(b, o + 0x1a), shift = rd16(b, o + 0x1e);
  if (!((major === 3 && shift === 9) || (major === 4 && shift === 12))) return null;
  const ss = 1 << shift;
  const nFat = rd32(b, o + 0x2c);
  if (nFat < 1 || nFat > 0x100000) return null;
  let maxUsed = 0;
  for (let i = 0; i < Math.min(nFat, 109); i++) {
    const s = rd32(b, o + 0x4c + i * 4);
    if (s >= 0xfffffffa) continue;
    maxUsed = Math.max(maxUsed, s);
    const base = o + (s + 1) * ss;
    for (let k = 0; k < ss / 4; k++) {
      const v = rd32(b, base + k * 4);
      if (v < 0) break;
      if (v !== 0xffffffff) maxUsed = Math.max(maxUsed, i * (ss / 4) + k);
    }
  }
  return { length: (maxUsed + 2) * ss, info: `OLE2 compound file, version ${major}, ${nFat} FAT sector(s)`, how: 'byte-order mark and sector size consistent; length from the FAT' };
}

function lnkLength(b, o) {
  const CLSID = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
  for (let i = 0; i < 16; i++) if (b[o + 4 + i] !== CLSID[i]) return null;
  const flags = rd32(b, o + 0x14);
  let p = o + 0x4c;
  if (flags & 1) p += 2 + rd16(b, p);
  if (flags & 2) { const s = rd32(b, p); if (s < 0) return null; p += s; }
  const uni = flags & 0x80;
  for (const bit of [4, 8, 16, 32, 64]) if (flags & bit) p += 2 + rd16(b, p) * (uni ? 2 : 1);
  let guard = 0;
  while (p + 4 <= b.length && guard++ < 64) {
    const s = rd32(b, p);
    if (s < 4) return { length: p + 4 - o, info: 'Windows shortcut (LNK)', how: 'header CLSID matches, structure walks to the terminal block' };
    p += s;
  }
  return null;
}

function tiffLength(b, o) {
  const le = b[o] === 0x49;
  const r16 = (x) => (le ? rd16(b, o + x) : rd16be(b, o + x));
  const r32 = (x) => (le ? rd32(b, o + x) : rd32be(b, o + x));
  const ifd = r32(4);
  if (ifd < 8 || o + ifd + 2 > b.length) return null;
  const n = r16(ifd);
  if (n < 1 || n > 1000 || o + ifd + 2 + n * 12 > b.length) return null;
  const SZ = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 0, 0, 8, 8, 8];
  let end = ifd + 2 + n * 12 + 4;
  const tags = {};
  for (let i = 0; i < n; i++) {
    const e = ifd + 2 + i * 12;
    const tag = r16(e), type = r16(e + 2), cnt = r32(e + 4);
    if (type < 1 || type > 18 || !SZ[type]) return null;
    const bytes = SZ[type] * cnt;
    const valOff = bytes > 4 ? r32(e + 8) : e + 8;
    if (bytes > 4) end = Math.max(end, valOff + bytes);
    tags[tag] = { type, cnt, valOff };
  }
  const arr = (t) => {
    const x = tags[t];
    if (!x) return [];
    const out = [];
    for (let i = 0; i < Math.min(x.cnt, 100000); i++) out.push(x.type === 3 ? r16(x.valOff + i * 2) : r32(x.valOff + i * 4));
    return out;
  };
  for (const [ot, ct] of [[273, 279], [324, 325], [513, 514]]) {
    const offs = arr(ot), cnts = arr(ct);
    if (ot === 513 && offs.length && cnts.length) { end = Math.max(end, offs[0] + cnts[0]); continue; }
    for (let i = 0; i < Math.min(offs.length, cnts.length); i++) end = Math.max(end, offs[i] + cnts[i]);
  }
  if (!tags[256] || !tags[257]) return null; // width and height are mandatory
  return { length: end, info: `TIFF, ${n} tags in the first directory`, how: 'first directory parses, width and height tags present' };
}

function pdfLength(b, o, ctx) {
  if (!/^%PDF-[12]\.\d/.test(rdAscii(b, o, 8))) return null;
  if (!/\d+\s+\d+\s+obj/.test(rdAscii(b, o, 4096))) return null;
  // last %%EOF before the next PDF header (if any)
  let end = -1;
  for (let i = o + 8; i + 5 <= b.length; i++) {
    if (b[i] === 0x25 && b[i + 1] === 0x25 && b[i + 2] === 0x45 && b[i + 3] === 0x4f && b[i + 4] === 0x46) end = i + 5;
    else if (b[i] === 0x25 && b[i + 1] === 0x50 && b[i + 2] === 0x44 && b[i + 3] === 0x46 && b[i + 4] === 0x2d && end > 0) break;
  }
  if (end < 0) return null;
  while (end < b.length && (b[end] === 0x0d || b[end] === 0x0a)) end++;
  return { length: end - o, info: `PDF ${rdAscii(b, o + 5, 3)}`, how: 'header with version, objects present, ends at %%EOF' };
}

// first byte -> candidate signatures
const CARVERS = [
  { type: 'PE', ext: 'exe', magic: [0x4d, 0x5a], fn: peLength, skip: false },
  { type: 'ELF', ext: 'elf', magic: [0x7f, 0x45, 0x4c, 0x46], fn: elfLength, skip: false },
  { type: 'Mach-O', ext: 'macho', magic: [0xcf, 0xfa, 0xed, 0xfe], fn: machoThinLength, skip: false },
  { type: 'Mach-O', ext: 'macho', magic: [0xce, 0xfa, 0xed, 0xfe], fn: machoThinLength, skip: false },
  { type: 'Mach-O', ext: 'macho', magic: [0xfe, 0xed, 0xfa, 0xcf], fn: machoThinLength, skip: false },
  { type: 'Mach-O', ext: 'macho', magic: [0xfe, 0xed, 0xfa, 0xce], fn: machoThinLength, skip: false },
  { type: 'Mach-O universal', ext: 'macho', magic: [0xca, 0xfe, 0xba, 0xbe], fn: machoFatLength, skip: false },
  { type: 'PNG', ext: 'png', magic: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], fn: pngLength, skip: true },
  { type: 'JPEG', ext: 'jpg', magic: [0xff, 0xd8, 0xff], fn: jpegLength, skip: true },
  { type: 'GIF', ext: 'gif', magic: [0x47, 0x49, 0x46, 0x38], fn: gifLength, skip: true },
  { type: 'BMP', ext: 'bmp', magic: [0x42, 0x4d], fn: bmpLength, skip: true },
  { type: 'TIFF', ext: 'tif', magic: [0x49, 0x49, 0x2a, 0x00], fn: tiffLength, skip: true },
  { type: 'TIFF', ext: 'tif', magic: [0x4d, 0x4d, 0x00, 0x2a], fn: tiffLength, skip: true },
  { type: 'PDF', ext: 'pdf', magic: [0x25, 0x50, 0x44, 0x46, 0x2d], fn: pdfLength, skip: true },
  { type: 'ZIP', ext: 'zip', magic: [0x50, 0x4b, 0x03, 0x04], fn: zipLength, skip: true },
  { type: 'RAR', ext: 'rar', magic: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], fn: rarLength, skip: true },
  { type: '7Z', ext: '7z', magic: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], fn: sevenZipLength, skip: true },
  { type: 'GZIP', ext: 'gz', magic: [0x1f, 0x8b, 0x08], fn: gzipLength, skip: true },
  { type: 'BZIP2', ext: 'bz2', magic: [0x42, 0x5a, 0x68], fn: bzip2Length, skip: true },
  { type: 'ZSTD', ext: 'zst', magic: [0x28, 0xb5, 0x2f, 0xfd], fn: zstdLength, skip: true },
  { type: 'CAB', ext: 'cab', magic: [0x4d, 0x53, 0x43, 0x46], fn: cabLength, skip: true },
  { type: 'OLE2', ext: 'ole', magic: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], fn: oleLength, skip: false },
  { type: 'LNK', ext: 'lnk', magic: [0x4c, 0x00, 0x00, 0x00], fn: lnkLength, skip: false },
  { type: 'RIFF', ext: 'riff', magic: [0x52, 0x49, 0x46, 0x46], fn: riffLength, skip: true },
  { type: 'OGG', ext: 'ogg', magic: [0x4f, 0x67, 0x67, 0x53], fn: oggLength, skip: true },
  { type: 'SQLite', ext: 'sqlite', magic: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00], fn: sqliteLength, skip: true },
  { type: 'ZLIB', ext: 'zlib', magic: [0x78], fn: zlibLength, skip: true, second: [0x01, 0x5e, 0x9c, 0xda] },
];
const BY_FIRST = new Map();
for (const c of CARVERS) { if (!BY_FIRST.has(c.magic[0])) BY_FIRST.set(c.magic[0], []); BY_FIRST.get(c.magic[0]).push(c); }

/**
 * Structured strict carve. Returns { items, scanned } where items are
 * [{ index, type, ext, offset, length, end, truncated, info, how, self }].
 * `self` marks the item that is the file itself (offset 0). Options:
 *   skipRanges: [[from, to)] regions not to scan (e.g. a container's payload).
 */
export function carveScanStrict(bytes, { skipRanges = [] } = {}) {
  const b = bytes;
  const items = [];
  const ctx = {};
  const ranges = skipRanges.slice().sort((x, y) => x[0] - y[0]);
  let ri = 0;
  for (let i = 0; i < b.length; i++) {
    while (ri < ranges.length && ranges[ri][1] <= i) ri++;
    if (ri < ranges.length && ranges[ri][0] <= i) { i = ranges[ri][1] - 1; continue; }
    const cands = BY_FIRST.get(b[i]);
    if (!cands) continue;
    for (const c of cands) {
      let okMagic = true;
      for (let k = 1; k < c.magic.length; k++) if (b[i + k] !== c.magic[k]) { okMagic = false; break; }
      if (!okMagic) continue;
      if (c.second && !c.second.includes(b[i + 1])) continue;
      let r = null;
      try { r = c.fn(b, i, ctx); } catch { r = null; }
      if (!r || !(r.length > 0)) continue;
      const declared = r.length;
      const truncated = i + declared > b.length;
      const length = truncated ? b.length - i : declared;
      items.push({ index: items.length, type: c.type, ext: c.ext, offset: i, length, end: i + length, declaredLength: declared, truncated, info: r.info, how: r.how, self: i === 0, container: !!c.skip });
      if (c.skip && length > 1) { i += length - 1; }
      break;
    }
  }
  return { items, scanned: b.length };
}

// Compact form used by carveScanBytes: [{ type, offset, length }] (confirmed items only).
function carveScan(bytes) {
  return carveScanStrict(bytes).items.map((f) => ({ type: f.type, offset: f.offset, length: f.length, info: f.info, how: f.how, truncated: f.truncated }));
}

export function carveFiles(input, action, index, outFormat) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const found = carveScanStrict(bytes).items;
  const act = action || 'report';

  if (act === 'extract') {
    const idx = parseInt(index, 10) || 0;
    if (!found.length) return 'No embedded files found to extract.';
    if (idx < 0 || idx >= found.length) return `Error: carveIndex ${idx} out of range (0..${found.length - 1}).`;
    const f = found[idx];
    const region = bytes.subarray(f.offset, f.offset + f.length);
    const fmt = (outFormat === 'base64') ? 'base64' : 'hex';
    return emitBytes(region, fmt);
  }

  const lines = [];
  lines.push(`Embedded file carver - scanned ${bytes.length} bytes, ${found.length} confirmed item(s)`);
  lines.push('-'.repeat(60));
  if (!found.length) {
    lines.push('No known file signatures detected.');
  } else {
    found.forEach((f, i) => {
      const len = f.truncated ? `${f.length} bytes (truncated: declared ${f.declaredLength})` : `${f.length} bytes`;
      lines.push(`[${i}] ${f.type.padEnd(16)} offset ${f.offset}  ${len}${f.self ? '  (the file itself)' : ''}`);
      lines.push(`      ${f.info} - ${f.how}`);
    });
  }
  const primary = found.find(f => f.offset === 0);
  if (primary && primary.end < bytes.length) {
    const trailing = bytes.length - primary.end;
    lines.push('-'.repeat(60));
    lines.push(`APPENDED DATA: ${trailing} byte(s) after the end of the ${primary.type} (offset ${primary.end}).`);
    const peek = bytes.subarray(primary.end, Math.min(bytes.length, primary.end + 16));
    lines.push(`  first bytes: ${bytesToHex(peek)}`);
  }
  return lines.join('\n');
}

// ===========================================================================
// Bit-plane / LSB extract (stegsolve-style) from a raw-RGBA carrier
// ===========================================================================
const CHANNEL_OFFSET = { r: 0, g: 1, b: 2, a: 3 };

export function bitPlaneView(input, channel, bitPlane, order) {
  const s = (input == null ? '' : String(input)).trim();
  if (!s.startsWith('SIMG1:')) {
    return 'Error: bit-plane extraction needs a raw-RGBA "SIMG1:" carrier (the steganography uploader produces one from an image). Compressed PNG/JPEG blobs need a canvas.';
  }
  let img;
  try { img = decodeImageCarrier(s); } catch (e) { return 'Error decoding image carrier: ' + e.message; }
  const { data, width, height } = img;
  const ch = (channel || 'r').toLowerCase();
  const plane = Math.max(0, Math.min(7, parseInt(bitPlane, 10) || 0));
  const ord = (order === 'col') ? 'col' : 'row';
  const channels = (ch === 'all') ? ['r', 'g', 'b'] : [CHANNEL_OFFSET[ch] !== undefined ? ch : 'r'];

  const bits = [];
  const pushPixel = (pxIndex) => {
    const base = pxIndex * 4;
    for (const c of channels) {
      bits.push((data[base + CHANNEL_OFFSET[c]] >> plane) & 1);
    }
  };
  if (ord === 'row') {
    for (let i = 0; i < width * height; i++) pushPixel(i);
  } else {
    for (let x = 0; x < width; x++) for (let y = 0; y < height; y++) pushPixel(y * width + x);
  }

  // Assemble bits MSB-first into bytes, decode a readable run until a NUL.
  let decoded = '';
  let stopped = false;
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let byte = 0;
    for (let k = 0; k < 8; k++) byte = (byte << 1) | bits[i + k];
    if (byte === 0) { stopped = true; break; }
    decoded += String.fromCharCode(byte);
  }
  const printable = decoded.replace(/[^\x09\x0A\x0D\x20-\x7E]/g, '.');
  const bitPreview = bits.slice(0, 256).join('');
  return [
    `Bit-plane extract - channel=${ch}, bitPlane=${plane}, order=${ord}, ${width}x${height}, ${bits.length} bits`,
    '-'.repeat(60),
    `Decoded (bits -> ASCII${stopped ? ', stopped at NUL' : ''}): ${JSON.stringify(decoded)}`,
    `Printable view: ${printable}`,
    '',
    `First ${Math.min(256, bits.length)} bits: ${bitPreview}`
  ].join('\n');
}

// ===========================================================================
// strings - printable runs from binary input
// ===========================================================================
export function stringsExtract(input, minLen, encoding) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const n = Math.max(1, parseInt(minLen, 10) || 4);
  const enc = (encoding || 'ascii').toLowerCase();
  const results = [];

  // ASCII runs
  if (enc === 'ascii' || enc === 'all') {
    let start = -1, cur = '';
    for (let i = 0; i <= bytes.length; i++) {
      const b = i < bytes.length ? bytes[i] : -1;
      const printable = b >= 0x20 && b <= 0x7E;
      if (printable) { if (start < 0) start = i; cur += String.fromCharCode(b); }
      else { if (cur.length >= n) results.push([start, 'ascii', cur]); start = -1; cur = ''; }
    }
  }
  // UTF-16LE runs (char, 0x00 pairs) - common on Windows / in PE files
  if (enc === 'unicode' || enc === 'utf16' || enc === 'all') {
    let start = -1, cur = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      const lo = bytes[i], hi = bytes[i + 1];
      const printable = hi === 0x00 && lo >= 0x20 && lo <= 0x7E;
      if (printable) { if (start < 0) start = i; cur += String.fromCharCode(lo); }
      else { if (cur.length >= n) results.push([start, 'utf16', cur]); start = -1; cur = ''; }
    }
    if (cur.length >= n) results.push([start, 'utf16', cur]);
  }

  results.sort((a, b) => a[0] - b[0]);
  if (!results.length) return `No printable strings of length >= ${n} found.`;
  const header = `Strings (min length ${n}, encoding ${enc}) - ${results.length} found`;
  const body = results.map(([off, kind, str]) => `${String(off).padStart(8)}  ${kind === 'utf16' ? '[u]' : '   '} ${str}`).join('\n');
  return `${header}\n${'-'.repeat(60)}\n${body}`;
}

// ===========================================================================
// Entropy map - per-block Shannon entropy (locate encrypted/compressed regions)
// ===========================================================================
function blockEntropy(bytes, from, to) {
  const freq = new Array(256).fill(0);
  const total = to - from;
  if (total <= 0) return 0;
  for (let i = from; i < to; i++) freq[bytes[i]]++;
  let h = 0;
  for (let v = 0; v < 256; v++) {
    if (!freq[v]) continue;
    const p = freq[v] / total;
    h -= p * Math.log2(p);
  }
  return h; // 0..8 bits/byte
}

export function entropyMap(input, blockSize) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (bytes.length === 0) return 'No input bytes supplied.';
  const bs = Math.max(16, parseInt(blockSize, 10) || 256);
  const overall = blockEntropy(bytes, 0, bytes.length);
  const lines = [];
  lines.push(`Entropy map - ${bytes.length} bytes, block ${bs}, overall ${overall.toFixed(3)} bits/byte (max 8)`);
  lines.push('-'.repeat(60));
  for (let off = 0; off < bytes.length; off += bs) {
    const end = Math.min(bytes.length, off + bs);
    const h = blockEntropy(bytes, off, end);
    const barLen = Math.round((h / 8) * 40);
    const bar = '#'.repeat(barLen) + '.'.repeat(40 - barLen);
    const flag = h >= 7.5 ? '  <- high (encrypted/compressed?)' : '';
    lines.push(`${String(off).padStart(8)}  ${h.toFixed(3)}  ${bar}${flag}`);
    if (off >= bs * 2000) { lines.push('... (truncated block listing)'); break; }
  }
  return lines.join('\n');
}

// ===========================================================================
// STRUCTURED HELPERS (for the Steganography view's Analyze workspace)
// Byte-in / data-out versions of carve_files, strings, entropy map and EXIF so
// the UI can render complete tables and charts (no listing caps) without
// base64-encoding large files or parsing reports. Ops above are unchanged.
// ===========================================================================

/** All signature hits: [{ type, offset, length|null }] (same scan as carve_files). */
export function carveScanBytes(bytes) {
  return carveScan(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
}

/** Printable strings: [{ offset, kind: 'ascii'|'utf16', text }] sorted by offset. */
export function stringsFromBytes(bytes, minLen = 4, encoding = 'ascii') {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const n = Math.max(1, parseInt(minLen, 10) || 4);
  const enc = String(encoding || 'ascii').toLowerCase();
  const out = [];
  if (enc === 'ascii' || enc === 'all') {
    let start = -1;
    for (let i = 0; i <= b.length; i++) {
      const v = i < b.length ? b[i] : -1;
      if (v >= 0x20 && v <= 0x7E) { if (start < 0) start = i; }
      else {
        if (start >= 0 && i - start >= n) {
          let s = '';
          for (let k = start; k < i; k += 0x4000) s += String.fromCharCode.apply(null, b.subarray(k, Math.min(i, k + 0x4000)));
          out.push({ offset: start, kind: 'ascii', text: s });
        }
        start = -1;
      }
    }
  }
  if (enc === 'unicode' || enc === 'utf16' || enc === 'all') {
    let start = -1, cur = '';
    for (let i = 0; i + 1 < b.length; i += 2) {
      const lo = b[i], hi = b[i + 1];
      if (hi === 0x00 && lo >= 0x20 && lo <= 0x7E) { if (start < 0) start = i; cur += String.fromCharCode(lo); }
      else { if (cur.length >= n) out.push({ offset: start, kind: 'utf16', text: cur }); start = -1; cur = ''; }
    }
    if (cur.length >= n) out.push({ offset: start, kind: 'utf16', text: cur });
  }
  out.sort((a, c) => a.offset - c.offset);
  return out;
}

/** Per-block Shannon entropy: { overall, blockSize, blocks: Float32Array } (bits/byte, 0..8). */
export function entropyBlocks(bytes, blockSize = 256) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const bs = Math.max(16, parseInt(blockSize, 10) || 256);
  const nBlocks = Math.ceil(b.length / bs);
  const blocks = new Float32Array(nBlocks);
  const freq = new Uint32Array(256);
  const total = new Float64Array(256);
  for (let k = 0; k < nBlocks; k++) {
    const from = k * bs, to = Math.min(b.length, from + bs);
    freq.fill(0);
    for (let i = from; i < to; i++) freq[b[i]]++;
    let h = 0;
    const len = to - from;
    for (let v = 0; v < 256; v++) {
      total[v] += freq[v];
      if (!freq[v]) continue;
      const p = freq[v] / len;
      h -= p * Math.log2(p);
    }
    blocks[k] = h;
  }
  let overall = 0;
  for (let v = 0; v < 256; v++) {
    if (!total[v]) continue;
    const p = total[v] / b.length;
    overall -= p * Math.log2(p);
  }
  return { overall, blockSize: bs, blocks };
}

/** EXIF / metadata as rows: { rows: [[key, value]], gps: {latitude, longitude} | null }. */
export async function exifRows(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let meta = null;
  try {
    meta = await exifr.parse(b, {
      tiff: true, ifd0: true, exif: true, gps: true, interop: true,
      iptc: true, xmp: true, icc: true, jfif: true, ihdr: true, mergeOutput: true
    });
  } catch (e) {
    return { rows: [], gps: null, note: 'No readable EXIF/metadata found (' + e.message + ').' };
  }
  if (!meta || typeof meta !== 'object') return { rows: [], gps: null, note: 'No EXIF/metadata found.' };
  const rows = [];
  flattenExif(meta, '', rows);
  const gps = (meta.latitude != null && meta.longitude != null) ? { latitude: meta.latitude, longitude: meta.longitude } : null;
  return { rows, gps, note: rows.length ? '' : 'No EXIF/metadata found.' };
}
