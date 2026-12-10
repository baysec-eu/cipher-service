// Carrier-agnostic steganography: appended-data embedding.
//
// The highest-value technique that works on ANY file type (image, audio, PDF,
// executable, archive, video container ...). The payload is appended AFTER the
// container's logical end: virtually every format ignores trailing bytes, so
// the file still opens normally while secretly carrying data. This is the
// classic "polyglot / appended-data" trick.
//
// Container layout (all appended after the original bytes):
//   original file bytes
//   MAGIC            : 8 bytes  "STEGAPP1"
//   payloadLength    : 4 bytes  little-endian uint32
//   payload          : payloadLength bytes (arbitrary, may be encrypted)
//   MAGIC            : 8 bytes  "STEGAPP1"  (trailer, so extraction can scan
//                               backwards from EOF without parsing the carrier)
//
// Pure byte functions (no DOM, no canvas) so they run in the browser, in Node
// tests, and behind the text-based ops below.

const MAGIC = Uint8Array.from([0x53, 0x54, 0x45, 0x47, 0x41, 0x50, 0x50, 0x31]); // "STEGAPP1"

function u32le(n) {
  const b = new Uint8Array(4);
  b[0] = n & 0xff; b[1] = (n >>> 8) & 0xff; b[2] = (n >>> 16) & 0xff; b[3] = (n >>> 24) & 0xff;
  return b;
}

function matchAt(bytes, pos, needle) {
  if (pos < 0 || pos + needle.length > bytes.length) return false;
  for (let i = 0; i < needle.length; i++) if (bytes[pos + i] !== needle[i]) return false;
  return true;
}

/**
 * Append a payload after a carrier's bytes.
 * @param {Uint8Array} carrierBytes
 * @param {Uint8Array} payloadBytes
 * @returns {Uint8Array} carrier + appended-data container
 */
export function appendEmbedBytes(carrierBytes, payloadBytes) {
  const carrier = carrierBytes instanceof Uint8Array ? carrierBytes : new Uint8Array(carrierBytes || []);
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes || []);
  if (payload.length === 0) throw new Error('Nothing to hide: the payload is empty.');
  const len = u32le(payload.length);
  const out = new Uint8Array(carrier.length + MAGIC.length + 4 + payload.length + MAGIC.length);
  let off = 0;
  out.set(carrier, off); off += carrier.length;
  out.set(MAGIC, off); off += MAGIC.length;
  out.set(len, off); off += 4;
  out.set(payload, off); off += payload.length;
  out.set(MAGIC, off);
  return out;
}

/**
 * Recover an appended payload. Scans backwards from EOF for the trailing MAGIC
 * so multiple appends keep working and the carrier itself is never parsed.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} payload bytes
 */
export function appendExtractBytes(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  // The trailer MAGIC sits at the very end.
  const trailerPos = b.length - MAGIC.length;
  if (trailerPos < 0 || !matchAt(b, trailerPos, MAGIC)) {
    throw new Error('No appended-data payload found (missing STEGAPP1 trailer).');
  }
  // Scan backwards for the header MAGIC that precedes the 4-byte length.
  for (let p = trailerPos - 1; p >= MAGIC.length + 4; p--) {
    if (matchAt(b, p - MAGIC.length - 4, MAGIC)) {
      const lenPos = p - 4;
      const payloadLen = b[lenPos] | (b[lenPos + 1] << 8) | (b[lenPos + 2] << 16) | (b[lenPos + 3] << 24);
      if (payloadLen >= 0 && p + payloadLen === trailerPos) {
        return b.slice(p, p + payloadLen);
      }
    }
  }
  // Fallback: derive the header position directly from the trailer.
  throw new Error('Appended-data container is corrupt (length / magic mismatch).');
}

// ---------------------------------------------------------------------------
// Text-op bridges (hex in / hex out) so the technique is also a catalog
// operation and round-trips through the test suite. The MediaSteganography
// component uses the byte functions above directly on uploaded files.
// ---------------------------------------------------------------------------
function hexToBytes(hex) {
  const clean = String(hex || '').trim().replace(/\s+/g, '');
  if (clean.length === 0) throw new Error('Empty hex input.');
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error('Carrier must be hex (even number of 0-9a-f digits). Upload a file via the Steganography panel for binary carriers.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}
const enc = new TextEncoder();
const dec = new TextDecoder();

/**
 * steg_file_embed: append a UTF-8 message after a hex-encoded carrier file.
 * @param {string} input - carrier bytes as hex
 * @param {string} message - secret message
 * @returns {string} modified carrier as hex
 */
export function stegFileEmbed(input, message) {
  const carrier = hexToBytes(input);
  const msg = message == null ? '' : String(message);
  if (msg.length === 0) throw new Error('Nothing to hide: the secret message is empty.');
  return bytesToHex(appendEmbedBytes(carrier, enc.encode(msg)));
}

/**
 * steg_file_extract: recover the appended UTF-8 message from a hex carrier.
 * @param {string} input - modified carrier as hex
 * @returns {string} recovered message
 */
export function stegFileExtract(input) {
  const bytes = hexToBytes(input);
  return dec.decode(appendExtractBytes(bytes));
}
