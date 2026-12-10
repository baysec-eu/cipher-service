/**
 * TOTP (RFC 6238) and HOTP (RFC 4226) implementation using Web Crypto API.
 * No external dependencies.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decode a Base32-encoded string into a Uint8Array.
 * @param {string} input - Base32-encoded string
 * @returns {Uint8Array} Decoded bytes
 */
export function base32Decode(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('Input must be a non-empty string');
  }

  // Strip padding and whitespace, uppercase
  const cleaned = input.replace(/[\s=]/g, '').toUpperCase();

  let bits = '';
  for (const char of cleaned) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) {
      throw new Error(`Invalid Base32 character: ${char}`);
    }
    bits += index.toString(2).padStart(5, '0');
  }

  // Convert bit string to bytes
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(bits.substring(i * 8, i * 8 + 8), 2);
  }

  return bytes;
}

/**
 * Map algorithm name to Web Crypto digest name.
 * @param {string} algorithm
 * @returns {string}
 */
function mapAlgorithm(algorithm) {
  const map = {
    'SHA-1': 'SHA-1',
    'SHA1': 'SHA-1',
    'SHA-256': 'SHA-256',
    'SHA256': 'SHA-256',
    'SHA-512': 'SHA-512',
    'SHA512': 'SHA-512',
  };
  const mapped = map[algorithm.toUpperCase().replace(' ', '-')];
  if (!mapped) {
    throw new Error(`Unsupported algorithm: ${algorithm}. Supported: SHA-1, SHA-256, SHA-512`);
  }
  return mapped;
}

/**
 * Compute HMAC using Web Crypto API.
 * @param {Uint8Array} key - The secret key bytes
 * @param {Uint8Array} message - The message to sign
 * @param {string} algorithm - Hash algorithm (SHA-1, SHA-256, SHA-512)
 * @returns {Promise<Uint8Array>} HMAC result
 */
async function hmac(key, message, algorithm) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature);
}

/**
 * Convert a counter value to an 8-byte big-endian Uint8Array.
 * @param {number} counter
 * @returns {Uint8Array}
 */
function counterToBytes(counter) {
  const bytes = new Uint8Array(8);
  let value = counter;
  for (let i = 7; i >= 0; i--) {
    bytes[i] = value & 0xff;
    value = Math.floor(value / 256);
  }
  return bytes;
}

/**
 * Dynamic truncation as defined in RFC 4226.
 * @param {Uint8Array} hmacResult
 * @param {number} digits
 * @returns {string}
 */
function truncate(hmacResult, digits) {
  const offset = hmacResult[hmacResult.length - 1] & 0x0f;

  const code =
    ((hmacResult[offset] & 0x7f) << 24) |
    ((hmacResult[offset + 1] & 0xff) << 16) |
    ((hmacResult[offset + 2] & 0xff) << 8) |
    (hmacResult[offset + 3] & 0xff);

  const otp = code % Math.pow(10, digits);
  return otp.toString().padStart(digits, '0');
}

/**
 * Generate an HOTP code per RFC 4226.
 * @param {string|Uint8Array} secret - Base32-encoded secret string or raw bytes
 * @param {number} counter - The counter value
 * @param {object} [options] - Options
 * @param {number} [options.digits=6] - Number of OTP digits (6 or 8)
 * @param {string} [options.algorithm='SHA-1'] - HMAC algorithm
 * @returns {Promise<string>} The HOTP code
 */
export async function generateHOTP(secret, counter, options = {}) {
  const { digits = 6, algorithm = 'SHA-1' } = options;

  const keyBytes = typeof secret === 'string' ? base32Decode(secret) : secret;
  const digestAlg = mapAlgorithm(algorithm);
  const counterBytes = counterToBytes(counter);

  const hmacResult = await hmac(keyBytes, counterBytes, digestAlg);
  return truncate(hmacResult, digits);
}

/**
 * Generate a TOTP code per RFC 6238.
 * @param {string|Uint8Array} secret - Base32-encoded secret string or raw bytes
 * @param {object} [options] - Options
 * @param {number} [options.period=30] - Time step in seconds
 * @param {number} [options.digits=6] - Number of OTP digits
 * @param {string} [options.algorithm='SHA-1'] - HMAC algorithm
 * @param {number} [options.timestamp] - Custom timestamp in milliseconds (defaults to Date.now())
 * @returns {Promise<string>} The TOTP code
 */
export async function generateTOTP(secret, options = {}, digitsArg, algorithmArg, timestampArg) {
  // Accept both generateTOTP(secret, { period, digits, algorithm, timestamp })
  // and the positional form used by the operation catalogue:
  // generateTOTP(secret, period, digits, algorithm[, timestamp]).
  const opts = (options !== null && typeof options === 'object')
    ? options
    : { period: options, digits: digitsArg, algorithm: algorithmArg, timestamp: timestampArg };
  const blank = (v) => v === undefined || v === null || v === '';
  const period = blank(opts.period) ? 30 : Number(opts.period);
  const digits = blank(opts.digits) ? 6 : Number(opts.digits);
  const algorithm = blank(opts.algorithm) ? 'SHA-1' : String(opts.algorithm);
  if (!Number.isFinite(period) || period <= 0) throw new Error(`TOTP period must be a positive number of seconds (got "${opts.period}")`);
  if (!Number.isInteger(digits) || digits < 1 || digits > 10) throw new Error(`TOTP digits must be an integer 1-10 (got "${opts.digits}")`);
  if (typeof secret === 'string') secret = secret.trim();
  if (secret === '' || secret === undefined || secret === null) throw new Error('No TOTP secret: put the Base32 secret in the input');

  const time = blank(opts.timestamp) ? Date.now() : Number(opts.timestamp);
  const counter = Math.floor(time / 1000 / period);

  return generateHOTP(secret, counter, { digits, algorithm });
}

// -------------------------------------------------------------------------
// Operation-level helpers (used by the generate_totp / generate_hotp ops).
// generateTOTP / generateHOTP above stay unchanged (bare code, Base32 secret).
// -------------------------------------------------------------------------

const blankVal = (v) => v === undefined || v === null || v === '';

/**
 * Decode the OTP shared secret from the chosen input encoding into the form
 * generateHOTP wants: a Base32 string stays a string, everything else becomes
 * raw key bytes. Supported formats: base32 (default), hex, text, base64.
 */
export function decodeOtpSecret(secret, format) {
  const fmt = String(format || 'base32').toLowerCase();
  const s = typeof secret === 'string' ? secret.trim() : secret;
  if (s === '' || s === undefined || s === null) {
    throw new Error('No OTP secret: put the shared secret in the input (Base32 by default)');
  }
  if (fmt === 'base32') return s;                 // generateHOTP base32-decodes it
  if (fmt === 'text') return new TextEncoder().encode(s);
  if (fmt === 'hex') {
    const clean = s.replace(/\s+/g, '');
    if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) {
      throw new Error('Secret is not valid hex (even number of 0-9a-f digits expected)');
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }
  if (fmt === 'base64') {
    let str = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = str.length % 4;
    if (pad) str += '='.repeat(4 - pad);
    const bin = (globalThis.atob ? globalThis.atob(str) : Buffer.from(str, 'base64').toString('binary'));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  throw new Error(`Unknown secret format "${format}"; use base32, hex, text or base64`);
}

/** Parse a timestamp field: empty = now, unix seconds, or ISO 8601. Returns ms. */
function parseTimestampMs(ts) {
  if (blankVal(ts)) return Date.now();
  const s = String(ts).trim();
  if (/^-?\d+(\.\d+)?$/.test(s)) return Math.round(Number(s) * 1000); // unix seconds
  const parsed = Date.parse(s);
  if (Number.isNaN(parsed)) throw new Error(`Timestamp "${ts}" is not unix seconds or an ISO 8601 date`);
  return parsed;
}

const isoZ = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

/**
 * generate_totp operation: returns the code, optionally with the time window.
 * @param {string} secret - shared secret in the chosen format (the op input)
 * @param {number|string} period - time step seconds (default 30)
 * @param {number|string} digits - code length (default 6)
 * @param {string} algorithm - SHA-1 / SHA-256 / SHA-512 (default SHA-1)
 * @param {string} timestamp - empty = now, unix seconds, or ISO 8601
 * @param {string} secretFormat - base32 (default) | hex | text | base64
 * @param {string} outputStyle - 'code' (bare, default) | 'verbose' (with window)
 */
export async function totpOperation(secret, period, digits, algorithm, timestamp, secretFormat, outputStyle) {
  const key = decodeOtpSecret(secret, secretFormat);
  const per = blankVal(period) ? 30 : Number(period);
  if (!Number.isFinite(per) || per <= 0) throw new Error(`TOTP period must be a positive number of seconds (got "${period}")`);
  const timeMs = parseTimestampMs(timestamp);
  const code = await generateTOTP(key, { period: per, digits, algorithm, timestamp: timeMs });

  const style = String(outputStyle || 'code').toLowerCase();
  if (style === 'code') return code;

  const counter = Math.floor(timeMs / 1000 / per);
  const startMs = counter * per * 1000;
  const start = isoZ(startMs);
  const end = isoZ(startMs + per * 1000);
  const endShort = end.slice(11); // time portion for the same-day common case
  return `${code} (window ${start} - ${endShort}, counter ${counter})`;
}

/**
 * generate_hotp operation: counter-based OTP with a secret-format control.
 */
export async function hotpOperation(secret, counter, digits, algorithm, secretFormat) {
  const key = decodeOtpSecret(secret, secretFormat);
  const c = blankVal(counter) ? 0 : parseInt(counter, 10);
  if (!Number.isInteger(c) || c < 0) throw new Error(`HOTP counter must be a non-negative integer (got "${counter}")`);
  const d = blankVal(digits) ? 6 : Number(digits);
  const alg = blankVal(algorithm) ? 'SHA-1' : String(algorithm);
  return generateHOTP(key, c, { digits: d, algorithm: alg });
}
