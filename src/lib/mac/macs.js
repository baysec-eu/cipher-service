// Message Authentication Codes (MAC) suite.
// - KMAC128/256, cSHAKE128/256, TupleHash128/256, ParallelHash128/256 (NIST SP 800-185) via @noble/hashes.
// - Poly1305 (RFC 8439), AES-CMAC (RFC 4493), GMAC (NIST SP 800-38D) via @noble/ciphers.
// - SipHash-2-4 (Aumasson/Bernstein) implemented from scratch.
// - HMAC-SHA224/384 and HMAC-SHA3-256 via @noble/hashes.
// All verified against published test vectors in tests/mac.test.mjs.
// Browser-safe: no Node-only APIs. Output is always a hex string.

import { kmac128 as nobleKmac128, kmac256 as nobleKmac256,
         cshake128 as nobleCshake128, cshake256 as nobleCshake256,
         tuplehash128 as nobleTuplehash128, tuplehash256 as nobleTuplehash256,
         parallelhash128 as nobleParallelhash128, parallelhash256 as nobleParallelhash256
       } from '@noble/hashes/sha3-addons.js';
import { cmac as nobleCmac, gcm as nobleGcm } from '@noble/ciphers/aes.js';
import { poly1305 as noblePoly1305 } from '@noble/ciphers/_poly1305.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha224, sha384 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function textToBytes(input) {
  if (input instanceof Uint8Array) return input;
  return new TextEncoder().encode(typeof input === 'string' ? input : String(input));
}

// Parse a key/IV string. If it is valid hex (even length, hex chars only after
// stripping whitespace) treat it as hex bytes, otherwise treat as UTF-8 text.
function parseKeyBytes(value) {
  // already bytes (key-format select applied by the catalogue), or an attached file
  if (value instanceof Uint8Array) return value;
  const du = /^data:([^,]*?);base64,(.*)$/s.exec(String(value == null ? '' : value).trim());
  if (du) { const bin = atob(du[2].replace(/\s+/g, '')); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
  const s = String(value == null ? '' : value).trim();
  if (s.length === 0) return new Uint8Array(0);
  const compact = s.replace(/\s/g, '');
  if (compact.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compact)) {
    const out = new Uint8Array(compact.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(compact.substr(i * 2, 2), 16);
    return out;
  }
  return new TextEncoder().encode(s);
}

const isBlank = (v) => v === undefined || v === null || String(v).trim() === '';

// Requested output bits rounded up to whole bytes. Empty -> the default; an
// explicit 0 or negative value is an error (not silently the default).
function outputBytes(outputBits, def) {
  let bits = isBlank(outputBits) ? def : parseInt(outputBits, 10);
  if (!Number.isFinite(bits)) bits = def;
  if (bits <= 0) throw new Error(`Output length must be at least 8 bits (got ${outputBits})`);
  // Round up to whole bytes.
  return Math.max(1, Math.ceil(bits / 8));
}

// Customization string S: UTF-8 text, or bytes read per its format select.
function customizationBytes(customization) {
  if (customization == null || customization === '') return undefined;
  if (customization instanceof Uint8Array) return customization.length ? customization : undefined;
  return new TextEncoder().encode(String(customization));
}

// ---- KMAC (NIST SP 800-185) ----
export function kmac128(input, macKey, customization, outputBits) {
  const key = parseKeyBytes(macKey);
  const opts = { dkLen: outputBytes(outputBits, 256) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleKmac128(key, textToBytes(input), opts));
}

export function kmac256(input, macKey, customization, outputBits) {
  const key = parseKeyBytes(macKey);
  const opts = { dkLen: outputBytes(outputBits, 512) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleKmac256(key, textToBytes(input), opts));
}

// ---- cSHAKE (NIST SP 800-185) customizable XOF, function-name N left empty ----
export function cshake128(input, customization, outputBits) {
  const opts = { dkLen: outputBytes(outputBits, 256) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleCshake128(textToBytes(input), opts));
}

export function cshake256(input, customization, outputBits) {
  const opts = { dkLen: outputBytes(outputBits, 512) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleCshake256(textToBytes(input), opts));
}

// ---- TupleHash (NIST SP 800-185). Tuple elements = input split on newlines. ----
function splitTuple(input) {
  const s = typeof input === 'string' ? input : String(input);
  // Keep empty trailing elements out, but allow intentional empty lines as members.
  const parts = s.split('\n');
  return parts.map(p => new TextEncoder().encode(p));
}

export function tuplehash128(input, customization, outputBits) {
  const opts = { dkLen: outputBytes(outputBits, 256) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleTuplehash128(splitTuple(input), opts));
}

export function tuplehash256(input, customization, outputBits) {
  const opts = { dkLen: outputBytes(outputBits, 512) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleTuplehash256(splitTuple(input), opts));
}

// ---- ParallelHash (NIST SP 800-185) ----
export function parallelhash128(input, blockSize, customization, outputBits) {
  let b = isBlank(blockSize) ? 8 : parseInt(blockSize, 10);
  if (!Number.isFinite(b)) b = 8;
  if (b <= 0) throw new Error(`Block size must be at least 1 byte (got ${blockSize})`);
  const opts = { blockLen: b, dkLen: outputBytes(outputBits, 256) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleParallelhash128(textToBytes(input), opts));
}

export function parallelhash256(input, blockSize, customization, outputBits) {
  let b = isBlank(blockSize) ? 8 : parseInt(blockSize, 10);
  if (!Number.isFinite(b)) b = 8;
  if (b <= 0) throw new Error(`Block size must be at least 1 byte (got ${blockSize})`);
  const opts = { blockLen: b, dkLen: outputBytes(outputBits, 512) };
  const pers = customizationBytes(customization);
  if (pers !== undefined) opts.personalization = pers;
  return toHex(nobleParallelhash256(textToBytes(input), opts));
}

// ---- Poly1305 one-time MAC (RFC 8439). Key MUST be 32 bytes. ----
export function poly1305Mac(input, polyKey) {
  const key = parseKeyBytes(polyKey);
  if (key.length !== 32) {
    throw new Error(`Poly1305 requires a 32-byte key (got ${key.length} bytes); provide 64 hex chars`);
  }
  return toHex(noblePoly1305(textToBytes(input), key));
}

// ---- AES-CMAC (RFC 4493). Key = 16/24/32 bytes. ----
export function aesCmac(input, macKey) {
  const key = parseKeyBytes(macKey);
  if (![16, 24, 32].includes(key.length)) {
    throw new Error(`AES-CMAC requires a 16/24/32-byte key (got ${key.length} bytes)`);
  }
  return toHex(nobleCmac(textToBytes(input), key));
}

// ---- GMAC (NIST SP 800-38D): AES-GCM with empty plaintext, AAD = message. ----
// IV defaults to 12 zero bytes if not supplied; key = 16/24/32 bytes.
export function gmac(input, macKey, macIv) {
  const key = parseKeyBytes(macKey);
  if (![16, 24, 32].includes(key.length)) {
    throw new Error(`GMAC requires a 16/24/32-byte key (got ${key.length} bytes)`);
  }
  let iv = parseKeyBytes(macIv);
  if (iv.length === 0) iv = new Uint8Array(12);
  const aad = textToBytes(input);
  const tag = nobleGcm(key, iv, aad).encrypt(new Uint8Array(0));
  return toHex(tag);
}

// ---- SipHash-2-4 (Aumasson/Bernstein). Key = 16 bytes. Output = 8-byte hex. ----
function u32(x) { return x >>> 0; }

// 64-bit arithmetic via BigInt for clarity and correctness.
const MASK64 = (1n << 64n) - 1n;
function rotl64(x, b) { return ((x << BigInt(b)) | (x >> BigInt(64 - b))) & MASK64; }

export function siphash24(input, macKey) {
  const key = parseKeyBytes(macKey);
  if (key.length !== 16) {
    throw new Error(`SipHash requires a 16-byte key (got ${key.length} bytes); provide 32 hex chars`);
  }
  const data = textToBytes(input);

  const readLE64 = (bytes, off) => {
    let v = 0n;
    for (let i = 0; i < 8; i++) v |= BigInt(bytes[off + i]) << BigInt(8 * i);
    return v;
  };

  const k0 = readLE64(key, 0);
  const k1 = readLE64(key, 8);

  let v0 = 0x736f6d6570736575n ^ k0;
  let v1 = 0x646f72616e646f6dn ^ k1;
  let v2 = 0x6c7967656e657261n ^ k0;
  let v3 = 0x7465646279746573n ^ k1;

  const sipround = () => {
    v0 = (v0 + v1) & MASK64; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
    v2 = (v2 + v3) & MASK64; v3 = rotl64(v3, 16); v3 ^= v2;
    v0 = (v0 + v3) & MASK64; v3 = rotl64(v3, 21); v3 ^= v0;
    v2 = (v2 + v1) & MASK64; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
  };

  const len = data.length;
  const end = len - (len % 8);
  for (let off = 0; off < end; off += 8) {
    const m = readLE64(data, off);
    v3 ^= m;
    sipround(); sipround(); // c = 2 compression rounds
    v0 ^= m;
  }

  // Final block: remaining bytes + length in top byte.
  let b = BigInt(len & 0xff) << 56n;
  const left = len % 8;
  for (let i = 0; i < left; i++) b |= BigInt(data[end + i]) << BigInt(8 * i);
  v3 ^= b;
  sipround(); sipround();
  v0 ^= b;

  v2 ^= 0xffn;
  sipround(); sipround(); sipround(); sipround(); // d = 4 finalization rounds

  const result = (v0 ^ v1 ^ v2 ^ v3) & MASK64;

  // Output as 8 little-endian bytes -> hex.
  const out = new Uint8Array(8);
  let r = result;
  for (let i = 0; i < 8; i++) { out[i] = Number(r & 0xffn); r >>= 8n; }
  return toHex(out);
}

// ---- HMAC completeness ----
// HMAC key is treated as UTF-8 text, matching the existing HMAC-* ops which
// pass the key string straight through.
function keyForHmac(key) {
  return textToBytes(key == null ? '' : key);
}
export function hmacSha224(input, key) {
  return toHex(hmac(sha224, keyForHmac(key), textToBytes(input)));
}
export function hmacSha384(input, key) {
  return toHex(hmac(sha384, keyForHmac(key), textToBytes(input)));
}
export function hmacSha3_256(input, key) {
  return toHex(hmac(sha3_256, keyForHmac(key), textToBytes(input)));
}
