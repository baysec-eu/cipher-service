// Salsa20 and XSalsa20 stream cipher via @noble/ciphers
// API: salsa20(key, nonce, data) -> Uint8Array (direct function, not object)
//
// Encrypt prints a small report (Algorithm / Generated key / Nonce / Ciphertext).
// A key the user supplied is never printed; a random one is ("Generated key").
// Decrypt accepts that report (and the older one with a "Key:" line) as input:
// an empty Key or Nonce field is taken from it, so encrypt -> decrypt chains
// even when encrypt generated a random key/nonce.

import { salsa20, xsalsa20 } from '@noble/ciphers/salsa.js';
import { sizedFieldBytes } from '../crypto/paramBytes.js';

function hexToBytesStrict(hex, field) {
  const clean = String(hex).replace(/\s/g, '').replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error(`${field} must be hex`);
  if (clean.length % 2) throw new Error(`${field} has an odd number of hex digits`);
  return new Uint8Array((clean.match(/../g) || []).map(b => parseInt(b, 16)));
}

// Key / nonce: read per the field's format select (hex default; Text / Base64 /
// File, see paramDefsBinary.js). Salsa20 takes 16- or 32-byte keys, XSalsa20 32.
const keySizes = (name) => (name === 'Salsa20' ? [16, 32] : [32]);
const filled = (v) => (v instanceof Uint8Array ? v.length > 0 : !!(v && String(v).trim()));

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function makeEncrypt(name, fn, nonceLen) {
  return function encrypt(input, key = '', nonce = '', keyFormat = 'hex', nonceFormat = 'hex') {
    const plaintext = new TextEncoder().encode(String(input ?? ''));
    let keyBytes;
    const userKey = filled(key);
    if (userKey) {
      keyBytes = sizedFieldBytes(key, keyFormat, 'Key', name, keySizes(name));
    } else {
      keyBytes = crypto.getRandomValues(new Uint8Array(32));
    }
    let nonceBytes;
    if (filled(nonce)) {
      nonceBytes = sizedFieldBytes(nonce, nonceFormat, 'Nonce', name, [nonceLen]);
    } else {
      nonceBytes = crypto.getRandomValues(new Uint8Array(nonceLen));
    }
    const ciphertext = fn(keyBytes, nonceBytes, plaintext);
    return [
      `Algorithm: ${name}`,
      ...(userKey ? [] : [`Generated key: ${bytesToHex(keyBytes)}`]),
      `Nonce: ${bytesToHex(nonceBytes)}`,
      `Ciphertext: ${bytesToHex(ciphertext)}`
    ].join('\n');
  };
}

function makeDecrypt(name, fn, nonceLen) {
  return function decrypt(input, key = '', nonce = '', keyFormat = 'hex', nonceFormat = 'hex') {
    const text = String(input ?? '');
    const fromReport = (label) => {
      const m = text.match(new RegExp(`^\\s*${label}:\\s*([0-9a-fA-F]+)\\s*$`, 'mi'));
      return m ? m[1] : '';
    };
    // field values as typed (hex reading ignores whitespace; Text keeps it)
    const keyHex = filled(key) ? key : (fromReport('Generated key') || fromReport('Key'));
    const nonceHex = filled(nonce) ? nonce : fromReport('Nonce');
    if (!keyHex) return 'Error: Key required for decryption - fill the Key field or pass the full Encrypt output';
    if (!nonceHex) return 'Error: Nonce required for decryption - fill the Nonce field or pass the full Encrypt output';
    if (/^\s*Ciphertext:\s*$/mi.test(text)) return ''; // report of an empty plaintext
    const ctHex = fromReport('Ciphertext') || text.trim();
    if (!ctHex) return 'Error: No ciphertext (hex) in the input';

    // a key / nonce taken from an Encrypt report is hex
    const keyBytes = sizedFieldBytes(keyHex, filled(key) ? keyFormat : 'hex', 'Key', name, keySizes(name));
    const nonceBytes = sizedFieldBytes(nonceHex, filled(nonce) ? nonceFormat : 'hex', 'Nonce', name, [nonceLen]);
    const ciphertext = hexToBytesStrict(ctHex, 'Ciphertext');

    // Salsa20 is symmetric - encrypt and decrypt are the same XOR operation
    return new TextDecoder().decode(fn(keyBytes, nonceBytes, ciphertext));
  };
}

export const salsa20Encrypt = makeEncrypt('Salsa20', salsa20, 8);
export const salsa20Decrypt = makeDecrypt('Salsa20', salsa20, 8);
export const xsalsa20Encrypt = makeEncrypt('XSalsa20', xsalsa20, 24);
export const xsalsa20Decrypt = makeDecrypt('XSalsa20', xsalsa20, 24);
