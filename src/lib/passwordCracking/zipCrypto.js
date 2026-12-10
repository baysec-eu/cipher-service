// Traditional PKWARE ZipCrypto stream cipher + password verification.
// This is the classic (weak) ZIP encryption. Verification follows APPNOTE.TXT:
// after decrypting the 12-byte encryption header, the final header byte must equal the
// high byte of the entry's CRC-32 (or, when the data-descriptor flag bit 3 is set, the
// high byte of the DOS mod-time). Fully specified and testable without external files.

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}
function crc32byte(crc, b) {
  return ((crc >>> 8) ^ CRC_TABLE[(crc ^ b) & 0xff]) >>> 0;
}

function initKeys(password) {
  const keys = [0x12345678, 0x23456789, 0x34567890];
  const pw = typeof password === 'string'
    ? new TextEncoder().encode(password)
    : new Uint8Array(password);
  for (let i = 0; i < pw.length; i++) updateKeys(keys, pw[i]);
  return keys;
}
function updateKeys(keys, byte) {
  keys[0] = crc32byte(keys[0], byte);
  keys[1] = (keys[1] + (keys[0] & 0xff)) >>> 0;
  keys[1] = (Math.imul(keys[1], 134775813) + 1) >>> 0;
  keys[2] = crc32byte(keys[2], (keys[1] >>> 24) & 0xff);
}
function decryptByte(keys) {
  const temp = (keys[2] | 2) & 0xffff;
  return ((temp * (temp ^ 1)) >>> 8) & 0xff;
}

// Encrypt a plaintext header (12 bytes) for building test fixtures.
export function zipCryptoEncrypt(password, plaintext) {
  const keys = initKeys(password);
  const out = new Uint8Array(plaintext.length);
  for (let i = 0; i < plaintext.length; i++) {
    const c = decryptByte(keys);
    out[i] = plaintext[i] ^ c;
    updateKeys(keys, plaintext[i]);
  }
  return out;
}

/**
 * Verify a candidate password against a ZipCrypto 12-byte encryption header.
 * @param {Uint8Array} header12 - the 12 encrypted header bytes
 * @param {number} checkByte - high byte of CRC-32 (or high byte of DOS time if bit 3 set)
 * @param {string} password
 * @returns {boolean}
 */
export function verifyZipCryptoPassword(header12, checkByte, password) {
  const keys = initKeys(password);
  let last = 0;
  for (let i = 0; i < 12; i++) {
    const c = decryptByte(keys);
    const plain = header12[i] ^ c;
    updateKeys(keys, plain);
    last = plain;
  }
  return last === (checkByte & 0xff);
}

/**
 * Try each password in the wordlist against a ZipCrypto header.
 * @returns {{found:boolean, password?:string, attempts:number}}
 */
export function crackZipCrypto(header12, checkByte, wordlist, maxAttempts = 100000) {
  let attempts = 0;
  for (const pw of wordlist) {
    if (attempts >= maxAttempts) break;
    attempts++;
    if (verifyZipCryptoPassword(header12, checkByte, pw)) {
      return { found: true, password: pw, attempts };
    }
  }
  return { found: false, attempts };
}
