import { rc4Bytes } from './rc4Encrypt.js';
import { aesDecryptCTS } from './aesEnhanced.js';
import { hmacMd5 } from '../hashing/hmacMd5.js';
import {
  hexToBytes, bytesToHex,
  deriveKey, aesBaseKey, hmacSha1, rc4BaseKey, rawKerberosKey
} from './kerberosEncrypt.js';

// Kerberos decryption, mutual inverse of kerberosEncrypt (RFC 3961/3962/4757).
export async function kerberosDecrypt(encryptedData, key, keyType = 'RC4', keyUsage = 0, keyFormat = 'text') {
  inputToBytes(encryptedData); // validate early with a clear message
  if (key == null || (typeof key === 'string' && !key.trim())) {
    throw new Error('No key: fill the Key field (password, or the key as hex)');
  }
  const encType = String(keyType || 'RC4').toUpperCase();
  const usage = parseInt(keyUsage, 10) || 0;
  const raw = rawKerberosKey(key, keyFormat, encType);
  if (raw) key = { raw };

  switch (encType) {
    case 'RC4':
    case 'RC4-HMAC':
    case 'ARCFOUR-HMAC':
    case 'ETYPE-23':
      return kerberosRC4Decrypt(encryptedData, key, usage);

    case 'AES128':
    case 'AES128-CTS':
    case 'AES128-CTS-HMAC-SHA1-96':
    case 'ETYPE-17':
      return kerberosAESDecrypt(encryptedData, key, 128, usage);

    case 'AES256':
    case 'AES256-CTS':
    case 'AES256-CTS-HMAC-SHA1-96':
    case 'ETYPE-18':
      return kerberosAESDecrypt(encryptedData, key, 256, usage);

    case 'DES':
    case 'DES-CBC-CRC':
    case 'ETYPE-1':
    case 'DES-CBC-MD5':
    case 'ETYPE-3':
      throw new Error('DES Kerberos encryption types are deprecated and not supported');

    default:
      throw new Error(`Unsupported Kerberos encryption type: ${keyType}`);
  }
}

function inputToBytes(encryptedData) {
  if (encryptedData == null || (typeof encryptedData === 'string' && !encryptedData.trim())) {
    throw new Error('No ciphertext: put the Kerberos ciphertext (hex) in the input');
  }
  if (typeof encryptedData !== 'string') return new Uint8Array(encryptedData);
  const clean = encryptedData.replace(/\s+/g, '').replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]+$/.test(clean)) throw new Error('Ciphertext must be hex');
  if (clean.length % 2) throw new Error('Ciphertext has an odd number of hex digits');
  return hexToBytes(clean);
}

async function kerberosRC4Decrypt(encryptedData, key, keyUsage) {
  const cipherBytes = inputToBytes(encryptedData);
  if (cipherBytes.length < 16) {
    throw new Error('Invalid RC4-HMAC data: too short');
  }

  const checksum = cipherBytes.slice(0, 16);
  const ciphertext = cipherBytes.slice(16);
  const K = await rc4BaseKey(key);

  const T = new Uint8Array(4);
  new DataView(T.buffer).setUint32(0, keyUsage >>> 0, true);

  const k1 = hexToBytes(await hmacMd5(K, T));
  const k3 = hexToBytes(await hmacMd5(k1, checksum));
  const plaintext = rc4Bytes(k3, ciphertext);

  const calc = hexToBytes(await hmacMd5(k1, plaintext));
  if (!constantTimeEqual(calc, checksum)) {
    throw new Error('Kerberos RC4-HMAC checksum verification failed');
  }

  return new TextDecoder().decode(plaintext.slice(8));
}

async function kerberosAESDecrypt(encryptedData, key, keySize, keyUsage) {
  const cipherBytes = inputToBytes(encryptedData);
  if (cipherBytes.length < 12 + 16) {
    throw new Error('Invalid AES-CTS data: too short');
  }

  const ciphertext = cipherBytes.slice(0, -12);
  const checksum = cipherBytes.slice(-12);

  const base = await aesBaseKey(key, keySize);
  const ke = deriveKey(base, keyUsage, 0xaa);
  const ki = deriveKey(base, keyUsage, 0x55);

  const plaintext = await aesDecryptCTS(ciphertext, ke);
  const calc = (await hmacSha1(ki, plaintext)).slice(0, 12);
  if (!constantTimeEqual(calc, checksum)) {
    throw new Error('Kerberos AES-CTS checksum verification failed');
  }

  return new TextDecoder().decode(plaintext.slice(16));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export { bytesToHex };
