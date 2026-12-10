import { rc4Bytes } from './rc4Encrypt.js';
import { aesEncryptCTS, aesEcbEncryptBlocks } from './aesEnhanced.js';
import { hmacMd5 } from '../hashing/hmacMd5.js';
import { hashMd5 } from '../hashing/hashMd5.js';
import { toBytes as fieldBytes } from '../crypto/paramBytes.js';

// Kerberos encryption (RFC 3961 simplified profile + RFC 3962 for AES,
// RFC 4757 for RC4-HMAC). Encrypt and decrypt are mutually consistent and the
// AES path uses a correct RFC 3961 n-fold / DK key-derivation so the AES key is
// always the right size and AES-CTS round-trips at any length.
//
// Note: the provided "key" is treated as a passphrase (string2key). This is
// self-consistent for this tool; it does not attempt to interoperate with a
// live KDC (which would require the exact realm/principal salt).

// ---- shared byte helpers ----
function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') return new TextEncoder().encode(input);
  return new Uint8Array(input);
}
function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex length');
  return new Uint8Array(clean.match(/.{2}/g).map(b => parseInt(b, 16)));
}
export function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---- RFC 3961 n-fold ----
// Produces outLen bytes from the input via rotate-right-13 replication and
// one's-complement addition.
export function nfold(input, outLen) {
  const inLen = input.length;
  const gcd = (a, b) => (b ? gcd(b, a % b) : a);
  const lcm = (inLen * outLen) / gcd(inLen, outLen);

  // rotate the whole byte string right by `bits` bits
  const rotateRight = (ba, bits) => {
    const len = ba.length;
    const out = new Uint8Array(len);
    const byteShift = Math.floor(bits / 8) % len;
    const bitShift = bits % 8;
    for (let i = 0; i < len; i++) {
      const srcA = ba[(i - byteShift + len * 2) % len];
      const srcB = ba[(i - byteShift - 1 + len * 2) % len];
      out[i] = ((srcA >>> bitShift) | ((srcB << (8 - bitShift)) & 0xff)) & 0xff;
    }
    return out;
  };

  const big = new Uint8Array(lcm);
  for (let i = 0; i < lcm / inLen; i++) {
    const rotated = rotateRight(input, 13 * i);
    big.set(rotated, i * inLen);
  }

  const out = new Uint8Array(outLen);
  let carry = 0;
  for (let i = outLen - 1; i >= 0; i--) {
    let sum = carry;
    for (let j = i; j < lcm; j += outLen) sum += big[j];
    out[i] = sum & 0xff;
    carry = sum >>> 8;
  }
  // propagate any remaining end-around carry
  while (carry) {
    let c = carry;
    carry = 0;
    for (let i = outLen - 1; i >= 0; i--) {
      const sum = out[i] + (c & 0xff);
      out[i] = sum & 0xff;
      c = (c >>> 8) + (sum >>> 8);
      if (i === 0) carry = c;
    }
  }
  return out;
}

// ---- RFC 3961 DR / DK for AES (random-to-key is identity) ----
function deriveRandom(baseKey, constant) {
  const bs = 16;
  let block = constant.length === bs ? constant.slice() : nfold(constant, bs);
  const out = [];
  while (out.length < baseKey.length) {
    block = aesEcbEncryptBlocks(block, baseKey);
    out.push(...block);
  }
  return new Uint8Array(out.slice(0, baseKey.length));
}
function deriveKey(baseKey, usage, keyType) {
  // constant = usage (4 bytes big-endian) || keyType byte
  const constant = new Uint8Array(5);
  new DataView(constant.buffer).setUint32(0, usage >>> 0, false);
  constant[4] = keyType;
  return deriveRandom(baseKey, constant);
}

async function pbkdf2HmacSha1(passwordBytes, saltBytes, iterations, dkLen) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw', passwordBytes, { name: 'PBKDF2' }, false, ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-1' },
    keyMaterial,
    dkLen * 8
  );
  return new Uint8Array(bits);
}

// Fixed salt for this tool's string2key (see note above).
const KERBEROS_SALT = new TextEncoder().encode('BAYSEC.KERBEROS');

// RFC 3962 string-to-key for AES.
async function aesStringToKey(passwordBytes, keySize) {
  const keyLen = keySize / 8;
  const tkey = await pbkdf2HmacSha1(passwordBytes, KERBEROS_SALT, 4096, keyLen);
  return deriveKey(tkey, 0x6b657262, 0x65726f73); // DK(tkey, "kerberos")
}

async function hmacSha1(keyBytes, dataBytes) {
  const k = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', k, dataBytes);
  return new Uint8Array(sig);
}

// Key format (keyFormat): 'text' (default) = password for string-to-key (RC4
// also takes a 32-hex NT hash); hex / base64 / file = the raw key: RC4 the
// 16-byte NT hash, AES128 16 bytes, AES256 32 bytes (the base key, no
// string-to-key).
function rawKerberosKey(key, keyFormat, encType) {
  const f = String(keyFormat || 'text').toLowerCase();
  if (f === 'text' || f === 'auto' || key instanceof Uint8Array) return null;
  const b = fieldBytes(key, f, 'Key');
  const need = /AES256|ETYPE-18/.test(encType) ? 32 : 16;
  if (b.length !== need) {
    const alg = need === 32 ? 'AES256' : /AES128|ETYPE-17/.test(encType) ? 'AES128' : 'RC4-HMAC';
    throw new Error(`Key is ${b.length} bytes (read as ${f === 'file' ? 'a file' : f === 'base64' ? 'Base64' : 'hex'}); ${alg} needs ${need}`);
  }
  return b;
}

export async function kerberosEncrypt(data, key, keyType = 'RC4', keyUsage = 0, keyFormat = 'text') {
  const encType = String(keyType || 'RC4').toUpperCase();
  const usage = parseInt(keyUsage, 10) || 0;
  const raw = rawKerberosKey(key, keyFormat, encType);
  if (raw) key = { raw };

  switch (encType) {
    case 'RC4':
    case 'RC4-HMAC':
    case 'ARCFOUR-HMAC':
    case 'ETYPE-23':
      return kerberosRC4Encrypt(data, key, usage);

    case 'AES128':
    case 'AES128-CTS':
    case 'AES128-CTS-HMAC-SHA1-96':
    case 'ETYPE-17':
      return kerberosAESEncrypt(data, key, 128, usage);

    case 'AES256':
    case 'AES256-CTS':
    case 'AES256-CTS-HMAC-SHA1-96':
    case 'ETYPE-18':
      return kerberosAESEncrypt(data, key, 256, usage);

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

// RC4-HMAC (etype 23), RFC 4757.
async function kerberosRC4Encrypt(data, key, keyUsage) {
  const dataBytes = toBytes(data);
  const K = await rc4BaseKey(key);

  const confounder = crypto.getRandomValues(new Uint8Array(8));
  const plaintext = new Uint8Array(confounder.length + dataBytes.length);
  plaintext.set(confounder);
  plaintext.set(dataBytes, confounder.length);

  // T = usage as 4-byte little-endian
  const T = new Uint8Array(4);
  new DataView(T.buffer).setUint32(0, keyUsage >>> 0, true);

  const k1 = hexToBytes(await hmacMd5(K, T));
  const checksum = hexToBytes(await hmacMd5(k1, plaintext));
  const k3 = hexToBytes(await hmacMd5(k1, checksum));
  const ciphertext = rc4Bytes(k3, plaintext);

  const out = new Uint8Array(checksum.length + ciphertext.length);
  out.set(checksum);
  out.set(ciphertext, checksum.length);
  return bytesToHex(out);
}

// Derive the 16-byte RC4 base key. If a 32-char hex key is supplied use it
// directly (acts as the NT hash); otherwise derive 16 bytes from the passphrase.
async function rc4BaseKey(key) {
  if (key && key.raw instanceof Uint8Array) return key.raw;
  if (key instanceof Uint8Array) return key.slice(0, 16);
  if (typeof key === 'string' && /^[0-9a-fA-F]{32}$/.test(key.trim())) {
    return hexToBytes(key.trim());
  }
  return hexToBytes(await hashMd5(toBytes(key)));
}

// AES-CTS-HMAC-SHA1-96 (etype 17/18), RFC 3962.
async function kerberosAESEncrypt(data, key, keySize, keyUsage) {
  const dataBytes = toBytes(data);
  const base = await aesBaseKey(key, keySize);
  const ke = deriveKey(base, keyUsage, 0xaa);
  const ki = deriveKey(base, keyUsage, 0x55);

  const confounder = crypto.getRandomValues(new Uint8Array(16));
  const plaintext = new Uint8Array(confounder.length + dataBytes.length);
  plaintext.set(confounder);
  plaintext.set(dataBytes, confounder.length);

  const ciphertext = await aesEncryptCTS(plaintext, ke);
  const hmac = (await hmacSha1(ki, plaintext)).slice(0, 12); // HMAC-SHA1-96

  const out = new Uint8Array(ciphertext.length + hmac.length);
  out.set(ciphertext);
  out.set(hmac, ciphertext.length);
  return bytesToHex(out);
}

// AES base key: the raw key as given, else string-to-key of the password.
async function aesBaseKey(key, keySize) {
  if (key && key.raw instanceof Uint8Array) return key.raw;
  return aesStringToKey(toBytes(key), keySize);
}

// Exported for the decrypt module.
export { toBytes, hexToBytes, deriveKey, aesStringToKey, aesBaseKey, hmacSha1, rc4BaseKey, rawKerberosKey };
