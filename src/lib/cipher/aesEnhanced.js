// Enhanced AES Implementation with Multiple Modes
// Supports AES-128, AES-192, AES-256 with CBC, CTR, GCM modes

import CryptoJS from 'crypto-js';

// ---- Raw AES-ECB single-/multi-block primitives (no padding) ----
// Used to build CBC-CTS (ciphertext stealing) for Kerberos and the RFC 3961
// key-derivation routine. WebCrypto cannot do unpadded single-block AES, so we
// use crypto-js (a vetted implementation) for the block primitive only.
function bytesToWordArray(u8) {
  const words = [];
  for (let i = 0; i < u8.length; i++) {
    words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
  }
  return CryptoJS.lib.WordArray.create(words, u8.length);
}

function wordArrayToBytes(wa) {
  const { words, sigBytes } = wa;
  const u8 = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i++) {
    u8[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return u8;
}

// Encrypt data (length multiple of 16) with AES-ECB, no padding.
export function aesEcbEncryptBlocks(dataBytes, keyBytes) {
  const enc = CryptoJS.AES.encrypt(
    bytesToWordArray(dataBytes),
    bytesToWordArray(keyBytes),
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
  );
  return wordArrayToBytes(enc.ciphertext);
}

// Decrypt data (length multiple of 16) with AES-ECB, no padding.
export function aesEcbDecryptBlocks(dataBytes, keyBytes) {
  const dec = CryptoJS.AES.decrypt(
    CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWordArray(dataBytes) }),
    bytesToWordArray(keyBytes),
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
  );
  return wordArrayToBytes(dec);
}

export class AESCipher {
  constructor(key, options = {}) {
    this.keySize = options.keySize || this.detectKeySize(key);
    this.mode = options.mode || 'GCM';
    this.key = this.prepareKey(key);
  }
  
  detectKeySize(key) {
    let keyBytes;
    if (typeof key === 'string') {
      // Try to detect if it's hex, base64, or raw text
      if (key.match(/^[0-9a-fA-F]+$/) && key.length % 2 === 0) {
        keyBytes = new Uint8Array(key.match(/.{2}/g).map(byte => parseInt(byte, 16)));
      } else {
        try {
          keyBytes = new Uint8Array(atob(key).split('').map(c => c.charCodeAt(0)));
        } catch {
          keyBytes = new TextEncoder().encode(key);
        }
      }
    } else {
      keyBytes = new Uint8Array(key);
    }
    
    if (keyBytes.length <= 16) return 128;
    if (keyBytes.length <= 24) return 192;
    return 256;
  }
  
  prepareKey(key) {
    const targetSize = this.keySize / 8;
    let keyBytes;
    
    if (typeof key === 'string') {
      if (key.match(/^[0-9a-fA-F]+$/) && key.length % 2 === 0) {
        // Hex string
        keyBytes = new Uint8Array(key.match(/.{2}/g).map(byte => parseInt(byte, 16)));
      } else {
        try {
          // Try base64
          keyBytes = new Uint8Array(atob(key).split('').map(c => c.charCodeAt(0)));
        } catch {
          // Raw text
          keyBytes = new TextEncoder().encode(key);
        }
      }
    } else {
      keyBytes = new Uint8Array(key);
    }
    
    // Pad or truncate to target size
    const result = new Uint8Array(targetSize);
    if (keyBytes.length >= targetSize) {
      result.set(keyBytes.slice(0, targetSize));
    } else {
      // Pad with repeated key
      for (let i = 0; i < targetSize; i++) {
        result[i] = keyBytes[i % keyBytes.length];
      }
    }
    
    return result;
  }
  
  async generateKey() {
    try {
      const algorithm = this.mode === 'CTR' ? 'AES-CTR' : `AES-${this.mode}`;
      const key = await crypto.subtle.generateKey(
        {
          name: algorithm,
          length: this.keySize,
        },
        true,
        ["encrypt", "decrypt"]
      );
      
      const keyBuffer = await crypto.subtle.exportKey("raw", key);
      return new Uint8Array(keyBuffer);
    } catch (error) {
      throw new Error(`AES key generation failed: ${error.message}`);
    }
  }
  
  async encrypt(plaintext, options = {}) {
    const { iv, associatedData, tagLength = 128 } = options;
    
    try {
      const algorithm = this.mode === 'CTR' ? 'AES-CTR' : `AES-${this.mode}`;
      
      // Import key
      const key = await crypto.subtle.importKey(
        "raw",
        this.key,
        { name: algorithm },
        false,
        ["encrypt"]
      );
      
      // Prepare IV/counter
      let ivBytes;
      if (iv) {
        ivBytes = typeof iv === 'string' ? 
          new Uint8Array(atob(iv).split('').map(c => c.charCodeAt(0))) : 
          new Uint8Array(iv);
      } else {
        const ivSize = this.getIVSize();
        ivBytes = crypto.getRandomValues(new Uint8Array(ivSize));
      }
      
      // Prepare data
      const dataBytes = new TextEncoder().encode(plaintext);
      
      // Configure algorithm parameters
      let algorithmParams;
      switch (this.mode) {
        case 'CBC':
          algorithmParams = {
            name: 'AES-CBC',
            iv: ivBytes
          };
          break;
        case 'CTR':
          algorithmParams = {
            name: 'AES-CTR',
            counter: ivBytes,
            length: 128
          };
          break;
        case 'GCM':
          algorithmParams = {
            name: 'AES-GCM',
            iv: ivBytes,
            tagLength: tagLength
          };
          if (associatedData) {
            algorithmParams.additionalData = new TextEncoder().encode(associatedData);
          }
          break;
        default:
          throw new Error(`Unsupported mode: ${this.mode}`);
      }
      
      // Encrypt
      const encrypted = await crypto.subtle.encrypt(
        algorithmParams,
        key,
        dataBytes
      );
      
      return {
        data: new Uint8Array(encrypted),
        iv: ivBytes,
        mode: this.mode,
        keySize: this.keySize
      };
    } catch (error) {
      throw new Error(`AES encryption failed: ${error.message}`);
    }
  }
  
  async decrypt(encryptedData, iv, options = {}) {
    const { associatedData, tagLength = 128 } = options;
    
    try {
      const algorithm = this.mode === 'CTR' ? 'AES-CTR' : `AES-${this.mode}`;
      
      // Import key
      const key = await crypto.subtle.importKey(
        "raw",
        this.key,
        { name: algorithm },
        false,
        ["decrypt"]
      );
      
      // Prepare IV
      const ivBytes = typeof iv === 'string' ? 
        new Uint8Array(atob(iv).split('').map(c => c.charCodeAt(0))) : 
        new Uint8Array(iv);
      
      // Prepare encrypted data
      const dataBytes = typeof encryptedData === 'string' ? 
        new Uint8Array(atob(encryptedData).split('').map(c => c.charCodeAt(0))) : 
        new Uint8Array(encryptedData);
      
      // Configure algorithm parameters
      let algorithmParams;
      switch (this.mode) {
        case 'CBC':
          algorithmParams = {
            name: 'AES-CBC',
            iv: ivBytes
          };
          break;
        case 'CTR':
          algorithmParams = {
            name: 'AES-CTR',
            counter: ivBytes,
            length: 128
          };
          break;
        case 'GCM':
          algorithmParams = {
            name: 'AES-GCM',
            iv: ivBytes,
            tagLength: tagLength
          };
          if (associatedData) {
            algorithmParams.additionalData = new TextEncoder().encode(associatedData);
          }
          break;
        default:
          throw new Error(`Unsupported mode: ${this.mode}`);
      }
      
      // Decrypt
      const decrypted = await crypto.subtle.decrypt(
        algorithmParams,
        key,
        dataBytes
      );
      
      return new TextDecoder().decode(decrypted);
    } catch (error) {
      throw new Error(`AES decryption failed: ${error.message}`);
    }
  }
  
  getIVSize() {
    switch (this.mode) {
      case 'CBC':
      case 'CTR':
        return 16; // 128 bits
      case 'GCM':
        return 12; // 96 bits (recommended for GCM)
      default:
        return 16;
    }
  }
  
  addPKCS7Padding(data, blockSize = 16) {
    const padLength = blockSize - (data.length % blockSize);
    const padded = new Uint8Array(data.length + padLength);
    padded.set(data);
    padded.fill(padLength, data.length);
    return padded;
  }
  
  removePKCS7Padding(data) {
    const padLength = data[data.length - 1];
    return data.slice(0, data.length - padLength);
  }
}

// Convenience functions for different AES modes
export async function aesEncryptCBC(plaintext, key, options = {}) {
  const { keySize = 256, outputFormat = 'base64' } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'CBC', keySize });
    const result = await cipher.encrypt(plaintext, options);
    
    const combined = {
      data: formatOutput(result.data, outputFormat),
      iv: formatOutput(result.iv, outputFormat),
      mode: 'CBC',
      keySize: keySize
    };
    
    if (outputFormat === 'combined') {
      // Format: iv:data
      return `${formatOutput(result.iv, 'base64')}:${formatOutput(result.data, 'base64')}`;
    }
    
    return combined;
  } catch (error) {
    throw new Error(`AES-CBC encryption error: ${error.message}`);
  }
}

export async function aesDecryptCBC(encryptedData, key, iv, options = {}) {
  const { keySize = 256, inputFormat = 'base64' } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'CBC', keySize });
    
    // Handle combined format
    if (typeof encryptedData === 'string' && encryptedData.includes(':') && !iv) {
      const [ivPart, dataPart] = encryptedData.split(':');
      return await cipher.decrypt(dataPart, ivPart, options);
    }
    
    return await cipher.decrypt(encryptedData, iv, options);
  } catch (error) {
    throw new Error(`AES-CBC decryption error: ${error.message}`);
  }
}

export async function aesEncryptCTR(plaintext, key, options = {}) {
  const { keySize = 256, outputFormat = 'base64' } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'CTR', keySize });
    const result = await cipher.encrypt(plaintext, options);
    
    const combined = {
      data: formatOutput(result.data, outputFormat),
      iv: formatOutput(result.iv, outputFormat),
      mode: 'CTR',
      keySize: keySize
    };
    
    if (outputFormat === 'combined') {
      return `${formatOutput(result.iv, 'base64')}:${formatOutput(result.data, 'base64')}`;
    }
    
    return combined;
  } catch (error) {
    throw new Error(`AES-CTR encryption error: ${error.message}`);
  }
}

export async function aesDecryptCTR(encryptedData, key, iv, options = {}) {
  const { keySize = 256 } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'CTR', keySize });
    
    // Handle combined format
    if (typeof encryptedData === 'string' && encryptedData.includes(':') && !iv) {
      const [ivPart, dataPart] = encryptedData.split(':');
      return await cipher.decrypt(dataPart, ivPart, options);
    }
    
    return await cipher.decrypt(encryptedData, iv, options);
  } catch (error) {
    throw new Error(`AES-CTR decryption error: ${error.message}`);
  }
}

export async function aesEncryptGCM(plaintext, key, options = {}) {
  const { keySize = 256, outputFormat = 'base64' } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'GCM', keySize });
    const result = await cipher.encrypt(plaintext, options);
    
    const combined = {
      data: formatOutput(result.data, outputFormat),
      iv: formatOutput(result.iv, outputFormat),
      mode: 'GCM',
      keySize: keySize
    };
    
    if (outputFormat === 'combined') {
      return `${formatOutput(result.iv, 'base64')}:${formatOutput(result.data, 'base64')}`;
    }
    
    return combined;
  } catch (error) {
    throw new Error(`AES-GCM encryption error: ${error.message}`);
  }
}

export async function aesDecryptGCM(encryptedData, key, iv, options = {}) {
  const { keySize = 256 } = options;
  
  try {
    const cipher = new AESCipher(key, { mode: 'GCM', keySize });
    
    // Handle combined format
    if (typeof encryptedData === 'string' && encryptedData.includes(':') && !iv) {
      const [ivPart, dataPart] = encryptedData.split(':');
      return await cipher.decrypt(dataPart, ivPart, options);
    }
    
    return await cipher.decrypt(encryptedData, iv, options);
  } catch (error) {
    throw new Error(`AES-GCM decryption error: ${error.message}`);
  }
}

// Enhanced envelope encryption with proper parameter support
// Options may arrive as an object, a JSON string or an empty string from the UI.
function envelopeOptions(options) {
  if (options && typeof options === 'object') return options;
  const t = String(options ?? '').trim();
  if (!t) return {};
  try {
    const o = JSON.parse(t);
    if (o && typeof o === 'object') return o;
  } catch { /* fall through */ }
  throw new Error('Options must be a JSON object, e.g. {"aesMode":"GCM","aesKeySize":256}');
}

// Any RSA key form the shared loader understands -> SPKI / PKCS#8 PEM.
async function envelopeRsaPem(value, need, opName) {
  if (value == null || !String(value).trim()) {
    throw new Error(need === 'public'
      ? 'No public key: fill the Public Key field (PEM, base64/hex DER, JWK or ssh-rsa)'
      : 'No private key: fill the Private Key field (PEM, base64/hex DER or JWK)');
  }
  const { loadRsaKey, rsaToPem } = await import('../crypto/keyLoader.js');
  return rsaToPem(await loadRsaKey(value, { need, opName }));
}

export async function enhancedEnvelopeEncrypt(data, publicKeyPem, options = {}) {
  options = envelopeOptions(options);
  const { 
    aesMode = 'GCM', 
    aesKeySize = 256, 
    rsaHash = 'SHA-256',
    compression = false,
    associatedData
  } = options;
  
  const pem = await envelopeRsaPem(publicKeyPem, 'public', 'Enhanced Envelope Encrypt');
  publicKeyPem = pem;
  try {
    // Generate AES key
    const cipher = new AESCipher('', { mode: aesMode, keySize: aesKeySize });
    const aesKeyBytes = await cipher.generateKey();
    const aesKeyBase64 = btoa(String.fromCharCode(...aesKeyBytes));
    
    // Optionally compress data
    let processedData = data;
    if (compression) {
      // Implement compression if needed
      processedData = data; // Placeholder
    }
    
    // Encrypt data with AES
    cipher.key = aesKeyBytes;
    const aesResult = await cipher.encrypt(processedData, { associatedData });
    
    // Encrypt AES key with RSA
    const { rsaEncrypt } = await import('../crypto.js');
    const encryptedAESKey = await rsaEncrypt(aesKeyBase64, publicKeyPem);
    
    // Create envelope format
    const envelope = {
      encryptedKey: encryptedAESKey,
      iv: btoa(String.fromCharCode(...aesResult.iv)),
      data: btoa(String.fromCharCode(...aesResult.data)),
      mode: aesMode,
      keySize: aesKeySize,
      compression: compression,
      associatedData: associatedData
    };
    
    return JSON.stringify(envelope);
  } catch (error) {
    throw new Error(`Enhanced envelope encryption error: ${error.message}`);
  }
}

export async function enhancedEnvelopeDecrypt(envelopeData, privateKeyPem, options = {}) {
  const text = typeof envelopeData === 'string' ? envelopeData.trim() : '';
  let envelope = null;
  if (text.startsWith('{')) {
    try { envelope = JSON.parse(text); } catch (e) {
      throw new Error(`Envelope is not valid JSON: ${e.message}`);
    }
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Input must be the JSON envelope from Enhanced Envelope Encrypt (with encryptedKey, iv and data)');
  }
  const missing = ['encryptedKey', 'iv', 'data'].filter(f => typeof envelope[f] !== 'string' || !envelope[f]);
  if (missing.length) throw new Error(`Envelope is missing field(s): ${missing.join(', ')}`);
  privateKeyPem = await envelopeRsaPem(privateKeyPem, 'private', 'Enhanced Envelope Decrypt');
  try {
    
    // Decrypt AES key with RSA
    const { rsaDecrypt } = await import('../crypto.js');
    const aesKeyBase64 = await rsaDecrypt(envelope.encryptedKey, privateKeyPem);
    const aesKeyBytes = new Uint8Array(atob(aesKeyBase64).split('').map(c => c.charCodeAt(0)));
    
    // Decrypt data with AES
    const cipher = new AESCipher(aesKeyBytes, { 
      mode: envelope.mode || 'GCM', 
      keySize: envelope.keySize || 256 
    });
    
    const ivBytes = new Uint8Array(atob(envelope.iv).split('').map(c => c.charCodeAt(0)));
    const dataBytes = new Uint8Array(atob(envelope.data).split('').map(c => c.charCodeAt(0)));
    
    const decryptedData = await cipher.decrypt(dataBytes, ivBytes, {
      associatedData: envelope.associatedData
    });
    
    // Optionally decompress
    if (envelope.compression) {
      // Implement decompression if needed
      return decryptedData; // Placeholder
    }
    
    return decryptedData;
  } catch (error) {
    throw new Error(`Enhanced envelope decryption error: ${error.message}`);
  }
}

function formatOutput(bytes, format) {
  switch (format) {
    case 'hex':
      return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    case 'base64':
      return btoa(String.fromCharCode(...bytes));
    case 'bytes':
      return bytes;
    default:
      return btoa(String.fromCharCode(...bytes));
  }
}

// AES-CBC Ciphertext-Stealing (CTS / CS3) mode for Kerberos (RFC 3962).
// Zero IV, as used by the Kerberos simplified profile. Correctly inverts for
// any length >= one block, including exact multiples and non-aligned lengths.
// Implemented on the raw AES-ECB block primitive so a single trailing partial
// block is handled without WebCrypto's mandatory padding getting in the way.
export async function aesEncryptCTS(plaintext, key) {
  const bs = 16;
  const data = plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext);
  const keyBytes = key instanceof Uint8Array ? key : new Uint8Array(key);
  const L = data.length;
  if (L < bs) {
    throw new Error('AES-CTS requires at least 16 bytes of plaintext');
  }
  if (L === bs) {
    // Single block: CBC with zero IV == ECB of that block.
    return aesEcbEncryptBlocks(data, keyBytes);
  }

  const n = Math.ceil(L / bs);
  const d = L - (n - 1) * bs; // size of final block, 1..16

  // CBC-encrypt the first (n-1) full blocks with a zero IV.
  const C = new Uint8Array((n - 1) * bs);
  let prev = new Uint8Array(bs); // IV = 0
  for (let i = 0; i < n - 1; i++) {
    const x = new Uint8Array(bs);
    for (let k = 0; k < bs; k++) x[k] = data[i * bs + k] ^ prev[k];
    const c = aesEcbEncryptBlocks(x, keyBytes);
    C.set(c, i * bs);
    prev = c;
  }

  // Final (possibly partial) block: zero-pad to a full block, XOR with C_{n-1}.
  const last = new Uint8Array(bs);
  last.set(data.slice((n - 1) * bs));
  const xlast = new Uint8Array(bs);
  for (let k = 0; k < bs; k++) xlast[k] = last[k] ^ prev[k];
  const Cn = aesEcbEncryptBlocks(xlast, keyBytes);

  const Cnm1 = C.slice((n - 2) * bs, (n - 1) * bs);

  // CS3 layout: C_1..C_{n-2} || C_n (full) || C_{n-1}[0:d]
  const out = new Uint8Array(L);
  out.set(C.slice(0, (n - 2) * bs), 0);
  out.set(Cn, (n - 2) * bs);
  out.set(Cnm1.slice(0, d), (n - 2) * bs + bs);
  return out;
}

export async function aesDecryptCTS(ciphertext, key) {
  const bs = 16;
  const C = ciphertext instanceof Uint8Array ? ciphertext : new Uint8Array(ciphertext);
  const keyBytes = key instanceof Uint8Array ? key : new Uint8Array(key);
  const L = C.length;
  if (L < bs) {
    throw new Error('AES-CTS requires at least 16 bytes of ciphertext');
  }
  if (L === bs) {
    return aesEcbDecryptBlocks(C, keyBytes);
  }

  const n = Math.ceil(L / bs);
  const d = L - (n - 1) * bs; // size of final block, 1..16

  const out = new Uint8Array(L);
  let prev = new Uint8Array(bs); // IV = 0

  // CBC-decrypt the leading C_1..C_{n-2} blocks.
  for (let i = 0; i < n - 2; i++) {
    const c = C.slice(i * bs, (i + 1) * bs);
    const dBlk = aesEcbDecryptBlocks(c, keyBytes);
    for (let k = 0; k < bs; k++) out[i * bs + k] = dBlk[k] ^ prev[k];
    prev = c;
  }
  // prev now holds C_{n-2} (or the zero IV when n === 2).

  const Cn = C.slice((n - 2) * bs, (n - 1) * bs); // full swapped block
  const Cnm1Partial = C.slice((n - 1) * bs);      // d bytes of C_{n-1}

  const Dn = aesEcbDecryptBlocks(Cn, keyBytes); // = paddedLastPlain XOR C_{n-1}

  // Reconstruct the full C_{n-1}: its tail (bytes d..16) equals Dn's tail,
  // because the padded final plaintext block is zero past byte d.
  const Cnm1 = new Uint8Array(bs);
  Cnm1.set(Cnm1Partial);
  for (let k = d; k < bs; k++) Cnm1[k] = Dn[k];

  // Final plaintext block (d bytes).
  const Bn = new Uint8Array(d);
  for (let k = 0; k < d; k++) Bn[k] = Dn[k] ^ Cnm1[k];

  // Second-to-last plaintext block.
  const Dnm1 = aesEcbDecryptBlocks(Cnm1, keyBytes);
  const Bnm1 = new Uint8Array(bs);
  for (let k = 0; k < bs; k++) Bnm1[k] = Dnm1[k] ^ prev[k];

  out.set(Bnm1, (n - 2) * bs);
  out.set(Bn, (n - 1) * bs);
  return out;
}

