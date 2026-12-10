import { BlowfishCipher, blowfishEncrypt as blowfishEncryptFixed } from './blowfishFixed.js';

// Blowfish ECB encryption wrapper (PKCS7 padding) - delegates to the correct
// class-based implementation in blowfishFixed.js.
export function blowfishEncrypt(plaintext, key, outputFormat = 'hex') {
  return blowfishEncryptFixed(plaintext, key, { outputFormat });
}

export function blowfishEncryptECB(plaintext, key, outputFormat = 'hex') {
  return blowfishEncrypt(plaintext, key, outputFormat);
}

// Blowfish CBC encryption. Prepends the IV to the output.
export function blowfishEncryptCBC(plaintext, key, iv = null, outputFormat = 'hex') {
  try {
    const cipher = new BlowfishCipher(key);
    const blockSize = 8;

    if (!iv) {
      iv = crypto.getRandomValues(new Uint8Array(blockSize));
    } else if (typeof iv === 'string') {
      if (iv.match(/^[0-9a-fA-F]+$/) && iv.length % 2 === 0) {
        iv = new Uint8Array(iv.match(/.{2}/g).map(b => parseInt(b, 16)));
      } else {
        iv = new TextEncoder().encode(iv).slice(0, blockSize);
      }
    }
    if (iv.length < blockSize) {
      const padded = new Uint8Array(blockSize);
      padded.set(iv);
      iv = padded;
    }

    const plaintextBytes = typeof plaintext === 'string'
      ? new TextEncoder().encode(plaintext)
      : new Uint8Array(plaintext);

    // PKCS7 padding
    const padLen = blockSize - (plaintextBytes.length % blockSize) || blockSize;
    const padded = new Uint8Array(plaintextBytes.length + padLen);
    padded.set(plaintextBytes);
    padded.fill(padLen, plaintextBytes.length);

    const toWords = (b, off) => [
      ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0,
      ((b[off + 4] << 24) | (b[off + 5] << 16) | (b[off + 6] << 8) | b[off + 7]) >>> 0
    ];
    const fromWords = (l, r) => new Uint8Array([
      (l >>> 24) & 0xff, (l >>> 16) & 0xff, (l >>> 8) & 0xff, l & 0xff,
      (r >>> 24) & 0xff, (r >>> 16) & 0xff, (r >>> 8) & 0xff, r & 0xff
    ]);

    const encrypted = new Uint8Array(padded.length);
    let prev = iv;
    for (let i = 0; i < padded.length; i += blockSize) {
      const x = new Uint8Array(blockSize);
      for (let j = 0; j < blockSize; j++) x[j] = padded[i + j] ^ prev[j];
      const [l, r] = toWords(x, 0);
      const [el, er] = cipher.encryptBlock(l, r);
      const block = fromWords(el, er);
      encrypted.set(block, i);
      prev = block;
    }

    const result = new Uint8Array(iv.length + encrypted.length);
    result.set(iv);
    result.set(encrypted, iv.length);

    switch (outputFormat) {
      case 'base64':
        return btoa(String.fromCharCode(...result));
      case 'bytes':
        return result;
      case 'hex':
      default:
        return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
    }
  } catch (error) {
    throw new Error(`Blowfish CBC encryption failed: ${error.message}`);
  }
}
